"""Assessment-wide request policy and limiter interface."""

from __future__ import annotations

import asyncio
import time
from abc import ABC, abstractmethod
from collections import deque
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager
from typing import AsyncContextManager, AsyncIterator

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.scanners.exceptions import RequestBudgetExceeded


_RATE_WINDOW_SECONDS = 60.0
_Waiter = Callable[[asyncio.Condition, float | None], Awaitable[None]]


async def _wait_for_change_or_timeout(
    condition: asyncio.Condition, timeout: float | None
) -> None:
    """Wait for a condition notification or the real-time rate deadline."""
    if timeout is None:
        await condition.wait()
        return
    try:
        await asyncio.wait_for(condition.wait(), timeout=timeout)
    except TimeoutError:
        pass


class AssessmentRequestPolicy(BaseModel):
    """Immutable positive request limits shared by one assessment."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    requests_per_minute: int = Field(
        default=30,
        gt=0,
        description="Maximum network attempts per minute for the assessment.",
    )
    max_concurrent_requests: int = Field(
        default=2,
        gt=0,
        description="Maximum network requests in flight across the assessment.",
    )
    total_request_budget: int = Field(
        default=300,
        gt=0,
        description="Maximum network attempts over the lifetime of the assessment.",
    )

    @field_validator(
        "requests_per_minute",
        "max_concurrent_requests",
        "total_request_budget",
        mode="before",
    )
    @classmethod
    def reject_boolean_limits(cls, value: object) -> object:
        """Reject bool explicitly because Python treats bool as an int subtype."""
        if isinstance(value, bool):
            raise ValueError("Boolean values are not valid integer limits")
        return value


class AssessmentRequestLimiter(ABC):
    """Async interface for an assessment's shared request-permit context.

    A single limiter instance is shared by all scanner activity for an
    assessment. REST and GraphQL scanners for that assessment must receive that
    same instance; scanners must not construct independent limiters. Every
    network attempt consumes one total-budget unit, including each retry.

    The initial implementation coordinates tasks within one process and one
    asyncio event loop only. It does not coordinate multiple processes or
    distributed workers.
    """

    @abstractmethod
    def request_permit(self) -> AsyncContextManager[None]:
        """Return a context that grants one attempt and releases concurrency on exit."""
        raise NotImplementedError


class InProcessAssessmentRequestLimiter(AssessmentRequestLimiter):
    """Enforce assessment request limits for tasks in one event loop.

    Permission checks and reservations are protected by an ``asyncio.Condition``.
    Rate is enforced over a rolling 60-second window using a monotonic clock.
    ``waiter`` is an injectable condition wait hook for deterministic tests; a
    custom waiter must wait while the condition lock is held and return with it
    reacquired, as ``Condition.wait()`` does.
    """

    def __init__(
        self,
        policy: AssessmentRequestPolicy,
        *,
        clock: Callable[[], float] = time.monotonic,
        waiter: _Waiter = _wait_for_change_or_timeout,
    ) -> None:
        self._policy = policy
        self._clock = clock
        self._waiter = waiter
        self._condition = asyncio.Condition()
        self._request_times: deque[float] = deque()
        self._active_permits: set[int] = set()
        self._next_permit_id = 0
        self._requests_used = 0

    @property
    def requests_used(self) -> int:
        """Number of granted request permits, including failed attempts."""
        return self._requests_used

    @property
    def active_requests(self) -> int:
        """Number of permits currently holding concurrency capacity."""
        return len(self._active_permits)

    def request_permit(self) -> AsyncContextManager[None]:
        """Return a context manager for exactly one network attempt."""

        @asynccontextmanager
        async def permit() -> AsyncIterator[None]:
            permit_id = await self._acquire_permit()
            try:
                yield None
            finally:
                # Shield cleanup so cancellation cannot strand a concurrency slot.
                release_task = asyncio.create_task(self._release_permit(permit_id))
                try:
                    await asyncio.shield(release_task)
                except asyncio.CancelledError:
                    await asyncio.shield(release_task)
                    raise

        return permit()

    async def _acquire_permit(self) -> int:
        while True:
            async with self._condition:
                # Check budget first so queued waiters fail promptly even when
                # every concurrency slot is still occupied.
                if self._requests_used >= self._policy.total_request_budget:
                    raise RequestBudgetExceeded("assessment request budget is exhausted")

                now = self._clock()
                self._prune_request_times(now)

                if len(self._active_permits) >= self._policy.max_concurrent_requests:
                    await self._waiter(self._condition, None)
                    continue

                if len(self._request_times) >= self._policy.requests_per_minute:
                    wait_seconds = max(
                        0.0,
                        self._request_times[0] + _RATE_WINDOW_SECONDS - now,
                    )
                    if wait_seconds > 0:
                        # Waiting for rate permission does not reserve a slot.
                        await self._waiter(self._condition, wait_seconds)
                        continue
                    self._prune_request_times(self._clock())
                    continue

                self._next_permit_id += 1
                permit_id = self._next_permit_id
                self._active_permits.add(permit_id)
                self._request_times.append(now)
                self._requests_used += 1

                # Wake waiters so they can observe immediate budget exhaustion.
                if self._requests_used >= self._policy.total_request_budget:
                    self._condition.notify_all()
                return permit_id

    async def _release_permit(self, permit_id: int) -> None:
        """Release a known permit once; reject invalid or duplicate release."""
        async with self._condition:
            if permit_id not in self._active_permits:
                raise RuntimeError("request permit is invalid or has already been released")
            self._active_permits.remove(permit_id)
            self._condition.notify_all()

    def _prune_request_times(self, now: float) -> None:
        while self._request_times and now - self._request_times[0] >= _RATE_WINDOW_SECONDS:
            self._request_times.popleft()
