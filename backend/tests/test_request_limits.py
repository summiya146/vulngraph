"""Tests for scanner exceptions, request policy, and async assessment limiter."""

import asyncio

import pytest
from pydantic import ValidationError

from app.core.request_limits import (
    AssessmentRequestLimiter,
    AssessmentRequestPolicy,
    InProcessAssessmentRequestLimiter,
)
from app.scanners.exceptions import (
    FindingValidationError,
    RequestBudgetExceeded,
    ScannerConfigurationError,
    ScannerError,
    ScannerExecutionError,
    ScannerTransportError,
    ScopeViolationError,
)


def test_specific_scanner_errors_inherit_from_common_error() -> None:
    for exception_type in (
        ScannerConfigurationError,
        ScopeViolationError,
        ScannerTransportError,
        RequestBudgetExceeded,
        FindingValidationError,
        ScannerExecutionError,
    ):
        assert issubclass(exception_type, ScannerError)
    assert not issubclass(RequestBudgetExceeded, ScannerTransportError)


def test_assessment_request_policy_uses_approved_defaults() -> None:
    policy = AssessmentRequestPolicy()

    assert policy.requests_per_minute == 30
    assert policy.max_concurrent_requests == 2
    assert policy.total_request_budget == 300


def test_assessment_request_policy_accepts_custom_positive_limits() -> None:
    policy = AssessmentRequestPolicy(
        requests_per_minute=12,
        max_concurrent_requests=4,
        total_request_budget=90,
    )

    assert policy.requests_per_minute == 12
    assert policy.max_concurrent_requests == 4
    assert policy.total_request_budget == 90


@pytest.mark.parametrize(
    "field",
    ["requests_per_minute", "max_concurrent_requests", "total_request_budget"],
)
@pytest.mark.parametrize("value", [0, -1])
def test_assessment_request_policy_rejects_non_positive_limits(field: str, value: int) -> None:
    with pytest.raises(ValidationError):
        AssessmentRequestPolicy(**{field: value})


@pytest.mark.parametrize(
    "field",
    ["requests_per_minute", "max_concurrent_requests", "total_request_budget"],
)
def test_assessment_request_policy_rejects_boolean_limits(field: str) -> None:
    with pytest.raises(ValidationError, match="Boolean values"):
        AssessmentRequestPolicy(**{field: True})


def test_assessment_request_policy_rejects_extra_fields() -> None:
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        AssessmentRequestPolicy(unexpected="value")


def test_assessment_request_policy_is_frozen() -> None:
    policy = AssessmentRequestPolicy()

    with pytest.raises(ValidationError):
        policy.requests_per_minute = 60  # type: ignore[misc]


def test_assessment_request_limiter_is_abstract() -> None:
    with pytest.raises(TypeError, match="abstract"):
        AssessmentRequestLimiter()


def test_assessment_request_limiter_can_be_implemented() -> None:
    class TestLimiter(AssessmentRequestLimiter):
        def request_permit(self):
            raise NotImplementedError

    assert isinstance(TestLimiter(), AssessmentRequestLimiter)


class FakeClock:
    """Monotonic test clock that wakes limiter waiters when advanced."""

    def __init__(self) -> None:
        self.now = 0.0
        self.condition: asyncio.Condition | None = None

    def __call__(self) -> float:
        return self.now

    async def advance(self, seconds: float) -> None:
        self.now += seconds
        assert self.condition is not None
        async with self.condition:
            self.condition.notify_all()


class ControlledWaiter:
    """Replace elapsed-time waiting with test-controlled condition wakeups."""

    def __init__(self) -> None:
        self.waits: asyncio.Queue[float | None] = asyncio.Queue()

    async def __call__(self, condition: asyncio.Condition, timeout: float | None) -> None:
        self.waits.put_nowait(timeout)
        await condition.wait()

    async def next_wait(self) -> float | None:
        return await self.waits.get()


def make_limiter(
    *,
    requests_per_minute: int = 30,
    max_concurrent_requests: int = 2,
    total_request_budget: int = 300,
) -> tuple[InProcessAssessmentRequestLimiter, FakeClock, ControlledWaiter]:
    clock = FakeClock()
    waiter = ControlledWaiter()
    limiter = InProcessAssessmentRequestLimiter(
        AssessmentRequestPolicy(
            requests_per_minute=requests_per_minute,
            max_concurrent_requests=max_concurrent_requests,
            total_request_budget=total_request_budget,
        ),
        clock=clock,
        waiter=waiter,
    )
    clock.condition = limiter._condition
    return limiter, clock, waiter


def test_rolling_window_waits_until_oldest_permit_expires() -> None:
    async def scenario() -> None:
        limiter, clock, waiter = make_limiter(requests_per_minute=2)
        async with limiter.request_permit():
            pass
        await clock.advance(30)
        async with limiter.request_permit():
            pass

        third_entered = asyncio.Event()

        async def third_request() -> None:
            async with limiter.request_permit():
                third_entered.set()

        task = asyncio.create_task(third_request())
        assert await waiter.next_wait() == 30.0
        await clock.advance(29.999)
        assert await waiter.next_wait() == pytest.approx(0.001)
        assert not third_entered.is_set()
        # Step just beyond the boundary to avoid floating-point accumulation
        # leaving the fake clock a fraction below 60 seconds.
        await clock.advance(0.001001)
        await third_entered.wait()
        await task
        assert limiter.requests_used == 3

    asyncio.run(scenario())


def test_rate_wait_does_not_reserve_concurrency_capacity() -> None:
    async def scenario() -> None:
        limiter, _, waiter = make_limiter(requests_per_minute=1, max_concurrent_requests=1)
        async with limiter.request_permit():
            pass

        task = asyncio.create_task(_enter_and_hold(limiter))
        assert await waiter.next_wait() == 60.0
        assert limiter.active_requests == 0
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert limiter.active_requests == 0
        assert limiter.requests_used == 1

    asyncio.run(scenario())


async def _enter_and_hold(limiter: InProcessAssessmentRequestLimiter) -> None:
    async with limiter.request_permit():
        await asyncio.Event().wait()


def test_concurrency_is_capped_and_released_for_waiter() -> None:
    async def scenario() -> None:
        limiter, _, waiter = make_limiter(max_concurrent_requests=1)
        first_entered = asyncio.Event()
        release_first = asyncio.Event()
        second_entered = asyncio.Event()

        async def first() -> None:
            async with limiter.request_permit():
                first_entered.set()
                await release_first.wait()

        async def second() -> None:
            async with limiter.request_permit():
                second_entered.set()

        first_task = asyncio.create_task(first())
        await first_entered.wait()
        second_task = asyncio.create_task(second())
        assert await waiter.next_wait() is None
        assert not second_entered.is_set()
        assert limiter.active_requests == 1

        release_first.set()
        await second_entered.wait()
        await asyncio.gather(first_task, second_task)
        assert limiter.active_requests == 0
        assert limiter.requests_used == 2

    asyncio.run(scenario())


def test_budget_exhaustion_fails_immediately_even_while_request_is_active() -> None:
    async def scenario() -> None:
        limiter, _, _ = make_limiter(total_request_budget=1, max_concurrent_requests=1)
        entered = asyncio.Event()
        finish = asyncio.Event()

        async def active_request() -> None:
            async with limiter.request_permit():
                entered.set()
                await finish.wait()

        task = asyncio.create_task(active_request())
        await entered.wait()
        with pytest.raises(RequestBudgetExceeded):
            async with limiter.request_permit():
                pytest.fail("exhausted budget must not grant a permit")
        assert limiter.active_requests == 1
        finish.set()
        await task
        assert limiter.active_requests == 0

    asyncio.run(scenario())


def test_cancellation_while_waiting_consumes_no_budget_or_capacity() -> None:
    async def scenario() -> None:
        limiter, _, waiter = make_limiter(requests_per_minute=1)
        async with limiter.request_permit():
            pass

        task = asyncio.create_task(_enter_and_hold(limiter))
        await waiter.next_wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert limiter.requests_used == 1
        assert limiter.active_requests == 0

    asyncio.run(scenario())


def test_cancellation_after_grant_releases_capacity_without_refund() -> None:
    async def scenario() -> None:
        limiter, _, _ = make_limiter()
        entered = asyncio.Event()
        never_release = asyncio.Event()

        async def request() -> None:
            async with limiter.request_permit():
                entered.set()
                await never_release.wait()

        task = asyncio.create_task(request())
        await entered.wait()
        assert limiter.active_requests == 1
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert limiter.requests_used == 1
        assert limiter.active_requests == 0

    asyncio.run(scenario())


def test_request_exception_releases_capacity_and_keeps_budget_spent() -> None:
    async def scenario() -> None:
        limiter, _, _ = make_limiter()
        with pytest.raises(RuntimeError, match="request failed"):
            async with limiter.request_permit():
                raise RuntimeError("request failed")
        assert limiter.requests_used == 1
        assert limiter.active_requests == 0

    asyncio.run(scenario())


def test_each_retry_attempt_requires_a_fresh_permit() -> None:
    async def scenario() -> None:
        limiter, _, _ = make_limiter(total_request_budget=2)
        for _attempt in range(2):
            async with limiter.request_permit():
                pass
        assert limiter.requests_used == 2

    asyncio.run(scenario())


def test_invalid_or_duplicate_internal_release_is_detected() -> None:
    async def scenario() -> None:
        limiter, _, _ = make_limiter()
        async with limiter.request_permit():
            permit_id = next(iter(limiter._active_permits))
        with pytest.raises(RuntimeError, match="invalid or has already been released"):
            await limiter._release_permit(permit_id)
        assert limiter.active_requests == 0

    asyncio.run(scenario())


def test_rest_and_graphql_tasks_share_one_budget_and_concurrency_limit() -> None:
    async def scenario() -> None:
        limiter, _, waiter = make_limiter(max_concurrent_requests=2, total_request_budget=3)
        both_entered = asyncio.Event()
        release = asyncio.Event()
        active = 0
        maximum_active = 0

        async def scanner_task(entered: asyncio.Event) -> None:
            nonlocal active, maximum_active
            async with limiter.request_permit():
                active += 1
                maximum_active = max(maximum_active, active)
                if active == 2:
                    both_entered.set()
                entered.set()
                await release.wait()
                active -= 1

        rest_entered = asyncio.Event()
        graphql_entered = asyncio.Event()
        rest_task = asyncio.create_task(scanner_task(rest_entered))
        graphql_task = asyncio.create_task(scanner_task(graphql_entered))
        await both_entered.wait()
        assert maximum_active == 2

        third_entered = asyncio.Event()
        third_task = asyncio.create_task(scanner_task(third_entered))
        assert await waiter.next_wait() is None
        assert not third_entered.is_set()
        release.set()
        await asyncio.gather(rest_task, graphql_task, third_task)

        assert maximum_active == 2
        assert limiter.requests_used == 3
        assert limiter.active_requests == 0
        with pytest.raises(RequestBudgetExceeded):
            async with limiter.request_permit():
                pytest.fail("REST and GraphQL must share the exhausted assessment budget")

    asyncio.run(scenario())
