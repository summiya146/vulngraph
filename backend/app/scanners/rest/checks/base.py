"""Base contract for REST checks; no check probes are implemented in REST-1."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import AsyncIterator, Mapping, Sequence
from typing import ClassVar, Protocol

import httpx

from app.scanners.exceptions import ScannerExecutionError
from app.scanners.rest.models import (
    RestCheckId,
    RestObservation,
    RestOperationInventory,
)
from app.schemas.scan import ScanOptions, ScanTarget


class RestRequest(Protocol):
    """Narrow request capability supplied by BaseScanner to each check."""

    async def __call__(
        self,
        method: str,
        url: str | httpx.URL,
        *,
        params: Mapping[str, object] | Sequence[tuple[str, object]] | None = None,
        headers: Mapping[str, str] | None = None,
        content: bytes | str | None = None,
        json: object | None = None,
    ) -> httpx.Response: ...


class RestCheck(ABC):
    """One independently selectable REST check implementation."""

    check_id: ClassVar[RestCheckId]
    implemented: ClassVar[bool] = False

    @abstractmethod
    async def run(
        self,
        request: RestRequest,
        target: ScanTarget,
        inventory: RestOperationInventory,
        options: ScanOptions,
    ) -> AsyncIterator[RestObservation]:
        """Yield observations using only the supplied BaseScanner request capability."""
        if False:  # pragma: no cover - declares an async-iterator contract.
            yield None  # type: ignore[misc]


class UnimplementedRestCheck(RestCheck):
    """Fail closed for a registered check whose probe stage is not implemented."""

    async def run(
        self,
        request: RestRequest,
        target: ScanTarget,
        inventory: RestOperationInventory,
        options: ScanOptions,
    ) -> AsyncIterator[RestObservation]:
        raise ScannerExecutionError(
            f"REST check {self.check_id.value!r} is registered but not implemented"
        )
        if False:  # pragma: no cover - makes this method an async generator.
            yield None  # type: ignore[misc]
