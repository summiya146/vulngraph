"""Base contract for REST checks; no check probes are implemented in REST-1."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from typing import ClassVar

from app.scanners.exceptions import ScannerExecutionError
from app.scanners.rest.models import (
    RestCheckId,
    RestObservation,
    RestOperationInventory,
    RestResponseObservation,
)
from app.schemas.scan import ScanOptions, ScanTarget


class RestCheck(ABC):
    """One independently selectable REST check implementation."""

    check_id: ClassVar[RestCheckId]
    implemented: ClassVar[bool] = False

    @abstractmethod
    async def run(
        self,
        observations: tuple[RestResponseObservation, ...],
        target: ScanTarget,
        inventory: RestOperationInventory,
        options: ScanOptions,
    ) -> AsyncIterator[RestObservation]:
        """Classify response snapshots; checks do not receive network capabilities."""
        if False:  # pragma: no cover - declares an async-iterator contract.
            yield None  # type: ignore[misc]


class UnimplementedRestCheck(RestCheck):
    """Fail closed for a registered check whose probe stage is not implemented."""

    async def run(
        self,
        observations: tuple[RestResponseObservation, ...],
        target: ScanTarget,
        inventory: RestOperationInventory,
        options: ScanOptions,
    ) -> AsyncIterator[RestObservation]:
        raise ScannerExecutionError(
            f"REST check {self.check_id.value!r} is registered but not implemented"
        )
        if False:  # pragma: no cover - makes this method an async generator.
            yield None  # type: ignore[misc]
