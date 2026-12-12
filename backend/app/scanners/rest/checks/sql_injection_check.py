"""Registry adapter for the pure SQL injection differential classifier."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import ClassVar

from app.scanners.rest.checks.base import RestCheck
from app.scanners.rest.checks.sql_injection import classify_sql_injection
from app.scanners.rest.models import (
    RestCheckId,
    RestObservation,
    RestOperationInventory,
    RestResponseObservation,
)
from app.schemas.scan import ScanOptions, ScanTarget


class SqlInjectionCheck(RestCheck):
    """Classify only REST-3B results attached to bounded response snapshots."""

    check_id: ClassVar[RestCheckId] = RestCheckId.SQL_INJECTION
    implemented: ClassVar[bool] = True

    async def run(
        self,
        observations: tuple[RestResponseObservation, ...],
        target: ScanTarget,
        inventory: RestOperationInventory,
        options: ScanOptions,
    ) -> AsyncIterator[RestObservation]:
        del target, options  # The classifier is driven only by trusted snapshots and metadata.
        operations = {operation.operation_id: operation for operation in inventory.operations}
        for response in observations:
            operation = operations.get(response.operation_id)
            if operation is None:
                continue
            for result in response.sql_injection_comparisons:
                observation = classify_sql_injection(operation, result)
                if observation is not None:
                    yield observation


__all__ = ["SqlInjectionCheck"]
