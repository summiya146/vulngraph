"""REST scanner contract, explicit check selection, and Finding mapping."""

from __future__ import annotations

from collections.abc import AsyncIterator
from uuid import UUID

from pydantic import ValidationError

from app.core.request_limits import AssessmentRequestLimiter
from app.domain.finding import Finding, Protocol
from app.scanners.base import BaseScanner
from app.scanners.exceptions import (
    FindingValidationError,
    ScannerConfigurationError,
    ScannerExecutionError,
    ScopeViolationError,
)
from app.scanners.rest.checks import REST_CHECK_REGISTRY
from app.scanners.rest.checks.base import RestCheck
from app.scanners.rest.models import (
    RestObservation,
    RestOperation,
    RestOperationInventory,
    RestParameterLocation,
)
from app.scanners.rest.observations import capture_response_observation
from app.schemas.scan import ScanOptions, ScanScope, ScanTarget


class RestScanner(BaseScanner):
    """Passively observe approved REST reads and classify supported checks.

    Rate-limit analysis uses one ordinary GET/HEAD response per eligible
    operation. Other registered checks remain fail-closed placeholders.
    """

    scanner_name = "VulnGraph REST Scanner"
    scanner_version = "0.1.0"
    check_registry = REST_CHECK_REGISTRY

    def __init__(
        self,
        *,
        target: ScanTarget,
        scope: ScanScope,
        options: ScanOptions,
        limiter: AssessmentRequestLimiter,
        assessment_id: UUID,
        operation_inventory: RestOperationInventory,
    ) -> None:
        if not isinstance(target, ScanTarget):
            raise ScannerConfigurationError("target must be a validated ScanTarget")
        if not isinstance(scope, ScanScope):
            raise ScannerConfigurationError("scope must be a validated ScanScope")
        if not isinstance(options, ScanOptions):
            raise ScannerConfigurationError("options must be validated ScanOptions")
        if not isinstance(operation_inventory, RestOperationInventory):
            raise ScannerConfigurationError(
                "operation_inventory must be a validated RestOperationInventory"
            )
        if not isinstance(assessment_id, UUID):
            raise ScannerConfigurationError("assessment_id must be a UUID")

        enabled_ids = options.enabled_check_ids
        if not enabled_ids:
            raise ScannerConfigurationError(
                "enabled_check_ids must select at least one REST check"
            )
        unknown_ids = sorted(set(enabled_ids) - self.check_registry.keys())
        if unknown_ids:
            raise ScannerConfigurationError(
                f"unknown REST check ID(s): {', '.join(unknown_ids)}"
            )

        # Registry order, not caller tuple order, defines predictable execution.
        self._selected_check_ids = tuple(
            check_id for check_id in self.check_registry if check_id in enabled_ids
        )
        self._checks: tuple[RestCheck, ...] = tuple(
            self.check_registry[check_id]() for check_id in self._selected_check_ids
        )
        self.assessment_id = assessment_id
        self.operation_inventory = operation_inventory
        self._operations_by_id = {
            operation.operation_id: operation
            for operation in operation_inventory.operations
        }
        eligible_operations = tuple(
            operation
            for operation in operation_inventory.operations
            if operation.probe_approved and operation.read_only
        )
        self._eligible_operation_ids = frozenset(
            operation.operation_id for operation in eligible_operations
        )
        self._eligible_operation_inventory = (
            RestOperationInventory(operations=eligible_operations)
            if eligible_operations
            else None
        )

        super().__init__(target=target, scope=scope, options=options, limiter=limiter)
        self._validate_inventory_scope()

    @property
    def selected_check_ids(self) -> tuple[str, ...]:
        """Selected REST check IDs in their stable execution order."""
        return self._selected_check_ids

    async def _scan(self) -> AsyncIterator[object]:
        """Capture one ordinary response per eligible read operation, then classify."""
        if self._eligible_operation_inventory is None:
            raise ScannerConfigurationError(
                "no operations are both approved for probing and marked read-only"
            )

        # Fail closed before observation if any selected check is still a
        # placeholder. This prevents partial traffic before a later failure.
        for check in self._checks:
            if not getattr(check, "implemented", False):
                raise ScannerExecutionError(
                    f"selected REST check {check.check_id.value!r} is not implemented"
                )

        response_observations = []
        for operation in self._eligible_operation_inventory.operations:
            if operation.method not in {"GET", "HEAD"}:
                continue
            path = _render_path_template(operation)
            url = f"{str(self.target.base_url).rstrip('/')}/{path}"
            query = {
                parameter.name: parameter.safe_baseline_value
                for parameter in operation.parameters
                if parameter.location is RestParameterLocation.QUERY
                and parameter.safe_baseline_value is not None
            }
            response = await self.request(operation.method, url, params=query or None)
            response_observations.append(
                capture_response_observation(operation.operation_id, response)
            )

        snapshots = tuple(response_observations)
        for check in self._checks:
            async for observation in check.run(
                snapshots,
                self.target,
                self._eligible_operation_inventory,
                self.options,
            ):
                yield observation

    def normalize_result(self, observation: object) -> Finding:
        """Validate a REST observation and map it to the shared Finding model."""
        try:
            raw_observation = (
                observation.model_dump(mode="python")
                if isinstance(observation, RestObservation)
                else observation
            )
            normalized = RestObservation.model_validate(raw_observation)
        except ValidationError as exc:
            raise FindingValidationError("REST observation failed validation") from exc

        if normalized.check_id.value not in self._selected_check_ids:
            raise FindingValidationError("REST observation came from a check that was not enabled")

        operation = self._operations_by_id.get(normalized.operation_id)
        if operation is None:
            raise FindingValidationError("REST observation references an unknown operation")
        if normalized.operation_id not in self._eligible_operation_ids:
            raise FindingValidationError(
                "REST observation references an operation not approved for probing"
            )
        if normalized.parameter_name is not None and not any(
            parameter.name == normalized.parameter_name
            for parameter in operation.parameters
        ):
            raise FindingValidationError(
                "REST observation references an unknown operation parameter"
            )

        try:
            return Finding(
                assessment_id=self.assessment_id,
                title=normalized.title,
                description=normalized.description,
                vulnerability_type=normalized.vulnerability_type,
                protocol=Protocol.REST,
                endpoint=f"/{operation.path_template}",
                http_method=operation.method,
                evidence=normalized.evidence.model_dump(mode="json"),
                remediation=normalized.remediation,
                confidence=normalized.confidence,
                scanner_name=self.scanner_name,
                scanner_version=self.scanner_version,
                check_id=normalized.check_id.value,
            )
        except ValidationError as exc:
            raise FindingValidationError("REST observation could not form a valid Finding") from exc

    def _validate_inventory_scope(self) -> None:
        """Reject eligible operations that cannot be used within effective scope."""
        if self._eligible_operation_inventory is None:
            return
        for operation in self._eligible_operation_inventory.operations:
            path = _render_path_template(operation)
            base_url = str(self.target.base_url).rstrip("/")
            operation_url = f"{base_url}/{path}"
            try:
                self._validate_request_scope(operation.method, operation_url)
            except ScopeViolationError as exc:
                raise ScopeViolationError(
                    f"operation {operation.operation_id!r} is outside the effective scope"
                ) from exc


def _render_path_template(operation: RestOperation) -> str:
    """Render placeholders with their validated benign path baselines."""
    path_values = {
        parameter.name: str(parameter.safe_baseline_value)
        for parameter in operation.parameters
        if parameter.location is RestParameterLocation.PATH
    }
    return operation.path_template.format_map(path_values)
