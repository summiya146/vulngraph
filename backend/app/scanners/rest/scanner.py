"""REST scanner contract, explicit check selection, and Finding mapping."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from hashlib import sha256
from uuid import UUID

import httpx
from pydantic import ValidationError

from app.core.credentials import (
    CredentialLease,
    CredentialProvider,
    CredentialPurpose,
    CredentialReference,
)
from app.core.jwt_contracts import IssuedSyntheticJwt, JwtTestVariant
from app.core.request_limits import AssessmentRequestLimiter
from app.core.sensitive_diagnostics import discard_exception_details
from app.domain.finding import Finding, Protocol
from app.scanners.base import BaseScanner, RESPONSE_BODY_COMPLETE_EXTENSION
from app.scanners.exceptions import (
    FindingValidationError,
    ScannerConfigurationError,
    ScannerExecutionError,
    ScopeViolationError,
)
from app.scanners.rest.checks import REST_CHECK_REGISTRY
from app.scanners.rest.checks.base import RestCheck
from app.scanners.rest.checks.sql_injection import (
    _is_trusted_sql_observation,
    _trust_completed_bounded_result,
)
from app.scanners.rest.models import (
    MAX_SQL_INJECTION_PARAMETERS_PER_ASSESSMENT,
    RestCheckId,
    RestObservation,
    RestOperation,
    RestOperationInventory,
    RestParameter,
    RestParameterLocation,
    RestResponseObservation,
    SqlInjectionComparisonEvidence,
    SqlInjectionProbePlan,
    SqlInjectionProbeResult,
    SqlInjectionProbeVariant,
)
from app.scanners.rest.observations import capture_response_observation
from app.schemas.scan import ScanOptions, ScanScope, ScanTarget


MAX_SQL_INJECTION_RESPONSE_BODY_BYTES = 64 * 1024
MAX_AUTHENTICATED_RESPONSE_BODY_BYTES = 64 * 1024
_TRUE_CONDITION_SUFFIX = "' AND '1'='1"
_FALSE_CONDITION_SUFFIX = "' AND '1'='2"


class RestScanner(BaseScanner):
    """Passively observe approved REST reads and classify supported checks.

    Rate-limit analysis uses one ordinary GET/HEAD response per eligible
    operation. SQL comparisons use the fixed REST-3B request plan and only
    complete, bounded results are passed to the registered classifier.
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
        credential_provider: CredentialProvider | None = None,
        credential_reference: CredentialReference | None = None,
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
        sql_parameter_count = sum(
            parameter.sql_injection_test_approved
            for operation in operation_inventory.operations
            for parameter in operation.parameters
        )
        if sql_parameter_count > MAX_SQL_INJECTION_PARAMETERS_PER_ASSESSMENT:
            raise ScannerConfigurationError(
                "SQL injection approved parameters exceed the assessment maximum of five"
            )
        try:
            operation_inventory = RestOperationInventory.model_validate(
                operation_inventory.model_dump(mode="python")
            )
        except ValidationError as exc:
            raise ScannerConfigurationError("operation_inventory failed validation") from exc
        if not isinstance(assessment_id, UUID):
            raise ScannerConfigurationError("assessment_id must be a UUID")
        auth_reference_id = target.authentication_reference
        if auth_reference_id is not None:
            if not isinstance(credential_provider, CredentialProvider) or not isinstance(
                credential_reference, CredentialReference
            ):
                raise ScannerConfigurationError(
                    "authenticated scans require a trusted credential provider and validated reference"
                )
            try:
                credential_reference = CredentialReference.model_validate(
                    credential_reference.model_dump(mode="python")
                )
            except ValidationError as exc:
                raise ScannerConfigurationError(
                    "credential reference failed validation"
                ) from exc
            if credential_reference.reference_id != auth_reference_id:
                raise ScannerConfigurationError(
                    "credential reference does not match the target authentication reference"
                )
        elif credential_provider is not None or credential_reference is not None:
            raise ScannerConfigurationError(
                "credential provider and reference require a target authentication reference"
            )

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
        self._credential_provider = credential_provider
        self._credential_reference = credential_reference
        self.operation_inventory = operation_inventory
        self._sql_probe_plans = _create_sql_probe_plans(operation_inventory)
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
        if self._eligible_operation_inventory is not None:
            # Use the exact operation instances carried through the eligible
            # check inventory for both result sealing and Finding validation.
            self._operations_by_id.update(
                (operation.operation_id, operation)
                for operation in self._eligible_operation_inventory.operations
            )

        super().__init__(target=target, scope=scope, options=options, limiter=limiter)
        self._validate_inventory_scope()

    @property
    def selected_check_ids(self) -> tuple[str, ...]:
        """Selected REST check IDs in their stable execution order."""
        return self._selected_check_ids

    async def _perform_authenticated_operation(self, operation_id: str) -> int:
        """Perform at most one explicitly requested synthetic authenticated attempt.

        This integration seam is deliberately not called by ``_scan`` or any
        registered check. Its lifetime guard is consumed before the first await.
        """
        self._claim_authenticated_attempt()

        operation = next(
            (
                item
                for item in (self._eligible_operation_inventory.operations
                             if self._eligible_operation_inventory is not None else ())
                if item.operation_id == operation_id
            ),
            None,
        )
        if operation is None or operation.method not in {"GET", "HEAD"}:
            raise ScannerConfigurationError("authenticated operation is not eligible")
        if (
            self._credential_provider is None
            or self._credential_reference is None
            or self.target.authentication_reference is None
            or self._credential_reference.reference_id != self.target.authentication_reference
        ):
            raise ScannerConfigurationError("authenticated credential configuration is unavailable")

        path = _render_path_template(operation)
        url = f"{str(self.target.base_url).rstrip('/')}/{path}"
        query = _baseline_query_params(operation) or None
        # Validate the exact request before acquiring a credential lease.
        self._validate_request_scope(operation.method, url)
        origin = _canonical_origin(self.target.base_url)
        provider = self._credential_provider
        lease: CredentialLease | None = None
        handoff: IssuedSyntheticJwt | None = None
        capability = None
        response: httpx.Response | None = None
        primary_error: BaseException | None = None
        try:
            resolve_failure: Exception | None = None
            try:
                resolved_lease = provider.resolve(
                    self._credential_reference,
                    assessment_id=str(self.assessment_id),
                    target_origin=f"{origin[0]}://{origin[1]}:{origin[2]}",
                    purpose=CredentialPurpose.JWT_TEST_SIGNING,
                )
            except Exception as exc:
                resolve_failure = exc
            if resolve_failure is not None:
                discard_exception_details(resolve_failure)
                resolve_failure = None
                raise ScannerConfigurationError("credential provider could not resolve the reference")
            if (
                not isinstance(resolved_lease, CredentialLease)
                or resolved_lease._provider_identity is None
                or resolved_lease._provider_identity() is not provider
            ):
                raise ScannerConfigurationError("credential lease ownership is invalid")
            # Ownership starts only after provider identity is verified.
            lease = resolved_lease
            if (
                lease.reference_id != self._credential_reference.reference_id
                or lease.assessment_id != str(self.assessment_id)
                or _canonical_origin(lease.target_origin) != origin
                or lease.purpose is not CredentialPurpose.JWT_TEST_SIGNING
                or not lease.synthetic_profile.is_synthetic
            ):
                raise ScannerConfigurationError("credential lease bindings are invalid")
            binding = lease._jwt_handoff_binding
            if binding is None:
                raise ScannerConfigurationError("authenticated lease is unavailable")
            self._bind_authenticated_lease(binding)
            try:
                handoff = provider.issue_synthetic_jwt(
                    lease, variant=JwtTestVariant.VALID_CONTROL
                )
            except Exception as exc:
                issue_failure = exc
            else:
                issue_failure = None
            if issue_failure is not None:
                discard_exception_details(issue_failure)
                issue_failure = None
                handoff = None
                raise ScannerConfigurationError("synthetic JWT handoff is unavailable")
            deadline = lease._monotonic_deadline
            if (
                not lease.is_valid()
                or binding is None
                or deadline is None
                or not isinstance(handoff, IssuedSyntheticJwt)
                or not handoff._is_bound_to(binding)
                or handoff.expires_at > deadline
            ):
                raise ScannerConfigurationError("authenticated credential handoff is unavailable")

            capability = self._create_authenticated_capability(
                assessment_id=self.assessment_id,
                origin=origin,
                operation_id=operation.operation_id,
                method=operation.method,
                url=url,
                params=query,
                lease_binding=binding,
                max_response_bytes=MAX_AUTHENTICATED_RESPONSE_BODY_BYTES,
            )
            response = await self._authenticated_request(
                capability,
                handoff,
                assessment_id=self.assessment_id,
                origin=origin,
                operation_id=operation.operation_id,
                method=operation.method,
                url=url,
                params=query,
            )
            status_code = response.status_code
            response_close_failure = False
            try:
                await response.aclose()
            except asyncio.CancelledError as exc:
                _discard_sensitive_response(response)
                discard_exception_details(exc)
                response = None
                raise
            except Exception as exc:
                _discard_sensitive_response(response)
                discard_exception_details(exc)
                response = None
                response_close_failure = True
            if response_close_failure:
                raise ScannerExecutionError("authenticated response cleanup failed")
            response = None
            return status_code
        except BaseException as exc:
            primary_error = exc
            raise
        finally:
            self._clear_authenticated_attempt_resources()
            if handoff is not None:
                handoff.invalidate()
            handoff = None
            capability = None
            response = None
            operation = None
            path = ""
            url = ""
            query = None
            origin = None
            binding = None
            resolved_lease = None
            if lease is not None:
                try:
                    provider.release(lease)
                except BaseException:
                    if primary_error is None:
                        raise ScannerExecutionError(
                            "credential lease cleanup failed"
                        ) from None
                    try:
                        primary_error.add_note("Credential lease cleanup also failed.")
                    except Exception:
                        pass
            primary_error = None
            lease = None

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

        plans_by_operation: dict[str, tuple[SqlInjectionProbePlan, ...]] = {}
        if RestCheckId.SQL_INJECTION.value in self._selected_check_ids:
            for plan in self._sql_probe_plans:
                plans_by_operation[plan.operation_id] = (
                    *plans_by_operation.get(plan.operation_id, ()),
                    plan,
                )

        for operation in self._eligible_operation_inventory.operations:
            if operation.method not in {"GET", "HEAD"}:
                continue
            path = _render_path_template(operation)
            url = f"{str(self.target.base_url).rstrip('/')}/{path}"
            query = _baseline_query_params(operation)
            response = await self.request(
                operation.method,
                url,
                params=query or None,
                max_response_bytes=(
                    MAX_SQL_INJECTION_RESPONSE_BODY_BYTES
                    if plans_by_operation.get(operation.operation_id)
                    else None
                ),
            )
            baseline_snapshot = capture_response_observation(operation.operation_id, response)
            # Run passive checks against the ordinary response before SQL
            # comparisons. This preserves deterministic registry order for
            # each operation and avoids repeating passive classifications.
            for check in self._checks:
                async for observation in check.run(
                    (baseline_snapshot,),
                    self.target,
                    self._eligible_operation_inventory,
                    self.options,
                ):
                    yield observation

            for plan in plans_by_operation.get(operation.operation_id, ()):
                result = await self._execute_sql_probe_plan(operation, plan, response)
                if result is None:
                    continue
                comparison_snapshot = RestResponseObservation(
                    operation_id=operation.operation_id,
                    status_code=baseline_snapshot.status_code,
                    sql_injection_comparisons=(result,),
                )
                for check in self._checks:
                    if check.check_id is not RestCheckId.SQL_INJECTION:
                        continue
                    async for observation in check.run(
                        (comparison_snapshot,),
                        self.target,
                        self._eligible_operation_inventory,
                        self.options,
                    ):
                        yield observation

    async def _execute_sql_probe_plan(
        self,
        operation: RestOperation,
        plan: SqlInjectionProbePlan,
        baseline_response: httpx.Response,
    ) -> SqlInjectionProbeResult | None:
        """Execute exactly the fixed pair through BaseScanner for one approved query.

        This internal execution path is reached only after scan preflight has
        established that every selected check is implemented. SQL remains a
        fail-closed registry placeholder until REST-3C.
        """
        if plan.operation_id != operation.operation_id:
            raise ScannerConfigurationError("SQL probe plan references a different operation")
        if not operation.sql_injection_test_approved or not operation.synthetic_test_data_approved:
            raise ScannerConfigurationError("SQL probe operation lacks explicit approval")
        if operation.method != "GET" or not operation.probe_approved or not operation.read_only:
            raise ScannerConfigurationError("SQL probes require an approved read-only GET operation")

        parameter = next(
            (
                item
                for item in operation.parameters
                if item.name == plan.parameter_name
                and item.location is RestParameterLocation.QUERY
            ),
            None,
        )
        if (
            parameter is None
            or not parameter.sql_injection_test_approved
            or parameter.sensitive
            or not isinstance(parameter.safe_baseline_value, str)
        ):
            raise ScannerConfigurationError("SQL probe parameter is not explicitly approved")

        baseline_signature = _bounded_response_signature(baseline_response)
        if baseline_signature is None:
            return None

        url = f"{str(self.target.base_url).rstrip('/')}/{_render_path_template(operation)}"
        true_response: httpx.Response | None = None
        false_response: httpx.Response | None = None
        for variant in plan.variants:
            params = _comparison_query_params(operation, parameter, variant)
            response = await self.request(
                "GET",
                url,
                params=params or None,
                max_response_bytes=MAX_SQL_INJECTION_RESPONSE_BODY_BYTES,
            )
            if variant is SqlInjectionProbeVariant.TRUE_CONDITION:
                true_response = response
            else:
                false_response = response

        # A fixed plan is validated as an ordered pair. Keep a defensive check
        # so a future model change cannot create partial comparison evidence.
        if true_response is None or false_response is None:
            raise ScannerConfigurationError("SQL comparison plan did not complete both requests")
        true_signature = _bounded_response_signature(true_response)
        false_signature = _bounded_response_signature(false_response)
        if true_signature is None or false_signature is None:
            return None

        comparison = SqlInjectionComparisonEvidence(
            baseline_status=baseline_signature[0],
            true_condition_status=true_signature[0],
            false_condition_status=false_signature[0],
            true_condition_matches_baseline=true_signature == baseline_signature,
            false_condition_differs_from_baseline=false_signature != baseline_signature,
            content_type_consistent=(
                baseline_signature[1] == true_signature[1] == false_signature[1]
            ),
        )
        return _trust_completed_bounded_result(
            SqlInjectionProbeResult(
                operation_id=operation.operation_id,
                parameter_name=parameter.name,
                comparison=comparison,
            ),
            operation,
        )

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
        if (
            normalized.check_id is RestCheckId.SQL_INJECTION
            and not _is_trusted_sql_observation(observation, operation)
        ):
            raise FindingValidationError(
                "SQL injection observation was not produced by the trusted classifier"
            )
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

        if normalized.check_id is RestCheckId.SQL_INJECTION:
            sql_parameter = next(
                (
                    parameter
                    for parameter in operation.parameters
                    if parameter.name == normalized.parameter_name
                    and parameter.location is RestParameterLocation.QUERY
                ),
                None,
            )
            if (
                operation.method != "GET"
                or not operation.sql_injection_test_approved
                or not operation.synthetic_test_data_approved
                or not operation.probe_approved
                or not operation.read_only
                or sql_parameter is None
                or not sql_parameter.sql_injection_test_approved
                or sql_parameter.sensitive
                or not isinstance(sql_parameter.safe_baseline_value, str)
                or normalized.confidence.value not in {"low", "medium"}
            ):
                raise FindingValidationError(
                    "SQL injection observation does not match approved operation metadata"
                )

        finding_evidence = normalized.evidence.model_dump(mode="json")
        if normalized.check_id is RestCheckId.SQL_INJECTION:
            # The classifier only emits an approved, nonsensitive query
            # parameter name; preserve it as useful, nonsecret Finding context.
            finding_evidence["parameter_name"] = normalized.parameter_name
        # Keep existing REST-1 / REST-2 evidence payloads unchanged until a
        # SQL comparison is actually present.
        if normalized.evidence.sql_injection_comparison is None:
            finding_evidence.pop("sql_injection_comparison", None)

        try:
            return Finding(
                assessment_id=self.assessment_id,
                title=normalized.title,
                description=normalized.description,
                vulnerability_type=normalized.vulnerability_type,
                protocol=Protocol.REST,
                endpoint=f"/{operation.path_template}",
                http_method=operation.method,
                evidence=finding_evidence,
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


def _discard_sensitive_response(response: httpx.Response) -> None:
    """Detach bounded response data before a cleanup error can escape."""
    request = getattr(response, "_request", None)
    if isinstance(request, httpx.Request):
        request.headers.pop("authorization", None)
        request.extensions.clear()
    try:
        response._content = b""
        response.headers.clear()
        response.extensions.clear()
        response._request = None
        response._stream = httpx.ByteStream(b"")
    except Exception:
        # The response reference is still dropped by the caller; this helper
        # does not promise physical memory erasure in Python.
        pass


def _render_path_template(operation: RestOperation) -> str:
    """Render placeholders with their validated benign path baselines."""
    path_values = {
        parameter.name: str(parameter.safe_baseline_value)
        for parameter in operation.parameters
        if parameter.location is RestParameterLocation.PATH
    }
    return operation.path_template.format_map(path_values)


def _canonical_origin(url: object) -> tuple[str, str, int]:
    """Return the credential provider's exact origin comparison tuple."""
    scheme = str(getattr(url, "scheme")).lower()
    host = str(getattr(url, "host")).lower().rstrip(".")
    port = getattr(url, "port") or (443 if scheme == "https" else 80)
    return scheme, host, port


def _create_sql_probe_plans(
    inventory: RestOperationInventory,
) -> tuple[SqlInjectionProbePlan, ...]:
    """Centrally plan only explicitly approved parameters within the cap."""
    plans: list[SqlInjectionProbePlan] = []
    for operation in inventory.operations:
        approved_parameters = tuple(
            parameter for parameter in operation.parameters
            if parameter.sql_injection_test_approved
        )
        if approved_parameters and not operation.sql_injection_test_approved:
            raise ScannerConfigurationError(
                "SQL-approved parameters require operation-level SQL approval"
            )
        if operation.sql_injection_test_approved:
            if (
                operation.method != "GET"
                or not operation.probe_approved
                or not operation.read_only
                or not operation.synthetic_test_data_approved
                or not approved_parameters
            ):
                raise ScannerConfigurationError(
                    "SQL probe operations require GET, read-only, synthetic-data approval"
                )
            for parameter in approved_parameters:
                if (
                    parameter.location is not RestParameterLocation.QUERY
                    or parameter.sensitive
                    or not isinstance(parameter.safe_baseline_value, str)
                ):
                    raise ScannerConfigurationError(
                        "SQL probes require approved nonsensitive string query parameters"
                    )
                plans.append(
                    SqlInjectionProbePlan(
                        operation_id=operation.operation_id,
                        parameter_name=parameter.name,
                    )
                )
    if len(plans) > MAX_SQL_INJECTION_PARAMETERS_PER_ASSESSMENT:
        raise ScannerConfigurationError(
            "SQL injection approved parameters exceed the assessment maximum of five"
        )
    return tuple(plans)


def _baseline_query_params(operation: RestOperation) -> dict[str, object]:
    """Build a new mapping matching the ordinary inventory baseline request."""
    return {
        parameter.name: parameter.safe_baseline_value
        for parameter in operation.parameters
        if parameter.location is RestParameterLocation.QUERY
        and parameter.safe_baseline_value is not None
    }


def _comparison_query_params(
    operation: RestOperation,
    tested_parameter: RestParameter,
    variant: SqlInjectionProbeVariant,
) -> dict[str, object]:
    """Copy all query baselines and change only the approved parameter."""
    suffix = (
        _TRUE_CONDITION_SUFFIX
        if variant is SqlInjectionProbeVariant.TRUE_CONDITION
        else _FALSE_CONDITION_SUFFIX
    )
    params: dict[str, object] = {}
    for parameter in operation.parameters:
        if parameter.location is not RestParameterLocation.QUERY:
            continue
        value = parameter.safe_baseline_value
        if value is None:
            continue
        params[parameter.name] = (
            f"{value}{suffix}" if parameter.name == tested_parameter.name else value
        )
    return params


def _bounded_response_signature(response: httpx.Response) -> tuple[int, str, str] | None:
    """Create a transient signature only for small, successful textual replies."""
    if response.extensions.get(RESPONSE_BODY_COMPLETE_EXTENSION) is False:
        return None
    if not 200 <= response.status_code < 300:
        return None
    body = response.content
    if not body or len(body) > MAX_SQL_INJECTION_RESPONSE_BODY_BYTES:
        return None
    content_types = response.headers.get_list("content-type")
    if len(content_types) != 1:
        return None
    content_type = _parse_supported_content_type(content_types[0])
    if content_type is None:
        return None
    # Digest remains a short-lived in-memory comparison value. It is never
    # included in a response observation, log, exception, or Finding.
    return response.status_code, content_type, sha256(body).hexdigest()


def _parse_supported_content_type(value: str) -> str | None:
    """Parse a single strict ASCII Content-Type value and return its identity.

    The parser accepts RFC token syntax, optional SP/HTAB, and well-formed
    token or quoted-string parameters. Duplicate parameters and unsupported
    or malformed values are inconclusive. Parameter names are case-folded;
    charset values are case-insensitive. The returned canonical value is used
    only for in-memory compatibility checks and is never added to evidence.
    """
    if not isinstance(value, str) or any(
        ord(character) > 0xFF
        or ord(character) == 0x7F
        or (ord(character) < 0x20 and character != "\t")
        for character in value
    ):
        return None

    def is_token_character(character: str) -> bool:
        return character.isascii() and (
            character.isalnum() or character in "!#$%&'*+-.^_`|~"
        )

    length = len(value)
    index = 0

    def skip_ows(position: int) -> int:
        while position < length and value[position] in " \t":
            position += 1
        return position

    def read_token(position: int) -> tuple[str, int]:
        start = position
        while position < length and is_token_character(value[position]):
            position += 1
        return value[start:position], position

    index = skip_ows(index)
    media_type, index = read_token(index)
    if not media_type or index >= length or value[index] != "/":
        return None
    index += 1
    subtype, index = read_token(index)
    if not subtype:
        return None

    normalized_type = media_type.lower()
    normalized_subtype = subtype.lower()
    if "*" in normalized_type or "*" in normalized_subtype:
        return None
    if not (
        (normalized_type == "application" and normalized_subtype == "json")
        or (
            normalized_type == "application"
            and normalized_subtype.endswith("+json")
            and len(normalized_subtype) > len("+json")
        )
        or normalized_type == "text"
    ):
        return None

    parameters: dict[str, str] = {}
    while True:
        index = skip_ows(index)
        if index == length:
            break
        if value[index] != ";":
            return None
        index = skip_ows(index + 1)
        name, index = read_token(index)
        if not name:
            return None
        normalized_name = name.lower()
        if normalized_name in parameters:
            return None
        index = skip_ows(index)
        if index >= length or value[index] != "=":
            return None
        index = skip_ows(index + 1)
        if index >= length:
            return None

        if value[index] == '"':
            index += 1
            parsed_value: list[str] = []
            closed = False
            while index < length:
                character = value[index]
                codepoint = ord(character)
                if character == '"':
                    index += 1
                    closed = True
                    break
                if character == "\\":
                    index += 1
                    if index >= length:
                        return None
                    escaped = value[index]
                    escaped_codepoint = ord(escaped)
                    if not (
                        escaped == "\t"
                        or 0x20 <= escaped_codepoint <= 0x7E
                        or 0x80 <= escaped_codepoint <= 0xFF
                    ):
                        return None
                    parsed_value.append(escaped)
                    index += 1
                    continue
                if not (
                    character == "\t"
                    or codepoint == 0x20
                    or codepoint == 0x21
                    or 0x23 <= codepoint <= 0x5B
                    or 0x5D <= codepoint <= 0x7E
                    or 0x80 <= codepoint <= 0xFF
                ):
                    return None
                parsed_value.append(character)
                index += 1
            if not closed:
                return None
            parameter_value = "".join(parsed_value)
        else:
            parameter_value, index = read_token(index)
            if not parameter_value:
                return None

        if normalized_name == "charset":
            parameter_value = parameter_value.lower()
        parameters[normalized_name] = parameter_value

    # Include normalized parameters in compatibility comparisons. Sorting
    # makes parameter order immaterial while retaining differing values.
    return f"{normalized_type}/{normalized_subtype};{tuple(sorted(parameters.items()))!r}"
