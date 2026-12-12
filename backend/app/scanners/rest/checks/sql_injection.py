"""Pure, conservative classifier for completed SQL boolean comparisons.

This module performs no I/O. The REST-3B executor creates a
``SqlInjectionProbeResult`` only after a complete, bounded baseline and both
comparison responses have been received and summarized. This classifier
applies the positive differential rules to that minimized result.
"""

from __future__ import annotations

import weakref

from pydantic import ValidationError

from app.domain.finding import Confidence
from app.scanners.rest.models import (
    RestCheckId,
    RestEvidence,
    RestObservation,
    RestOperation,
    RestParameterLocation,
    SqlInjectionProbeResult,
)


_SQL_INJECTION_SIGNAL_CODE = "sql_boolean_differential"
_TRUSTED_RESULTS: dict[
    int,
    tuple[
        weakref.ReferenceType[SqlInjectionProbeResult],
        int,
        weakref.ReferenceType[RestOperation],
    ],
] = {}
_TRUSTED_OBSERVATIONS: dict[
    int,
    tuple[
        weakref.ReferenceType[RestObservation],
        int,
        weakref.ReferenceType[RestOperation],
    ],
] = {}


def _register_identity(
    value: SqlInjectionProbeResult | RestObservation,
    operation: RestOperation,
    registry: dict[int, tuple[weakref.ReferenceType, int, weakref.ReferenceType]],
) -> None:
    """Bind a trusted object to the exact operation instance for one scanner run."""
    identity = id(value)
    operation_identity = id(operation)

    def discard(reference: weakref.ReferenceType) -> None:
        current = registry.get(identity)
        if current is not None and current[0] is reference:
            registry.pop(identity, None)

    value_reference = weakref.ref(value, discard)
    registry[identity] = (
        value_reference,
        operation_identity,
        weakref.ref(operation),
    )


def _has_registered_identity(
    value: object,
    operation: RestOperation,
    registry: dict[int, tuple[weakref.ReferenceType, int, weakref.ReferenceType]],
) -> bool:
    registered = registry.get(id(value))
    return (
        registered is not None
        and registered[0]() is value
        and registered[1] == id(operation)
        and registered[2]() is operation
    )


def _trust_completed_bounded_result(
    result: SqlInjectionProbeResult,
    operation: RestOperation,
) -> SqlInjectionProbeResult:
    """Mark a result only after REST-3B completed all bounded response checks.

    This is an internal handoff used by RestScanner. Serialized copies,
    ``model_copy`` results, and caller-constructed models do not retain trust.
    """
    if not isinstance(result, SqlInjectionProbeResult):
        raise TypeError("completed SQL comparison must be a validated result")
    if result.operation_id != operation.operation_id:
        raise ValueError("completed SQL comparison must match its producing operation")
    _register_identity(result, operation, _TRUSTED_RESULTS)
    return result


def _is_trusted_completed_bounded_result(
    value: object,
    operation: RestOperation,
) -> bool:
    """Return whether this exact object came from the REST-3B result producer."""
    return _has_registered_identity(value, operation, _TRUSTED_RESULTS)


def _is_trusted_sql_observation(value: object, operation: RestOperation) -> bool:
    """Return whether this exact observation was emitted by this classifier."""
    return _has_registered_identity(value, operation, _TRUSTED_OBSERVATIONS)


def classify_sql_injection(
    operation: RestOperation,
    result: SqlInjectionProbeResult,
) -> RestObservation | None:
    """Return a potential-SQL-injection observation for a supported differential.

    ``result`` is the sanitized REST-3B execution summary. Incomplete,
    oversized, unsuccessful, inconsistent, or malformed response sets are
    omitted by that execution path and therefore cannot produce a result here.
    This function additionally verifies the operation approval, status class,
    and all required comparison outcomes before producing an observation.
    """
    if not isinstance(operation, RestOperation) or not isinstance(
        result, SqlInjectionProbeResult
    ):
        return None
    if not _is_trusted_completed_bounded_result(result, operation):
        return None

    producing_operation = operation
    try:
        # Revalidate models in case a caller bypassed Pydantic or mutated
        # nested model data after construction.
        operation = RestOperation.model_validate(
            operation.model_dump(mode="python", warnings=False)
        )
        result = SqlInjectionProbeResult.model_validate(
            result.model_dump(mode="python", warnings=False)
        )
    except (ValidationError, TypeError, ValueError):
        return None

    if (
        result.operation_id != operation.operation_id
        or not operation.sql_injection_test_approved
        or not operation.synthetic_test_data_approved
        or not operation.probe_approved
        or not operation.read_only
        or operation.method != "GET"
    ):
        return None

    parameter = next(
        (item for item in operation.parameters if item.name == result.parameter_name),
        None,
    )
    if (
        parameter is None
        or parameter.location is not RestParameterLocation.QUERY
        or not parameter.sql_injection_test_approved
        or parameter.sensitive
        or not isinstance(parameter.safe_baseline_value, str)
    ):
        return None

    comparison = result.comparison
    statuses = (
        comparison.baseline_status,
        comparison.true_condition_status,
        comparison.false_condition_status,
    )
    if (
        any(not 200 <= status < 300 for status in statuses)
        or len({status // 100 for status in statuses}) != 1
        or not comparison.true_condition_matches_baseline
        or not comparison.false_condition_differs_from_baseline
        or not comparison.content_type_consistent
    ):
        return None

    observation = RestObservation(
        check_id=RestCheckId.SQL_INJECTION,
        operation_id=operation.operation_id,
        parameter_name=parameter.name,
        title="Potential SQL injection indicated by a boolean-condition differential",
        description=(
            "A completed, bounded comparison produced a response signature where the true-condition "
            "input matched the baseline and the false-condition input differed. This indicates "
            "potential SQL injection; it is not confirmation and requires authorized manual review."
        ),
        vulnerability_type="sql_injection",
        evidence=RestEvidence(
            signal_codes=(_SQL_INJECTION_SIGNAL_CODE,),
            sql_injection_comparison=comparison,
        ),
        confidence=Confidence.MEDIUM,
        remediation=(
            "Review the named query parameter's data-access path and use parameterized queries "
            "or prepared statements. Validate the correction with authorized tests against "
            "synthetic data."
        ),
    )
    _register_identity(observation, producing_operation, _TRUSTED_OBSERVATIONS)
    return observation


__all__ = ["classify_sql_injection"]
