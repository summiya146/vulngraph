"""Pure REST-3C SQL differential classifier tests; no network is used."""

import pytest

from app.domain.finding import Confidence
from app.scanners.rest.checks.sql_injection import (
    _trust_completed_bounded_result,
    classify_sql_injection,
)
from app.scanners.rest.models import (
    RestOperation,
    RestParameter,
    RestParameterLocation,
    SqlInjectionComparisonEvidence,
    SqlInjectionProbeResult,
)


def make_operation(**operation_overrides: object) -> RestOperation:
    parameter_values: dict[str, object] = {
        "name": "query",
        "location": RestParameterLocation.QUERY,
        "safe_baseline_value": "synthetic-search",
        "sql_injection_test_approved": True,
    }
    parameter_overrides = operation_overrides.pop("parameter_overrides", {})
    parameter_values.update(parameter_overrides)  # type: ignore[arg-type]
    parameter = RestParameter.model_validate(parameter_values)
    values: dict[str, object] = {
        "operation_id": "search_items",
        "path_template": "items/search",
        "method": "GET",
        "parameters": (parameter,),
        "probe_approved": True,
        "read_only": True,
        "sql_injection_test_approved": True,
        "synthetic_test_data_approved": True,
    }
    values.update(operation_overrides)
    return RestOperation.model_validate(values)


def make_result(**comparison_overrides: object) -> SqlInjectionProbeResult:
    comparison_values: dict[str, object] = {
        "baseline_status": 200,
        "true_condition_status": 200,
        "false_condition_status": 200,
        "true_condition_matches_baseline": True,
        "false_condition_differs_from_baseline": True,
        "content_type_consistent": True,
    }
    comparison_values.update(comparison_overrides)
    return SqlInjectionProbeResult(
        operation_id="search_items",
        parameter_name="query",
        comparison=SqlInjectionComparisonEvidence.model_validate(comparison_values),
    )


def test_positive_differential_emits_medium_confidence_sanitized_observation() -> None:
    operation = make_operation()
    result = _trust_completed_bounded_result(make_result(), operation)
    observation = classify_sql_injection(operation, result)

    assert observation is not None
    assert observation.confidence is Confidence.MEDIUM
    assert observation.parameter_name == "query"
    assert observation.title == (
        "Potential SQL injection indicated by a boolean-condition differential"
    )
    assert observation.evidence.signal_codes == ("sql_boolean_differential",)
    serialized = str(observation.model_dump(mode="json"))
    for forbidden in (
        "synthetic-search",
        "payload",
        "response_body",
        "body_digest",
        "credential",
        "secret",
    ):
        assert forbidden not in serialized


@pytest.mark.parametrize(
    "result",
    [
        None,  # REST-3B emits no result for missing, incomplete, or oversized responses.
        make_result(false_condition_differs_from_baseline=False),
        make_result(true_condition_matches_baseline=False),
        make_result(content_type_consistent=False),
        make_result(
            baseline_status=200,
            true_condition_status=201,
            true_condition_matches_baseline=False,
        ),
        make_result(baseline_status=200, false_condition_status=201,
                    false_condition_differs_from_baseline=False),
        make_result(baseline_status=500, true_condition_status=500, false_condition_status=500),
        make_result(baseline_status=200, true_condition_status=200, false_condition_status=500),
    ],
)
def test_incomplete_or_non_differential_results_emit_nothing(result: object) -> None:
    operation = make_operation()
    trusted_result = (
        _trust_completed_bounded_result(result, operation)
        if isinstance(result, SqlInjectionProbeResult)
        else result
    )
    observation = classify_sql_injection(operation, trusted_result)  # type: ignore[arg-type]
    assert observation is None


@pytest.mark.parametrize(
    "operation",
    [
        make_operation(
            sql_injection_test_approved=False,
            parameter_overrides={"sql_injection_test_approved": False},
        ),
        make_operation(
            sql_injection_test_approved=False,
            synthetic_test_data_approved=False,
            parameter_overrides={"sql_injection_test_approved": False},
        ),
        make_operation(
            read_only=False,
            probe_approved=False,
            sql_injection_test_approved=False,
            parameter_overrides={"sql_injection_test_approved": False},
        ),
        make_operation(
            method="POST",
            sql_injection_test_approved=False,
            parameter_overrides={"sql_injection_test_approved": False},
        ),
        make_operation(
            sql_injection_test_approved=False,
            parameter_overrides={"sql_injection_test_approved": False},
        ),
        make_operation(
            sql_injection_test_approved=False,
            parameter_overrides={"sensitive": True, "sql_injection_test_approved": False},
        ),
    ],
)
def test_unapproved_operation_or_parameter_emits_nothing(operation: RestOperation) -> None:
    assert classify_sql_injection(operation, make_result()) is None


def test_result_for_another_operation_emits_nothing() -> None:
    operation = make_operation()
    result = _trust_completed_bounded_result(make_result(), operation)
    other_operation = make_operation(operation_id="other_operation")
    assert classify_sql_injection(other_operation, result) is None


def test_trusted_result_cannot_be_replayed_for_another_scanner_operation_instance() -> None:
    producing_operation = make_operation()
    result = _trust_completed_bounded_result(make_result(), producing_operation)
    replay_operation = make_operation()  # Same ID and values, different scanner-owned instance.
    assert classify_sql_injection(replay_operation, result) is None


def test_arbitrary_valid_comparison_result_is_untrusted_and_emits_nothing() -> None:
    # A valid Pydantic object is not evidence that REST-3B actually completed
    # the bounded baseline/true/false request sequence.
    assert classify_sql_injection(make_operation(), make_result()) is None


def test_result_with_malformed_bypassed_validation_emits_nothing() -> None:
    malformed = SqlInjectionProbeResult.model_construct(
        operation_id="search_items",
        parameter_name="query",
        comparison=SqlInjectionComparisonEvidence.model_construct(
            baseline_status="not-a-status",
            true_condition_status=200,
            false_condition_status=200,
            true_condition_matches_baseline=True,
            false_condition_differs_from_baseline=True,
            content_type_consistent=True,
            unexpected="not validated",
        ),
    )
    operation = make_operation()
    _trust_completed_bounded_result(malformed, operation)
    assert classify_sql_injection(operation, malformed) is None
