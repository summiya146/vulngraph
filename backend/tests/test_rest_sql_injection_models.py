"""REST-3A SQL injection inventory and sanitized evidence contracts."""

from uuid import UUID

import pytest
from pydantic import ValidationError

from app.core.request_limits import AssessmentRequestLimiter
from app.scanners.exceptions import ScannerConfigurationError
from app.scanners.rest.checks import REST_CHECK_REGISTRY
from app.scanners.rest.models import (
    MAX_SQL_INJECTION_PARAMETERS_PER_ASSESSMENT,
    RestCheckId,
    RestEvidence,
    RestObservation,
    RestOperation,
    RestOperationInventory,
    RestParameter,
    RestParameterLocation,
    SqlInjectionComparisonEvidence,
    SqlInjectionProbePlan,
    SqlInjectionProbeVariant,
)
from app.domain.finding import Confidence
from app.scanners.rest.scanner import RestScanner
from app.schemas.scan import ScanOptions, ScanScope, ScanTarget


ASSESSMENT_ID = UUID("53b0b1b7-a880-45ca-ae20-50e54788fbea")


def make_parameter(**overrides: object) -> RestParameter:
    values: dict[str, object] = {
        "name": "search",
        "location": RestParameterLocation.QUERY,
        "safe_baseline_value": "synthetic-item",
    }
    values.update(overrides)
    return RestParameter.model_validate(values)


def make_operation(
    *,
    parameters: tuple[RestParameter, ...] | None = None,
    **overrides: object,
) -> RestOperation:
    values: dict[str, object] = {
        "operation_id": "search_items",
        "path_template": "items/search",
        "method": "GET",
        "parameters": parameters if parameters is not None else (make_parameter(),),
        "probe_approved": True,
        "read_only": True,
        "sql_injection_test_approved": True,
        "synthetic_test_data_approved": True,
    }
    values.update(overrides)
    return RestOperation.model_validate(values)


def make_sql_parameter(name: str) -> RestParameter:
    return make_parameter(name=name, sql_injection_test_approved=True)


class UnusedLimiter(AssessmentRequestLimiter):
    def request_permit(self):  # pragma: no cover - scanner rejects before use.
        raise AssertionError("construction must not acquire a request permit")


def test_all_sql_injection_opt_ins_default_to_disabled() -> None:
    parameter = RestParameter(
        name="search",
        location=RestParameterLocation.QUERY,
        safe_baseline_value="synthetic-item",
    )
    operation = RestOperation(
        operation_id="search_items",
        path_template="items/search",
        method="GET",
        parameters=(parameter,),
        probe_approved=True,
        read_only=True,
    )

    assert parameter.sql_injection_test_approved is False
    assert operation.sql_injection_test_approved is False
    assert operation.synthetic_test_data_approved is False


def test_explicit_get_operation_and_query_parameter_approval_is_valid() -> None:
    operation = make_operation(parameters=(make_sql_parameter("search"),))

    assert operation.sql_injection_test_approved is True
    assert operation.synthetic_test_data_approved is True
    assert operation.parameters[0].sql_injection_test_approved is True


@pytest.mark.parametrize(
    "parameter_overrides",
    [
        {"sensitive": True, "sql_injection_test_approved": True},
        {"safe_baseline_value": 42, "sql_injection_test_approved": True},
        {
            "location": RestParameterLocation.PATH,
            "sql_injection_test_approved": True,
        },
        {
            "location": RestParameterLocation.JSON,
            "sql_injection_test_approved": True,
        },
    ],
)
def test_sql_approved_parameter_rejects_sensitive_non_string_or_unsupported_values(
    parameter_overrides: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        make_parameter(**parameter_overrides)


@pytest.mark.parametrize(
    "operation_overrides",
    [
        {"method": "HEAD"},
        {"method": "POST"},
        {"probe_approved": False},
        {"read_only": False},
        {"synthetic_test_data_approved": False},
        {"sql_injection_test_approved": False},
        {"parameters": (make_parameter(),)},
    ],
)
def test_operation_sql_approval_requires_get_read_only_synthetic_approved_parameter(
    operation_overrides: dict[str, object],
) -> None:
    values = dict(operation_overrides)
    parameters = values.pop("parameters", (make_sql_parameter("search"),))
    with pytest.raises(ValidationError):
        make_operation(parameters=parameters, **values)


def test_parameter_sql_approval_requires_operation_sql_approval() -> None:
    with pytest.raises(ValidationError, match="operation-level SQL approval"):
        make_operation(
            parameters=(make_sql_parameter("search"),),
            sql_injection_test_approved=False,
        )


def test_probe_plan_has_only_fixed_variants_and_no_payload_field() -> None:
    plan = SqlInjectionProbePlan(operation_id="search_items", parameter_name="search")

    assert plan.variants == (
        SqlInjectionProbeVariant.TRUE_CONDITION,
        SqlInjectionProbeVariant.FALSE_CONDITION,
    )
    with pytest.raises(ValidationError):
        SqlInjectionProbePlan.model_validate(
            {
                "operation_id": "search_items",
                "parameter_name": "search",
                "payload": "unsafe text",
            }
        )
    with pytest.raises(ValidationError, match="fixed true/false"):
        SqlInjectionProbePlan(
            operation_id="search_items",
            parameter_name="search",
            variants=(SqlInjectionProbeVariant.FALSE_CONDITION,),
        )


def test_comparison_evidence_has_only_sanitized_typed_fields() -> None:
    summary = SqlInjectionComparisonEvidence(
        baseline_status=200,
        true_condition_status=200,
        false_condition_status=200,
        true_condition_matches_baseline=True,
        false_condition_differs_from_baseline=True,
        content_type_consistent=True,
    )
    evidence = RestEvidence(
        signal_codes=("sql_boolean_differential",),
        sql_injection_comparison=summary,
    )

    assert evidence.sql_injection_comparison == summary
    for forbidden in ("baseline_value", "payload", "response_body", "body_digest", "credential"):
        with pytest.raises(ValidationError):
            SqlInjectionComparisonEvidence.model_validate(
                {
                    **summary.model_dump(),
                    forbidden: "must not be retained",
                }
            )


def test_sql_observation_requires_positive_sanitized_comparison_and_fixed_signal() -> None:
    valid = {
        "check_id": RestCheckId.SQL_INJECTION,
        "operation_id": "search_items",
        "parameter_name": "search",
        "title": "Potential SQL injection differential",
        "description": "A controlled comparison showed a consistent differential.",
        "vulnerability_type": "sql_injection",
        "evidence": {
            "signal_codes": ("sql_boolean_differential",),
            "sql_injection_comparison": {
                "baseline_status": 200,
                "true_condition_status": 200,
                "false_condition_status": 200,
                "true_condition_matches_baseline": True,
                "false_condition_differs_from_baseline": True,
                "content_type_consistent": True,
            },
        },
        "confidence": Confidence.MEDIUM,
        "remediation": "Use parameterized database queries.",
    }
    assert RestObservation.model_validate(valid).check_id is RestCheckId.SQL_INJECTION

    changed = {
        **valid,
        "evidence": {
            **valid["evidence"],
            "sql_injection_comparison": {
                **valid["evidence"]["sql_injection_comparison"],
                "false_condition_differs_from_baseline": False,
            },
        },
    }
    with pytest.raises(ValidationError, match="positive differential"):
        RestObservation.model_validate(changed)

    leaked = {
        **valid,
        "evidence": {
            **valid["evidence"],
            "baseline_value": "private baseline",
        },
    }
    with pytest.raises(ValidationError):
        RestObservation.model_validate(leaked)


def test_inventory_enforces_five_parameter_assessment_ceiling() -> None:
    parameters = tuple(make_sql_parameter(f"q{index}") for index in range(6))
    operation = make_operation(parameters=parameters)

    assert MAX_SQL_INJECTION_PARAMETERS_PER_ASSESSMENT == 5
    with pytest.raises(ValidationError, match="assessment maximum of five"):
        RestOperationInventory(operations=(operation,))


def test_rest_scanner_centrally_rechecks_parameter_ceiling_before_network_activity() -> None:
    parameters = tuple(make_sql_parameter(f"q{index}") for index in range(6))
    operation = make_operation(parameters=parameters)
    # Simulate an inventory built while bypassing Pydantic validation. The
    # scanner boundary must still enforce the assessment cap independently.
    inventory = RestOperationInventory.model_construct(operations=(operation,))
    scope = ScanScope(
        allowed_origins=("https://api.example.test",),
        allowed_path_patterns=("/api/**",),
        allowed_http_methods=("GET",),
    )

    with pytest.raises(ScannerConfigurationError, match="assessment maximum of five"):
        RestScanner(
            target=ScanTarget(base_url="https://api.example.test/api"),
            scope=scope,
            options=ScanOptions(enabled_check_ids=("rest.rate_limit",)),
            limiter=UnusedLimiter(),
            assessment_id=ASSESSMENT_ID,
            operation_inventory=inventory,
        )


def test_sql_injection_check_is_registered_and_jwt_bola_remain_fail_closed() -> None:
    sql_check = REST_CHECK_REGISTRY["rest.sql_injection"]
    assert sql_check.implemented is True
    assert REST_CHECK_REGISTRY[RestCheckId.JWT.value].implemented is False
    assert REST_CHECK_REGISTRY[RestCheckId.BOLA.value].implemented is False
