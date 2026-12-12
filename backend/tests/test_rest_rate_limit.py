"""Tests for the passive rate-limit policy and sanitized observation models."""

import pytest
import httpx
from pydantic import ValidationError

from app.scanners.rest.models import (
    ExpectedRateLimitPolicy,
    RateLimitHeaderName,
    RateLimitHeaderObservation,
    RateLimitHeaderState,
    RestOperation,
    RestOperationInventory,
    RestParameter,
    RestParameterLocation,
    RestResponseObservation,
)
from app.schemas.scan import ScanOptions, ScanTarget
from app.scanners.rest.checks import RateLimitCheck
from app.scanners.rest.checks.rate_limit import classify_rate_limit
from app.scanners.rest.observations import _capture_one_header, capture_response_observation


def make_operation(**overrides: object) -> RestOperation:
    values: dict[str, object] = {
        "operation_id": "get_user",
        "path_template": "users/{user_id}",
        "method": "GET",
        "parameters": (
            RestParameter(
                name="user_id",
                location=RestParameterLocation.PATH,
                safe_baseline_value="safe-id",
            ),
        ),
        "probe_approved": True,
        "read_only": True,
    }
    values.update(overrides)
    return RestOperation.model_validate(values)


def test_expected_rate_limit_policy_is_optional_and_has_no_default() -> None:
    assert make_operation().expected_rate_limit is None
    assert ExpectedRateLimitPolicy(max_requests=20, window_seconds=60).max_requests == 20


@pytest.mark.parametrize(
    "policy",
    [
        {"max_requests": 0, "window_seconds": 60},
        {"max_requests": 20, "window_seconds": 0},
        {"max_requests": True, "window_seconds": 60},
        {"max_requests": 20, "window_seconds": False},
        {"max_requests": 20},
    ],
)
def test_expected_rate_limit_policy_rejects_invalid_values(policy: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ExpectedRateLimitPolicy.model_validate(policy)


def test_operation_can_carry_explicit_expected_rate_policy() -> None:
    operation = make_operation(
        expected_rate_limit={"max_requests": 10, "window_seconds": 30}
    )
    assert operation.expected_rate_limit == ExpectedRateLimitPolicy(
        max_requests=10,
        window_seconds=30,
    )


def test_response_observation_contains_only_sanitized_header_metadata() -> None:
    observation = RestResponseObservation(
        operation_id="get_user",
        status_code=200,
        rate_limit_headers=(
            RateLimitHeaderObservation(
                name=RateLimitHeaderName.RATE_LIMIT_LIMIT,
                state=RateLimitHeaderState.VALID,
                numeric_value=25,
                window_seconds=60,
            ),
            RateLimitHeaderObservation(
                name=RateLimitHeaderName.RETRY_AFTER,
                state=RateLimitHeaderState.PRESENT,
            ),
        ),
    )

    assert observation.rate_limit_headers[0].numeric_value == 25
    assert "raw_headers" not in RestResponseObservation.model_fields
    assert "body" not in RestResponseObservation.model_fields
    with pytest.raises(ValidationError):
        RateLimitHeaderObservation.model_validate(
            {
                "name": "retry-after",
                "state": "present",
                "numeric_value": 123,
            }
        )


def test_response_observation_rejects_duplicate_normalized_header_entries() -> None:
    header = RateLimitHeaderObservation(
        name=RateLimitHeaderName.RATE_LIMIT_LIMIT,
        state=RateLimitHeaderState.PRESENT,
    )
    with pytest.raises(ValidationError, match="one sanitized sample"):
        RestResponseObservation(
            operation_id="get_user",
            status_code=429,
            rate_limit_headers=(header, header),
        )


def make_response(
    headers: list[tuple[str, str | bytes]], status: int = 200
) -> httpx.Response:
    return httpx.Response(status, headers=headers, content=b"private response body")


def test_classifier_requires_explicit_matching_window_and_contradictory_limit() -> None:
    operation = make_operation(
        expected_rate_limit={"max_requests": 10, "window_seconds": 60}
    )
    response = capture_response_observation(
        operation.operation_id,
        make_response([("RateLimit-Limit", "20;w=60")]),
    )

    finding = classify_rate_limit(operation, response)

    assert finding is not None
    assert finding.evidence.rate_limit_policy_comparison is not None
    assert finding.evidence.rate_limit_policy_comparison.advertised_max_requests == 20
    assert finding.evidence.response_status == 200
    assert finding.confidence.value == "low"
    assert "private response body" not in finding.model_dump_json()
    assert "20;w=60" not in finding.model_dump_json()


@pytest.mark.parametrize(
    "header_value",
    [
        "\r\n20;w=60\r\n",
        "20;\r\nw=60",
        "20\n;w=60",
        "20\x00;w=60",
        "20\x7f;w=60",
        "20\x0b;w=60",
        "20\x0c;w=60",
        b"20\x85;w=60",
        b"\xa020;w=60",
    ],
)
def test_control_characters_and_unicode_whitespace_are_inconclusive(
    header_value: str,
) -> None:
    operation = make_operation(
        expected_rate_limit={"max_requests": 10, "window_seconds": 60}
    )
    response = capture_response_observation(
        operation.operation_id,
        make_response([("RateLimit-Limit", header_value)]),
    )

    assert response.rate_limit_headers[0].state is RateLimitHeaderState.MALFORMED
    assert classify_rate_limit(operation, response) is None


def test_non_latin_unicode_whitespace_is_not_parsed_as_header_whitespace() -> None:
    sample = _capture_one_header(
        RateLimitHeaderName.RATE_LIMIT_LIMIT,
        "20;w=60\u2003",
    )
    assert sample.state is RateLimitHeaderState.MALFORMED


@pytest.mark.parametrize(
    "header_value",
    [
        " 20;w=60 ",
        "\t20;\tw=60\t",
        " \t20 \t; \tw=60\t ",
    ],
)
def test_only_http_optional_whitespace_is_permitted_around_supported_values(
    header_value: str,
) -> None:
    operation = make_operation(
        expected_rate_limit={"max_requests": 10, "window_seconds": 60}
    )
    response = capture_response_observation(
        operation.operation_id,
        make_response([("RateLimit-Limit", header_value)]),
    )

    assert response.rate_limit_headers[0].state is RateLimitHeaderState.VALID
    assert classify_rate_limit(operation, response) is not None


def test_advertised_limit_without_configured_expectation_never_creates_finding() -> None:
    operation = make_operation()
    response = capture_response_observation(
        operation.operation_id,
        make_response([("RateLimit-Limit", "999;w=60")]),
    )

    assert classify_rate_limit(operation, response) is None


@pytest.mark.parametrize(
    "headers,status",
    [
        ([], 200),
        ([("Retry-After", "5")], 429),
        ([("RateLimit-Limit", "10;w=60")], 200),
        ([("RateLimit-Limit", "20")], 200),  # no explicit window
        ([("RateLimit-Limit", "20;w=30")], 200),
        ([("RateLimit-Limit", "20;w=60"), ("RateLimit-Limit", "30;w=60")], 200),
        ([("RateLimit-Limit", "20;w=60"), ("X-RateLimit-Limit", "30;w=60")], 200),
        ([("RateLimit-Limit", "20;w=bad")], 200),
    ],
)
def test_inconclusive_or_noncontradictory_signals_create_no_finding(
    headers: list[tuple[str, str]], status: int
) -> None:
    operation = make_operation(
        expected_rate_limit={"max_requests": 10, "window_seconds": 60}
    )
    response = capture_response_observation(
        operation.operation_id,
        make_response(headers, status),
    )
    assert classify_rate_limit(operation, response) is None


def test_rate_limit_check_is_passive_and_only_emits_classified_observations() -> None:
    operation = make_operation(
        expected_rate_limit={"max_requests": 10, "window_seconds": 60}
    )
    snapshot = capture_response_observation(
        operation.operation_id,
        make_response([("X-RateLimit-Limit", "20;w=60")]),
    )

    async def collect() -> list[object]:
        return [
            item
            async for item in RateLimitCheck().run(
                (snapshot,),
                target=ScanTarget(base_url="https://api.example.test"),
                inventory=RestOperationInventory(operations=(operation,)),
                options=ScanOptions(enabled_check_ids=("rest.rate_limit",)),
            )
        ]

    import asyncio

    results = asyncio.run(collect())
    assert len(results) == 1
    assert results[0].check_id.value == "rest.rate_limit"
