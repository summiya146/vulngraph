"""Focused validation tests for the shared Finding domain contract."""

from datetime import datetime, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.domain.finding import (
    Confidence,
    Finding,
    FindingStatus,
    MitreAttackMapping,
    Protocol,
    Severity,
)


REST_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
GRAPHQL_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N"


def base_finding(**overrides: object) -> dict[str, object]:
    """Return valid common fields, allowing each test to override a value."""
    fields: dict[str, object] = {
        "assessment_id": uuid4(),
        "title": "Broken object authorization",
        "description": "A user can access another user's record.",
        "vulnerability_type": "broken_access_control",
        "severity": Severity.CRITICAL,
        "protocol": Protocol.REST,
        "endpoint": "/api/records/{record_id}",
        "http_method": "get",
        "evidence": {"observation": "Response exposed an out-of-scope record."},
        "remediation": "Enforce object-level authorization for every record lookup.",
        "confidence": Confidence.HIGH,
        "scanner_name": "VulnGraph REST scanner",
        "scanner_version": "0.1.0",
        "check_id": "REST-AUTHZ-001",
        "cvss_version": "3.1",
        "cvss_score": 9.8,
        "cvss_vector": REST_VECTOR,
    }
    fields.update(overrides)
    return fields


def test_valid_rest_finding() -> None:
    finding = Finding.model_validate(base_finding())

    assert finding.protocol is Protocol.REST
    assert finding.http_method == "GET"
    assert finding.cvss_version == "3.1"
    assert finding.cvss_score == 9.8
    assert finding.status is FindingStatus.OPEN
    assert finding.first_seen_at.tzinfo is not None


def test_valid_graphql_finding() -> None:
    finding = Finding.model_validate(
        base_finding(
            protocol=Protocol.GRAPHQL,
            endpoint="/graphql",
            http_method=None,
            graphql_operation_type="query",
            graphql_operation_name="AccountDetails",
            cvss_vector=GRAPHQL_VECTOR,
            cvss_score=4.6,
            cvss_version="3.1",
            severity=Severity.MEDIUM,
        )
    )

    assert finding.protocol is Protocol.GRAPHQL
    assert finding.graphql_operation_name == "AccountDetails"
    assert finding.http_method is None


@pytest.mark.parametrize(
    ("score", "vector", "severity"),
    [
        (0.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", None),
        (2.5, "CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", Severity.LOW),
        (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", Severity.MEDIUM),
        (8.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N", Severity.HIGH),
        (9.8, REST_VECTOR, Severity.CRITICAL),
    ],
)
def test_severity_is_derived_from_cvss_score(
    score: float, vector: str, severity: Severity | None
) -> None:
    fields = base_finding(cvss_score=score, cvss_vector=vector)
    fields.pop("severity")

    finding = Finding.model_validate(fields)

    assert finding.severity is severity


def test_rejects_contradictory_supplied_severity() -> None:
    with pytest.raises(ValidationError, match="severity must match"):
        Finding.model_validate(base_finding(severity=Severity.LOW))


def test_cvss_absence_does_not_invent_severity() -> None:
    fields = base_finding(cvss_version=None, cvss_score=None, cvss_vector=None)
    fields.pop("severity")

    finding = Finding.model_validate(fields)

    assert finding.severity is None


def test_derived_severity_cannot_be_mutated_independently() -> None:
    finding = Finding.model_validate(base_finding())

    with pytest.raises(ValidationError):
        finding.severity = Severity.LOW  # type: ignore[misc]


@pytest.mark.parametrize("score", [-0.1, 10.1, 9.81])
def test_rejects_invalid_cvss_scores(score: float) -> None:
    with pytest.raises(ValidationError):
        Finding.model_validate(base_finding(cvss_score=score))


@pytest.mark.parametrize(
    "vector",
    [
        "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/ZZ:N",
        "CVSS:3.1/AV:N/AC:X/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ],
)
def test_rejects_invalid_cvss_vectors(vector: str) -> None:
    with pytest.raises(ValidationError):
        Finding.model_validate(base_finding(cvss_vector=vector))


def test_rejects_cvss_score_vector_mismatch() -> None:
    with pytest.raises(ValidationError, match="does not match vector score"):
        Finding.model_validate(base_finding(cvss_score=8.8))


def test_rejects_missing_required_fields() -> None:
    fields = base_finding()
    del fields["title"]

    with pytest.raises(ValidationError, match="title"):
        Finding.model_validate(fields)


def test_accepts_multiple_attack_mappings() -> None:
    finding = Finding.model_validate(
        base_finding(
            mitre_attack_mappings=[
                {"technique_id": "T1190", "technique_name": "Exploit Public-Facing Application"},
                {"technique_id": "T1078.004", "technique_name": "Cloud Accounts"},
            ]
        )
    )

    assert [item.technique_id for item in finding.mitre_attack_mappings] == ["T1190", "T1078.004"]


def test_rejects_naive_timestamps() -> None:
    with pytest.raises(ValidationError, match="timezone"):
        Finding.model_validate(
            base_finding(first_seen_at=datetime(2026, 1, 1), last_seen_at=datetime.now(timezone.utc))
        )
