"""Validated, persistence-independent finding contract shared by all scanners.

This Pydantic model is the domain representation. API schemas and SQLAlchemy
models should adapt to it rather than defining separate REST/GraphQL formats.
Evidence must be redacted before constructing a Finding.
"""

from __future__ import annotations

import math
import re
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class Protocol(StrEnum):
    """API protocol that produced the finding."""

    REST = "rest"
    GRAPHQL = "graphql"


class Severity(StrEnum):
    """CVSS v3.1-derived severity levels (zero score maps to ``None``)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(StrEnum):
    """Confidence that the observation represents a real vulnerability."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class FindingStatus(StrEnum):
    """Basic review state for a finding."""

    OPEN = "open"
    ACCEPTED = "accepted"
    FIXED = "fixed"
    FALSE_POSITIVE = "false_positive"


class MitreAttackMapping(BaseModel):
    """One optional ATT&CK technique mapping associated with a finding."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    technique_id: str = Field(min_length=1, examples=["T1190"])
    technique_name: str = Field(min_length=1)
    url: str | None = None

    @field_validator("technique_id")
    @classmethod
    def validate_technique_id(cls, value: str) -> str:
        if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", value):
            raise ValueError("must be a MITRE ATT&CK technique ID such as T1190")
        return value


class Finding(BaseModel):
    """One normalized REST or GraphQL vulnerability finding."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, frozen=True)

    id: UUID = Field(default_factory=uuid4)
    assessment_id: UUID
    title: str = Field(min_length=1, max_length=300)
    description: str = Field(min_length=1)
    vulnerability_type: str = Field(min_length=1, max_length=150)
    severity: Severity | None = None

    cvss_version: str | None = None
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: str | None = None

    protocol: Protocol
    endpoint: str = Field(min_length=1)
    http_method: str | None = None
    graphql_operation_type: str | None = None
    graphql_operation_name: str | None = None

    evidence: dict[str, Any] = Field(default_factory=dict)
    reproduction_notes: str | None = None
    mitre_attack_mappings: list[MitreAttackMapping] = Field(default_factory=list)
    remediation: str = Field(min_length=1)
    references: list[str] = Field(default_factory=list)
    confidence: Confidence

    first_seen_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    last_seen_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    status: FindingStatus = FindingStatus.OPEN

    scanner_name: str = Field(min_length=1)
    scanner_version: str = Field(min_length=1)
    check_id: str = Field(min_length=1)

    @field_validator("cvss_score")
    @classmethod
    def validate_cvss_score_precision(cls, value: float | None) -> float | None:
        if value is not None and round(value, 1) != value:
            raise ValueError("CVSS v3.1 scores must have at most one decimal place")
        return value

    @field_validator("cvss_vector")
    @classmethod
    def validate_cvss_vector_shape(cls, value: str | None) -> str | None:
        if value is None:
            return None
        metrics = _parse_cvss31_vector(value)
        # Cross-field validation computes and compares the score below.
        return value

    @field_validator("http_method")
    @classmethod
    def normalize_http_method(cls, value: str | None) -> str | None:
        return value.upper() if value else value

    @field_validator("first_seen_at", "last_seen_at")
    @classmethod
    def require_timezone_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamps must include timezone information")
        return value.astimezone(timezone.utc)

    @model_validator(mode="after")
    def validate_protocol_context_and_cvss(self) -> Finding:
        if self.protocol is Protocol.REST:
            if not self.http_method:
                raise ValueError("REST findings require http_method")
            if self.graphql_operation_type or self.graphql_operation_name:
                raise ValueError("REST findings cannot include GraphQL operation fields")
        else:
            if self.http_method:
                raise ValueError("GraphQL findings must not set http_method")
            if self.graphql_operation_type not in {"query", "mutation", "subscription", None}:
                raise ValueError("graphql_operation_type must be query, mutation, or subscription")

        cvss_values = (self.cvss_version, self.cvss_score, self.cvss_vector)
        derived_severity: Severity | None = None
        if any(value is not None for value in cvss_values):
            if any(value is None for value in cvss_values):
                raise ValueError("cvss_version, cvss_score, and cvss_vector must be supplied together")
            if self.cvss_version != "3.1":
                raise ValueError("only CVSS v3.1 is supported")
            metrics = _parse_cvss31_vector(self.cvss_vector or "")
            expected_score = _calculate_cvss31_score(metrics)
            if self.cvss_score != expected_score:
                raise ValueError(
                    f"CVSS score {self.cvss_score} does not match vector score {expected_score}"
                )
            derived_severity = _severity_from_cvss_score(expected_score)

        if "severity" in self.model_fields_set and self.severity != derived_severity:
            raise ValueError("severity must match the value derived from the CVSS v3.1 score")
        # Set the derived value even when the caller omitted severity.
        object.__setattr__(self, "severity", derived_severity)

        if self.last_seen_at < self.first_seen_at:
            raise ValueError("last_seen_at cannot be earlier than first_seen_at")
        return self


_CVSS_METRIC_VALUES: dict[str, set[str]] = {
    "AV": {"N", "A", "L", "P"},
    "AC": {"L", "H"},
    "PR": {"N", "L", "H"},
    "UI": {"N", "R"},
    "S": {"U", "C"},
    "C": {"H", "L", "N"},
    "I": {"H", "L", "N"},
    "A": {"H", "L", "N"},
}
_CVSS_REQUIRED_METRICS = tuple(_CVSS_METRIC_VALUES)


def _parse_cvss31_vector(vector: str) -> dict[str, str]:
    """Parse and strictly validate a CVSS v3.1 base vector."""
    prefix = "CVSS:3.1/"
    if not vector.startswith(prefix):
        raise ValueError("CVSS vector must start with 'CVSS:3.1/'")
    metrics: dict[str, str] = {}
    for item in vector[len(prefix) :].split("/"):
        if ":" not in item:
            raise ValueError(f"invalid CVSS metric: {item}")
        key, value = item.split(":", 1)
        if key in metrics:
            raise ValueError(f"duplicate CVSS metric: {key}")
        if key not in _CVSS_METRIC_VALUES:
            raise ValueError(f"unsupported CVSS v3.1 metric: {key}")
        if value not in _CVSS_METRIC_VALUES[key]:
            raise ValueError(f"invalid value for CVSS metric {key}: {value}")
        metrics[key] = value
    missing = set(_CVSS_REQUIRED_METRICS) - metrics.keys()
    if missing:
        raise ValueError(f"CVSS vector is missing required base metrics: {', '.join(sorted(missing))}")
    return metrics


def _round_up_one_decimal(value: float) -> float:
    """Apply the CVSS v3.1 Roundup function."""
    return math.ceil(value * 10 - 1e-10) / 10


def _severity_from_cvss_score(score: float) -> Severity | None:
    """Map a validated CVSS v3.1 base score to its standard severity band."""
    if score == 0.0:
        return None
    if score < 4.0:
        return Severity.LOW
    if score < 7.0:
        return Severity.MEDIUM
    if score < 9.0:
        return Severity.HIGH
    return Severity.CRITICAL


def _calculate_cvss31_score(metrics: dict[str, str]) -> float:
    """Calculate a CVSS v3.1 base score from validated base metrics."""
    av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[metrics["AV"]]
    ac = {"L": 0.77, "H": 0.44}[metrics["AC"]]
    scope_changed = metrics["S"] == "C"
    pr_values = (
        {"N": 0.85, "L": 0.68, "H": 0.5}
        if scope_changed
        else {"N": 0.85, "L": 0.62, "H": 0.27}
    )
    pr = pr_values[metrics["PR"]]
    ui = {"N": 0.85, "R": 0.62}[metrics["UI"]]
    impact_values = {"H": 0.56, "L": 0.22, "N": 0.0}
    impact = 1 - math.prod(1 - impact_values[metrics[key]] for key in ("C", "I", "A"))
    if impact <= 0:
        return 0.0
    impact_sub = 6.42 * impact
    if scope_changed:
        impact_score = 7.52 * (impact - 0.029) - 3.25 * (impact - 0.02) ** 15
        base = min(1.08 * (impact_score + 8.22 * av * ac * pr * ui), 10.0)
    else:
        impact_score = impact_sub
        base = min(impact_score + 8.22 * av * ac * pr * ui, 10.0)
    return _round_up_one_decimal(base)
