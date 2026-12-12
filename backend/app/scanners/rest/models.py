"""Validated REST operation inventory and minimized check observations."""

from __future__ import annotations

import math
import re
import unicodedata
from enum import StrEnum
from typing import Annotated

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    field_validator,
    model_validator,
)

from app.domain.finding import Confidence


_IDENTIFIER = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,127}$")
_PARAMETER_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,127}$")
_PATH_SEGMENT = re.compile(r"^(?:[A-Za-z0-9._~-]+|\{[A-Za-z_][A-Za-z0-9_]{0,63}\})$")
_EVIDENCE_CODE = re.compile(r"^[a-z][a-z0-9_.:-]{0,63}$")
MAX_SQL_INJECTION_PARAMETERS_PER_ASSESSMENT = 5
_SQL_INJECTION_SIGNAL_CODE = "sql_boolean_differential"

JsonScalar = str | int | float | bool | None


class RestCheckId(StrEnum):
    """Stable identifiers for the initially planned REST checks."""

    RATE_LIMIT = "rest.rate_limit"
    JWT = "rest.jwt"
    SQL_INJECTION = "rest.sql_injection"
    BOLA = "rest.bola"


class RestParameterLocation(StrEnum):
    """Supported locations for an inventoried REST parameter."""

    PATH = "path"
    QUERY = "query"
    JSON = "json"


class SqlInjectionProbeVariant(StrEnum):
    """Fixed benign comparison variants; payload text is never part of a plan."""

    TRUE_CONDITION = "true_condition"
    FALSE_CONDITION = "false_condition"


class SqlInjectionProbePlan(BaseModel):
    """Validated parameter reference and fixed probe sequence, without values."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    operation_id: str = Field(min_length=1, max_length=128)
    parameter_name: str = Field(min_length=1, max_length=128)
    variants: tuple[SqlInjectionProbeVariant, ...] = (
        SqlInjectionProbeVariant.TRUE_CONDITION,
        SqlInjectionProbeVariant.FALSE_CONDITION,
    )

    @field_validator("operation_id")
    @classmethod
    def validate_operation_id(cls, value: str) -> str:
        if not _IDENTIFIER.fullmatch(value):
            raise ValueError("operation_id must be a stable identifier")
        return value

    @field_validator("parameter_name")
    @classmethod
    def validate_parameter_name(cls, value: str) -> str:
        if not _PARAMETER_NAME.fullmatch(value):
            raise ValueError("parameter_name must be a simple identifier")
        return value

    @model_validator(mode="after")
    def require_fixed_comparison_pair(self) -> SqlInjectionProbePlan:
        if self.variants != (
            SqlInjectionProbeVariant.TRUE_CONDITION,
            SqlInjectionProbeVariant.FALSE_CONDITION,
        ):
            raise ValueError("SQL injection plans require the fixed true/false comparison pair")
        return self


class SqlInjectionComparisonEvidence(BaseModel):
    """Sanitized comparison summary; raw bodies, values, and digests are excluded."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    baseline_status: StrictInt = Field(ge=100, le=599)
    true_condition_status: StrictInt = Field(ge=100, le=599)
    false_condition_status: StrictInt = Field(ge=100, le=599)
    true_condition_matches_baseline: StrictBool
    false_condition_differs_from_baseline: StrictBool
    content_type_consistent: StrictBool

    @model_validator(mode="after")
    def validate_consistent_status_claim(self) -> SqlInjectionComparisonEvidence:
        if self.true_condition_matches_baseline and (
            self.true_condition_status != self.baseline_status
        ):
            raise ValueError("matching true-condition status must equal baseline status")
        return self


class SqlInjectionProbeResult(BaseModel):
    """One completed, sanitized baseline/true/false comparison for a parameter."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    operation_id: str = Field(min_length=1, max_length=128)
    parameter_name: str = Field(min_length=1, max_length=128)
    comparison: SqlInjectionComparisonEvidence

    @field_validator("operation_id")
    @classmethod
    def validate_operation_id(cls, value: str) -> str:
        if not _IDENTIFIER.fullmatch(value):
            raise ValueError("operation_id must be a stable identifier")
        return value

    @field_validator("parameter_name")
    @classmethod
    def validate_parameter_name(cls, value: str) -> str:
        if not _PARAMETER_NAME.fullmatch(value):
            raise ValueError("parameter_name must be a simple identifier")
        return value


class RateLimitHeaderName(StrEnum):
    """Allow-listed rate-limit response header names; raw names are not stored."""

    RETRY_AFTER = "retry-after"
    RATE_LIMIT = "ratelimit"
    RATE_LIMIT_LIMIT = "ratelimit-limit"
    RATE_LIMIT_REMAINING = "ratelimit-remaining"
    RATE_LIMIT_RESET = "ratelimit-reset"
    X_RATE_LIMIT_LIMIT = "x-ratelimit-limit"
    X_RATE_LIMIT_REMAINING = "x-ratelimit-remaining"
    X_RATE_LIMIT_RESET = "x-ratelimit-reset"
    X_RATE_LIMIT_OTHER = "x-ratelimit-other"


class RateLimitHeaderState(StrEnum):
    """Interpretation state for a sanitized rate-limit header observation."""

    PRESENT = "present"
    VALID = "valid"
    MALFORMED = "malformed"
    DUPLICATE = "duplicate"
    AMBIGUOUS = "ambiguous"


class ExpectedRateLimitPolicy(BaseModel):
    """Explicit assessment expectation for one operation; there are no defaults."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    max_requests: StrictInt = Field(gt=0)
    window_seconds: StrictInt = Field(gt=0)


class RateLimitHeaderObservation(BaseModel):
    """Sanitized header interpretation without retaining the raw header value."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: RateLimitHeaderName
    state: RateLimitHeaderState
    numeric_value: StrictInt | None = Field(default=None, ge=0)
    window_seconds: StrictInt | None = Field(default=None, gt=0)

    @model_validator(mode="after")
    def validate_parsed_values(self) -> RateLimitHeaderObservation:
        if self.state is RateLimitHeaderState.VALID and self.numeric_value is None:
            raise ValueError("valid header observations require a parsed numeric value")
        if self.state is not RateLimitHeaderState.VALID and (
            self.numeric_value is not None or self.window_seconds is not None
        ):
            raise ValueError("uninterpreted headers must not retain parsed values")
        return self


class RestResponseObservation(BaseModel):
    """Bounded response metadata for checks; bodies and raw headers are excluded."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    operation_id: str = Field(min_length=1, max_length=128)
    status_code: StrictInt = Field(ge=100, le=599)
    rate_limit_headers: tuple[RateLimitHeaderObservation, ...] = Field(default=())
    sql_injection_comparisons: tuple[SqlInjectionProbeResult, ...] = Field(default=())

    @field_validator("operation_id")
    @classmethod
    def validate_operation_id(cls, value: str) -> str:
        if not _IDENTIFIER.fullmatch(value):
            raise ValueError("operation_id must be a stable identifier")
        return value

    @model_validator(mode="after")
    def reject_duplicate_header_samples(self) -> RestResponseObservation:
        names = [header.name for header in self.rate_limit_headers]
        if len(names) != len(set(names)):
            raise ValueError("rate-limit header names must have one sanitized sample each")
        if any(
            comparison.operation_id != self.operation_id
            for comparison in self.sql_injection_comparisons
        ):
            raise ValueError("SQL comparison results must match the response operation")
        parameter_names = [
            comparison.parameter_name for comparison in self.sql_injection_comparisons
        ]
        if len(parameter_names) != len(set(parameter_names)):
            raise ValueError("SQL comparison results must not repeat a parameter")
        return self


class RateLimitPolicyComparison(BaseModel):
    """Safe numeric comparison evidence; it never stores a raw header value."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    header_name: RateLimitHeaderName
    expected_max_requests: StrictInt = Field(gt=0)
    expected_window_seconds: StrictInt = Field(gt=0)
    advertised_max_requests: StrictInt = Field(gt=0)
    advertised_window_seconds: StrictInt = Field(gt=0)


class RestParameter(BaseModel):
    """Describe one known parameter and its benign baseline value.

    Safe baseline values may be used for the single ordinary GET/HEAD
    observation. Sensitive baseline values must not be copied into observations
    or Findings.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=128)
    location: RestParameterLocation
    safe_baseline_value: JsonScalar
    sensitive: StrictBool = False
    sql_injection_test_approved: StrictBool = Field(
        default=False,
        description="Explicitly opt this nonsensitive query parameter into SQL injection testing.",
    )

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        if not _PARAMETER_NAME.fullmatch(value):
            raise ValueError("parameter name must be a simple identifier")
        return value

    @field_validator("safe_baseline_value")
    @classmethod
    def validate_finite_baseline(cls, value: JsonScalar) -> JsonScalar:
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError("baseline numeric values must be finite")
        return value

    @model_validator(mode="after")
    def validate_path_baseline(self) -> RestParameter:
        if self.location is RestParameterLocation.PATH:
            value = str(self.safe_baseline_value) if self.safe_baseline_value is not None else ""
            if (
                not value
                or not value.isascii()
                or not re.fullmatch(r"[A-Za-z0-9._~-]+", value)
                or value in {".", ".."}
            ):
                raise ValueError("path parameters require a safe, single-segment baseline value")
        return self

    @model_validator(mode="after")
    def validate_sql_injection_eligibility(self) -> RestParameter:
        if self.sql_injection_test_approved:
            if self.sensitive:
                raise ValueError("sensitive parameters cannot be approved for SQL injection testing")
            if self.location is not RestParameterLocation.QUERY:
                raise ValueError("SQL injection testing initially supports query parameters only")
            if not isinstance(self.safe_baseline_value, str):
                raise ValueError("SQL injection testing requires a string baseline value")
        return self


class RestOperation(BaseModel):
    """A relative REST operation and explicit permission metadata for probes."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    operation_id: str = Field(min_length=1, max_length=128)
    path_template: str = Field(
        min_length=1,
        description=(
            "Relative path under ScanTarget.base_url, without a leading slash; "
            "path placeholders occupy complete segments, such as users/{user_id}."
        ),
    )
    method: str = Field(min_length=1, max_length=16)
    parameters: tuple[RestParameter, ...] = Field(default=())
    expected_rate_limit: ExpectedRateLimitPolicy | None = None
    probe_approved: StrictBool
    read_only: StrictBool
    sql_injection_test_approved: StrictBool = Field(
        default=False,
        description="Explicitly opt this operation into controlled SQL injection testing.",
    )
    synthetic_test_data_approved: StrictBool = Field(
        default=False,
        description="Assert that the operation is limited to synthetic test data.",
    )

    @field_validator("operation_id")
    @classmethod
    def validate_operation_id(cls, value: str) -> str:
        if not _IDENTIFIER.fullmatch(value):
            raise ValueError("operation_id must be a stable identifier")
        return value

    @field_validator("path_template")
    @classmethod
    def validate_relative_path_template(cls, value: str) -> str:
        if (
            value.startswith("/")
            or value.endswith("/")
            or "//" in value
            or any(char in value for char in "%\\?#")
            or any(unicodedata.category(char) == "Cc" for char in value)
            or not value.isascii()
        ):
            raise ValueError("path_template must be a safe relative path without encoding or delimiters")
        segments = value.split("/")
        if any(
            segment in {".", ".."} or not _PATH_SEGMENT.fullmatch(segment)
            for segment in segments
        ):
            raise ValueError("path_template contains an invalid path segment or placeholder")
        return value

    @field_validator("method")
    @classmethod
    def normalize_method(cls, value: str) -> str:
        normalized = value.upper()
        if normalized not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
            raise ValueError("method is not an allowed HTTP method")
        return normalized

    @model_validator(mode="after")
    def validate_operation_metadata(self) -> RestOperation:
        if self.probe_approved and not self.read_only:
            raise ValueError("active probing requires an explicitly read-only operation")

        parameter_keys = [(parameter.location, parameter.name) for parameter in self.parameters]
        if len(parameter_keys) != len(set(parameter_keys)):
            raise ValueError("parameters must not repeat a name within the same location")

        placeholders = {
            segment[1:-1]
            for segment in self.path_template.split("/")
            if segment.startswith("{") and segment.endswith("}")
        }
        path_parameters = {
            parameter.name
            for parameter in self.parameters
            if parameter.location is RestParameterLocation.PATH
        }
        if placeholders != path_parameters:
            raise ValueError("path placeholders must match the declared path parameters")

        sql_parameters = tuple(
            parameter for parameter in self.parameters if parameter.sql_injection_test_approved
        )
        if sql_parameters and not self.sql_injection_test_approved:
            raise ValueError("SQL-approved parameters require operation-level SQL approval")
        if self.sql_injection_test_approved:
            if self.method != "GET":
                raise ValueError("SQL injection testing is initially limited to GET operations")
            if not self.probe_approved or not self.read_only:
                raise ValueError("SQL injection testing requires an approved read-only operation")
            if not self.synthetic_test_data_approved:
                raise ValueError("SQL injection testing requires synthetic test data approval")
            if not sql_parameters:
                raise ValueError("SQL injection approval requires an approved query parameter")
        return self


class RestOperationInventory(BaseModel):
    """An explicit, non-empty and uniquely identified operation catalog."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    operations: Annotated[tuple[RestOperation, ...], Field(min_length=1)]

    @model_validator(mode="after")
    def reject_duplicate_operation_ids(self) -> RestOperationInventory:
        ids = [operation.operation_id for operation in self.operations]
        if len(ids) != len(set(ids)):
            raise ValueError("operation_id values must be unique")
        sql_parameter_count = sum(
            parameter.sql_injection_test_approved
            for operation in self.operations
            for parameter in operation.parameters
        )
        if sql_parameter_count > MAX_SQL_INJECTION_PARAMETERS_PER_ASSESSMENT:
            raise ValueError(
                "SQL injection approved parameters exceed the assessment maximum of five"
            )
        return self


class RestEvidence(BaseModel):
    """Structured evidence fields that exclude raw requests and responses."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    signal_codes: Annotated[tuple[str, ...], Field(min_length=1, max_length=16)]
    response_status: int | None = Field(default=None, ge=100, le=599)
    baseline_status: int | None = Field(default=None, ge=100, le=599)
    probe_count: int | None = Field(default=None, ge=0)
    rate_limit_policy_comparison: RateLimitPolicyComparison | None = None
    sql_injection_comparison: SqlInjectionComparisonEvidence | None = None

    @field_validator("signal_codes")
    @classmethod
    def validate_signal_codes(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if any(not _EVIDENCE_CODE.fullmatch(value) for value in values):
            raise ValueError("signal_codes must be short, lowercase classification codes")
        if len(values) != len(set(values)):
            raise ValueError("signal_codes must not contain duplicates")
        return values


class RestObservation(BaseModel):
    """Normalized, minimized REST check output awaiting shared Finding mapping."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    check_id: RestCheckId
    operation_id: str = Field(min_length=1, max_length=128)
    parameter_name: str | None = Field(default=None, min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=300)
    description: str = Field(min_length=1)
    vulnerability_type: str = Field(min_length=1, max_length=150)
    evidence: RestEvidence
    confidence: Confidence
    remediation: str = Field(min_length=1)

    @field_validator("operation_id")
    @classmethod
    def validate_operation_id(cls, value: str) -> str:
        if not _IDENTIFIER.fullmatch(value):
            raise ValueError("operation_id must be a stable identifier")
        return value

    @field_validator("parameter_name")
    @classmethod
    def validate_parameter_name(cls, value: str | None) -> str | None:
        if value is not None and not _PARAMETER_NAME.fullmatch(value):
            raise ValueError("parameter_name must be a simple identifier")
        return value

    @model_validator(mode="after")
    def validate_sql_injection_evidence(self) -> RestObservation:
        comparison = self.evidence.sql_injection_comparison
        if self.check_id is not RestCheckId.SQL_INJECTION:
            if comparison is not None:
                raise ValueError("SQL comparison evidence is only valid for the SQL injection check")
            return self

        if (
            self.parameter_name is None
            or comparison is None
            or self.evidence.signal_codes != (_SQL_INJECTION_SIGNAL_CODE,)
        ):
            raise ValueError("SQL injection observations require sanitized comparison evidence")
        statuses = (
            comparison.baseline_status,
            comparison.true_condition_status,
            comparison.false_condition_status,
        )
        if (
            any(not 200 <= status < 300 for status in statuses)
            or not comparison.true_condition_matches_baseline
            or not comparison.false_condition_differs_from_baseline
            or not comparison.content_type_consistent
        ):
            raise ValueError("SQL injection observations require a complete positive differential")
        return self
