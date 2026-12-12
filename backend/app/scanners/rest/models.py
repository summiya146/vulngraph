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
        return self


class RestEvidence(BaseModel):
    """Structured evidence fields that exclude raw requests and responses."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    signal_codes: Annotated[tuple[str, ...], Field(min_length=1, max_length=16)]
    response_status: int | None = Field(default=None, ge=100, le=599)
    baseline_status: int | None = Field(default=None, ge=100, le=599)
    probe_count: int | None = Field(default=None, ge=0)
    rate_limit_policy_comparison: RateLimitPolicyComparison | None = None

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
