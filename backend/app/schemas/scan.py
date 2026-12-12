"""Validated, immutable input models for authorized API scans."""

from __future__ import annotations

import math
import re
import unicodedata
from typing import Annotated

from pydantic import (
    AnyHttpUrl,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)


_HTTP_METHODS = frozenset(
    {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
)
_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


class ScanTarget(BaseModel):
    """Identify the API endpoint and a secure reference for its credentials."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, frozen=True)

    base_url: AnyHttpUrl = Field(
        description=(
            "Absolute HTTP or HTTPS base URL with a hostname and nonzero valid port. "
            "Credentials, query strings, and fragments are not allowed; validation makes no request."
        )
    )
    api_label: str | None = Field(
        default=None,
        min_length=1,
        max_length=200,
        description="Optional human-readable label for this API.",
    )
    authentication_reference: str | None = Field(
        default=None,
        min_length=1,
        max_length=500,
        description="Opaque reference used by a secure credential provider; never the credential itself.",
    )

    @field_validator("base_url")
    @classmethod
    def reject_url_credentials(cls, value: AnyHttpUrl) -> AnyHttpUrl:
        if value.username is not None or value.password is not None:
            raise ValueError("base_url must not contain username or password credentials")
        if value.port == 0:
            raise ValueError("base_url port must be greater than zero")
        if value.query is not None or value.fragment is not None:
            raise ValueError("base_url must not contain a query string or fragment")
        return value


class ScanScope(BaseModel):
    """Describe the explicit origins, paths, and methods allowed for a scan."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, frozen=True)

    allowed_origins: Annotated[
        tuple[AnyHttpUrl, ...], Field(min_length=1)
    ] = Field(description="One or more exact HTTP or HTTPS origins approved for this assessment.")
    allowed_path_patterns: Annotated[
        tuple[str, ...], Field(min_length=1)
    ] = Field(description="Exact paths or paths ending in '/**', such as '/api/v1' or '/api/v1/**'.")
    allowed_http_methods: Annotated[
        tuple[str, ...], Field(min_length=1)
    ] = Field(description="HTTP methods permitted by this scope; values are normalized to uppercase.")
    excluded_path_patterns: tuple[str, ...] = Field(
        default=(),
        description=(
            "Optional exact or trailing '/**' paths. Exclusions take precedence over allowed patterns."
        ),
    )

    @field_validator("allowed_origins")
    @classmethod
    def validate_exact_origins(
        cls, values: tuple[AnyHttpUrl, ...]
    ) -> tuple[AnyHttpUrl, ...]:
        for value in values:
            if value.username is not None or value.password is not None:
                raise ValueError("allowed origins must not contain credentials")
            if value.path not in (None, "/") or value.query is not None or value.fragment is not None:
                raise ValueError("allowed_origins must contain origins only, without paths, queries, or fragments")
            if "*" in value.host:
                raise ValueError("allowed_origins must name exact hosts; wildcard hosts are not allowed")
        return values

    @field_validator("allowed_path_patterns", "excluded_path_patterns")
    @classmethod
    def validate_path_patterns(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        for pattern in values:
            if (
                not pattern
                or not pattern.startswith("/")
                or pattern == "/"
                or "//" in pattern
                or "?" in pattern
                or "#" in pattern
                or "%" in pattern
                or "\\" in pattern
                or any(part == ".." for part in pattern.split("/"))
                or any(unicodedata.category(char) == "Cc" for char in pattern)
            ):
                raise ValueError(f"invalid path pattern: {pattern!r}")
            if "*" in pattern and (
                not pattern.endswith("/**")
                or "*" in pattern[:-3]
                or pattern == "/**"
            ):
                raise ValueError(f"wildcards are only allowed as a trailing '/**': {pattern!r}")
        return values

    @field_validator("allowed_http_methods")
    @classmethod
    def normalize_and_validate_methods(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(value.upper() for value in values)
        invalid = set(normalized) - _HTTP_METHODS
        if invalid:
            raise ValueError(f"unsupported HTTP method(s): {', '.join(sorted(invalid))}")
        if len(set(normalized)) != len(normalized):
            raise ValueError("allowed_http_methods must not contain duplicates")
        return normalized

    @field_validator("excluded_path_patterns")
    @classmethod
    def reject_duplicate_exclusions(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if len(set(values)) != len(values):
            raise ValueError("excluded_path_patterns must not contain duplicates")
        return values

    @model_validator(mode="after")
    def ensure_scope_remains_accessible(self) -> ScanScope:
        for allowed in self.allowed_path_patterns:
            if any(_pattern_covers(excluded, allowed) for excluded in self.excluded_path_patterns):
                raise ValueError(
                    f"an exclusion makes the entire allowed path pattern inaccessible: {allowed!r}"
                )
        return self


class ScanOptions(BaseModel):
    """Configure enabled checks, timeouts, and provisional request/retry limits."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, frozen=True)

    enabled_check_ids: tuple[str, ...] = Field(
        default=(),
        description=(
            "Scanner check identifiers to enable. Empty means no explicit selection; "
            "the future orchestrator must resolve this before scanning and must not enable every check implicitly."
        ),
    )
    request_timeout_seconds: float = Field(
        default=10.0,
        gt=0,
        description="Maximum duration in seconds allowed for one request.",
    )
    requests_per_minute: int = Field(
        default=30,
        gt=0,
        description="Provisional per-assessment request-rate limit.",
    )
    max_concurrent_requests: int = Field(
        default=2,
        gt=0,
        description="Provisional maximum concurrent requests shared by an assessment.",
    )
    total_request_budget: int = Field(
        default=300,
        gt=0,
        description="Provisional maximum total requests shared by an assessment.",
    )
    max_retries: int = Field(
        default=2,
        ge=0,
        description="Provisional maximum retries after the initial attempt.",
    )
    initial_retry_backoff_seconds: float = Field(
        default=0.5,
        gt=0,
        description="Initial provisional exponential retry delay in seconds.",
    )
    max_retry_backoff_seconds: float = Field(
        default=4.0,
        gt=0,
        description="Maximum provisional exponential retry delay in seconds.",
    )

    @field_validator("enabled_check_ids")
    @classmethod
    def validate_check_ids(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if any(not _IDENTIFIER_PATTERN.fullmatch(value) for value in values):
            raise ValueError("check identifiers must be non-empty identifiers up to 128 characters")
        if len(set(values)) != len(values):
            raise ValueError("enabled_check_ids must not contain duplicates")
        return values

    @field_validator("request_timeout_seconds", "initial_retry_backoff_seconds", "max_retry_backoff_seconds")
    @classmethod
    def require_finite_durations(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("duration values must be finite")
        return value

    @field_validator(
        "requests_per_minute",
        "max_concurrent_requests",
        "total_request_budget",
        "max_retries",
        mode="before",
    )
    @classmethod
    def reject_boolean_limits(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("Boolean values are not valid integer limits")
        return value

    @model_validator(mode="after")
    def validate_backoff_range(self) -> ScanOptions:
        if self.max_retry_backoff_seconds < self.initial_retry_backoff_seconds:
            raise ValueError("max_retry_backoff_seconds must not be less than initial_retry_backoff_seconds")
        return self


def _pattern_covers(exclusion: str, allowed: str) -> bool:
    """Return whether one supported exclusion covers an entire allowed pattern."""
    exclusion_recursive = exclusion.endswith("/**")
    allowed_recursive = allowed.endswith("/**")
    exclusion_root = exclusion[:-3] if exclusion_recursive else exclusion
    allowed_root = allowed[:-3] if allowed_recursive else allowed

    if not exclusion_recursive:
        return not allowed_recursive and exclusion == allowed
    if allowed_recursive:
        return allowed_root == exclusion_root or allowed_root.startswith(exclusion_root.rstrip("/") + "/")
    return allowed_root == exclusion_root or allowed_root.startswith(exclusion_root.rstrip("/") + "/")
