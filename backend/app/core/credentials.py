"""Credential reference and lease contracts for scanner-owned secret access.

This module carries only opaque identifiers and binding metadata. Secret
material belongs in a credential provider's protected backing store and is
never placed in these Pydantic models.
"""

from __future__ import annotations

import math
import re
import threading
import time
from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from typing import Callable

from pydantic import AnyHttpUrl, BaseModel, ConfigDict, Field, PrivateAttr, TypeAdapter, field_validator

from app.scanners.exceptions import ScannerConfigurationError


_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_HTTP_URL_ADAPTER = TypeAdapter(AnyHttpUrl)


class CredentialPurpose(StrEnum):
    """Purpose labels are explicit and cannot be repurposed by a caller."""

    JWT_TEST_SIGNING = "jwt_test_signing"


class CredentialReference(BaseModel):
    """Opaque lookup reference bound to one assessment, origin, and purpose."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    reference_id: str = Field(min_length=1, max_length=256, description="Opaque provider lookup identifier.")
    assessment_id: str = Field(min_length=1, max_length=128, description="Assessment that owns this reference.")
    target_origin: AnyHttpUrl = Field(description="Exact HTTP(S) origin for which this reference is valid.")
    purpose: CredentialPurpose = Field(description="Single approved use for this credential reference.")
    expires_at: datetime = Field(description="UTC expiry after which the reference must be rejected.")

    @field_validator("reference_id", "assessment_id")
    @classmethod
    def validate_identifiers(cls, value: str) -> str:
        if not _IDENTIFIER.fullmatch(value):
            raise ValueError("credential identifiers must use the approved identifier format")
        return value

    @field_validator("target_origin")
    @classmethod
    def require_exact_origin(cls, value: AnyHttpUrl) -> AnyHttpUrl:
        _validate_origin_url(value)
        return value

    @field_validator("expires_at")
    @classmethod
    def require_aware_expiry(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("credential expiry must include a timezone")
        return value.astimezone(timezone.utc)


class SyntheticCredentialProfile(BaseModel):
    """Non-secret metadata proving a credential is fixture-bound and synthetic."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True, revalidate_instances="always")

    profile_id: str = Field(min_length=1, max_length=128, description="Opaque synthetic profile identifier.")
    assessment_id: str = Field(min_length=1, max_length=128, description="Assessment allowed to use the profile.")
    target_origin: AnyHttpUrl = Field(description="Exact fixture origin allowed by the profile.")
    purpose: CredentialPurpose = Field(description="Purpose authorized by the profile.")
    expires_at: datetime = Field(description="UTC expiry of the profile authorization.")
    is_synthetic: bool = Field(description="Must be true for this initial fixture-only credential contract.")
    fixture_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
        description="Explicit identifier of the isolated synthetic fixture.",
    )

    @field_validator("profile_id", "assessment_id", "fixture_id")
    @classmethod
    def validate_identifiers(cls, value: str | None) -> str | None:
        if value is not None and not _IDENTIFIER.fullmatch(value):
            raise ValueError("profile identifiers must use the approved identifier format")
        return value

    @field_validator("target_origin")
    @classmethod
    def require_exact_origin(cls, value: AnyHttpUrl) -> AnyHttpUrl:
        _validate_origin_url(value)
        return value

    @field_validator("expires_at")
    @classmethod
    def require_aware_expiry(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("profile expiry must include a timezone")
        return value.astimezone(timezone.utc)


class CredentialLease(BaseModel):
    """Short-lived opaque lease contract; it contains no credential material.

    A later credential consumer must obtain secret use through a narrowly
    controlled provider operation. This lease intentionally has no field or
    method that returns a password, token, or signing key.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True, revalidate_instances="always")

    lease_id: str = Field(min_length=1, max_length=256, description="Opaque, short-lived lease handle.")
    reference_id: str = Field(min_length=1, max_length=256, description="Reference resolved by the provider.")
    assessment_id: str = Field(min_length=1, max_length=128)
    target_origin: AnyHttpUrl
    purpose: CredentialPurpose
    expires_at: datetime
    synthetic_profile: SyntheticCredentialProfile

    _monotonic_deadline: float | None = PrivateAttr(default=None)
    _monotonic_clock: Callable[[], float] | None = PrivateAttr(default=None)
    _released: bool = PrivateAttr(default=False)
    _lifecycle_lock: threading.Lock = PrivateAttr(default_factory=threading.Lock)

    def is_valid(self) -> bool:
        """Return whether this in-process lease remains usable."""

        with self._lifecycle_lock:
            if self._released or self._monotonic_deadline is None or self._monotonic_clock is None:
                return False
            deadline = self._monotonic_deadline
            monotonic_clock = self._monotonic_clock
        return monotonic_clock() < deadline

    @field_validator("lease_id", "reference_id", "assessment_id")
    @classmethod
    def validate_identifiers(cls, value: str) -> str:
        if not _IDENTIFIER.fullmatch(value):
            raise ValueError("lease identifiers must use the approved identifier format")
        return value

    @field_validator("target_origin")
    @classmethod
    def require_exact_origin(cls, value: AnyHttpUrl) -> AnyHttpUrl:
        _validate_origin_url(value)
        return value

    @field_validator("expires_at")
    @classmethod
    def require_aware_expiry(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("lease expiry must include a timezone")
        return value.astimezone(timezone.utc)


class CredentialProvider(ABC):
    """Template interface that validates bindings before returning a lease.

    Implementations must resolve ``reference_id`` against trusted provider
    state and construct lease/profile metadata from that state, not trust the
    caller-supplied binding fields. This class performs common preflight checks
    before calling the provider-specific lookup. It makes no network requests.
    """

    def __init__(
        self,
        *,
        clock: Callable[[], datetime] | None = None,
        monotonic_clock: Callable[[], float] | None = None,
        max_lease_lifetime: timedelta = timedelta(seconds=60),
    ) -> None:
        if max_lease_lifetime <= timedelta(0):
            raise ValueError("max_lease_lifetime must be positive")
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._monotonic_clock = monotonic_clock or time.monotonic
        self._max_lease_lifetime = max_lease_lifetime

    def resolve(
        self,
        reference: CredentialReference,
        *,
        assessment_id: str,
        target_origin: str | AnyHttpUrl,
        purpose: CredentialPurpose,
        fixture_id: str,
    ) -> CredentialLease:
        """Validate caller and provider bindings, then return a short lease.

        All failures use generic diagnostics so provider data or secret values
        are not echoed. The provider lookup occurs only after input, ownership,
        origin, purpose, and reference-expiry checks pass.
        """

        now = self._clock()
        if now.tzinfo is None or now.utcoffset() is None:
            raise ScannerConfigurationError("credential clock must return a timezone-aware time")
        now = now.astimezone(timezone.utc)
        try:
            expected_origin = _origin_key(target_origin)
        except (TypeError, ValueError):
            raise ScannerConfigurationError("credential target origin is invalid") from None

        if reference.assessment_id != assessment_id:
            raise ScannerConfigurationError("credential reference is not valid for this assessment")
        if _origin_key(reference.target_origin) != expected_origin:
            raise ScannerConfigurationError("credential reference is not valid for this target")
        if reference.purpose != purpose:
            raise ScannerConfigurationError("credential reference is not valid for this purpose")
        if reference.expires_at <= now:
            raise ScannerConfigurationError("credential reference has expired")
        if not fixture_id or not _IDENTIFIER.fullmatch(fixture_id):
            raise ScannerConfigurationError("synthetic fixture binding is invalid")

        try:
            provider_lease = self._resolve_lease(reference)
            if not isinstance(provider_lease, CredentialLease):
                raise ValueError("invalid lease")
            # Revalidate even existing model instances: model_copy(update=...) bypasses
            # validation, including validation of its nested profile.
            lease = CredentialLease.model_validate(provider_lease)
            now = self._clock()
            monotonic_now = self._monotonic_clock()
            if now.tzinfo is None or now.utcoffset() is None:
                raise ValueError("invalid clock")
            now = now.astimezone(timezone.utc)
            if not isinstance(monotonic_now, (int, float)) or not math.isfinite(monotonic_now):
                raise ValueError("invalid monotonic clock")
        except Exception:
            # Provider errors may accidentally include secret-bearing details.
            raise ScannerConfigurationError("credential provider could not resolve the reference") from None

        profile = lease.synthetic_profile
        if (
            lease.reference_id != reference.reference_id
            or lease.assessment_id != assessment_id
            or _origin_key(lease.target_origin) != expected_origin
            or lease.purpose != purpose
            or profile.assessment_id != assessment_id
            or _origin_key(profile.target_origin) != expected_origin
            or profile.purpose != purpose
            or not profile.is_synthetic
            or profile.fixture_id != fixture_id
            or reference.expires_at <= now
            or profile.expires_at <= now
            or profile.expires_at > reference.expires_at
            or lease.expires_at <= now
            or lease.expires_at > profile.expires_at
            or lease.expires_at > reference.expires_at
            or lease.expires_at - now > self._max_lease_lifetime
        ):
            raise ScannerConfigurationError("credential lease does not match the authorized synthetic profile")
        object.__setattr__(lease, "_monotonic_deadline", monotonic_now + (lease.expires_at - now).total_seconds())
        object.__setattr__(lease, "_monotonic_clock", self._monotonic_clock)
        return lease

    def release(self, lease: CredentialLease) -> None:
        """Invalidate once, then run provider cleanup.

        Repeated releases are safe no-ops, including after cleanup raised. The
        lease becomes invalid before provider-specific cleanup begins.
        """

        with lease._lifecycle_lock:
            if lease._released:
                return
            object.__setattr__(lease, "_released", True)
        try:
            self._release(lease)
        except Exception:
            raise ScannerConfigurationError("credential provider could not release the lease") from None

    @abstractmethod
    def _release(self, lease: CredentialLease) -> None:
        """Perform provider-specific revocation or cleanup exactly once."""

    @abstractmethod
    def _resolve_lease(self, reference: CredentialReference) -> CredentialLease:
        """Resolve an opaque reference against provider-owned trusted records."""


def _validate_origin_url(value: AnyHttpUrl) -> None:
    if value.username is not None or value.password is not None:
        raise ValueError("credential origins must not contain user information")
    if value.path not in (None, "/") or value.query is not None or value.fragment is not None:
        raise ValueError("credential target must be an origin without path, query, or fragment")
    if "*" in value.host:
        raise ValueError("credential origins must name an exact hostname")


def _origin_key(value: str | AnyHttpUrl) -> tuple[str, str, int]:
    """Normalize an origin for exact scheme/host/effective-port comparison."""

    try:
        url = value if isinstance(value, AnyHttpUrl) else _HTTP_URL_ADAPTER.validate_python(value)
        _validate_origin_url(url)
    except Exception as exc:
        raise ValueError("invalid credential origin") from exc
    scheme = url.scheme.lower()
    host = url.host.lower().rstrip(".")
    port = url.port or (443 if scheme == "https" else 80)
    return scheme, host, port
