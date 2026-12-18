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
import weakref
from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from typing import Callable, Sequence

from pydantic import AnyHttpUrl, BaseModel, ConfigDict, Field, PrivateAttr, StrictBool, TypeAdapter, field_validator

from app.core.jwt_contracts import IssuedSyntheticJwt, JwtTestVariant, LeaseValidityBinding
from app.core.sensitive_diagnostics import discard_exception_details
from app.scanners.exceptions import ScannerConfigurationError


_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_HTTP_URL_ADAPTER = TypeAdapter(AnyHttpUrl)


class CredentialPurpose(StrEnum):
    """Purpose labels are explicit and cannot be repurposed by a caller."""

    JWT_TEST_SIGNING = "jwt_test_signing"


class FixtureConfigurationKind(StrEnum):
    """Configuration provenance expected from the selected source adapter."""

    DEPLOYMENT = "deployment"
    TEST_ONLY = "test_only"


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


class TrustedFixtureRegistration(BaseModel):
    """Non-secret fixture metadata loaded only through trusted configuration."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
        revalidate_instances="always",
        hide_input_in_errors=True,
    )

    fixture_id: str = Field(min_length=1, max_length=128)
    target_origin: AnyHttpUrl = Field(description="Exact canonical HTTP(S) origin for this deployment.")
    deployment_id: str = Field(min_length=1, max_length=128)
    enabled: StrictBool
    synthetic_profile_id: str = Field(min_length=1, max_length=128)
    purpose: CredentialPurpose
    key_reference: str = Field(
        min_length=1,
        max_length=256,
        repr=False,
        exclude=True,
        description="Opaque provider-internal reference to the dedicated fixture key.",
    )

    @field_validator("fixture_id", "deployment_id", "synthetic_profile_id", "key_reference")
    @classmethod
    def validate_registration_identifiers(cls, value: str) -> str:
        if not _IDENTIFIER.fullmatch(value):
            raise ValueError("fixture registration identifiers must use the approved format")
        return value

    @field_validator("target_origin")
    @classmethod
    def require_exact_origin(cls, value: AnyHttpUrl) -> AnyHttpUrl:
        _validate_origin_url(value)
        return value

    @field_validator("purpose")
    @classmethod
    def require_jwt_test_purpose(cls, value: CredentialPurpose) -> CredentialPurpose:
        if value is not CredentialPurpose.JWT_TEST_SIGNING:
            raise ValueError("fixture registrations are limited to JWT_TEST_SIGNING")
        return value


class AssessmentCredentialAuthorization(BaseModel):
    """Current assessment grant for one trusted synthetic fixture profile."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True, revalidate_instances="always")

    authorization_id: str = Field(min_length=1, max_length=128)
    assessment_id: str = Field(min_length=1, max_length=128)
    fixture_id: str = Field(min_length=1, max_length=128)
    target_origin: AnyHttpUrl
    purpose: CredentialPurpose
    synthetic_profile_id: str = Field(min_length=1, max_length=128)
    expires_at: datetime
    enabled: StrictBool
    revoked_at: datetime | None = None

    @field_validator("authorization_id", "assessment_id", "fixture_id", "synthetic_profile_id")
    @classmethod
    def validate_authorization_identifiers(cls, value: str) -> str:
        if not _IDENTIFIER.fullmatch(value):
            raise ValueError("authorization identifiers must use the approved format")
        return value

    @field_validator("target_origin")
    @classmethod
    def require_exact_origin(cls, value: AnyHttpUrl) -> AnyHttpUrl:
        _validate_origin_url(value)
        return value

    @field_validator("purpose")
    @classmethod
    def require_jwt_test_purpose(cls, value: CredentialPurpose) -> CredentialPurpose:
        if value is not CredentialPurpose.JWT_TEST_SIGNING:
            raise ValueError("assessment authorization is limited to JWT_TEST_SIGNING")
        return value

    @field_validator("expires_at", "revoked_at")
    @classmethod
    def require_aware_authorization_times(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("authorization timestamps must include a timezone")
        return value.astimezone(timezone.utc)


class TrustedFixtureConfigurationSource(ABC):
    """Boundary to deployment-owned fixture configuration.

    Implementations are supplied by trusted application composition, not by
    scan input. Returning a valid Pydantic model does not itself make the
    source trusted; the deployment wiring must select the authoritative source.
    """

    @property
    @abstractmethod
    def configuration_kind(self) -> FixtureConfigurationKind:
        """Declare whether this source is deployment-backed or test-only."""

    @abstractmethod
    def load_fixture_registrations(self) -> Sequence[TrustedFixtureRegistration]:
        """Load current registrations from the configured trusted source."""


class AssessmentAuthorizationStore(ABC):
    """Authoritative, current lookup for assessment grants and revocations."""

    @abstractmethod
    def load_current_authorizations(
        self,
        *,
        assessment_id: str,
        target_origin: str | AnyHttpUrl,
        purpose: CredentialPurpose,
    ) -> Sequence[AssessmentCredentialAuthorization]:
        """Return all current candidates so the provider can reject ambiguity."""


class _TrustedFixtureRegistry:
    """Provider-owned view over a trusted source; never accepts raw models."""

    def __init__(
        self,
        source: TrustedFixtureConfigurationSource,
        *,
        allow_test_only: bool,
    ) -> None:
        if not isinstance(source, TrustedFixtureConfigurationSource):
            raise ScannerConfigurationError("trusted fixture configuration source is required")
        try:
            configuration_kind = source.configuration_kind
        except Exception:
            raise ScannerConfigurationError("trusted fixture configuration is unavailable") from None
        if configuration_kind not in (FixtureConfigurationKind.DEPLOYMENT, FixtureConfigurationKind.TEST_ONLY):
            raise ScannerConfigurationError("trusted fixture configuration kind is invalid")
        if configuration_kind is FixtureConfigurationKind.TEST_ONLY and not allow_test_only:
            raise ScannerConfigurationError("test-only fixture configuration is not accepted by this provider")
        self._source = source

    def select(self, target_origin: str | AnyHttpUrl) -> TrustedFixtureRegistration:
        try:
            records = self._source.load_fixture_registrations()
            registrations = tuple(TrustedFixtureRegistration.model_validate(record) for record in records)
        except Exception:
            raise ScannerConfigurationError("trusted fixture configuration is unavailable") from None
        matching = tuple(
            record for record in registrations
            if _origin_key(record.target_origin) == _origin_key(target_origin)
        )
        if len(matching) != 1:
            raise ScannerConfigurationError("trusted fixture registration is missing or ambiguous")
        registration = matching[0]
        if not registration.enabled or not registration.key_reference:
            raise ScannerConfigurationError("trusted fixture registration is disabled or incomplete")
        return registration


class SyntheticCredentialProfile(BaseModel):
    """Non-secret metadata proving a credential is fixture-bound and synthetic."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True, revalidate_instances="always")

    profile_id: str = Field(min_length=1, max_length=128, description="Opaque synthetic profile identifier.")
    assessment_id: str = Field(min_length=1, max_length=128, description="Assessment allowed to use the profile.")
    target_origin: AnyHttpUrl = Field(description="Exact fixture origin allowed by the profile.")
    purpose: CredentialPurpose = Field(description="Purpose authorized by the profile.")
    expires_at: datetime = Field(description="UTC expiry of the profile authorization.")
    is_synthetic: StrictBool = Field(description="Must be true for this initial fixture-only credential contract.")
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
    _provider_identity: weakref.ReferenceType[object] | None = PrivateAttr(default=None)
    _issuance_lock: threading.RLock = PrivateAttr(default_factory=threading.RLock)
    _issuance_attempted: bool = PrivateAttr(default=False)
    _jwt_handoff_binding: LeaseValidityBinding | None = PrivateAttr(default=None)
    _jwt_handoffs: list[IssuedSyntheticJwt] = PrivateAttr(default_factory=list)

    def is_valid(self) -> bool:
        """Return whether this in-process lease remains usable."""

        with self._lifecycle_lock:
            if self._released or self._monotonic_deadline is None or self._monotonic_clock is None:
                return False
            deadline = self._monotonic_deadline
            monotonic_clock = self._monotonic_clock
        try:
            now = monotonic_clock()
            if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
                return False
            return now < deadline
        except Exception:
            return False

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

    _test_fixture_provider = False
    _jwt_issuance_enabled = False

    def __init__(
        self,
        *,
        fixture_configuration_source: TrustedFixtureConfigurationSource,
        authorization_store: AssessmentAuthorizationStore,
        clock: Callable[[], datetime] | None = None,
        monotonic_clock: Callable[[], float] | None = None,
        max_lease_lifetime: timedelta = timedelta(seconds=60),
    ) -> None:
        if max_lease_lifetime <= timedelta(0):
            raise ValueError("max_lease_lifetime must be positive")
        self._fixture_registry = _TrustedFixtureRegistry(
            fixture_configuration_source,
            allow_test_only=self._test_fixture_provider,
        )
        if not isinstance(authorization_store, AssessmentAuthorizationStore):
            raise ScannerConfigurationError("assessment authorization store is required")
        self._authorization_store = authorization_store
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._monotonic_clock = monotonic_clock or time.monotonic
        self._max_lease_lifetime = max_lease_lifetime
        self._provider_identity = weakref.ref(self)

    def resolve(
        self,
        reference: CredentialReference,
        *,
        assessment_id: str,
        target_origin: str | AnyHttpUrl,
        purpose: CredentialPurpose,
    ) -> CredentialLease:
        """Select trusted fixture configuration and resolve a short lease.

        ``fixture_id`` is intentionally not a caller argument. The provider
        selects the registration by exact requested origin and validates all
        reference and lease metadata against independently loaded records.
        """
        now = self._now_utc()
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

        registration = self._fixture_registry.select(target_origin)
        if registration.purpose is not purpose:
            raise ScannerConfigurationError("trusted fixture is not approved for this purpose")
        authorization = self._load_current_authorization(
            assessment_id=assessment_id,
            target_origin=target_origin,
            purpose=purpose,
            registration=registration,
            now=now,
        )

        resolve_failure: Exception | None = None
        try:
            provider_lease = self._resolve_lease(reference, registration, authorization)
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
            if (
                isinstance(monotonic_now, bool)
                or not isinstance(monotonic_now, (int, float))
                or not math.isfinite(monotonic_now)
            ):
                raise ValueError("invalid monotonic clock")
        except Exception as exc:
            resolve_failure = exc
        if resolve_failure is not None:
            # Provider errors may include credentials in diagnostics and frames.
            discard_exception_details(resolve_failure)
            resolve_failure = None
            raise ScannerConfigurationError("credential provider could not resolve the reference")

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
            or profile.fixture_id != registration.fixture_id
            or profile.profile_id != registration.synthetic_profile_id
            or authorization.synthetic_profile_id != profile.profile_id
            or reference.expires_at <= now
            or profile.expires_at <= now
            or profile.expires_at > authorization.expires_at
            or profile.expires_at > reference.expires_at
            or lease.expires_at <= now
            or lease.expires_at > profile.expires_at
            or lease.expires_at > authorization.expires_at
            or lease.expires_at > reference.expires_at
            or lease.expires_at - now > self._max_lease_lifetime
        ):
            raise ScannerConfigurationError("credential lease does not match the authorized synthetic profile")
        object.__setattr__(lease, "_monotonic_deadline", monotonic_now + (lease.expires_at - now).total_seconds())
        object.__setattr__(lease, "_monotonic_clock", self._monotonic_clock)
        object.__setattr__(lease, "_provider_identity", self._provider_identity)
        object.__setattr__(lease, "_issuance_lock", threading.RLock())
        object.__setattr__(lease, "_issuance_attempted", False)
        object.__setattr__(lease, "_jwt_handoff_binding", LeaseValidityBinding(lease.is_valid))
        # Close the lookup race: current fixture/authorization state is read
        # again after lease creation before returning it.
        self.validate_lease_authorization(lease)
        return lease

    def validate_lease_authorization(self, lease: CredentialLease) -> None:
        """Recheck current trusted registration and authorization for a lease.

        Issuance must call this immediately before token creation. Cached lease
        metadata alone never preserves authorization after revocation or
        fixture disablement.
        """
        if not isinstance(lease, CredentialLease) or not lease.is_valid():
            raise ScannerConfigurationError("credential lease is unavailable")
        self._validate_lease_bindings(lease)
        self._load_lease_authorization_context(lease)

    def _validate_lease_bindings(self, lease: CredentialLease) -> None:
        profile = lease.synthetic_profile
        try:
            valid = (
                lease.assessment_id == profile.assessment_id
                and _origin_key(lease.target_origin) == _origin_key(profile.target_origin)
                and lease.purpose is CredentialPurpose.JWT_TEST_SIGNING
                and profile.purpose is lease.purpose
                and profile.is_synthetic
            )
        except Exception:
            valid = False
        if not valid:
            raise ScannerConfigurationError("credential lease bindings are invalid")

    def _load_lease_authorization_context(
        self, lease: CredentialLease
    ) -> tuple[TrustedFixtureRegistration, AssessmentCredentialAuthorization]:
        now = self._now_utc()
        profile = lease.synthetic_profile
        if (
            lease.expires_at <= now
            or profile.expires_at <= now
            or lease.expires_at > profile.expires_at
        ):
            raise ScannerConfigurationError("credential lease is unavailable")
        registration = self._fixture_registry.select(lease.target_origin)
        if (
            registration.fixture_id != profile.fixture_id
            or registration.synthetic_profile_id != profile.profile_id
            or registration.purpose is not lease.purpose
            or _origin_key(registration.target_origin) != _origin_key(lease.target_origin)
        ):
            raise ScannerConfigurationError("credential lease does not match the trusted fixture")
        authorization = self._load_current_authorization(
            assessment_id=lease.assessment_id,
            target_origin=lease.target_origin,
            purpose=lease.purpose,
            registration=registration,
            now=now,
        )
        if (
            authorization.synthetic_profile_id != profile.profile_id
            or lease.expires_at > authorization.expires_at
            or profile.expires_at > authorization.expires_at
        ):
            raise ScannerConfigurationError("credential lease authorization is no longer valid")
        return registration, authorization

    def issue_synthetic_jwt(
        self,
        lease: CredentialLease,
        *,
        variant: JwtTestVariant,
    ) -> IssuedSyntheticJwt:
        """Issue one approved synthetic JWT handoff through an enabled provider.

        The base provider is disabled. This method accepts no claims, keys,
        algorithms, signing input, or caller-supplied token material.
        """
        if not isinstance(variant, JwtTestVariant):
            raise ScannerConfigurationError("synthetic JWT variant is invalid")
        if not isinstance(lease, CredentialLease):
            raise ScannerConfigurationError("credential lease is unavailable")
        if lease._provider_identity is None or lease._provider_identity() is not self:
            raise ScannerConfigurationError("credential lease is unavailable")
        if self._jwt_issuance_enabled is not True:
            raise ScannerConfigurationError("synthetic JWT issuance is disabled")

        with lease._issuance_lock:
            # Reject expiry/release before reading current fixture or grant data.
            if not lease.is_valid():
                raise ScannerConfigurationError("credential lease is unavailable")
            if lease._issuance_attempted:
                raise ScannerConfigurationError("synthetic JWT issuance attempt is unavailable")
            self._validate_lease_bindings(lease)

            authorization_failure: Exception | None = None
            try:
                registration, authorization = self._load_lease_authorization_context(lease)
            except ScannerConfigurationError:
                raise
            except Exception as exc:
                authorization_failure = exc
            if authorization_failure is not None:
                discard_exception_details(authorization_failure)
                authorization_failure = None
                raise ScannerConfigurationError("synthetic JWT authorization is unavailable")

            if not lease.is_valid() or lease.expires_at <= self._now_utc():
                raise ScannerConfigurationError("credential lease is unavailable")

            # Consume the single attempt before trusted provider code runs. A
            # failing hook cannot be retried using the same lease.
            object.__setattr__(lease, "_issuance_attempted", True)
            issue_failure: Exception | None = None
            try:
                handoff = self._issue_synthetic_jwt(lease, variant, registration, authorization)
            except Exception as exc:
                issue_failure = exc
            if issue_failure is not None:
                discard_exception_details(issue_failure)
                issue_failure = None
                raise ScannerConfigurationError("synthetic JWT issuance failed")
            if not isinstance(handoff, IssuedSyntheticJwt):
                raise ScannerConfigurationError("synthetic JWT issuance returned an invalid handoff")
            binding = lease._jwt_handoff_binding
            deadline = lease._monotonic_deadline
            if (
                binding is None
                or deadline is None
                or not handoff._is_bound_to(binding)
                or handoff.expires_at > deadline
                or not lease.is_valid()
            ):
                handoff.invalidate()
                raise ScannerConfigurationError("synthetic JWT handoff is not bound to this lease")
            lease._jwt_handoffs.append(handoff)
            return handoff

    def _load_current_authorization(
        self,
        *,
        assessment_id: str,
        target_origin: str | AnyHttpUrl,
        purpose: CredentialPurpose,
        registration: TrustedFixtureRegistration,
        now: datetime,
    ) -> AssessmentCredentialAuthorization:
        authorization_load_failure: Exception | None = None
        try:
            candidates = self._authorization_store.load_current_authorizations(
                assessment_id=assessment_id,
                target_origin=target_origin,
                purpose=purpose,
            )
            records = tuple(AssessmentCredentialAuthorization.model_validate(item) for item in candidates)
        except Exception as exc:
            authorization_load_failure = exc
        if authorization_load_failure is not None:
            discard_exception_details(authorization_load_failure)
            authorization_load_failure = None
            raise ScannerConfigurationError("current assessment authorization is unavailable")

        matching = tuple(
            item for item in records
            if item.assessment_id == assessment_id
            and item.fixture_id == registration.fixture_id
            and _origin_key(item.target_origin) == _origin_key(target_origin)
            and item.purpose is purpose
        )
        if len(matching) != 1:
            raise ScannerConfigurationError("assessment authorization is missing or ambiguous")
        authorization = matching[0]
        if (
            not authorization.enabled
            or authorization.revoked_at is not None
            or authorization.expires_at <= now
            or authorization.synthetic_profile_id != registration.synthetic_profile_id
            or authorization.fixture_id != registration.fixture_id
        ):
            raise ScannerConfigurationError("assessment authorization is disabled, revoked or expired")
        return authorization

    def _now_utc(self) -> datetime:
        try:
            now = self._clock()
            if now.tzinfo is None or now.utcoffset() is None:
                raise ValueError("naive clock")
            return now.astimezone(timezone.utc)
        except Exception:
            raise ScannerConfigurationError("credential authorization clock is unavailable") from None

    def release(self, lease: CredentialLease) -> None:
        """Invalidate once, then run provider cleanup.

        Repeated releases are safe no-ops, including after cleanup raised. The
        lease becomes invalid before provider-specific cleanup begins.
        """

        if (
            not isinstance(lease, CredentialLease)
            or lease._provider_identity is None
            or lease._provider_identity() is not self
        ):
            raise ScannerConfigurationError("credential lease is unavailable")

        with lease._issuance_lock:
            with lease._lifecycle_lock:
                if lease._released:
                    return
                object.__setattr__(lease, "_released", True)
            handoffs = tuple(lease._jwt_handoffs)
            lease._jwt_handoffs.clear()
            for handoff in handoffs:
                handoff.invalidate()
        release_failure: Exception | None = None
        try:
            self._release(lease)
        except Exception as exc:
            release_failure = exc
        if release_failure is not None:
            discard_exception_details(release_failure)
            release_failure = None
            raise ScannerConfigurationError("credential provider could not release the lease")

    @abstractmethod
    def _release(self, lease: CredentialLease) -> None:
        """Perform provider-specific revocation or cleanup exactly once."""

    @abstractmethod
    def _resolve_lease(
        self,
        reference: CredentialReference,
        registration: TrustedFixtureRegistration,
        authorization: AssessmentCredentialAuthorization,
    ) -> CredentialLease:
        """Resolve an opaque reference against provider-owned trusted records."""

    def _issue_synthetic_jwt(
        self,
        lease: CredentialLease,
        variant: JwtTestVariant,
        registration: TrustedFixtureRegistration,
        authorization: AssessmentCredentialAuthorization,
    ) -> IssuedSyntheticJwt:
        """Trusted provider hook; the base implementation never issues a JWT."""
        raise ScannerConfigurationError("synthetic JWT issuance is disabled")


def _validate_origin_url(value: AnyHttpUrl) -> None:
    if value.scheme.lower() not in {"http", "https"}:
        raise ValueError("credential origins must use HTTP or HTTPS")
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
