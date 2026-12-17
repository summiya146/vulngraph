
"""Test-only synthetic JWT signer for REST-4B2C.

This module must never be imported by production application code. It lives
exclusively under ``backend/tests/``; no component under ``backend/app/`` may
construct, sign, or alter synthetic test JWTs in this milestone.

Claim timings are the approved REST-4B2C decisions:
- VALID_CONTROL / INVALID_SIGNATURE / ALG_NONE / WRONG_ISSUER / WRONG_AUDIENCE:
  iat = now, exp = now + 300, no nbf.
- EXPIRED: iat = now - 360, exp = now - 60, valid signature.
- FUTURE_NBF: iat = now, nbf = now + 300, exp = now + 301. The 301-second
  lifetime is an explicitly approved one-second exception, exclusive to
  FUTURE_NBF.

The ALG_NONE variant is constructed manually (JSON + base64url) and never
touches PyJWT's none-algorithm key handling or the signing key source.

Known limitation (rest-jwt-design.md section 11): Python cannot guarantee
erasure of immutable token strings or key copies. Safeguards are short handoff
lifetime capped by the credential lease, no persistence, no caching in this
module, and redaction of all material in reprs and errors.
"""

from __future__ import annotations

import base64
import json
from abc import ABC, abstractmethod
from datetime import datetime, timedelta
from typing import Callable

import jwt

from app.core.credentials import (
    AssessmentAuthorizationStore,
    AssessmentCredentialAuthorization,
    CredentialLease,
    CredentialProvider,
    CredentialPurpose,
    CredentialReference,
    SyntheticCredentialProfile,
    TrustedFixtureConfigurationSource,
    TrustedFixtureRegistration,
)
from app.core.jwt_contracts import IssuedSyntheticJwt, JwtTestVariant
from app.scanners.exceptions import ScannerConfigurationError


ISSUER = "urn:vulngraph:rest4:issuer"
ISSUER_WRONG = "urn:vulngraph:rest4:issuer-wrong"
AUDIENCE = "urn:vulngraph:rest4:api"
AUDIENCE_WRONG = "urn:vulngraph:rest4:api-wrong"
SUBJECT = "vulngraph-rest4-synthetic"
LIFETIME_SECONDS = 300
FUTURE_NBF_EXCEPTION_SECONDS = 301
MIN_KEY_BYTES = 32


def _b64url(segment: bytes) -> str:
    """Base64url-encode without padding, per RFC 7515."""
    return base64.urlsafe_b64encode(segment).rstrip(b"=").decode("ascii")


def _encode_segment(value: object) -> str:
    """Compact JSON serialization encoded as base64url."""
    return _b64url(json.dumps(value, separators=(",", ":")).encode("utf-8"))


class SyntheticJwtKeySource(ABC):
    """Trusted contract for resolving a dedicated fixture signing key.

    Implementations return raw key bytes for an opaque key reference. The
    calling issuer validates the returned value; implementations must still
    never log, repr, or serialize key material.
    """

    __slots__ = ()

    @abstractmethod
    def load_key(self, key_reference: str) -> bytes:
        """Return the dedicated fixture signing key bytes for this reference."""

    def __repr__(self) -> str:
        return "SyntheticJwtKeySource(<redacted>)"

    def __str__(self) -> str:
        return "SyntheticJwtKeySource(<redacted>)"

    def __reduce_ex__(self, protocol: int) -> object:
        raise TypeError("SyntheticJwtKeySource cannot be serialized")


class InMemorySyntheticKeySource(SyntheticJwtKeySource):
    """Test-only in-memory key source; keys are supplied by test code only.

    ``load_key`` validates only that the reference resolves; the type and
    length of the returned value are validated by the calling issuer, so
    deliberately invalid values can be supplied by tests.
    """

    __slots__ = ("_mapping",)

    def __init__(self, mapping: dict[str, bytes]) -> None:
        if not isinstance(mapping, dict):
            raise TypeError("key mapping must be a dict")
        self._mapping = dict(mapping)

    def load_key(self, key_reference: str) -> bytes:
        if not isinstance(key_reference, str) or key_reference not in self._mapping:
            raise ScannerConfigurationError("synthetic signing key reference is unavailable")
        return self._mapping[key_reference]


class SyntheticJwtIssuer:
    """Builds only the fixed JwtTestVariant tokens; accepts no other input.

    The issuer accepts no claims, algorithms, keys, or token text from
    callers. ALG_NONE is built manually and never loads or validates a
    signing key; all six signed variants resolve and validate the fixture
    key before signing with HS256.
    """

    __slots__ = ("_key_source", "_clock")

    def __init__(
        self,
        *,
        key_source: SyntheticJwtKeySource,
        clock: Callable[[], datetime],
    ) -> None:
        if not isinstance(key_source, SyntheticJwtKeySource):
            raise ScannerConfigurationError("synthetic signing key source is required")
        if not callable(clock):
            raise ScannerConfigurationError("synthetic JWT clock is required")
        self._key_source = key_source
        self._clock = clock

    def build_token(self, *, variant: JwtTestVariant, key_reference: str) -> str:
        """Return one encoded synthetic token for the approved variant."""
        if not isinstance(variant, JwtTestVariant):
            raise ScannerConfigurationError("synthetic JWT variant is invalid")
        now = self._now_epoch()
        claims = self._claims_for(variant, now)
        if variant is JwtTestVariant.ALG_NONE:
            return self._unsigned_token(claims)
        key = self._load_and_validate_key(key_reference)
        token = self._sign_hs256(claims, key)
        if variant is JwtTestVariant.INVALID_SIGNATURE:
            return self._alter_signature(token)
        return token

    def _now_epoch(self) -> int:
        """Integer UTC Unix seconds derived from the injected clock."""
        try:
            now = self._clock()
            if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
                raise ValueError("clock must return a timezone-aware datetime")
            epoch = now.timestamp()
            if epoch != epoch or epoch in (float("inf"), float("-inf")):
                raise ValueError("clock must return a finite timestamp")
            return int(epoch)
        except ScannerConfigurationError:
            raise
        except Exception:
            raise ScannerConfigurationError("synthetic JWT clock is unavailable") from None

    def _claims_for(self, variant: JwtTestVariant, now: int) -> dict[str, object]:
        issuer = ISSUER_WRONG if variant is JwtTestVariant.WRONG_ISSUER else ISSUER
        audience = AUDIENCE_WRONG if variant is JwtTestVariant.WRONG_AUDIENCE else AUDIENCE
        if variant is JwtTestVariant.EXPIRED:
            issued_at = now - 360
            expires_at = now - 60
        elif variant is JwtTestVariant.FUTURE_NBF:
            issued_at = now
            expires_at = now + FUTURE_NBF_EXCEPTION_SECONDS
        else:
            issued_at = now
            expires_at = now + LIFETIME_SECONDS
        claims: dict[str, object] = {
            "iss": issuer,
            "aud": audience,
            "sub": SUBJECT,
            "iat": issued_at,
            "exp": expires_at,
        }
        if variant is JwtTestVariant.FUTURE_NBF:
            claims["nbf"] = now + LIFETIME_SECONDS
        return claims

    def _load_and_validate_key(self, key_reference: str) -> bytes:
        try:
            key = self._key_source.load_key(key_reference)
        except ScannerConfigurationError:
            raise
        except Exception:
            raise ScannerConfigurationError("synthetic signing key is unavailable") from None
        if isinstance(key, bool) or not isinstance(key, bytes) or len(key) < MIN_KEY_BYTES:
            raise ScannerConfigurationError("synthetic signing key is invalid")
        return key

    def _sign_hs256(self, claims: dict[str, object], key: bytes) -> str:
        try:
            return str(jwt.encode(claims, key, algorithm="HS256", headers={"typ": "JWT"}))
        except Exception:
            raise ScannerConfigurationError("synthetic JWT signing failed") from None

    def _unsigned_token(self, claims: dict[str, object]) -> str:
        """Build the canonical unsigned JWT manually: exactly ``h.p.``.

        This branch never touches PyJWT, the key source, or any key material.
        The signature segment is empty by construction.
        """
        try:
            header = _encode_segment({"alg": "none", "typ": "JWT"})
            payload = _encode_segment(claims)
            return f"{header}.{payload}."
        except Exception:
            raise ScannerConfigurationError("synthetic JWT signing failed") from None

    def _alter_signature(self, token: str) -> str:
        """Deterministically alter only the signature segment (approved method).

        The signature bytes are bitwise complemented and re-encoded; header and
        payload segments are untouched, so the token remains structurally valid
        but fails verification with the correct key.
        """
        try:
            parts = token.split(".")
            if len(parts) != 3 or not parts[2]:
                raise ValueError("token does not have three segments")
            padded = parts[2] + "=" * (-len(parts[2]) % 4)
            signature = base64.urlsafe_b64decode(padded.encode("ascii"))
            altered = bytes(byte ^ 0xFF for byte in signature)
            return ".".join((parts[0], parts[1], _b64url(altered)))
        except Exception:
            raise ScannerConfigurationError("synthetic JWT signing failed") from None

    def __repr__(self) -> str:
        return "SyntheticJwtIssuer(<redacted>)"

    def __str__(self) -> str:
        return "SyntheticJwtIssuer(<redacted>)"



class PyJwtIssuingCredentialProvider(CredentialProvider):
    """Test-only issuing provider; never wired into production composition."""

    _test_fixture_provider = True
    _jwt_issuance_enabled = True

    def __init__(
        self,
        *,
        fixture_configuration_source: TrustedFixtureConfigurationSource,
        authorization_store: AssessmentAuthorizationStore,
        issuer: SyntheticJwtIssuer,
        clock: Callable[[], datetime] | None = None,
        monotonic_clock: Callable[[], float] | None = None,
        max_lease_lifetime: timedelta = timedelta(seconds=60),
    ) -> None:
        if not isinstance(issuer, SyntheticJwtIssuer):
            raise ScannerConfigurationError("synthetic JWT issuer is required")
        self._issuer = issuer
        self.released_lease_ids: list[str] = []

        super().__init__(
            fixture_configuration_source=fixture_configuration_source,
            authorization_store=authorization_store,
            clock=clock,
            monotonic_clock=monotonic_clock,
            max_lease_lifetime=max_lease_lifetime,
        )

    def _release(self, lease: CredentialLease) -> None:
        """Record provider-specific cleanup for the test lease."""
        self.released_lease_ids.append(lease.lease_id)

    def _resolve_lease(
        self,
        reference: CredentialReference,
        registration: TrustedFixtureRegistration,
        authorization: AssessmentCredentialAuthorization,
    ) -> CredentialLease:
        """Build a lease exclusively from trusted provider records."""
        now = self._now_utc()

        profile = SyntheticCredentialProfile(
            profile_id=registration.synthetic_profile_id,
            assessment_id=authorization.assessment_id,
            target_origin=registration.target_origin,
            purpose=registration.purpose,
            expires_at=min(
                now + timedelta(minutes=2),
                authorization.expires_at,
                reference.expires_at,
            ),
            is_synthetic=True,
            fixture_id=registration.fixture_id,
        )

        return CredentialLease(
            lease_id="lease-rest4-test",
            reference_id=reference.reference_id,
            assessment_id=authorization.assessment_id,
            target_origin=registration.target_origin,
            purpose=registration.purpose,
            expires_at=min(
                now + timedelta(seconds=30),
                profile.expires_at,
            ),
            synthetic_profile=profile,
        )

    def _issue_synthetic_jwt(
        self,
        lease: CredentialLease,
        variant: JwtTestVariant,
        registration: TrustedFixtureRegistration,
        authorization: AssessmentCredentialAuthorization,
    ) -> IssuedSyntheticJwt:
        token = self._issuer.build_token(
            variant=variant,
            key_reference=registration.key_reference,
        )
        binding = lease._jwt_handoff_binding
        deadline = lease._monotonic_deadline

        if binding is None or deadline is None:
            raise ScannerConfigurationError("credential lease is unavailable")

        return IssuedSyntheticJwt(
            token,
            lease_binding=binding,
            lease_expires_at=deadline,
            ttl_seconds=300.0,
            monotonic_clock=self._monotonic_clock,
        )