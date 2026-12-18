
"""REST-4B2C provider tests: gated issuance with real signed tokens.

PyJWT claim validation is frozen to the same controlled instant ``NOW`` used
by the issuer's injected clock (imported from tests.test_credentials), so
verification results are deterministic and independent of the real system
date. Signature, exp, nbf, and iat verification remain fully enabled.
"""

from __future__ import annotations

import ast
import base64
import json
import pickle
import secrets
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, tzinfo
from pathlib import Path
from threading import Barrier

import jwt
import jwt.api_jwt
import pytest

from app.core.credentials import CredentialProvider
from app.core.jwt_contracts import IssuedSyntheticJwt, JwtTestVariant
from app.scanners.exceptions import ScannerConfigurationError
from tests.jwt_test_issuer import (
    AUDIENCE,
    ISSUER,
    InMemorySyntheticKeySource,
    PyJwtIssuingCredentialProvider,
    SyntheticJwtIssuer,
    SyntheticJwtKeySource,
)
from tests.test_credentials import (
    FakeAuthorizationStore,
    FakeFixtureSource,
    NOW,
    make_authorization,
    make_registration,
    make_reference,
    resolve,
)


KEY_REFERENCE = "opaque-key-reference"  # matches make_registration's default
KEY = secrets.token_bytes(32)


class FrozenDateTime(datetime):
    """Datetime subclass whose now() always returns NOW, for PyJWT verification.

    PyJWT 2.15.1 computes claim-validation time as
    ``datetime.now(tz=timezone.utc).timestamp()`` inside ``jwt.api_jwt``, so
    replacing the module-level ``datetime`` name freezes verification without
    disabling any exp/nbf/iat/iss/aud/signature checks.
    """

    @classmethod
    def now(cls, tz: tzinfo | None = None) -> "FrozenDateTime":
        return cls.fromtimestamp(NOW.timestamp(), tz=timezone.utc)


@pytest.fixture(autouse=True)
def freeze_jwt_verification_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Force PyJWT claim validation to evaluate against NOW, not the system clock."""
    monkeypatch.setattr(jwt.api_jwt, "datetime", FrozenDateTime)


class CountingIssuer(SyntheticJwtIssuer):
    """Issuer that records build attempts to prove gating order."""

    def __init__(self, **kwargs: object) -> None:
        super().__init__(**kwargs)  # type: ignore[arg-type]
        self.build_calls = 0

    def build_token(self, *, variant, key_reference) -> str:
        self.build_calls += 1
        return super().build_token(variant=variant, key_reference=key_reference)


def make_issuer() -> CountingIssuer:
    return CountingIssuer(
        key_source=InMemorySyntheticKeySource({KEY_REFERENCE: KEY}),
        clock=lambda: NOW,
    )


def make_provider(issuer: SyntheticJwtIssuer | None = None) -> PyJwtIssuingCredentialProvider:
    return PyJwtIssuingCredentialProvider(
        fixture_configuration_source=FakeFixtureSource((make_registration(),)),
        authorization_store=FakeAuthorizationStore((make_authorization(),)),
        issuer=issuer or make_issuer(),
        clock=lambda: NOW,
    )


def decode_payload(token: str) -> dict:
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode((part + "=" * (-len(part) % 4)).encode("ascii")))


EXPECTED_OUTCOMES: dict[JwtTestVariant, type[Exception] | None] = {
    JwtTestVariant.VALID_CONTROL: None,
    JwtTestVariant.INVALID_SIGNATURE: jwt.InvalidSignatureError,
    JwtTestVariant.ALG_NONE: jwt.InvalidAlgorithmError,
    JwtTestVariant.EXPIRED: jwt.ExpiredSignatureError,
    JwtTestVariant.FUTURE_NBF: jwt.ImmatureSignatureError,
    JwtTestVariant.WRONG_ISSUER: jwt.InvalidIssuerError,
    JwtTestVariant.WRONG_AUDIENCE: jwt.InvalidAudienceError,
}


@pytest.mark.parametrize("variant", list(JwtTestVariant))
def test_provider_issues_each_approved_variant_through_the_gates(variant: JwtTestVariant) -> None:
    provider = make_provider()
    lease = resolve(provider)

    handoff = provider.issue_synthetic_jwt(lease, variant=variant)

    # Provider gates passed and the handoff is one-use.
    assert isinstance(handoff, IssuedSyntheticJwt)
    token = handoff.consume()
    assert token.count(".") == 2
    with pytest.raises(RuntimeError, match="unavailable"):
        handoff.consume()

    # Verification: every variant produces its approved expected outcome.
    expected = EXPECTED_OUTCOMES[variant]
    if expected is None:
        payload = jwt.decode(
            token,
            KEY,
            algorithms=["HS256"],
            audience=AUDIENCE,
            issuer=ISSUER,
            leeway=0,
        )
        assert payload["sub"] == "vulngraph-rest4-synthetic"
    else:
        with pytest.raises(expected):
            jwt.decode(
                token,
                KEY,
                algorithms=["HS256"],
                audience=AUDIENCE,
                issuer=ISSUER,
                leeway=0,
            )


def test_alg_none_passes_all_gates_without_touching_the_key_source() -> None:
    calls: list[str] = []

    class RecordingSource(SyntheticJwtKeySource):
        def load_key(self, key_reference: str) -> bytes:
            calls.append(key_reference)
            raise AssertionError("key source must not be used for ALG_NONE")

    provider = make_provider(issuer=SyntheticJwtIssuer(key_source=RecordingSource(), clock=lambda: NOW))
    lease = resolve(provider)

    handoff = provider.issue_synthetic_jwt(lease, variant=JwtTestVariant.ALG_NONE)
    assert handoff.consume().endswith(".")
    assert calls == []


def test_no_production_module_imports_pyjwt_or_the_test_issuer() -> None:
    app_dir = Path(__file__).resolve().parents[1] / "app"
    forbidden_modules = {"jwt"}
    forbidden_names = {
        "jwt_test_issuer",
        "SyntheticJwtIssuer",
        "PyJwtIssuingCredentialProvider",
        "InMemorySyntheticKeySource",
        "SyntheticJwtKeySource",
    }
    violations: list[str] = []

    for source in sorted(app_dir.rglob("*.py")):
        tree = ast.parse(source.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] in forbidden_modules or alias.name in forbidden_names:
                        violations.append(f"{source.name}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                if module.split(".")[0] in forbidden_modules or module in forbidden_names:
                    violations.append(f"{source.name}: from {module} import ...")

    assert violations == []
    assert CredentialProvider._jwt_issuance_enabled is False  # base stays disabled


@pytest.mark.parametrize("failure", ["revoked", "disabled", "expired", "missing"])
def test_revoked_or_invalid_authorization_blocks_signing(failure: str) -> None:
    issuer = make_issuer()
    provider = make_provider(issuer=issuer)
    lease = resolve(provider)
    if failure == "revoked":
        provider._authorization_store.records = (make_authorization(revoked_at=NOW),)
    elif failure == "disabled":
        provider._authorization_store.records = (make_authorization(enabled=False),)
    elif failure == "expired":
        provider._authorization_store.records = (
            make_authorization(expires_at=datetime(2026, 12, 12, 11, 0, tzinfo=timezone.utc)),
        )
    else:
        provider._authorization_store.records = ()

    with pytest.raises(ScannerConfigurationError):
        provider.issue_synthetic_jwt(lease, variant=JwtTestVariant.VALID_CONTROL)
    assert issuer.build_calls == 0  # signing never started


def test_concurrent_issuance_produces_exactly_one_real_token() -> None:
    provider = make_provider()
    lease = resolve(provider)
    workers = 10
    barrier = Barrier(workers)

    def issue() -> str | None:
        barrier.wait()
        try:
            return provider.issue_synthetic_jwt(lease, variant=JwtTestVariant.VALID_CONTROL).consume()
        except (ScannerConfigurationError, RuntimeError):
            return None

    with ThreadPoolExecutor(max_workers=workers) as executor:
        results = list(executor.map(lambda _: issue(), range(workers)))

    tokens = [result for result in results if result is not None]
    assert len(tokens) == 1
    jwt.decode(tokens[0], KEY, algorithms=["HS256"], audience=AUDIENCE, issuer=ISSUER, leeway=0)
    with pytest.raises(ScannerConfigurationError, match="attempt is unavailable"):
        provider.issue_synthetic_jwt(lease, variant=JwtTestVariant.VALID_CONTROL)


def test_handoff_is_bound_one_use_and_invalidated_by_release() -> None:
    provider = make_provider()
    lease = resolve(provider)
    handoff = provider.issue_synthetic_jwt(lease, variant=JwtTestVariant.VALID_CONTROL)

    assert handoff._is_bound_to(lease._jwt_handoff_binding)
    assert isinstance(handoff.consume(), str)
    with pytest.raises(RuntimeError, match="unavailable"):
        handoff.consume()

    lease_two = resolve(provider)
    handoff_two = provider.issue_synthetic_jwt(lease_two, variant=JwtTestVariant.VALID_CONTROL)
    provider.release(lease_two)
    with pytest.raises(RuntimeError, match="unavailable"):
        handoff_two.consume()


def test_provider_cannot_release_another_providers_lease() -> None:
    first = make_provider()
    second = make_provider()
    lease = resolve(first)
    handoff = first.issue_synthetic_jwt(lease, variant=JwtTestVariant.VALID_CONTROL)

    with pytest.raises(ScannerConfigurationError, match="lease is unavailable"):
        second.release(lease)

    assert handoff._token is not None
    first.release(lease)
    assert handoff._token is None


def test_no_token_key_or_reference_material_escapes_presentations() -> None:
    provider = make_provider()
    lease = resolve(provider)
    handoff = provider.issue_synthetic_jwt(lease, variant=JwtTestVariant.VALID_CONTROL)
    token = handoff.consume()

    # Handoff: token never appears in repr, str, or pickle output.
    assert token not in repr(handoff) and token not in str(handoff)
    with pytest.raises(TypeError, match="cannot be serialized"):
        pickle.dumps(handoff)

    # Provider: no token, key bytes, or key reference in any presentation.
    for presentation in (repr(provider), str(provider)):
        assert token not in presentation
        assert KEY_REFERENCE not in presentation
        assert str(KEY) not in presentation and repr(KEY) not in presentation

    # Issuer and key source via the provider: same guarantees.
    issuer = provider._issuer
    for presentation in (repr(issuer), str(issuer), repr(issuer._key_source), str(issuer._key_source)):
        assert KEY_REFERENCE not in presentation
        assert str(KEY) not in presentation and repr(KEY) not in presentation


def test_invalid_signature_variant_differs_only_in_signature_through_provider() -> None:
    provider = make_provider()
    control = provider.issue_synthetic_jwt(
        resolve(provider), variant=JwtTestVariant.VALID_CONTROL
    ).consume()
    altered = provider.issue_synthetic_jwt(
        resolve(provider), variant=JwtTestVariant.INVALID_SIGNATURE
    ).consume()

    control_parts, altered_parts = control.split("."), altered.split(".")
    assert altered_parts[0] == control_parts[0]
    assert altered_parts[1] == control_parts[1]
    assert altered_parts[2] != control_parts[2]
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(altered, KEY, algorithms=["HS256"], leeway=0)


def test_faulty_key_source_consumes_the_attempt_and_redacts_the_error() -> None:
    class FailingSource(InMemorySyntheticKeySource):
        def load_key(self, key_reference: str) -> bytes:
            raise RuntimeError(f"secret key reference {key_reference}")

    provider = make_provider(
        issuer=SyntheticJwtIssuer(key_source=FailingSource({KEY_REFERENCE: KEY}), clock=lambda: NOW)
    )
    lease = resolve(provider)

    with pytest.raises(ScannerConfigurationError, match="issuance failed") as error:
        provider.issue_synthetic_jwt(lease, variant=JwtTestVariant.VALID_CONTROL)
    assert KEY_REFERENCE not in str(error.value)
    with pytest.raises(ScannerConfigurationError, match="attempt is unavailable"):
        provider.issue_synthetic_jwt(lease, variant=JwtTestVariant.VALID_CONTROL)


def test_short_key_from_source_fails_closed_and_consumes_the_attempt() -> None:
    provider = make_provider(
        issuer=SyntheticJwtIssuer(
            key_source=InMemorySyntheticKeySource({KEY_REFERENCE: secrets.token_bytes(16)}),
            clock=lambda: NOW,
        )
    )
    lease = resolve(provider)

    with pytest.raises(ScannerConfigurationError, match="issuance failed"):
        provider.issue_synthetic_jwt(lease, variant=JwtTestVariant.WRONG_ISSUER)
    with pytest.raises(ScannerConfigurationError, match="attempt is unavailable"):
        provider.issue_synthetic_jwt(lease, variant=JwtTestVariant.WRONG_ISSUER)
