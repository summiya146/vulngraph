
"""REST-4B2C issuer tests: claims, key validation, alteration, redaction.

PyJWT claim validation is frozen to the same controlled instant ``NOW`` used
by the issuer's injected clock, so expiry/not-before results are deterministic
and independent of the real system date. Signature, exp, nbf, and iat
verification remain fully enabled; no verification option is disabled.
"""

from __future__ import annotations

import base64
import inspect
import json
import pickle
import secrets
from datetime import datetime, timezone, tzinfo
from typing import cast

import jwt
import jwt.api_jwt
import pytest

from app.core.jwt_contracts import JwtTestVariant
from app.scanners.exceptions import ScannerConfigurationError
from tests.jwt_test_issuer import (
    AUDIENCE,
    AUDIENCE_WRONG,
    ISSUER,
    ISSUER_WRONG,
    SUBJECT,
    InMemorySyntheticKeySource,
    SyntheticJwtIssuer,
    SyntheticJwtKeySource,
)


NOW = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)
NOW_EPOCH = int(NOW.timestamp())
KEY = secrets.token_bytes(32)
KEY_REFERENCE = "opaque-key-reference"
WRONG_KEY = secrets.token_bytes(32)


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


def make_issuer(key: object = KEY, *, clock=None) -> SyntheticJwtIssuer:
    # The supplied value is passed through even when it is not valid key
    # material (the cast is a static hint only and does not convert or
    # validate the runtime value), so invalid-type tests exercise the
    # issuer's bytes-only key validation rather than missing-reference
    # handling.
    return SyntheticJwtIssuer(
        key_source=InMemorySyntheticKeySource({KEY_REFERENCE: cast(bytes, key)}),
        clock=clock or (lambda: NOW),
    )


def build(issuer: SyntheticJwtIssuer, variant: JwtTestVariant) -> str:
    return issuer.build_token(variant=variant, key_reference=KEY_REFERENCE)


def decode_segment(token: str, index: int) -> dict:
    part = token.split(".")[index]
    padded = part + "=" * (-len(part) % 4)
    return json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))


def verify(token: str, key: bytes = KEY) -> dict:
    return jwt.decode(token, key, algorithms=["HS256"], audience=AUDIENCE, issuer=ISSUER, leeway=0)


EXPECTED_TIMINGS = {
    JwtTestVariant.VALID_CONTROL: (NOW_EPOCH, NOW_EPOCH + 300, None),
    JwtTestVariant.INVALID_SIGNATURE: (NOW_EPOCH, NOW_EPOCH + 300, None),
    JwtTestVariant.ALG_NONE: (NOW_EPOCH, NOW_EPOCH + 300, None),
    JwtTestVariant.EXPIRED: (NOW_EPOCH - 360, NOW_EPOCH - 60, None),
    JwtTestVariant.FUTURE_NBF: (NOW_EPOCH, NOW_EPOCH + 301, NOW_EPOCH + 300),
    JwtTestVariant.WRONG_ISSUER: (NOW_EPOCH, NOW_EPOCH + 300, None),
    JwtTestVariant.WRONG_AUDIENCE: (NOW_EPOCH, NOW_EPOCH + 300, None),
}

EXPECTED_ISSUERS = {**{v: ISSUER for v in JwtTestVariant}, JwtTestVariant.WRONG_ISSUER: ISSUER_WRONG}
EXPECTED_AUDIENCES = {**{v: AUDIENCE for v in JwtTestVariant}, JwtTestVariant.WRONG_AUDIENCE: AUDIENCE_WRONG}


@pytest.mark.parametrize("variant", list(JwtTestVariant))
def test_variant_claims_match_the_approved_table(variant: JwtTestVariant) -> None:
    payload = decode_segment(build(make_issuer(), variant), 1)
    iat, exp, nbf = EXPECTED_TIMINGS[variant]

    assert payload["iss"] == EXPECTED_ISSUERS[variant]
    assert payload["aud"] == EXPECTED_AUDIENCES[variant]
    assert payload["sub"] == SUBJECT
    assert payload["iat"] == iat and payload["exp"] == exp
    assert isinstance(payload["iat"], int) and isinstance(payload["exp"], int)
    if nbf is None:
        assert "nbf" not in payload
    else:
        assert payload["nbf"] == nbf


@pytest.mark.parametrize("variant", list(JwtTestVariant))
def test_variant_headers_and_signature_structure(variant: JwtTestVariant) -> None:
    token = build(make_issuer(), variant)
    header = decode_segment(token, 0)

    if variant is JwtTestVariant.ALG_NONE:
        assert header == {"alg": "none", "typ": "JWT"}
        assert token.endswith(".") and token.count(".") == 2
    else:
        assert header["alg"] == "HS256" and header["typ"] == "JWT"
        assert not token.endswith(".")


@pytest.mark.parametrize(
    "bad_key",
    [
        "a-string-key-that-is-long-enough-to-matter",
        bytearray(secrets.token_bytes(32)),
        memoryview(secrets.token_bytes(32)),
        None,
        32,
        True,
    ],
    ids=["str", "bytearray", "memoryview", "none", "int", "bool"],
)
def test_non_bytes_keys_are_rejected_by_key_validation(bad_key: object) -> None:
    # The reference resolves (InMemorySyntheticKeySource returns the stored
    # value regardless of its type), so this failure is produced by the
    # issuer's bytes-only validation, not by missing-reference handling.
    with pytest.raises(ScannerConfigurationError, match="key is invalid"):
        build(make_issuer(key=bad_key), JwtTestVariant.VALID_CONTROL)


def test_short_keys_are_rejected_and_minimum_is_accepted() -> None:
    with pytest.raises(ScannerConfigurationError, match="key is invalid"):
        build(make_issuer(key=secrets.token_bytes(31)), JwtTestVariant.VALID_CONTROL)
    assert build(make_issuer(key=secrets.token_bytes(32)), JwtTestVariant.VALID_CONTROL).count(".") == 2


def test_valid_control_verifies_with_correct_key_and_fails_with_wrong_key() -> None:
    token = build(make_issuer(), JwtTestVariant.VALID_CONTROL)

    assert verify(token)["sub"] == SUBJECT
    with pytest.raises(jwt.InvalidSignatureError):
        verify(token, key=WRONG_KEY)


def test_invalid_signature_is_deterministic_and_changes_only_the_signature() -> None:
    issuer = make_issuer()
    control = build(issuer, JwtTestVariant.VALID_CONTROL)
    altered_one = build(issuer, JwtTestVariant.INVALID_SIGNATURE)
    altered_two = build(issuer, JwtTestVariant.INVALID_SIGNATURE)

    assert altered_one == altered_two
    control_parts, altered_parts = control.split("."), altered_one.split(".")
    assert len(altered_parts) == 3
    assert altered_parts[0] == control_parts[0]  # header unchanged
    assert altered_parts[1] == control_parts[1]  # payload unchanged
    assert altered_parts[2] != control_parts[2]  # signature changed
    padded = altered_parts[2] + "=" * (-len(altered_parts[2]) % 4)
    assert len(base64.urlsafe_b64decode(padded.encode("ascii"))) == 32
    with pytest.raises(jwt.InvalidSignatureError):
        verify(altered_one)


def test_alg_none_structure_is_exactly_header_payload_empty_signature() -> None:
    token = build(make_issuer(), JwtTestVariant.ALG_NONE)

    parts = token.split(".")
    assert len(parts) == 3 and parts[2] == ""  # empty signature segment
    assert decode_segment(token, 0) == {"alg": "none", "typ": "JWT"}
    assert decode_segment(token, 1)["sub"] == SUBJECT


def test_alg_none_is_rejected_by_an_hs256_only_verifier() -> None:
    token = build(make_issuer(), JwtTestVariant.ALG_NONE)

    with pytest.raises(jwt.InvalidAlgorithmError):
        jwt.decode(token, KEY, algorithms=["HS256"], leeway=0)


def test_alg_none_does_not_touch_the_key_source() -> None:
    calls: list[str] = []

    class RecordingSource(SyntheticJwtKeySource):
        def load_key(self, key_reference: str) -> bytes:
            calls.append(key_reference)
            raise AssertionError("must not be called")

    issuer = SyntheticJwtIssuer(key_source=RecordingSource(), clock=lambda: NOW)
    token = issuer.build_token(variant=JwtTestVariant.ALG_NONE, key_reference=KEY_REFERENCE)

    assert calls == []
    assert token.endswith(".")


def test_no_algorithm_parameter_exists_on_build_token() -> None:
    assert "algorithm" not in inspect.signature(SyntheticJwtIssuer.build_token).parameters


def test_expired_token_fails_verification_with_leeway_zero() -> None:
    token = build(make_issuer(), JwtTestVariant.EXPIRED)

    with pytest.raises(jwt.ExpiredSignatureError):
        jwt.decode(token, KEY, algorithms=["HS256"], audience=AUDIENCE, issuer=ISSUER, leeway=0)


def test_future_nbf_is_unexpired_but_immature() -> None:
    token = build(make_issuer(), JwtTestVariant.FUTURE_NBF)
    payload = decode_segment(token, 1)

    assert payload["exp"] == NOW_EPOCH + 301 > NOW_EPOCH  # not expired
    with pytest.raises(jwt.ImmatureSignatureError):
        jwt.decode(token, KEY, algorithms=["HS256"], audience=AUDIENCE, issuer=ISSUER, leeway=0)


def test_naive_or_failing_clock_fails_closed_without_exposing_details() -> None:
    with pytest.raises(ScannerConfigurationError, match="clock"):
        build(make_issuer(clock=lambda: datetime(2026, 12, 12, 12, 0)), JwtTestVariant.VALID_CONTROL)

    def failing_clock() -> datetime:
        raise RuntimeError("sensitive clock failure detail")

    with pytest.raises(ScannerConfigurationError, match="clock") as error:
        build(make_issuer(clock=failing_clock), JwtTestVariant.VALID_CONTROL)
    assert "sensitive clock failure detail" not in str(error.value)


def test_frozen_clock_produces_deterministic_tokens() -> None:
    issuer = make_issuer()
    assert build(issuer, JwtTestVariant.VALID_CONTROL) == build(issuer, JwtTestVariant.VALID_CONTROL)


def test_unknown_key_reference_fails_closed() -> None:
    with pytest.raises(ScannerConfigurationError, match="unavailable"):
        make_issuer().build_token(variant=JwtTestVariant.VALID_CONTROL, key_reference="other-reference")


def test_key_source_material_is_redacted_everywhere() -> None:
    source = InMemorySyntheticKeySource({KEY_REFERENCE: KEY})
    issuer = make_issuer()
    token = build(issuer, JwtTestVariant.VALID_CONTROL)

    # Key source: no reference, no key bytes, redacted reprs, non-serializable.
    for presentation in (repr(source), str(source)):
        assert KEY_REFERENCE not in presentation
        assert str(KEY) not in presentation and repr(KEY) not in presentation
    with pytest.raises(TypeError, match="cannot be serialized"):
        pickle.dumps(source)

    # Issuer: no key, reference, or token in any presentation.
    for presentation in (repr(issuer), str(issuer)):
        assert KEY_REFERENCE not in presentation
        assert token not in presentation
        assert str(KEY) not in presentation and repr(KEY) not in presentation

    # Failed lookups carry no reference or key material.
    with pytest.raises(ScannerConfigurationError) as missing:
        issuer.build_token(variant=JwtTestVariant.VALID_CONTROL, key_reference="other-reference")
    assert KEY_REFERENCE not in str(missing.value)
    with pytest.raises(ScannerConfigurationError) as invalid:
        build(make_issuer(key="not-bytes"), JwtTestVariant.VALID_CONTROL)
    assert KEY_REFERENCE not in str(invalid.value)


def test_issuer_retains_no_token_state() -> None:
    issuer = make_issuer()
    first = build(issuer, JwtTestVariant.VALID_CONTROL)

    assert not any("token" in slot for slot in SyntheticJwtIssuer.__slots__)
    second = build(issuer, JwtTestVariant.EXPIRED)
    assert first != second
    # The issuer's __slots__ attributes hold only the key source and clock;
    # no attribute stores any token string.
    assert not any(
        isinstance(value, str)
        for value in (getattr(issuer, slot, None) for slot in SyntheticJwtIssuer.__slots__)
    )
