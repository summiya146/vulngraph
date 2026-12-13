from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import cast

import pytest
from pydantic import ValidationError

from app.core.credentials import (
    CredentialLease,
    CredentialProvider,
    CredentialPurpose,
    CredentialReference,
    SyntheticCredentialProfile,
)
from app.scanners.exceptions import ScannerConfigurationError


NOW = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)
ASSESSMENT = "assessment-17"
ORIGIN = "https://api.example.test"
FIXTURE = "vulngraph-rest4-fixture"
SECRET = b"synthetic-test-signing-key-only"


class MemoryCredentialProvider(CredentialProvider):
    """Test-only provider backed by synthetic in-memory metadata and bytes."""

    def __init__(self, *, synthetic: bool = True, **kwargs: object) -> None:
        kwargs.setdefault("clock", lambda: NOW)
        super().__init__(**kwargs)
        self.called = False
        self.synthetic = synthetic
        self._test_only_secret = SECRET
        self.released: list[str] = []

    def _release(self, lease: CredentialLease) -> None:
        self.released.append(lease.lease_id)

    def _resolve_lease(self, reference: CredentialReference) -> CredentialLease:
        self.called = True
        profile = SyntheticCredentialProfile(
            profile_id="profile-17",
            assessment_id=reference.assessment_id,
            target_origin=reference.target_origin,
            purpose=reference.purpose,
            expires_at=NOW + timedelta(minutes=2),
            is_synthetic=self.synthetic,
            fixture_id=FIXTURE if self.synthetic else None,
        )
        return CredentialLease(
            lease_id="lease-17",
            reference_id=reference.reference_id,
            assessment_id=reference.assessment_id,
            target_origin=reference.target_origin,
            purpose=reference.purpose,
            expires_at=NOW + timedelta(seconds=30),
            synthetic_profile=profile,
        )


def make_reference(
    *,
    assessment_id: str = ASSESSMENT,
    target_origin: str = ORIGIN,
    purpose: CredentialPurpose = CredentialPurpose.JWT_TEST_SIGNING,
    expires_at: datetime = NOW + timedelta(minutes=5),
) -> CredentialReference:
    return CredentialReference(
        reference_id="ref-17",
        assessment_id=assessment_id,
        target_origin=target_origin,
        purpose=purpose,
        expires_at=expires_at,
    )


def resolve(provider: CredentialProvider, reference: CredentialReference | None = None) -> CredentialLease:
    return provider.resolve(
        reference or make_reference(),
        assessment_id=ASSESSMENT,
        target_origin=ORIGIN,
        purpose=CredentialPurpose.JWT_TEST_SIGNING,
        fixture_id=FIXTURE,
    )


def test_valid_reference_resolves_to_short_lived_opaque_lease() -> None:
    provider = MemoryCredentialProvider()

    lease = resolve(provider)

    assert provider.called
    assert lease.reference_id == "ref-17"
    assert lease.assessment_id == ASSESSMENT
    assert lease.purpose is CredentialPurpose.JWT_TEST_SIGNING
    assert lease.expires_at == NOW + timedelta(seconds=30)
    assert lease.synthetic_profile.fixture_id == FIXTURE
    assert SECRET.decode() not in repr(lease)
    assert SECRET.decode() not in str(lease.model_dump())
    provider.release(lease)
    assert provider.released == ["lease-17"]


@pytest.mark.parametrize(
    ("reference", "assessment_id", "target_origin", "purpose", "fixture_id"),
    [
        (make_reference(assessment_id="assessment-other"), ASSESSMENT, ORIGIN, CredentialPurpose.JWT_TEST_SIGNING, FIXTURE),
        (make_reference(), "assessment-other", ORIGIN, CredentialPurpose.JWT_TEST_SIGNING, FIXTURE),
        (make_reference(target_origin="https://other.example.test"), ASSESSMENT, ORIGIN, CredentialPurpose.JWT_TEST_SIGNING, FIXTURE),
        (make_reference(), ASSESSMENT, "https://other.example.test", CredentialPurpose.JWT_TEST_SIGNING, FIXTURE),
        (make_reference(), ASSESSMENT, ORIGIN, cast(CredentialPurpose, "other_purpose"), FIXTURE),
    ],
)
def test_binding_mismatches_fail_before_provider_lookup(
    reference: CredentialReference,
    assessment_id: str,
    target_origin: str,
    purpose: CredentialPurpose,
    fixture_id: str,
) -> None:
    provider = MemoryCredentialProvider()

    with pytest.raises(ScannerConfigurationError):
        provider.resolve(
            reference,
            assessment_id=assessment_id,
            target_origin=target_origin,
            purpose=purpose,
            fixture_id=fixture_id,
        )

    assert not provider.called


def test_default_http_port_is_equivalent_but_scheme_or_port_mismatch_is_not() -> None:
    provider = MemoryCredentialProvider()
    ref = make_reference(target_origin="http://api.example.test")

    # Effective port 80 and an explicit :80 describe the same HTTP origin.
    assert provider.resolve(
        ref,
        assessment_id=ASSESSMENT,
        target_origin="http://api.example.test:80/",
        purpose=CredentialPurpose.JWT_TEST_SIGNING,
        fixture_id=FIXTURE,
    ).reference_id == ref.reference_id

    for wrong_origin in ("https://api.example.test", "http://api.example.test:8080"):
        other_provider = MemoryCredentialProvider()
        with pytest.raises(ScannerConfigurationError):
            other_provider.resolve(
                ref,
                assessment_id=ASSESSMENT,
                target_origin=wrong_origin,
                purpose=CredentialPurpose.JWT_TEST_SIGNING,
                fixture_id=FIXTURE,
            )
        assert not other_provider.called


def test_expired_reference_fails_before_provider_lookup() -> None:
    provider = MemoryCredentialProvider()
    reference = make_reference(expires_at=NOW)

    with pytest.raises(ScannerConfigurationError, match="expired"):
        resolve(provider, reference)

    assert not provider.called


def test_nonsynthetic_profile_is_rejected_without_exposing_provider_details() -> None:
    provider = MemoryCredentialProvider(synthetic=False)

    with pytest.raises(ScannerConfigurationError) as error:
        resolve(provider)

    assert provider.called
    assert SECRET.decode() not in str(error.value)
    assert "synthetic profile" in str(error.value)


@pytest.mark.parametrize("bad_field", ["assessment_id", "target_origin", "purpose"])
def test_provider_metadata_mismatch_is_rejected(bad_field: str) -> None:
    class MismatchedLeaseProvider(MemoryCredentialProvider):
        def _resolve_lease(self, reference: CredentialReference) -> CredentialLease:
            lease = super()._resolve_lease(reference)
            update = {
                "assessment_id": "assessment-other",
                "target_origin": "https://other.example.test",
                "purpose": cast(CredentialPurpose, "other_purpose"),
            }
            return lease.model_copy(update={bad_field: update[bad_field]})

    with pytest.raises(ScannerConfigurationError):
        resolve(MismatchedLeaseProvider())


def test_provider_exception_details_are_redacted() -> None:
    class LeakyProvider(MemoryCredentialProvider):
        def _resolve_lease(self, reference: CredentialReference) -> CredentialLease:
            raise ScannerConfigurationError(f"provider failure included {SECRET.decode()}")

    with pytest.raises(ScannerConfigurationError) as error:
        resolve(LeakyProvider())

    assert SECRET.decode() not in str(error.value)
    assert "provider could not resolve" in str(error.value)


def test_wrong_fixture_profile_is_rejected() -> None:
    provider = MemoryCredentialProvider()

    with pytest.raises(ScannerConfigurationError):
        provider.resolve(
            make_reference(),
            assessment_id=ASSESSMENT,
            target_origin=ORIGIN,
            purpose=CredentialPurpose.JWT_TEST_SIGNING,
            fixture_id="different-fixture",
        )

    assert provider.called


def test_lease_lifetime_is_bounded_and_cannot_outlive_its_profile_or_reference() -> None:
    class LongLeaseProvider(MemoryCredentialProvider):
        def _resolve_lease(self, reference: CredentialReference) -> CredentialLease:
            lease = super()._resolve_lease(reference)
            return lease.model_copy(update={"expires_at": NOW + timedelta(seconds=61)})

    with pytest.raises(ScannerConfigurationError, match="synthetic profile"):
        resolve(LongLeaseProvider())


@pytest.mark.parametrize("update", [
    {"lease_id": "bad id"},
    {"purpose": "unknown-purpose"},
    {"expires_at": "not-a-datetime"},
])
def test_validation_bypassing_lease_updates_are_rejected(update: dict[str, object]) -> None:
    class InvalidLeaseProvider(MemoryCredentialProvider):
        def _resolve_lease(self, reference: CredentialReference) -> CredentialLease:
            lease = super()._resolve_lease(reference)
            return lease.model_copy(update=update)

    with pytest.raises(ScannerConfigurationError):
        resolve(InvalidLeaseProvider())


@pytest.mark.parametrize("update", [
    {"assessment_id": "assessment-other"},
    {"target_origin": "https://other.example.test"},
    {"purpose": "unknown-purpose"},
    {"expires_at": "not-a-datetime"},
    {"is_synthetic": False},
])
def test_validation_bypassing_nested_profile_updates_are_rejected(update: dict[str, object]) -> None:
    class InvalidProfileProvider(MemoryCredentialProvider):
        def _resolve_lease(self, reference: CredentialReference) -> CredentialLease:
            lease = super()._resolve_lease(reference)
            profile = lease.synthetic_profile.model_copy(update=update)
            return lease.model_copy(update={"synthetic_profile": profile})

    with pytest.raises(ScannerConfigurationError):
        resolve(InvalidProfileProvider())


def test_profile_expiry_must_not_outlive_reference() -> None:
    class LongProfileProvider(MemoryCredentialProvider):
        def _resolve_lease(self, reference: CredentialReference) -> CredentialLease:
            lease = super()._resolve_lease(reference)
            profile = lease.synthetic_profile.model_copy(
                update={"expires_at": reference.expires_at + timedelta(seconds=1)}
            )
            return lease.model_copy(update={"synthetic_profile": profile})

    with pytest.raises(ScannerConfigurationError):
        resolve(LongProfileProvider(), make_reference(expires_at=NOW + timedelta(minutes=1)))


def test_expired_profile_is_rejected() -> None:
    class ExpiredProfileProvider(MemoryCredentialProvider):
        def _resolve_lease(self, reference: CredentialReference) -> CredentialLease:
            lease = super()._resolve_lease(reference)
            profile = lease.synthetic_profile.model_copy(update={"expires_at": NOW})
            return lease.model_copy(update={"synthetic_profile": profile})

    with pytest.raises(ScannerConfigurationError):
        resolve(ExpiredProfileProvider())


@pytest.mark.parametrize("expires_at", [NOW.replace(tzinfo=None), "invalid", None])
def test_invalid_lease_expiry_values_are_rejected(expires_at: object) -> None:
    class InvalidExpiryProvider(MemoryCredentialProvider):
        def _resolve_lease(self, reference: CredentialReference) -> CredentialLease:
            lease = super()._resolve_lease(reference)
            return lease.model_copy(update={"expires_at": expires_at})

    with pytest.raises(ScannerConfigurationError):
        resolve(InvalidExpiryProvider())


def test_caller_cannot_override_validity_clock_and_expired_lease_is_invalid() -> None:
    class TestClock:
        now = 100.0

        def __call__(self) -> float:
            return self.now

    clock = TestClock()
    provider = MemoryCredentialProvider(monotonic_clock=clock)

    lease = resolve(provider)

    assert lease.is_valid()
    with pytest.raises(TypeError):
        lease.is_valid(monotonic_now=100.0)  # type: ignore[call-arg]
    clock.now = 130.0
    assert not lease.is_valid()


def test_released_lease_is_invalid_before_expiry_and_repeated_release_is_safe() -> None:
    provider = MemoryCredentialProvider()
    lease = resolve(provider)

    assert lease.is_valid()
    provider.release(lease)

    assert not lease.is_valid()
    provider.release(lease)
    assert provider.released == ["lease-17"]


def test_release_invalidates_lease_even_when_cleanup_raises() -> None:
    class FailingCleanupProvider(MemoryCredentialProvider):
        def _release(self, lease: CredentialLease) -> None:
            raise RuntimeError("provider cleanup details")

    provider = FailingCleanupProvider()
    lease = resolve(provider)

    with pytest.raises(ScannerConfigurationError, match="could not release") as error:
        provider.release(lease)

    assert not lease.is_valid()
    assert "provider cleanup details" not in str(error.value)
    # The cleanup hook is attempted at most once, so retrying release is safe.
    provider.release(lease)
    assert not lease.is_valid()


def test_reference_and_profile_models_are_frozen_and_forbid_extra_fields() -> None:
    reference = make_reference()
    profile = SyntheticCredentialProfile(
        profile_id="profile-17",
        assessment_id=ASSESSMENT,
        target_origin=ORIGIN,
        purpose=CredentialPurpose.JWT_TEST_SIGNING,
        expires_at=NOW + timedelta(minutes=1),
        is_synthetic=True,
        fixture_id=FIXTURE,
    )

    with pytest.raises(ValidationError):
        reference.assessment_id = "other"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        CredentialReference(
            **make_reference().model_dump(),
            password=SECRET.decode(),
        )
    with pytest.raises(ValidationError):
        SyntheticCredentialProfile(
            **profile.model_dump(),
            signing_key=SECRET.decode(),
        )


@pytest.mark.parametrize(
    "origin",
    [
        "ftp://api.example.test",
        "https://user:pass@api.example.test",
        "https://api.example.test/v1",
        "https://api.example.test?token=hidden",
        "https://api.example.test#fragment",
        "https://*.example.test",
    ],
)
def test_reference_rejects_non_origin_urls(origin: str) -> None:
    with pytest.raises(ValidationError):
        make_reference(target_origin=origin)


def test_naive_expiration_is_rejected() -> None:
    with pytest.raises(ValidationError):
        make_reference(expires_at=datetime(2026, 12, 12, 12, 0))
