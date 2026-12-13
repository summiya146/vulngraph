from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import cast

import pytest
from pydantic import ValidationError

from app.core.credentials import (
    AssessmentAuthorizationStore,
    AssessmentCredentialAuthorization,
    CredentialLease,
    CredentialProvider,
    CredentialPurpose,
    CredentialReference,
    FixtureConfigurationKind,
    SyntheticCredentialProfile,
    TrustedFixtureConfigurationSource,
    TrustedFixtureRegistration,
)
from app.core.jwt_contracts import IssuedSyntheticJwt, JwtTestVariant, LeaseValidityBinding
from app.scanners.exceptions import ScannerConfigurationError


NOW = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)
ASSESSMENT = "assessment-17"
ORIGIN = "https://api.example.test"
FIXTURE = "vulngraph-rest4-fixture"
PROFILE = "profile-17"
KEY_REFERENCE = "opaque-key-reference"


class FakeFixtureSource(TrustedFixtureConfigurationSource):
    """Test-only in-memory fixture source."""

    @property
    def configuration_kind(self) -> FixtureConfigurationKind:
        return FixtureConfigurationKind.TEST_ONLY

    def __init__(self, registrations: tuple[TrustedFixtureRegistration, ...]) -> None:
        self.registrations = registrations
        self.calls = 0

    def load_fixture_registrations(self) -> tuple[TrustedFixtureRegistration, ...]:
        self.calls += 1
        return self.registrations


class FakeAuthorizationStore(AssessmentAuthorizationStore):
    """Mutable test store for current grants and revocations."""

    def __init__(self, records: tuple[AssessmentCredentialAuthorization, ...]) -> None:
        self.records = records
        self.calls = 0

    def load_current_authorizations(
        self, *, assessment_id: str, target_origin: str, purpose: CredentialPurpose
    ) -> tuple[AssessmentCredentialAuthorization, ...]:
        self.calls += 1
        return self.records


def make_registration(
    *, fixture_id: str = FIXTURE, target_origin: str = ORIGIN,
    deployment_id: str = "deployment-17", enabled: bool = True,
    profile_id: str = PROFILE, key_reference: str = KEY_REFERENCE,
    purpose: CredentialPurpose = CredentialPurpose.JWT_TEST_SIGNING,
) -> TrustedFixtureRegistration:
    return TrustedFixtureRegistration(
        fixture_id=fixture_id, target_origin=target_origin, deployment_id=deployment_id,
        enabled=enabled, synthetic_profile_id=profile_id, purpose=purpose,
        key_reference=key_reference,
    )


def make_authorization(
    *, authorization_id: str = "authorization-17", assessment_id: str = ASSESSMENT,
    fixture_id: str = FIXTURE, target_origin: str = ORIGIN, profile_id: str = PROFILE,
    expires_at: datetime = NOW + timedelta(minutes=5), enabled: bool = True,
    revoked_at: datetime | None = None,
    purpose: CredentialPurpose = CredentialPurpose.JWT_TEST_SIGNING,
) -> AssessmentCredentialAuthorization:
    return AssessmentCredentialAuthorization(
        authorization_id=authorization_id, assessment_id=assessment_id,
        fixture_id=fixture_id, target_origin=target_origin, purpose=purpose,
        synthetic_profile_id=profile_id, expires_at=expires_at,
        enabled=enabled, revoked_at=revoked_at,
    )


class MemoryCredentialProvider(CredentialProvider):
    """Test-only provider; this source is not accepted by production defaults."""

    _test_fixture_provider = True

    def __init__(
        self, *, registrations: tuple[TrustedFixtureRegistration, ...] | None = None,
        authorizations: tuple[AssessmentCredentialAuthorization, ...] | None = None,
        synthetic: bool = True, **kwargs: object,
    ) -> None:
        kwargs.setdefault("clock", lambda: NOW)
        self.fixture_source = FakeFixtureSource(
            registrations if registrations is not None else (make_registration(),)
        )
        self.authorization_store = FakeAuthorizationStore(
            authorizations if authorizations is not None else (make_authorization(),)
        )
        super().__init__(
            fixture_configuration_source=self.fixture_source,
            authorization_store=self.authorization_store,
            **kwargs,
        )
        self.called = False
        self.synthetic = synthetic
        self.released: list[str] = []

    def _release(self, lease: CredentialLease) -> None:
        self.released.append(lease.lease_id)

    def _resolve_lease(
        self, reference: CredentialReference, registration: TrustedFixtureRegistration,
        authorization: AssessmentCredentialAuthorization,
    ) -> CredentialLease:
        self.called = True
        profile = SyntheticCredentialProfile(
            profile_id=registration.synthetic_profile_id,
            assessment_id=authorization.assessment_id,
            target_origin=registration.target_origin,
            purpose=registration.purpose,
            expires_at=min(NOW + timedelta(minutes=2), authorization.expires_at),
            is_synthetic=self.synthetic,
            fixture_id=registration.fixture_id,
        )
        return CredentialLease(
            lease_id="lease-17", reference_id=reference.reference_id,
            assessment_id=authorization.assessment_id, target_origin=registration.target_origin,
            purpose=registration.purpose,
            expires_at=min(NOW + timedelta(seconds=30), profile.expires_at),
            synthetic_profile=profile,
        )


class ProductionShapedProvider(MemoryCredentialProvider):
    """Test that production-default provider wiring rejects test sources."""

    _test_fixture_provider = False


class IssuingMemoryCredentialProvider(MemoryCredentialProvider):
    """Explicitly enabled fake issuer; it creates no real signed JWTs."""

    _jwt_issuance_enabled = True

    def __init__(self, **kwargs: object) -> None:
        super().__init__(**kwargs)
        self.issued_variants: list[JwtTestVariant] = []
        self.hook_error: Exception | None = None
        self.hook_result: object | None = None
        self.binding_override: LeaseValidityBinding | None = None

    def _issue_synthetic_jwt(
        self,
        lease: CredentialLease,
        variant: JwtTestVariant,
        registration: TrustedFixtureRegistration,
        authorization: AssessmentCredentialAuthorization,
    ) -> IssuedSyntheticJwt:
        self.issued_variants.append(variant)
        if self.hook_error is not None:
            raise self.hook_error
        if self.hook_result is not None:
            return self.hook_result  # type: ignore[return-value]
        binding = self.binding_override or lease._jwt_handoff_binding
        assert binding is not None
        deadline = lease._monotonic_deadline
        assert deadline is not None
        return IssuedSyntheticJwt(
            "synthetic.jwt.token",
            lease_binding=binding,
            lease_expires_at=deadline,
            ttl_seconds=300.0,
            monotonic_clock=self._monotonic_clock,
        )


@pytest.mark.parametrize("variant", list(JwtTestVariant))
def test_enabled_provider_accepts_each_approved_variant(variant: JwtTestVariant) -> None:
    provider = IssuingMemoryCredentialProvider()
    handoff = provider.issue_synthetic_jwt(resolve(provider), variant=variant)

    assert isinstance(handoff, IssuedSyntheticJwt)
    assert provider.issued_variants == [variant]


@pytest.mark.parametrize("variant", ["valid_control", object(), None])
def test_issuance_rejects_non_enum_variant_before_provider_hook(variant: object) -> None:
    provider = IssuingMemoryCredentialProvider()

    with pytest.raises(ScannerConfigurationError, match="variant is invalid"):
        provider.issue_synthetic_jwt(resolve(provider), variant=variant)  # type: ignore[arg-type]
    assert provider.issued_variants == []


def test_issuance_is_disabled_by_default_and_base_hook_never_issues() -> None:
    provider = MemoryCredentialProvider()
    lease = resolve(provider)
    lookups_before = provider.authorization_store.calls

    with pytest.raises(ScannerConfigurationError, match="issuance is disabled"):
        provider.issue_synthetic_jwt(lease, variant=JwtTestVariant.VALID_CONTROL)
    assert provider.authorization_store.calls == lookups_before


def test_cross_provider_lease_is_rejected_before_authorization_lookup() -> None:
    import copy

    owner = IssuingMemoryCredentialProvider()
    other = IssuingMemoryCredentialProvider()
    lease = resolve(owner)
    lookups_before = other.authorization_store.calls

    with pytest.raises(ScannerConfigurationError, match="lease is unavailable"):
        other.issue_synthetic_jwt(lease, variant=JwtTestVariant.VALID_CONTROL)
    assert other.authorization_store.calls == lookups_before
    assert other.issued_variants == []

    copied_provider = copy.copy(owner)
    copied_lookups = owner.authorization_store.calls
    with pytest.raises(ScannerConfigurationError, match="lease is unavailable"):
        copied_provider.issue_synthetic_jwt(lease, variant=JwtTestVariant.VALID_CONTROL)
    assert owner.authorization_store.calls == copied_lookups


def test_expired_and_released_leases_are_rejected_before_authorization_lookup() -> None:
    class TestClock:
        now = 100.0

        def __call__(self) -> float:
            return self.now

    clock = TestClock()
    expired_provider = IssuingMemoryCredentialProvider(monotonic_clock=clock)
    expired_lease = resolve(expired_provider)
    lookups_before = expired_provider.authorization_store.calls
    clock.now = 130.0
    with pytest.raises(ScannerConfigurationError, match="lease is unavailable"):
        expired_provider.issue_synthetic_jwt(expired_lease, variant=JwtTestVariant.VALID_CONTROL)
    assert expired_provider.authorization_store.calls == lookups_before
    assert expired_provider.issued_variants == []

    released_provider = IssuingMemoryCredentialProvider()
    released_lease = resolve(released_provider)
    released_provider.release(released_lease)
    lookups_before = released_provider.authorization_store.calls
    with pytest.raises(ScannerConfigurationError, match="lease is unavailable"):
        released_provider.issue_synthetic_jwt(released_lease, variant=JwtTestVariant.VALID_CONTROL)
    assert released_provider.authorization_store.calls == lookups_before
    assert released_provider.issued_variants == []


@pytest.mark.parametrize("failure", ["disabled-fixture", "revoked", "expired", "missing"])
def test_current_fixture_and_authorization_are_rechecked_before_issuance(failure: str) -> None:
    provider = IssuingMemoryCredentialProvider()
    lease = resolve(provider)
    if failure == "disabled-fixture":
        provider.fixture_source.registrations = (make_registration(enabled=False),)
    elif failure == "revoked":
        provider.authorization_store.records = (
            make_authorization(revoked_at=NOW + timedelta(seconds=1)),
        )
    elif failure == "expired":
        provider.authorization_store.records = (make_authorization(expires_at=NOW),)
    else:
        provider.authorization_store.records = ()

    with pytest.raises(ScannerConfigurationError):
        provider.issue_synthetic_jwt(lease, variant=JwtTestVariant.INVALID_SIGNATURE)
    assert provider.issued_variants == []


@pytest.mark.parametrize(
    "authorization",
    [
        make_authorization(assessment_id="other-assessment"),
        make_authorization(target_origin="https://other.example.test"),
        make_authorization(fixture_id="other-fixture"),
        make_authorization(profile_id="other-profile"),
        (make_authorization(), make_authorization(authorization_id="second-grant")),
    ],
    ids=["wrong-assessment", "wrong-origin", "wrong-fixture", "wrong-profile", "ambiguous"],
)
def test_mismatched_current_authorization_prevents_issuance(
    authorization: AssessmentCredentialAuthorization | tuple[AssessmentCredentialAuthorization, ...],
) -> None:
    records = authorization if isinstance(authorization, tuple) else (authorization,)
    provider = IssuingMemoryCredentialProvider()
    lease = resolve(provider)
    provider.authorization_store.records = records

    with pytest.raises(ScannerConfigurationError):
        provider.issue_synthetic_jwt(lease, variant=JwtTestVariant.INVALID_SIGNATURE)
    assert provider.issued_variants == []


@pytest.mark.parametrize(
    "update",
    [
        {"assessment_id": "other-assessment"},
        {"target_origin": "https://other.example.test"},
        {"purpose": "unexpected-purpose"},
        {"expires_at": NOW},
        {"synthetic_profile": SyntheticCredentialProfile(
            profile_id="other-profile", assessment_id=ASSESSMENT, target_origin=ORIGIN,
            purpose=CredentialPurpose.JWT_TEST_SIGNING,
            expires_at=NOW + timedelta(minutes=2), is_synthetic=True, fixture_id=FIXTURE,
        )},
    ],
    ids=["assessment", "origin", "purpose", "expiry", "profile"],
)
def test_lease_binding_mismatches_fail_before_current_authorization_lookup(
    update: dict[str, object],
) -> None:
    provider = IssuingMemoryCredentialProvider()
    lease = resolve(provider)
    invalid_lease = lease.model_copy(update=update)
    lookups_before = provider.authorization_store.calls

    with pytest.raises(ScannerConfigurationError):
        provider.issue_synthetic_jwt(invalid_lease, variant=JwtTestVariant.VALID_CONTROL)
    assert provider.authorization_store.calls == lookups_before


def test_concurrent_issuance_invokes_hook_once_and_rejects_reuse() -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    provider = IssuingMemoryCredentialProvider()
    lease = resolve(provider)
    workers = 10
    barrier = Barrier(workers)

    def issue() -> IssuedSyntheticJwt | None:
        barrier.wait()
        try:
            return provider.issue_synthetic_jwt(lease, variant=JwtTestVariant.VALID_CONTROL)
        except ScannerConfigurationError:
            return None

    with ThreadPoolExecutor(max_workers=workers) as executor:
        results = list(executor.map(lambda _: issue(), range(workers)))

    assert sum(result is not None for result in results) == 1
    assert provider.issued_variants == [JwtTestVariant.VALID_CONTROL]
    with pytest.raises(ScannerConfigurationError, match="attempt is unavailable"):
        provider.issue_synthetic_jwt(lease, variant=JwtTestVariant.VALID_CONTROL)


def test_release_waits_for_in_progress_issuance_then_invalidates_handoff() -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    hook_entered = Event()
    allow_hook_to_finish = Event()

    class BlockingProvider(IssuingMemoryCredentialProvider):
        def _issue_synthetic_jwt(
            self, lease, variant, registration, authorization
        ) -> IssuedSyntheticJwt:
            self.issued_variants.append(variant)
            hook_entered.set()
            assert allow_hook_to_finish.wait(timeout=2)
            binding = lease._jwt_handoff_binding
            deadline = lease._monotonic_deadline
            assert binding is not None and deadline is not None
            return IssuedSyntheticJwt(
                "synthetic.jwt.token", lease_binding=binding,
                lease_expires_at=deadline, ttl_seconds=300,
                monotonic_clock=self._monotonic_clock,
            )

    provider = BlockingProvider()
    lease = resolve(provider)
    with ThreadPoolExecutor(max_workers=2) as executor:
        issue_future = executor.submit(
            provider.issue_synthetic_jwt, lease, variant=JwtTestVariant.VALID_CONTROL
        )
        assert hook_entered.wait(timeout=2)
        release_future = executor.submit(provider.release, lease)
        allow_hook_to_finish.set()
        handoff = issue_future.result(timeout=2)
        release_future.result(timeout=2)

    with pytest.raises(RuntimeError, match="lease is unavailable"):
        handoff.consume()


def test_failed_provider_hook_consumes_the_lease_attempt_and_redacts_details() -> None:
    provider = IssuingMemoryCredentialProvider()
    provider.hook_error = RuntimeError(f"secret token {KEY_REFERENCE}")
    lease = resolve(provider)

    with pytest.raises(ScannerConfigurationError, match="issuance failed") as error:
        provider.issue_synthetic_jwt(lease, variant=JwtTestVariant.ALG_NONE)
    assert KEY_REFERENCE not in str(error.value)
    assert len(provider.issued_variants) == 1
    provider.hook_error = None
    with pytest.raises(ScannerConfigurationError, match="attempt is unavailable"):
        provider.issue_synthetic_jwt(lease, variant=JwtTestVariant.ALG_NONE)
    assert len(provider.issued_variants) == 1


def test_hook_must_return_handoff_bound_to_exact_lease() -> None:
    provider = IssuingMemoryCredentialProvider()
    provider.binding_override = LeaseValidityBinding(lambda: True)
    lease = resolve(provider)

    with pytest.raises(ScannerConfigurationError, match="not bound"):
        provider.issue_synthetic_jwt(lease, variant=JwtTestVariant.VALID_CONTROL)


def test_hook_must_return_handoff_and_invalid_handoff_is_rejected() -> None:
    provider = IssuingMemoryCredentialProvider()
    provider.hook_result = "raw-token-must-not-escape"
    lease = resolve(provider)

    with pytest.raises(ScannerConfigurationError, match="invalid handoff") as error:
        provider.issue_synthetic_jwt(lease, variant=JwtTestVariant.VALID_CONTROL)
    assert "raw-token-must-not-escape" not in str(error.value)


@pytest.mark.parametrize("release_first", [False, True], ids=["expiry", "release"])
def test_issued_handoff_is_invalidated_when_lease_expires_or_is_released(release_first: bool) -> None:
    class TestClock:
        now = 100.0

        def __call__(self) -> float:
            return self.now

    clock = TestClock()
    provider = IssuingMemoryCredentialProvider(monotonic_clock=clock)
    lease = resolve(provider)
    handoff = provider.issue_synthetic_jwt(lease, variant=JwtTestVariant.VALID_CONTROL)
    if release_first:
        provider.release(lease)
    else:
        clock.now = 130.0

    with pytest.raises(RuntimeError):
        handoff.consume()
    assert handoff._token is None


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
    assert KEY_REFERENCE not in repr(lease)
    assert KEY_REFERENCE not in str(lease.model_dump())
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
        )

    assert not provider.called


def test_default_http_port_is_equivalent_but_scheme_or_port_mismatch_is_not() -> None:
    provider = MemoryCredentialProvider(
        registrations=(make_registration(target_origin="http://api.example.test"),),
        authorizations=(make_authorization(target_origin="http://api.example.test"),),
    )
    ref = make_reference(target_origin="http://api.example.test")

    # Effective port 80 and an explicit :80 describe the same HTTP origin.
    assert provider.resolve(
        ref,
        assessment_id=ASSESSMENT,
        target_origin="http://api.example.test:80/",
        purpose=CredentialPurpose.JWT_TEST_SIGNING,
    ).reference_id == ref.reference_id

    for wrong_origin in ("https://api.example.test", "http://api.example.test:8080"):
        other_provider = MemoryCredentialProvider()
        with pytest.raises(ScannerConfigurationError):
            other_provider.resolve(
                ref,
                assessment_id=ASSESSMENT,
                target_origin=wrong_origin,
                purpose=CredentialPurpose.JWT_TEST_SIGNING,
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
    assert KEY_REFERENCE not in str(error.value)
    assert "synthetic profile" in str(error.value)


@pytest.mark.parametrize("bad_field", ["assessment_id", "target_origin", "purpose"])
def test_provider_metadata_mismatch_is_rejected(bad_field: str) -> None:
    class MismatchedLeaseProvider(MemoryCredentialProvider):
        def _resolve_lease(self, reference: CredentialReference,
                           registration: TrustedFixtureRegistration,
                           authorization: AssessmentCredentialAuthorization) -> CredentialLease:
            lease = super()._resolve_lease(reference, registration, authorization)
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
        def _resolve_lease(self, reference: CredentialReference,
                           registration: TrustedFixtureRegistration,
                           authorization: AssessmentCredentialAuthorization) -> CredentialLease:
            raise ScannerConfigurationError(f"provider failure included {KEY_REFERENCE}")

    with pytest.raises(ScannerConfigurationError) as error:
        resolve(LeakyProvider())

    assert KEY_REFERENCE not in str(error.value)
    assert "provider could not resolve" in str(error.value)


def test_caller_cannot_supply_fixture_id_to_resolve() -> None:
    provider = MemoryCredentialProvider()
    with pytest.raises(TypeError):
        provider.resolve(
            make_reference(),
            assessment_id=ASSESSMENT,
            target_origin=ORIGIN,
            purpose=CredentialPurpose.JWT_TEST_SIGNING,
            fixture_id=FIXTURE,  # type: ignore[call-arg]
        )
    assert not provider.called


def test_lease_lifetime_is_bounded_and_cannot_outlive_its_profile_or_reference() -> None:
    class LongLeaseProvider(MemoryCredentialProvider):
        def _resolve_lease(self, reference: CredentialReference,
                           registration: TrustedFixtureRegistration,
                           authorization: AssessmentCredentialAuthorization) -> CredentialLease:
            lease = super()._resolve_lease(reference, registration, authorization)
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
        def _resolve_lease(self, reference: CredentialReference,
                           registration: TrustedFixtureRegistration,
                           authorization: AssessmentCredentialAuthorization) -> CredentialLease:
            lease = super()._resolve_lease(reference, registration, authorization)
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
        def _resolve_lease(self, reference: CredentialReference,
                           registration: TrustedFixtureRegistration,
                           authorization: AssessmentCredentialAuthorization) -> CredentialLease:
            lease = super()._resolve_lease(reference, registration, authorization)
            profile = lease.synthetic_profile.model_copy(update=update)
            return lease.model_copy(update={"synthetic_profile": profile})

    with pytest.raises(ScannerConfigurationError):
        resolve(InvalidProfileProvider())


def test_profile_expiry_must_not_outlive_reference() -> None:
    class LongProfileProvider(MemoryCredentialProvider):
        def _resolve_lease(self, reference: CredentialReference,
                           registration: TrustedFixtureRegistration,
                           authorization: AssessmentCredentialAuthorization) -> CredentialLease:
            lease = super()._resolve_lease(reference, registration, authorization)
            profile = lease.synthetic_profile.model_copy(
                update={"expires_at": reference.expires_at + timedelta(seconds=1)}
            )
            return lease.model_copy(update={"synthetic_profile": profile})

    with pytest.raises(ScannerConfigurationError):
        resolve(LongProfileProvider(), make_reference(expires_at=NOW + timedelta(minutes=1)))


def test_expired_profile_is_rejected() -> None:
    class ExpiredProfileProvider(MemoryCredentialProvider):
        def _resolve_lease(self, reference: CredentialReference,
                           registration: TrustedFixtureRegistration,
                           authorization: AssessmentCredentialAuthorization) -> CredentialLease:
            lease = super()._resolve_lease(reference, registration, authorization)
            profile = lease.synthetic_profile.model_copy(update={"expires_at": NOW})
            return lease.model_copy(update={"synthetic_profile": profile})

    with pytest.raises(ScannerConfigurationError):
        resolve(ExpiredProfileProvider())


@pytest.mark.parametrize("expires_at", [NOW.replace(tzinfo=None), "invalid", None])
def test_invalid_lease_expiry_values_are_rejected(expires_at: object) -> None:
    class InvalidExpiryProvider(MemoryCredentialProvider):
        def _resolve_lease(self, reference: CredentialReference,
                           registration: TrustedFixtureRegistration,
                           authorization: AssessmentCredentialAuthorization) -> CredentialLease:
            lease = super()._resolve_lease(reference, registration, authorization)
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


@pytest.mark.parametrize("clock_value", [True, False])
def test_resolution_rejects_boolean_monotonic_clock_values(clock_value: bool) -> None:
    provider = MemoryCredentialProvider(monotonic_clock=lambda: clock_value)  # type: ignore[arg-type]

    with pytest.raises(ScannerConfigurationError, match="could not resolve"):
        resolve(provider)


def test_lease_is_invalid_when_monotonic_clock_raises() -> None:
    class RaisingClock:
        calls = 0

        def __call__(self) -> float:
            self.calls += 1
            if self.calls <= 2:
                return 100.0
            raise RuntimeError("sensitive monotonic clock detail")

    lease = resolve(MemoryCredentialProvider(monotonic_clock=RaisingClock()))

    assert not lease.is_valid()


@pytest.mark.parametrize(
    "invalid_value",
    ["not-a-number", True, False, float("nan"), float("inf"), float("-inf")],
    ids=["non-numeric", "true", "false", "nan", "positive-infinity", "negative-infinity"],
)
def test_lease_is_invalid_when_monotonic_clock_returns_invalid_value(invalid_value: object) -> None:
    class InvalidAfterResolutionClock:
        calls = 0

        def __call__(self) -> object:
            self.calls += 1
            return 100.0 if self.calls <= 2 else invalid_value

    lease = resolve(
        MemoryCredentialProvider(monotonic_clock=InvalidAfterResolutionClock())  # type: ignore[arg-type]
    )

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
    )

    with pytest.raises(ValidationError):
        reference.assessment_id = "other"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        CredentialReference(
            **make_reference().model_dump(),
            password=KEY_REFERENCE,
        )
    with pytest.raises(ValidationError):
        SyntheticCredentialProfile(
            **profile.model_dump(),
            signing_key=KEY_REFERENCE,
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


@pytest.mark.parametrize(
    "origin",
    [
        "ftp://api.example.test",
        "https://user:pass@api.example.test",
        "https://api.example.test/path",
        "https://api.example.test?x=1",
        "https://api.example.test#fragment",
        "https://*.example.test",
        "https://api.example.test:bad",
    ],
)
def test_fixture_and_authorization_require_exact_http_origin(origin: str) -> None:
    with pytest.raises(ValidationError):
        make_registration(target_origin=origin)
    with pytest.raises(ValidationError):
        make_authorization(target_origin=origin)


def test_trusted_models_are_frozen_strict_and_hide_key_reference() -> None:
    registration = make_registration()
    authorization = make_authorization()

    assert KEY_REFERENCE not in repr(registration)
    assert KEY_REFERENCE not in str(registration)
    assert "key_reference" not in registration.model_dump()
    with pytest.raises(ValidationError):
        registration.enabled = False  # type: ignore[misc]
    with pytest.raises(ValidationError):
        make_registration(enabled=1)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        TrustedFixtureRegistration(**registration.model_dump(), unexpected="value")
    with pytest.raises(ValidationError):
        authorization.enabled = False  # type: ignore[misc]
    with pytest.raises(ValidationError):
        make_authorization(enabled=1)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        AssessmentCredentialAuthorization(**authorization.model_dump(), unexpected="value")


@pytest.mark.parametrize("field", ["expires_at", "revoked_at"])
def test_authorization_timestamps_must_be_timezone_aware(field: str) -> None:
    values = make_authorization().model_dump()
    values[field] = datetime(2026, 12, 12, 12, 0)
    with pytest.raises(ValidationError):
        AssessmentCredentialAuthorization(**values)


def test_provider_selects_fixture_by_origin_and_resolve_has_no_fixture_id_argument() -> None:
    import inspect

    provider = MemoryCredentialProvider()
    assert "fixture_id" not in inspect.signature(provider.resolve).parameters

    with pytest.raises(TypeError):
        provider.resolve(  # type: ignore[call-arg]
            make_reference(), assessment_id=ASSESSMENT, target_origin=ORIGIN,
            purpose=CredentialPurpose.JWT_TEST_SIGNING, fixture_id=FIXTURE,
        )
    assert not provider.called

    # Explicit default HTTP ports compare by effective port.
    http_provider = MemoryCredentialProvider(
        registrations=(make_registration(target_origin="http://api.example.test"),),
        authorizations=(make_authorization(target_origin="http://api.example.test"),),
    )
    http_reference = make_reference(target_origin="http://api.example.test:80")
    lease = http_provider.resolve(
        http_reference, assessment_id=ASSESSMENT,
        target_origin="http://api.example.test:80", purpose=CredentialPurpose.JWT_TEST_SIGNING,
    )
    assert lease.is_valid()


def test_caller_created_registration_does_not_satisfy_trusted_source_boundary() -> None:
    with pytest.raises(ScannerConfigurationError, match="source is required"):
        class NoSourceProvider(CredentialProvider):
            def __init__(self) -> None:
                super().__init__(
                    fixture_configuration_source=cast(TrustedFixtureConfigurationSource, make_registration()),
                    authorization_store=FakeAuthorizationStore((make_authorization(),)),
                    clock=lambda: NOW,
                )

            def _release(self, lease: CredentialLease) -> None:
                pass

            def _resolve_lease(self, reference, registration, authorization):
                raise AssertionError("must not be called")

        NoSourceProvider()


def test_test_only_registration_cannot_be_used_by_production_provider() -> None:
    with pytest.raises(ScannerConfigurationError, match="test-only"):
        ProductionShapedProvider()


@pytest.mark.parametrize(
    "registrations",
    [
        (),
        (make_registration(enabled=False),),
        (make_registration(), make_registration(fixture_id="second-fixture")),
    ],
    ids=["missing", "disabled", "ambiguous"],
)
def test_missing_disabled_or_ambiguous_fixture_fails_before_provider_resolution(
    registrations: tuple[TrustedFixtureRegistration, ...],
) -> None:
    provider = MemoryCredentialProvider(registrations=registrations)
    with pytest.raises(ScannerConfigurationError):
        resolve(provider)
    assert not provider.called
    assert provider.authorization_store.calls == 0


@pytest.mark.parametrize(
    "authorization",
    [
        (),
        (make_authorization(enabled=False),),
        (make_authorization(revoked_at=NOW - timedelta(seconds=1)),),
        (make_authorization(expires_at=NOW),),
        (make_authorization(assessment_id="other-assessment"),),
        (make_authorization(fixture_id="other-fixture"),),
        (make_authorization(target_origin="https://other.example.test"),),
        (make_authorization(profile_id="other-profile"),),
        (make_authorization(), make_authorization(authorization_id="duplicate-grant")),
    ],
    ids=["missing", "disabled", "revoked", "expired", "wrong-assessment", "wrong-fixture",
         "wrong-origin", "wrong-profile", "ambiguous"],
)
def test_invalid_current_authorization_fails_before_provider_resolution(
    authorization: tuple[AssessmentCredentialAuthorization, ...],
) -> None:
    provider = MemoryCredentialProvider(authorizations=authorization)
    with pytest.raises(ScannerConfigurationError):
        resolve(provider)
    assert not provider.called


def test_unavailable_trusted_configuration_and_authorization_fail_closed() -> None:
    class UnavailableFixtureSource(FakeFixtureSource):
        def load_fixture_registrations(self):
            raise RuntimeError("sensitive configuration detail")

    class UnavailableAuthorizationStore(FakeAuthorizationStore):
        def load_current_authorizations(self, **kwargs):
            raise RuntimeError("sensitive authorization detail")

    fixture_provider = MemoryCredentialProvider()
    fixture_provider._fixture_registry = fixture_provider._fixture_registry.__class__(
        UnavailableFixtureSource((make_registration(),)), allow_test_only=True,
    )
    with pytest.raises(ScannerConfigurationError) as fixture_error:
        resolve(fixture_provider)
    assert "sensitive" not in str(fixture_error.value)
    assert not fixture_provider.called

    authorization_provider = MemoryCredentialProvider()
    authorization_provider._authorization_store = UnavailableAuthorizationStore(())
    with pytest.raises(ScannerConfigurationError) as authorization_error:
        resolve(authorization_provider)
    assert "sensitive" not in str(authorization_error.value)
    assert not authorization_provider.called


@pytest.mark.parametrize("change", ["disabled-fixture", "revoked-grant", "missing-grant"])
def test_current_lease_authorization_does_not_survive_disable_or_revocation(change: str) -> None:
    provider = MemoryCredentialProvider()
    lease = resolve(provider)
    if change == "disabled-fixture":
        provider.fixture_source.registrations = (make_registration(enabled=False),)
    elif change == "revoked-grant":
        provider.authorization_store.records = (
            make_authorization(revoked_at=NOW + timedelta(seconds=1)),
        )
    else:
        provider.authorization_store.records = ()

    with pytest.raises(ScannerConfigurationError):
        provider.validate_lease_authorization(lease)
