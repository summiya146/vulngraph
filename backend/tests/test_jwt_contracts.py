from __future__ import annotations

import pickle
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from app.core.jwt_contracts import IssuedSyntheticJwt, JwtTestVariant, LeaseValidityBinding


class FakeClock:
    def __init__(self, now: float = 100.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def make_handoff(
    *,
    clock: FakeClock | None = None,
    lease_deadline: float = 200.0,
    ttl_seconds: float = 30.0,
    valid: list[bool] | None = None,
) -> IssuedSyntheticJwt:
    current_clock = clock or FakeClock()
    lease_state = valid if valid is not None else [True]
    return IssuedSyntheticJwt(
        "synthetic.jwt.token",
        lease_binding=LeaseValidityBinding(lambda: lease_state[0]),
        lease_expires_at=lease_deadline,
        ttl_seconds=ttl_seconds,
        monotonic_clock=current_clock,
    )


def test_variant_enum_has_exactly_the_seven_approved_values() -> None:
    assert tuple(item.name for item in JwtTestVariant) == (
        "VALID_CONTROL",
        "INVALID_SIGNATURE",
        "ALG_NONE",
        "EXPIRED",
        "FUTURE_NBF",
        "WRONG_ISSUER",
        "WRONG_AUDIENCE",
    )
    assert tuple(item.value for item in JwtTestVariant) == (
        "valid_control",
        "invalid_signature",
        "alg_none",
        "expired",
        "future_nbf",
        "wrong_issuer",
        "wrong_audience",
    )


def test_handoff_repr_and_string_are_redacted_and_not_serializable() -> None:
    token = "eyJhbGciOiJIUzI1NiJ9.synthetic-secret-signature"
    handoff = IssuedSyntheticJwt(
        token,
        lease_binding=LeaseValidityBinding(lambda: True),
        lease_expires_at=200.0,
        ttl_seconds=20.0,
        monotonic_clock=FakeClock(),
    )

    assert token not in repr(handoff)
    assert token not in str(handoff)
    assert "model_dump" not in dir(handoff)
    assert "to_dict" not in dir(handoff)
    with pytest.raises(TypeError, match="cannot be serialized"):
        pickle.dumps(handoff)


def test_handoff_consumes_once() -> None:
    handoff = make_handoff()

    assert handoff.consume() == "synthetic.jwt.token"
    with pytest.raises(RuntimeError, match="unavailable"):
        handoff.consume()


def test_handoff_binding_is_opaque_exact_and_immutable() -> None:
    binding = LeaseValidityBinding(lambda: True)
    handoff = IssuedSyntheticJwt(
        "synthetic.jwt.token",
        lease_binding=binding,
        lease_expires_at=200.0,
        ttl_seconds=20.0,
        monotonic_clock=FakeClock(),
    )

    assert handoff._is_bound_to(binding)
    assert not handoff._is_bound_to(LeaseValidityBinding(lambda: True))
    assert "synthetic.jwt.token" not in repr(binding)
    with pytest.raises(AttributeError):
        binding._is_valid = lambda: False  # type: ignore[misc]
    with pytest.raises(AttributeError):
        handoff._lease_binding = LeaseValidityBinding(lambda: True)  # type: ignore[misc]


def test_handoff_deadline_is_capped_by_lease_expiry() -> None:
    clock = FakeClock(100.0)
    handoff = make_handoff(clock=clock, lease_deadline=105.0, ttl_seconds=30.0)

    assert handoff.expires_at == 105.0
    clock.now = 104.999
    assert handoff.consume() == "synthetic.jwt.token"


def test_expired_handoff_cannot_be_consumed_or_reused() -> None:
    clock = FakeClock(100.0)
    handoff = make_handoff(clock=clock, lease_deadline=200.0, ttl_seconds=5.0)
    clock.now = 105.0

    with pytest.raises(RuntimeError, match="expired"):
        handoff.consume()
    with pytest.raises(RuntimeError, match="unavailable"):
        handoff.consume()


def test_clock_failure_invalidates_handoff_and_redacts_clock_error() -> None:
    class FailingClock:
        def __init__(self) -> None:
            self.calls = 0

        def __call__(self) -> float:
            self.calls += 1
            if self.calls == 1:
                return 100.0
            raise RuntimeError("sensitive clock failure detail")

    handoff = IssuedSyntheticJwt(
        "synthetic.jwt.token",
        lease_binding=LeaseValidityBinding(lambda: True),
        lease_expires_at=200.0,
        ttl_seconds=30.0,
        monotonic_clock=FailingClock(),
    )

    with pytest.raises(RuntimeError, match="synthetic JWT handoff is unavailable") as error:
        handoff.consume()

    assert "sensitive clock failure detail" not in str(error.value)
    assert handoff._token is None
    with pytest.raises(RuntimeError, match="unavailable"):
        handoff.consume()


@pytest.mark.parametrize(
    "invalid_timestamp",
    ["not-a-timestamp", 10**1000],
    ids=["non-numeric", "integer-too-large-for-float"],
)
def test_invalid_clock_result_invalidates_handoff(
    invalid_timestamp: object,
) -> None:
    class InvalidResultClock:
        def __init__(self) -> None:
            self.calls = 0

        def __call__(self) -> object:
            self.calls += 1
            return 100.0 if self.calls == 1 else invalid_timestamp

    handoff = IssuedSyntheticJwt(
        "synthetic.jwt.token",
        lease_binding=LeaseValidityBinding(lambda: True),
        lease_expires_at=200.0,
        ttl_seconds=30.0,
        monotonic_clock=InvalidResultClock(),  # type: ignore[arg-type]
    )

    with pytest.raises(RuntimeError, match="synthetic JWT handoff is unavailable") as error:
        handoff.consume()

    assert invalid_timestamp.__class__.__name__ not in str(error.value)
    assert handoff._token is None
    with pytest.raises(RuntimeError, match="unavailable"):
        handoff.consume()


def test_expired_lease_deadline_is_rejected_at_construction() -> None:
    with pytest.raises(ValueError, match="lease is expired"):
        make_handoff(lease_deadline=100.0)


def test_released_or_invalid_lease_prevents_consumption() -> None:
    lease_valid = [True]
    handoff = make_handoff(valid=lease_valid)
    lease_valid[0] = False

    with pytest.raises(RuntimeError, match="lease is unavailable"):
        handoff.consume()
    with pytest.raises(RuntimeError, match="unavailable"):
        handoff.consume()


def test_lease_callback_failure_fails_closed_without_leaking_details() -> None:
    def failed_check() -> bool:
        raise RuntimeError("do not expose this provider detail")

    handoff = IssuedSyntheticJwt(
        "synthetic.jwt.token",
        lease_binding=LeaseValidityBinding(failed_check),
        lease_expires_at=200.0,
        ttl_seconds=10.0,
        monotonic_clock=FakeClock(),
    )

    with pytest.raises(RuntimeError, match="lease is unavailable") as error:
        handoff.consume()
    assert "provider detail" not in str(error.value)


def test_concurrent_consumption_returns_token_to_exactly_one_caller() -> None:
    handoff = make_handoff()
    worker_count = 12
    barrier = Barrier(worker_count)

    def attempt_consume() -> str | None:
        barrier.wait()
        try:
            return handoff.consume()
        except RuntimeError:
            return None

    with ThreadPoolExecutor(max_workers=worker_count) as pool:
        results = list(pool.map(lambda _: attempt_consume(), range(worker_count)))

    assert results.count("synthetic.jwt.token") == 1
    assert results.count(None) == worker_count - 1


@pytest.mark.parametrize(
    ("token", "lease_deadline", "ttl_seconds"),
    [
        ("", 200.0, 10.0),
        ("token", float("inf"), 10.0),
        ("token", 200.0, float("nan")),
    ],
)
def test_invalid_handoff_inputs_are_rejected(
    token: str,
    lease_deadline: float,
    ttl_seconds: float,
) -> None:
    with pytest.raises((TypeError, ValueError)):
        IssuedSyntheticJwt(
            token,
            lease_binding=LeaseValidityBinding(lambda: True),
            lease_expires_at=lease_deadline,
            ttl_seconds=ttl_seconds,
            monotonic_clock=FakeClock(),
        )
