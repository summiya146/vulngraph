"""Dependency-light shared contracts for synthetic JWT test tokens.

This module intentionally knows nothing about credential providers, signing
keys, PyJWT, or scanner implementation. It holds only the fixed variant names
and a one-use handoff for an already-issued synthetic token.
"""

from __future__ import annotations

import math
import threading
import time
from collections.abc import Callable
from enum import StrEnum


class JwtTestVariant(StrEnum):
    """The sole JWT variants permitted by the initial REST-4 test design."""

    VALID_CONTROL = "valid_control"
    INVALID_SIGNATURE = "invalid_signature"
    ALG_NONE = "alg_none"
    EXPIRED = "expired"
    FUTURE_NBF = "future_nbf"
    WRONG_ISSUER = "wrong_issuer"
    WRONG_AUDIENCE = "wrong_audience"


class IssuedSyntheticJwt:
    """Redacted, one-time handoff for an issued JWT tied to a live lease.

    ``consume`` returns the bearer token once to the trusted caller. The
    wrapper itself keeps no signing key or credential secret. Its deadline is
    capped at the lease deadline, and lease validity is checked again during
    consumption. This is an in-process coordination contract, not a guarantee
    that the caller cannot copy or replay the returned token.
    """

    __slots__ = (
        "_token",
        "_lease_is_valid",
        "_clock",
        "_expires_at",
        "_consumed",
        "_lock",
    )

    def __init__(
        self,
        token: str,
        *,
        lease_is_valid: Callable[[], bool],
        lease_expires_at: float,
        ttl_seconds: float,
        monotonic_clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Create a short-lived handoff; intended for trusted issuer code."""
        if not isinstance(token, str) or not token:
            raise ValueError("issued synthetic JWT must not be empty")
        if not callable(lease_is_valid) or not callable(monotonic_clock):
            raise TypeError("lease validity and clock must be callable")
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, (int, float))
            or not math.isfinite(ttl_seconds)
            or ttl_seconds <= 0
        ):
            raise ValueError("handoff lifetime must be a finite positive duration")
        if (
            isinstance(lease_expires_at, bool)
            or not isinstance(lease_expires_at, (int, float))
            or not math.isfinite(lease_expires_at)
        ):
            raise ValueError("lease deadline must be a finite monotonic timestamp")

        now = monotonic_clock()
        if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
            raise ValueError("monotonic clock must return a finite timestamp")
        if lease_expires_at <= now:
            raise ValueError("credential lease is expired")

        self._token: str | None = token
        self._lease_is_valid = lease_is_valid
        self._clock = monotonic_clock
        self._expires_at = min(float(now) + float(ttl_seconds), float(lease_expires_at))
        self._consumed = False
        self._lock = threading.Lock()

    @property
    def expires_at(self) -> float:
        """Monotonic handoff deadline, never later than the lease deadline."""
        return self._expires_at

    def consume(self) -> str:
        """Return the token once if both this handoff and its lease are valid."""
        with self._lock:
            if self._consumed or self._token is None:
                raise RuntimeError("synthetic JWT handoff is unavailable")

            try:
                now = self._clock()
                if isinstance(now, bool) or not isinstance(now, (int, float)):
                    raise ValueError("invalid monotonic timestamp")
                now = float(now)
                if not math.isfinite(now):
                    raise ValueError("invalid monotonic timestamp")
            except Exception:
                self._invalidate()
                raise RuntimeError("synthetic JWT handoff is unavailable") from None
            if now >= self._expires_at:
                self._invalidate()
                raise RuntimeError("synthetic JWT handoff has expired")

            try:
                lease_valid = self._lease_is_valid()
            except Exception:
                self._invalidate()
                raise RuntimeError("synthetic JWT lease is unavailable") from None
            if lease_valid is not True:
                self._invalidate()
                raise RuntimeError("synthetic JWT lease is unavailable")

            token = self._token
            self._invalidate()
            return token

    def _invalidate(self) -> None:
        self._token = None
        self._consumed = True

    def __repr__(self) -> str:
        return "IssuedSyntheticJwt(<redacted>)"

    def __str__(self) -> str:
        return "IssuedSyntheticJwt(<redacted>)"

    def __reduce_ex__(self, protocol: int) -> object:
        """Prevent pickle from becoming an accidental token serialization path."""
        raise TypeError("IssuedSyntheticJwt cannot be serialized")
