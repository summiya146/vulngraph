"""Capture bounded, sanitized metadata from one ordinary REST response."""

from __future__ import annotations

import re
import unicodedata

import httpx

from app.scanners.rest.models import (
    RateLimitHeaderName,
    RateLimitHeaderObservation,
    RateLimitHeaderState,
    RestResponseObservation,
)


_LIMIT_VALUE = re.compile(r"^[ \t]*([0-9]{1,12})(?:[ \t]*;[ \t]*w=([0-9]{1,12}))?[ \t]*$")
_INTEGER_VALUE = re.compile(r"^[0-9]{1,12}$")
_KNOWN_HEADERS: tuple[tuple[str, RateLimitHeaderName], ...] = (
    ("retry-after", RateLimitHeaderName.RETRY_AFTER),
    ("ratelimit", RateLimitHeaderName.RATE_LIMIT),
    ("ratelimit-limit", RateLimitHeaderName.RATE_LIMIT_LIMIT),
    ("ratelimit-remaining", RateLimitHeaderName.RATE_LIMIT_REMAINING),
    ("ratelimit-reset", RateLimitHeaderName.RATE_LIMIT_RESET),
    ("x-ratelimit-limit", RateLimitHeaderName.X_RATE_LIMIT_LIMIT),
    ("x-ratelimit-remaining", RateLimitHeaderName.X_RATE_LIMIT_REMAINING),
    ("x-ratelimit-reset", RateLimitHeaderName.X_RATE_LIMIT_RESET),
)


def capture_response_observation(
    operation_id: str,
    response: httpx.Response,
) -> RestResponseObservation:
    """Extract status and allow-listed header signals, dropping raw values."""
    grouped: dict[str, list[str]] = {}
    for name, value in response.headers.multi_items():
        normalized_name = name.lower()
        if normalized_name.startswith("x-ratelimit-") or normalized_name in {
            header_name for header_name, _kind in _KNOWN_HEADERS
        }:
            grouped.setdefault(normalized_name, []).append(value)

    samples: list[RateLimitHeaderObservation] = []
    for header_name, kind in _KNOWN_HEADERS:
        values = grouped.get(header_name)
        if not values:
            continue
        if len(values) > 1:
            samples.append(
                RateLimitHeaderObservation(name=kind, state=RateLimitHeaderState.DUPLICATE)
            )
        else:
            samples.append(_capture_one_header(kind, values[0]))

    if any(
        name.startswith("x-ratelimit-")
        and name not in {known_name for known_name, _kind in _KNOWN_HEADERS}
        for name in grouped
    ):
        samples.append(
            RateLimitHeaderObservation(
                name=RateLimitHeaderName.X_RATE_LIMIT_OTHER,
                state=RateLimitHeaderState.PRESENT,
            )
        )

    return RestResponseObservation(
        operation_id=operation_id,
        status_code=response.status_code,
        rate_limit_headers=tuple(samples),
    )


def _capture_one_header(
    kind: RateLimitHeaderName,
    raw_value: str,
) -> RateLimitHeaderObservation:
    """Parse only simple documented forms and never return the raw value."""
    if any(
        unicodedata.category(character) == "Cc" and character != "\t"
        for character in raw_value
    ):
        return RateLimitHeaderObservation(name=kind, state=RateLimitHeaderState.MALFORMED)

    # HTTP optional whitespace is SP / HTAB only. Avoid str.strip()'s broader
    # Unicode whitespace behavior so malformed separators stay inconclusive.
    value = raw_value.strip(" \t")
    if not value:
        return RateLimitHeaderObservation(name=kind, state=RateLimitHeaderState.MALFORMED)

    if kind in {
        RateLimitHeaderName.RATE_LIMIT_LIMIT,
        RateLimitHeaderName.X_RATE_LIMIT_LIMIT,
    }:
        match = _LIMIT_VALUE.fullmatch(value)
        if match is None:
            return RateLimitHeaderObservation(name=kind, state=RateLimitHeaderState.MALFORMED)
        numeric_value = int(match.group(1))
        raw_window = match.group(2)
        if raw_window is not None and int(raw_window) == 0:
            return RateLimitHeaderObservation(name=kind, state=RateLimitHeaderState.MALFORMED)
        return RateLimitHeaderObservation(
            name=kind,
            state=RateLimitHeaderState.VALID,
            numeric_value=numeric_value,
            window_seconds=int(raw_window) if raw_window is not None else None,
        )

    if kind in {
        RateLimitHeaderName.RATE_LIMIT_REMAINING,
        RateLimitHeaderName.X_RATE_LIMIT_REMAINING,
        RateLimitHeaderName.RETRY_AFTER,
    }:
        # Retry-After HTTP dates and reset headers have varying semantics. Keep
        # their presence as evidence, but do not infer durations from them.
        if kind is RateLimitHeaderName.RETRY_AFTER and not _INTEGER_VALUE.fullmatch(value):
            return RateLimitHeaderObservation(name=kind, state=RateLimitHeaderState.PRESENT)
        if not _INTEGER_VALUE.fullmatch(value):
            return RateLimitHeaderObservation(name=kind, state=RateLimitHeaderState.MALFORMED)
        return RateLimitHeaderObservation(
            name=kind,
            state=RateLimitHeaderState.VALID,
            numeric_value=int(value),
        )

    # Consolidated RateLimit and reset formats are presence-only because their
    # grammar or time units are not interpreted by this initial check.
    return RateLimitHeaderObservation(name=kind, state=RateLimitHeaderState.PRESENT)
