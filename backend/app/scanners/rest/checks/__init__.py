"""REST check registry in deterministic execution order.

All entries are explicit placeholders in REST-1. They fail closed and perform
no network activity until their individual probe stages are implemented.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import ClassVar, Mapping

from app.scanners.rest.checks.base import RestCheck, UnimplementedRestCheck
from app.scanners.rest.models import RestCheckId


class RateLimitCheck(UnimplementedRestCheck):
    """Placeholder for the future conservative rate-limit check."""

    check_id: ClassVar[RestCheckId] = RestCheckId.RATE_LIMIT


class JwtSecurityCheck(UnimplementedRestCheck):
    """Placeholder for the future JWT security check."""

    check_id: ClassVar[RestCheckId] = RestCheckId.JWT


class SqlInjectionCheck(UnimplementedRestCheck):
    """Placeholder for the future non-destructive SQL injection check."""

    check_id: ClassVar[RestCheckId] = RestCheckId.SQL_INJECTION


class BolaCheck(UnimplementedRestCheck):
    """Placeholder for the future controlled-resource BOLA check."""

    check_id: ClassVar[RestCheckId] = RestCheckId.BOLA


# Dict insertion order provides the scanner's stable run order.
REST_CHECK_REGISTRY: Mapping[str, type[RestCheck]] = MappingProxyType(
    {
        RateLimitCheck.check_id.value: RateLimitCheck,
        JwtSecurityCheck.check_id.value: JwtSecurityCheck,
        SqlInjectionCheck.check_id.value: SqlInjectionCheck,
        BolaCheck.check_id.value: BolaCheck,
    }
)

__all__ = [
    "BolaCheck",
    "JwtSecurityCheck",
    "RateLimitCheck",
    "REST_CHECK_REGISTRY",
    "RestCheck",
    "SqlInjectionCheck",
]
