"""REST check registry in deterministic execution order.

Rate-limit classification is passive and consumes shared scanner snapshots.
JWT, SQL injection, and BOLA remain fail-closed placeholders.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import ClassVar, Mapping

from app.scanners.rest.checks.base import RestCheck, UnimplementedRestCheck
from app.scanners.rest.checks.rate_limit import RateLimitCheck
from app.scanners.rest.models import RestCheckId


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
