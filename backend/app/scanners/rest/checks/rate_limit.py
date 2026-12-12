"""Conservative classifier for explicitly configured rate-limit expectations."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import ClassVar

from app.domain.finding import Confidence
from app.scanners.rest.checks.base import RestCheck
from app.scanners.rest.models import (
    RateLimitHeaderName,
    RateLimitHeaderState,
    RateLimitPolicyComparison,
    RestCheckId,
    RestEvidence,
    RestObservation,
    RestOperation,
    RestOperationInventory,
    RestResponseObservation,
)
from app.schemas.scan import ScanOptions, ScanTarget


def classify_rate_limit(
    operation: RestOperation,
    response: RestResponseObservation,
) -> RestObservation | None:
    """Return a finding only for a clear advertised-policy contradiction.

    Headers describe server policy; they do not prove runtime enforcement.
    Ambiguous, unsupported, absent, or malformed signals are inconclusive.
    """
    expected = operation.expected_rate_limit
    if expected is None or response.operation_id != operation.operation_id:
        return None

    supported = {
        RateLimitHeaderName.RATE_LIMIT_LIMIT,
        RateLimitHeaderName.X_RATE_LIMIT_LIMIT,
    }
    candidates = [header for header in response.rate_limit_headers if header.name in supported]
    if len(candidates) != 1:
        return None

    advertised = candidates[0]
    if (
        advertised.state is not RateLimitHeaderState.VALID
        or advertised.numeric_value is None
        or advertised.window_seconds is None
        or advertised.window_seconds != expected.window_seconds
        or advertised.numeric_value <= expected.max_requests
    ):
        return None

    comparison = RateLimitPolicyComparison(
        header_name=advertised.name,
        expected_max_requests=expected.max_requests,
        expected_window_seconds=expected.window_seconds,
        advertised_max_requests=advertised.numeric_value,
        advertised_window_seconds=advertised.window_seconds,
    )
    return RestObservation(
        check_id=RestCheckId.RATE_LIMIT,
        operation_id=operation.operation_id,
        title="Advertised rate limit exceeds the configured expectation",
        description=(
            "The response advertises a higher request allowance than the explicitly "
            "configured expectation for the same time window. This is a policy "
            "mismatch; the advertised header does not independently prove runtime enforcement."
        ),
        vulnerability_type="rate_limiting",
        evidence=RestEvidence(
            signal_codes=("advertised_limit_exceeds_expected",),
            response_status=response.status_code,
            rate_limit_policy_comparison=comparison,
        ),
        confidence=Confidence.LOW,
        remediation=(
            "Review the endpoint's documented rate-limit policy and configure server-side "
            "limits that match the intended allowance. Verify enforcement through authorized "
            "operational monitoring rather than additional scanner traffic."
        ),
    )


class RateLimitCheck(RestCheck):
    """Classify passive response snapshots; never creates network traffic."""

    check_id: ClassVar[RestCheckId] = RestCheckId.RATE_LIMIT
    implemented: ClassVar[bool] = True

    async def run(
        self,
        observations: tuple[RestResponseObservation, ...],
        target: ScanTarget,
        inventory: RestOperationInventory,
        options: ScanOptions,
    ) -> AsyncIterator[RestObservation]:
        del target, options  # The classifier needs only snapshots and inventory metadata.
        operations = {operation.operation_id: operation for operation in inventory.operations}
        for response in observations:
            operation = operations.get(response.operation_id)
            if operation is None:
                continue
            finding = classify_rate_limit(operation, response)
            if finding is not None:
                yield finding


__all__ = ["RateLimitCheck", "classify_rate_limit"]
