"""REST-1 inventory, selection, normalization, and BaseScanner contract tests."""

import asyncio
from contextlib import asynccontextmanager
from uuid import UUID, uuid4

import httpx
import pytest
from pydantic import ValidationError

from app.core.request_limits import AssessmentRequestLimiter
from app.domain.finding import Confidence, Finding, Protocol
from app.scanners.base import BaseScanner
from app.scanners.exceptions import (
    FindingValidationError,
    ScannerConfigurationError,
    ScannerExecutionError,
    ScopeViolationError,
)
from app.scanners.rest.checks import REST_CHECK_REGISTRY
from app.scanners.rest.models import (
    RestCheckId,
    RestEvidence,
    RestObservation,
    RestOperation,
    RestOperationInventory,
    RestParameter,
    RestParameterLocation,
)
from app.scanners.rest.scanner import RestScanner
from app.schemas.scan import ScanOptions, ScanScope, ScanTarget


ASSESSMENT_ID = UUID("53b0b1b7-a880-45ca-ae20-50e54788fbea")


class CountingLimiter(AssessmentRequestLimiter):
    def __init__(self) -> None:
        self.acquires = 0
        self.releases = 0

    def request_permit(self):
        @asynccontextmanager
        async def permit():
            self.acquires += 1
            try:
                yield None
            finally:
                self.releases += 1

        return permit()


def make_operation(
    *,
    operation_id: str = "get_user",
    path_template: str = "users/{user_id}",
    method: str = "get",
    probe_approved: bool = True,
    read_only: bool = True,
    parameters: tuple[RestParameter, ...] | None = None,
    expected_rate_limit: dict[str, int] | None = None,
) -> RestOperation:
    if parameters is None:
        parameters = (
            RestParameter(
                name="user_id",
                location=RestParameterLocation.PATH,
                safe_baseline_value=17,
            ),
            RestParameter(
                name="search",
                location=RestParameterLocation.QUERY,
                safe_baseline_value="sample",
            ),
        )
    return RestOperation(
        operation_id=operation_id,
        path_template=path_template,
        method=method,
        parameters=parameters,
        expected_rate_limit=expected_rate_limit,
        probe_approved=probe_approved,
        read_only=read_only,
    )


def make_inventory(*operations: RestOperation) -> RestOperationInventory:
    return RestOperationInventory(operations=operations or (make_operation(),))


def make_scope(
    *,
    paths: tuple[str, ...] = ("/api/v1/**",),
    methods: tuple[str, ...] = ("GET",),
    excluded: tuple[str, ...] = (),
) -> ScanScope:
    return ScanScope(
        allowed_origins=("https://api.example.test",),
        allowed_path_patterns=paths,
        allowed_http_methods=methods,
        excluded_path_patterns=excluded,
    )


def make_scanner(
    *,
    check_ids: tuple[str, ...] = (RestCheckId.RATE_LIMIT.value,),
    inventory: RestOperationInventory | None = None,
    scope: ScanScope | None = None,
    limiter: CountingLimiter | None = None,
) -> RestScanner:
    return RestScanner(
        target=ScanTarget(base_url="https://api.example.test/api/v1"),
        scope=scope or make_scope(),
        options=ScanOptions(enabled_check_ids=check_ids),
        limiter=limiter or CountingLimiter(),
        assessment_id=ASSESSMENT_ID,
        operation_inventory=inventory or make_inventory(),
    )


def valid_observation(**overrides: object) -> RestObservation:
    values: dict[str, object] = {
        "check_id": RestCheckId.RATE_LIMIT,
        "operation_id": "get_user",
        "parameter_name": "search",
        "title": "Potential REST finding",
        "description": "A controlled observation suggests a weakness.",
        "vulnerability_type": "rate_limiting",
        "evidence": {"signal_codes": ("missing_limit_signal",), "probe_count": 2},
        "confidence": Confidence.LOW,
        "remediation": "Apply an appropriate server-side control.",
    }
    values.update(overrides)
    return RestObservation.model_validate(values)


def install_mock_transport(monkeypatch: pytest.MonkeyPatch, handler) -> list[httpx.AsyncClient]:
    real_client = httpx.AsyncClient
    clients: list[httpx.AsyncClient] = []

    def create_client(**kwargs: object) -> httpx.AsyncClient:
        client = real_client(transport=httpx.MockTransport(handler), **kwargs)
        clients.append(client)
        return client

    monkeypatch.setattr(httpx, "AsyncClient", create_client)
    return clients


def test_valid_scanner_construction_and_stable_check_order() -> None:
    scanner = make_scanner(
        check_ids=(RestCheckId.BOLA.value, RestCheckId.JWT.value)
    )

    assert isinstance(scanner, BaseScanner)
    assert scanner.assessment_id == ASSESSMENT_ID
    assert scanner.operation_inventory.operations[0].operation_id == "get_user"
    assert scanner.selected_check_ids == (RestCheckId.JWT.value, RestCheckId.BOLA.value)
    assert all(not check.implemented for check in scanner._checks)


def test_registry_contains_only_the_four_stable_rest_check_ids() -> None:
    assert tuple(REST_CHECK_REGISTRY) == (
        "rest.rate_limit",
        "rest.jwt",
        "rest.sql_injection",
        "rest.bola",
    )
    assert REST_CHECK_REGISTRY[RestCheckId.RATE_LIMIT.value].implemented
    assert all(
        not REST_CHECK_REGISTRY[check_id].implemented
        for check_id in (
            RestCheckId.JWT.value,
            RestCheckId.SQL_INJECTION.value,
            RestCheckId.BOLA.value,
        )
    )


@pytest.mark.parametrize(
    "check_ids",
    [(), ("rest.not_a_check",)],
)
def test_invalid_check_selection_fails_before_network_activity(
    monkeypatch: pytest.MonkeyPatch, check_ids: tuple[str, ...]
) -> None:
    sent: list[httpx.Request] = []
    install_mock_transport(
        monkeypatch,
        lambda request: (sent.append(request), httpx.Response(200, request=request))[1],
    )
    limiter = CountingLimiter()

    with pytest.raises(ScannerConfigurationError):
        make_scanner(check_ids=check_ids, limiter=limiter)

    assert sent == []
    assert limiter.acquires == limiter.releases == 0


def test_non_rest_check_id_is_rejected_before_network_activity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[httpx.Request] = []
    install_mock_transport(
        monkeypatch,
        lambda request: (sent.append(request), httpx.Response(200, request=request))[1],
    )
    limiter = CountingLimiter()
    with pytest.raises(ScannerConfigurationError, match="unknown REST check"):
        make_scanner(check_ids=("graphql.introspection",), limiter=limiter)
    assert sent == []
    assert limiter.acquires == limiter.releases == 0


def test_duplicate_operation_ids_are_rejected() -> None:
    with pytest.raises(ValidationError, match="operation_id values must be unique"):
        make_inventory(make_operation(), make_operation())


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("path_template", "/users"),
        ("path_template", "users/%2e%2e/admin"),
        ("path_template", "users/../admin"),
        ("path_template", "users//admin"),
        ("path_template", "users?select=all"),
        ("path_template", "users/{user_id"),
        ("method", "TRACE"),
        ("method", "CONNECT"),
        ("probe_approved", True),
    ],
)
def test_invalid_operation_path_method_or_metadata_is_rejected(
    field: str, value: object
) -> None:
    fields: dict[str, object] = {
        "operation_id": "get_user",
        "path_template": "users/{user_id}",
        "method": "GET",
        "parameters": (
            RestParameter(
                name="user_id",
                location=RestParameterLocation.PATH,
                safe_baseline_value="safe-id",
            ),
        ),
        "probe_approved": False,
        "read_only": True,
    }
    if field == "probe_approved" and value is True:
        fields["read_only"] = False
    fields[field] = value
    with pytest.raises(ValidationError):
        RestOperation.model_validate(fields)


def test_path_placeholders_require_matching_path_parameter_definitions() -> None:
    with pytest.raises(ValidationError, match="path placeholders must match"):
        make_operation(parameters=())


def test_path_parameter_rejects_unsafe_baseline_segment() -> None:
    with pytest.raises(ValidationError, match="single-segment baseline"):
        RestParameter(
            name="user_id",
            location=RestParameterLocation.PATH,
            safe_baseline_value="../other",
        )


def test_operation_method_and_path_must_fit_effective_scope() -> None:
    with pytest.raises(ScopeViolationError):
        make_scanner(scope=make_scope(methods=("POST",)))

    with pytest.raises(ScopeViolationError):
        make_scanner(scope=make_scope(excluded=("/api/v1/users/**",)))


def test_valid_rest_observation_normalizes_into_shared_finding() -> None:
    scanner = make_scanner()

    finding = scanner.normalize_result(valid_observation())

    assert isinstance(finding, Finding)
    assert finding.assessment_id == ASSESSMENT_ID
    assert finding.protocol is Protocol.REST
    assert finding.endpoint == "/users/{user_id}"
    assert finding.http_method == "GET"
    assert finding.check_id == RestCheckId.RATE_LIMIT.value
    assert finding.evidence == {
        "signal_codes": ["missing_limit_signal"],
        "response_status": None,
        "baseline_status": None,
        "probe_count": 2,
        "rate_limit_policy_comparison": None,
    }
    assert finding.severity is None


def test_invalid_observations_fail_with_finding_validation_error() -> None:
    scanner = make_scanner()

    with pytest.raises(FindingValidationError) as caught:
        scanner.normalize_result({"check_id": "not-a-check"})
    assert isinstance(caught.value.__cause__, ValidationError)

    with pytest.raises(FindingValidationError, match="unknown operation"):
        scanner.normalize_result(valid_observation(operation_id="unknown"))

    inventory_scanner = make_scanner(
        inventory=make_inventory(
            make_operation(operation_id="get_user"),
            make_operation(operation_id="unapproved", probe_approved=False),
        )
    )
    with pytest.raises(FindingValidationError, match="not approved for probing"):
        inventory_scanner.normalize_result(
            valid_observation(operation_id="unapproved")
        )

    with pytest.raises(FindingValidationError, match="not enabled"):
        scanner.normalize_result(
            valid_observation(check_id=RestCheckId.JWT)
        )

    with pytest.raises(FindingValidationError, match="unknown operation parameter"):
        scanner.normalize_result(valid_observation(parameter_name="missing"))


def test_registered_placeholder_fails_closed_without_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[httpx.Request] = []
    clients = install_mock_transport(
        monkeypatch,
        lambda request: (sent.append(request), httpx.Response(200, request=request))[1],
    )
    limiter = CountingLimiter()
    scanner = make_scanner(check_ids=(RestCheckId.JWT.value,), limiter=limiter)

    async def scenario() -> None:
        with pytest.raises(ScannerExecutionError, match="not implemented"):
            async with scanner:
                async for _finding in scanner.scan():
                    pass

    asyncio.run(scenario())
    assert sent == []
    assert limiter.acquires == limiter.releases == 0
    assert clients[0].is_closed


def test_checks_receive_only_probe_approved_read_only_operations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[httpx.Request] = []
    install_mock_transport(
        monkeypatch,
        lambda request: (sent.append(request), httpx.Response(200, request=request))[1],
    )
    limiter = CountingLimiter()
    inventory = make_inventory(
        make_operation(operation_id="approved"),
        make_operation(operation_id="unapproved", probe_approved=False),
        make_operation(
            operation_id="not_read_only",
            probe_approved=False,
            read_only=False,
        ),
    )
    scanner = make_scanner(inventory=inventory, limiter=limiter)
    received_operation_ids: list[tuple[str, ...]] = []

    class RecordingCheck:
        implemented = True
        check_id = RestCheckId.RATE_LIMIT

        async def run(self, observations, target, received_inventory, options):
            received_operation_ids.append(
                tuple(operation.operation_id for operation in received_inventory.operations)
            )
            assert tuple(item.operation_id for item in observations) == ("approved",)
            if False:
                yield None

    scanner._checks = (RecordingCheck(),)  # type: ignore[assignment]

    async def scenario() -> None:
        async with scanner:
            async for _finding in scanner.scan():
                pass

    asyncio.run(scenario())
    assert received_operation_ids == [("approved",)]
    assert [request.url.path for request in sent] == ["/api/v1/users/17"]
    assert limiter.acquires == limiter.releases == 1


def test_passive_rate_limit_scan_uses_one_permit_per_get_or_head_and_sanitizes_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(
            200,
            request=request,
            headers=[("RateLimit-Limit", "20;w=60"), ("X-Diagnostic", "private")],
            content=b"private response body",
        )

    clients = install_mock_transport(monkeypatch, handler)
    limiter = CountingLimiter()
    inventory = make_inventory(
        make_operation(
            operation_id="get_user",
            expected_rate_limit={"max_requests": 10, "window_seconds": 60},
        ),
        make_operation(
            operation_id="head_user",
            method="HEAD",
            path_template="users/{user_id}/summary",
        ),
        make_operation(
            operation_id="post_user",
            method="POST",
            path_template="users/{user_id}/search",
        ),
    )
    scanner = make_scanner(
        inventory=inventory,
        scope=make_scope(methods=("GET", "HEAD", "POST")),
        limiter=limiter,
    )

    async def scenario() -> list[Finding]:
        findings: list[Finding] = []
        async with scanner:
            async for finding in scanner.scan():
                findings.append(finding)
        return findings

    findings = asyncio.run(scenario())
    assert [request.method for request in sent] == ["GET", "HEAD"]
    assert limiter.acquires == limiter.releases == 2
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity is None
    assert finding.cvss_score is None
    assert finding.cvss_vector is None
    assert finding.evidence["rate_limit_policy_comparison"]["advertised_max_requests"] == 20
    serialized = finding.model_dump_json()
    assert "private response body" not in serialized
    assert "private" not in serialized
    assert clients[0].is_closed


def test_no_eligible_operations_fails_before_checks_or_requests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[httpx.Request] = []
    clients = install_mock_transport(
        monkeypatch,
        lambda request: (sent.append(request), httpx.Response(200, request=request))[1],
    )
    limiter = CountingLimiter()
    inventory = make_inventory(
        make_operation(operation_id="unapproved", probe_approved=False),
        make_operation(
            operation_id="not_read_only",
            probe_approved=False,
            read_only=False,
        ),
    )
    scanner = make_scanner(inventory=inventory, limiter=limiter)
    calls: list[bool] = []

    class RecordingCheck:
        implemented = True
        check_id = RestCheckId.RATE_LIMIT

        async def run(self, observations, target, received_inventory, options):
            calls.append(True)
            if False:
                yield None

    scanner._checks = (RecordingCheck(),)  # type: ignore[assignment]

    async def scenario() -> None:
        with pytest.raises(ScannerConfigurationError, match="no operations"):
            async with scanner:
                async for _finding in scanner.scan():
                    pass

    asyncio.run(scenario())
    assert calls == []
    assert sent == []
    assert limiter.acquires == limiter.releases == 0
    assert clients[0].is_closed


def test_scan_yields_normalized_findings_through_base_pipeline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[httpx.Request] = []
    clients = install_mock_transport(
        monkeypatch,
        lambda request: (sent.append(request), httpx.Response(200, request=request))[1],
    )

    class ObservationScanner(RestScanner):
        async def _scan(self):
            yield valid_observation()

    scanner = ObservationScanner(
        target=ScanTarget(base_url="https://api.example.test/api/v1"),
        scope=make_scope(),
        options=ScanOptions(enabled_check_ids=(RestCheckId.RATE_LIMIT.value,)),
        limiter=CountingLimiter(),
        assessment_id=ASSESSMENT_ID,
        operation_inventory=make_inventory(),
    )

    async def scenario() -> list[Finding]:
        findings: list[Finding] = []
        async with scanner:
            async for finding in scanner.scan():
                findings.append(finding)
        return findings

    findings = asyncio.run(scenario())
    assert len(findings) == 1
    assert findings[0].protocol is Protocol.REST
    assert sent == []
    assert clients[0].is_closed


def test_cancellation_propagates_and_closes_scanner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[httpx.Request] = []
    clients = install_mock_transport(
        monkeypatch,
        lambda request: (sent.append(request), httpx.Response(200, request=request))[1],
    )
    started = asyncio.Event()
    limiter = CountingLimiter()

    class BlockingScanner(RestScanner):
        async def _scan(self):
            started.set()
            await asyncio.Event().wait()
            if False:
                yield None

    scanner = BlockingScanner(
        target=ScanTarget(base_url="https://api.example.test/api/v1"),
        scope=make_scope(),
        options=ScanOptions(enabled_check_ids=(RestCheckId.RATE_LIMIT.value,)),
        limiter=limiter,
        assessment_id=ASSESSMENT_ID,
        operation_inventory=make_inventory(),
    )

    async def scenario() -> None:
        async def consume() -> None:
            async with scanner:
                async for _finding in scanner.scan():
                    pass

        task = asyncio.create_task(consume())
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(scenario())
    assert sent == []
    assert limiter.acquires == limiter.releases == 0
    assert clients[0].is_closed


def test_rest_scanner_has_required_base_hooks_and_extra_assessment_input() -> None:
    assert issubclass(RestScanner, BaseScanner)
    assert RestScanner._scan is not BaseScanner._scan
    assert RestScanner.normalize_result is not BaseScanner.normalize_result

    with pytest.raises(ScannerConfigurationError, match="validated RestOperationInventory"):
        RestScanner(  # type: ignore[arg-type]
            target=ScanTarget(base_url="https://api.example.test/api/v1"),
            scope=make_scope(),
            options=ScanOptions(enabled_check_ids=(RestCheckId.RATE_LIMIT.value,)),
            limiter=CountingLimiter(),
            assessment_id=ASSESSMENT_ID,
            operation_inventory=(),
        )
