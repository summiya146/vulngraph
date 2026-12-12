"""REST-3B centralized SQL comparison request execution tests."""

import asyncio
from contextlib import asynccontextmanager
from urllib.parse import parse_qsl
from uuid import UUID

import httpx
import pytest

from app.core.request_limits import AssessmentRequestLimiter
from app.domain.finding import Confidence, Finding
from app.scanners.exceptions import (
    FindingValidationError,
    RequestBudgetExceeded,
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
    SqlInjectionComparisonEvidence,
    SqlInjectionProbeResult,
)
from app.scanners.rest.scanner import (
    MAX_SQL_INJECTION_RESPONSE_BODY_BYTES,
    RestScanner,
    _parse_supported_content_type,
)
from app.schemas.scan import ScanOptions, ScanScope, ScanTarget


ASSESSMENT_ID = UUID("53b0b1b7-a880-45ca-ae20-50e54788fbea")


class CountingLimiter(AssessmentRequestLimiter):
    def __init__(self, *, fail_on: int | None = None) -> None:
        self.acquires = 0
        self.releases = 0
        self.fail_on = fail_on

    def request_permit(self):
        @asynccontextmanager
        async def permit():
            self.acquires += 1
            if self.fail_on == self.acquires:
                raise RequestBudgetExceeded("assessment request budget is exhausted")
            try:
                yield None
            finally:
                self.releases += 1

        return permit()


class ResponseBodyStream(httpx.AsyncByteStream):
    """Return response bytes through a stream so bounded-read tests are realistic."""

    def __init__(self, body: bytes) -> None:
        self.body = body
        self.closed = False

    async def __aiter__(self):
        if self.body:
            yield self.body

    async def aclose(self) -> None:
        self.closed = True


def approved_operation(*, parameter_count: int = 1) -> RestOperation:
    parameters = [
        RestParameter(
            name=f"search{index}" if index else "search",
            location=RestParameterLocation.QUERY,
            safe_baseline_value=f"synthetic-{index}" if index else "synthetic-item",
            sql_injection_test_approved=True,
        )
        for index in range(parameter_count)
    ]
    parameters.extend(
        (
            RestParameter(
                name="page",
                location=RestParameterLocation.QUERY,
                safe_baseline_value="2",
            ),
            RestParameter(
                name="locale",
                location=RestParameterLocation.QUERY,
                safe_baseline_value="en",
            ),
        )
    )
    return RestOperation(
        operation_id="search_items",
        path_template="items/search",
        method="GET",
        parameters=tuple(parameters),
        probe_approved=True,
        read_only=True,
        sql_injection_test_approved=True,
        synthetic_test_data_approved=True,
    )


def make_scanner(
    *,
    operation: RestOperation | None = None,
    limiter: CountingLimiter | None = None,
    paths: tuple[str, ...] = ("/api/**",),
    exclusions: tuple[str, ...] = (),
    check_ids: tuple[str, ...] = (RestCheckId.SQL_INJECTION.value,),
) -> tuple[RestScanner, CountingLimiter]:
    request_limiter = limiter or CountingLimiter()
    scanner = RestScanner(
        target=ScanTarget(base_url="https://api.example.test/api/v1"),
        scope=ScanScope(
            allowed_origins=("https://api.example.test",),
            allowed_path_patterns=paths,
            allowed_http_methods=("GET",),
            excluded_path_patterns=exclusions,
        ),
        options=ScanOptions(enabled_check_ids=check_ids),
        limiter=request_limiter,
        assessment_id=ASSESSMENT_ID,
        operation_inventory=RestOperationInventory(
            operations=(operation or approved_operation(),)
        ),
    )
    return scanner, request_limiter


def install_transport(monkeypatch: pytest.MonkeyPatch, handler) -> list[httpx.AsyncClient]:
    real_client = httpx.AsyncClient
    clients: list[httpx.AsyncClient] = []

    def create_client(**kwargs: object) -> httpx.AsyncClient:
        client = real_client(transport=httpx.MockTransport(handler), **kwargs)
        clients.append(client)
        return client

    monkeypatch.setattr(httpx, "AsyncClient", create_client)
    return clients


def response(
    request: httpx.Request,
    body: bytes = b'{"rows":[{"id":1}]}',
    status: int = 200,
    *,
    content_type: str = "application/json",
    headers: list[tuple[str, str]] | None = None,
):
    return httpx.Response(
        status,
        request=request,
        headers=headers if headers is not None else {"content-type": content_type},
        stream=ResponseBodyStream(body),
    )


@pytest.mark.parametrize(
    "value,expected",
    [
        ("application/json", "application/json;()"),
        ("application/problem+json", "application/problem+json;()"),
        ("text/plain", "text/plain;()"),
        ("text/plain; charset=utf-8", "text/plain;(('charset', 'utf-8'),)"),
        (' text/plain ; charset = "UTF-8" ', "text/plain;(('charset', 'utf-8'),)"),
        (
            "text/plain; format=flowed; charset=utf-8",
            "text/plain;(('charset', 'utf-8'), ('format', 'flowed'))",
        ),
    ],
)
def test_strict_content_type_parser_accepts_supported_valid_values(
    value: str,
    expected: str,
) -> None:
    assert _parse_supported_content_type(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "text/",
        "/plain",
        "text",
        "application/+json",
        "application/*+json",
        "application/foo+json+",
        "text/pl ain",
        "text/plain; charset",
        "text/plain; =utf-8",
        'text/plain; charset="unterminated',
        "text/plain; charset=utf-8; CHARSET=latin1",
        "text/plain, application/json",
        "text/plain\r\nX-Injected: yes",
        "text/pläin",
    ],
)
def test_strict_content_type_parser_rejects_malformed_or_ambiguous_values(
    value: str,
) -> None:
    assert _parse_supported_content_type(value) is None


def test_content_type_parameters_must_be_compatible() -> None:
    assert _parse_supported_content_type("text/plain; charset=utf-8") == (
        _parse_supported_content_type('text/plain; CHARSET="UTF-8"')
    )
    assert _parse_supported_content_type("text/plain; charset=utf-8") != (
        _parse_supported_content_type("text/plain; charset=iso-8859-1")
    )


def test_one_baseline_fixed_pair_and_parameter_name_survives_finding_normalization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        body = b'{"rows":[]}' if len(sent) == 3 else b'{"rows":[{"id":1}]}'
        return response(request, body)

    clients = install_transport(monkeypatch, handler)
    scanner, limiter = make_scanner()
    findings: list[Finding] = []

    async def consume() -> None:
        async with scanner:
            async for finding in scanner.scan():
                findings.append(finding)

    asyncio.run(consume())

    assert [request.method for request in sent] == ["GET", "GET", "GET"]
    assert [request.url.path for request in sent] == [
        "/api/v1/items/search",
        "/api/v1/items/search",
        "/api/v1/items/search",
    ]
    query_pairs = [parse_qsl(request.url.query.decode()) for request in sent]
    assert query_pairs == [
        [("search", "synthetic-item"), ("page", "2"), ("locale", "en")],
        [("search", "synthetic-item' AND '1'='1"), ("page", "2"), ("locale", "en")],
        [("search", "synthetic-item' AND '1'='2"), ("page", "2"), ("locale", "en")],
    ]
    assert limiter.acquires == limiter.releases == 3
    assert len(findings) == 1
    finding = findings[0]
    assert finding.check_id == RestCheckId.SQL_INJECTION.value
    assert finding.confidence is Confidence.MEDIUM
    assert finding.cvss_score is None
    assert finding.cvss_vector is None
    assert finding.severity is None
    assert "boolean-condition differential" in finding.title
    assert finding.evidence["signal_codes"] == ["sql_boolean_differential"]
    assert finding.evidence["parameter_name"] == "search"
    serialized = finding.model_dump_json()
    assert "synthetic-item" not in serialized
    assert "AND" not in serialized
    assert "rows" not in serialized
    assert "body_digest" not in serialized
    assert clients[0].is_closed


@pytest.mark.parametrize(
    "content_type",
    [
        "text/",
        "/plain",
        "text",
        "application/+json",
        "application/*+json",
        "application/foo+json+",
        "text/pl ain",
        "text/plain; charset",
        "text/plain; =utf-8",
        'text/plain; charset="unterminated',
        "text/plain; charset=utf-8; CHARSET=latin1",
        "text/plain, application/json",
    ],
)
def test_malformed_content_type_never_produces_sql_finding(
    monkeypatch: pytest.MonkeyPatch,
    content_type: str,
) -> None:
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return response(request, b'{"rows":[]}', content_type=content_type)

    install_transport(monkeypatch, handler)
    scanner, limiter = make_scanner()
    findings: list[Finding] = []

    async def consume() -> None:
        async with scanner:
            async for finding in scanner.scan():
                findings.append(finding)

    asyncio.run(consume())
    assert len(sent) == 1  # Invalid baseline media type suppresses comparisons.
    assert limiter.acquires == limiter.releases == 1
    assert findings == []


def test_duplicate_content_type_headers_are_inconclusive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return response(
            request,
            headers=[
                ("content-type", "text/plain"),
                ("content-type", "application/json"),
            ],
        )

    install_transport(monkeypatch, handler)
    scanner, limiter = make_scanner()
    findings: list[Finding] = []

    async def consume() -> None:
        async with scanner:
            async for finding in scanner.scan():
                findings.append(finding)

    asyncio.run(consume())
    assert len(sent) == 1
    assert limiter.acquires == limiter.releases == 1
    assert findings == []


def test_valid_supported_content_type_parameters_compare_canonically(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[httpx.Request] = []
    content_types = (
        "text/plain; format=flowed; charset=utf-8",
        'text/plain; charset="UTF-8"; format=flowed',
        "text/plain; charset=utf-8; format=flowed",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        body = b"baseline" if len(sent) < 3 else b"different"
        return response(request, body, content_type=content_types[len(sent) - 1])

    install_transport(monkeypatch, handler)
    scanner, _limiter = make_scanner()
    findings: list[Finding] = []

    async def consume() -> None:
        async with scanner:
            async for finding in scanner.scan():
                findings.append(finding)

    asyncio.run(consume())
    assert len(sent) == 3
    assert len(findings) == 1


def test_conflicting_content_type_parameters_do_not_produce_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[httpx.Request] = []
    content_types = (
        "text/plain; charset=utf-8",
        "text/plain; charset=utf-8",
        "text/plain; charset=iso-8859-1",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        body = b"baseline" if len(sent) < 3 else b"different"
        return response(request, body, content_type=content_types[len(sent) - 1])

    install_transport(monkeypatch, handler)
    scanner, _limiter = make_scanner()
    findings: list[Finding] = []

    async def consume() -> None:
        async with scanner:
            async for finding in scanner.scan():
                findings.append(finding)

    asyncio.run(consume())
    assert len(sent) == 3
    assert findings == []


def test_each_approved_parameter_gets_its_own_fixed_pair_after_one_baseline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[httpx.Request] = []
    install_transport(
        monkeypatch,
        lambda request: (sent.append(request), response(request))[1],
    )
    scanner, limiter = make_scanner(operation=approved_operation(parameter_count=2))

    async def consume() -> None:
        async with scanner:
            async for _finding in scanner.scan():
                pass

    asyncio.run(consume())

    assert len(sent) == 5  # one shared baseline plus two requests for each parameter
    query_pairs = [parse_qsl(item.url.query.decode()) for item in sent]
    assert query_pairs[0] == [
        ("search", "synthetic-item"),
        ("search1", "synthetic-1"),
        ("page", "2"),
        ("locale", "en"),
    ]
    assert [dict(pairs) for pairs in query_pairs[1:]] == [
        {
            "search": "synthetic-item' AND '1'='1",
            "search1": "synthetic-1",
            "page": "2",
            "locale": "en",
        },
        {
            "search": "synthetic-item' AND '1'='2",
            "search1": "synthetic-1",
            "page": "2",
            "locale": "en",
        },
        {
            "search": "synthetic-item",
            "search1": "synthetic-1' AND '1'='1",
            "page": "2",
            "locale": "en",
        },
        {
            "search": "synthetic-item",
            "search1": "synthetic-1' AND '1'='2",
            "page": "2",
            "locale": "en",
        },
    ]
    assert limiter.acquires == limiter.releases == len(sent)


@pytest.mark.parametrize(
    "status,body,content_type",
    [
        (500, b'{"error":"server"}', "application/json"),
        (200, b"", "application/json"),
        (200, b"binary", "application/octet-stream"),
        (
            200,
            b"x" * (MAX_SQL_INJECTION_RESPONSE_BODY_BYTES + 1),
            "application/json",
        ),
    ],
)
def test_unsuitable_baseline_sends_no_comparison_requests(
    monkeypatch: pytest.MonkeyPatch,
    status: int,
    body: bytes,
    content_type: str,
) -> None:
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(
            status,
            request=request,
            headers={"content-type": content_type},
            stream=ResponseBodyStream(body),
        )

    install_transport(monkeypatch, handler)
    scanner, limiter = make_scanner()
    findings: list[Finding] = []

    async def consume() -> None:
        async with scanner:
            async for finding in scanner.scan():
                findings.append(finding)

    asyncio.run(consume())
    assert len(sent) == 1
    assert limiter.acquires == limiter.releases == 1
    assert findings == []


def test_oversized_comparison_response_is_not_digested_or_retained(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        body = (
            b"x" * (MAX_SQL_INJECTION_RESPONSE_BODY_BYTES + 1)
            if len(sent) == 2
            else b'{"rows":[]} ' if len(sent) == 3 else b'{"rows":[1]}'
        )
        return response(request, body)

    install_transport(monkeypatch, handler)
    scanner, limiter = make_scanner()
    findings: list[Finding] = []

    async def consume() -> None:
        async with scanner:
            async for finding in scanner.scan():
                findings.append(finding)

    asyncio.run(consume())
    assert len(sent) == 3
    assert limiter.acquires == limiter.releases == 3
    assert findings == []


def test_out_of_scope_baseline_fails_before_transport_or_permit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[httpx.Request] = []
    install_transport(
        monkeypatch,
        lambda request: (sent.append(request), response(request))[1],
    )
    limiter = CountingLimiter()

    with pytest.raises(ScopeViolationError):
        make_scanner(limiter=limiter, exclusions=("/api/v1/items/**",))

    assert sent == []
    assert limiter.acquires == limiter.releases == 0


def test_runtime_revalidation_rejects_invalid_sql_configuration_before_requests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[httpx.Request] = []
    install_transport(
        monkeypatch,
        lambda request: (sent.append(request), response(request))[1],
    )
    limiter = CountingLimiter()
    parameter = RestParameter(
        name="search",
        location=RestParameterLocation.QUERY,
        safe_baseline_value="synthetic-item",
        sql_injection_test_approved=True,
    )
    invalid_operation = RestOperation.model_construct(
        operation_id="search_items",
        path_template="items/search",
        method="POST",
        parameters=(parameter,),
        probe_approved=True,
        read_only=True,
        sql_injection_test_approved=True,
        synthetic_test_data_approved=True,
    )
    bypassed_inventory = RestOperationInventory.model_construct(
        operations=(invalid_operation,)
    )

    with pytest.raises(ScannerConfigurationError, match="operation_inventory failed validation"):
        RestScanner(
            target=ScanTarget(base_url="https://api.example.test/api/v1"),
            scope=ScanScope(
                allowed_origins=("https://api.example.test",),
                allowed_path_patterns=("/api/**",),
                allowed_http_methods=("GET", "POST"),
            ),
            options=ScanOptions(enabled_check_ids=(RestCheckId.SQL_INJECTION.value,)),
            limiter=limiter,
            assessment_id=ASSESSMENT_ID,
            operation_inventory=bypassed_inventory,
        )

    assert sent == []
    assert limiter.acquires == limiter.releases == 0


@pytest.mark.parametrize(
    "check_ids",
    [
        (RestCheckId.JWT.value,),
        (RestCheckId.SQL_INJECTION.value, RestCheckId.JWT.value),
    ],
)
def test_unimplemented_selected_checks_fail_before_any_request(
    monkeypatch: pytest.MonkeyPatch,
    check_ids: tuple[str, ...],
) -> None:
    sent: list[httpx.Request] = []
    clients = install_transport(
        monkeypatch,
        lambda request: (sent.append(request), response(request))[1],
    )
    scanner, limiter = make_scanner(check_ids=check_ids)
    scanner._checks = tuple(REST_CHECK_REGISTRY[check_id]() for check_id in scanner.selected_check_ids)

    async def consume() -> None:
        with pytest.raises(ScannerExecutionError, match="not implemented"):
            async with scanner:
                async for _finding in scanner.scan():
                    pass

    asyncio.run(consume())
    assert sent == []
    assert limiter.acquires == limiter.releases == 0
    assert clients[0].is_closed


def test_budget_exhaustion_during_pair_propagates_without_partial_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[httpx.Request] = []
    install_transport(
        monkeypatch,
        lambda request: (sent.append(request), response(request))[1],
    )
    scanner, limiter = make_scanner(limiter=CountingLimiter(fail_on=3))
    findings: list[Finding] = []

    async def consume() -> None:
        with pytest.raises(RequestBudgetExceeded):
            async with scanner:
                async for finding in scanner.scan():
                    findings.append(finding)

    asyncio.run(consume())
    assert len(sent) == 2  # baseline and first comparison only
    assert limiter.acquires == 3
    assert limiter.releases == 2
    assert findings == []


def test_cancellation_during_comparison_propagates_and_releases_permit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[httpx.Request] = []
    comparison_started = asyncio.Event()

    async def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        if len(sent) == 2:
            comparison_started.set()
            await asyncio.Event().wait()
        return response(request)

    clients = install_transport(monkeypatch, handler)
    scanner, limiter = make_scanner()

    async def consume() -> None:
        async def run_scan() -> None:
            async with scanner:
                async for _finding in scanner.scan():
                    pytest.fail("an incomplete comparison must not yield a Finding")

        task = asyncio.create_task(run_scan())
        await comparison_started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(consume())
    assert len(sent) == 2
    assert limiter.acquires == limiter.releases == 2
    assert clients[0].is_closed


def test_completed_parameter_finding_is_yielded_before_next_parameter_budget_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        body = b'{"rows":[]}' if len(sent) == 3 else b'{"rows":[1]}'
        return response(request, body)

    install_transport(monkeypatch, handler)
    scanner, limiter = make_scanner(
        operation=approved_operation(parameter_count=2),
        limiter=CountingLimiter(fail_on=4),
    )
    findings: list[Finding] = []

    async def consume() -> None:
        with pytest.raises(RequestBudgetExceeded):
            async with scanner:
                async for finding in scanner.scan():
                    findings.append(finding)

    asyncio.run(consume())
    assert len(sent) == 3  # baseline and the first parameter's complete pair.
    assert len(findings) == 1
    assert findings[0].check_id == RestCheckId.SQL_INJECTION.value
    assert findings[0].evidence["sql_injection_comparison"]["baseline_status"] == 200
    assert limiter.acquires == 4
    assert limiter.releases == 3


@pytest.mark.parametrize("malformed", [False, True])
def test_untrusted_or_malformed_comparison_cannot_create_finding(
    monkeypatch: pytest.MonkeyPatch,
    malformed: bool,
) -> None:
    sent: list[httpx.Request] = []
    install_transport(
        monkeypatch,
        lambda request: (sent.append(request), response(request))[1],
    )
    scanner, limiter = make_scanner()
    if malformed:
        injected = SqlInjectionProbeResult.model_construct(
            operation_id="search_items",
            parameter_name="search",
            comparison=SqlInjectionComparisonEvidence.model_construct(
                baseline_status="invalid",
                true_condition_status=200,
                false_condition_status=200,
                true_condition_matches_baseline=True,
                false_condition_differs_from_baseline=True,
                content_type_consistent=True,
            ),
        )
    else:
        # Structurally valid assertions are still untrusted because this
        # object did not come from the completed bounded REST-3B producer.
        injected = SqlInjectionProbeResult(
            operation_id="search_items",
            parameter_name="search",
            comparison=SqlInjectionComparisonEvidence(
                baseline_status=200,
                true_condition_status=200,
                false_condition_status=200,
                true_condition_matches_baseline=True,
                false_condition_differs_from_baseline=True,
                content_type_consistent=True,
            ),
        )

    async def inject_result(operation, plan, baseline_response):
        del operation, plan, baseline_response
        return injected

    monkeypatch.setattr(scanner, "_execute_sql_probe_plan", inject_result)
    findings: list[Finding] = []

    async def consume() -> None:
        async with scanner:
            async for finding in scanner.scan():
                findings.append(finding)

    asyncio.run(consume())
    assert len(sent) == 1  # Only the baseline; the injected result sent no comparisons.
    assert limiter.acquires == limiter.releases == 1
    assert findings == []


def test_arbitrary_sql_observation_cannot_be_normalized_into_finding() -> None:
    scanner, _limiter = make_scanner()
    observation = RestObservation(
        check_id=RestCheckId.SQL_INJECTION,
        operation_id="search_items",
        parameter_name="search",
        title="Potential SQL injection indicated by a boolean-condition differential",
        description="A fabricated result claims a positive comparison.",
        vulnerability_type="sql_injection",
        evidence=RestEvidence(
            signal_codes=("sql_boolean_differential",),
            sql_injection_comparison=SqlInjectionComparisonEvidence(
                baseline_status=200,
                true_condition_status=200,
                false_condition_status=200,
                true_condition_matches_baseline=True,
                false_condition_differs_from_baseline=True,
                content_type_consistent=True,
            ),
        ),
        confidence=Confidence.MEDIUM,
        remediation="Use parameterized queries.",
    )

    with pytest.raises(FindingValidationError, match="trusted classifier"):
        scanner.normalize_result(observation)

    with pytest.raises(FindingValidationError, match="trusted classifier"):
        scanner.normalize_result(observation.model_dump(mode="python"))
