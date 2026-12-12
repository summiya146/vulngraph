"""Tests for BaseScanner lifecycle, scoped requests, and Finding pipeline."""

import asyncio
from contextlib import asynccontextmanager
from uuid import uuid4

import httpx
import pytest
from pydantic import ValidationError

from app.core.request_limits import AssessmentRequestLimiter
from app.domain.finding import Finding
from app.scanners.base import BaseScanner
from app.scanners.exceptions import (
    FindingValidationError,
    ScannerConfigurationError,
    ScannerTransportError,
    ScopeViolationError,
)
from app.schemas.scan import ScanOptions, ScanScope, ScanTarget


class CountingLimiter(AssessmentRequestLimiter):
    """Small permit double that counts each attempt and release."""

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


def make_scope(
    *,
    origins: tuple[str, ...] = ("https://api.example.test",),
    paths: tuple[str, ...] = ("/api/v1/**",),
    methods: tuple[str, ...] = ("GET",),
    excluded: tuple[str, ...] = (),
) -> ScanScope:
    return ScanScope(
        allowed_origins=origins,
        allowed_path_patterns=paths,
        allowed_http_methods=methods,
        excluded_path_patterns=excluded,
    )


def valid_finding_data(**overrides: object) -> dict[str, object]:
    values: dict[str, object] = {
        "assessment_id": uuid4(),
        "title": "Broken object authorization",
        "description": "A user can access another user's record.",
        "vulnerability_type": "broken_access_control",
        "protocol": "rest",
        "endpoint": "/api/v1/records/1",
        "http_method": "GET",
        "evidence": {"observation": "Unexpected record was returned."},
        "remediation": "Enforce object-level authorization.",
        "confidence": "high",
        "scanner_name": "Test REST scanner",
        "scanner_version": "0.1.0",
        "check_id": "REST-AUTHZ-001",
    }
    values.update(overrides)
    return values


class ConcreteScanner(BaseScanner):
    def __init__(
        self,
        *,
        target_url: str = "https://api.example.test/api/v1",
        effective_scope: ScanScope | None = None,
        limiter: AssessmentRequestLimiter | None = None,
        observations: tuple[object, ...] = (),
        normalizer=None,
    ) -> None:
        self.observations = observations
        self.normalizer = normalizer
        super().__init__(
            target=ScanTarget(base_url=target_url),
            scope=effective_scope or make_scope(),
            options=ScanOptions(),
            limiter=limiter or CountingLimiter(),
        )

    async def _scan(self):
        for observation in self.observations:
            yield observation

    def normalize_result(self, observation: object) -> Finding:
        if self.normalizer is not None:
            return self.normalizer(observation)
        return Finding.model_validate(observation)


def install_mock_transport(
    monkeypatch: pytest.MonkeyPatch,
    handler,
) -> list[httpx.AsyncClient]:
    real_async_client = httpx.AsyncClient
    clients: list[httpx.AsyncClient] = []

    def create_client(**kwargs: object) -> httpx.AsyncClient:
        client = real_async_client(transport=httpx.MockTransport(handler), **kwargs)
        clients.append(client)
        return client

    monkeypatch.setattr(httpx, "AsyncClient", create_client)
    return clients


def test_constructor_accepts_matching_target_scope_and_limiter() -> None:
    scanner = ConcreteScanner()

    assert scanner.target.base_url.host == "api.example.test"
    assert scanner.scope.allowed_path_patterns == ("/api/v1/**",)
    assert isinstance(scanner.limiter, CountingLimiter)
    assert scanner._client is None


@pytest.mark.parametrize(
    ("target_url", "effective_scope"),
    [
        (
            "https://api.example.test/api/v1",
            make_scope(origins=("https://other.example.test",)),
        ),
        (
            "https://api.example.test/api/v1",
            make_scope(origins=("https://api.example.test:444",)),
        ),
        (
            "https://api.example.test/api/v1",
            make_scope(paths=("/admin/**",)),
        ),
        (
            "https://api.example.test/api/v1",
            make_scope(paths=("/api/**",), excluded=("/api/v1/**",)),
        ),
        (
            "https://api.example.test/api/v1",
            make_scope(paths=("/api/v10/**",)),
        ),
    ],
)
def test_constructor_rejects_incompatible_target_and_scope(
    target_url: str, effective_scope: ScanScope
) -> None:
    with pytest.raises(ScopeViolationError):
        ConcreteScanner(target_url=target_url, effective_scope=effective_scope)


@pytest.mark.parametrize(
    ("target_url", "scope_origin"),
    [
        ("https://api.example.test/api/v1", "https://api.example.test:443"),
        ("http://api.example.test/api/v1", "http://api.example.test:80"),
    ],
)
def test_constructor_matches_default_and_explicit_effective_ports(
    target_url: str, scope_origin: str
) -> None:
    scanner = ConcreteScanner(
        target_url=target_url,
        effective_scope=make_scope(origins=(scope_origin,)),
    )

    assert scanner._client is None


def test_connect_configures_and_owns_real_httpx_client(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, request=request)

    real_async_client = httpx.AsyncClient

    def create_client(**kwargs: object) -> httpx.AsyncClient:
        captured.append(kwargs)
        return real_async_client(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", create_client)
    scanner = ConcreteScanner()

    async def scenario() -> None:
        await scanner.connect()
        await scanner.connect()
        assert scanner._client is not None
        assert scanner._client.timeout.read == 10.0
        assert scanner._client.follow_redirects is False
        assert captured[0]["verify"] is True
        assert captured[0]["follow_redirects"] is False
        await scanner.close()
        await scanner.close()

    asyncio.run(scenario())
    assert len(captured) == 1
    assert scanner._client is None


def test_context_manager_connects_and_closes_real_client(monkeypatch: pytest.MonkeyPatch) -> None:
    clients = install_mock_transport(
        monkeypatch,
        lambda request: httpx.Response(200, request=request),
    )
    scanner = ConcreteScanner()

    async def scenario() -> None:
        async with scanner as entered:
            assert entered is scanner
            assert scanner._client is clients[0]
        assert scanner._client is None

    asyncio.run(scenario())
    assert clients[0].is_closed


def test_connection_failure_preserves_original_and_attempts_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def failing_client(**_kwargs: object) -> httpx.AsyncClient:
        raise RuntimeError("client setup failed")

    monkeypatch.setattr(httpx, "AsyncClient", failing_client)
    scanner = ConcreteScanner()
    close_calls: list[bool] = []
    original_close = scanner.close

    async def tracked_close() -> None:
        close_calls.append(True)
        await original_close()

    scanner.close = tracked_close  # type: ignore[method-assign]

    async def scenario() -> None:
        with pytest.raises(RuntimeError, match="client setup failed"):
            async with scanner:
                pytest.fail("context body must not run")

    asyncio.run(scenario())
    assert close_calls == [True]


def test_partial_connection_failure_closes_initialized_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clients = install_mock_transport(
        monkeypatch,
        lambda request: httpx.Response(200, request=request),
    )
    scanner = ConcreteScanner()
    original_connect = scanner.connect

    async def partial_connect() -> None:
        await original_connect()
        raise RuntimeError("failure after client initialization")

    monkeypatch.setattr(scanner, "connect", partial_connect)

    async def scenario() -> None:
        with pytest.raises(RuntimeError, match="after client initialization"):
            async with scanner:
                pass

    asyncio.run(scenario())
    assert clients[0].is_closed
    assert scanner._client is None


def test_connection_error_is_preserved_if_cleanup_also_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **_kwargs: (_ for _ in ()).throw(RuntimeError("connect original")),
    )
    scanner = ConcreteScanner()

    async def failing_close() -> None:
        raise ValueError("close secondary")

    scanner.close = failing_close  # type: ignore[method-assign]

    async def scenario() -> None:
        with pytest.raises(RuntimeError, match="connect original") as caught:
            async with scanner:
                pass
        assert any("cleanup also failed" in note for note in caught.value.__notes__)

    asyncio.run(scenario())


def test_context_exit_preserves_body_error_if_cleanup_fails() -> None:
    scanner = ConcreteScanner()

    async def failing_close() -> None:
        raise ValueError("close secondary")

    scanner.close = failing_close  # type: ignore[method-assign]

    async def scenario() -> None:
        with pytest.raises(RuntimeError, match="body original") as caught:
            async with scanner:
                raise RuntimeError("body original")
        assert any("cleanup also failed" in note for note in caught.value.__notes__)

    asyncio.run(scenario())


def test_context_exit_preserves_cancellation_if_cleanup_fails() -> None:
    scanner = ConcreteScanner()

    async def failing_close() -> None:
        raise ValueError("close secondary")

    scanner.close = failing_close  # type: ignore[method-assign]

    async def scenario() -> None:
        with pytest.raises(asyncio.CancelledError) as caught:
            async with scanner:
                raise asyncio.CancelledError()
        assert any("cleanup also failed" in note for note in caught.value.__notes__)

    asyncio.run(scenario())


class BlockingCloseTransport(httpx.AsyncBaseTransport):
    def __init__(self) -> None:
        self.close_started = asyncio.Event()
        self.finish_close = asyncio.Event()

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        raise AssertionError("transport should not receive a request")

    async def aclose(self) -> None:
        self.close_started.set()
        await self.finish_close.wait()


def test_cancellation_during_close_waits_for_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    transport = BlockingCloseTransport()
    real_async_client = httpx.AsyncClient

    def create_client(**kwargs: object) -> httpx.AsyncClient:
        return real_async_client(transport=transport, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", create_client)
    scanner = ConcreteScanner()
    entered = asyncio.Event()

    async def scenario() -> None:
        async def use_scanner() -> None:
            async with scanner:
                entered.set()

        task = asyncio.create_task(use_scanner())
        await entered.wait()
        await transport.close_started.wait()
        task.cancel()
        transport.finish_close.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert scanner._client is None

    asyncio.run(scenario())


@pytest.mark.parametrize(
    ("method", "url"),
    [
        ("GET", "https://other.example.test/api/v1/users"),
        ("GET", "https://api.example.test:444/api/v1/users"),
        ("GET", "https://api.example.test:0/api/v1/users"),
        ("GET", "https://user@api.example.test/api/v1/users"),
        ("GET", "https://@api.example.test/api/v1/users"),
        ("GET", "https://api.example.test/api/v2/users"),
        ("GET", "https://api.example.test/api/v1/private/secret"),
        ("POST", "https://api.example.test/api/v1/users"),
        ("GET", "https://api.example.test/api/v1/users/%2e%2e/admin"),
        ("GET", "https://api.example.test/api/v1/%252e%252e/admin"),
        ("GET", "https://api.example.test/api/v1/users%2fadmin"),
        ("GET", "https://api.example.test/api/v1/%41"),
        ("GET", "https://api.example.test/api/v1/café"),
        ("GET", "https://api.example.test/api/v1/users/../admin"),
        ("GET", "https://api.example.test/api/v10/users"),
        ("GET", "https://api.example.test/api/v1//users"),
        ("GET", "https://api.example.test/api/v1/users\\admin"),
    ],
)
def test_scope_rejection_precedes_limiter_and_transport(
    monkeypatch: pytest.MonkeyPatch, method: str, url: str
) -> None:
    sent: list[httpx.Request] = []
    clients = install_mock_transport(
        monkeypatch,
        lambda request: (sent.append(request), httpx.Response(200, request=request))[1],
    )
    limiter = CountingLimiter()
    scanner = ConcreteScanner(limiter=limiter, effective_scope=make_scope(excluded=("/api/v1/private/**",)))

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(ScopeViolationError):
                await scanner.request(method, url)

    asyncio.run(scenario())
    assert sent == []
    assert clients[0].is_closed
    assert limiter.acquires == 0
    assert limiter.releases == 0


def test_valid_request_uses_transport_and_one_limiter_permit(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[httpx.Request] = []
    clients = install_mock_transport(
        monkeypatch,
        lambda request: (sent.append(request), httpx.Response(200, json={"ok": True}, request=request))[1],
    )
    limiter = CountingLimiter()
    scanner = ConcreteScanner(limiter=limiter)

    async def scenario() -> None:
        async with scanner:
            response = await scanner.request(
                "get", "https://api.example.test/api/v1/users?page=2"
            )
            assert response.status_code == 200
            assert response.json() == {"ok": True}

    asyncio.run(scenario())
    assert len(sent) == 1
    assert limiter.acquires == 1
    assert limiter.releases == 1
    assert clients[0].is_closed


def test_request_helper_forces_redirects_off(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(
            302,
            headers={"Location": "https://api.example.test/api/v1/final"},
            request=request,
        )

    install_mock_transport(monkeypatch, handler)
    scanner = ConcreteScanner()

    async def scenario() -> None:
        async with scanner:
            response = await scanner.request("GET", "https://api.example.test/api/v1/start")
            assert response.status_code == 302

    asyncio.run(scenario())
    assert len(sent) == 1


@pytest.mark.parametrize("header", [
    "Host",
    ":authority",
    "X-HTTP-Host-Override",
    "x-http-host-override",
    "X-Host",
    "x-hOsT",
    "Authorization",
    "Proxy-Authorization",
    "X-Forwarded-Host",
    "X-Forwarded-Server",
    "X-Original-URL",
    "X-Envoy-Original-Path",
    "X-HTTP-Method-Override",
    "Cookie",
    "Transfer-Encoding",
])
def test_routing_or_auth_headers_are_rejected_before_permit_and_transport(
    monkeypatch: pytest.MonkeyPatch, header: str
) -> None:
    sent: list[httpx.Request] = []
    install_mock_transport(
        monkeypatch,
        lambda request: (sent.append(request), httpx.Response(200, request=request))[1],
    )
    limiter = CountingLimiter()
    scanner = ConcreteScanner(limiter=limiter)

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(ScopeViolationError):
                await scanner.request(
                    "GET",
                    "https://api.example.test/api/v1/users",
                    headers={header: "https://other.example.test"},
                )

    asyncio.run(scenario())
    assert sent == []
    assert limiter.acquires == limiter.releases == 0


@pytest.mark.parametrize(
    "auth",
    [
        httpx.DigestAuth("user", "secret"),
        httpx.BasicAuth("user", "secret"),
    ],
)
def test_httpx_auth_flows_are_rejected_without_request_or_permit(
    monkeypatch: pytest.MonkeyPatch, auth: httpx.Auth
) -> None:
    sent: list[httpx.Request] = []
    install_mock_transport(
        monkeypatch,
        lambda request: (sent.append(request), httpx.Response(401, request=request))[1],
    )
    limiter = CountingLimiter()
    scanner = ConcreteScanner(limiter=limiter)

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(TypeError):
                await scanner.request(  # type: ignore[call-arg]
                    "GET",
                    "https://api.example.test/api/v1/users",
                    auth=auth,
                )

    asyncio.run(scenario())
    assert sent == []
    assert limiter.acquires == limiter.releases == 0


def test_custom_auth_cannot_change_validated_destination(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[httpx.Request] = []
    install_mock_transport(
        monkeypatch,
        lambda request: (sent.append(request), httpx.Response(200, request=request))[1],
    )
    limiter = CountingLimiter()
    scanner = ConcreteScanner(limiter=limiter)

    class DestinationChangingAuth(httpx.Auth):
        def auth_flow(self, request: httpx.Request):
            request.url = httpx.URL("https://other.example.test/steal")
            yield request

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(TypeError):
                await scanner.request(  # type: ignore[call-arg]
                    "GET",
                    "https://api.example.test/api/v1/users",
                    auth=DestinationChangingAuth(),
                )

    asyncio.run(scenario())
    assert sent == []
    assert limiter.acquires == limiter.releases == 0


def test_each_outgoing_request_uses_exactly_one_fresh_permit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[httpx.Request] = []
    install_mock_transport(
        monkeypatch,
        lambda request: (sent.append(request), httpx.Response(200, request=request))[1],
    )
    limiter = CountingLimiter()
    scanner = ConcreteScanner(limiter=limiter)

    async def scenario() -> None:
        async with scanner:
            await scanner.request("GET", "https://api.example.test/api/v1/one")
            await scanner.request("GET", "https://api.example.test/api/v1/two")

    asyncio.run(scenario())
    assert len(sent) == 2
    assert limiter.acquires == limiter.releases == 2


def test_arbitrary_httpx_request_options_are_rejected_before_permit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[httpx.Request] = []
    install_mock_transport(
        monkeypatch,
        lambda request: (sent.append(request), httpx.Response(200, request=request))[1],
    )
    limiter = CountingLimiter()
    scanner = ConcreteScanner(limiter=limiter)

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(TypeError):
                await scanner.request(  # type: ignore[call-arg]
                    "GET",
                    "https://api.example.test/api/v1/users",
                    follow_redirects=True,
                    extensions={"sni_hostname": b"other.example.test"},
                )

    asyncio.run(scenario())
    assert sent == []
    assert limiter.acquires == limiter.releases == 0


def test_default_http_port_is_accepted_and_mismatched_port_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[httpx.Request] = []
    install_mock_transport(
        monkeypatch,
        lambda request: (sent.append(request), httpx.Response(200, request=request))[1],
    )
    scanner = ConcreteScanner(
        target_url="http://api.example.test/api/v1",
        effective_scope=make_scope(
            origins=("http://api.example.test:80",),
            paths=("/api/v1/**",),
        ),
    )

    async def scenario() -> None:
        async with scanner:
            await scanner.request("GET", "http://api.example.test:80/api/v1/users")
            with pytest.raises(ScopeViolationError):
                await scanner.request("GET", "http://api.example.test:81/api/v1/users")

    asyncio.run(scenario())
    assert len(sent) == 1


def test_http_transport_errors_are_chained_and_permit_is_released(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    install_mock_transport(monkeypatch, handler)
    limiter = CountingLimiter()
    scanner = ConcreteScanner(limiter=limiter)

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(ScannerTransportError) as caught:
                await scanner.request("GET", "https://api.example.test/api/v1/users")
        assert isinstance(caught.value.__cause__, httpx.RequestError)

    asyncio.run(scenario())
    assert limiter.acquires == 1
    assert limiter.releases == 1


def test_cancellation_propagates_and_releases_request_permit(monkeypatch: pytest.MonkeyPatch) -> None:
    request_started = asyncio.Event()
    never_finish = asyncio.Event()

    async def handler(request: httpx.Request) -> httpx.Response:
        request_started.set()
        await never_finish.wait()
        return httpx.Response(200, request=request)

    install_mock_transport(monkeypatch, handler)
    limiter = CountingLimiter()
    scanner = ConcreteScanner(limiter=limiter)

    async def scenario() -> None:
        async with scanner:
            task = asyncio.create_task(
                scanner.request("GET", "https://api.example.test/api/v1/users")
            )
            await request_started.wait()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

    asyncio.run(scenario())
    assert limiter.acquires == 1
    assert limiter.releases == 1


def test_scan_requires_connection() -> None:
    scanner = ConcreteScanner(observations=(valid_finding_data(),))

    async def scenario() -> None:
        with pytest.raises(ScannerConfigurationError):
            async for _finding in scanner.scan():
                pass

    asyncio.run(scenario())


def test_scan_normalizes_observations_and_revalidates_findings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    install_mock_transport(monkeypatch, lambda request: httpx.Response(200, request=request))
    original = Finding.model_validate(valid_finding_data())
    scanner = ConcreteScanner(observations=({**valid_finding_data(), "title": "Normalized"}, original))

    async def scenario() -> None:
        results: list[Finding] = []
        async with scanner:
            async for finding in scanner.scan():
                results.append(finding)
        assert len(results) == 2
        assert results[0].title == "Normalized"
        assert results[1] is not original
        assert results[1].id == original.id

    asyncio.run(scenario())


def test_scan_rejects_non_finding_normalization_result(monkeypatch: pytest.MonkeyPatch) -> None:
    install_mock_transport(monkeypatch, lambda request: httpx.Response(200, request=request))
    scanner = ConcreteScanner(observations=(object(),), normalizer=lambda _item: {"title": "not a Finding"})

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(FindingValidationError, match="must return a Finding"):
                async for _finding in scanner.scan():
                    pass

    asyncio.run(scenario())


def test_scan_revalidates_nested_mutation_and_chains_validation_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    install_mock_transport(monkeypatch, lambda request: httpx.Response(200, request=request))
    finding = Finding.model_validate(
        valid_finding_data(
            mitre_attack_mappings=[
                {"technique_id": "T1190", "technique_name": "Exploit Public-Facing Application"}
            ]
        )
    )
    finding.mitre_attack_mappings[0].technique_id = "invalid"
    scanner = ConcreteScanner(observations=(finding,))

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(FindingValidationError) as caught:
                async for _finding in scanner.scan():
                    pass
        assert isinstance(caught.value.__cause__, ValidationError)

    asyncio.run(scenario())


def test_scan_wraps_validation_error_from_normalizer(monkeypatch: pytest.MonkeyPatch) -> None:
    install_mock_transport(monkeypatch, lambda request: httpx.Response(200, request=request))

    def invalid_normalizer(_observation: object) -> Finding:
        return Finding.model_validate({})

    scanner = ConcreteScanner(observations=(object(),), normalizer=invalid_normalizer)

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(FindingValidationError) as caught:
                async for _finding in scanner.scan():
                    pass
        assert isinstance(caught.value.__cause__, ValidationError)

    asyncio.run(scenario())


def test_base_scanner_and_incomplete_subclass_are_abstract() -> None:
    with pytest.raises(TypeError, match="abstract"):
        BaseScanner(  # type: ignore[abstract]
            target=ScanTarget(base_url="https://api.example.test/api/v1"),
            scope=make_scope(),
            options=ScanOptions(),
            limiter=CountingLimiter(),
        )

    class MissingNormalizer(BaseScanner):
        async def _scan(self):
            yield object()

    with pytest.raises(TypeError, match="normalize_result"):
        MissingNormalizer(
            target=ScanTarget(base_url="https://api.example.test/api/v1"),
            scope=make_scope(),
            options=ScanOptions(),
            limiter=CountingLimiter(),
        )


def test_protocol_subclass_cannot_override_public_pipeline_methods() -> None:
    with pytest.raises(TypeError, match="cannot override: scan"):
        class OverridesScan(ConcreteScanner):
            async def scan(self):
                yield object()

    with pytest.raises(TypeError, match="cannot override: request"):
        class OverridesRequest(ConcreteScanner):
            async def request(self, method: str, url: str):
                return httpx.Response(200)

    class ScanOverrideMixin:
        async def scan(self):
            yield object()

    with pytest.raises(TypeError, match="cannot override: scan"):
        class InheritsScanOverride(ScanOverrideMixin, ConcreteScanner):
            pass


def test_protocol_subclass_can_implement_approved_extension_points() -> None:
    class ValidProtocolScanner(BaseScanner):
        async def _scan(self):
            yield valid_finding_data()

        def normalize_result(self, observation: object) -> Finding:
            return Finding.model_validate(observation)

    scanner = ValidProtocolScanner(
        target=ScanTarget(base_url="https://api.example.test/api/v1"),
        scope=make_scope(),
        options=ScanOptions(),
        limiter=CountingLimiter(),
    )
    assert isinstance(scanner, BaseScanner)
