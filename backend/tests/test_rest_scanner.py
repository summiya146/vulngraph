"""REST-1 inventory, selection, normalization, and BaseScanner contract tests."""

import asyncio
import weakref
from contextlib import asynccontextmanager
from uuid import UUID, uuid4

import httpx
import pytest
from pydantic import ValidationError

from app.core.request_limits import AssessmentRequestLimiter
from app.core.credentials import CredentialPurpose, CredentialReference
from app.core.jwt_contracts import JwtTestVariant
from app.core.sensitive_diagnostics import discard_exception_details
import app.core.sensitive_diagnostics as sensitive_diagnostics
from app.domain.finding import Confidence, Finding, Protocol
from app.scanners.base import BaseScanner, _AuthenticatedRequestCapability
from app.scanners.exceptions import (
    FindingValidationError,
    ScannerConfigurationError,
    ScannerExecutionError,
    ScannerTransportError,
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
from tests.test_credentials import (
    IssuingMemoryCredentialProvider,
    make_authorization,
    make_reference,
)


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
    assert REST_CHECK_REGISTRY[RestCheckId.SQL_INJECTION.value].implemented
    assert not REST_CHECK_REGISTRY[RestCheckId.JWT.value].implemented
    assert not REST_CHECK_REGISTRY[RestCheckId.BOLA.value].implemented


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


def _credential_setup():
    reference = make_reference(assessment_id=str(ASSESSMENT_ID))
    provider = IssuingMemoryCredentialProvider(
        authorizations=(make_authorization(assessment_id=str(ASSESSMENT_ID)),)
    )
    return provider, reference


def _make_credential_scanner(
    provider: object,
    reference: CredentialReference,
    *,
    limiter: CountingLimiter | None = None,
    check_ids: tuple[str, ...] = (RestCheckId.RATE_LIMIT.value,),
    target_reference_id: str | None = None,
) -> RestScanner:
    return RestScanner(
        target=ScanTarget(
            base_url="https://api.example.test/api/v1",
            authentication_reference=target_reference_id or reference.reference_id,
        ),
        scope=make_scope(),
        options=ScanOptions(enabled_check_ids=check_ids),
        limiter=limiter or CountingLimiter(),
        assessment_id=ASSESSMENT_ID,
        operation_inventory=make_inventory(),
        credential_provider=provider,  # type: ignore[arg-type]
        credential_reference=reference,
    )


def _direct_capability_and_handoff(scanner, provider, reference):
    lease = provider.resolve(
        reference,
        assessment_id=str(ASSESSMENT_ID),
        target_origin="https://api.example.test",
        purpose=CredentialPurpose.JWT_TEST_SIGNING,
    )
    handoff = provider.issue_synthetic_jwt(
        lease, variant=JwtTestVariant.VALID_CONTROL
    )
    scanner._claim_authenticated_attempt()
    scanner._bind_authenticated_lease(lease._jwt_handoff_binding)
    origin = ("https", "api.example.test", 443)
    capability = scanner._create_authenticated_capability(
        assessment_id=ASSESSMENT_ID,
        origin=origin,
        operation_id="get_user",
        method="GET",
        url="https://api.example.test/api/v1/users/17",
        params={"search": "sample"},
        lease_binding=lease._jwt_handoff_binding,
        max_response_bytes=64 * 1024,
    )
    return lease, handoff, capability, origin


def test_authenticated_credentials_are_lazy_and_target_reference_is_required() -> None:
    provider, reference = _credential_setup()
    scanner = _make_credential_scanner(provider, reference)
    assert provider.called is False
    assert provider.issued_variants == []

    with pytest.raises(ScannerConfigurationError, match="require a trusted credential"):
        RestScanner(
            target=ScanTarget(
                base_url="https://api.example.test/api/v1",
                authentication_reference=reference.reference_id,
            ),
            scope=make_scope(),
            options=ScanOptions(enabled_check_ids=(RestCheckId.RATE_LIMIT.value,)),
            limiter=CountingLimiter(),
            assessment_id=ASSESSMENT_ID,
            operation_inventory=make_inventory(),
            credential_reference=reference,
        )
    assert provider.called is False

    mismatched = make_reference(
        assessment_id=str(ASSESSMENT_ID),
    ).model_copy(update={"reference_id": "different-reference"})
    with pytest.raises(ScannerConfigurationError, match="does not match"):
        _make_credential_scanner(
            provider, mismatched, target_reference_id=reference.reference_id
        )


def test_ordinary_rest_scan_does_not_resolve_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, reference = _credential_setup()
    install_mock_transport(
        monkeypatch,
        lambda request: httpx.Response(200, request=request),
    )
    scanner = _make_credential_scanner(provider, reference)

    async def scenario() -> None:
        async with scanner:
            async for _finding in scanner.scan():
                pass

    asyncio.run(scenario())
    assert provider.called is False
    assert provider.issued_variants == []
    assert provider.released == []


def test_jwt_placeholder_does_not_resolve_credentials_or_acquire_permit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, reference = _credential_setup()
    sent: list[httpx.Request] = []
    install_mock_transport(
        monkeypatch,
        lambda request: (sent.append(request), httpx.Response(200, request=request))[1],
    )
    limiter = CountingLimiter()
    scanner = _make_credential_scanner(
        provider, reference, limiter=limiter, check_ids=(RestCheckId.JWT.value,)
    )

    async def scenario() -> None:
        with pytest.raises(ScannerExecutionError, match="not implemented"):
            async with scanner:
                async for _finding in scanner.scan():
                    pass

    asyncio.run(scenario())
    assert sent == []
    assert limiter.acquires == limiter.releases == 0
    assert provider.called is False
    assert provider.issued_variants == []


def test_private_authenticated_seam_sends_one_bound_synthetic_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, reference = _credential_setup()
    sent: list[httpx.Request] = []
    authorization_values: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        authorization_values.append(request.headers.get("authorization"))
        return httpx.Response(200, request=request, content=b"sensitive fixture response")

    clients = install_mock_transport(monkeypatch, handler)
    limiter = CountingLimiter()
    scanner = _make_credential_scanner(provider, reference, limiter=limiter)

    async def scenario() -> int:
        async with scanner:
            return await scanner._perform_authenticated_operation("get_user")

    assert asyncio.run(scenario()) == 200
    assert len(sent) == 1
    assert sent[0].url.path == "/api/v1/users/17"
    assert authorization_values[0] is not None
    assert authorization_values[0].startswith("Bearer ")
    assert sent[0].headers["accept-encoding"] == "identity"
    assert limiter.acquires == limiter.releases == 1
    assert provider.issued_variants == [JwtTestVariant.VALID_CONTROL]
    assert provider.released == ["lease-17"]
    assert clients[0].is_closed

    async def repeat() -> None:
        async with scanner:
            with pytest.raises(ScannerExecutionError, match="unavailable"):
                await scanner._perform_authenticated_operation("get_user")

    asyncio.run(repeat())
    assert len(sent) == 1
    assert limiter.acquires == limiter.releases == 1
    assert provider.issued_variants == [JwtTestVariant.VALID_CONTROL]


def test_authenticated_redirect_is_not_followed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, reference = _credential_setup()
    sent: list[httpx.Request] = []

    def redirect(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(302, request=request, headers={"location": "/elsewhere"})

    install_mock_transport(monkeypatch, redirect)
    scanner = _make_credential_scanner(provider, reference)

    async def scenario() -> int:
        async with scanner:
            return await scanner._perform_authenticated_operation("get_user")

    assert asyncio.run(scenario()) == 302
    assert len(sent) == 1
    assert provider.released == ["lease-17"]


def test_forged_capability_and_direct_base_send_are_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, reference = _credential_setup()
    sent: list[httpx.Request] = []
    install_mock_transport(
        monkeypatch,
        lambda request: (sent.append(request), httpx.Response(200, request=request))[1],
    )
    limiter = CountingLimiter()
    scanner = _make_credential_scanner(provider, reference, limiter=limiter)
    other, _other_reference = _credential_setup()

    async def scenario() -> None:
        lease = provider.resolve(
            reference,
            assessment_id=str(ASSESSMENT_ID),
            target_origin="https://api.example.test",
            purpose=CredentialPurpose.JWT_TEST_SIGNING,
        )
        handoff = provider.issue_synthetic_jwt(
            lease, variant=JwtTestVariant.VALID_CONTROL
        )
        forged = _AuthenticatedRequestCapability(
            owner_reference=weakref.ref(scanner),
            assessment_id=ASSESSMENT_ID,
            origin=("https", "api.example.test", 443),
            operation_id="get_user",
            method="GET",
            url="https://api.example.test/api/v1/users/17",
            params=(("search", "sample"),),
            lease_binding=lease._jwt_handoff_binding,
            max_response_bytes=64 * 1024,
        )
        with pytest.raises(ScannerConfigurationError, match="capability is unavailable"):
            async with scanner:
                await scanner._authenticated_request(
                    forged,
                    handoff,
                    assessment_id=ASSESSMENT_ID,
                    origin=("https", "api.example.test", 443),
                    operation_id="get_user",
                    method="GET",
                    url="https://api.example.test/api/v1/users/17",
                    params={"search": "sample"},
                )
        provider.release(lease)

        with pytest.raises(ScannerConfigurationError, match="capability is invalid"):
            async with scanner:
                await scanner._authenticated_request(
                    object(), object(), assessment_id=ASSESSMENT_ID,
                    origin=("https", "api.example.test", 443),
                    operation_id="get_user", method="GET",
                    url="https://api.example.test/api/v1/users/17",
                )

    asyncio.run(scenario())
    assert sent == []
    assert limiter.acquires == limiter.releases == 0
    assert other.called is False


def test_capability_is_immutable_scanner_bound_and_single_use(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, reference = _credential_setup()
    sent: list[httpx.Request] = []
    install_mock_transport(
        monkeypatch,
        lambda request: (sent.append(request), httpx.Response(200, request=request))[1],
    )
    first_limiter = CountingLimiter()
    second_limiter = CountingLimiter()
    scanner = _make_credential_scanner(provider, reference, limiter=first_limiter)
    other_scanner = _make_credential_scanner(provider, reference, limiter=second_limiter)

    async def scenario() -> None:
        lease, handoff, capability, origin = _direct_capability_and_handoff(
            scanner, provider, reference
        )
        with pytest.raises((AttributeError, TypeError)):
            capability.url = "https://api.example.test/outside"  # type: ignore[misc]

        async with scanner, other_scanner:
            other_lease = provider.resolve(
                reference, assessment_id=str(ASSESSMENT_ID),
                target_origin="https://api.example.test",
                purpose=CredentialPurpose.JWT_TEST_SIGNING,
            )
            other_handoff = provider.issue_synthetic_jwt(
                other_lease, variant=JwtTestVariant.VALID_CONTROL
            )
            with pytest.raises(ScannerConfigurationError, match="capability is invalid"):
                await other_scanner._authenticated_request(
                    capability, other_handoff, assessment_id=ASSESSMENT_ID,
                    origin=origin, operation_id="get_user", method="GET",
                    url="https://api.example.test/api/v1/users/17",
                    params={"search": "sample"},
                )
            response = await scanner._authenticated_request(
                capability, handoff, assessment_id=ASSESSMENT_ID,
                origin=origin, operation_id="get_user", method="GET",
                url="https://api.example.test/api/v1/users/17",
                params={"search": "sample"},
            )
            await response.aclose()
            with pytest.raises(ScannerConfigurationError, match="invalid|unavailable"):
                await scanner._authenticated_request(
                    capability, handoff, assessment_id=ASSESSMENT_ID,
                    origin=origin, operation_id="get_user", method="GET",
                    url="https://api.example.test/api/v1/users/17",
                    params={"search": "sample"},
                )
        provider.release(lease)

    asyncio.run(scenario())
    assert len(sent) == 1
    assert first_limiter.acquires == first_limiter.releases == 1
    assert second_limiter.acquires == second_limiter.releases == 0


def test_concurrent_authenticated_seam_invocations_claim_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, reference = _credential_setup()
    started = asyncio.Event()
    sent: list[httpx.Request] = []

    async def block(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        started.set()
        await asyncio.Event().wait()
        return httpx.Response(200, request=request)

    install_mock_transport(monkeypatch, block)
    limiter = CountingLimiter()
    scanner = _make_credential_scanner(provider, reference, limiter=limiter)

    async def scenario() -> None:
        async with scanner:
            first = asyncio.create_task(
                scanner._perform_authenticated_operation("get_user")
            )
            await started.wait()
            with pytest.raises(ScannerExecutionError, match="unavailable"):
                await scanner._perform_authenticated_operation("get_user")
            first.cancel()
            with pytest.raises(asyncio.CancelledError):
                await first

    asyncio.run(scenario())
    assert len(sent) == 1
    assert provider.issued_variants == [JwtTestVariant.VALID_CONTROL]
    assert provider.released == ["lease-17"]
    assert limiter.acquires == limiter.releases == 1


def test_lease_expiring_while_waiting_for_permit_prevents_dispatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reference = make_reference(assessment_id=str(ASSESSMENT_ID))
    monotonic_now = [100.0]
    provider = IssuingMemoryCredentialProvider(
        authorizations=(make_authorization(assessment_id=str(ASSESSMENT_ID)),),
        monotonic_clock=lambda: monotonic_now[0],
    )

    class ExpiringLimiter(AssessmentRequestLimiter):
        def __init__(self) -> None:
            self.acquires = 0
            self.releases = 0

        def request_permit(self):
            @asynccontextmanager
            async def permit():
                self.acquires += 1
                # The provider's test lease is bounded to 30 seconds.
                monotonic_now[0] = 130.0
                try:
                    yield None
                finally:
                    self.releases += 1

            return permit()

    sent: list[httpx.Request] = []
    install_mock_transport(
        monkeypatch,
        lambda request: (sent.append(request), httpx.Response(200, request=request))[1],
    )
    limiter = ExpiringLimiter()
    scanner = _make_credential_scanner(provider, reference, limiter=limiter)  # type: ignore[arg-type]

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(ScannerConfigurationError, match="lease is unavailable"):
                await scanner._perform_authenticated_operation("get_user")

    asyncio.run(scenario())
    assert sent == []
    assert limiter.acquires == limiter.releases == 1
    assert provider.released == ["lease-17"]


def test_lease_expiry_during_permit_wait_invalidates_issued_handoff(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, reference = _credential_setup()
    issued = []
    issue = provider.issue_synthetic_jwt

    def capture(lease, *, variant):
        handoff = issue(lease, variant=variant)
        issued.append(handoff)
        return handoff

    provider.issue_synthetic_jwt = capture  # type: ignore[method-assign]
    now = [100.0]
    provider._monotonic_clock = lambda: now[0]

    class ExpiringLimiter(CountingLimiter):
        def request_permit(self):
            @asynccontextmanager
            async def permit():
                self.acquires += 1
                now[0] = 130.0
                try:
                    yield None
                finally:
                    self.releases += 1
            return permit()

    sent: list[httpx.Request] = []
    install_mock_transport(monkeypatch, lambda req: (sent.append(req), httpx.Response(200))[1])
    scanner = _make_credential_scanner(provider, reference, limiter=ExpiringLimiter())

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(ScannerConfigurationError):
                await scanner._perform_authenticated_operation("get_user")

    asyncio.run(scenario())
    assert not sent
    assert len(issued) == 1 and issued[0]._token is None


def test_cancel_while_waiting_after_handoff_invalidates_and_releases(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, reference = _credential_setup()
    issued = []
    issue = provider.issue_synthetic_jwt
    provider.issue_synthetic_jwt = lambda lease, *, variant: (
        issued.append(issue(lease, variant=variant)) or issued[-1]
    )  # type: ignore[method-assign]
    waiting = asyncio.Event()

    class BlockingLimiter(CountingLimiter):
        def request_permit(self):
            @asynccontextmanager
            async def permit():
                self.acquires += 1
                waiting.set()
                await asyncio.Event().wait()
                yield None
                self.releases += 1
            return permit()

    sent: list[httpx.Request] = []
    install_mock_transport(monkeypatch, lambda req: (sent.append(req), httpx.Response(200))[1])
    limiter = BlockingLimiter()
    scanner = _make_credential_scanner(provider, reference, limiter=limiter)

    async def scenario() -> None:
        async with scanner:
            task = asyncio.create_task(scanner._perform_authenticated_operation("get_user"))
            await waiting.wait()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

    asyncio.run(scenario())
    assert len(issued) == 1 and issued[0]._token is None
    assert not sent and provider.released == ["lease-17"]


def test_capability_construction_failure_invalidates_issued_handoff() -> None:
    provider, reference = _credential_setup()
    issued = []
    issue = provider.issue_synthetic_jwt
    provider.issue_synthetic_jwt = lambda lease, *, variant: (
        issued.append(issue(lease, variant=variant)) or issued[-1]
    )  # type: ignore[method-assign]
    scanner = _make_credential_scanner(provider, reference)

    def fail_capability(**kwargs):
        raise ScannerConfigurationError("capability invalid")

    scanner._create_authenticated_capability = fail_capability  # type: ignore[method-assign]

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(ScannerConfigurationError, match="capability invalid"):
                await scanner._perform_authenticated_operation("get_user")

    asyncio.run(scenario())
    assert len(issued) == 1 and issued[0]._token is None
    assert provider.released == ["lease-17"]


def test_one_shot_guard_survives_provider_resolution_failure() -> None:
    provider, reference = _credential_setup()
    calls = 0

    def fail_resolve(*args, **kwargs):
        nonlocal calls
        calls += 1
        raise ScannerConfigurationError("safe provider failure")

    provider.resolve = fail_resolve  # type: ignore[method-assign]
    scanner = _make_credential_scanner(provider, reference)

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(ScannerConfigurationError, match="could not resolve") as error:
                await scanner._perform_authenticated_operation("get_user")
            assert "safe provider failure" not in repr(error.value)
            with pytest.raises(ScannerExecutionError, match="unavailable"):
                await scanner._perform_authenticated_operation("get_user")

    asyncio.run(scenario())
    assert calls == 1
    assert provider.issued_variants == []
    assert provider.released == []


def test_one_shot_guard_survives_handoff_issuance_failure() -> None:
    provider, reference = _credential_setup()
    provider.hook_error = RuntimeError("secret-like diagnostic")
    scanner = _make_credential_scanner(provider, reference)

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(ScannerConfigurationError, match="handoff is unavailable") as error:
                await scanner._perform_authenticated_operation("get_user")
            assert "secret-like diagnostic" not in str(error.value)
            with pytest.raises(ScannerExecutionError, match="unavailable"):
                await scanner._perform_authenticated_operation("get_user")

    asyncio.run(scenario())
    assert provider.issued_variants == [JwtTestVariant.VALID_CONTROL]
    assert provider.released == ["lease-17"]


def test_one_shot_guard_survives_transport_failure_after_handoff_consumption(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, reference = _credential_setup()
    sent: list[httpx.Request] = []

    def fail(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        raise httpx.ConnectError("transport failure", request=request)

    install_mock_transport(monkeypatch, fail)
    limiter = CountingLimiter()
    scanner = _make_credential_scanner(provider, reference, limiter=limiter)

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(ScannerTransportError, match="HTTP transport request failed") as error:
                await scanner._perform_authenticated_operation("get_user")
            pending: list[BaseException] = [error.value]
            seen: set[int] = set()
            while pending:
                current = pending.pop()
                if id(current) in seen:
                    continue
                seen.add(id(current))
                assert "synthetic.jwt.token" not in str(current)
                assert "synthetic.jwt.token" not in repr(current)
                for nested in (current.__context__, current.__cause__):
                    if isinstance(nested, BaseException):
                        pending.append(nested)
                request = getattr(current, "request", None)
                if isinstance(request, httpx.Request):
                    assert "synthetic.jwt.token" not in str(request.url)
                    assert "synthetic.jwt.token" not in repr(request.headers)
                    assert "authorization" not in request.headers
                    assert "synthetic.jwt.token" not in repr(request.extensions)
            assert error.value.__context__ is None
            assert error.value.__cause__ is None
            with pytest.raises(ScannerExecutionError, match="unavailable"):
                await scanner._perform_authenticated_operation("get_user")

    asyncio.run(scenario())
    assert len(sent) == 1
    assert "authorization" not in sent[0].headers
    assert limiter.acquires == limiter.releases == 1
    assert provider.released == ["lease-17"]


def test_cancellation_releases_owned_lease_and_keeps_one_shot_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, reference = _credential_setup()
    started = asyncio.Event()
    sent: list[httpx.Request] = []

    async def block(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        started.set()
        await asyncio.Event().wait()
        return httpx.Response(200, request=request)

    install_mock_transport(monkeypatch, block)
    limiter = CountingLimiter()
    scanner = _make_credential_scanner(provider, reference, limiter=limiter)

    async def scenario() -> None:
        async with scanner:
            task = asyncio.create_task(
                scanner._perform_authenticated_operation("get_user")
            )
            await started.wait()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            with pytest.raises(ScannerExecutionError, match="unavailable"):
                await scanner._perform_authenticated_operation("get_user")

    asyncio.run(scenario())
    assert len(sent) == 1
    assert provider.released == ["lease-17"]
    assert limiter.acquires == limiter.releases == 1


def test_cleanup_failure_preserves_primary_transport_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, reference = _credential_setup()

    def fail_transport(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("secret token diagnostic", request=request)

    install_mock_transport(monkeypatch, fail_transport)

    def fail_cleanup(lease) -> None:
        raise RuntimeError("secret cleanup diagnostic")

    provider._release = fail_cleanup  # type: ignore[method-assign]
    scanner = _make_credential_scanner(provider, reference)

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(ScannerTransportError) as error:
                await scanner._perform_authenticated_operation("get_user")
            rendered = repr(error.value) + str(error.value)
            assert "secret token diagnostic" not in rendered
            assert "secret cleanup diagnostic" not in rendered
            assert "cleanup also failed" in " ".join(error.value.__notes__)

    asyncio.run(scenario())


def test_cleanup_failure_after_success_is_sanitized(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, reference = _credential_setup()
    install_mock_transport(
        monkeypatch,
        lambda request: httpx.Response(200, request=request),
    )

    def fail_cleanup(lease) -> None:
        raise RuntimeError("secret cleanup diagnostic")

    provider._release = fail_cleanup  # type: ignore[method-assign]
    scanner = _make_credential_scanner(provider, reference)

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(ScannerExecutionError, match="cleanup failed") as error:
                await scanner._perform_authenticated_operation("get_user")
            assert "secret cleanup diagnostic" not in repr(error.value)

    asyncio.run(scenario())


def test_issuer_exception_graph_and_traceback_locals_are_scrubbed() -> None:
    provider, reference = _credential_setup()
    diagnostic = {"nested": ["synthetic.jwt.token", {"authorization": "Bearer synthetic.jwt.token"}]}
    failure = RuntimeError("synthetic.jwt.token")
    failure.diagnostic = diagnostic  # type: ignore[attr-defined]
    provider.hook_error = failure
    scanner = _make_credential_scanner(provider, reference)

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(ScannerConfigurationError) as caught:
                await scanner._perform_authenticated_operation("get_user")
            assert caught.value.__cause__ is None
            assert caught.value.__context__ is None
            _assert_token_absent_from_exception_and_traceback(caught.value)
            assert diagnostic == {}

    asyncio.run(scenario())


def test_provider_resolution_exception_graph_and_locals_are_scrubbed() -> None:
    provider, reference = _credential_setup()
    diagnostics = {"nested": ["synthetic.jwt.token"]}

    def fail_resolve(*args, **kwargs):
        token_diagnostic = "synthetic.jwt.token"
        error = RuntimeError("provider diagnostic", diagnostics)
        error.details = {"token": token_diagnostic}  # type: ignore[attr-defined]
        raise error

    provider.resolve = fail_resolve  # type: ignore[method-assign]
    scanner = _make_credential_scanner(provider, reference)

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(ScannerConfigurationError) as caught:
                await scanner._perform_authenticated_operation("get_user")
            _assert_token_absent_from_exception_and_traceback(caught.value)
            assert diagnostics == {}

    asyncio.run(scenario())


def test_response_close_failure_scrubs_sensitive_response_and_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, reference = _credential_setup()
    responses: list[httpx.Response] = []

    async def fail_close(self: httpx.Response) -> None:
        raise RuntimeError("synthetic.jwt.token close failure")

    monkeypatch.setattr(httpx.Response, "aclose", fail_close)
    scanner = _make_credential_scanner(provider, reference)

    async def return_response(request, max_response_bytes):
        response = httpx.Response(200, content=b"synthetic.jwt.token response data", request=request)
        responses.append(response)
        return response

    scanner._send_request = return_response  # type: ignore[method-assign]

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(ScannerExecutionError, match="response cleanup failed") as caught:
                await scanner._perform_authenticated_operation("get_user")
            assert caught.value.__context__ is None
            assert caught.value.__cause__ is None
            _assert_token_absent_from_exception_and_traceback(caught.value)

    asyncio.run(scenario())
    assert responses
    assert responses[0]._content == b""
    assert responses[0].headers == {}
    assert responses[0]._request is None


def test_response_close_cancellation_remains_cancellation_and_scrubs_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, reference = _credential_setup()
    responses: list[httpx.Response] = []
    async def cancel_close(self: httpx.Response) -> None:
        raise asyncio.CancelledError("synthetic.jwt.token")

    monkeypatch.setattr(httpx.Response, "aclose", cancel_close)
    scanner = _make_credential_scanner(provider, reference)

    async def return_response(request, max_response_bytes):
        response = httpx.Response(200, content=b"synthetic.jwt.token sensitive", request=request)
        responses.append(response)
        return response

    scanner._send_request = return_response  # type: ignore[method-assign]

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(asyncio.CancelledError) as caught:
                await scanner._perform_authenticated_operation("get_user")
            _assert_token_absent_from_exception_and_traceback(caught.value)

    asyncio.run(scenario())
    assert responses[0]._content == b""
    assert responses[0]._request is None


def test_response_close_cancellation_survives_lease_cleanup_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, reference = _credential_setup()
    install_mock_transport(monkeypatch, lambda request: httpx.Response(200, request=request))

    async def cancel_close(self: httpx.Response) -> None:
        raise asyncio.CancelledError("synthetic.jwt.token cleanup cancellation")

    monkeypatch.setattr(httpx.Response, "aclose", cancel_close)
    provider._release = lambda lease: (_ for _ in ()).throw(  # type: ignore[method-assign]
        RuntimeError("synthetic.jwt.token release failure")
    )
    scanner = _make_credential_scanner(provider, reference)

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(asyncio.CancelledError) as caught:
                await scanner._perform_authenticated_operation("get_user")
            _assert_token_absent_from_exception_and_traceback(caught.value)
            assert "cleanup also failed" in " ".join(caught.value.__notes__)

    asyncio.run(scenario())


def test_bounded_response_cleanup_failure_preserves_primary_and_scrubs_stream(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, reference = _credential_setup()
    streamed_responses: list[httpx.Response] = []

    class BrokenSensitiveStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            raise RuntimeError("synthetic.jwt.token primary stream failure")
            yield b"unreachable"

        async def aclose(self) -> None:
            raise RuntimeError("synthetic.jwt.token stream close failure")

    def respond(request: httpx.Request) -> httpx.Response:
        response = httpx.Response(200, stream=BrokenSensitiveStream(), request=request)
        streamed_responses.append(response)
        return response

    install_mock_transport(monkeypatch, respond)
    scanner = _make_credential_scanner(provider, reference)

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(ScannerTransportError) as caught:
                await scanner._perform_authenticated_operation("get_user")
            _assert_token_absent_from_exception_and_traceback(caught.value)

    asyncio.run(scenario())
    assert streamed_responses[0]._content == b""
    assert streamed_responses[0].headers == {}
    assert streamed_responses[0]._request is None


@pytest.mark.parametrize("primary_failure", [False, True])
def test_bounded_response_cleanup_cancellation_is_preserved_and_scrubs_response(
    monkeypatch: pytest.MonkeyPatch, primary_failure: bool,
) -> None:
    provider, reference = _credential_setup()
    responses: list[httpx.Response] = []

    class SensitiveStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            if primary_failure:
                raise RuntimeError("synthetic.jwt.token stream read failure")
            yield b"synthetic.jwt.token response content"

        async def aclose(self) -> None:
            raise asyncio.CancelledError("synthetic.jwt.token close cancelled")

    def respond(request: httpx.Request) -> httpx.Response:
        response = httpx.Response(
            200, headers={"x-private": "synthetic.jwt.token"},
            stream=SensitiveStream(), request=request,
        )
        responses.append(response)
        return response

    install_mock_transport(monkeypatch, respond)
    scanner = _make_credential_scanner(provider, reference)

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(asyncio.CancelledError) as caught:
                await scanner._perform_authenticated_operation("get_user")
            _assert_token_absent_from_exception_and_traceback(caught.value)

    asyncio.run(scenario())
    assert responses[0]._content == b""
    assert responses[0].headers == {}
    assert responses[0].extensions == {}
    assert responses[0]._request is None


def test_nested_httpx_exception_diagnostics_are_scrubbed_before_static_error() -> None:
    provider, reference = _credential_setup()
    request = httpx.Request(
        "GET", "https://api.example.test/private",
        headers={"Authorization": "Bearer synthetic.jwt.token"},
        extensions={"secret": "synthetic.jwt.token"},
    )
    response = httpx.Response(
        200, headers={"x-secret": "synthetic.jwt.token"},
        content=b"synthetic.jwt.token response", request=request,
        extensions={"secret": "synthetic.jwt.token"},
    )
    diagnostics = {"nested": [request, {"response": response}]}

    def fail_resolve(*args, **kwargs):
        error = RuntimeError("provider failure")
        error.diagnostics = diagnostics
        error.add_note("nested diagnostics attached")
        error.__notes__.append({"again": [request, response]})
        raise error

    provider._resolve_lease = fail_resolve  # type: ignore[method-assign]
    scanner = _make_credential_scanner(provider, reference)

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(ScannerConfigurationError, match="could not resolve") as caught:
                await scanner._perform_authenticated_operation("get_user")
            assert caught.value.__cause__ is None
            assert caught.value.__context__ is None

    asyncio.run(scenario())
    assert request.headers.get("authorization") is None
    assert request.extensions == {}
    assert response.content == b""
    assert response.headers == {}
    assert response.extensions == {}
    assert response._request is None


def test_exception_sanitizer_contains_custom_inspection_failures_and_preserves_cancel() -> None:
    provider, reference = _credential_setup()

    class UnusualError(Exception):
        @property
        def __dict__(self):
            raise RuntimeError("inspection failed")

        @property
        def args(self):
            raise RuntimeError("args inspection failed")

    unusual = UnusualError("synthetic.jwt.token")
    discard_exception_details(unusual)
    provider.resolve = lambda *args, **kwargs: (_ for _ in ()).throw(  # type: ignore[method-assign]
        UnusualError("synthetic.jwt.token")
    )
    scanner = _make_credential_scanner(provider, reference)

    async def sanitized_failure() -> None:
        async with scanner:
            with pytest.raises(ScannerConfigurationError, match="could not resolve") as caught:
                await scanner._perform_authenticated_operation("get_user")
            assert caught.value.__cause__ is None
            assert caught.value.__context__ is None

    asyncio.run(sanitized_failure())

    async def cancelled() -> None:
        try:
            raise asyncio.CancelledError("synthetic.jwt.token")
        except asyncio.CancelledError as cancellation:
            discard_exception_details(cancellation)
            raise

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(cancelled())


def test_sanitizer_scrubs_httpx_objects_in_cyclic_instance_data() -> None:
    class DiagnosticObject:
        pass

    request = httpx.Request(
        "GET", "https://api.example.test/private",
        headers={"Authorization": "Bearer synthetic.jwt.token"},
        extensions={"secret": "synthetic.jwt.token"},
    )
    response = httpx.Response(
        200, headers={"x-secret": "synthetic.jwt.token"},
        content=b"synthetic.jwt.token content", request=request,
    )
    first = DiagnosticObject()
    second = DiagnosticObject()
    first.next = second
    first.request = request
    second.next = first
    second.response = response
    error = RuntimeError("synthetic.jwt.token")
    error.diagnostic = first

    assert discard_exception_details(error) is True
    assert request.headers.get("authorization") is None
    assert request.extensions == {}
    assert response.content == b""
    assert response.headers == {}
    assert response._request is None
    assert vars(error) == {}
    assert error.args == ()


@pytest.mark.parametrize("interrupt_during", ["traversal", "mutation"])
def test_sanitizer_propagates_cancellation_and_detaches_sensitive_error(
    monkeypatch: pytest.MonkeyPatch, interrupt_during: str,
) -> None:
    class DiagnosticObject:
        pass

    request = httpx.Request(
        "GET", "https://api.example.test/private",
        headers={"Authorization": "Bearer synthetic.jwt.token"},
    )
    response = httpx.Response(
        200, content=b"synthetic.jwt.token content", request=request,
    )
    diagnostic = DiagnosticObject()
    diagnostic.request = request
    diagnostic.response = response
    error = RuntimeError("synthetic.jwt.token")
    error.diagnostic = {"nested": diagnostic}

    if interrupt_during == "traversal":
        original_inspect = sensitive_diagnostics._instance_data

        def cancel_inspection(value):
            if value is diagnostic:
                raise asyncio.CancelledError("synthetic.jwt.token interruption")
            return original_inspect(value)

        monkeypatch.setattr(sensitive_diagnostics, "_instance_data", cancel_inspection)
    else:
        def cancel_mutation(value):
            raise asyncio.CancelledError("synthetic.jwt.token interruption")

        monkeypatch.setattr(sensitive_diagnostics, "_clear_container", cancel_mutation)

    with pytest.raises(asyncio.CancelledError) as caught:
        discard_exception_details(error)
    assert caught.value.args == ()
    assert caught.value.__context__ is None
    assert error.args == ()
    assert vars(error) == {}
    assert error.__traceback__ is None
    tb = caught.value.__traceback__
    while tb is not None:
        if tb.tb_frame.f_code.co_name == "discard_exception_details":
            for local in tb.tb_frame.f_locals.values():
                assert local is not request
                assert local is not response
                if isinstance(local, str):
                    assert "synthetic.jwt.token" not in local
        tb = tb.tb_next
    if interrupt_during == "mutation":
        assert request.headers.get("authorization") is None
        assert response.content == b""
        assert response._request is None


def test_sanitizer_cutoff_detaches_unvisited_graph_without_clearing_it() -> None:
    class DiagnosticObject:
        pass

    request = httpx.Request(
        "GET", "https://api.example.test/private",
        headers={"Authorization": "Bearer synthetic.jwt.token"},
    )
    response = httpx.Response(
        200, content=b"synthetic.jwt.token content", request=request,
    )
    # Reverse traversal visits the unique objects first and leaves these HTTPX
    # references beyond the bounded node budget.
    graph = [request, response, *(DiagnosticObject() for _ in range(10020))]
    error = RuntimeError("synthetic.jwt.token")
    error.diagnostics = graph

    assert discard_exception_details(error) is False
    assert error.args == ()
    assert vars(error) == {}
    assert error.__cause__ is None and error.__context__ is None
    assert graph[0] is request and graph[1] is response
    # The incomplete graph is detached from the escaped error, and the helper
    # does not claim those beyond-limit aliases were scrubbed.
    assert request.headers.get("authorization") == "Bearer synthetic.jwt.token"
    assert response.content == b"synthetic.jwt.token content"


def _assert_token_absent_from_exception_and_traceback(error: BaseException) -> None:
    """Inspect exception graphs and live traceback locals without copying secrets."""
    needle = "synthetic.jwt.token"
    pending: list[object] = [error]
    seen: set[int] = set()
    while pending:
        value = pending.pop()
        if id(value) in seen:
            continue
        seen.add(id(value))
        if isinstance(value, str):
            assert needle not in value
        elif isinstance(value, bytes):
            assert needle.encode() not in value
        elif isinstance(value, BaseException):
            pending.extend(value.args)
            pending.extend(vars(value).values())
            pending.extend((value.__cause__, value.__context__))
            tb = value.__traceback__
            while tb is not None:
                pending.extend(tb.tb_frame.f_locals.values())
                tb = tb.tb_next
        elif isinstance(value, dict):
            pending.extend(value.keys())
            pending.extend(value.values())
        elif isinstance(value, (tuple, list, set)):
            pending.extend(value)
        elif isinstance(value, httpx.Request):
            pending.extend((dict(value.headers), value.url, value.extensions))
        elif isinstance(value, httpx.Response):
            pending.extend((value.content, dict(value.headers), value.extensions, value.request))
        elif hasattr(value, "__dict__"):
            pending.extend(vars(value).values())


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
