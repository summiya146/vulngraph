"""Validation tests for scanner input schemas."""

import pytest
from pydantic import ValidationError

from app.schemas.scan import ScanOptions, ScanScope, ScanTarget


def valid_scope_data(**overrides: object) -> dict[str, object]:
    values: dict[str, object] = {
        "allowed_origins": ("https://api.example.test",),
        "allowed_path_patterns": ("/api/v1/**",),
        "allowed_http_methods": ("get", "POST"),
    }
    values.update(overrides)
    return values


def test_valid_scan_input_models() -> None:
    target = ScanTarget(
        base_url="https://api.example.test/v1",
        api_label="Example API",
        authentication_reference="secret-ref:assessment-123",
    )
    scope = ScanScope(**valid_scope_data())
    options = ScanOptions(enabled_check_ids=("REST-AUTHZ-001",))

    assert str(target.base_url).startswith("https://api.example.test")
    assert target.authentication_reference == "secret-ref:assessment-123"
    assert scope.allowed_http_methods == ("GET", "POST")
    assert options.enabled_check_ids == ("REST-AUTHZ-001",)


@pytest.mark.parametrize(
    "base_url",
    [
        "/relative/path",
        "ftp://api.example.test",
        "https://",
        "https:///",
        "not a url",
        "http://api.example.test:abc",
        "http://api.example.test:65536",
        "http://api.example.test:0",
        "https://api.example.test/path?token=secret",
        "https://api.example.test/path#section",
    ],
)
def test_scan_target_rejects_invalid_urls(base_url: str) -> None:
    with pytest.raises(ValidationError):
        ScanTarget(base_url=base_url)


@pytest.mark.parametrize("port", [1, 80, 443, 65535])
def test_scan_target_accepts_valid_port_boundaries(port: int) -> None:
    target = ScanTarget(base_url=f"https://api.example.test:{port}/v1")

    assert target.base_url.port == port


@pytest.mark.parametrize(
    "base_url",
    ["https://user:pass@api.example.test", "http://user@api.example.test"],
)
def test_scan_target_rejects_embedded_credentials(base_url: str) -> None:
    with pytest.raises(ValidationError, match="credentials"):
        ScanTarget(base_url=base_url)


@pytest.mark.parametrize(
    "scope_data",
    [
        valid_scope_data(allowed_origins=()),
        valid_scope_data(allowed_path_patterns=()),
        valid_scope_data(allowed_http_methods=()),
        valid_scope_data(allowed_origins=("not an origin",)),
        valid_scope_data(allowed_origins=("https://*.example.test",)),
        valid_scope_data(allowed_origins=("https://api.example.test/private",)),
        valid_scope_data(allowed_path_patterns=("relative/path",)),
        valid_scope_data(allowed_path_patterns=("/api/../admin",)),
        valid_scope_data(allowed_path_patterns=("/api?debug=true",)),
        valid_scope_data(allowed_http_methods=("FETCH",)),
    ],
)
def test_scan_scope_rejects_missing_or_malformed_values(scope_data: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ScanScope(**scope_data)


@pytest.mark.parametrize("pattern", ["/users", "/api/v1/users/**", "/api/**"])
def test_scan_scope_accepts_exact_and_trailing_recursive_patterns(pattern: str) -> None:
    scope = ScanScope(**valid_scope_data(allowed_path_patterns=(pattern,)))

    assert scope.allowed_path_patterns == (pattern,)


@pytest.mark.parametrize(
    "pattern",
    [
        "/",
        "/*",
        "/**",
        "/api/*",
        "/api/*/users",
        "/api/**/users",
        "/*/api/**",
        "/api/../users",
        "/api/%2e%2e/users",
        "/api%2fusers",
        r"/api\users",
        "/api?query=1",
        "/api#fragment",
        "/api\nusers",
        "/api\x7fusers",
        "/api\x85users",
    ],
)
def test_scan_scope_rejects_unsupported_path_patterns(pattern: str) -> None:
    with pytest.raises(ValidationError):
        ScanScope(**valid_scope_data(allowed_path_patterns=(pattern,)))


@pytest.mark.parametrize("pattern", ["/", "/*", "/**", "/private/*", "/private/%2e%2e"])
def test_scan_scope_applies_restricted_path_syntax_to_exclusions(pattern: str) -> None:
    with pytest.raises(ValidationError):
        ScanScope(**valid_scope_data(excluded_path_patterns=(pattern,)))


def test_scan_scope_rejects_duplicate_exclusions_after_whitespace_normalization() -> None:
    with pytest.raises(ValidationError, match="must not contain duplicates"):
        ScanScope(**valid_scope_data(excluded_path_patterns=("/private/**", " /private/** ")))


@pytest.mark.parametrize(
    ("allowed", "excluded"),
    [
        ("/api/users", ("/api/users",)),
        ("/api/users", ("/api/**",)),
        ("/api/users/**", ("/api/users/**",)),
        ("/api/users/**", ("/api/**",)),
    ],
)
def test_scan_scope_rejects_exclusions_that_remove_entire_allowed_pattern(
    allowed: str, excluded: tuple[str, ...]
) -> None:
    with pytest.raises(ValidationError, match="entire allowed path pattern"):
        ScanScope(**valid_scope_data(allowed_path_patterns=(allowed,), excluded_path_patterns=excluded))


def test_scan_scope_allows_partial_exclusion_of_recursive_pattern() -> None:
    scope = ScanScope(
        **valid_scope_data(
            allowed_path_patterns=("/api/users/**",),
            excluded_path_patterns=("/api/users/private/**", "/api/users/admin"),
        )
    )

    assert scope.excluded_path_patterns == ("/api/users/private/**", "/api/users/admin")


@pytest.mark.parametrize("method", ["CONNECT", "TRACE", "FETCH"])
def test_scan_scope_rejects_disallowed_methods(method: str) -> None:
    with pytest.raises(ValidationError, match="unsupported HTTP method"):
        ScanScope(**valid_scope_data(allowed_http_methods=(method,)))


def test_scan_scope_normalizes_methods_and_rejects_duplicates_after_normalization() -> None:
    scope = ScanScope(**valid_scope_data(allowed_http_methods=("get", "Post", "HEAD")))

    assert scope.allowed_http_methods == ("GET", "POST", "HEAD")
    with pytest.raises(ValidationError, match="must not contain duplicates"):
        ScanScope(**valid_scope_data(allowed_http_methods=("get", "GET")))


@pytest.mark.parametrize(
    "overrides",
    [
        {"request_timeout_seconds": 0},
        {"requests_per_minute": 0},
        {"max_concurrent_requests": 0},
        {"total_request_budget": 0},
        {"max_retries": -1},
        {"initial_retry_backoff_seconds": 0},
        {"max_retry_backoff_seconds": 0},
        {"initial_retry_backoff_seconds": 5, "max_retry_backoff_seconds": 4},
        {"enabled_check_ids": ("",)},
        {"requests_per_minute": True},
        {"max_concurrent_requests": False},
        {"total_request_budget": True},
        {"max_retries": False},
    ],
)
def test_scan_options_reject_invalid_limits_and_backoff(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ScanOptions(**overrides)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        (field, value)
        for field in (
            "request_timeout_seconds",
            "initial_retry_backoff_seconds",
            "max_retry_backoff_seconds",
        )
        for value in (float("nan"), float("inf"), float("-inf"))
    ],
)
def test_scan_options_reject_non_finite_durations(field: str, value: float) -> None:
    with pytest.raises(ValidationError):
        ScanOptions(**{field: value})


@pytest.mark.parametrize(
    ("model", "values"),
    [
        (ScanTarget, {"base_url": "https://api.example.test", "unexpected": True}),
        (ScanScope, {**valid_scope_data(), "unexpected": True}),
        (ScanOptions, {"unexpected": True}),
    ],
)
def test_models_reject_unexpected_fields(model: type, values: dict[str, object]) -> None:
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        model(**values)


def test_models_are_frozen() -> None:
    target = ScanTarget(base_url="https://api.example.test")
    scope = ScanScope(**valid_scope_data())
    options = ScanOptions()

    with pytest.raises(ValidationError):
        target.api_label = "Changed"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        scope.allowed_http_methods = ("DELETE",)  # type: ignore[misc]
    with pytest.raises(ValidationError):
        options.max_concurrent_requests = 9  # type: ignore[misc]


def test_scan_options_use_approved_provisional_defaults() -> None:
    options = ScanOptions()

    assert options.requests_per_minute == 30
    assert options.max_concurrent_requests == 2
    assert options.total_request_budget == 300
    assert options.max_retries == 2
    assert options.initial_retry_backoff_seconds == 0.5
    assert options.max_retry_backoff_seconds == 4.0
    assert options.enabled_check_ids == ()
    assert "must not enable every check implicitly" in ScanOptions.model_fields["enabled_check_ids"].description
