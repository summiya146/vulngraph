"""Shared scanner lifecycle and target/effective-scope validation."""

from __future__ import annotations

import asyncio
import unicodedata
from abc import ABC, abstractmethod
from collections.abc import AsyncIterator, Mapping, Sequence
from typing import Any, final
from urllib.parse import urlsplit

import httpx
from pydantic import AnyHttpUrl, ValidationError

from app.core.request_limits import AssessmentRequestLimiter
from app.domain.finding import Finding
from app.scanners.exceptions import (
    FindingValidationError,
    ScannerConfigurationError,
    ScannerTransportError,
    ScopeViolationError,
)
from app.schemas.scan import ScanOptions, ScanScope, ScanTarget


RESPONSE_BODY_COMPLETE_EXTENSION = "vulngraph.response_body_complete"


class BaseScanner(ABC):
    """Own the shared scan inputs and HTTPX client's asynchronous lifecycle.

    A scanner receives the effective scope prepared by the assessment
    orchestrator and the one request limiter shared across that assessment.
    The BaseScanner owns its HTTP client; protocol scanners must not create
    independent clients. The transport is process-local. Ordinary subclasses
    may implement only the protocol hooks; the guarded methods below are not
    extension points. Python cannot prevent deliberately hostile code from
    monkeypatching classes or reaching underscore-prefixed attributes.
    """

    _GUARDED_SUBCLASS_METHODS = frozenset(
        {
            "scan",
            "request",
            "connect",
            "close",
            "__aenter__",
            "__aexit__",
            "_validate_request_scope",
            "_validate_target_scope_compatibility",
            "_send_bounded_response",
            "_close_shielded",
            "_close_preserving",
        }
    )

    def __init_subclass__(cls, **kwargs: Any) -> None:
        """Keep ordinary subclasses from replacing shared security pipelines."""
        super().__init_subclass__(**kwargs)
        overridden = {
            name
            for name in BaseScanner._GUARDED_SUBCLASS_METHODS
            if getattr(cls, name, None) is not getattr(BaseScanner, name, None)
        }
        if overridden:
            names = ", ".join(sorted(overridden))
            raise TypeError(f"BaseScanner subclasses cannot override: {names}")

    def __init__(
        self,
        target: ScanTarget,
        scope: ScanScope,
        options: ScanOptions,
        limiter: AssessmentRequestLimiter,
    ) -> None:
        self.target = target
        self.scope = scope
        self.options = options
        self.limiter = limiter
        self._client: httpx.AsyncClient | None = None
        self._validate_target_scope_compatibility()

    async def connect(self) -> None:
        """Create the shared async HTTP client with safe transport defaults."""
        if self._client is not None and not self._client.is_closed:
            return

        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(self.options.request_timeout_seconds),
            verify=True,
            follow_redirects=False,
            auth=None,
            event_hooks={},
            trust_env=False,
        )

    async def __aenter__(self) -> BaseScanner:
        """Connect the transport and clean up if setup fails."""
        try:
            await self.connect()
        except BaseException as original_error:
            await self._close_preserving(original_error)
            raise
        return self

    async def __aexit__(self, exc_type: object, exc: BaseException | None, traceback: object) -> bool:
        """Close the transport without hiding an error or cancellation."""
        if exc is None:
            await self._close_shielded()
            return False

        await self._close_preserving(exc)
        return False

    async def close(self) -> None:
        """Close the owned HTTPX client, if one was created."""
        client = self._client
        if client is None:
            return
        await client.aclose()
        self._client = None

    @abstractmethod
    async def _scan(self) -> AsyncIterator[object]:
        """Yield protocol-specific observations or already constructed Findings."""
        if False:  # pragma: no cover - makes this an async-generator contract.
            yield None

    @abstractmethod
    def normalize_result(self, observation: object) -> Finding:
        """Map one protocol-specific observation into the shared Finding model."""
        raise NotImplementedError

    @final
    async def scan(self) -> AsyncIterator[Finding]:
        """Yield only validated Findings from the protocol-specific scan hook."""
        if self._client is None or self._client.is_closed:
            raise ScannerConfigurationError("scanner must be connected before scanning")

        async for result in self._scan():
            try:
                finding = result if isinstance(result, Finding) else self.normalize_result(result)
                if not isinstance(finding, Finding):
                    raise FindingValidationError("normalize_result must return a Finding instance")
                # Revalidate from a plain field mapping because Pydantic does not
                # revalidate existing model instances by default.
                finding = Finding.model_validate(finding.model_dump(mode="python"))
            except ValidationError as exc:
                raise FindingValidationError("scanner result failed Finding validation") from exc
            yield finding

    @final
    async def request(
        self,
        method: str,
        url: str | httpx.URL,
        *,
        params: Mapping[str, object] | Sequence[tuple[str, object]] | None = None,
        headers: Mapping[str, str] | None = None,
        content: bytes | str | None = None,
        json: object | None = None,
        max_response_bytes: int | None = None,
    ) -> httpx.Response:
        """Validate and send exactly one unauthenticated HTTP attempt.

        Only query parameters, ordinary headers, and a request body are
        accepted. HTTPX authentication flows, hooks, custom transports,
        redirects, and arbitrary request options are intentionally unsupported.
        Static authorization headers are also unsupported until credentials can
        be resolved through a dedicated secure integration.

        ``max_response_bytes`` opts into streaming and limits retained response
        bytes before the response is returned. Incomplete bodies are returned
        with an extension marker and an empty content buffer.
        """
        request_url, _request_path, normalized_method = self._validate_request_scope(method, url)
        if self._client is None or self._client.is_closed:
            raise ScannerConfigurationError("scanner must be connected before making requests")
        if max_response_bytes is not None and (
            type(max_response_bytes) is not int or max_response_bytes <= 0
        ):
            raise ScannerConfigurationError("max_response_bytes must be a positive integer")

        safe_headers = dict(headers) if headers is not None else None
        _validate_request_headers(safe_headers)
        if max_response_bytes is not None:
            safe_headers = safe_headers or {}
            accepted_encodings = [
                value for name, value in safe_headers.items()
                if str(name).lower() == "accept-encoding"
            ]
            if accepted_encodings and (
                len(accepted_encodings) != 1
                or type(accepted_encodings[0]) is not str
                or accepted_encodings[0].lower() != "identity"
            ):
                raise ScannerConfigurationError(
                    "bounded response requests require Accept-Encoding: identity"
                )
            if not accepted_encodings:
                safe_headers["Accept-Encoding"] = "identity"
        try:
            outbound_request = self._client.build_request(
                normalized_method,
                request_url,
                params=params,
                headers=safe_headers,
                content=content,
                json=json,
            )
        except (httpx.InvalidURL, TypeError, ValueError, UnicodeError) as exc:
            raise ScopeViolationError("request options are malformed") from exc

        # Validate HTTPX's fully constructed request, including any URL
        # canonicalization and query parameter application, immediately before
        # it enters the permit/send path.
        actual_url, _actual_path, actual_method = self._validate_request_scope(
            outbound_request.method,
            outbound_request.url,
        )
        if actual_url != outbound_request.url or actual_method != outbound_request.method:
            raise ScopeViolationError("constructed request destination changed during validation")
        try:
            async with self.limiter.request_permit():
                if max_response_bytes is not None:
                    return await self._send_bounded_response(
                        outbound_request,
                        max_response_bytes,
                    )
                return await self._client.send(
                    outbound_request,
                    auth=None,
                    follow_redirects=False,
                )
        except httpx.RequestError as exc:
            raise ScannerTransportError("HTTP transport request failed") from exc

    async def _send_bounded_response(
        self,
        request: httpx.Request,
        max_response_bytes: int,
    ) -> httpx.Response:
        """Retain at most the configured bytes from raw chunks and always close the stream.

        Iterate the raw async stream directly instead of HTTPX's ``aiter_raw``:
        HTTPX 0.29's ``aiter_raw`` passes each transport chunk through a
        ``ByteChunker`` that buffers the whole incoming chunk before splitting
        it. This method checks each raw chunk before adding it to ``body``.
        The HTTP transport still allocates a chunk before yielding it, so this
        bounds retained response bytes, not transport-level transient memory.
        """
        if self._client is None or self._client.is_closed:
            raise ScannerConfigurationError("scanner must be connected before making requests")

        streamed = await self._client.send(
            request,
            auth=None,
            follow_redirects=False,
            stream=True,
        )
        primary_error: BaseException | None = None
        try:
            body = bytearray()
            complete = True
            encodings = streamed.headers.get_list("content-encoding")
            if any(encoding.strip().lower() not in {"", "identity"} for encoding in encodings):
                complete = False
            else:
                # ``Response.aiter_raw(chunk_size=...)`` uses ByteChunker and
                # may buffer an entire raw chunk before yielding split pieces.
                # Consume the response's raw stream directly so the configured
                # retained-byte limit is checked at every transport chunk.
                async for chunk in streamed.stream:
                    remaining = max_response_bytes - len(body)
                    if len(chunk) > remaining:
                        complete = False
                        break
                    body.extend(chunk)

            extensions = dict(streamed.extensions)
            extensions[RESPONSE_BODY_COMPLETE_EXTENSION] = complete
            return httpx.Response(
                status_code=streamed.status_code,
                headers=streamed.headers,
                content=bytes(body) if complete else b"",
                request=request,
                extensions=extensions,
            )
        except BaseException as exc:
            primary_error = exc
            raise
        finally:
            try:
                await _close_response_shielded(streamed)
            except BaseException as cleanup_error:
                if primary_error is None:
                    raise
                primary_error.add_note(
                    f"HTTP response cleanup also failed ({type(cleanup_error).__name__})."
                )

    def _validate_request_scope(
        self,
        method: str,
        url: str | httpx.URL,
    ) -> tuple[httpx.URL, str, str]:
        """Validate URL origin, path boundaries, exclusions, and method in order."""
        try:
            raw_path, raw_fragment, raw_userinfo = _raw_url_parts(url)
            request_url = httpx.URL(url)
        except (httpx.InvalidURL, TypeError, ValueError, UnicodeError) as exc:
            raise ScopeViolationError("request URL is malformed") from exc

        target_origin = _origin(self.target.base_url)
        request_origin = _httpx_origin(request_url)
        allowed_origins = {_origin(origin) for origin in self.scope.allowed_origins}
        if (
            request_origin != target_origin
            or request_origin not in allowed_origins
            or raw_userinfo
            or bool(request_url.username)
            or bool(request_url.password)
        ):
            raise ScopeViolationError("request origin is outside the effective scan scope")

        request_path = request_url.path or "/"
        canonical_raw_path = request_url.raw_path.partition(b"?")[0].decode("ascii")
        _validate_unambiguous_path(
            raw_path,
            canonical_raw_path,
            request_path,
            bool(raw_fragment) or bool(request_url.fragment),
        )

        target_prefix = _normalize_path(self.target.base_url.path or "/")
        if not _is_same_or_descendant(request_path, target_prefix):
            raise ScopeViolationError("request path is outside the target URL path prefix")

        if not any(_path_matches(pattern, request_path) for pattern in self.scope.allowed_path_patterns):
            raise ScopeViolationError("request path is not allowed by the effective scan scope")

        if any(_path_matches(pattern, request_path) for pattern in self.scope.excluded_path_patterns):
            raise ScopeViolationError("request path is excluded by the effective scan scope")

        if type(method) is not str or not method:
            raise ScopeViolationError("request method must be a non-empty string")
        normalized_method = str.upper(method)
        if normalized_method not in self.scope.allowed_http_methods:
            raise ScopeViolationError("request method is not allowed by the effective scan scope")
        return request_url, request_path, normalized_method

    async def _close_shielded(self) -> None:
        """Complete cleanup even if cancellation arrives during client close."""
        cleanup_task = asyncio.create_task(self.close())
        try:
            await asyncio.shield(cleanup_task)
        except asyncio.CancelledError:
            try:
                await asyncio.shield(cleanup_task)
            except BaseException:
                # Cancellation remains the visible outcome; cleanup task has
                # been given the opportunity to finish before it is propagated.
                pass
            raise

    async def _close_preserving(self, original_error: BaseException) -> None:
        """Attempt cleanup while preserving an existing failure or cancellation."""
        cleanup_task = asyncio.create_task(self.close())
        try:
            await asyncio.shield(cleanup_task)
        except BaseException as cleanup_error:
            original_error.add_note(
                f"Scanner cleanup also failed ({type(cleanup_error).__name__})."
            )

    def _validate_target_scope_compatibility(self) -> None:
        """Reject a scope that cannot apply to the target before connecting."""
        target_origin = _origin(self.target.base_url)
        if any(_origin(origin) != target_origin for origin in self.scope.allowed_origins):
            raise ScopeViolationError("effective scope origins must match the scan target origin")

        target_prefix = _normalize_path(self.target.base_url.path or "/")
        if "%" in target_prefix or "\\" in target_prefix or _has_control(target_prefix):
            raise ScopeViolationError("target URL path prefix contains ambiguous encoding")
        if any(segment in {".", ".."} for segment in target_prefix.split("/")):
            raise ScopeViolationError("target URL path prefix contains traversal segments")
        if not any(
            _pattern_intersects_target_prefix(pattern, target_prefix)
            and not _exclusion_removes_target_intersection(
                pattern, self.scope.excluded_path_patterns, target_prefix
            )
            for pattern in self.scope.allowed_path_patterns
        ):
            raise ScopeViolationError(
                "effective scope paths do not permit any path under the target URL path prefix"
            )


async def _close_response_shielded(response: httpx.Response) -> None:
    """Finish closing a streamed response even when its caller is cancelled."""
    cleanup_task = asyncio.create_task(response.aclose())
    try:
        await asyncio.shield(cleanup_task)
    except asyncio.CancelledError:
        try:
            await asyncio.shield(cleanup_task)
        except BaseException:
            pass
        raise


def _origin(url: AnyHttpUrl | httpx.URL) -> tuple[str, str, int]:
    """Return a URL's canonical scheme, hostname, and effective port."""
    return (
        str(url.scheme).lower(),
        str(url.host).casefold(),
        url.port if url.port is not None else (443 if url.scheme == "https" else 80),
    )


def _httpx_origin(url: httpx.URL) -> tuple[str, str, int]:
    """Canonicalize HTTPX's origin using the scheme's default port."""
    return _origin(url)


def _raw_url_parts(url: str | httpx.URL) -> tuple[str, str, bool]:
    """Return the source path, fragment, and user-info marker before parsing."""
    if isinstance(url, str):
        if _has_control(url):
            raise ValueError("request URL contains control characters")
        parts = urlsplit(url)
        return parts.path or "/", parts.fragment, "@" in parts.netloc
    raw_path = url.raw_path.partition(b"?")[0].decode("ascii")
    return raw_path or "/", url.fragment, bool(url.username or url.password)


def _validate_unambiguous_path(
    source_path: str,
    canonical_raw_path: str,
    decoded_path: str,
    has_fragment: bool,
) -> None:
    """Reject encoded or unusual paths that could change scope after decoding."""
    if has_fragment:
        raise ScopeViolationError("request URL fragments are not allowed")
    if any("%" in path for path in (source_path, canonical_raw_path, decoded_path)):
        raise ScopeViolationError("percent-encoded request paths are not allowed")
    for path in (source_path, canonical_raw_path, decoded_path):
        if (
            "\\" in path
            or "//" in path
            or any(unicodedata.category(char) == "Cc" for char in path)
            or any(segment in {".", ".."} for segment in path.split("/"))
        ):
            raise ScopeViolationError("request path contains ambiguous separators or traversal segments")


def _has_control(value: str) -> bool:
    return any(unicodedata.category(char) == "Cc" for char in value)


def _validate_request_headers(headers: Mapping[str, str] | None) -> None:
    """Reject headers that can change routing, auth, or HTTP message framing."""
    if headers is None:
        return

    if not isinstance(headers, Mapping):
        raise ScopeViolationError("request headers must be a mapping")

    forbidden = {
        ":authority",
        "authorization",
        "cookie",
        "connection",
        "content-length",
        "forwarded",
        "host",
        "keep-alive",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "transfer-encoding",
        "upgrade",
        "x-http-method-override",
        "x-http-host-override",
        "x-method-override",
        "x-host",
        "x-envoy-original-path",
    }
    try:
        invalid = sorted(
            str(name).lower()
            for name in headers
            if (
                str(name).lower() in forbidden
                or str(name).lower().startswith(
                    ("x-forwarded-", "x-original-", "x-rewrite-")
                )
            )
        )
    except (TypeError, ValueError) as exc:
        raise ScopeViolationError("request headers are malformed") from exc
    if invalid:
        raise ScopeViolationError(
            f"routing-sensitive or unsupported request header: {invalid[0]}"
        )


def _normalize_path(path: str) -> str:
    """Remove trailing separators while preserving the root path."""
    if path == "/":
        return path
    return path.rstrip("/") or "/"


def _is_same_or_descendant(path: str, prefix: str) -> bool:
    """Check path-prefix membership on a path-segment boundary."""
    if prefix == "/":
        return path.startswith("/")
    return path == prefix or path.startswith(prefix + "/")


def _pattern_intersects_target_prefix(pattern: str, target_prefix: str) -> bool:
    """Return whether an exact or recursive scope pattern reaches the target subtree."""
    recursive = pattern.endswith("/**")
    pattern_root = _normalize_path(pattern[:-3] if recursive else pattern)
    if recursive:
        return _is_same_or_descendant(pattern_root, target_prefix) or _is_same_or_descendant(
            target_prefix, pattern_root
        )
    return _is_same_or_descendant(pattern_root, target_prefix)


def _exclusion_removes_target_intersection(
    allowed_pattern: str,
    exclusions: tuple[str, ...],
    target_prefix: str,
) -> bool:
    """Check whether a single supported exclusion removes this whole intersection."""
    allowed_recursive = allowed_pattern.endswith("/**")
    allowed_root = _normalize_path(
        allowed_pattern[:-3] if allowed_recursive else allowed_pattern
    )
    if not allowed_recursive:
        return any(_path_matches(exclusion, allowed_root) for exclusion in exclusions)

    # The allowed recursive subtree intersects the target subtree at the more
    # specific prefix. A recursive exclusion covering that prefix removes the
    # complete intersection; an exact exclusion cannot remove a whole subtree.
    intersection_root = (
        target_prefix
        if _is_same_or_descendant(target_prefix, allowed_root)
        else allowed_root
    )
    return any(
        exclusion.endswith("/**")
        and _is_same_or_descendant(
            intersection_root,
            _normalize_path(exclusion[:-3]),
        )
        for exclusion in exclusions
    )


def _path_matches(pattern: str, path: str) -> bool:
    """Match one exact or recursive path pattern for constructor compatibility."""
    if pattern.endswith("/**"):
        root = _normalize_path(pattern[:-3])
        return _is_same_or_descendant(path, root)
    return pattern == path
