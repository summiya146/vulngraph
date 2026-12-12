"""Tests for BaseScanner's opt-in streaming response body limit."""

import asyncio
from contextlib import asynccontextmanager
from collections.abc import AsyncIterator

import httpx
import pytest

from app.core.request_limits import AssessmentRequestLimiter
from app.domain.finding import Finding
from app.scanners.base import BaseScanner, RESPONSE_BODY_COMPLETE_EXTENSION
from app.scanners.exceptions import ScannerConfigurationError, ScannerTransportError
from app.schemas.scan import ScanOptions, ScanScope, ScanTarget


class PermitCounter(AssessmentRequestLimiter):
    def __init__(self) -> None:
        self.acquired = 0
        self.released = 0

    def request_permit(self):
        @asynccontextmanager
        async def permit():
            self.acquired += 1
            try:
                yield None
            finally:
                self.released += 1

        return permit()


class ConcreteStreamingScanner(BaseScanner):
    async def _scan(self):
        if False:
            yield None

    def normalize_result(self, observation: object) -> Finding:
        raise NotImplementedError


class RecordingStream(httpx.AsyncByteStream):
    def __init__(self, chunks: tuple[bytes, ...], *, gate: asyncio.Event | None = None) -> None:
        self.chunks = chunks
        self.gate = gate
        self.closed = False
        self.started = asyncio.Event()

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for index, chunk in enumerate(self.chunks):
            yield chunk
            if index == 0 and self.gate is not None:
                self.started.set()
                await self.gate.wait()

    async def aclose(self) -> None:
        self.closed = True


def make_scanner(limiter: PermitCounter) -> ConcreteStreamingScanner:
    return ConcreteStreamingScanner(
        target=ScanTarget(base_url="https://api.example.test/api/v1"),
        scope=ScanScope(
            allowed_origins=("https://api.example.test",),
            allowed_path_patterns=("/api/**",),
            allowed_http_methods=("GET",),
        ),
        options=ScanOptions(),
        limiter=limiter,
    )


def install_transport(monkeypatch: pytest.MonkeyPatch, handler) -> list[httpx.AsyncClient]:
    real_client = httpx.AsyncClient
    clients: list[httpx.AsyncClient] = []

    def make_client(**kwargs: object) -> httpx.AsyncClient:
        client = real_client(transport=httpx.MockTransport(handler), **kwargs)
        clients.append(client)
        return client

    monkeypatch.setattr(httpx, "AsyncClient", make_client)
    return clients


def test_bounded_stream_accepts_response_exactly_at_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    # Empty transport chunks do not change the retained body or completion.
    stream = RecordingStream((b"", b"ab", b"", b"cd", b""))
    install_transport(
        monkeypatch,
        lambda request: httpx.Response(
            200,
            headers={"content-type": "text/plain", "content-length": "4"},
            stream=stream,
            request=request,
        ),
    )
    limiter = PermitCounter()
    scanner = make_scanner(limiter)

    async def scenario() -> None:
        async with scanner:
            response = await scanner.request(
                "GET",
                "https://api.example.test/api/v1/items",
                max_response_bytes=4,
            )
            assert response.content == b"abcd"
            assert response.extensions[RESPONSE_BODY_COMPLETE_EXTENSION] is True

    asyncio.run(scenario())
    assert stream.closed
    assert limiter.acquired == limiter.released == 1


def test_bounded_stream_discards_oversized_body_and_closes_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stream = RecordingStream((b"abc", b"def", b"unread"))
    install_transport(
        monkeypatch,
        lambda request: httpx.Response(200, stream=stream, request=request),
    )
    limiter = PermitCounter()
    scanner = make_scanner(limiter)

    async def scenario() -> None:
        async with scanner:
            response = await scanner.request(
                "GET",
                "https://api.example.test/api/v1/items",
                max_response_bytes=4,
            )
            assert response.content == b""
            assert response.extensions[RESPONSE_BODY_COMPLETE_EXTENSION] is False

    asyncio.run(scenario())
    assert stream.closed
    assert limiter.acquired == limiter.released == 1


def test_single_raw_chunk_larger_than_small_limit_is_not_retained(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The incoming raw chunk exists at the transport boundary, but BaseScanner
    # must reject it whole instead of retaining a truncated or oversized body.
    stream = RecordingStream((b"x" * 1024, b"unread"))
    install_transport(
        monkeypatch,
        lambda request: httpx.Response(200, stream=stream, request=request),
    )
    limiter = PermitCounter()
    scanner = make_scanner(limiter)

    async def scenario() -> None:
        async with scanner:
            response = await scanner.request(
                "GET",
                "https://api.example.test/api/v1/items",
                max_response_bytes=4,
            )
            assert response.content == b""
            assert response.extensions[RESPONSE_BODY_COMPLETE_EXTENSION] is False

    asyncio.run(scenario())
    assert stream.closed
    assert limiter.acquired == limiter.released == 1


def test_chunked_body_is_reassembled_without_exceeding_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stream = RecordingStream((b"a", b"b", b"c", b"d"))
    install_transport(
        monkeypatch,
        lambda request: httpx.Response(200, stream=stream, request=request),
    )
    scanner = make_scanner(PermitCounter())

    async def scenario() -> None:
        async with scanner:
            response = await scanner.request(
                "GET",
                "https://api.example.test/api/v1/items",
                max_response_bytes=4,
            )
            assert response.content == b"abcd"
            assert response.extensions[RESPONSE_BODY_COMPLETE_EXTENSION] is True

    asyncio.run(scenario())
    assert stream.closed


def test_streaming_cancellation_closes_response_and_releases_permit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gate = asyncio.Event()
    stream = RecordingStream((b"ab", b"cd"), gate=gate)
    clients = install_transport(
        monkeypatch,
        lambda request: httpx.Response(200, stream=stream, request=request),
    )
    limiter = PermitCounter()
    scanner = make_scanner(limiter)

    async def scenario() -> None:
        async def send() -> None:
            async with scanner:
                await scanner.request(
                    "GET",
                    "https://api.example.test/api/v1/items",
                    max_response_bytes=4,
                )

        task = asyncio.create_task(send())
        await stream.started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(scenario())
    assert stream.closed
    assert limiter.acquired == limiter.released == 1
    assert clients[0].is_closed


def test_stream_read_failure_closes_response_and_preserves_transport_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FailingStream(RecordingStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b"ab"
            raise httpx.ReadError("simulated stream failure")

    stream = FailingStream(())
    install_transport(
        monkeypatch,
        lambda request: httpx.Response(200, stream=stream, request=request),
    )
    limiter = PermitCounter()
    scanner = make_scanner(limiter)

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(ScannerTransportError, match="HTTP transport request failed"):
                await scanner.request(
                    "GET",
                    "https://api.example.test/api/v1/items",
                    max_response_bytes=4,
                )

    asyncio.run(scenario())
    assert stream.closed
    assert limiter.acquired == limiter.released == 1


def test_unsupported_content_encoding_is_inconclusive_and_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stream = RecordingStream((b"compressed bytes",))
    install_transport(
        monkeypatch,
        lambda request: httpx.Response(
            200,
            headers={"content-encoding": "gzip"},
            stream=stream,
            request=request,
        ),
    )
    scanner = make_scanner(PermitCounter())

    async def scenario() -> None:
        async with scanner:
            response = await scanner.request(
                "GET",
                "https://api.example.test/api/v1/items",
                max_response_bytes=8,
            )
            assert response.content == b""
            assert response.extensions[RESPONSE_BODY_COMPLETE_EXTENSION] is False

    asyncio.run(scenario())
    assert stream.closed


@pytest.mark.parametrize("limit", [0, -1, True, 1.5])
def test_invalid_response_limits_fail_before_permit(
    monkeypatch: pytest.MonkeyPatch,
    limit: object,
) -> None:
    sent: list[httpx.Request] = []
    install_transport(
        monkeypatch,
        lambda request: (sent.append(request), httpx.Response(200, request=request))[1],
    )
    limiter = PermitCounter()
    scanner = make_scanner(limiter)

    async def scenario() -> None:
        async with scanner:
            with pytest.raises(ScannerConfigurationError, match="positive integer"):
                await scanner.request(
                    "GET",
                    "https://api.example.test/api/v1/items",
                    max_response_bytes=limit,  # type: ignore[arg-type]
                )

    asyncio.run(scenario())
    assert sent == []
    assert limiter.acquired == limiter.released == 0


def test_unbounded_request_behavior_remains_fully_buffered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stream = RecordingStream((b"ordinary response",))
    install_transport(
        monkeypatch,
        lambda request: httpx.Response(200, stream=stream, request=request),
    )
    scanner = make_scanner(PermitCounter())

    async def scenario() -> None:
        async with scanner:
            response = await scanner.request(
                "GET", "https://api.example.test/api/v1/items"
            )
            assert response.content == b"ordinary response"
            assert RESPONSE_BODY_COMPLETE_EXTENSION not in response.extensions

    asyncio.run(scenario())
    assert stream.closed
