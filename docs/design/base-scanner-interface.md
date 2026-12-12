# BaseScanner Interface (Approved Design)

`BaseScanner` is the shared asynchronous foundation for REST and GraphQL scanners. It owns the HTTPX client lifecycle, effective-scope checks for outgoing requests, the shared request-permit integration, and the public Finding result pipeline. It contains no protocol-specific vulnerability checks.

## Constructor inputs

The orchestrator provides a validated `ScanTarget`, the effective `ScanScope` produced by combining requested and assessment-approved scope, `ScanOptions`, and the assessment's shared `AssessmentRequestLimiter`. Both protocol scanners for an assessment receive the same limiter instance.

## Scanner contract

`BaseScanner` provides:

- `async connect()` to create its HTTPX `AsyncClient` with an explicit timeout, TLS verification enabled, and automatic redirects disabled.
- Async context management. Entry connects; exit closes the client, including after failure or cancellation.
- `async scan()` as a public asynchronous iterator of validated `Finding` objects.
- `async request(method, url, *, params=None, headers=None, content=None, json=None, max_response_bytes=None)` as the shared outbound request helper. Protocol scanners must use it for every request. The explicit arguments exclude custom authentication flows, hooks, transports, redirect controls, and arbitrary HTTPX options. When `max_response_bytes` is supplied, BaseScanner requests identity encoding, reads the response as a stream, and retains no more than that many body bytes. Oversized or encoded responses are returned as incomplete with an empty body so callers can treat them as inconclusive. Without the option, existing response behavior is unchanged.
- `async close()` to release the owned HTTPX client.

REST and GraphQL subclasses implement:

- Abstract `async _scan()` to perform their protocol-specific checks and yield observations or `Finding` objects.
- Abstract `normalize_result(observation)` to map protocol-specific observations to the shared Finding model. This mapping must not block the event loop.

## Outgoing request checks

Before network activity, the shared request helper checks, in order:

1. The request origin matches the target and effective scope, including scheme, hostname, and effective port.
2. The path stays at or below the target URL path prefix using path-segment boundaries.
3. The path matches an allowed scope pattern.
4. No excluded pattern matches; exclusions take precedence.
5. The HTTP method is allowed.
6. The helper enters the shared assessment limiter's request-permit context and sends through BaseScanner's private client.

Encoded paths, traversal segments, ambiguous separators, and control characters are rejected before sending. Automatic redirects are disabled, and redirect responses are not followed automatically. Retries are not performed by this interface stage; each future retry must make a fresh request through the shared helper and limiter.

The helper builds one HTTPX request from the checked URL and supported arguments, validates the constructed URL again, and sends it with no HTTPX authentication handler, hooks, or caller-selected transport. Each call therefore sends one HTTP attempt and consumes one limiter permit. Authentication headers and cookies, plus routing or message-framing headers (including `Host`, `:authority`, `X-Host`, `X-HTTP-Host-Override`, forwarded/original/rewrite headers, method-override headers, and proxy authorization), are rejected case-insensitively. This implementation does not yet support authenticated requests; a future credential integration must inject credentials without adding requests or changing the validated destination.

## Result handling

`scan()` consumes `_scan()` incrementally. It passes observations to the scanner's `normalize_result()` and accepts already constructed Finding instances. It rejects results that are not Finding objects. It revalidates Finding data before yielding so validation-bypassing construction or invalid nested mutable values do not pass through unchecked. Pydantic validation errors become `FindingValidationError` with the original validation error chained as the cause.

Finding is frozen but shallowly immutable. Scanners and consumers treat constructed Findings as read-only, create new Findings for updates, and copy nested mutable values before passing them to code that may modify them.

## Lifecycle and failures

If connection setup fails after partially creating a client, context entry attempts cleanup and preserves the original error. Context exit attempts cleanup after normal completion, scan failure, or cancellation. Cleanup failures must not replace an already propagating exception or cancellation. Cancellation is not converted into an ordinary scanner error.

Scope violations occur before acquiring a request permit. HTTPX transport failures are exposed as chained `ScannerTransportError` exceptions. Request-budget failures propagate as their own policy error; retry execution is outside this interface stage.

At class creation, ordinary subclasses are rejected if they override `scan()`, `request()`, lifecycle methods, or the shared scope-validation helpers. `_scan()` and `normalize_result()` remain the protocol extension points. This is a guard against accidental overrides, not a security sandbox: deliberately hostile Python code can monkeypatch classes, access underscore-prefixed attributes, or perform network activity outside BaseScanner. Scanner implementations must be trusted and reviewed to use only the shared request helper.

## Deployment boundary

The current in-process limiter coordinates tasks in one process and one asyncio event loop. The orchestrator owns the shared assessment limiter. Multi-process and distributed request coordination are outside the initial implementation scope.
