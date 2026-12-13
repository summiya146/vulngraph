# REST-4 JWT Security Analysis (Proposed Design)

**Status:** Design proposal only. No JWT detection or credential support is implemented by this document.

## 1. Purpose and current project state

REST-4 will add a conservative JWT validation check to the existing REST scanner. It is intended first for VulnGraph's own isolated, intentionally vulnerable test application. It must also require explicit authorization and scope for any other target. It will never test real-user tokens, obtain credentials, brute-force signing keys, or try to gain a higher privilege.

The existing architecture already provides several important boundaries:

- `BaseScanner` owns the HTTPX client and the only approved outbound request helper. It validates scope, acquires the assessment-shared request permit, disables redirects, and keeps TLS verification enabled.
- The request helper intentionally rejects Authorization and Cookie headers, HTTPX auth handlers, hooks, caller-selected transports, and arbitrary request options. REST-4 must preserve those rejections for ordinary callers.
- REST checks receive sanitized response observations and metadata. They do not receive a client or network capability.
- `RestScanner` centrally plans approved operations and normalizes check observations into the shared `Finding` model.
- `ScanTarget.authentication_reference` is an opaque reference. It is not a credential and is not currently resolved by the scanner.
- `rest.jwt` is currently a registered, fail-closed placeholder. It must remain so until the credential boundary, test profile, classifier, and tests are implemented and reviewed.
- `vulnerable_app` is reserved by the proposal for an isolated test target, but currently has no application files or JWT test fixture.

This proposal follows the existing REST operation inventory, explicit check selection, bounded request policy, incremental Finding pipeline, and sanitized evidence conventions.

## 2. Proposed checks

The initial JWT check should test only a small set of fixed negative cases against explicitly approved, read-only GET operations. Each test case is opted into by the assessment or operation policy; an empty test-case selection means no JWT probes.

The initial isolated fixture recommendation is **HS256 only**, with a newly generated test key used only by the self-hosted vulnerable application and its synthetic token issuer. Never reuse this key in another environment or against an external target. Fix the synthetic values to `iss="urn:vulngraph:rest4:issuer"` and `aud="urn:vulngraph:rest4:api"`. The unauthenticated fixture response is HTTP 401, `Content-Type: application/json`, and the deterministic body `{"error":"unauthorized","fixture":"vulngraph-jwt"}`. The authenticated fixture response is HTTP 200, `Content-Type: application/json`, and the deterministic body `{"fixture":"vulngraph-jwt-protected","record_id":"rest4-synthetic-001","status":"ok"}`. These are proposed fixture constants, not existing application behavior. Matching uses bounded, transient status/content-type/body data; no body or digest is retained as evidence.

| Test case                | Synthetic token change                                                                                       | What a positive result would suggest                                              |
| ------------------------ | ------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------- |
| Invalid signature        | Keep a synthetic token's allowed algorithm and test claims, but use a deliberately wrong test key/signature. | The endpoint may be accepting a token without validating its signature.           |
| `alg: none`              | Use a synthetic token with an unsigned/empty signature and `alg` set to `none`.                              | The endpoint may not be enforcing its configured algorithm policy.                |
| Expired token            | Sign a synthetic token with an `exp` value safely in the past.                                               | Expiration may not be enforced, when the target policy explicitly requires `exp`. |
| Not-before in the future | Sign a synthetic token with `nbf` safely in the future.                                                      | The target may be accepting a token before its configured validity window.        |
| Wrong issuer             | Sign a token with a synthetic issuer different from the configured expected issuer.                          | Issuer validation may be missing or incorrect.                                    |
| Wrong audience           | Sign a token with a synthetic audience different from the configured expected audience.                      | Audience validation may be missing or incorrect.                                  |

Claim tests must alter one condition at a time and use a valid synthetic signature. Otherwise a rejection could be caused by the invalid signature rather than claim validation. Only test `iss`, `aud`, `exp`, or `nbf` rules that are explicitly declared in the target's test policy. RFC 7519 defines these claims; it does not make every claim mandatory for every application. The algorithm must be explicitly allow-listed and verified rather than accepted from the token itself, as recommended by [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html). See also [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519.html).

Do not include these tests in the initial implementation:

- Algorithm-confusion attacks (for example, treating an asymmetric public key as an HMAC secret).
- Weak-key guessing, dictionary attacks, or token cracking.
- Tests against real access tokens, refresh tokens, user accounts, or production identity providers.
- Claim changes intended to test role escalation, account takeover, or access to another user's data.
- Token replay against state-changing or non-read-only endpoints.

These can create unsafe behavior or ambiguous results and would need a separate approved design, synthetic fixture, and security review.

## 3. Explicit operation and check policy

Extend the operation inventory with a separate JWT policy rather than inferring authorization from an endpoint name or response. Proposed fields are:

- `jwt_test_approved: bool = False`: explicit opt-in for this operation.
- `jwt_auth_required: bool = False`: an operator/test-fixture assertion that the operation is protected and should reject invalid tokens.
- `jwt_test_cases: tuple[JwtTestCase, ...] = ()`: explicitly selected cases from the fixed list above; empty means no test cases.
- `jwt_expected_algorithm`: for the initial fixture, fixed to `HS256`; this is not a general external-target default.
- Expected `issuer` and `audience` use the fixed synthetic fixture values above. Explicit flags determine whether `exp` and `nbf` are required/enforced.
- A synthetic-response confirmation policy, so the test can distinguish the intended protected fixture response from a generic success page.

Construction must reject contradictory settings. In particular, JWT testing requires all of:

1. `jwt_test_approved=True` and `jwt_auth_required=True`.
2. `probe_approved=True`, `read_only=True`, and `method="GET"`.
3. An explicit synthetic-data/test-fixture assertion.
4. At least one supported JWT test case and the policy values needed for that case.
5. A credential-provider profile explicitly marked synthetic and bound to this assessment and target.

The scanner must validate the selected `rest.jwt` check and every JWT policy before the first target request. It must never silently enable every case. JWT tests use the same assessment-wide request budget, rate limiter, and concurrency control as REST-1 through REST-3. A conservative initial per-operation cap should be approved; a proposed starting point is two controls (one unauthenticated and one valid-token control) plus no more than six selected negative-case requests. Every attempt consumes one request-budget unit.

## 4. Credential and token architecture

### 4.1 Separate references from secret material

Pydantic scan models may carry opaque references, but never bearer tokens, passwords, signing keys, or raw credentials. The existing `authentication_reference` can identify a credential-provider record, but it does not itself authorize access to that record.

Add a backend-owned credential boundary, proposed at `backend/app/core/credentials.py`:

- `CredentialProvider` resolves a reference only after checking assessment ownership, target origin, purpose, expiry, and synthetic-test status.
- The provider returns a short-lived, redacted capability/lease; it must not expose secret values in `repr`, logs, errors, model dumps, findings, or API responses.
- JWT test material must be bound to one assessment, one target origin, and a synthetic principal. A reference for another target or assessment is rejected before target network activity.
- A dedicated synthetic token issuer creates only the fixed variants requested by the JWT test-case enum. It must not accept arbitrary claims, algorithms, or user-supplied token text.

For the initial self-hosted fixture, provision a synthetic test principal and a test-only HS256 signing key through the protected provider. The test identity should use a clearly synthetic subject, such as a VulnGraph fixture identifier, and no personal data. The key must be isolated from production, never reused elsewhere, and must not be learned from or derived from a real token. The synthetic issuer and audience are fixed to `urn:vulngraph:rest4:issuer` and `urn:vulngraph:rest4:api`.

### 4.2 Extend BaseScanner without reopening the unsafe paths

REST-4 needs a secure way to put a bearer credential on an outbound request, but must not enable HTTPX `Auth`, arbitrary headers, cookies, hooks, or redirects.

Proposed interface change: add one narrowly typed credential/capability argument to the existing final `BaseScanner.request()` helper. Each capability must be bound to all of the following:

- The assessment ID.
- The exact target origin (scheme, host, and effective port).
- One BaseScanner instance, using a per-instance unforgeable identity value.
- One approved operation ID and its rendered path.
- One HTTP method, initially `GET`.
- A short expiry time measured against a monotonic clock and an atomically consumed, single-use state.

The helper should:

1. Validate the URL, method, scope, and ordinary headers exactly as it does now.
2. Before acquiring a permit, reject an expired, already-used, wrong-assessment, wrong-origin, wrong-scanner, wrong-operation/path, or wrong-method capability. Capability consumption must be atomic so concurrent requests cannot both use it. Bind the operation ID and rendered path to a trusted operation context issued by `RestScanner`; do not trust an operation ID supplied independently by a check or caller. Validate destination and scope first, and reject a capability mismatch before acquiring a request permit.
3. Consume the capability once and resolve or use its bearer material internally; caller-supplied `Authorization` and `Cookie` headers remain rejected.
4. Build one HTTPX request, add the bearer header internally, and revalidate the final URL and method immediately before sending.
5. Acquire exactly one shared request permit and send exactly one request with redirects disabled.
6. Never invoke HTTPX auth flows, retry behavior, hooks, or another client.

Issue a fresh one-use request capability for each target request, including the unauthenticated control, valid-token control, and each test variant. The unauthenticated control's capability carries no bearer material and cannot add authentication; authenticated controls use a separate short-lived bearer capability. A spent capability cannot be retried or reused. `BaseScanner` compares assessment and target values against trusted immutable per-assessment/scanner context, not values copied from the capability itself. The JWT test capability issuer belongs to the scanner/credential boundary and is not passed to `RestCheck.run()`. Ordinary REST checks receive neither the capability, issuer, nor provider, and therefore cannot obtain or reuse one through the check interface. Raw Authorization/Cookie headers, arbitrary HTTPX auth, and all existing BaseScanner restrictions remain in force.

The token value must not be returned to a REST check or placed into `RestObservation`. JWT test tokens should be short-lived and generated just before use. Dispose of the lease and token buffers in `finally` after each attempt. Python and HTTPX may create immutable in-memory copies that cannot be reliably zeroized; the design must state this limitation rather than promise guaranteed memory erasure. The practical safeguards are short lifetime, no persistence, no logging, narrow access, and process isolation where available.

Credential-provider lookups are local secret-management operations, not target HTTP attempts, and must not hold an assessment request permit. Every request to the target—including the unauthenticated control, valid-token control, and every negative case—must use `BaseScanner.request()` and consume one assessment budget unit.

### 4.3 Storage, redaction, and disposal

- Persist only opaque credential references in assessment configuration. Store underlying secrets encrypted in a dedicated secret store or protected deployment secret mechanism, never in scan models, findings, database evidence, or logs.
- Store synthetic signing material separately from any user's credentials and mark it usable only for the isolated vulnerable-app profile.
- Do not cache tokens across assessments or write them to disk, HTTP caches, test snapshots, or test reports.
- Never include raw tokens, token segments, signing keys, authorization headers, `sub`, raw `iss`/`aud` values, response bodies, or token/body digests in findings or diagnostics.
- Use only categorical evidence such as `invalid_signature_accepted`, `expired_token_accepted`, or `wrong_audience_rejected` and the operation ID. If a parameter-like context is needed, include only configured nonsecret labels.
- Ensure transport errors and cleanup errors use generic messages and do not echo request headers or response content.

## 5. Safe request and classification flow

For each opted-in operation:

1. Validate inventory, explicit JWT test cases, target/scope compatibility, and synthetic credential references before network activity.
2. Send one unauthenticated GET through `BaseScanner.request()` first. It must match the explicit denial policy (initially the exact HTTP 401, JSON content type, and deterministic unauthorized body specified above), and must not match the protected synthetic response. A protected response without authentication, unexpected success, or any incomplete, oversized, or ambiguous result makes this control inconclusive. Stop without issuing a token, running negative cases, or producing a Finding.
3. Generate one short-lived valid synthetic HS256 control token and send one authenticated GET through `BaseScanner.request()`. Require the response to match the fixed protected response policy exactly. If it fails, is incomplete, oversized, or ambiguous, stop without running negative cases or producing a Finding.
4. For each explicitly selected test case, issue exactly one synthetic negative token and make exactly one GET using a fresh one-use capability and `BaseScanner.request()`.
5. Read responses with the existing bounded streaming option and a proposed 64 KiB initial body cap. Oversized, encoded, incomplete, or unsupported response bodies are inconclusive.
6. A negative token is not considered accepted merely because it gets a `2xx` status. Require all three controls: the unauthenticated response matches the expected denial and differs from the protected response; the valid-token response matches the fixed protected response; and the negative-token response matches that same protected response according to a bounded, transient comparison. Compare status, normalized supported content type, and exact deterministic body in memory; never store the body or a digest. A negative response that does not match the protected response produces no Finding.
7. Reject server errors, redirects, generic login/error pages, mismatched content types, and incomplete response pairs as inconclusive. No response body is emitted as evidence.
8. Classify each complete case immediately so a completed Finding can be yielded before a later test case fails or is cancelled. A partially completed case produces no Finding.

This comparison is still evidence of a **potential JWT validation weakness**, not proof that all routes or all tokens are vulnerable. It is valid only for the specific synthetic operation and test profile.

## 6. Check organization and Finding mapping

Keep the existing separation of responsibilities:

- `RestScanner` owns request planning, token-provider use, BaseScanner requests, bounds, and incremental result delivery.
- `JwtSecurityCheck` consumes sanitized test outcomes and performs deterministic classification only. It receives no HTTP client, credential provider, token, or raw response body.
- `normalize_result()` verifies the check was selected; the operation was centrally approved; the case was explicitly enabled; and the observation corresponds to the exact operation/case in the inventory.
- The resulting `Finding` uses `Protocol.REST`, the approved endpoint and `GET` method, a fixed description such as “Potential JWT validation weakness indicated by an accepted invalid synthetic token,” categorical evidence, remediation, and at most medium confidence.
- Do not assign CVSS, severity, or ATT&CK mappings without a separately justified and reviewed basis. The shared model must leave CVSS and severity unset.

Suggested safe evidence fields include:

- `signal_codes`: fixed values such as `invalid_signature_accepted`.
- `test_case`: one enum value, never token contents.
- `control_outcome`: `accepted`, `rejected`, or `inconclusive`.
- `negative_outcome`: `accepted`, `rejected`, or `inconclusive`.
- `matched_control_response`: a boolean/category only; no digest.
- `response_status_class`: optional category such as `success` or `client_error`, not raw headers/body.

The classifier must not treat missing claims as vulnerabilities unless the target policy explicitly requires them. It must not infer the configured algorithm, issuer, audience, or claim policy from an untrusted token alone.

## 7. Error handling and operational limits

- Cancellation propagates unchanged. Any credential lease, token buffer, and partially received response is disposed/closed in `finally`.
- Scope violations, invalid credential references, wrong-target credentials, and unsupported authentication mechanisms fail before acquiring a request permit.
- Request-budget exhaustion stops the current case immediately. No result is emitted for an incomplete case; already yielded Findings remain available to the assessment orchestrator.
- No automatic retries are added. A retry, if approved in a later design, must be safe, must get a new request permit, and is not part of REST-4.
- The existing provisional assessment defaults remain shared: 30 requests/minute, 2 concurrent requests, 300 total attempts. The proposed six-negative-case per-operation cap is an additional provisional bound and requires approval.
- The existing limiter coordinates one process and one asyncio event loop only. Credential storage/lookup and JWT execution do not change that limitation.

## 8. Test strategy

Use only HTTPX `MockTransport` and synthetic in-memory credentials. No tests contact external systems.

### Credential and BaseScanner boundary

- Direct `Authorization` and Cookie headers remain rejected; custom HTTPX auth handlers remain unsupported.
- Only the new typed bearer capability can authorize a request, and it cannot change URL, method, headers other than the internally generated Authorization value, or redirect behavior.
- Scope rejection happens before credential resolution or permit acquisition.
- The unauthenticated control must match the deterministic denial response and differ from the protected response. A protected response, generic success, server error, malformed metadata, oversized body, or incomplete body stops the flow before token issuance or negative requests and yields no Finding.
- The valid synthetic HS256 token must receive the deterministic protected JSON response. An invalid token receiving that exact response is the only positive outcome; denials and all other responses produce no Finding.
- Each actual control/negative request consumes exactly one shared limiter permit; rejected configuration consumes none.
- TLS verification remains enabled, automatic redirects remain disabled, and one BaseScanner-owned client is used.
- Verify token/credential values are absent from reprs, errors, logs, observations, Findings, and serialized models.
- Verify leases are disposed on success, transport failure, request-budget failure, and cancellation.

### JWT classifier and synthetic cases

- Valid synthetic control token succeeds and each invalid case is rejected: invalid signature, `alg:none`, expired token, future `nbf`, wrong issuer, and wrong audience.
- A vulnerable MockTransport accepts each negative token and returns the same synthetic protected response as the valid control; the expected categorical Finding is produced.
- The unauthenticated control receives an explicit denial and never the protected fixture response before the valid-token control succeeds.
- If the unauthenticated control receives the protected response, a generic success, a server error, or an incomplete/ambiguous response, no negative token is issued and no JWT Finding is produced.
- The valid synthetic HS256 token receives the exact deterministic protected JSON response; each invalid token either receives a denial/different response (no Finding) or the exact protected response (the corresponding potential-validation Finding).
- Expired, reused, wrong-assessment, wrong-origin, wrong-scanner-instance, wrong-operation/path, and wrong-method capabilities are rejected before permit acquisition or MockTransport invocation.
- Concurrent attempts to consume one capability result in at most one successful consumption and at most one outgoing request.
- A used capability cannot authorize a second request, and ordinary REST checks cannot receive the capability issuer or a bearer capability.
- A `2xx` response with a different body signature, generic login page, or mismatched content type is inconclusive and produces no Finding.
- Missing control token, malformed/incomplete/oversized body, unsupported encoding, server error, redirect response, and conflicting response metadata produce no Finding.
- Missing `exp`, `iss`, or `aud` does not create a Finding unless its explicit policy says the claim is required.
- Invalid policy, unapproved operation, nonsynthetic credential profile, wrong target/assessment reference, empty case selection, and unknown case fail before target requests.
- Cancellation or budget exhaustion in a case produces no Finding for that case; completed earlier cases can already have yielded Findings.
- Findings use only categorical evidence, medium-or-lower confidence, and no CVSS/severity.
- JWT registry integration succeeds while JWT and BOLA placeholders remain fail-closed until their own work is approved.

## 9. Proposed files and dependencies

Likely implementation files (subject to approval):

- Create `backend/app/core/credentials.py` for provider/lease interfaces and target/assessment binding.
- Modify `backend/app/scanners/base.py` for the typed, BaseScanner-owned bearer capability path while preserving raw header/auth-handler rejection.
- Extend `backend/app/scanners/rest/models.py` or add `backend/app/scanners/rest/jwt/models.py` for explicit JWT policies and sanitized observations.
- Create `backend/app/scanners/rest/checks/jwt.py` for pure classification.
- Modify `backend/app/scanners/rest/checks/__init__.py` and `backend/app/scanners/rest/scanner.py` to integrate the fixed request plan and registry.
- Add tests for credentials, BaseScanner auth, JWT classification, scanner integration, cancellation, limits, and evidence redaction.
- Add a self-hosted `vulnerable_app` JWT fixture before enabling end-to-end JWT testing. The directory is currently empty.

Current direct backend dependencies are HTTPX and Pydantic. No JWT or secret-provider library is currently declared. Use a maintained JWT library for standards-compliant token construction/claim handling rather than writing a general-purpose JWT parser. A test-only HMAC fixture can avoid asymmetric-key support initially; if an additional library such as PyJWT is selected, declare it as a direct backend dependency and review its supported algorithms before installation. Do not add cryptographic algorithms or a secret-management backend without explicit approval.

## 10. Implementation stages

1. **REST-4A - Credential boundary design and contracts:** approve credential-provider ownership, atomic one-use capability binding to assessment/origin/scanner/operation/method, trusted-context validation, reference binding, and the fixed synthetic profile. Keep JWT unimplemented.
2. **REST-4B — BaseScanner credential path:** implement the narrow BaseScanner-owned bearer request mechanism and lifecycle/redaction tests. Raw Authorization/Cookie headers and arbitrary HTTPX auth remain prohibited.
3. **REST-4C - JWT policy and token fixture:** add validated inventory policy, fixed test-case enum, provider-backed HS256 synthetic token issuer, fixed issuer/audience, exact unauthenticated-denial response, and deterministic protected JSON response. Test only with MockTransport and local test fixtures.
4. **REST-4D - Bounded request execution:** implement the unauthenticated denial control, valid-token protected-response control, then explicitly selected negative cases through BaseScanner.request(), with atomic capability binding, scope, body, request-budget, cancellation, and incremental-yield tests.
5. **REST-4E — Classification and Finding integration:** implement the no-network classifier, provenance checks, sanitized evidence, Finding mapping, and false-positive regression tests.
6. **REST-4F - Independent security review:** verify authentication cannot change routing, capabilities cannot be reused or replayed across contexts, secrets do not leak, unauthenticated and valid-token controls gate all negative tests, no tests run without synthetic authorization, and JWT is enabled in the registry only after all preceding stages pass review.

Across REST-4A through REST-4D, capability checks must be bound to trusted scanner and assessment context and consume each capability atomically before the request permit is acquired. REST-4D must run the unauthenticated denial control first, then the valid-token protected-response control, then only explicitly selected negative cases. A failed or inconclusive earlier control ends the flow without later requests or Findings.

## 11. Open decisions and risks

1. Which secret-provider/deployment mechanism will store and authorize opaque references? No credential vault is implemented yet.
2. Should the provider return a synthetic token profile or should the orchestrator pass an opaque profile reference that the provider resolves? The scanner must never receive a raw signing key.
3. Is the proposed limit of six negative cases per operation approved, in addition to the two controls and existing assessment budget? It is a proposed engineering bound, not a project requirement.
4. Is adding a maintained JWT library approved? No JWT library is currently a direct dependency.
5. How will the project distinguish the isolated self-hosted fixture from other targets at runtime so synthetic signing capabilities cannot be issued for an external host?
6. Should explicitly authorized non-fixture targets be unsupported in the first JWT implementation unless they provide their own synthetic test profile? The safe initial recommendation is yes.
7. Python cannot guarantee erasure of immutable token strings or every HTTPX/header copy. The design can minimize lifetime and exposure, but process isolation and secret-store controls remain important.

No implementation should begin until the credential integration, fixture deployment and authorization boundary, enabled cases, request cap, and JWT library choice have been approved.
