# VulnGraph STRIDE Threat Model (Initial)

## Scope and assumptions

This initial model covers the planned frontend, FastAPI backend, scanner engines, PostgreSQL data store, reporting, Nginx reverse proxy, and intentionally vulnerable test target. The vulnerable application is self-hosted and controlled by the project team, isolated from public exposure, and used only for authorized, explicitly scoped testing. Destructive tests are avoided. Scanning can affect target availability or expose sensitive data if poorly controlled. The model must be revisited as deployment and authentication details are decided.

## Trust boundaries and key assets

Trust boundaries exist between the browser and backend, backend and database, backend and scanner, scanner and target API, and host/deployment environment and the vulnerable test target. Assets include credentials and tokens, target scope, scan configuration, evidence, findings, assessment history, and database integrity and availability.

## STRIDE analysis

| Threat category | Example risks | Initial mitigations to design for |
|---|---|---|
| **Spoofing** | An attacker impersonates an operator, frontend client, or target service; forged identity reaches scan or report actions. | Authenticate users; authorize each assessment action; use TLS; validate service identity; avoid trusting client-supplied identity fields. |
| **Tampering** | Scope, scan options, evidence, findings, or stored records are altered in transit or at rest; malicious input manipulates scanner behavior. | Validate inputs server-side; enforce immutable assessment scope during execution; use parameterized database access and access controls; protect transport and secrets; audit important changes. |
| **Repudiation** | A user denies starting a scan or changing scope; scan actions and result changes cannot be attributed. | Record actor, timestamps, assessment parameters, scanner/check versions, and lifecycle events in protected audit records; restrict audit modification. |
| **Information Disclosure** | Tokens, credentials, private target data, or sensitive response evidence leak through logs, database records, reports, or API errors. | Redact secrets and minimize evidence; apply least-privilege access; encrypt transport and sensitive storage as appropriate; avoid sensitive logs; control report access. |
| **Denial of Service** | Excessive concurrency, retries, or scan volume harms VulnGraph or the target; a vulnerable test target is exposed and abused. | Require explicit scope; set request, concurrency, timeout, and retry budgets; provide cancellation; rate-limit API actions; isolate and restrict the vulnerable app. |
| **Elevation of Privilege** | A user accesses another user's assessments, obtains backend/database privileges, or scanner input triggers unintended host/network access. | Enforce server-side authorization and tenant boundaries; use least-privilege service accounts; restrict scanner network egress and filesystem access; validate targets against scope and block unsafe destinations. |

## Follow-up questions for design review

- What authentication and user/tenant model is required?
- Will the scanner run in-process or in an isolated worker/container?
- What target allowlist and private-network policies apply?
- How long are evidence and audit records retained, and who can access them?
- Which scan budgets and cancellation guarantees are required?
