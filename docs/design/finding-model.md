# Finding Model (Approved Design)

The Finding is a shared normalized record for REST and GraphQL scanner results. The approved model is implemented as a frozen Pydantic model. This document describes its contract; it does not define a database schema.

## Proposed fields

| Field | Purpose |
|---|---|
| `id` | Stable unique finding identifier. |
| `assessment_id` | Assessment that produced the finding. |
| `title` | Short, actionable finding name. |
| `description` | Explanation of the weakness and its impact. |
| `vulnerability_type` | Normalized category, such as broken access control or injection. |
| `severity` | Derived from the validated CVSS v3.1 score and cannot be assigned inconsistently: score `0.0` gives `null`/None; `0.1–3.9` Low; `4.0–6.9` Medium; `7.0–8.9` High; `9.0–10.0` Critical. If CVSS information is absent, severity remains `null`; no severity is invented. |
| `cvss_version`, `cvss_score`, `cvss_vector` | CVSS v3.1 base-vector information when a score is provided: version `3.1`, score, and vector. Validate the v3.1 score range and ensure score/vector consistency. CVSS v4.0 and temporal and environmental metrics are outside the initial implementation scope. |
| `protocol` | `rest` or `graphql`. |
| `endpoint` | Relevant URL or endpoint path, with sensitive values redacted. |
| `http_method` | HTTP method when applicable. |
| `graphql_operation_type`, `graphql_operation_name` | GraphQL operation context when applicable. |
| `evidence` | Structured, redacted request/response or observation supporting the finding. |
| `reproduction_notes` | Safe steps to reproduce within the authorized assessment scope. |
| `mitre_attack_mappings` | Zero or more meaningful MITRE ATT&CK mappings per finding, each with at least a technique identifier and name. |
| `remediation` | Practical correction guidance. |
| `references` | Supporting references, such as advisories or standards. |
| `confidence` | Confidence estimate or category, separate from severity. |
| `first_seen_at`, `last_seen_at` | Observation timestamps. |
| `status` | Workflow state such as open, accepted, fixed, or false positive. |
| `scanner_name`, `scanner_version`, `check_id` | Provenance for reproducibility and deduplication. |

## Data handling

Evidence should be minimized and sanitized. Do not store credentials, authorization headers, session tokens, or unnecessary personal data. Redact secrets before persistence and reporting. Preserve enough protocol context to distinguish REST requests from GraphQL operations without requiring protocol-specific fields on every record.

## Immutability

Finding uses a frozen Pydantic model, which prevents reassignment of its fields after construction. This immutability is shallow: nested dictionaries and lists remain mutable. BaseScanner and all future scanner implementations must treat constructed Finding objects as read-only and must never modify an existing Finding. Create a new Finding when updated data is required. Copy mutable nested data before passing it to any component that may modify it.

## Shared model and representations

One shared normalized Finding data model is the authoritative contract for REST and GraphQL results. Either scanner may produce multiple findings; every finding uses the same contract, populating protocol-specific fields when relevant. It includes vulnerability identification, protocol context, description, evidence, confidence, severity, CVSS v3.1 base score/vector/version, zero or more ATT&CK mappings, remediation, timestamps, and assessment/scanner provenance.

Keep the shared/domain data model distinct from framework representations: Pydantic schemas define and validate API request/response shapes, while SQLAlchemy models map records and relationships in PostgreSQL. Both representations must preserve the shared Finding semantics. They must not create separate REST and GraphQL finding contracts.

## Approved decisions

The initial standard is CVSS v3.1 base-vector support. CVSS v4.0 and temporal and environmental metrics are outside the initial implementation scope. ATT&CK is an adversary-behavior knowledge base, so mappings should be used only when accurate and must not replace vulnerability classification.

Severity is calculated from the validated CVSS v3.1 score using the ranges in the field table. Callers may omit severity and let the shared model derive it. If a caller supplies severity, it must match the derived value; contradictory values are rejected. Findings without CVSS score/vector/version have `severity=None`, and the model must not assign a fallback severity. The frozen model prevents field reassignment after construction; nested dictionaries and lists remain mutable as described above.
