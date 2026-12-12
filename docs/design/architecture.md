# VulnGraph Architecture (Proposal)

## Purpose

VulnGraph is a full-stack application for assessing authorized REST and GraphQL APIs. This document describes the proposed component boundaries; it does not imply that these components have been implemented.

## Components

- **React + TypeScript frontend:** Configure an assessment, display its state, and review normalized findings and reports. It communicates with the backend through its API.
- **FastAPI backend:** Exposes the application API, validates inputs, coordinates assessment workflows, and provides findings and reports to the frontend.
- **Scanner layer:** REST and GraphQL engines implement protocol-specific discovery and checks behind a shared `BaseScanner` contract. The engines normalize results into the shared Finding representation.
- **Data layer:** PostgreSQL stores assessments and normalized findings. SQLAlchemy provides database access and Alembic manages schema changes.
- **Reporting:** Converts assessment and finding records into human-readable summaries, including evidence and remediation guidance.
- **Deployment:** Docker packages application components; Docker Compose coordinates local development services, including PostgreSQL. Nginx acts as the reverse proxy, routing incoming web and API traffic to the frontend and FastAPI backend through a controlled ingress point.
- **Vulnerable app:** An intentionally vulnerable target that is self-hosted and controlled by the project team. It must remain isolated and must not be publicly exposed. Scans are restricted to authorized, explicitly scoped targets, and destructive tests are avoided.

## High-level flow

1. An authorized operator configures an in-scope target through the frontend.
2. The backend validates the request and assessment scope, then selects the REST or GraphQL scanner.
3. The selected asynchronous scanner performs bounded requests according to configured throttling and retry behavior.
4. Either scanner emits zero or more instances of the same shared, normalized Finding contract. The backend validates and persists them through the data layer.
5. The frontend and reporting component present severity, evidence, mappings, and remediation.

## Design boundaries

The frontend does not connect directly to the database or target API. Scanner engines do not define separate incompatible finding formats. Assessment scope, request limits, and authorized-use expectations must be explicit. Authentication, authorization, secret handling, auditability, and safe defaults must be considered before operational scanning is implemented.

## Shared contracts

BaseScanner owns `async connect()`, async context management, `async close()`, the public `async scan()` iterator, and the shared `async request(method, url, *, params=None, headers=None, content=None, json=None, max_response_bytes=None)` helper. REST and GraphQL subclasses implement abstract `async _scan()` and `normalize_result(observation)` methods. Every outgoing request passes origin, target path-prefix, effective-scope path/exclusion, and method checks before acquiring the assessment-shared request permit and sending through BaseScanner's HTTPX `AsyncClient`. Request options are explicit; custom authentication flows, hooks, transports, routing-sensitive headers, and redirects are not supported. TLS verification is enabled. Supplying `max_response_bytes` enables streamed response reading with an upper bound on retained body bytes; existing callers without it keep the normal buffered behavior. Ordinary subclasses cannot override guarded public or scope-validation methods at class creation, but scanner code remains trusted Python and must use the shared helper. Synchronous blocking work, if unavoidable, must run outside the event loop using an appropriate worker thread or process facility.

Both engines produce the same normalized Finding fields: vulnerability identity and description; protocol and endpoint/operation context; redacted evidence and confidence; severity; CVSS v3.1 score, vector, and version with consistency validation; zero or more MITRE ATT&CK mappings; remediation; timestamps; and assessment/scanner provenance. The shared/domain data model is distinct from Pydantic API schemas and SQLAlchemy database models. Schemas validate and serialize API data; ORM models map persisted records. All representations preserve the shared contract semantics.

## Proposed component layout

`backend/app/api` contains API routes; `core` contains shared settings and policy; `db`, `models`, and `schemas` contain persistence and data contracts; `scanners/rest` and `scanners/graphql` contain protocol-specific engines; `reporting` handles report presentation. `frontend/src` contains reusable UI, pages, API services, and shared types. `vulnerable_app` is reserved for the isolated, self-hosted test target. Nginx is the deployment reverse proxy. `docs/design` records reviewed system designs.

## Current phase

Phase 1 establishes folders and design documents. It does not implement scanning, database persistence, API endpoints, frontend behavior, or deployment configuration.
