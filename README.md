# VulnGraph

VulnGraph is a planned full-stack security scanner for analyzing authorized REST and GraphQL attack surfaces. It is intended to help security learners and application owners identify, understand, and prioritize API security weaknesses.

## Objectives

- Provide a web interface for configuring and reviewing security assessments.
- Analyze REST and GraphQL APIs through separate scanner engines with a shared finding format.
- Store assessment data and findings for review and reporting.
- Present useful evidence, severity, and remediation guidance.
- Support safe, controlled testing of systems the operator is authorized to assess.

## Planned technology stack

- **Backend:** Python and FastAPI
- **Frontend:** React and TypeScript
- **Database:** PostgreSQL, accessed with SQLAlchemy and managed with Alembic migrations
- **Scanning:** REST and GraphQL engines behind a shared `BaseScanner` interface
- **Deployment:** Docker and Docker Compose, with Nginx as the reverse proxy routing incoming web/API traffic to the frontend and FastAPI backend.

The scanner interface, finding model, and threat model are being documented before implementation. This repository currently contains project planning materials and scaffolding; scanning and exploitation functionality has not been implemented.

## Authorized testing only

Use VulnGraph only against systems you own or have explicit permission to test. Do not scan public, third-party, or production systems without written authorization and a clearly agreed scope. Operators are responsible for setting safe limits and complying with applicable laws and policies.

The intentionally vulnerable test application is self-hosted and controlled by the project team. It must remain isolated and must not be publicly exposed. Scans are restricted to authorized targets, and destructive tests are avoided.

## Project design

See [`docs/design/`](docs/design/) for the initial architecture, finding model proposal, scanner interface proposal, and STRIDE threat model.
