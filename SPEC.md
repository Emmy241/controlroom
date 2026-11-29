# ControlRoom — Cyber Risk & Control Assurance Workspace

## Product objective
A lightweight risk and control assurance application connecting business assets, risks, controls, assessments, evidence and remediation. A control is not effective merely because a policy document exists.

## Target users
Security engineers, application/cloud engineers and technology/cyber risk practitioners.

## Technology baseline
FastAPI, Python, PostgreSQL, React, TypeScript, Docker Compose, pytest, GitHub Actions; optional Celery/Redis only if scheduled tasks justify it.

## Functional scope
- Asset and business service inventory with owner, classification, criticality and dependencies.
- Risk register with scenario, threat, vulnerability, impact, likelihood, inherent/residual rating, treatment, owner and review date.
- Configurable 5x5 risk matrix with rationale and rating history.
- Control library with internal control statements and mappings to ISO 27001:2022/NIST CSF 2.0 references.
- Assessment workflow distinguishing design effectiveness from operating effectiveness.
- Evidence metadata with source, owner, collected date, expiry/review date and confidentiality label.
- Test records with procedure, population/sample, expected/observed result, exceptions and conclusion.
- Remediation owners, due dates, validation evidence and risk acceptance approval/expiry.
- Executive report, risk register and evidence freshness exports.

## Architecture
React UI -> FastAPI modular monolith -> domain services (assets, risks, controls, assessments, evidence, remediation, reporting) -> PostgreSQL. Evidence files use a private local storage abstraction; never expose public file URLs. Record audit events for material changes.

## Threat model
Assets: risk registers, evidence, assessments and accounts. Threats: unauthorised access, evidence tampering, stale evidence, false assurance, unapproved risk acceptance, unsafe uploads and audit alteration. Controls: workspace authorization, evidence validation, checksum metadata, version history, approval workflow, explicit test states, audit and file restrictions.

## UI/UX specification
Navigation: Overview, Risks, Assets, Controls, Assessments, Evidence, Remediation, Reports, Settings. Overview shows top risks, overdue actions, controls tested and stale evidence. Risk detail shows scenario, inherent/residual rating, controls, actions, history and approvals. Assessment detail shows procedure, sample, result, exceptions and conclusion. Evidence view shows source, owner, date and freshness.

## Acceptance criteria
- [ ] Assets, risks and controls can be created and linked.
- [ ] Risk scoring is configurable and shows rationale; numeric score is not represented as objective probability.
- [ ] Inherent and residual risk are separate and changes retain history/actor.
- [ ] Framework mapping is indicative and never claims certification.
- [ ] Design and operating effectiveness are separate.
- [ ] Not-tested controls cannot be represented as effective.
- [ ] Evidence includes source, owner, date, review date and confidentiality label.
- [ ] Uploads enforce size/type restrictions and safe storage.
- [ ] Checksum verification is available and documented as integrity support, not proof of authenticity.
- [ ] Risk acceptance requires approver, rationale and expiry/review date.
- [ ] Remediation has owner, due date and validation evidence.
- [ ] Workspace authorization is tested for sensitive resources.
- [ ] Reports reflect actual records.
- [ ] Audit events record material changes without exposing evidence content.
- [ ] Clean Docker Compose setup works from a clean clone.

## Non-functional requirements
- Docker Compose local deployment, environment-based configuration and database migrations.
- Server-side authorization, deny-by-default, input validation and safe error handling.
- Structured logs and audit events that do not contain secrets or sensitive payloads.
- Unit, integration, negative authorization and security regression tests.
- CI: lint, type-check, tests, secret scanning, SAST, dependency scanning and container scanning.
- Health/readiness checks, `.env.example`, seeded synthetic data and reproducible demo instructions.
- Document assumptions, coverage, limitations and security decisions.

## Explicit exclusions
Do not turn the MVP into a broad commercial platform. Do not claim certification, exhaustive vulnerability detection, customer adoption or production deployment. Do not connect to real third-party targets or cloud accounts without explicit configuration and authorisation.
