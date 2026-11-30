# Architecture

This describes ControlRoom as built (M9, release). The target design is in [PLAN.md](../PLAN.md) §1.

## Containers and networks

```
browser ──127.0.0.1:8080──▶ web (nginx-unprivileged) ──/api/*──▶ api (FastAPI) ──▶ db (Postgres 17)
                              networks: app + edge          network: app (internal: true)
migrate (one-shot, DB owner): alembic upgrade head, then provision the runtime role
```

* **`app` is `internal: true`.** `api`, `db` and `migrate` have no route to the internet: ControlRoom sends no outbound traffic at all. CI proves this with TCP probes to public hosts, raw IPs and instance metadata, next to a positive control to `db:5432`.
* **`edge`** exists only so that `web` can publish its port, bound to localhost.
* **`db`** is built from `db/Dockerfile`:
  * `postgres:17.11-alpine` pinned by digest;
  * base packages patched with `apk upgrade`;
  * `gosu` removed, and the container runs as `postgres`.

  Trivy scans it with the api and web images.
* **Evidence storage** (M4) will be a volume mounted into `api` only, so nginx can never serve an evidence file directly.

## Hardening applied to every container

Non-root images, a read-only root filesystem with a `tmpfs` at `/tmp`, `cap_drop: ALL` and `no-new-privileges`. Only `web` publishes a port.

## Request handling

* **Request context.** `RequestContextMiddleware` assigns a request ID, which is validated or replaced. It adds security headers and logs one structured access line per request. Unhandled errors become a generic 500 that carries the request ID.
* **Validation errors** echo field locations and messages, never the submitted input.
* **Redaction.** `app/security/redaction.py` covers logs, and later audit details and exports. It works two ways:
  * by key: anything named like a password, token, secret or credential;
  * by pattern: bearer tokens, JWTs, credentials in URLs, cloud access key IDs, session tokens, signatures and PEM private keys. People paste these into free text, so the patterns stay useful outside a cloud tool.

## Probes

| Route | Purpose |
|---|---|
| `GET /api/healthz` | Liveness. No dependencies. |
| `GET /api/readyz` | Readiness: database reachable. Returns 503 with `{"database":"fail"}` otherwise, with no error details. |

## Configuration

`pydantic-settings` with the `CONTROLROOM_` prefix, validated at startup. An invalid value stops the process with an error that names the variable, never its value. Weak or placeholder secrets are rejected, and production requires secure cookies.

## Database roles (ADR-004)

The owner runs migrations. The API connects as a runtime role with no DDL, which owns nothing and can only read `alembic_version`. This is proven by `test_db_roles.py` and repeated against the live stack in CI. Later milestones extend the role's grants as listed in ADR-004.

## Sessions, workspaces and authorisation (M1, ADR-002)

* **Accounts** are created with the operator CLI (`create-user`, `create-workspace`, `seed-demo`). There is no self-signup.
* **Sessions.** Server-side and hashed, behind an HttpOnly SameSite=Strict cookie scoped to `/api`. They rotate on login and have idle and absolute expiry. Every state-changing request needs the HMAC CSRF token bound to the session and an allowed `Origin`.
* **Workspaces.** `require_workspace(permission)` resolves the workspace from the caller's membership. A non-member gets the same 404 as for a missing workspace; a member without the permission gets 403.
* **Roles** form a ladder (PLAN §1.3):

  | Role | Adds |
  |---|---|
  | viewer | `workspace.read` |
  | contributor | `records.edit` |
  | assessor | `assurance.perform` |
  | owner | `governance.decide`, `members.manage`, `audit.read`, `data.delete` |

  The last owner can't be demoted or removed; the owner rows are locked during the check. Separation of duties (who may approve *what*) is a separate set of domain rules, added in M5–M6.
* **Request models** forbid unknown fields, so no client can set `workspace_id`, `is_demo`, a role claim or (later) a derived field such as effectiveness (`test_mass_assignment.py`).
* **Audit.** Each material action writes an audit row in the same transaction. The table is append-only through triggers plus the runtime role's grants (ADR-004). Owners read it under Settings.

## Destructive actions (ADR-007)

Preview (`POST …/delete-preview`) returns the impact and an HMAC token bound to the user, action, resource, impact hash and a 5-minute expiry. Confirm (`DELETE …` with the token and the typed value) recomputes the impact, so a stale preview is refused with 409. The deletion and its audit row commit together. It covers member removal (M1), evidence deletion (M4) and workspace deletion (M9). A workspace's preview counts every table with a `workspace_id` (found from the schema). Its confirm step locks the workspace row, deletes it in one statement that cascades everywhere, and removes the stored files after the commit. `audit_events` has no foreign keys and is kept.

## The register (M2)

* **Entities.** Assets (kind, classification, criticality 1–5, owner, dependencies), risks (scenario, threat, vulnerability, impact, treatment, status, review date, owner) and controls (statement, objective, type, nature, frequency, status, owner). Each gets a per-workspace reference (`AST-001`, `RSK-001`, `CTL-001`) from an atomic counter (`INSERT … ON CONFLICT … RETURNING`).
* **Same-workspace links, twice over.** Services resolve every ID inside the caller's workspace, so a foreign ID gives 404 with nothing written. Composite foreign keys on `(workspace_id, id)` also make the database refuse a cross-workspace link if a service were ever bypassed (`test_database_refuses_a_cross_workspace_link_even_if_the_service_is_bypassed`).
* **Owners** must be workspace members when set. An owner who later leaves stays recorded and is shown as "no longer a member".
* **Dependencies.** `app/domain/dependencies.py` refuses self-edges, duplicates and cycles. Changes are serialised per workspace with an advisory lock, so two concurrent edges can't form a cycle together.
* **Archive, not delete.** `archived_at` makes archiving reversible and audited. Archived records are hidden by default and can't be newly linked (409).
* **Risk status.** Clients may set `draft`, `open` or `closed`; `accepted` is reserved for an approved risk acceptance (M6).
* **Risk field history.** Changes to owner, treatment, status and review date append a before/after row with the actor to `risk_field_history`. The table is append-only through a trigger plus runtime grants; rows leave only through the cascade when a whole workspace is deleted.
* **Framework catalog (ADR-009).** NIST CSF 2.0 (functions, categories, subcategories) and ISO/IEC 27001:2022 Annex A identifiers with ControlRoom's own paraphrased labels are seeded by migration 0003. The runtime role can only read them. Mappings carry a rationale (10+ characters), and every control detail response includes the fixed disclaimer.
* **Audit.** Every create, update, archive, link, dependency and mapping change is audited. Details hold references and field names, never free-text bodies.

## Risk matrix and ratings (M3, ADR-006)

* **Matrix versions** (`matrix_versions`) are immutable: an append-only trigger plus runtime grants of `SELECT, INSERT` only. A workspace points at its active version. New workspaces, and every workspace that existed before migration 0004, start on the default version 1.
* **Validation** lives in `app/domain/matrix.py`:
  * exactly 5 likelihood and 5 impact levels, each with a label and a description, labels unique per axis;
  * 3–5 uniquely named bands, lowest first;
  * a 5 × 5 grid that only uses those bands;
  * monotonic: a band never decreases as likelihood or impact rises.

  Errors come back as a 422 with a reason a person can act on.
* **Ratings** (`risk_ratings`) are append-only and keep kind (inherent or residual), likelihood, impact, band, rationale (20+ characters, also a CHECK), matrix version, actor and time. The band is computed from the active matrix cell on the server; a client never supplies it. The current rating of a kind is the latest one (`DISTINCT ON`).
* **No multiplied score.** Responses show `Likelihood 4 (Likely) × Impact 3 (Moderate) → High`. A test checks that no schema has a `score` field and that no response carries an L × I product.
* **Re-rate needed.** Each rating says which version it was made on and whether that version is still active.
* **Unsupported reduction.** A pure rule compares the stored inherent and residual bands by rank:
  * a lower residual band with no linked control is *unsupported*;
  * with linked controls, it is *unknown* until M5 supplies control effectiveness (never assumed effective).
* **Audit.** `matrix.version_create`, `matrix.activate` and `risk.rating_add` (levels, band, matrix version; never the rationale).

## Evidence (M4, ADR-003)

* **Metadata** (`evidence`) is all required: title, source, source kind, owner (a member), collected date, review date and confidentiality. The collected date cannot be in the future, and the review date cannot come before it (API and CHECK).
* **Freshness** is derived at read time, never stored. "Today" is the date in `workspaces.timezone` (IANA, default UTC):
  * `expired` after the review date;
  * `due_soon` with 30 days or fewer left;
  * `current` otherwise.
* **Versions** (`evidence_versions`) are immutable: an append-only trigger plus runtime grants. Each is either a stored file (UUID key, sanitised filename, validated type, size, sha256) or metadata-only with a note. The current version is the latest one.
* **The store** (`app/evidence/store.py`) is a directory on the `evidence-data` volume. Only `api` mounts it, so nginx cannot serve it.
* **Uploads** stream the raw body:
  * the size cap is checked as the body arrives;
  * the SHA-256 and the content screening (`app/domain/evidence.py`) run in the same pass;
  * the file is written to a private temporary file and moved to its key only when accepted.

  nginx allows 11 MB, unbuffered, on the upload route only.
* **Downloads** are attachments with `nosniff`, `default-src 'none'; sandbox` and a fixed type. Restricted files need `evidence.restricted_read` (assessor, owner), and every download is audited.
* **Verification** recomputes the hash from storage and appends `match`, `mismatch` or `missing` to `evidence_verifications`. A failed latest result shows "Integrity check failed".
* **Deletion** follows ADR-007, with the evidence reference as the typed value.

## Assessments and derived effectiveness (M5, ADR-005)

* **An assessment** (`assessments`) covers one control and one period, with an assessor and the status `planned → in_progress → concluded`. Its design and operating conclusions are written once, at conclusion, with rationales. `valid_until` is the period end plus `workspaces.assessment_validity_months` (default 12).
* **Test records** (`test_records`) are append-only and can only be added while the assessment is open. `test_evidence` binds each one to immutable evidence versions together with the hash they had when bound. Bound files are re-hashed from storage at binding and at conclusion.
* **Conclusions** are proposals. `domain/effectiveness.py` refuses any the tests do not support (422 with every reason), and `domain/sod.py` refuses the control owner (403, "self-assessment").
* **Effectiveness is never stored.** `services/assessments.control_effectiveness` derives it at read time:
  * the latest concluded assessment that is still valid decides;
  * otherwise the control is `not_tested`, with reason `never_assessed` or `expired`;
  * a failed integrity check on bound evidence also makes it `not_tested`, with reason `integrity_failed`.

  It appears on controls, on the controls linked to a risk, and in the unsupported-reduction rule.
* **The database backstop:** CHECKs and guard triggers repeat the rules that fit there. A concluded assessment, its tests and its bindings never change, and bound evidence cannot be deleted.

## Remediation and risk acceptance (M6)

* **Remediation actions** (`remediation_actions`) link to a risk, a control or both, with an owner and a due date.
  * The status flow is `open → in_progress → ready_for_validation`, or `cancelled` (`domain/remediation.py`).
  * **Closing is validation, never a plain status change.** It needs:
    * an assessor or owner who is not the action owner (`domain/sod.py`; 403, audited);
    * a note;
    * at least one evidence version, which must be unexpired and re-verified against storage.

    The versions are bound with their hash (`remediation_validation_evidence`) and can no longer be deleted.
  * Closed and cancelled actions never change.
  * **Overdue** is derived at read time from the due date, in the workspace's timezone (ADR-001).
* **Risk acceptances** (`risk_acceptances`) are requested with a rationale, an expiry and a nominated approver.
  * **Expiry:** at most `workspaces.acceptance_max_days` (default 365) ahead.
  * **The approver:** an owner who is neither the requester nor the risk owner.
  * **Deciding:** only the nominated approver may decide. The rule is checked again at decision time and refused with 403; the attempt is audited. From M7, the requester or an owner can withdraw an open request.
  * **Approval** binds the risk's current residual rating. The only later change is `approved → revoked`, by an owner.
  * **Derived states** (`domain/acceptance.py`): a newer residual rating makes the acceptance `superseded`, and a passed expiry makes it `expired`. Only `active` means the risk is accepted, so the risk register shows the derived state, never a stored "accepted".
* **The database backstop:**
  * CHECKs: independent validator, closure fields, approver ≠ requester, decider = approver, bound rating on approval.
  * Guard triggers:
    * closing needs evidence and an assessor/owner;
    * the decider is an owner and not the risk owner;
    * the request text and expiry never change;
    * no other transitions;
    * no deletion except with the workspace or the parent.

## Overview and reports (M7)

* **One snapshot, built on demand.** `routers/snapshot.py` builds a read-only picture of a workspace from its records: risks with their ratings, reduction support and acceptance state; controls with their current effectiveness; actions with overdue; evidence with freshness and integrity.
  * The Overview, the executive report and both CSVs are all built from it. Nothing is cached or stored.
  * The list filters behind every Overview tile use the same derivations: `reduction` and `acceptance` on risks, `effectiveness` on controls, `freshness` on evidence, `overdue` on remediation. So a tile's count and its list's total are the same computation (tested).
* **Counting rules:**
  * archived risks and controls are excluded;
  * a control counts as effective only when its current derived effectiveness is `effective`;
  * a risk counts as accepted only when its acceptance is `active`.
* **Exports** (`routers/reports.py`, `domain/rendering.py`):
  * **Executive report:** JSON, or Markdown with every record value escaped by `md_text`.
  * **CSVs:** the risk register and evidence freshness, every cell quoted, and formula-leading cells (`= + - @`, tab, carriage return) prefixed with `'`.
  * **Downloads:** all are attachments with `nosniff`, `default-src 'none'; sandbox` and `no-store`.
  * **Content:** exports hold no evidence content and no filenames.
  * **Audit:** every export writes `report.export` with its kind, format and row count.
  * **Access:** viewers can export.
* **Acceptance withdrawal:** `requested → withdrawn`, by the requester or any owner, audited (migration 0008). A request whose nominated approver left can be taken back, and a new request made.

## Finding import (M8, ADR-008)

* **The contract** is `contracts/finding-exchange/v1/` (schema, README, real fixtures). The API ships a byte-identical schema copy in `app/imports/`.
* **`app/imports/contract.py`** reads an untrusted file in this order:
  * the size (2 MB, also enforced while the body streams);
  * the nesting depth (at most 20, scanned before parsing);
  * the format and its major version;
  * the closed JSON Schema.

  `app/imports/adapters/apishield_v1.py` converts an APIShield `report.json` 1.0, and `app/imports/plan.py` classifies the file against the workspace's findings for that tool.
* **Preview writes nothing.** Import needs the preview's HMAC token and the same file; the token binds the caller, the SHA-256, the counts and the current state.
* **Tables:**
  * `finding_imports`: append-only, holding the hash, size, source identifiers and counts;
  * `external_findings`: unique on (workspace, tool, key), with what the tool last said and the person's links to an asset and a risk;
  * `remediation_actions.external_finding_id`: an action can be linked to a finding.
* **Re-import:** a finding is resolved only when re-tested and passing; a known open finding missing from the new file is not re-tested.
* **Imports never** rate a risk, change effectiveness or close an action.
* **Reports and pages:** the executive report lists imported findings not resolved in source. Risk and asset pages list their linked findings.

## Backend layers (PLAN §1.2)

* `routers/` and `schemas/`: the HTTP surface.
* `services/`: use cases.
* `domain/`: pure rules with no I/O, such as matrix validation, effectiveness derivation, freshness and separation of duties.
* `repositories/`: queries, always filtered by the path workspace.
* `security/`, `evidence/`, `imports/` and `audit/`: cross-cutting concerns.

M0 ships `routers/health.py`, `security/redaction.py`, configuration, logging, middleware and the role provisioning.
