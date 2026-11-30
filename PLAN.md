# ControlRoom — Architecture & Implementation Plan

Status: **Plan accepted 2026-11-28 with all §12 recommendations: M8 is in the MVP and first to cut; ControlRoom owns `finding-exchange v1`, and the AgentGuard and CloudScope plans include exporters; the proposed role, evidence and duration defaults stand; the repo is `controlroom`, started from APIShield's foundation. M0–M8 merged; M9 (release hardening) complete locally (2026-11-30). M0 was ported from CloudScope M0 with its read-only guardrails removed and its later hardening (database image, Trivy over all images) carried forward.**
Scope: MVP only, as defined in `SPEC.md`. Roadmap weeks 10–12 (foundation, assurance, release hardening).
Rule: build and test one milestone at a time, on its own branch with one PR per milestone (merged by the user after CI is green). A milestone is done only when its exit tests pass and its report has been written: files changed, behaviour, tests run, results, known gaps, next task.
Reference: APIShield v1.0 (`projects/apishield/`) is the finished sibling. ControlRoom reuses its stack, security patterns, CI and documentation layout unless this plan says otherwise.

---

## 0. Goals and non-goals

### Goals
1. **Connect the assurance chain end to end:** asset → risk → control → assessment (design, then operating) → test record → evidence → remediation, residual risk or risk acceptance. Every link is a real foreign key, not free text.
2. **Make false assurance structurally hard.** Control effectiveness is *derived* from completed test records and current evidence. It is never a field a user can type. Not tested, stale or expired results never show as effective, in the UI or in any report.
3. **Keep risk ratings honest.** The 5×5 matrix is ordinal and configurable. Every rating needs a rationale and goes into append-only history with the actor and the matrix version. No multiplied "score" is presented as a probability.
4. **Make evidence trustworthy enough to rely on.** Private storage, upload restrictions, a SHA-256 taken at upload, immutable versions, tests bound to the exact evidence version, checksum re-verification and freshness tracking.
5. **Control who approves what.** Risk acceptance needs an approver other than the requester, a rationale and an expiry. Remediation closure needs validation evidence and a validator other than the action owner.
6. **Produce reports from records only:** an executive summary, the risk register and evidence freshness, where every number traces back to rows.
7. **Turn sibling-tool findings into risk.** A versioned, documented import contract with fixtures: APIShield's real report format is supported, and AgentGuard and CloudScope plug in through the same neutral format (§5).
8. **Meet the same production-style bar as APIShield:** Compose, migrations, a least-privilege DB role, an authz matrix, CI security scanners, a threat model, ADRs, an operator guide, limitations and a case study.

### Non-goals (MVP)
* No GRC platform features: no policy authoring, vendor questionnaires, workflow designer, custom fields, notifications/e-mail, SSO or multi-org tenancy.
* No compliance or certification claims. Framework mappings are labelled *indicative* everywhere (§1.6).
* No scheduler or background jobs (ADR-001). Freshness, overdue and expiry are computed at read time.
* No antivirus scanning, file preview, OCR or document parsing of evidence. Files are stored and served as opaque bytes.
* No quantitative risk (FAIR, Monte Carlo, currency loss estimates).
* No live connection to AgentGuard, CloudScope or APIShield. Integration is file import only (§5).
* No public sign-up and no hosted deployment.

---

## 1. Architecture

### 1.1 Containers (Docker Compose)

```
 browser (localhost only)
   │  cookie session + CSRF (HMAC) + Origin allowlist
   ▼
┌──────────────┐  /api/*  ┌────────────────────────────────────────┐      ┌──────────────┐
│ web          │ ───────▶ │ api  (FastAPI modular monolith)         │ ───▶ │ db           │
│ nginx-       │          │  routers → services → domain → repos    │      │ PostgreSQL 17│
│ unprivileged │          │  security/  audit/  evidence store      │      │ (runtime role│
│ (Vite build) │          └──────────────┬─────────────────────────┘      │  = least priv)│
└──────────────┘                         │ EvidenceStore (local FS)        └──────────────┘
   no evidence volume                    ▼                                       ▲
   mounted here            ┌───────────────────────────────┐         ┌──────────┴─────┐
                           │ volume: evidence-data          │         │ migrate (owner)│
                           │ /data/evidence (api only, rw)  │         │ one-shot       │
                           └───────────────────────────────┘         └────────────────┘

 Offline inputs (file upload through the API, untrusted):
   APIShield report.json v1.0 ─┐
   finding-exchange v1 JSON ───┴─▶ import adapter ─▶ dry-run preview ─▶ confirm ─▶ external_findings
   (AgentGuard / CloudScope / fixtures)
```

* Services: `db`, `migrate` (DB owner, one-shot: `alembic upgrade head` + `provision-app-role`), `api` (runtime role), `web`. There is no target lab: ControlRoom sends no outbound traffic at all, and the `api` container sits on an `internal: true` network with no egress (a CI check proves it).
* `evidence-data` is mounted **only** into `api`. nginx can't serve evidence files directly, because it has no access to them. Downloads go through an authorised, audited API route.
* All containers run non-root, with a read-only root FS, `cap_drop: ALL` and `no-new-privileges`, as in APIShield. Only `web` publishes a port, bound to `127.0.0.1:8080`.

### 1.2 Backend layers (`api/app/`)

| Layer | Responsibility |
|---|---|
| `routers/` + `schemas/` | HTTP surface. Pydantic v2 `StrictModel` (`extra="forbid"`, NUL rejected in every string). No business logic. |
| `services/` | Use cases: create/link entities, rate a risk, conclude an assessment, upload/verify evidence, request/decide acceptance, close remediation, import findings, build reports. |
| `domain/` | Pure functions with no I/O: matrix validation and band lookup, **effectiveness derivation**, freshness/overdue/expiry state, separation-of-duties rules, deletion-plan digests, import normalisation, CSV/Markdown escaping. This is the most heavily unit-tested layer. |
| `repositories/` | SQLAlchemy 2 queries. **Every** query for a workspace-owned row takes the `workspace_id` resolved from membership, never one supplied by the client. |
| `security/` | Sessions, CSRF, Argon2id, Origin allowlist, `require_workspace_role`, rate limiter, redaction, confirmation tokens. |
| `evidence/` | `EvidenceStore` protocol + `LocalFsEvidenceStore`: streamed write with hash and size cap, magic-byte type check, opaque keys, read for download. |
| `imports/` | Contract schemas (v1), the APIShield report v1.0 adapter, and fingerprint matching. |
| `audit/` | `audit.record()` in the same transaction as the change. Append-only table. |

Package domains (routers/services split the same way): `accounts`, `workspaces`, `assets`, `risks`, `matrix`, `controls`, `frameworks`, `assessments`, `evidence`, `remediation`, `acceptances`, `imports`, `reports`, `audit`.

### 1.3 Workspaces, roles and separation of duties

The spec says "workspace", so the tenancy unit is a **workspace** (APIShield's "project"). Non-members get **404** for every workspace-scoped route, identical to a missing ID. Members with too low a role get **403**.

| Role | Can |
|---|---|
| `viewer` | Read everything in the workspace **except** `restricted` evidence files (metadata only). Export reports. |
| `contributor` | + Create/edit assets, risks, controls, mappings and remediation actions; upload evidence; rate risks; request risk acceptance; import findings. |
| `assessor` | + Create assessments, record test records, conclude design/operating effectiveness, validate remediation, download `restricted` evidence. |
| `owner` | + Members, workspace settings, matrix versions, risk acceptance decisions, destructive actions. |

The SoD rules live in `domain/sod.py`, are enforced server-side and are tested each way:
* **Risk acceptance:** the approver must be an `owner`, must not be the requester and must not be the risk owner. With one owner, nobody can approve. That is intentional, and the demo seed has two owners.
* **Remediation closure:** the validator must be an `assessor`/`owner` other than the action owner.
* **Assessment conclusion:** the conclusion can't be recorded by the control owner. *Recommended rule:* block it, with the reason "self-assessment". (Open question Q4 offers a softer label-only variant.)

### 1.4 Key security decisions

| Threat (SPEC) | Control |
|---|---|
| Unauthorised access / cross-workspace IDOR | `require_workspace_role(workspace_id, role)` on every scoped route; repositories filter on the path workspace; a foreign ID under your own workspace → same 404; request models forbid unknown fields (no `workspace_id`, `owner_role`, `effectiveness` or `status` mass assignment). |
| False assurance | Effectiveness is derived (ADR-005); DB check constraints back the domain rules (operating `effective` ⇒ design `effective`; `effective` ⇒ `concluded_at` and ≥1 completed test); expired assessments report as `not_tested (expired)`; reports count only *current effective*; banned-word test for "compliant/certified/guaranteed". |
| Evidence tampering | Immutable `evidence_versions` (append-only triggers on hash columns; a new file always creates a new version); test records bind to `evidence_version_id` + `sha256`; re-verify recomputes the hash from storage and records the result; mismatch → `integrity_failed` badge, and any assessment that relied on it is flagged. Documented as **integrity support, not proof of authenticity** (ADR-003). |
| Stale evidence | `collected_at` + `review_by` required; freshness = `current / due_soon (≤30 days) / expired` computed at read time; a conclusion of `effective` is refused if any bound evidence had expired at `performed_at`. |
| Unsafe uploads | 10 MB cap enforced while streaming (and nginx `client_max_body_size 11m`); allowlist by **magic bytes and** extension: PDF, PNG, JPEG, plain text, CSV, JSON; SVG/HTML/Office macro formats/archives rejected; storage key = random UUID (the client filename is never used in a path); original filename sanitised and stored as metadata only; downloads are `Content-Disposition: attachment`, `nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, with a fixed `Content-Type` from the stored, validated type. |
| Unapproved risk acceptance | State machine `requested → approved | rejected`; `approved → expired | revoked | superseded`; approval binds to the residual rating ID at decision time, so a later residual re-rating marks it `superseded`; expiry required and ≤ workspace max (default 365 days); SoD (§1.3). |
| Audit alteration | Append-only `audit_events` and `risk_ratings` (triggers reject UPDATE/DELETE/TRUNCATE); the API runs as a least-privilege role that owns nothing (ADR-004, adopted **from M1**, not retrofitted). |
| Sensitive data in audit/logs | Audit `details` hold IDs, field names, ratings, sha256, size and labels, **never** evidence content, filenames of restricted evidence or free-text rationale bodies; central redactor on logs; canary-content test (a unique string inside an uploaded file must never appear in logs, audit or exports). |
| Destructive actions | Dry-run + confirmation token + audit (ADR-007, §1.8). Archive (reversible) is the default for assets, risks and controls. Hard delete exists only for evidence versions not bound to any test record, and for workspaces. |
| Malicious import files | 2 MB cap, JSON only, depth/size limits, strict JSON Schema + `StrictModel` validation, NUL rejected, no URL in the file is ever fetched or rendered as a link, all text escaped on render, dry-run preview before commit. |
| Report/CSV injection | CSV cells starting with `= + - @ \t \r` are prefixed with `'`; Markdown escaped as in APIShield (`md_text`, adaptive fences); downloads are attachments with a `default-src 'none'` CSP. |
| Session attacks | As in APIShield ADR-002: opaque 256-bit token, only its SHA-256 stored, `HttpOnly; SameSite=Strict; Path=/api`, CSRF = HMAC(secret, session) on unsafe methods, Origin allowlist, rotation on login, idle 30 min / absolute 8 h, Argon2id, login rate limit (5/min per IP+email, 30/min per IP), identical 401s with a dummy verify. |

### 1.5 Risk matrix and ratings (ADR-006)

* A **matrix version** belongs to a workspace and is immutable once created. It holds:
  * 5 likelihood levels and 5 impact levels, each with a label and a description of what the level means, e.g. "4: Likely: expected to occur within a year in this environment";
  * a 5×5 cell→band mapping, with bands `Low / Medium / High / Critical` (an ordered, configurable list of 3–5 bands);
  * a monotonicity check: a band never decreases as likelihood or impact rises. A matrix that breaks it is rejected.
* Changing the matrix creates version *n+1* and makes it active. Existing ratings keep their version, and the UI shows "rated on matrix v1" until the risk is re-rated. A risk-register report offers "re-rate needed" filtering.
* A **rating** is `(kind: inherent|residual, likelihood, impact, band, rationale (required, ≥20 chars), matrix_version_id, actor, created_at)`. It's append-only, and the risk points to its current inherent and residual rating.
* **No multiplied score.** The UI and reports show `Likelihood 4 (Likely) × Impact 3 (Moderate) → High` and sort by band rank, then impact, then likelihood. A visible note says: "Ratings are ordinal judgements on a configured scale, not probabilities." A test asserts that no API response or report contains a `score` computed as L×I.
* **Residual rating support:** if the residual band is lower than the inherent band while any linked control isn't currently effective (design and operating), the risk shows an **"Unsupported reduction"** warning, and the executive report lists it. The rating is allowed because it's a judgement, but it can't quietly claim support.

### 1.6 Controls and framework references

* A control has a reference (`CTL-001`, sequential per workspace), title, **internal control statement**, objective, type (preventive/detective/corrective), nature (manual/automated/hybrid), frequency, owner and status (`active`/`retired`).
* `framework_refs` is a seeded, read-only global catalog:
  * **NIST CSF 2.0:** function/category/subcategory IDs with their short names. These are US government works, so including them is fine.
  * **ISO/IEC 27001:2022 Annex A:** reference IDs (A.5.1 to A.8.34) with **our own short paraphrased labels, never ISO text** (ADR-009).
* A mapping is `(control, framework_ref, rationale)`. Every place that shows mappings shows the fixed disclaimer: *"Indicative mapping for orientation. Not a certification, audit opinion or statement of compliance."* There is no "% compliant" metric anywhere.

### 1.7 Assessments, tests and derived effectiveness (ADR-005)

* An **assessment** is for one control and one period (`period_start`, `period_end`). It has an assessor, status (`planned → in_progress → concluded`), a design conclusion plus rationale, an operating conclusion plus rationale, `concluded_at/by` and `valid_until` (default period end + 12 months, configurable).
* A **test record** belongs to an assessment and has:
  * `kind` (`design` | `operating`), procedure, and population description and size;
  * sample size, sampling method, expected result and observed result;
  * exception count, exception details and its own result (`pass | pass_with_exceptions | fail | not_performed`);
  * `performed_by/at` and its bound evidence versions.
* The conclusion values are `not_tested | ineffective | partially_effective | effective`. The rules live in `domain/effectiveness.py` and are mirrored by DB check constraints where they can be expressed:
  1. Design `effective` needs ≥1 `design` test with result `pass`/`pass_with_exceptions` and ≥1 bound evidence version.
  2. Operating `effective` needs design `effective` in the same assessment, ≥1 `operating` test with `sample_size ≥ 1`, a population description, and ≥1 bound evidence version.
  3. `pass_with_exceptions` allows `effective` only with an exception rationale. The UI then shows "Effective, with exceptions".
  4. Any bound evidence that was expired at `performed_at`, or that has failed integrity → `effective` is refused, with the reason given.
  5. A design `ineffective` forces operating `not_tested`, because operating effectiveness can't be tested without a sound design.
* A control's **current effectiveness** = the latest concluded assessment with `valid_until ≥ today`. Otherwise it's `not_tested`, with reason `never_assessed | expired`. It's computed at read time and **never stored as an editable column**. The overview's "controls tested" counts only current concluded assessments, and every count links to the filtered list.

### 1.8 Destructive actions (ADR-007)

```
POST …/{resource}/{id}/delete-plan  → 200 { impact: {counts, blocking_reasons[]}, confirm_token, expires_at }
POST …/{resource}/{id}/delete        { confirm_token, confirm_text }  → 204 + audit event
```
* `confirm_token` = HMAC(secret, action | resource id | impact digest | user id | expiry), valid for 5 minutes. If anything changed since the plan (the digest no longer matches), the delete returns 409 and you have to plan again.
* `confirm_text` must equal the resource reference (e.g. `EVD-007`) or the workspace name.
* The rule set:
  * archive and unarchive are reversible and audited, so they need no token;
  * an evidence version bound to a test record **cannot** be deleted (blocking reason). Supersede it instead;
  * workspace deletion is owner-only, and the dry-run lists every table's counts.
* Audit events outlive deletion: no FKs, as in APIShield.

### 1.9 Data model

All workspace-owned tables carry `workspace_id` (FK, indexed), UUID PKs, and `created_at/updated_at` as `timestamptz` in UTC. Each table has a per-workspace human reference with its own counter: `RSK-`, `AST-`, `CTL-`, `ASM-`, `EVD-`, `REM-`.

| Table | Key columns / constraints |
|---|---|
| `users`, `sessions` | As in APIShield |
| `workspaces` | `name`, `is_demo` (not client-settable), `timezone` (IANA, default UTC), `acceptance_max_days`, `assessment_validity_months` |
| `workspace_members` | `(workspace_id, user_id)` unique; `role` |
| `assets` | `kind` (business_service, application, data_store, infrastructure, third_party), `name`, `description`, `owner_user_id` (must be a member), `classification` (public/internal/confidential/restricted), `criticality` (1–5 labelled), `status` (active/archived) |
| `asset_dependencies` | `(workspace_id, from_asset_id, to_asset_id)` unique; no self-edges; cycles rejected by the service (DFS); both ends in the same workspace (composite FK) |
| `risks` | `ref`, `title`, `scenario`, `threat`, `vulnerability`, `impact_description`, `owner_user_id`, `treatment` (mitigate/accept/transfer/avoid), `status` (draft/open/accepted/closed/archived), `review_date`, `current_inherent_rating_id`, `current_residual_rating_id` |
| `risk_assets`, `risk_controls` | Join tables with composite FKs that force the same workspace; `risk_controls.note` |
| `matrix_versions` | `version` (unique per workspace), `likelihood_levels` JSONB, `impact_levels` JSONB, `bands` JSONB, `cells` JSONB (5×5), `is_active` (partial unique index: one active per workspace); immutable (trigger) |
| `risk_ratings` | `risk_id`, `kind`, `likelihood`, `impact`, `band`, `rationale`, `matrix_version_id`, `actor_user_id`; **append-only** (trigger + runtime grant `SELECT, INSERT`) |
| `risk_field_history` | Append-only before/after values for material non-rating fields (owner, treatment, status, review date) |
| `controls` | `ref`, `title`, `statement`, `objective`, `type`, `nature`, `frequency`, `owner_user_id`, `status` |
| `framework_refs` | Global seeded catalog: `framework` (`NIST-CSF`/`ISO27001`), `framework_version`, `ref_id`, `label`; read-only for the runtime role |
| `control_mappings` | `(control_id, framework_ref_id)` unique, `rationale` |
| `assessments` | `ref`, `control_id`, `period_start/end`, `assessor_user_id`, `status`, `design_conclusion`, `design_rationale`, `operating_conclusion`, `operating_rationale`, `concluded_at/by`, `valid_until`; CHECKs per §1.7 |
| `test_records` | `assessment_id`, `kind`, `procedure`, `population_description`, `population_size`, `sample_size`, `sampling_method`, `expected_result`, `observed_result`, `exceptions_count`, `exceptions_detail`, `exception_rationale`, `result`, `performed_by/at`; immutable after the assessment is concluded (service rule + trigger) |
| `test_evidence` | `(test_record_id, evidence_version_id, sha256_at_binding)` |
| `evidence` | `ref`, `title`, `description`, `source` (free text, e.g. "IAM console export"), `source_kind` (system_export/screenshot/document/attestation/tool_report), `owner_user_id`, `collected_at`, `review_by`, `confidentiality`, `current_version_id`, `status` |
| `evidence_versions` | `evidence_id`, `version_no`, `storage_key` (UUID), `original_filename` (sanitised), `media_type`, `size_bytes`, `sha256`, `uploaded_by/at`; or **metadata-only** (no file, e.g. a physical attestation) with `storage_key NULL`; append-only except tombstoning on an allowed delete |
| `evidence_verifications` | Append-only: `evidence_version_id`, `result` (match/mismatch/missing), `computed_sha256`, `actor`, `at` |
| `control_evidence` | Optional standing links from a control to evidence (for "evidence on file" without a test) |
| `remediation_actions` | `ref`, `title`, `description`, `risk_id?`, `control_id?`, `external_finding_id?` (≥1 required, CHECK), `owner_user_id`, `due_date`, `status` (open/in_progress/ready_for_validation/closed/cancelled), `validated_by/at`, `validation_note`; closure CHECK: `validated_by IS NOT NULL` |
| `remediation_validation_evidence` | `(remediation_id, evidence_version_id)`; ≥1 required to close (service + deferred check) |
| `risk_acceptances` | `risk_id`, `requested_by`, `rationale`, `bound_residual_rating_id`, `expires_at`, `status`, `decided_by/at`, `decision_note`; CHECKs `decided_by <> requested_by`, `expires_at > decided_at` |
| `finding_imports` | `format`, `format_version`, `source_tool`, `tool_version`, `source_run_id`, `file_sha256`, `generated_at`, `imported_by/at`, `counts` JSONB, `is_fixture` |
| `external_findings` | `source_tool`, `source_key` (the tool fingerprint; unique per workspace+tool), `rule_id`, `rule_version`, `title`, `severity`, `confidence`, `status_in_source` (open/resolved/not_retested), `asset_hint`, `asset_id?`, `risk_id?`, `observed`, `inference`, `impact`, `remediation_hint`, `first_import_id`, `last_import_id` |
| `audit_events` | As in APIShield: no FKs, append-only, `actor`, `action`, `resource_type/id`, `workspace_id`, `correlation_id`, `details` JSONB (redacted) |

Material audit actions: membership changes; create, update, archive and delete of every entity; link/unlink; matrix version created/activated; rating added; assessment concluded; test record added; evidence uploaded/versioned/verified/downloaded/deleted; acceptance requested/decided/revoked; remediation status changes and validation; import previewed/committed; report exported; login success/failure.

### 1.10 Frontend (`web/src/`)

* Same shell and components as APIShield: a 240px dark-ink sidebar, top bar with breadcrumb, a **Demo data** badge, `ConfirmDialog`, `States` (loading/empty/no-results/error/forbidden/stale), `StatusBadge` with a text label. Tailwind 4 tokens come from `docs/ui-ux-guide.md`.
* Navigation follows the SPEC: Overview, Risks, Assets, Controls, Assessments, Evidence, Remediation, Reports, Settings. Imports live under Settings → Imports, with findings shown on the Risk/Asset detail pages.
* Key screens:
  * **Risk detail:** scenario, an inherent/residual side-by-side mini-matrix, rationale, history timeline (actor, matrix version), linked controls with *current* effectiveness, actions, acceptances and approvals.
  * **Assessment detail:** procedure, population/sample, expected vs observed, exceptions, conclusion and bound evidence with sha256 and freshness.
  * **Evidence detail:** source, owner, collected/review dates, freshness, confidentiality, versions, verification history and a "Verify checksum" button.
* Observed fact, judgement and recommendation are visually distinct. Timestamps show with the timezone; due/review dates are shown as dates in the workspace timezone.
* A typed client is generated with `openapi-typescript`, using `credentials: include` and the CSRF header. ESLint bans `localStorage`/`sessionStorage` and `dangerouslySetInnerHTML`.

---

## 2. Threat model summary

Full version: `docs/threat-model.md`, created in M0 and updated every milestone. A control is **Implemented** only once a named test proves it.

```
[User browser] --TB1--> [web/nginx] --> [api] --TB2--> [PostgreSQL]
                                          |--TB3--> [evidence volume]
[Uploaded evidence file]      --TB4 (untrusted bytes)----------> [api upload path]
[Imported findings JSON]      --TB5 (untrusted structure/text)--> [api import adapter]
```

| # | Threat (STRIDE) | Control | Milestone | Proving test |
|---|---|---|---|---|
| T1 | Cross-workspace read/write (I/E) | Membership-only role resolution, 404 for non-members, workspace-filtered repos | M1+ | `test_authz_matrix.py` (every route × 7 caller types) |
| T2 | Mass assignment of derived/privileged fields (T/E) | `StrictModel extra=forbid`; no `effectiveness`, `workspace_id`, `status`, `is_demo` or `decided_by` in input models | M1+ | `test_mass_assignment.py` |
| T3 | Session theft, CSRF, fixation, brute force (S) | ADR-002 pattern | M1 | `test_auth.py` |
| T4 | Audit/rating-history alteration (R/T) | Append-only triggers + runtime role (ADR-004) | M1, M3 | `test_db_roles.py`, CI live check |
| T5 | False assurance: untested/expired control reported effective (T/R) | Derived effectiveness, DB CHECKs, expiry, report counting rules | M5, M7 | `test_effectiveness_rules.py`, `test_report_never_counts_untested.py` |
| T6 | Misleading risk score (I/R) | Ordinal bands, no L×I, rationale required, matrix versioning | M3 | `test_matrix.py`, `test_no_multiplied_score.py` |
| T7 | Evidence swap after sign-off (T) | Immutable versions, tests bound to version + sha, re-verify, integrity flag on dependants | M4, M5 | `test_evidence_integrity.py` (on-disk tamper → mismatch → assessment flagged) |
| T8 | Stale evidence relied on (R) | Freshness states, conclusion refused on expired evidence | M4, M5 | `test_expired_evidence_blocks_effective` |
| T9 | Malicious upload: oversize, polyglot, HTML/SVG XSS, path traversal (T/E) | Streamed cap, magic + extension allowlist, UUID keys, attachment + sandbox CSP | M4 | `test_upload_limits.py`, `test_download_headers.py`, path-traversal filenames |
| T10 | Restricted evidence disclosure (I) | Assessor+ for restricted download, downloads audited, nginx has no volume | M4 | matrix rows for download; CI `curl` check |
| T11 | Evidence content leaking into logs/audit/exports (I) | Audit field allowlist, redactor, canary content | M4, M7 | `test_canary_evidence_absent` (DB dump, logs, reports) |
| T12 | Unapproved or self-approved risk acceptance (E/R) | State machine, SoD, expiry, bound to residual rating | M6 | `test_acceptance_sod.py`, `test_acceptance_superseded_on_rerate` |
| T13 | Remediation closed without validation (R) | Validation evidence + independent validator | M6 | `test_remediation_closure.py` |
| T14 | Destructive action without consent (T) | Dry-run, HMAC confirm token, typed confirmation, audit | M1 (framework), M4, M9 | `test_delete_plan.py` (stale token, other user's token, changed impact) |
| T15 | Malicious import file: injection, oversize, link/SSRF bait (T/I) | Limits, strict schema, no fetch, escaped render, preview first | M8 | `test_import_contract.py` |
| T16 | Imported severity misread as risk rating (R) | Severity stored as tool severity only; never sets ratings; risk link is a human action | M8 | `test_import_never_rates_risk` |
| T17 | CSV/Markdown injection in exports (T) | Formula prefixing, `md_text`, attachments | M7 | `test_report_rendering.py` |
| T18 | Certification/compliance overclaim (R) | Disclaimer component, banned-word test across UI strings and report templates | M2, M7 | `test_no_compliance_claims` (api) + Vitest |
| T19 | User enumeration, unsafe errors, config leaks (I) | APIShield M0/M1 patterns | M0, M1 | reused tests |
| T20 | Compromised CI dependency (supply chain) | Pinned SHAs/digests, lockfiles, Dependabot, `contents: read` | M0 | CI review |

---

## 3. ADR candidates

| ADR | Decision (recommended) |
|---|---|
| 001 | **No scheduler or worker.** Freshness, overdue, expiry and acceptance expiry are computed at read time against `now()` in the workspace timezone. Revisit only if notifications become in scope. |
| 002 | **Cookie sessions + HMAC CSRF + Origin allowlist.** Reused from APIShield ADR-002 unchanged. |
| 003 | **Private evidence store.** `EvidenceStore` protocol; local volume with UUID keys, served only through an authorised API route; SHA-256 is integrity support, not authenticity (no signing, no trusted timestamp). An S3-compatible backend is a possible future, not in scope. |
| 004 | **Owner vs runtime DB roles from M1.** Runtime role: `SELECT/INSERT` only on `audit_events`, `risk_ratings`, `risk_field_history` and `evidence_verifications`; `SELECT` only on `framework_refs` and `matrix_versions`, plus `INSERT` on `matrix_versions`. |
| 005 | **Derived control effectiveness.** Computed from assessments and tests; never a writable column; DB CHECKs as a backstop. |
| 006 | **Ordinal, versioned 5×5 matrix with no multiplied score.** |
| 007 | **Dry-run + HMAC confirmation token for destructive actions.** Archive by default. |
| 008 | **Finding exchange format v1** (§5): owned by ControlRoom, JSON Schema in the repo, semver-style `format_version`, adapters for tool-native formats. |
| 009 | **Framework catalog licensing:** NIST CSF 2.0 names included; ISO 27001:2022 IDs plus original paraphrased labels only. |

---

## 4. Seed and demo data

`python -m app.cli seed-demo` creates the following, all labelled **Demo data**. Random passwords are printed once.
* **Two workspaces**, `Northwind Payments (demo)` and `Contoso Health (demo)`. The second exists to demonstrate isolation.
* **Five users** covering every role, including two owners, so SoD can be demonstrated.
* **About 12 assets with dependencies:** a payments business service, API, database, IdP, cloud account and a third-party processor.
* **About 10 risks**, including one with an "unsupported reduction", one with an expired acceptance and one rated on an old matrix version.
* **About 12 controls with mappings**, and **assessments in every state:** never assessed, design effective/operating not tested, effective, effective with exceptions, ineffective and expired.
* **Evidence files** (synthetic PDFs/PNGs/CSVs generated at seed time, not committed binaries) that are current, due soon and expired.
* **Remediation actions** (open, overdue and closed with validation).
* **Imported findings** from the bundled APIShield fixture.

---

## 5. Cross-project integration: Finding Exchange Format v1

**Why:** The README thesis is "translate findings into business risk and control assurance". ControlRoom is the place where APIShield's BOLA finding, AgentGuard's policy-bypass test result or CloudScope's attack path becomes a **risk with an owner, a control gap and a remediation action**. Neither the SPEC nor the roadmap *requires* this, so it is a single, cuttable milestone (M8). It runs on files only, so ControlRoom can be built and tested before AgentGuard and CloudScope exist.

### 5.1 Contract

* Location: `contracts/finding-exchange/v1/` holds `schema.json` (JSON Schema 2020-12), `README.md` (field semantics, versioning and security rules) and `fixtures/`.
* The directory is self-contained, so AgentGuard and CloudScope can copy it and validate their exporters against the same schema and fixtures.

```jsonc
{
  "format": "finding-exchange",
  "format_version": "1.0",                 // minor = additive, optional fields only; major = breaking
  "source": {
    "tool": "apishield" | "agentguard" | "cloudscope" | "<other>",
    "tool_version": "1.0.0",
    "run_id": "…", "generated_at": "2026-11-28T10:00:00Z",
    "scope": { "label": "target-lab /vuln", "details": { … } },   // display only
    "is_demo": true
  },
  "coverage": { "tests_total": 42, "by_outcome": { "finding": 5, "passed": 30, "skipped": 6, "error": 1 } },
  "findings": [{
    "key": "APS-BOLA-001|GET|/orders/{id}",  // stable fingerprint, unique per tool
    "rule_id": "APS-BOLA-001", "rule_version": "1.0",
    "title": "…", "severity": "info|low|medium|high|critical",
    "confidence": "low|medium|high",
    "status": "open|resolved|not_retested",
    "asset_hint": { "type": "api_operation|agent|tool|iam_principal|cloud_resource|other",
                    "identifier": "GET /orders/{id}", "display": "Orders API" },
    "observed": "…", "inference": "…", "impact": "…",
    "remediation": "…", "verification": "…",
    "framework_hints": ["NIST-CSF:PR.AA-05"]   // optional, indicative only
  }],
  "limitations": ["…"]
}
```

### 5.2 Rules

* **Accepted inputs:** `finding-exchange` 1.x, and **APIShield `report.json` with `report_version: "1.0"`**, through `imports/adapters/apishield_v1.py`. That adapter maps `fingerprint` to `key`, `check_id/version` to `rule_*`, `method + path` to `asset_hint`, and `summary`/`observed`/`inference`/... to the matching fields. Other major versions are rejected with a clear 422.
* **Import is two-step:** `POST …/imports/preview` (no writes) returns the counts and samples (`new` / `updated` / `unchanged` / `resolved in source` / `not re-tested`). Then `POST …/imports` with the preview's confirm token (same HMAC mechanism as ADR-007) commits the import and audits it.
* **Matching** is on `(workspace, source.tool, finding.key)`. Re-importing a later run updates `status_in_source`. A finding becomes `resolved in source` only when the new file *re-tested* it (status `resolved`, or `passed` in the APIShield results). This is the same honesty rule as APIShield T32.
* **Imports never:**
  * rate a risk (tool severity ≠ business risk; the user links the finding to a risk and rates it);
  * change control effectiveness;
  * close a remediation action. The import file can be attached as evidence (`source_kind = tool_report`), and closure still needs validation and SoD.
* **Untrusted content:** the 2 MB limit, JSON only, depth ≤ 20, ≤ 2,000 findings, string length caps and NUL rejection all apply. URLs are kept as plain text and never linked or fetched. Everything is escaped on render, and `framework_hints` must exist in the catalog or they're dropped with a warning.

### 5.3 Fixtures (in-repo, synthetic)

| Fixture | Origin | Purpose |
|---|---|---|
| `apishield-report-v1.0-vuln.json` | Generated by the real APIShield v1.0 against its own `/vuln` lab, then checked against the repo for secrets | Adapter golden test, demo seed |
| `apishield-report-v1.0-fixed.json` | Same, `/fixed` | Re-import → `resolved in source` |
| `agentguard-sample-v1.json` | **Handwritten**, `"is_demo": true`, plus a README note that the fixture isn't AgentGuard output (e.g. approval replay accepted, cross-tenant tool call) | Contract test until AgentGuard ships an exporter |
| `cloudscope-sample-v1.json` | **Handwritten**, same labelling (e.g. wildcard admin role, PassRole path, public S3) | Same |
| `invalid/*.json` | Wrong major version, unknown fields, oversize, deep nesting, NUL, 2,001 findings, `javascript:` URL in text, HTML in title | Negative tests |

When AgentGuard or CloudScope ship, each adds `export?format=finding-exchange-v1` and a CI test that validates its output against a copy of `schema.json`. ControlRoom then replaces the handwritten fixtures with generated ones. No ControlRoom code change should be needed.

---

## 6. Repository layout (standalone `controlroom` repo)

```
controlroom/
├─ CLAUDE.md  SPEC.md  CLAUDE_CODE_PROMPT.md  PLAN.md  README.md
├─ docs/  (shared docs) + threat-model.md, architecture.md, adr/, wireframes.md,
│         operator-guide.md, limitations.md, case-study.md, acceptance.md
├─ contracts/finding-exchange/v1/  schema.json  README.md  fixtures/{valid,invalid}/
├─ docker-compose.yml  .env.example  scripts/demo.sh
├─ api/
│  ├─ pyproject.toml  uv.lock  Dockerfile  alembic.ini  migrations/
│  ├─ app/ main.py config.py cli.py db.py db_roles.py middleware.py logging_config.py
│  │      routers/ schemas/ services/ domain/ repositories/ security/ evidence/ imports/ audit/
│  │      seed/ (framework catalog CSVs, demo builders)
│  └─ tests/ unit/ integration/ security/ fixtures/
├─ web/  package.json pnpm-lock.yaml .nvmrc Dockerfile nginx.conf
│        src/{app,features/<module>,components,api}  e2e/
└─ .github/ workflows/ci.yml  dependabot.yml
```

---

## 7. Milestones

Weeks 10–12 of the roadmap. Each milestone is a vertical slice: migration, domain, service, router, minimal UI, tests and docs (threat model rows, architecture, limitations). **The authz matrix grows with every milestone.** A new route without a matrix row fails the route-coverage guard.

**Cut line, if time runs short:** M8 (imports) goes first, then the asset-dependency graph view (keep the table) and the Markdown executive report (keep JSON + CSV). Tests and security documentation are never cut.

### M0 — Foundation *(week 10, day 1–2)*
* **Scope:** the Compose stack (db, migrate, api, web) with hardening and an internal network; pydantic-settings config (`CONTROLROOM_` prefix) that fails fast and never echoes values; `/api/healthz` and `/api/readyz`; Alembic baseline; JSON logging with the redactor and correlation ID; security headers and CSP; the full CI pipeline (§9); Dependabot; app shell with navigation; `threat-model.md` v0.1; `architecture.md`; ADR-001, 002, 004, 006 and 009 (ADR-004's design is written now and implemented in M1); `wireframes.md` (shell, risk detail, assessment detail, evidence detail, delete dialog).
* **Exit tests:**
  * readiness passes, and fails when the DB is down;
  * the config rejects missing or weak secrets;
  * redactor unit tests;
  * `docker compose up` works from a clean clone with `.env.example` + generated secrets;
  * the `api` container has no internet egress (CI check);
  * CI is green with every scanner.
* **SPEC AC:** #15 (started).

### M1 — Accounts, workspaces, isolation, audit *(week 10)*
* **Scope:** users (CLI `create-user`, no sign-up); login/logout; sessions; CSRF; Origin allowlist; rate limit; workspaces and members with 4 roles; `require_workspace_role`; the append-only `audit_events` + **runtime DB role (ADR-004) from day one**; the reusable delete-plan/confirm-token module (ADR-007), first used for removing a member; Settings → Members UI; audit timeline UI (owner).
* **Exit tests:**
  * the authz matrix is created with a route-coverage guard;
  * a non-member gets 404, identical to a missing ID;
  * CSRF missing/invalid → 403; a foreign Origin → 403;
  * the session ID rotates on login; rate limiting triggers;
  * `test_db_roles.py`: the runtime role can't UPDATE/DELETE/TRUNCATE audit or disable triggers;
  * delete-plan token tests: stale, cross-user, changed impact and wrong confirm text all fail;
  * audit rows contain no secrets.
* **SPEC AC:** #12 (started), #14 (started).

### M2 — Assets, risks, controls, framework references, linking *(week 10)*
* **Scope:** CRUD and archive for assets (owner, classification, criticality, dependencies with cycle rejection), risks (scenario, threat, vulnerability, impact, owner, treatment, review date) and controls (statement, type, nature, frequency, owner); `risk_assets`/`risk_controls` links; the seeded NIST CSF 2.0 + ISO 27001:2022 reference catalog; control mappings with rationale and the disclaimer component; list and detail UIs with filter/sort/pagination; `risk_field_history`.
* **Exit tests:**
  * create and link asset → risk → control through the API and UI;
  * cross-workspace link attempts (a foreign asset ID on your own risk) → 404, with no row written;
  * the owner must be a workspace member;
  * dependency self-edges and cycles → 422;
  * archived entities can't be newly linked;
  * `test_no_compliance_claims` (API strings + Vitest over UI copy);
  * the ISO catalog contains IDs and our labels only (a fixture checks the labels are under 80 chars);
  * the matrix is extended.
* **SPEC AC:** #1, #4.

### M3 — Risk matrix and rating history *(week 10)*
* **Scope:** matrix versions (create, validate monotonicity, activate) as owner-only; inherent and residual ratings with required rationale; append-only `risk_ratings`; rating timeline UI and mini-matrix; "rated on an older matrix" indicator; the unsupported-reduction warning. It shows as "control status unknown" until M5 supplies effectiveness, because the logic is pure domain and is unit-tested now; M5 wires it in.
* **Exit tests:**
  * a non-monotonic matrix, a wrong shape or duplicate labels → 422;
  * a rating without rationale → 422;
  * inherent and residual are stored and shown separately;
  * every change keeps actor, timestamp and matrix version;
  * the runtime role can't UPDATE/DELETE `risk_ratings`;
  * activating v2 leaves v1 ratings intact and labelled;
  * `test_no_multiplied_score` (no `score`/L×I in any schema or response);
  * the UI shows the "ordinal, not probability" note (Vitest).
* **SPEC AC:** #2, #3.

### M4 — Evidence: metadata, private storage, versions, checksum, freshness *(week 11)*
* **Scope:** evidence metadata (source, owner, collected date, review date, confidentiality label: all required); streamed upload into the `EvidenceStore` with the size cap, magic-byte + extension allowlist, SHA-256 and UUID key; metadata-only evidence; new versions; authorised, audited download with safe headers (restricted = assessor+); "Verify checksum" (recompute, append to verifications, flag mismatch); freshness states; evidence delete through dry-run/confirm (blocked when bound); ADR-003 and ADR-007 written up; Evidence list and detail UI.
* **Exit tests:**
  * a missing metadata field → 422;
  * 10 MB + 1 byte → 413, with or without Content-Length;
  * an HTML file renamed `.pdf`, SVG, a ZIP polyglot, `../../etc/passwd` as the filename and NUL in the filename are all rejected or neutralised;
  * the download has `attachment`, `nosniff` and a sandbox CSP;
  * a viewer downloading restricted evidence → 403, and a non-member → 404;
  * tampering with the file on disk → verification `mismatch` + audit event;
  * the docs state "integrity, not authenticity";
  * canary content is absent from logs, audit and the DB outside the file store;
  * the nginx container has no evidence path (CI);
  * freshness boundary tests (expiry day, timezone).
* **SPEC AC:** #7, #8, #9.

### M5 — Assessments and test records; derived effectiveness *(week 11)*
* **Scope:** assessments per control and period; design and operating test records (procedure, population/sample, expected/observed, exceptions, result) bound to evidence versions; conclusion endpoints enforcing §1.7 and the SoD rule; DB CHECK backstops; current-effectiveness derivation with expiry; wire effectiveness into risk detail and the unsupported-reduction warning; integrity mismatch flags dependent assessments; Assessments UI.
* **Exit tests:** a rule-table unit test covering every §1.7 rule, both positive and negative. In particular:
  * operating `effective` without design `effective` → 422 *and* a DB CHECK violation if bypassed;
  * a control never assessed → `not_tested`; an expired assessment → `not_tested (expired)`;
  * expired evidence at `performed_at` → effective refused;
  * the control owner concluding their own control → 403;
  * test records are immutable after conclusion;
  * an `effectiveness` field in any request → 422 (extra=forbid);
  * the API, UI and seed agree on effectiveness for every seeded scenario.
* **SPEC AC:** #5, #6.

### M6 — Remediation and risk acceptance *(week 11)*
* **Scope:** remediation actions linked to a risk, control and/or external finding, with owner, due date, status flow, overdue state and closure requiring validation evidence + an independent validator; risk acceptance request → decision (approve/reject) by an eligible owner, with rationale, expiry ≤ workspace max, a binding to the residual rating, read-time expiry, revoke, and `superseded` on re-rating; Remediation UI; approvals panel on risk detail.
* **Exit tests:**
  * acceptance without approver, rationale or expiry → 422;
  * self-approval, approval by the risk owner and approval by a non-owner → 403;
  * expiry beyond the max → 422;
  * an expired acceptance shows as expired and the risk is no longer `accepted`;
  * re-rating the residual → `superseded`;
  * closing a remediation without validation evidence, or validated by its own owner → 422/403;
  * overdue computed correctly across timezones;
  * every transition is audited.
* **SPEC AC:** #10, #11.

### M7 — Overview and reports *(week 12, early)*
* **Scope:**
  * an Overview with top risks (by residual band), overdue actions, controls tested (current), stale evidence and expiring acceptances. Every tile links to its filtered list, and the demo label is shown.
  * exports:
    * an executive report (JSON + escaped Markdown) covering scope, generated-at with timezone, counts, top risks, unsupported reductions, control effectiveness distribution including `not_tested`, overdue actions, stale evidence and limitations;
    * a risk register CSV;
    * an evidence freshness CSV.
  * all exports are built on demand from records and audited.
* **Exit tests:**
  * `test_report_numbers_equal_database_counts`;
  * `test_report_never_counts_untested` (seeded never-assessed and expired controls never appear as effective);
  * CSV formula injection neutralised;
  * Markdown injection escaped;
  * no evidence canary or restricted filename in any export;
  * overview tiles equal list counts (Vitest + API);
  * the banned-word test covers report templates;
  * viewers can export; non-members get 404.
* **SPEC AC:** #13, #14 (complete).

### M8 — Finding import (Finding Exchange v1 + APIShield adapter) *(week 12; first to cut)*
* **Scope:** the `contracts/finding-exchange/v1/` schema, README and fixtures (§5.3); preview + confirm import; the APIShield v1.0 adapter; matching and re-import semantics; mapping a finding to an asset; "create risk from finding" / "link to risk"; "create remediation from finding"; attaching the import file as evidence; ADR-008; an external findings section in the executive report.
* **Exit tests:**
  * every valid fixture validates against `schema.json` **and** imports;
  * every invalid fixture → 422 with a safe message;
  * the preview writes nothing (row counts before and after);
  * the vuln → fixed APIShield re-import marks the BOLA finding `resolved in source`, and an absent finding stays `not re-tested`;
  * `test_import_never_rates_risk`, `test_import_never_closes_remediation`;
  * URLs in imported text are never rendered as links (Vitest);
  * the import is audited with file sha256 and counts only.
* **SPEC AC:** supports #1 and #13. Portfolio integration is not a SPEC criterion.

### M9 — Release hardening *(week 12)*
* **Scope:**
  * a Playwright journey: log in → create asset, risk and control → link → rate inherent → upload evidence → assess design + operating → rate residual → request acceptance → second owner approves → export the report;
  * a Schemathesis job, all scanners green, workspace deletion via dry-run;
  * `operator-guide.md`, `limitations.md` and `acceptance.md` with evidence links;
  * a case study, *"Evidence swapped after sign-off"*: a contributor replaces a file behind a concluded assessment → impact (false assurance) → mitigation (immutable versions, binding, re-verify) → verification (the regression test plus a screenshot);
  * screenshots, `scripts/demo.sh`, and verification from a fresh clone.
* **Exit tests:** every SPEC acceptance box ticked in `acceptance.md` with a test reference; the CI `containers` job is green; the clean clone has been demonstrated.
* **SPEC AC:** #15.

---

## 8. Acceptance criteria → milestone map

| # | SPEC acceptance criterion | Milestone | Proving test(s) |
|---|---|---|---|
| 1 | Assets, risks and controls can be created and linked | M2 | `test_linking.py`, Playwright journey |
| 2 | Scoring configurable with rationale; not presented as probability | M3 | `test_matrix.py`, `test_no_multiplied_score`, Vitest note |
| 3 | Inherent and residual separate; changes keep history/actor | M3 | `test_rating_history.py`, `test_db_roles.py` |
| 4 | Framework mapping indicative, no certification claims | M2, M7 | `test_no_compliance_claims` (API + UI + reports) |
| 5 | Design and operating effectiveness separate | M5 | `test_effectiveness_rules.py` |
| 6 | Not-tested controls can't be represented as effective | M5, M7 | rule table + DB CHECK + `test_report_never_counts_untested` |
| 7 | Evidence has source, owner, date, review date and confidentiality | M4 | `test_evidence_metadata.py` |
| 8 | Uploads enforce size/type and safe storage | M4 | `test_upload_limits.py`, `test_download_headers.py`, CI nginx check |
| 9 | Checksum verification available; documented as integrity, not authenticity | M4 | `test_evidence_integrity.py`, ADR-003, operator guide |
| 10 | Risk acceptance needs approver, rationale, expiry | M6 | `test_acceptance_sod.py`, `test_acceptance_expiry.py` |
| 11 | Remediation has owner, due date, validation evidence | M6 | `test_remediation_closure.py` |
| 12 | Workspace authorization tested for sensitive resources | M1 onward | `test_authz_matrix.py` (route-coverage guard) |
| 13 | Reports reflect actual records | M7 | `test_report_numbers_equal_database_counts` |
| 14 | Audit records material changes without evidence content | M1 onward, M7 | `test_audit_coverage.py` (every mutating route emits an event), canary test |
| 15 | Clean Docker Compose setup from a clean clone | M0, M9 | CI `containers` job, `scripts/demo.sh` |

---

## 9. Testing strategy

* **Unit (domain, no DB):**
  * matrix validation and band lookup;
  * an effectiveness rule table (parametrised over every combination of test results, evidence states, dates and SoD);
  * freshness, overdue and expiry at day boundaries across timezones;
  * the SoD rules; confirm-token digest/expiry; cycle detection;
  * import normalisation and fingerprint matching; CSV/Markdown escaping; the redactor.
* **Integration (pytest + httpx against real PostgreSQL 17):**
  * every service through the HTTP layer;
  * DB CHECKs and triggers asserted by bypassing the service with raw SQL as the runtime role;
  * the evidence store against a temp directory.
* **Negative authz matrix:** every workspace-scoped route × {anonymous, non-member, other workspace's owner, viewer, contributor, assessor, owner}, with the expected status per route declared in one table. It also checks:
  * no existence oracle (missing vs foreign ID give identical bodies);
  * no mutation on denial (row counts unchanged);
  * a route-coverage guard that fails when a route lacks a row.

  As in APIShield, scoping is mutation-tested at every milestone: remove a workspace filter and confirm a test fails.
* **Security regression:** one named test per threat row in §2. Fixed bugs get a test named after the bug.
* **Contract tests (M8):** fixtures validated with `jsonschema` against `schema.json` and through the adapter; a golden normalised output for the APIShield fixture.
* **Schemathesis:** fuzzes ControlRoom's own OpenAPI for 5xx errors (authenticated as a CI owner), excluding login/logout. Multipart upload routes are excluded and covered by dedicated tests.
* **Web (Vitest + Testing Library):** state components, the no-compliance-claims copy check, the unsupported-reduction warning, effectiveness badges never rendering "Effective" for `not_tested`, URLs in imported text rendered as plain text, the ordinal-scale note.
* **Playwright:** the journey in M9, run in CI against the live stack through nginx, with traces uploaded on failure.
* **Seed consistency:** `seed-demo` runs in CI, then asserts that every scenario in §4 shows its expected derived state.

---

## 10. CI plan (`.github/workflows/ci.yml`)

Copied from APIShield and adapted. `permissions: contents: read`, concurrency cancel, actions pinned to SHAs, tool images pinned to digests, `persist-credentials: false`, no secrets.

| Job | Steps |
|---|---|
| `api` | Postgres 17 service; `uv sync --frozen`; `ruff check`; `ruff format --check`; `mypy --strict app tests`; `pytest` (unit + integration + security + contract) |
| `web` | `pnpm install --frozen-lockfile`; Prettier check; ESLint (jsx-a11y, no-storage, no-dangerouslySetInnerHTML); `tsc`; Vitest; `vite build` |
| `contracts` | Validate `contracts/finding-exchange/v1/fixtures/valid/*` against the schema and confirm every `invalid/*` fails (cheap, and a separate signal for sibling repos) |
| `secrets` | Gitleaks over full history |
| `sast` | Semgrep `p/python p/typescript p/react p/dockerfile p/secrets` + a local rule banning raw `text()` SQL with f-strings |
| `dependencies` | OSV-Scanner over `uv.lock` and `pnpm-lock.yaml` |
| `containers` (needs api, web) | Generate `.env` from `.env.example` with random secrets → `compose build/up` → readiness through nginx → **live checks**: the runtime role can't tamper with `audit_events`/`risk_ratings`; `api` has no internet egress; nginx can't read `/data/evidence` and `GET /evidence/...` → 404; a canary evidence upload is absent from every container log → `seed-demo` + seed consistency → Playwright → Schemathesis → Trivy (HIGH/CRITICAL, ignore-unfixed) on the api and web images → `compose down -v` |

Dependabot covers github-actions, uv (`/api`), npm (`/web`), docker (`/api`, `/web`) and docker-compose, weekly.

---

## 11. Risks

| Risk | Likelihood | Mitigation |
|---|---|---|
| Schedule: 10 milestones in about 2.5 weeks, more domain logic than APIShield | High | Reuse APIShield's foundation code (config, logging, auth, audit, db roles, CI, shell) as an explicit "port" step in M0/M1; the cut line in §7; M8 is optional |
| Domain rules turn into an unreadable maze | Medium | All of §1.7 lives in one pure module with a rule table test that doubles as documentation |
| Timezone bugs in due/expiry/freshness | Medium | Dates are `date` type in the workspace timezone, instants are `timestamptz`; boundary tests; one `clock` dependency that tests inject |
| ISO 27001 licensing | Low | IDs + original labels only (ADR-009) |
| Upload type confusion despite magic bytes | Medium | Small allowlist, files never rendered inline, sandbox CSP, attachment only; the limitation "no AV scanning" documented |
| Sibling formats drift from the contract | Medium | ControlRoom owns v1 with fixtures; siblings validate against a copy in their own CI; the APIShield adapter is pinned to `report_version 1.0` |
| SoD makes the demo awkward (one person playing all roles) | Low | Seed two owners plus role-specific users; the demo script logs in as each |

---

## 12. Open questions for the user

1. **Include M8 (finding import) in the MVP?** *Recommended: yes, as the last feature milestone, first to cut.* It's what ties the four projects into one portfolio story.
2. **Should ControlRoom own the `finding-exchange v1` contract, and should the AgentGuard and CloudScope plans (being drafted now) each add a v1 exporter plus a schema-validation test?** *Recommended: yes.* Otherwise ControlRoom needs one adapter per tool.
3. **Four roles (viewer / contributor / assessor / owner) with SoD:** acceptance approver ≠ requester ≠ risk owner, and remediation validator ≠ action owner. *Recommended: yes.*
4. **Self-assessment:** should the control owner be **blocked** from concluding their own control's assessment (recommended), or only allowed with a visible "self-assessed" label?
5. **Evidence uploads:** a 10 MB limit and the PDF, PNG, JPEG, TXT, CSV and JSON allowlist with no antivirus scanning (documented limitation). *Recommended as stated.* Do you need DOCX/XLSX? Adding them brings macro and zip-bomb handling into scope, which I recommend against.
6. **Restricted evidence download only for assessor+:** viewers see metadata only. *Recommended.*
7. **Defaults:** acceptance max 365 days, assessment validity 12 months, "due soon" window 30 days. All configurable per workspace. OK?
8. **Repository:** a standalone `controlroom` repo with the same branch + PR per milestone workflow as APIShield, and the user merging after CI. Confirm the repo name and whether to start from a copy of APIShield's foundation files (recommended) rather than writing them fresh.
