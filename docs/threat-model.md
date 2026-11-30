# Threat model

Version 0.5 (M4). Updated every milestone. The status column says where a control is implemented and which test proves it. A control without a test is listed as planned, never as done.

## Assets

* **Risk registers, ratings and their history:** an organisation's known weaknesses and judgements about them.
* **Evidence files and metadata:** possibly confidential, and the basis for every assurance claim.
* **Assessments, test records and conclusions:** what the organisation says about its controls.
* **Accounts, sessions and the audit trail.**
* **ControlRoom's own secrets:** `CONTROLROOM_SECRET_KEY` and the database passwords.

## Trust boundaries

```
[User browser] --TB1--> [web/nginx] --> [api] --TB2--> [PostgreSQL]
                                          |--TB3--> [evidence volume]
[Uploaded evidence file]      --TB4 (untrusted bytes)----------> [api upload path]
[Imported findings JSON]      --TB5 (untrusted structure/text)--> [api import adapter]
```

## Threats and controls

| # | Threat | Control | Status |
|---|---|---|---|
| T1 | Cross-workspace read/write | Membership-only role resolution, 404 for non-members, workspace-filtered repositories | ✅ M1–M2 (`test_authz_matrix.py`: every workspace route × 7 caller types, no existence oracle, no mutation on denial (now including the register lists), a route-coverage guard; `test_register.py`: a foreign asset or control ID on your own risk is 404 with no row written, and composite foreign keys refuse a cross-workspace link even when the service is bypassed). |
| T2 | Mass assignment of derived or privileged fields | `StrictModel extra=forbid`; no `effectiveness`, `workspace_id`, `status`, `is_demo` or `decided_by` in input models | ✅ M1–M2 (`test_mass_assignment.py`; `test_register.py::test_derived_and_privileged_risk_fields_cannot_be_set`: `status=accepted`, `ref`, `workspace_id`, `archived_at`, `effectiveness` → 422). Extended as each entity arrives. |
| T3 | Session theft, CSRF, fixation, brute force | ADR-002 | ✅ M1 (`test_auth.py`: rotation on login, rate limits per account and IP, identical 401s, CSRF missing/invalid, foreign Origin; `test_security_primitives.py`; Playwright cross-origin login check) |
| T4 | Audit or rating-history alteration | Append-only triggers plus a least-privilege runtime role (ADR-004) | ✅ M1 audit trail, M2 `risk_field_history`, M3 `risk_ratings` and `matrix_versions`, M4 `evidence_versions` and `evidence_verifications`: append-only triggers plus runtime grants (`test_db_roles.py::test_runtime_role_cannot_tamper_with_history_or_catalog` covers UPDATE, DELETE and TRUNCATE on each; `test_ratings.py` and `test_evidence_integrity.py` also bypass the API). |
| T5 | False assurance: an untested or expired control reported as effective | Derived effectiveness (ADR-005), DB CHECKs, expiry, report counting rules | Planned M5, M7 |
| T6 | Misleading risk score | Ordinal bands, no L×I, required rationale, matrix versioning (ADR-006) | ✅ M3 (ADR-006: ordinal bands from a validated, versioned, monotonic matrix; the band is computed server-side; rationale of 20+ characters required (API and DB CHECK); no L × I anywhere (`test_ratings.py::test_no_multiplied_score_anywhere`, `test_matrix.py` ordering test); the ordinal note is shown with every rating (Vitest)). |
| T7 | Evidence swapped after sign-off | Immutable versions, tests bound to version and SHA-256, re-verification, integrity flag on dependants | ✅ M4 for immutable versions and re-verification (ADR-003): a new file is always a new version; "Verify checksum" recomputes the SHA-256 from storage and appends the result; a mismatch or missing file shows "Integrity check failed" and is audited as a failure (`test_evidence_integrity.py`: on-disk tamper → mismatch, deleted file → missing, a new version does not hide an old failure, versions immutable even for the schema owner). Binding tests to a version and flagging dependent assessments: M5. |
| T8 | Stale evidence relied on | Freshness states; an `effective` conclusion is refused on expired evidence | ✅ M4 for freshness: derived at read time in the workspace's timezone (`test_evidence_domain.py` boundary and timezone cases; `test_evidence_metadata.py`). Refusing an `effective` conclusion on expired evidence: M5. |
| T9 | Malicious upload: oversize, polyglot, HTML/SVG XSS, path traversal | Streamed size cap, magic-byte and extension allowlist, UUID keys, attachment downloads with a sandbox CSP | ✅ M4 (ADR-003): a 10 MiB cap enforced while streaming, with or without Content-Length; an allowlist where the extension and content must agree; markup and ZIP polyglots refused; UUID storage keys; sanitised display names; inert attachment downloads (`test_upload_limits.py`, `test_download_headers.py`, `test_evidence_domain.py`; CI: 413 through nginx at 10 MiB + 1). |
| T10 | Restricted evidence disclosed | Assessor-or-above for restricted downloads, downloads audited, nginx has no access to the evidence volume | ✅ M4: restricted downloads need assessor or owner, viewers and contributors see metadata without the filename, lowering a restricted label needs the same permission, downloads are audited (`test_download_headers.py`, `test_evidence_metadata.py`, authorisation matrix rows); only `api` mounts the evidence volume (CI inspects the mounts and checks that web has no `/data/evidence`). |
| T11 | Evidence content leaking into logs, audit or exports | Audit field allowlist, redactor, canary content test | ✅ M0 for the redactor (`test_redaction.py`) and secret-free logs (CI greps container logs for every generated secret). M4: a canary inside accepted and rejected uploads is absent from logs, API responses, the audit trail and every database table (`test_canary_evidence_absent.py`; CI checks container logs after a live upload). Exports in M7. |
| T12 | Unapproved or self-approved risk acceptance | State machine, separation of duties, expiry, bound to the residual rating | Planned M6 |
| T13 | Remediation closed without validation | Validation evidence plus an independent validator | Planned M6 |
| T14 | Destructive action without consent | Dry run, HMAC confirmation token, typed confirmation, audit (ADR-007) | ✅ M1 for the framework and member removal (`test_confirm_tokens.py`, `test_member_removal.py`: another owner's token, another member's token, expired, changed impact, wrong typed value, last owner; Playwright). M4 for evidence deletion (`test_evidence_delete.py`, Playwright). Workspace deletion in M9. |
| T15 | Malicious import file | Size and depth limits, strict schema, no fetching, escaped rendering, preview first | Planned M8 |
| T16 | Imported severity misread as a risk rating | Severity stored as the tool's severity only; imports never set ratings | Planned M8 |
| T17 | CSV or Markdown injection in exports | Formula prefixing, Markdown escaping, attachments | Planned M7 |
| T18 | Certification or compliance overclaim | Disclaimer component; banned-word test over UI copy and report templates (ADR-009) | ✅ M2 (ADR-009: indicative-only disclaimer on every mapping, rationale required, ISO labels are our own paraphrases; `test_no_compliance_claims.py` scans the API source and the web UI copy for claim words; `test_register_domain.py` checks catalog IDs and label length). Report templates in M7. |
| T19 | User enumeration, unsafe errors, configuration leaks | Generic errors with a request ID; validation errors never echo input; configuration errors name variables, never values | ✅ M0–M1 (`test_middleware.py`, `test_config.py`, `test_input_hardening.py`, identical 401s in `test_auth.py`). Adding a member reveals whether an email has an account, to owners only (limitations). |
| T20 | Compromised CI dependency or vulnerable image (supply chain) | SHA-pinned actions, digest-pinned images, lockfiles, Dependabot, OSV, Trivy over every image including the database, `contents: read` | ✅ M0 (CI) |
| T21 | The API reaches the internet | `internal: true` network; ControlRoom sends no outbound traffic | ✅ M0 (CI TCP probes with a positive control) |
