# ControlRoom — Cyber Risk & Control Assurance Workspace

A lightweight workspace that connects business assets, risks, controls, assessments, evidence and remediation, so that every assurance claim traces back to records. **A control is not effective merely because a policy document exists.** Effectiveness is derived from completed tests and current evidence, never typed in.

> **Status: M9, release. Every SPEC acceptance criterion is mapped to its tests in [docs/acceptance.md](docs/acceptance.md).**
> * **One Playwright journey covers the PLAN flow end to end:** sign in, then create an asset, a risk and a control, and link them; rate the inherent risk; upload evidence; assess design and operating effectiveness; rate the residual; request an acceptance that a second owner approves; export the reports. It ends by deleting its workspace through the dry run.
> * **Workspace deletion:** owners only. A dry run lists every table's count and the stored files, the workspace name must be typed, and a stale preview is refused. The audit trail is kept.
> * **Case study:** [evidence swapped after sign-off](docs/case-study.md), with its regression test and screenshots. **Operator guide:** [docs/operator-guide.md](docs/operator-guide.md).
> * **`scripts/demo.sh`** starts a seeded demo from a clean clone. CI gains a `contracts` job for the finding-exchange fixtures.
>
> **Earlier, M8 (finding import: finding-exchange v1 and the APIShield adapter).**
> * **Findings come in through one versioned contract** (`contracts/finding-exchange/v1/`) or an APIShield `report.json` 1.0. The bundled fixtures are real output of APIShield, AgentGuard and CloudScope.
> * **Preview, then import.** The preview writes nothing; the import needs the preview's token and the same file, and is audited with the file's hash and the counts only.
> * **Honest re-import:** a finding is resolved only when the tool re-tested it and it passed, and one the tool skipped is *not re-tested*, never fixed.
> * **Imports never decide.** They don't rate risks, change control effectiveness or close actions. A person links a finding to an asset or a risk, creates a draft unrated risk from it, or creates a remediation action that still needs validation.
> * **Untrusted files are checked** for size, depth, version and a closed schema before anything is written, and their text is always shown as plain text.
>
> **Earlier, M7 (overview and reports).**
> * **The Overview** shows:
>   * key figures (unsupported reductions, overdue actions, controls effective, tested and not tested, stale and due-soon evidence, expiring and pending acceptances);
>   * the top risks by residual band;
>   * the control effectiveness distribution.
>
>   Every figure links to its filtered list, which shows the same number.
> * **Exports:**
>   * an executive report (JSON or escaped Markdown) with scope, counts, top risks, unsupported reductions, control effectiveness including *not tested*, overdue actions, stale evidence and limitations;
>   * a risk register CSV;
>   * an evidence freshness CSV.
> * **Built from records, on demand:**
>   * every number equals a database count, and only current effective controls count as effective;
>   * spreadsheet formulas are neutralised and Markdown is escaped;
>   * no evidence content or filenames appear;
>   * every export is audited, and viewers can export.
> * **An open acceptance request can be withdrawn** by its requester or an owner.
>
> **Earlier, M6 (remediation and risk acceptance).**
> * **Remediation actions** have an owner, a due date, a link to a risk and/or a control, and a status flow. **Overdue** is computed in the workspace's timezone.
> * **Closing an action is validation:** an assessor or owner who is *not* the action owner, a note, and evidence that is unexpired and re-verified against its checksum.
> * **Risk acceptance needs a rationale, an expiry (at most 365 days by default) and a nominated approver:** an owner who is neither the requester nor the risk owner. Only that approver can decide.
> * **Approval binds the residual rating.** Re-rating the residual makes the acceptance **superseded**, and passing the expiry makes it **expired**. Either way the risk is no longer accepted. Owners can revoke.
> * **The database repeats these rules** (CHECKs and guard triggers), and every transition is audited.
>
> **Earlier, M5 (assessments, test records and derived effectiveness).**
> * **Design and operating effectiveness are separate.** Each assessment covers one control and one period. Design and operating are concluded from recorded tests: procedure, population and sample, expected vs observed, exceptions and result. Every test is bound to evidence versions and their checksums.
> * **Effectiveness is derived, never typed in (ADR-005).** A control is only as effective as its latest current assessment. Never assessed, expired or integrity-failed reads as **Not tested**, in the API, the UI and the unsupported-reduction warning.
> * **The server refuses conclusions the tests do not support,** and lists the reasons:
>   * operating effective without design effective;
>   * no passing test or no bound evidence;
>   * exceptions without a rationale;
>   * evidence that had expired when the test was performed;
>   * a failed integrity check.
>
>   The database repeats these rules in CHECKs and triggers.
> * **Separation of duties:** a control owner cannot conclude their own control's assessment.
> * **Immutable:** concluded assessments, their test records and evidence bindings never change. Evidence an assessment relied on cannot be deleted.
>
> **Earlier, M4 (evidence: metadata, private storage, versions, checksum, freshness).**
> * **Metadata is required:** source, owner, collected date, review date and a confidentiality label. Freshness (current, due soon, expired) is computed from the review date in the workspace's timezone.
> * **Uploads are private and screened.** Files are streamed into a store that only the API can reach: a 10 MB cap, PDF, PNG, JPEG, TXT, CSV and JSON whose content must match the extension, markup and archive polyglots refused, and random storage keys.
> * **Downloads are inert attachments** (`nosniff`, a sandbox CSP). Restricted files are for assessors and owners only, and every download is audited.
> * **Versions are immutable,** each with a SHA-256 taken at upload. "Verify checksum" re-hashes the stored file and records the result, and tampering shows as "Integrity check failed". This is integrity support, not proof of authenticity (ADR-003).
> * **Deletion follows ADR-007:** a preview, a token and the typed reference.
>
> **Earlier, M3 (risk matrix and rating history).**
> * **Configurable 5 × 5 matrix:** level labels and descriptions, 3–5 bands, validated for shape, unique labels and monotonicity. Versions are immutable, and owners create or activate them.
> * **Ratings:** inherent and residual ratings with a required rationale, stored append-only with actor, time and matrix version. The band comes from the matrix, never from the client. **No multiplied score** is presented as a probability: ratings read "Likelihood 4 (Likely) × Impact 3 (Moderate) → High".
> * **Older matrix and reductions:** ratings made on an older matrix say "re-rate needed". A lower residual band with no linked control is flagged as an unsupported reduction.
>
> **Earlier, M2 (the register: assets, risks, controls, framework references).**
> * **Assets** have owner, classification, criticality and dependencies (cycles refused). **Risks** have scenario, threat, vulnerability, impact, owner, treatment and review date. **Controls** have an internal control statement, type, nature and frequency. Risks link to assets and controls.
> * **Isolation in two layers:** foreign IDs are 404 with nothing written, and composite foreign keys refuse cross-workspace links in the database itself.
> * **History:** material risk changes (owner, treatment, status, review date) are kept in an append-only history with the actor. Archiving is reversible and audited.
> * **Framework references:** NIST CSF 2.0 and ISO/IEC 27001:2022 Annex A references (our own labels for ISO) with indicative, rationale-backed mappings. They carry a fixed disclaimer, and a test scans the code and UI for compliance claims.
> * **UI:** list, filter, sort and paginate; detail pages with links, history and mappings. `seed-demo` fills Northwind with a synthetic payments register.
>
> **Earlier, M1 (accounts, workspaces, isolation, audit).**
> * **Accounts** come from the operator CLI. Sessions use a cookie with HMAC CSRF and an Origin allowlist (ADR-002), Argon2id passwords and login rate limits.
> * **Workspaces have four roles:** viewer < contributor < assessor < owner (PLAN §1.3). Every route is checked server-side. An authorisation matrix tests every route against 7 caller types, with no existence oracle and a route-coverage guard.
> * **Mass assignment is refused:** smuggled `workspace_id`, `is_demo` or role claims return 422.
> * **The audit trail is append-only**, through triggers plus the least-privilege runtime role.
> * **Destructive actions follow ADR-007:** a preview with the exact impact, a 5-minute token bound to the user, the resource and that impact, a typed confirmation, and an audit row. Member removal uses it first.
> * **Settings → Members and the audit timeline.** `seed-demo` creates two labelled demo workspaces, with two owners in Northwind so that separation of duties can be shown later.
>
> **Earlier, M0 (foundation).**
> * **Stack:** Docker Compose with `db`, `migrate`, `api` and `web`. Every container is hardened: non-root, read-only root filesystem, `cap_drop: ALL`, `no-new-privileges`.
> * **No outbound traffic:** the API sits on an internal network with no egress. CI proves it with TCP probes plus a positive control.
> * **Fail-fast configuration** (`CONTROLROOM_` prefix): weak or placeholder secrets are refused, and error messages never echo values.
> * **Probes and logging:** health and readiness probes, JSON logs with a request ID, and a redactor for secrets in logs.
> * **Least-privilege database role from day one (ADR-004).** The API connects as a role that owns nothing and cannot change the schema. This is tested and re-checked live in CI.
> * **Hardened database image:** Postgres 17.11 by digest, patched packages, no `gosu`, runs as `postgres`. Trivy scans every image.
>
> The milestone plan is complete. See [PLAN.md](PLAN.md).

## Quick start

You need Docker with Compose v2, curl and Python 3. The demo script generates `.env`, starts the stack and seeds synthetic demo workspaces:

```bash
./scripts/demo.sh
```

Or by hand:

```bash
cp .env.example .env
# Fill in every empty value. Generate each secret with:
#   python -c "import secrets; print(secrets.token_urlsafe(48))"
docker compose up -d --build
curl http://127.0.0.1:8080/api/readyz
# {"status":"ready","checks":{"database":"ok","evidence_store":"ok"}}
```

Open <http://127.0.0.1:8080>.

## Principles

* **Derived, not declared:** control effectiveness comes from test records and evidence. `Not tested`, stale and expired results never show as effective (ADR-005, M5).
* **Honest ratings:** an ordinal 5×5 matrix with rationale and append-only history. No multiplied score is presented as a probability (ADR-006).
* **Evidence you can rely on:** private storage, upload restrictions, SHA-256 at upload, immutable versions and re-verification. The hash supports integrity; it does not prove authenticity (ADR-003, M4).
* **Separation of duties:** a control owner cannot conclude their own control's assessment (M5); risk acceptance needs an owner other than the requester and the risk owner, and remediation closure a validator other than the action owner (M6).
* **No compliance claims:** framework mappings are indicative only (ADR-009).

## Documentation

* [Operator guide](docs/operator-guide.md)
* [Acceptance criteria and evidence](docs/acceptance.md)
* [Case study: evidence swapped after sign-off](docs/case-study.md)
* [Architecture](docs/architecture.md)
* [Threat model](docs/threat-model.md)
* [Limitations](docs/limitations.md)
* [Wireframes](docs/wireframes.md)
* ADRs:
  * [001 No scheduler](docs/adr/001-no-scheduler.md)
  * [002 Sessions and CSRF](docs/adr/002-sessions-and-csrf.md)
  * [003 Private evidence store](docs/adr/003-private-evidence-store.md)
  * [004 Least-privilege DB role](docs/adr/004-least-privilege-db-role.md)
  * [005 Derived control effectiveness](docs/adr/005-derived-control-effectiveness.md)
  * [006 Ordinal risk matrix](docs/adr/006-ordinal-risk-matrix.md)
  * [007 Destructive-action protocol](docs/adr/007-destructive-action-protocol.md)
  * [008 Finding exchange import](docs/adr/008-finding-exchange-import.md)
  * [009 Framework catalog licensing](docs/adr/009-framework-catalog-licensing.md)

All data is synthetic. ControlRoom connects to nothing outside its own stack.
