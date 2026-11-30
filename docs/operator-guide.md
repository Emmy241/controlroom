# Operator guide

ControlRoom is a local risk register and control-assurance workspace: assets, risks, controls, evidence, assessments, remediation and risk acceptances, with reports built from those records. It runs as a Docker Compose stack on one host, over plain HTTP on 127.0.0.1. It makes no outbound connections, and the API container has no internet egress.

It is **not** a certification or audit tool. Framework mappings are indicative only, and ratings are ordinal judgements, not probabilities. See [limitations.md](limitations.md).

## 1. Start the stack

You need Docker with Compose v2, curl, and Python 3 to generate secrets.

```bash
./scripts/demo.sh
```

The script:

1. creates `.env` from `.env.example` with freshly generated secrets (it never overwrites an existing `.env`);
2. builds and starts the stack: `db`, `migrate` (runs migrations and provisions the least-privilege runtime role), `api` and `web`;
3. waits for `/api/readyz`;
4. seeds two synthetic demo workspaces. Each demo password is printed **once**.

Open <http://127.0.0.1:8080>.

**If you change `WEB_PORT`**, also set `CONTROLROOM_ALLOWED_ORIGINS=http://127.0.0.1:<port>`. State-changing requests, sign-in included, are refused from any origin that is not listed.

| Task | Command |
|---|---|
| Stop | `docker compose down` |
| Reset all data | `docker compose down -v` (deletes the database **and** evidence volumes) |
| Create a user | `docker compose run --rm api python -m app.cli create-user --email you@example.org --name "You"` (password prompted) |
| Create a workspace | `docker compose run --rm api python -m app.cli create-workspace --name "Team" --slug team --owner-email you@example.org --timezone Europe/London` |
| Seed the demo | `docker compose run --rm api python -m app.cli seed-demo` (idempotent) |
| Health | `curl http://127.0.0.1:8080/api/healthz` and `/api/readyz` (database and evidence store) |

There is no self-signup and no self-service password reset. Owners add existing users to their workspace from **Settings**.

## 2. Roles

Roles are a ladder. Each role can do everything the roles before it can.

| Role | Can |
|---|---|
| Viewer | Read the register, controls, assessments and reports. Restricted evidence: metadata only. |
| Contributor | Create and edit assets, risks, controls and evidence; upload files; rate risks; request acceptances; import findings. |
| Assessor | Assess controls (record tests, conclude), validate remediation, read restricted evidence. |
| Owner | Manage members and the matrix, read the audit trail, decide risk acceptances, delete evidence and workspaces. |

Separation of duties is checked on top of roles:
* a control's owner cannot conclude its assessment;
* an action's owner cannot validate it;
* an acceptance needs an owner who is neither the requester nor the risk owner.

## 3. Evidence store and backups

Evidence files live on the `evidence-data` volume, mounted only into `api` at `/data/evidence`. Files are named by random keys. They are served only through the authorised download route, as attachments with `Content-Security-Policy: default-src 'none'; sandbox`. The web container (nginx) has no access to them.

**Back up the database and the evidence volume together.** Restoring one without the other leaves rows without files (verification then reports *missing*) or files nothing points at.

A SHA-256 match proves a file is unchanged since upload. It is integrity support, **not** proof of authenticity: it does not show who produced the file or when. Files are re-hashed when bound to a test, at conclusion, and when someone presses **Verify checksum**. There is no scheduler (ADR-001); if you need periodic verification, run it outside ControlRoom. See [case-study.md](case-study.md).

## 4. Destructive actions

Every hard deletion follows the same protocol (ADR-007):

1. **Preview.** A dry run lists exactly what would be removed, and changes nothing except an audit row.
2. **Confirm.** Confirm within 5 minutes with the returned token, and type the value shown:
   * a member's email to remove them;
   * an evidence reference (`EVD-007`) to delete evidence;
   * the workspace name to delete a workspace.

   If anything changed after the preview, the confirm step is refused (409) and you preview again.

Assets, risks and controls are **archived**, never hard-deleted. Archiving is reversible.

**Deleting a workspace** (owners, **Settings → Delete workspace**):
* removes every record of that workspace and its stored evidence files, for every member;
* keeps the audit trail, which has no foreign keys. Its events, including `workspace.delete` with the per-table counts, stay in `audit_events`. They are not visible in the UI once the workspace is gone; read them in the database;
* cannot be undone. Take a backup first if you might need the data.

## 5. Importing findings

**Settings → Imports and findings** accepts two formats:
* `finding-exchange` 1.x, exported by AgentGuard and CloudScope;
* APIShield `report.json` 1.0.

Files are untrusted. They are:
* limited to 2 MB and 20 levels of nesting;
* validated against a closed schema;
* previewed before anything is written.

Imported severity is the tool's, never a risk rating. Imports never rate risks, change effectiveness or close actions. See ADR-008.

## 6. Logs and audit

* **API logs** are structured JSON on stdout (`docker compose logs api`). Secrets, tokens, passwords and evidence content are redacted or never logged. CI checks the container logs for a canary file's content.
* **The audit trail** records every material change, with actor, time, correlation ID and counts or identifiers only. It never holds evidence content, free text or secrets. Owners read it under **Settings → Audit trail**.

## 7. Configuration

All configuration is environment-based (`.env`, see `.env.example`). The ones you are most likely to touch:

| Variable | Meaning |
|---|---|
| `CONTROLROOM_SECRET_KEY` | 32+ random characters. Signs sessions, CSRF and confirm tokens. Rotating it signs everyone out and invalidates open previews. |
| `CONTROLROOM_ALLOWED_ORIGINS` | Browser origins allowed to make state-changing requests. |
| `CONTROLROOM_SESSION_COOKIE_SECURE` | `false` for plain-HTTP localhost; must be `true` when `CONTROLROOM_APP_ENV=production`. |
| `WEB_PORT` | Host port for the web container (default 8080, bound to 127.0.0.1). |

Workspace settings without a screen yet (`timezone`, `assessment_validity_months`, `acceptance_max_days`) are set at creation (`--timezone`) or in the database.

## 8. Troubleshooting

| Symptom | Cause |
|---|---|
| Sign-in refused with 403 | The browser origin is not in `CONTROLROOM_ALLOWED_ORIGINS` (common after changing `WEB_PORT`). |
| Sign-in refused with 429 | The login rate limiter. Wait a minute. It is in memory and resets on restart. |
| `/api/readyz` reports `evidence_store` failing | The evidence volume is missing or not writable by the API user. |
| "Preview again" (409) on a deletion | The preview expired (5 minutes) or the impact changed since it was made. |
| A control shows "Not tested (evidence integrity failed)" | A file its assessment relied on no longer matches its recorded checksum. Investigate, then re-assess with fresh evidence. |
| An upload is refused | The file is over 10 MB, its type is not allowlisted, or its content does not match its extension. |
