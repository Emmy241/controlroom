# Architecture

This describes ControlRoom as built so far (M0). The target design is in [PLAN.md](../PLAN.md) §1.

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

## Backend layers (PLAN §1.2)

* `routers/` and `schemas/`: the HTTP surface.
* `services/`: use cases.
* `domain/`: pure rules with no I/O, such as matrix validation, effectiveness derivation, freshness and separation of duties.
* `repositories/`: queries, always filtered by the path workspace.
* `security/`, `evidence/`, `imports/` and `audit/`: cross-cutting concerns.

M0 ships `routers/health.py`, `security/redaction.py`, configuration, logging, middleware and the role provisioning.
