# ControlRoom — Cyber Risk & Control Assurance Workspace

A lightweight workspace that connects business assets, risks, controls, assessments, evidence and remediation, so that every assurance claim traces back to records. **A control is not effective merely because a policy document exists.** Effectiveness is derived from completed tests and current evidence, never typed in.

![Overview: key figures, top risks and control effectiveness](docs/screenshots/overview.png)

## What it does

* **Risk register:** assets, risks and controls linked together, rated on a configurable 5 × 5 matrix with a full rating history.
* **Control testing:** design and operating effectiveness are assessed separately, and conclusions the tests don't support are refused.
* **Evidence:** private storage, immutable versions, a SHA-256 taken at upload, and freshness tracking.
* **Separation of duties:** people can't conclude assessments of their own controls, approve their own risk acceptances or validate their own remediation.
* **Finding import** from [APIShield](https://github.com/Emmy241/apishield), [AgentGuard](https://github.com/Emmy241/agentguard) and [CloudScope](https://github.com/Emmy241/cloudscope). Imports never change a rating or close an action by themselves.
* **Reports:** an executive report, a risk register CSV and an evidence freshness CSV, all built from stored records.

Start with the [case study](docs/case-study.md): evidence swapped after sign-off, and how it's caught. The evidence for each acceptance criterion is in [docs/acceptance.md](docs/acceptance.md).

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

* [Changelog](CHANGELOG.md)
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
