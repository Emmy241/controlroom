# ADR-008: Findings come in through one versioned contract, and never decide anything

Status: Accepted (M0 design in PLAN §5), implemented in M8 (2026-11-30).

## Context

ControlRoom is where a sibling tool's result becomes a risk with an owner, a control gap and a remediation action:
* an API authorization bug from APIShield;
* an agent policy bypass from AgentGuard;
* an IAM escalation path from CloudScope.

Each tool has its own report format, and every file is untrusted input. Two shortcuts would be dangerous:
* letting a tool's severity become a risk rating (technical severity is not business risk, ADR-006);
* letting a re-scan "close" work that a person has not validated.

## Decision

**One contract, owned here.** `contracts/finding-exchange/v1/` holds `schema.json` (JSON Schema 2020-12, closed at every level), `README.md` and fixtures.
* AgentGuard and CloudScope keep byte-identical copies and validate their exporters against them.
* The API ships its own copy (`app/imports/finding-exchange-v1.schema.json`), because its build context is `api/`. A test keeps the two copies equal.
* **Versions:** `format_version` 1.x is accepted, and a minor version adds optional fields only. A new major version is refused by name.

**Two inputs:**
* finding-exchange 1.x;
* APIShield `report.json` with `report_version` 1.0, through `imports/adapters/apishield_v1.py`. The adapter:
  * maps `fingerprint` to the key, check and version to the rule, and method + path to an `api_operation` asset hint;
  * makes each finding `open`;
  * makes each **passed** result `resolved` under the same fingerprint, `sha256(check|method|path)`, APIShield's own rule;
  * produces nothing for skipped and inconclusive results;
  * never carries over evidence, reproduction steps or target URLs.

**Untrusted files are checked in this order:**
1. 2 MB, enforced while the body streams;
2. UTF-8 JSON whose nesting is at most 20, scanned *before* parsing;
3. the format and its major version;
4. the schema: unknown fields, NUL, oversize strings, more than 2,000 findings and markup in titles are all refused.

Error messages name the rule and the JSON path, never the content. Framework hints not in the catalog are dropped with a warning. Strings are stored as given and always rendered as escaped plain text: never as links or Markdown, and never fetched.

**Two steps, like ADR-007:**
* **Preview** reads, validates and classifies the file and writes **nothing**, not even an audit row.
* **Import** needs the preview's token and the same file. The token is an HMAC over:
  * the caller;
  * the file's SHA-256;
  * the counts;
  * the current state of that tool's findings.

  Any change means 409, and the caller previews again. The import is audited with the hash, size, source identifiers and counts only. The file can be kept as evidence (`tool_report`) through the normal screened upload.

**Honest re-import (APIShield T32):**
* Findings match on `(workspace, tool, key)`.
* A finding becomes `resolved in source` only when the new file *re-tested* it and it passed.
* A known open finding the file did not re-test becomes `not re-tested`, never fixed.
* An unknown key reported as resolved or not re-tested is ignored: it was never seen open.

**Imports never decide.** They never rate a risk, change control effectiveness or close a remediation action. A person:
* links a finding to an asset or a risk;
* or creates a **draft, unrated** risk from it, and rates it on the matrix;
* or creates a remediation action from it, which still closes only through independent validation (M6).

The finding's severity is always labelled as the tool's.

## Consequences

* **Producers:** a new tool plugs in by exporting finding-exchange v1, with no ControlRoom change. AgentGuard and CloudScope already do, and the fixtures are their real exports.
* **Rejection:** a malformed or hostile file is refused before anything is written, with a message that is safe to show.
* **Re-uploads:** the file is sent twice (preview, then import) instead of being stored between the steps, so a preview leaves no trace. Large teams could find that clumsy; it keeps the preview truly read-only.
* **Stale findings:** findings are matched per tool, so a file from another environment of the same tool marks this one's open findings as not re-tested. Import each environment's runs into its own workspace (limitations).
* **Tests:**
  * `tests/unit/test_finding_contract.py`: schema copies, every valid and invalid fixture, oversize and 2,001 findings, nesting, the adapter golden test, the re-import rule table;
  * `test_finding_import.py`: preview writes nothing; vuln → fixed resolves and absent stays not re-tested; the token binds file, user and state; the never-rules; audit content; hostile text;
  * the authorisation matrix;
  * `findings.test.tsx`: URLs never rendered as links;
  * Playwright: import, act, re-import.
