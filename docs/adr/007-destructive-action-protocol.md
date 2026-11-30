# ADR-007: Destructive-action protocol — preview, bound token, typed confirmation, audit

Status: Accepted (M1, first applied to member removal; applied to evidence deletion in M4, with its first blocking reason in M5, and to workspace deletion in M9). Date: 2026-11-29. Carried over from CloudScope, where it was proven on member, account and run removal. The routes are `delete-preview` and `DELETE`, the convention of the sibling projects; PLAN §1.8 sketched the same protocol as `delete-plan` / `delete`.

## Context

The shared engineering standard requires a dry run, explicit confirmation and an audit row for every destructive action. A confirmation dialog alone has two weaknesses:
* It confirms what the client *believes*, which may be stale. For example, the member may have been promoted to owner since the page loaded.
* A replayed or forged request skips it entirely.

## Decision

1. **Preview (dry run).** `POST …/{resource}/delete-preview` computes the exact impact (for member removal: the member, their current role and the memberships removed) and changes nothing except an audit row, `*.delete_previewed`. It returns the impact, the value to type, and a confirm token:
   `expires.HMAC(secret_key, "destructive:" user | action | resource | sha256(impact) | expires)`, valid for 5 minutes.
2. **Confirm.** `DELETE …/{resource}` with `{confirm_token, confirm}`.
   * The server **recomputes** the impact and verifies the token against it, so the token is bound to the previewing user, the action, the resource, the impact they saw and the expiry.
   * Any mismatch returns the same `409`, "preview again": another user's token, another resource, expired, or an impact that changed in between.
   * A wrong typed value returns `422`.
3. **Audit.** The deletion and its audit row (`member.remove`, with the counts) commit in one transaction. Refusals remove nothing and write no removal row.
4. **Evidence deletion (M4).** `POST …/evidence/{id}/delete-preview` returns the counts that would go: versions, stored files, bytes and verification records, plus `blocking_reasons`.
   * A blocked deletion gets no token, and the confirm step refuses it with `409`. The blocking reasons: a version bound to a test record (M5), or one that validated a closed remediation action (M6). Evidence an assessment relied on cannot be deleted; upload a new version to supersede it. The database refuses it too (ADR-005).
   * The typed value is the evidence reference (`EVD-007`).
   * The rows and the `evidence.delete` audit row (counts only) commit together, and the stored files are removed afterwards. A crash in between can leave unreachable files, never rows that point at nothing.
   * Uploading a version after the preview changes the impact, so the old token is refused.
5. **Workspace deletion (M9).** `POST /workspaces/{id}/delete-preview` returns the row count of every table holding that workspace's data, found from the schema so a new table is counted automatically, plus the stored files and bytes.
   * The typed value is the workspace name, exactly.
   * The confirm step locks the workspace row first. A record committed before the lock changes the impact (409). One written during the deletion either waits and is then refused by its foreign key, or is removed by the cascade; in that last case an uploaded file can be left unreachable, as after a crash (limitations).
   * One `DELETE` cascades through every table; the append-only tables' guard triggers allow it once the workspace is gone. The `workspace.delete` audit row (slug and counts only) commits with it, and the stored files are removed afterwards.
   * `audit_events` has no foreign keys, so the workspace's trail, including its deletion, is kept.
6. **Who:** only owners (`members.manage` for members, `data.delete` for later deletions). A last owner can't even be previewed for removal.
7. **Archive first.** Assets, risks and controls are archived (reversible, audited, no token). Hard deletion is reserved for evidence not bound to any test record, for members (their memberships) and for whole workspaces.

**Design notes:**
* Tokens are stateless, so nothing is stored server-side.
* The `destructive:` domain prefix means a CSRF MAC made with the same key never validates as a confirm token.

## Consequences

* The UI shows the server's impact (not the client's assumption) and keeps the confirm button disabled until the typed value matches.
* A preview that went stale needs a second preview. That is intentional.
* Tests: `test_confirm_tokens.py` covers binding, expiry, malformed and forged tokens, and the CSRF domain separation. `test_evidence_delete.py` covers the evidence variant: the counts, nothing changing on preview, rows and files gone with an audit row, refusals (no, forged or another owner's token, wrong reference, a new version after the preview) that delete nothing, and non-owners. `test_workspace_deletion.py` covers the workspace variant as the runtime role on the seeded register: nothing changing on preview, every table emptied for that workspace only, its files gone and other workspaces' files kept, the audit row kept, and refusals that delete nothing. `test_member_removal.py` covers no token, another owner's token, another member's token, an expired token, a changed impact, a wrong typed value, no removal row on refusal, the last owner, and non-owners. Playwright runs the full flow.
