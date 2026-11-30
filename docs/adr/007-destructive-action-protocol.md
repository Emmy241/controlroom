# ADR-007: Destructive-action protocol — preview, bound token, typed confirmation, audit

Status: Accepted (M1, first applied to member removal; applied to evidence deletion in M4, with its first blocking reason in M5; workspace deletion follows in M9). Date: 2026-11-29. Carried over from CloudScope, where it was proven on member, account and run removal. The routes are `delete-preview` and `DELETE`, the convention of the sibling projects; PLAN §1.8 sketched the same protocol as `delete-plan` / `delete`.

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
5. **Who:** only owners (`members.manage` for members, `data.delete` for later deletions). A last owner can't even be previewed for removal.
6. **Archive first.** Assets, risks and controls are archived (reversible, audited, no token). Hard deletion is reserved for evidence versions not bound to any test record, and for workspaces.

**Design notes:**
* Tokens are stateless, so nothing is stored server-side.
* The `destructive:` domain prefix means a CSRF MAC made with the same key never validates as a confirm token.

## Consequences

* The UI shows the server's impact (not the client's assumption) and keeps the confirm button disabled until the typed value matches.
* A preview that went stale needs a second preview. That is intentional.
* Tests: `test_confirm_tokens.py` covers binding, expiry, malformed and forged tokens, and the CSRF domain separation. `test_evidence_delete.py` covers the evidence variant: the counts, nothing changing on preview, rows and files gone with an audit row, refusals (no, forged or another owner's token, wrong reference, a new version after the preview) that delete nothing, and non-owners. `test_member_removal.py` covers no token, another owner's token, another member's token, an expired token, a changed impact, a wrong typed value, no removal row on refusal, the last owner, and non-owners. Playwright runs the full flow.
