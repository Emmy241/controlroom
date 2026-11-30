# Limitations

Updated every milestone. At M9 (release):

* **Workspace deletion cannot be undone,** and there is no export-everything step before it. Back up the database and the evidence volume first (operator guide §4).
* **A file uploaded at the very moment a workspace is deleted can be left unreachable** in the evidence store, as after a crash during evidence deletion. It is never served, because nothing points at it.
* **The audit trail of a deleted workspace stays in the database** but is no longer shown in the UI. Reading it needs database access.
* **No workspace creation or renaming in the UI.** Workspaces are created with the operator CLI; deletion is in Settings.
* **Screenshots and the case study come from a local run** on synthetic data, not from a production deployment.
* **This is a portfolio MVP.** It is not designed, tested or supported for internet exposure, multi-host deployment or real organisational data.

At M8:

* **Two adapters only:** finding-exchange 1.x and APIShield report 1.0. Other formats (SARIF, scanner-native JSON) need an adapter.
* **Findings are matched per tool, per workspace.** Importing runs of the same tool from two environments into one workspace marks each other's open findings as not re-tested. Use one workspace per environment, or one tool run per import.
* **Resolved in source is the tool's statement.** It is shown as such, and it never closes a remediation action or changes a risk. A person validates the fix.
* **The file is uploaded twice** (preview, then import), so nothing is stored between the steps.
* **Imported text is shown as plain text.** URLs in it are not linked, and Markdown is not rendered.
* **No finding deletion.** Findings leave only with their workspace. A wrong import is corrected by importing a corrected file, or by ignoring the finding (leaving it unlinked).

At M7:

* **Reports are snapshots on demand.** They are built when requested from current records, and nothing is stored. Exporting the same report later can give different figures if the records changed. The export's generated-at time and the audit row say when.
* **No scheduled or emailed reports,** and no PDF. The Markdown report renders in any Markdown viewer.
* **One fixed report layout.** Columns and sections are not configurable.
* **Top risks are the five highest residual bands** among open, rated risks, ordered by band, then impact, then likelihood. It is an ordering of ordinal judgements, not a score.
* **Derived list filters are applied in memory** over a workspace's rows. That is fine at this scale and would need indexing or materialisation for very large workspaces.

At M6:

* **No notifications.** Nothing tells an approver about a waiting request or an owner about an overdue action. Both show on the risk and remediation pages (no scheduler, ADR-001).
* **Expiry and supersession are derived, not events.** An acceptance becomes `expired` or `superseded` the moment it is read after the date passes or the residual is re-rated. No audit row is written at that moment; the reads explain it.
* **One nominated approver per request.** If they leave or lose the owner role, the request cannot be decided. From M7 the requester or an owner can withdraw it and request again with another approver.
* **The acceptance maximum is a workspace setting** (`acceptance_max_days`, default 365) with no settings screen yet.
* **Requests could not be withdrawn** in M6; M7 adds withdrawal by the requester or an owner.
* **Remediation links to risks and controls only.** Links to imported findings arrive with imports (M8).
* **A closed action cannot be reopened.** If a fix regresses, open a new action.

At M5:

* **Test records cannot be corrected.** They are append-only from the moment they are recorded, so a mistaken record stays: the conclusion has to account for it, or a new assessment is started. Concluded assessments never change.
* **Integrity is re-checked at set moments, not continuously.** Bound files are re-hashed when a test is recorded, at conclusion and whenever someone presses "Verify checksum" (no scheduler, ADR-001). A file swapped on disk later is flagged on the next verification.
* **One conclusion pair per assessment.** Design and operating are concluded together, once. There is no reviewer sign-off step and no draft conclusion.
* **The validity period is a workspace setting** (`assessment_validity_months`, default 12) with no settings screen yet. It is measured from the period end.
* **Only the control owner is barred from concluding** (separation of duties). The assessor named on an assessment is a record, not a restriction: any assessor or owner other than the control owner may conclude.
* **Partially effective never supports a reduction.** The unsupported-reduction rule is deliberately strict: only currently `effective` controls support a lower residual band.

At M4:

* **A checksum is integrity support, not authenticity.** A match shows the stored bytes are unchanged since upload. It does not show who produced the file or when: there is no signing and no trusted timestamp. Someone with write access to both the volume and the database could replace a file and its hash together.
* **Verification runs on request.** There is no scheduler (ADR-001), so files are re-hashed when someone presses "Verify checksum" (and, from M5, when evidence is bound to a test and at conclusion).
* **No antivirus scanning, preview, OCR or parsing.** Uploads are screened (allowlisted types whose content matches the extension; markup and archives refused) and then stored and served as opaque attachments. DOCX, XLSX and other Office formats are not accepted (PLAN Q5).
* **One local store.** Files live on a single Docker volume. Back it up together with the database; restoring one without the other leaves files or rows that do not match. There is no S3 backend.
* **Freshness uses the workspace timezone**, set by the operator CLI (`create-workspace --timezone`). There is no settings screen for it yet.
* **Deleting evidence removes every version.** Single versions cannot be deleted. Deletion is blocked once a version is bound to a test (from M5).
* **A crash during deletion can leave unreachable files** in the store (the rows are already gone). They are never served, because nothing points at them.

At M3:

* **Reductions are labelled, not blocked.** A residual band below the inherent band is always allowed, because it is a judgement. It is flagged "unsupported" when no control is linked, and "unknown" while linked controls are unassessed (until M5).
* **One 5 × 5 shape.** The matrix is always five likelihood by five impact levels, with 3–5 bands. Other shapes are not supported.
* **Ratings on an older matrix are not converted.** They keep their version and band and show "re-rate needed"; nobody's judgement is silently re-banded.
* **The risk list does not sort by band yet.** Band-ordered top risks arrive with the Overview and reports (M7).

At M2:

* **Effectiveness is not assessed yet.** Every control shows "Not tested" until assessments arrive in M5. No control is ever shown as effective by default.
* **Risks have no ratings yet.** The matrix and inherent/residual ratings arrive in M3.
* **The framework catalog is fixed at version 1.** It covers NIST CSF 2.0 and the identifiers of ISO/IEC 27001:2022 Annex A with ControlRoom's own short labels. The ISO wording is not included; users need their own licensed copy. Changing the catalog needs a new migration.
* **Mappings are indicative only.** They describe orientation, not coverage, and nothing computes a compliance percentage.
* **Owners who leave a workspace stay recorded** on the records they own, labelled "no longer a member", until someone reassigns them.
* **Hard deletion of assets, risks and controls is not offered.** Archiving is the reversible default (ADR-007). Workspace deletion arrives in M9.
* **The dependency view is a table**, not a graph diagram.

At M1:

* **Workspaces and accounts are created with the operator CLI only.** There is no self-signup and no self-service password reset.
* **The login rate limiter is in memory, per API process.** It resets on restart, and it assumes a single uvicorn worker, which is how the compose stack runs.
* **Adding a member reveals whether an email has an account.** An owner who adds an unknown email gets "No active user with that email". Owners are trusted to that extent.
* **A removal preview expires after 5 minutes.** If anything about the member changes before confirming, the removal is refused and must be previewed again. This is by design.
* **Roles are coarse.** The four roles are a ladder. Finer rules (an approver must not be the requester, a validator must not be the owner) arrive as separation-of-duties checks in M5–M6.
* **Risks, controls, evidence and the rest are not built yet.** The navigation shows them as planned, with their milestone.

At M0:

* **Foundation only.** The stack, configuration, probes, logging, redaction and the least-privilege database role exist. Accounts, workspaces and every risk and control feature arrive in M1–M8.
* **Local deployment only.** Plain HTTP on 127.0.0.1, one host, no TLS. It is not designed or tested for internet exposure.
* **Synthetic data only.** Demo data will be labelled everywhere. No real organisation's risks or evidence belong in this tool's demo or CI.
* **Not a certification or audit tool.** Framework mappings will be indicative only (ADR-009). ControlRoom makes no compliance claims.
* **No antivirus scanning** of evidence (planned scope, PLAN §0). Files will be stored and served as opaque bytes behind a type allowlist.
* **Ratings are ordinal judgements, not probabilities** (ADR-006). No quantitative risk (FAIR, loss estimates) is in scope.
* **The database image runs `apk upgrade` at build time**, so builds on different days can include newer Alpine packages. The base image is digest-pinned and Trivy gates every CI build.
