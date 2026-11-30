# Acceptance criteria and evidence

Every SPEC acceptance criterion, with the tests that prove it. Paths are relative to the repository root, API tests under `api/tests/` and web tests under `web/src/`. All of them run in CI (`.github/workflows/ci.yml`):

* **`api` job:** unit and integration tests against PostgreSQL 17, including the database backstops (triggers, CHECKs and runtime-role grants), with SQL run as the role the containers use.
* **`web` job:** Vitest and Testing Library.
* **`contracts` job:** the finding-exchange v1 fixtures against `schema.json`.
* **`containers` job:** the real stack built from the checked-out tree with a generated `.env`. It runs live checks (no egress, runtime-role privileges, private evidence, no secrets in logs), seeds the demo, then runs Playwright, Schemathesis and Trivy.
* **`sast`, `secrets` and `dependencies` jobs:** Semgrep, Gitleaks and OSV-Scanner.

The Playwright **full journey** (`web/e2e/smoke.spec.ts`, "full journey") covers most criteria in one run:
1. sign in, then create an asset, a risk and a control, and link them;
2. rate the inherent risk;
3. upload evidence and verify its checksum;
4. assess design and operating effectiveness with tests bound to that evidence;
5. rate the residual risk, with the reduction supported;
6. request an acceptance, which a second owner approves in their own session;
7. export the reports and check the risk's derived state in the CSV;
8. delete the workspace through the dry run.

| # | Criterion | Evidence |
|---|---|---|
| 1 | Assets, risks and controls can be created and linked | `integration/test_register.py::test_create_and_link_asset_risk_control`, `::test_cross_workspace_link_is_404_and_writes_nothing`, `::test_database_refuses_a_cross_workspace_link_even_if_the_service_is_bypassed`, `::test_dependency_self_edges_duplicates_and_cycles_are_refused`. Playwright: "create an asset, a risk and a control, link them and map the control", and the full journey. |
| 2 | Risk scoring is configurable and shows rationale; a numeric score is not presented as objective probability | `unit/test_matrix.py` (validation, monotonic bands, `test_ordering_is_band_then_impact_then_likelihood_never_a_product`, `test_ordinal_note_wording`). `integration/test_ratings.py::test_a_rating_without_a_real_rationale_is_refused`, `::test_the_client_cannot_supply_the_band_or_a_score`, `::test_activating_v2_keeps_v1_ratings_intact_and_labelled`, `::test_only_owners_change_the_matrix`. `integration/test_reports.py::test_reports_carry_no_compliance_claim_and_no_score`. Vitest `features/matrix/ratings.test.tsx` ("ordinal and never as a product", "requires a 20-character rationale"). ADR-006. |
| 3 | Inherent and residual risk are separate, and changes keep history and actor | `integration/test_ratings.py::test_inherent_and_residual_are_separate_with_band_from_the_matrix`, `::test_every_rating_keeps_actor_time_and_matrix_version`, `::test_ratings_are_append_only_even_bypassing_the_api`. `integration/test_register.py::test_material_risk_changes_keep_history_with_actor`. `integration/test_db_roles.py::test_runtime_role_cannot_tamper_with_history_or_catalog`. |
| 4 | Framework mapping is indicative and never claims certification | `unit/test_no_compliance_claims.py` (every source and UI string, with a self-test that the banned-word check works). `integration/test_register.py::test_mappings_are_indicative_with_rationale`. `integration/test_reports.py::test_reports_carry_no_compliance_claim_and_no_score`. ADR-009. |
| 5 | Design and operating effectiveness are separate | `unit/test_effectiveness_rules.py::test_conclusion_rule_table` (every combination), `::test_current_effectiveness`. `integration/test_assessment_db_backstops.py::test_operating_effective_without_design_effective_is_a_check_violation`, `::test_design_ineffective_with_an_operating_conclusion_is_a_check_violation`. Playwright: "assess a control …" and the full journey. ADR-005. |
| 6 | Not-tested controls cannot be represented as effective | `unit/test_effectiveness_rules.py::test_not_tested_never_reads_as_effective`, `::test_expired_and_integrity_failed_never_show_effective_parts`. `integration/test_assessment_db_backstops.py::test_effective_without_a_passing_test_with_evidence_is_refused`. `integration/test_expired_evidence_blocks_effective.py`. `integration/test_reports.py::test_report_never_counts_untested`. `unit/test_matrix.py::test_reduction_support_rule_table` (an untested control never supports a lower residual). Case study: `integration/test_assessment_integrity.py::test_case_study_evidence_swapped_after_sign_off`. |
| 7 | Evidence includes source, owner, date, review date and confidentiality label | `integration/test_evidence_metadata.py::test_every_metadata_field_is_required`, `::test_metadata_is_stored_and_referenced`, `::test_freshness_is_derived_from_the_review_date`, `::test_the_owner_must_be_a_member`. |
| 8 | Uploads enforce size and type restrictions and safe storage | `integration/test_upload_limits.py` (at the limit, one byte over with and without a length, a lying length, dangerous or mismatched files, path traversal). `integration/test_download_headers.py::test_download_is_an_inert_attachment`, `::test_a_hostile_filename_cannot_inject_headers`. The CI `containers` job checks that nginx has no evidence mount and that `/evidence/…` gives 404. ADR-003. |
| 9 | Checksum verification is available and documented as integrity support, not proof of authenticity | `integration/test_evidence_integrity.py` (untouched, tampered, missing, a new version not hiding an old failure, immutable verifications). The integrity note is shown on every evidence page (Vitest `features/evidence/evidence.test.tsx`). ADR-003, [operator-guide.md](operator-guide.md) §3, [case-study.md](case-study.md). |
| 10 | Risk acceptance requires approver, rationale and expiry/review date | `integration/test_acceptance_sod.py::test_acceptance_without_approver_rationale_or_expiry_is_422`, `::test_self_approval_is_403`, `::test_approval_by_the_risk_owner_is_403`, `::test_re_rating_the_residual_supersedes_the_acceptance`. `integration/test_acceptance_expiry.py`. Playwright: "accept a risk with an independent approver …" and the full journey (the approver signs in separately). |
| 11 | Remediation has owner, due date and validation evidence | `integration/test_remediation_closure.py::test_an_action_needs_an_owner_a_due_date_and_a_link`, `::test_closing_without_validation_evidence_is_refused`, `::test_the_action_owner_cannot_validate_their_own_action`, `::test_expired_or_tampered_validation_evidence_is_refused`. Imports never close an action: `integration/test_finding_import.py::test_import_never_closes_remediation`. |
| 12 | Workspace authorization is tested for sensitive resources | `integration/test_authz_matrix.py::test_authorization_matrix` (every workspace route × anonymous, non-member, another workspace's owner and each role), `::test_non_member_cannot_distinguish_existing_from_missing`, `::test_denied_requests_do_not_mutate`, `::test_every_workspace_route_is_in_matrix` (the coverage guard). `integration/test_download_headers.py::test_restricted_files_need_assessor_or_owner`. `integration/test_workspace_deletion.py::test_only_owners_can_preview_or_delete`. |
| 13 | Reports reflect actual records | `integration/test_reports.py::test_report_numbers_equal_database_counts`, `::test_overview_tiles_equal_list_counts`, `::test_an_empty_workspace_reports_zeros`. Playwright: "overview figures link to lists with the same count …", and the full journey (the risk's CSV row shows the supported reduction and the active acceptance just made). |
| 14 | Audit events record material changes without exposing evidence content | `integration/test_audit.py` (append-only even for the owner, no passwords or tokens), `integration/test_canary_evidence_absent.py::test_canary_evidence_absent` (a canary inside uploaded files never reaches logs, the audit trail, API responses or the database), `integration/test_reports.py::test_no_evidence_content_or_restricted_filename_in_any_export`, `integration/test_register.py::test_mutations_are_audited_without_free_text`, `integration/test_finding_import.py::test_import_is_audited_with_hash_and_counts_only`, `integration/test_workspace_deletion.py::test_owner_deletes_everything_of_one_workspace_and_nothing_else` (the deletion's audit row holds counts only and outlives the workspace). The CI `containers` job greps every container log for secrets and the canary. |
| 15 | Clean Docker Compose setup works from a clean clone | `scripts/demo.sh`, verified from a fresh clone (M9, see below). The CI `containers` job builds and runs the stack from the checked-out tree with a generated `.env`, then runs Playwright and Schemathesis through nginx. |

## Clean clone (M9)

`scripts/demo.sh` was run in a fresh `git clone` of the repository, under a separate Compose project name and web port. It:
* generated `.env`;
* built every image and reached readiness;
* seeded both demo workspaces.

A demo owner then signed in and the seeded register was checked (see the M9 pull request for the run).

## Threat review (M9)

Every threat in [threat-model.md](threat-model.md) (T1–T21) has an implemented control with a named test. Residual risk is listed in [limitations.md](limitations.md), in particular:
* the checksum is integrity support, not authenticity;
* verification happens on request, not on a schedule;
* there is no antivirus scanning of evidence;
* the deployment is local only, with no TLS.
