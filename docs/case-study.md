# Case study: evidence swapped after sign-off

> **Synthetic data.** The workspace, people and files below were made up for this write-up on a local stack, and the workspace was then deleted. No real organisation's evidence was used. The regression test that proves each step runs in CI: `api/tests/integration/test_assessment_integrity.py::test_case_study_evidence_swapped_after_sign_off`.

## The situation

A payments team runs a quarterly privileged access review: system owners recertify every privileged account on the payment systems.

* **The control** (`CTL-001`, "Quarterly privileged access review") is owned by a member of the platform team.
* **The evidence** (`EVD-001`) is the Q3 export from the identity provider. One row says the service account `svc-batch` on `payments-db` was **revoked**.
* **An assessor**, who does not own the control, records a design test and an operating test (25 sampled accounts). Both tests are bound to `EVD-001` v1, and the assessor concludes design and operating **effective**.
* The control now reads **Effective** on the Overview. The residual rating of the risk it mitigates relies on that, and so does any acceptance of that residual.

## The threat (T7 in the threat model)

After sign-off, someone with write access to the evidence wants the record to say something else. Perhaps `svc-batch` was never actually revoked, and an incident review is coming. They replace the file so that it says **keep**.

If that worked silently, the organisation would hold **false assurance**:
* a control reported effective on the strength of a file nobody tested;
* a residual risk rating, and possibly an approved acceptance, standing on that claim;
* nothing in the record to show anything changed.

The contributor has three ways to try.

## 1. Through the application: upload a "corrected" file

Uploads never overwrite anything. The new file becomes **v2**, with its own SHA-256. The assessment's test records are bound to **v1 and v1's hash** (`sha256_at_binding`), so v2 inherits none of the sign-off. The evidence page says which tests rely on which version.

![v2 uploaded after sign-off; the tests still rely on v1](screenshots/case-study-new-version.png)

**Deleting** the examined evidence instead is refused: a version bound to a test record blocks deletion. The dry run returns the reason and no confirm token (ADR-007).

## 2. In the database: rewrite v1's hash or storage key

`evidence_versions`, `evidence_verifications`, `test_records` and `test_evidence` are append-only:
* guard triggers refuse `UPDATE` and `DELETE` for every role, the schema owner included;
* the API's runtime role has no `UPDATE` or `DELETE` grants on them at all (ADR-004).

The binding also stores the hash it saw, and the database refuses a binding whose hash differs from the version's (`test_binding_hash_must_match_the_version`).

## 3. On disk: overwrite the stored file

Someone with access to the evidence volume can change the bytes. ControlRoom cannot prevent that, so it makes it **visible**. Files are re-hashed:
* when they are bound to a test;
* when an assessment is concluded;
* whenever anyone presses **Verify checksum**.

There is no scheduler, so this happens on request (ADR-001). The first verification after the swap records a **mismatch**. From then on:
* the assessment is flagged **Evidence integrity check failed**;
* every bound version shows **Integrity check failed**;
* the control reads **Not tested (evidence integrity failed)** everywhere: on the Overview, in the lists and in the reports. The residual reduction it supported becomes unsupported.

The conclusion record itself is never rewritten. The audit trail holds an `evidence.verify` event with outcome `failure`, the expected hash (the one signed off) and the computed one.

![The concluded assessment, flagged after the file was swapped on disk](screenshots/case-study-flagged.png)

## Mitigations, in one place

| Mitigation | Where |
|---|---|
| Versions are immutable; a new file is a new version | ADR-003, `evidence_versions` triggers and grants |
| Tests bind an exact version **and its hash** | ADR-005, `test_evidence.sha256_at_binding`, checked by the database |
| Bound evidence cannot be deleted | ADR-007 blocking reason, DB guard |
| Re-verification at binding, at conclusion and on request | `services/evidence.py`, `services/assessments.py` |
| An integrity failure stops the control reading as effective | `domain/effectiveness.py` (`current_effectiveness`) |
| Every verification is audited with both hashes | `evidence.verify` audit event |

## What this does not cover

* **A checksum is integrity support, not authenticity.** Someone who controls both the volume and the database owner account could replace a file *and* its recorded hash. There is no signing and no trusted timestamp (limitations, ADR-003).
* **Detection waits for the next verification.** A swap on disk is invisible until someone verifies, binds or concludes. An organisation relying on this would schedule verification outside ControlRoom.

## Verification

* **Regression test:** `test_case_study_evidence_swapped_after_sign_off` walks all three routes: the API upload, SQL as the schema owner, and an overwrite on disk followed by verification. It asserts each outcome above.
* **Related tests in the same file:** a tampered file cannot be bound; a file swapped before conclusion refuses "effective"; tampering after conclusion flags the assessment.
* **Database backstops:** `test_assessment_db_backstops.py` and `test_evidence_integrity.py::test_versions_and_verifications_are_immutable_even_for_the_owner`.
* **Web:** `assessments.test.tsx` ("shows a concluded assessment as final and flags failed integrity").
