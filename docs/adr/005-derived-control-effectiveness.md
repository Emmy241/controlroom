# ADR-005: Control effectiveness is derived, never typed in

Status: Accepted (M0 design in PLAN §1.7), implemented in M5 (2026-11-30).

## Context

The SPEC says a control is not effective merely because a policy document exists. It requires:
* design and operating effectiveness kept separate;
* not-tested controls never represented as effective;
* test records with a procedure, population and sample, expected and observed results, exceptions and a conclusion.

If effectiveness were an editable field, one PATCH could turn an untested control "green". Every report and every "supported reduction" would then rest on an assertion, not on evidence (threat model T5).

## Decision

**No effectiveness column exists anywhere.**
* A control's current effectiveness is computed at read time from its concluded assessments.
* Request models forbid unknown fields, so sending `effectiveness` (or `status`, `valid_until`, `concluded_by` or `performed_by`) is a 422.

**Assessments** cover one control and one period, with an assessor (an assessor or owner) and a status: `planned → in_progress → concluded`.
* Recording the first test moves the status to `in_progress`.
* The design and operating conclusions are written once, at conclusion, each with a rationale.
* `valid_until` is the period end plus `workspaces.assessment_validity_months` (default 12).
* A concluded assessment is immutable.

**Test records** are append-only and can only be added while their assessment is open.
* Each records:
  * the kind (`design` or `operating`) and the procedure;
  * the population (description and size) and the sample (size and method);
  * the expected and observed results;
  * the exceptions (count, details, rationale) and a result (`pass`, `pass_with_exceptions`, `fail`, `not_performed`).
* `performed_by` is always the caller.
* Each test binds evidence versions (`test_evidence`) together with the SHA-256 the version had when bound.
* Bound file versions are re-hashed from storage at binding and again at conclusion. A mismatch or missing file refuses the binding, or refuses `effective` at conclusion.

**Conclusion rules** live in `domain/effectiveness.py`. They are pure and unit-tested as a rule table. `check_conclusion` returns every reason a proposal is refused:
1. Design `effective` needs a design test that passed (with or without exceptions) and has bound evidence.
2. Operating `effective` needs design `effective`, and an operating test that passed with a sample of at least 1, a population description and bound evidence.
3. A pass with exceptions allows `effective` only with an exception rationale. It then reads "Effective, with exceptions".
4. Evidence that had expired on the day the test was performed, or that failed its integrity check, refuses `effective`.
5. A design that is `ineffective` forces operating `not_tested`.

Also:
* A design that is `not_tested` forces operating `not_tested`, because operating effectiveness cannot be judged without a design conclusion.
* Any conclusion other than `not_tested` needs a rationale of at least 20 characters and at least one *performed* test of that kind.
* A failed test of a kind refuses `effective` for that kind. The honest options are `partially_effective`, `ineffective` or a new assessment.

**Separation of duties** lives in `domain/sod.py`. The control's owner cannot conclude its assessment (PLAN Q4: blocked, not labelled).
* The API returns 403 "self-assessment" and audits the attempt as `denied`.
* The UI shows the reason instead of the form.

**Current effectiveness.** The latest concluded assessment with `valid_until ≥ today` decides; "today" is in the workspace's timezone.
* **No concluded assessment:** `not_tested`, reason `never_assessed`.
* **Only expired assessments:** `not_tested`, reason `expired`.
* **A bound file whose latest verification is not a match:** design and operating `effective` or `partially_effective` drop to `not_tested`, with reason `integrity_failed`. The assessment itself is unchanged but flagged.
* **Design `ineffective`:** the control is `ineffective`.
* **Otherwise:** the operating conclusion decides. Design `effective` with operating `not_tested` is `not_tested`, with reason `operating_not_tested`.

The server also returns the wording (`label`), so the UI can never phrase a not-tested state as effective.

**The risk register uses it.** A residual band below the inherent band is "supported" only when every linked control is currently `effective`. A control that is not tested, partially effective or ineffective makes the reduction "unsupported" (ADR-006).

**The database repeats what it can:**
* **CHECK constraints:**
  * operating `effective` needs design `effective`;
  * design `ineffective`/`not_tested` forces operating `not_tested`;
  * a rationale is required for every real conclusion;
  * an open assessment has no conclusion;
  * concluded fields are all set together;
  * test records are internally consistent (a pass has no exceptions, a pass with exceptions has details, a performed test has a sample).
* **Guard triggers:**
  * `effective` needs a passing test of that kind with bound evidence (operating: sampled, with a population);
  * a concluded assessment, its tests and its bindings never change;
  * `sha256_at_binding` must equal the version's hash;
  * a bound evidence version cannot be deleted unless its test record or its whole workspace is being deleted.
* **Runtime grants:** `test_records` and `test_evidence` are append-only for the runtime role (ADR-004).

## Consequences

* An untested, expired or integrity-failed control cannot appear effective in the API, the UI or the risk view. M7 reports count only current `effective`.
* **No corrections in place.** A mistaken test record cannot be edited or removed; the conclusion must account for it, or a new assessment is started. This is the price of an immutable audit chain (limitations).
* **No scheduler (ADR-001).** Integrity is re-checked at binding, at conclusion and whenever someone presses "Verify checksum". A file swapped later is flagged on the next verification, not instantly.
* **Evidence an assessment relied on cannot be deleted.** Supersede it with a new version instead (ADR-007).
* **Tests:**
  * `tests/unit/test_effectiveness_rules.py`: the rule table, positive and negative; derivation; validity arithmetic; labels; SoD;
  * `test_assessments.py`, `test_expired_evidence_blocks_effective.py` and `test_assessment_integrity.py`;
  * `test_assessment_db_backstops.py`: the CHECKs and triggers, bypassing the API as the schema owner;
  * the authorisation matrix;
  * `test_seed_demo.py`: the API agrees with the seeded scenarios, and `test_seed_expectations.py` keeps the web test in step.
