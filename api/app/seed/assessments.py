"""Synthetic Northwind assessments (PLAN §4): one control in every effectiveness state, all
recorded through the same audited services and rules as the API. The assessor is Dana; the
controls belong to Sam, so no conclusion is a self-assessment.

`EXPECTED` is what the API and the UI must show for each seeded control. The seed test checks
the API against it, and the web test renders the same states.
"""

from __future__ import annotations

from datetime import date, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from app.evidence.store import EvidenceStore
from app.models import Assessment, Control, Evidence, EvidenceVersion, User, Workspace
from app.seed.register import CONTROLS
from app.services import assessments as svc
from app.services import evidence as evidence_svc

TITLES = {spec["key"]: spec["title"] for spec in CONTROLS}

# control key -> (state, reason, label)
EXPECTED: dict[str, tuple[str, str | None, str]] = {
    "authz": ("effective", None, "Effective"),
    "mfa": ("effective", None, "Effective, with exceptions"),
    "access_review": ("ineffective", None, "Ineffective"),
    "supplier": (
        "not_tested",
        "operating_not_tested",
        "Not tested (operating effectiveness not tested)",
    ),
    "backup": ("not_tested", "expired", "Not tested (assessment expired)"),
    "logging": ("not_tested", "never_assessed", "Not tested (never assessed)"),
}


def _test(kind: str, result: str, performed_at: date, **overrides: Any) -> dict[str, Any]:
    design = kind == "design"
    body: dict[str, Any] = {
        "kind": kind,
        "procedure": (
            "Walk through the configuration and its change history with the control owner."
            if design
            else "Re-perform the control for a random sample from the period."
        ),
        "population_description": (
            "The control's configuration" if design else "Every occurrence in the period"
        ),
        "population_size": None if design else 120,
        "sample_size": 1 if design else 25,
        "sampling_method": "Walkthrough" if design else "Random selection",
        "expected_result": "Operates as the control statement describes",
        "observed_result": "Operated as described",
        "exceptions_count": 0,
        "exceptions_detail": "",
        "exception_rationale": "",
        "result": result,
        "performed_at": performed_at,
    }
    body.update(overrides)
    return body


def seed_assessments(
    db: DbSession, workspace: Workspace, store: EvidenceStore, *, assessor: User
) -> bool:
    """Returns False (and does nothing) when the workspace already has assessments, or has no
    seeded register or evidence to assess."""
    if db.scalar(
        select(func.count()).select_from(Assessment).where(Assessment.workspace_id == workspace.id)
    ):
        return False
    controls = {
        key: db.scalar(
            select(Control).where(Control.workspace_id == workspace.id, Control.title == title)
        )
        for key, title in TITLES.items()
    }
    evidence = {
        e.title: e
        for e in db.scalars(select(Evidence).where(Evidence.workspace_id == workspace.id))
    }
    if any(c is None for c in controls.values()) or not evidence:
        return False
    current = evidence_svc.current_versions(db, [e.id for e in evidence.values()])

    def version(title: str) -> list[EvidenceVersion]:
        return [current[evidence[title].id]]

    today = evidence_svc.today(workspace)

    def days(n: int) -> date:
        return today + timedelta(days=n)

    def assess(
        key: str,
        start: int,
        end: int,
        tests: list[tuple[dict[str, Any], list[EvidenceVersion]]],
        conclusion: tuple[str, str] | None,
    ) -> None:
        control = controls[key]
        assert control is not None  # noqa: S101 - checked above
        a = svc.create(
            db,
            actor=assessor,
            workspace=workspace,
            control=control,
            period_start=days(start),
            period_end=days(end),
            assessor_user_id=assessor.id,
        )
        for data, versions in tests:
            svc.add_test(
                db,
                actor=assessor,
                workspace=workspace,
                assessment=a,
                data=data,
                evidence_version_ids=[v.id for v in versions],
                store=store,
            )
        if conclusion is not None:
            design, operating = conclusion
            svc.conclude(
                db,
                actor=assessor,
                workspace=workspace,
                assessment=a,
                design=design,
                design_rationale=f"Design {design.replace('_', ' ')}: based on the recorded tests.",
                operating=operating,
                operating_rationale=(
                    None
                    if operating == "not_tested"
                    else f"Operating {operating.replace('_', ' ')}: based on the sample."
                ),
                store=store,
            )

    report = version("API authorization test results")
    assess(
        "authz",
        -90,
        -1,
        [
            (_test("design", "pass", days(-2)), report),
            (_test("operating", "pass", days(-2)), report),
        ],
        ("effective", "effective"),
    )
    mfa = version("MFA enforcement setting")
    assess(
        "mfa",
        -90,
        -1,
        [
            (_test("design", "pass", days(-3)), mfa),
            (
                _test(
                    "operating",
                    "pass_with_exceptions",
                    days(-3),
                    exceptions_count=1,
                    exceptions_detail="One break-glass account signed in with a one-time code.",
                    exception_rationale="A documented break-glass use, reviewed the same day.",
                ),
                mfa,
            ),
        ],
        ("effective", "effective"),
    )
    access = version("Quarterly access review of payment systems")
    assess(
        "access_review",
        -90,
        -1,
        [
            (
                _test(
                    "design",
                    "fail",
                    days(-4),
                    observed_result="Two systems were missing from the review scope.",
                ),
                access,
            )
        ],
        ("ineffective", "not_tested"),
    )
    assess(
        "supplier",
        -365,
        -1,
        [(_test("design", "pass", days(-5)), version("Card processor security letter"))],
        ("effective", "not_tested"),
    )
    restore = version("Backup restore test of the orders database")
    assess(
        "backup",
        -760,
        -400,  # valid until period end + 12 months: expired about a month ago
        [
            (_test("design", "pass", days(-395)), restore),
            (_test("operating", "pass", days(-395), sample_size=1, population_size=12), restore),
        ],
        ("effective", "effective"),
    )
    assess("logging", -30, 30, [(_test("design", "pass", days(-1)), report)], None)
    return True
