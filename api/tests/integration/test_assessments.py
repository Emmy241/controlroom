"""Assessments, test records and conclusions through the API (M5, PLAN §1.7, ADR-005)."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select

from app.db import Database
from app.domain.effectiveness import add_months
from app.models import AuditEvent
from tests.integration.assessment_support import RATIONALE, Assurance, make_assurance
from tests.integration.conftest import World
from tests.integration.evidence_support import today

pytestmark = pytest.mark.integration


@pytest.fixture
def s(world: World) -> Assurance:
    return make_assurance(world)


def codes(resp: Any) -> set[str]:
    assert resp.status_code == 422, resp.text
    return {v["code"] for v in resp.json()["detail"]}


def test_a_new_control_is_not_tested_never_assessed(s: Assurance) -> None:
    control = s.control()
    e = s.effectiveness(control["id"])
    assert e["state"] == "not_tested"
    assert e["reason"] == "never_assessed"
    assert e["label"] == "Not tested (never assessed)"
    listed = s.team.viewer.get(f"{s.base}/controls").json()["items"][0]["effectiveness"]
    assert listed["state"] == "not_tested"


def test_create_and_record_tests_bound_to_evidence(s: Assurance) -> None:
    version = s.evidence_version()
    a = s.new_assessment()
    assert a["status"] == "planned"
    assert a["ref"].startswith("ASM-")
    assert a["eligibility"]["design"]["effective"]  # nothing recorded yet
    resp = s.add_test(a["id"], evidence_version_ids=[version])
    assert resp.status_code == 201, resp.text
    detail = resp.json()
    assert detail["status"] == "in_progress"
    (test,) = detail["tests"]
    assert test["ref"].startswith("TST-")
    assert test["performed_by"]["user_id"] == str(s.team.assessor.id)
    (bound,) = test["evidence"]
    assert bound["version_id"] == version
    assert bound["sha256_at_binding"] and len(bound["sha256_at_binding"]) == 64
    assert bound["integrity"] == "verified"  # re-verified against storage at binding
    assert detail["eligibility"]["design"]["effective"] == []


def test_conclude_effective_derives_effectiveness_and_validity(s: Assurance) -> None:
    control = s.control()
    concluded, _ = s.effective_assessment(control["id"])
    assert concluded["status"] == "concluded"
    assert concluded["eligibility"] is None
    period_end = (today() - timedelta(days=1)).isoformat()
    assert concluded["valid_until"] == add_months(today() - timedelta(days=1), 12).isoformat()
    assert concluded["period_end"] == period_end
    e = s.effectiveness(control["id"])
    assert (e["state"], e["design"], e["operating"], e["label"]) == (
        "effective",
        "effective",
        "effective",
        "Effective",
    )
    assert e["assessment_ref"] == concluded["ref"]
    detail = s.team.viewer.get(f"{s.base}/controls/{control['id']}").json()
    assert [a["ref"] for a in detail["assessments"]] == [concluded["ref"]]


def test_effectiveness_supports_a_residual_reduction(s: Assurance) -> None:
    control = s.control()
    risk = s.team.owner.post(
        f"{s.base}/risks",
        json={
            "title": "Stale privileged access",
            "scenario": "A leaver keeps admin access",
            "threat": "Former staff",
            "vulnerability": "Slow deprovisioning",
            "impact_description": "Unauthorised changes",
            "owner_user_id": str(s.team.owner.id),
            "treatment": "mitigate",
            "review_date": str(today() + timedelta(days=200)),
        },
    ).json()
    s.team.owner.post(f"{s.base}/risks/{risk['id']}/controls", json={"control_id": control["id"]})
    for kind, likelihood in (("inherent", 5), ("residual", 1)):
        rated = s.team.contributor.post(
            f"{s.base}/risks/{risk['id']}/ratings",
            json={
                "kind": kind,
                "likelihood": likelihood,
                "impact": 5,
                "rationale": "Rated in the quarterly workshop.",
            },
        )
        assert rated.status_code == 201, rated.text

    def reduction() -> str:
        body = s.team.viewer.get(f"{s.base}/risks/{risk['id']}").json()
        assert body["controls"][0]["effectiveness"]["state"] in ("not_tested", "effective")
        return str(body["ratings"]["reduction"]["state"])

    assert reduction() == "unsupported"  # not tested never supports a reduction
    s.effective_assessment(control["id"])
    assert reduction() == "supported"


def test_operating_effective_needs_design_effective(s: Assurance) -> None:
    version = s.evidence_version()
    a = s.new_assessment()
    s.add_test(a["id"], evidence_version_ids=[version])
    s.add_test(a["id"], kind="operating", evidence_version_ids=[version])
    resp = s.conclude(a["id"], "partially_effective", "effective")
    assert "operating_needs_design_effective" in codes(resp)
    assert s.team.viewer.get(f"{s.base}/assessments/{a['id']}").json()["status"] == "in_progress"


def test_design_ineffective_forces_operating_not_tested(s: Assurance) -> None:
    a = s.new_assessment()
    s.add_test(a["id"], result="fail")
    s.add_test(a["id"], kind="operating", result="fail")
    assert "design_gates_operating" in codes(s.conclude(a["id"], "ineffective", "ineffective"))
    resp = s.conclude(a["id"], "ineffective", "not_tested")
    assert resp.status_code == 200, resp.text
    e = s.effectiveness(resp.json()["control"]["id"])
    assert (e["state"], e["label"]) == ("ineffective", "Ineffective")


def test_effective_needs_bound_evidence_and_a_passing_test(s: Assurance) -> None:
    a = s.new_assessment()
    assert "no_performed_test" in codes(s.conclude(a["id"], "effective", "not_tested"))
    s.add_test(a["id"])  # passed, but no evidence bound
    assert "no_bound_evidence" in codes(s.conclude(a["id"], "effective", "not_tested"))
    s.add_test(a["id"], result="not_performed", sample_size=0)
    assert "no_bound_evidence" in codes(s.conclude(a["id"], "effective", "not_tested"))


def test_a_failed_test_refuses_effective_but_allows_partial(s: Assurance) -> None:
    version = s.evidence_version()
    a = s.new_assessment()
    s.add_test(a["id"], evidence_version_ids=[version])
    s.add_test(a["id"], result="fail", evidence_version_ids=[version])
    assert "failed_test" in codes(s.conclude(a["id"], "effective", "not_tested"))
    resp = s.conclude(a["id"], "partially_effective", "not_tested")
    assert resp.status_code == 200, resp.text
    e = s.effectiveness(resp.json()["control"]["id"])
    assert e["state"] == "not_tested"  # partially effective design, operating not tested
    assert e["reason"] == "operating_not_tested"
    assert e["design"] == "partially_effective"


def test_exceptions_need_a_rationale_and_are_labelled(s: Assurance) -> None:
    version = s.evidence_version()
    a = s.new_assessment()
    s.add_test(a["id"], evidence_version_ids=[version])
    s.add_test(
        a["id"], kind="operating", result="pass_with_exceptions", evidence_version_ids=[version]
    )
    assert "exception_rationale_missing" in codes(s.conclude(a["id"], "effective", "effective"))

    b = s.new_assessment()
    s.add_test(b["id"], evidence_version_ids=[version])
    s.add_test(
        b["id"],
        kind="operating",
        result="pass_with_exceptions",
        exception_rationale="Isolated delay; the leaver had no access in that window.",
        evidence_version_ids=[version],
    )
    resp = s.conclude(b["id"], "effective", "effective")
    assert resp.status_code == 200, resp.text
    assert resp.json()["with_exceptions"] is True
    e = s.effectiveness(resp.json()["control"]["id"])
    assert (e["state"], e["label"]) == ("effective", "Effective, with exceptions")


def test_rationale_is_required_for_every_real_conclusion(s: Assurance) -> None:
    version = s.evidence_version()
    a = s.new_assessment()
    s.add_test(a["id"], evidence_version_ids=[version])
    resp = s.conclude(a["id"], "effective", "not_tested", design_rationale="too short")
    assert "rationale_required" in codes(resp)


def test_metadata_only_attestation_counts_as_bound_evidence(s: Assurance) -> None:
    evidence = s.team.create(source_kind="attestation")
    note = s.team.contributor.post(
        f"{s.team.base}/{evidence['id']}/versions/metadata-only",
        json={"note": "Badge log inspected on site for the whole quarter."},
    )
    version = note.json()["versions"][0]["id"]
    a = s.new_assessment()
    s.add_test(a["id"], evidence_version_ids=[version])
    bound = s.team.viewer.get(f"{s.base}/assessments/{a['id']}").json()["tests"][0]["evidence"]
    assert bound[0]["has_file"] is False and bound[0]["sha256_at_binding"] is None
    assert s.conclude(a["id"], "effective", "not_tested").status_code == 200


def test_expired_assessment_is_not_tested_expired(s: Assurance) -> None:
    control = s.control()
    # A period that ended 13 months ago: valid until period end + 12 months, so expired now.
    concluded, _ = s.effective_assessment(control["id"], start_days=-500, end_days=-400)
    assert concluded["expired"] is True
    e = s.effectiveness(control["id"])
    assert (e["state"], e["reason"]) == ("not_tested", "expired")
    assert e["design"] == "not_tested" and e["operating"] == "not_tested"
    assert e["label"] == "Not tested (assessment expired)"


def test_the_latest_current_assessment_decides(s: Assurance) -> None:
    control = s.control()
    s.effective_assessment(control["id"])
    later = s.new_assessment(control["id"])
    s.add_test(later["id"], result="fail")
    assert s.conclude(later["id"], "ineffective", "not_tested").status_code == 200
    assert s.effectiveness(control["id"])["state"] == "ineffective"


def test_concluded_assessments_and_their_tests_are_immutable(s: Assurance) -> None:
    concluded, version = s.effective_assessment()
    assert s.conclude(concluded["id"], "not_tested", "not_tested").status_code == 409
    again = s.add_test(concluded["id"], evidence_version_ids=[version])
    assert again.status_code == 409
    detail = s.team.viewer.get(f"{s.base}/assessments/{concluded['id']}").json()
    assert len(detail["tests"]) == 2


def test_self_assessment_is_blocked_and_audited(s: Assurance, database: Database) -> None:
    version = s.evidence_version()
    control = s.control(owner=s.team.assessor)
    a = s.new_assessment(control["id"])
    s.add_test(a["id"], evidence_version_ids=[version])
    detail = s.team.assessor.get(f"{s.base}/assessments/{a['id']}").json()
    assert detail["caller_is_control_owner"] is True
    resp = s.conclude(a["id"], "effective", "not_tested")
    assert resp.status_code == 403
    assert "Self-assessment" in resp.json()["detail"]
    with database.session_factory() as db:
        denied = db.scalars(
            select(AuditEvent).where(
                AuditEvent.resource_id == a["id"], AuditEvent.action == "assessment.conclude"
            )
        ).all()
    assert [(e.outcome.value, e.details["reason"]) for e in denied] == [
        ("denied", "self-assessment")
    ]
    # Another assessor-or-owner may conclude it.
    assert s.conclude(a["id"], "effective", "not_tested", actor=s.team.owner).status_code == 200


@pytest.mark.parametrize(
    "field",
    [
        "effectiveness",
        "status",
        "valid_until",
        "concluded_by",
        "design_conclusion",
        "workspace_id",
    ],
)
def test_derived_and_privileged_fields_cannot_be_sent(s: Assurance, field: str) -> None:
    control = s.control()
    resp = s.team.assessor.post(
        f"{s.base}/assessments",
        json={
            "control_id": control["id"],
            "period_start": str(today() - timedelta(days=30)),
            "period_end": str(today()),
            "assessor_user_id": str(s.team.assessor.id),
            field: "effective",
        },
    )
    assert resp.status_code == 422


@pytest.mark.parametrize("field", ["effectiveness", "performed_by", "status"])
def test_test_records_and_conclusions_forbid_extra_fields(s: Assurance, field: str) -> None:
    a = s.new_assessment()
    extra: dict[str, Any] = {field: "effective"}
    assert s.add_test(a["id"], **extra).status_code == 422
    resp = s.conclude(a["id"], "not_tested", "not_tested", **extra)
    assert resp.status_code == 422


@pytest.mark.parametrize("path", ["controls", "controls/{c}"])
def test_controls_never_accept_an_effectiveness(s: Assurance, path: str) -> None:
    control = s.control()
    body = {"effectiveness": "effective"}
    if path == "controls":
        fields = ("title", "statement", "objective", "type", "nature", "frequency")
        resp = s.team.owner.post(
            f"{s.base}/controls",
            json={
                **{k: control[k] for k in fields},
                "owner_user_id": str(s.team.contributor.id),
                **body,
            },
        )
    else:
        resp = s.team.owner.patch(f"{s.base}/controls/{control['id']}", json=body)
    assert resp.status_code == 422
    assert s.effectiveness(control["id"])["state"] == "not_tested"


def test_test_dates_are_checked(s: Assurance) -> None:
    a = s.new_assessment()
    future = s.add_test(a["id"], performed_at=str(today() + timedelta(days=1)))
    assert future.status_code == 422
    early = s.add_test(a["id"], performed_at=str(today() - timedelta(days=200)))
    assert early.status_code == 422
    assert "before the assessment period" in early.json()["detail"]


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"result": "pass", "exceptions_count": 2}, "pass has no exceptions"),
        ({"result": "pass_with_exceptions", "exceptions_detail": ""}, "exceptions_count"),
        ({"sample_size": 50, "population_size": 10}, "cannot exceed"),
        ({"sample_size": 0}, "at least 1"),
    ],
)
def test_inconsistent_test_records_are_refused(
    s: Assurance, overrides: dict[str, Any], message: str
) -> None:
    a = s.new_assessment()
    resp = s.add_test(a["id"], **overrides)
    assert resp.status_code == 422
    assert message in resp.text


def test_assessor_must_be_able_to_assess(s: Assurance) -> None:
    control = s.control()
    resp = s.assessment(control["id"], assessor=s.team.contributor)
    assert resp.status_code == 422
    assert s.assessment(control["id"], assessor=s.team.outsider).status_code == 422


def test_archived_controls_cannot_be_assessed(s: Assurance) -> None:
    control = s.control()
    s.team.owner.post(f"{s.base}/controls/{control['id']}/archive")
    assert s.assessment(control["id"]).status_code == 422


def test_foreign_ids_behave_like_missing_ones(s: Assurance, world: World) -> None:
    other = make_assurance(world, "globex")
    foreign_control = other.control()
    foreign_version = other.evidence_version()
    foreign_assessment = other.new_assessment(foreign_control["id"])
    assert s.assessment(foreign_control["id"]).status_code == 404
    mine = s.new_assessment()
    assert s.add_test(mine["id"], evidence_version_ids=[foreign_version]).status_code == 404
    for path in (
        f"{s.base}/assessments/{foreign_assessment['id']}",
        f"{s.base}/assessments?control_id={foreign_control['id']}",
    ):
        resp = s.team.owner.get(path)
        assert resp.status_code in (200, 404)
        if resp.status_code == 200:
            assert resp.json()["items"] == []
    assert s.add_test(foreign_assessment["id"]).status_code == 404


def test_list_filters_by_control_and_status(s: Assurance) -> None:
    control = s.control()
    concluded, _ = s.effective_assessment(control["id"])
    s.new_assessment()
    listed = s.team.viewer.get(f"{s.base}/assessments").json()
    assert listed["total"] == 2
    by_control = s.team.viewer.get(f"{s.base}/assessments?control_id={control['id']}").json()
    assert [a["ref"] for a in by_control["items"]] == [concluded["ref"]]
    planned = s.team.viewer.get(f"{s.base}/assessments?status=planned").json()
    assert planned["total"] == 1 and planned["items"][0]["status"] == "planned"


def test_audit_details_hold_no_free_text(s: Assurance, database: Database) -> None:
    concluded, _ = s.effective_assessment()
    with database.session_factory() as db:
        events = db.scalars(
            select(AuditEvent).where(AuditEvent.resource_id == concluded["id"])
        ).all()
    actions = [e.action for e in events]
    assert actions.count("assessment.test_record_add") == 2
    assert "assessment.create" in actions and "assessment.conclude" in actions
    text = repr([e.details for e in events])
    for free in (RATIONALE, "Inspect the review records", "recorded decision"):
        assert free not in text
