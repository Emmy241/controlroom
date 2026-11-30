"""Stale evidence relied on (threat model T8, PLAN §1.7 rule 4): evidence whose review date
had passed when the test was performed cannot support an `effective` conclusion."""

from __future__ import annotations

from datetime import timedelta

import pytest

from tests.integration.assessment_support import Assurance, make_assurance
from tests.integration.conftest import World
from tests.integration.evidence_support import today

pytestmark = pytest.mark.integration


@pytest.fixture
def s(world: World) -> Assurance:
    return make_assurance(world)


def _stale_version(s: Assurance) -> str:
    return s.evidence_version(
        collected_at=str(today() - timedelta(days=100)),
        review_by=str(today() - timedelta(days=10)),
    )


def test_expired_evidence_blocks_effective(s: Assurance) -> None:
    version = _stale_version(s)
    a = s.new_assessment()
    assert s.add_test(a["id"], evidence_version_ids=[version]).status_code == 201
    detail = s.team.viewer.get(f"{s.base}/assessments/{a['id']}").json()
    bound = detail["tests"][0]["evidence"][0]
    assert bound["expired_at_performance"] is True and bound["freshness"] == "expired"
    assert any("expired" in reason for reason in detail["eligibility"]["design"]["effective"])

    resp = s.conclude(a["id"], "effective", "not_tested")
    assert resp.status_code == 422
    (violation,) = [v for v in resp.json()["detail"] if v["code"] == "expired_evidence"]
    assert "had expired when the test was performed" in violation["message"]
    # A weaker, honest conclusion is still possible.
    assert s.conclude(a["id"], "partially_effective", "not_tested").status_code == 200


def test_evidence_current_when_performed_still_counts_after_it_expires(s: Assurance) -> None:
    version = _stale_version(s)
    a = s.new_assessment()
    performed = str(today() - timedelta(days=20))  # before the review date
    s.add_test(a["id"], evidence_version_ids=[version], performed_at=performed)
    detail = s.team.viewer.get(f"{s.base}/assessments/{a['id']}").json()
    bound = detail["tests"][0]["evidence"][0]
    assert bound["expired_at_performance"] is False and bound["freshness"] == "expired"
    assert s.conclude(a["id"], "effective", "not_tested").status_code == 200


def test_the_review_day_itself_is_not_expired(s: Assurance) -> None:
    version = s.evidence_version(
        collected_at=str(today() - timedelta(days=30)), review_by=str(today())
    )
    a = s.new_assessment()
    s.add_test(a["id"], evidence_version_ids=[version])
    assert s.conclude(a["id"], "effective", "not_tested").status_code == 200
