"""Overview and exports (M7). Every figure is computed on demand from records
(`routers/snapshot.py`); nothing is cached or stored.

* Everything here needs only `workspace.read`: viewers can export (PLAN §1.3). Non-members get
  404 like every workspace route.
* Every export is audited (`report.export`) with its kind, format and row counts.
* Downloads are attachments with `nosniff`, `default-src 'none'; sandbox` and `no-store`.
  Markdown escapes all record text (`md_text`); CSV cells that could start a spreadsheet
  formula are neutralised (`csv_cell`).
* Exports contain no evidence content and no filenames, so restricted filenames cannot leak.
"""

from __future__ import annotations

import json
from datetime import date, datetime
from typing import Annotated, Any, Literal
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Query, Response
from sqlalchemy import select

from app import audit
from app.domain import effectiveness as rules
from app.domain import remediation as flow
from app.domain.matrix import ORDINAL_NOTE
from app.domain.rendering import csv_document, md_table, md_text
from app.models import AuditOutcome, User
from app.routers import snapshot
from app.schemas import (
    EFFECTIVENESS_NOTE,
    INTEGRITY_NOTE,
    TOOL_SEVERITY_NOTE,
    OverviewOut,
    RatingOut,
    TileOut,
    TopRiskOut,
)
from app.security.deps import DbDep, WorkspaceReader

router = APIRouter(prefix="/workspaces/{workspace_id}", tags=["reports"])

REPORT_VERSION = "1.0"
LIMITATIONS = [
    "Figures are computed from ControlRoom's records at the time shown; they are only as "
    "complete as those records.",
    "Ratings are ordinal judgements on a configured scale, not probabilities. No score is "
    "multiplied.",
    "A control counts as effective only with a current, concluded assessment whose evidence "
    "passed its integrity checks. Never assessed, expired and integrity-failed controls are "
    "reported as not tested.",
    "Checksums show stored evidence is unchanged since upload. They are integrity support, not "
    "proof of authenticity.",
    "Framework mappings are indicative only. This report is not a certification, audit opinion "
    "or statement of compliance.",
    "Archived risks and controls are excluded.",
]
DOWNLOAD_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; sandbox",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
}


def _rating_text(r: RatingOut | None) -> str:
    if r is None:
        return "Not rated"
    return (
        f"Likelihood {r.likelihood} ({r.likelihood_label}) × Impact {r.impact} "  # noqa: RUF001 - the UI's wording
        f"({r.impact_label}) → {r.band}"
    )


def _iso(d: date | None) -> str | None:
    return d.isoformat() if d else None


def _local(s: snapshot.Snapshot) -> datetime:
    return s.generated_at.astimezone(ZoneInfo(s.workspace.timezone))


def _audit(db: DbDep, user: User, s: snapshot.Snapshot, report: str, fmt: str, rows: int) -> None:
    audit.record(
        db,
        action="report.export",
        outcome=AuditOutcome.SUCCESS,
        actor_id=user.id,
        workspace_id=s.workspace.id,
        resource_type="report",
        resource_id=report,
        details={"report": report, "format": fmt, "rows": rows},
    )
    db.commit()


def _attachment(body: str, media_type: str, name: str) -> Response:
    return Response(
        content=body.encode("utf-8"),
        media_type=f"{media_type}; charset=utf-8",
        headers={**DOWNLOAD_HEADERS, "Content-Disposition": f'attachment; filename="{name}"'},
    )


def _filename(s: snapshot.Snapshot, kind: str, ext: str) -> str:
    return f"controlroom-{s.workspace.slug}-{kind}-{s.today.isoformat()}.{ext}"


def _owner_names(db: DbDep, s: snapshot.Snapshot) -> dict[Any, str]:
    users = {r.owner_user_id for r in s.risks} | {a.owner_user_id for a in s.actions}
    users |= {e.owner_user_id for e in s.evidence}
    if not users:
        return {}
    return {u.id: u.display_name for u in db.scalars(select(User).where(User.id.in_(users)))}


# --- Overview ------------------------------------------------------------------------------


def _tiles(s: snapshot.Snapshot) -> list[TileOut]:
    c = s.counts
    return [
        TileOut(key="unsupported_reductions", label="Unsupported risk reductions",
                count=c["unsupported_reductions"], list="risks",
                filter={"reduction": "unsupported"}),
        TileOut(key="actions_overdue", label="Overdue remediation actions",
                count=c["actions_overdue"], list="remediation", filter={"overdue": "true"}),
        TileOut(key="controls_effective", label="Controls effective (current)",
                count=c["controls_effectiveness"]["effective"], list="controls",
                filter={"effectiveness": "effective"}),
        TileOut(key="controls_tested", label="Controls tested (current)",
                count=c["controls_tested"], list="controls", filter={"effectiveness": "tested"}),
        TileOut(key="controls_not_tested", label="Controls not tested",
                count=c["controls_effectiveness"]["not_tested"], list="controls",
                filter={"effectiveness": "not_tested"}),
        TileOut(key="evidence_expired", label="Stale (expired) evidence",
                count=c["evidence_freshness"]["expired"], list="evidence",
                filter={"freshness": "expired"}),
        TileOut(key="evidence_due_soon", label="Evidence due for review soon",
                count=c["evidence_freshness"]["due_soon"], list="evidence",
                filter={"freshness": "due_soon"}),
        TileOut(key="acceptances_expiring", label="Acceptances expiring within 30 days",
                count=c["acceptances_expiring"], list="risks", filter={"acceptance": "expiring"}),
        TileOut(key="acceptances_pending", label="Acceptances awaiting a decision",
                count=c["acceptances_pending"], list="risks", filter={"acceptance": "requested"}),
    ]  # fmt: skip


def _top(s: snapshot.Snapshot) -> list[TopRiskOut]:
    out = []
    for r in s.top_risks():
        d = s.derived[r.id]
        assert d.ratings.residual is not None  # noqa: S101 - top risks are rated
        out.append(
            TopRiskOut(
                id=r.id,
                ref=r.ref,
                title=r.title,
                inherent_band=d.ratings.inherent.band if d.ratings.inherent else None,
                residual_band=d.ratings.residual.band,
                residual=_rating_text(d.ratings.residual),
                reduction=d.ratings.reduction.state,
                acceptance=d.acceptance.state,
            )
        )
    return out


@router.get("/overview", response_model=OverviewOut)
def overview(access: WorkspaceReader, db: DbDep) -> OverviewOut:
    s = snapshot.build(db, access.workspace)
    return OverviewOut(
        workspace=s.workspace.name,
        is_demo=s.workspace.is_demo,
        timezone=s.workspace.timezone,
        generated_at=_local(s),
        today=s.today,
        tiles=_tiles(s),
        top_risks=_top(s),
        controls_effectiveness=s.counts["controls_effectiveness"],
    )


# --- Executive report ----------------------------------------------------------------------


def executive(db: DbDep, s: snapshot.Snapshot) -> dict[str, Any]:
    names = _owner_names(db, s)
    controls = {c.id: c for c in s.controls}
    risks = {r.id: r for r in s.risks}
    return {
        "report": "executive",
        "report_version": REPORT_VERSION,
        "generated_at": _local(s).isoformat(),
        "timezone": s.workspace.timezone,
        "scope": {
            "workspace": s.workspace.name,
            "is_demo": s.workspace.is_demo,
            "excludes": "archived risks and controls",
        },
        "counts": s.counts,
        "top_risks": [t.model_dump(mode="json", exclude={"id"}) for t in _top(s)],
        "unsupported_reductions": [
            {
                "ref": r.ref,
                "title": r.title,
                "inherent": _rating_text(s.derived[r.id].ratings.inherent),
                "residual": _rating_text(s.derived[r.id].ratings.residual),
                "reason": s.derived[r.id].ratings.reduction.reason,
            }
            for r in s.risks
            if s.derived[r.id].reduction == "unsupported"
        ],
        "control_effectiveness": {
            "distribution": s.counts["controls_effectiveness"],
            "controls": [
                {
                    "ref": c.ref,
                    "title": c.title,
                    "state": s.effectiveness[c.id].state,
                    "label": rules.label(s.effectiveness[c.id]),
                    "assessment": s.effectiveness[c.id].assessment_ref,
                    "valid_until": _iso(s.effectiveness[c.id].valid_until),
                }
                for c in s.controls
            ],
        },
        "overdue_actions": [
            {
                "ref": a.ref,
                "title": a.title,
                "owner": names.get(a.owner_user_id, ""),
                "due_date": a.due_date.isoformat(),
                "days_overdue": (s.today - a.due_date).days,
                "risk": risks[a.risk_id].ref if a.risk_id in risks else None,
                "control": controls[a.control_id].ref if a.control_id in controls else None,
            }
            for a in s.actions
            if s.overdue(a)
        ],
        "stale_evidence": [
            {
                "ref": e.ref,
                "title": e.title,
                "source": e.source,
                "owner": names.get(e.owner_user_id, ""),
                "review_by": e.review_by.isoformat(),
                "freshness": s.freshness(e),
            }
            for e in s.evidence
            if s.freshness(e) in ("expired", "due_soon")
        ],
        "external_findings": [
            {
                "ref": f.ref,
                "title": f.title,
                "tool": f.source_tool,
                "tool_severity": f.severity,
                "status_in_source": f.status_in_source,
                "risk": risks[f.risk_id].ref if f.risk_id in risks else None,
            }
            for f in s.findings
            if f.status_in_source != "resolved"
        ],
        "notes": [ORDINAL_NOTE, EFFECTIVENESS_NOTE, INTEGRITY_NOTE, TOOL_SEVERITY_NOTE],
        "limitations": LIMITATIONS,
    }


def render_markdown(report: dict[str, Any]) -> str:
    counts = report["counts"]
    lines: list[str] = []
    add = lines.append
    add(f"# Executive risk and control assurance report: {md_text(report['scope']['workspace'])}")
    add("")
    if report["scope"]["is_demo"]:
        add("> **Demo data.** Synthetic records for demonstration only.")
        add("")
    add(
        f"Generated {md_text(report['generated_at'])} ({md_text(report['timezone'])}), report "
        f"format {md_text(report['report_version'])}. "
        f"Excludes {md_text(report['scope']['excludes'])}."
    )
    add("")
    add("## Summary")
    add("")
    eff = counts["controls_effectiveness"]
    fresh = counts["evidence_freshness"]
    lines += md_table(
        ["Measure", "Count"],
        [
            ("Risks in scope", counts["risks"]),
            ("Risks without a residual rating", counts["risks_unrated"]),
            ("Unsupported risk reductions", counts["unsupported_reductions"]),
            ("Risks currently accepted", counts["risks_accepted"]),
            ("Acceptances awaiting a decision", counts["acceptances_pending"]),
            ("Acceptances expiring within 30 days", counts["acceptances_expiring"]),
            ("Controls", counts["controls"]),
            ("Controls effective (current)", eff["effective"]),
            ("Controls partially effective", eff["partially_effective"]),
            ("Controls ineffective", eff["ineffective"]),
            ("Controls not tested", eff["not_tested"]),
            ("Open remediation actions", counts["actions_open"]),
            ("Overdue remediation actions", counts["actions_overdue"]),
            ("Evidence items", counts["evidence"]),
            ("Evidence expired", fresh["expired"]),
            ("Evidence due for review soon", fresh["due_soon"]),
            ("Evidence failing its integrity check", counts["evidence_integrity_failed"]),
        ],
    )
    add("")
    add("## Top risks by residual band")
    add("")
    if report["top_risks"]:
        lines += md_table(
            ["Risk", "Title", "Residual", "Reduction", "Acceptance"],
            [
                (t["ref"], t["title"], t["residual"], t["reduction"], t["acceptance"])
                for t in report["top_risks"]
            ],
        )
    else:
        add("No rated open risk.")
    add("")
    add("## Unsupported risk reductions")
    add("")
    if report["unsupported_reductions"]:
        lines += md_table(
            ["Risk", "Title", "Inherent", "Residual", "Why"],
            [
                (u["ref"], u["title"], u["inherent"], u["residual"], u["reason"])
                for u in report["unsupported_reductions"]
            ],
        )
    else:
        add("None.")
    add("")
    add("## Control effectiveness")
    add("")
    add(md_text(EFFECTIVENESS_NOTE))
    add("")
    lines += md_table(
        ["Control", "Title", "Current effectiveness", "Assessment", "Valid until"],
        [
            (c["ref"], c["title"], c["label"], c["assessment"] or "", c["valid_until"] or "")
            for c in report["control_effectiveness"]["controls"]
        ],
    )
    add("")
    add("## Overdue remediation actions")
    add("")
    if report["overdue_actions"]:
        lines += md_table(
            ["Action", "Title", "Owner", "Due", "Days overdue"],
            [
                (a["ref"], a["title"], a["owner"], a["due_date"], a["days_overdue"])
                for a in report["overdue_actions"]
            ],
        )
    else:
        add("None.")
    add("")
    add("## Stale evidence")
    add("")
    if report["stale_evidence"]:
        lines += md_table(
            ["Evidence", "Title", "Source", "Owner", "Review by", "Freshness"],
            [
                (e["ref"], e["title"], e["source"], e["owner"], e["review_by"], e["freshness"])
                for e in report["stale_evidence"]
            ],
        )
    else:
        add("None.")
    add("")
    add("## Imported findings not resolved in source")
    add("")
    if report["external_findings"]:
        lines += md_table(
            ["Finding", "Title", "Tool", "Tool severity", "Status in source", "Linked risk"],
            [
                (
                    f["ref"],
                    f["title"],
                    f["tool"],
                    f["tool_severity"],
                    f["status_in_source"],
                    f["risk"] or "not linked",
                )
                for f in report["external_findings"]
            ],
        )
    else:
        add("None.")
    add("")
    add("## Notes and limitations")
    add("")
    for item in [*report["notes"], *report["limitations"]]:
        add(f"* {md_text(item)}")
    add("")
    return "\n".join(lines)


@router.get(
    "/reports/executive",
    responses={200: {"content": {"application/json": {}, "text/markdown": {}}}},
)
def executive_report(
    access: WorkspaceReader,
    db: DbDep,
    format_: Annotated[Literal["json", "markdown"], Query(alias="format")] = "json",
) -> Response:
    s = snapshot.build(db, access.workspace)
    report = executive(db, s)
    rows = len(report["top_risks"]) + len(report["control_effectiveness"]["controls"])
    _audit(db, access.user, s, "executive", format_, rows)
    if format_ == "markdown":
        return _attachment(
            render_markdown(report), "text/markdown", _filename(s, "executive", "md")
        )
    return _attachment(
        json.dumps(report, ensure_ascii=False, indent=2),
        "application/json",
        _filename(s, "executive", "json"),
    )


# --- CSV exports ---------------------------------------------------------------------------

RISK_COLUMNS = [
    "ref", "title", "status", "treatment", "owner", "review_date",
    "inherent", "inherent_band", "residual", "residual_band", "rated_on_matrix_version",
    "reduction", "reduction_reason", "acceptance", "acceptance_expires_on",
    "controls", "open_actions", "overdue_actions",
]  # fmt: skip
EVIDENCE_COLUMNS = [
    "ref", "title", "source", "source_kind", "owner", "collected_at", "review_by",
    "freshness", "days_to_review", "confidentiality", "current_version", "integrity",
]  # fmt: skip


def risk_register_rows(db: DbDep, s: snapshot.Snapshot) -> list[list[object]]:
    names = _owner_names(db, s)
    controls = {c.id: c for c in s.controls}
    rows: list[list[object]] = []
    for r in s.risks:
        d = s.derived[r.id]
        linked = [controls[cid] for cid in s.links[r.id] if cid in controls]
        mine = [a for a in s.actions if a.risk_id == r.id]
        rows.append(
            [
                r.ref,
                r.title,
                r.status,
                r.treatment,
                names.get(r.owner_user_id, ""),
                r.review_date.isoformat(),
                _rating_text(d.ratings.inherent),
                d.ratings.inherent.band if d.ratings.inherent else "",
                _rating_text(d.ratings.residual),
                d.ratings.residual.band if d.ratings.residual else "",
                d.ratings.residual.matrix_version if d.ratings.residual else "",
                d.reduction,
                d.ratings.reduction.reason,
                d.acceptance.state,
                d.acceptance.expires_on.isoformat() if d.acceptance.expires_on else "",
                "; ".join(
                    f"{c.ref}: {rules.label(s.effectiveness[c.id])}"
                    for c in sorted(linked, key=lambda c: c.ref)
                ),
                sum(1 for a in mine if a.status not in flow.TERMINAL),
                sum(1 for a in mine if s.overdue(a)),
            ]
        )
    return rows


def evidence_rows(db: DbDep, s: snapshot.Snapshot) -> list[list[object]]:
    names = _owner_names(db, s)
    return [
        [
            e.ref,
            e.title,
            e.source,
            e.source_kind,
            names.get(e.owner_user_id, ""),
            e.collected_at.isoformat(),
            e.review_by.isoformat(),
            s.freshness(e),
            (e.review_by - s.today).days,
            e.confidentiality,
            s.current_versions[e.id].version_no if e.id in s.current_versions else "",
            s.integrity[e.id],
        ]
        for e in s.evidence
    ]


@router.get(
    "/reports/risk-register.csv",
    response_class=Response,
    responses={200: {"content": {"text/csv": {}}}},
)
def risk_register_csv(access: WorkspaceReader, db: DbDep) -> Response:
    s = snapshot.build(db, access.workspace)
    rows = risk_register_rows(db, s)
    _audit(db, access.user, s, "risk_register", "csv", len(rows))
    return _attachment(
        csv_document(RISK_COLUMNS, rows), "text/csv", _filename(s, "risk-register", "csv")
    )


@router.get(
    "/reports/evidence-freshness.csv",
    response_class=Response,
    responses={200: {"content": {"text/csv": {}}}},
)
def evidence_freshness_csv(access: WorkspaceReader, db: DbDep) -> Response:
    s = snapshot.build(db, access.workspace)
    rows = evidence_rows(db, s)
    _audit(db, access.user, s, "evidence_freshness", "csv", len(rows))
    return _attachment(
        csv_document(EVIDENCE_COLUMNS, rows), "text/csv", _filename(s, "evidence-freshness", "csv")
    )
