"""Finding import and use (M8, PLAN §5, ADR-008).

* **Two steps.** `preview` reads and validates the file and computes what would change; it
  writes nothing at all. `commit` repeats the same computation and applies it only with the
  preview's confirm token, which is bound to the caller, the file's SHA-256, the counts and
  the current state of that tool's findings (ADR-007 mechanism). If anything differs, the
  token is refused (409) and the caller previews again.
* **Honest re-import.** Matching is on (workspace, tool, key). A finding becomes `resolved`
  only when the file re-tested it; a known open finding the file did not re-test becomes
  `not_retested`, never fixed.
* **Imports never** rate a risk, change control effectiveness or close a remediation action.
  People link a finding to an asset or a risk, create a risk from it (unrated, draft) or
  create a remediation action from it; closing that action still needs validation.
* **Untrusted text.** Strings are stored as given (escaped on render, never fetched or
  linked). Framework hints not in the catalog are dropped with a warning.
* **Audit** holds the file's SHA-256, size, source identifiers and counts, never content.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.domain.evidence import ContentInspector
from app.evidence.store import EvidenceStore
from app.imports import contract
from app.imports import plan as planning
from app.models import (
    Asset,
    AuditOutcome,
    Evidence,
    ExternalFinding,
    FindingImport,
    FrameworkRef,
    RemediationAction,
    Risk,
    User,
    Workspace,
)
from app.security import confirm_tokens
from app.services import evidence as evidence_svc
from app.services import register as register_svc
from app.services import remediation as remediation_svc
from app.services.register import next_ref

IMPORT_ACTION = "findings.import"
SAMPLES = 10


class NotFoundError(Exception):
    pass


class InvalidError(ValueError):
    """User-safe reason (422)."""


class ConfirmationError(Exception):
    pass


def _now() -> datetime:
    return datetime.now(UTC)


def _audit(
    db: DbSession,
    actor: User,
    action: str,
    workspace_id: uuid.UUID,
    resource_type: str,
    resource_id: uuid.UUID,
    details: dict[str, Any],
) -> None:
    audit.record(
        db,
        action=action,
        outcome=AuditOutcome.SUCCESS,
        actor_id=actor.id,
        workspace_id=workspace_id,
        resource_type=resource_type,
        resource_id=resource_id,
        details=details,
    )


# --- preview -------------------------------------------------------------------------------


@dataclass
class Preview:
    doc: dict[str, Any]
    input_format: str
    sha256: str
    size: int
    plan: planning.Plan
    warnings: list[str]
    known: dict[str, ExternalFinding]

    @property
    def tool(self) -> str:
        return str(self.doc["source"]["tool"])

    @property
    def impact(self) -> dict[str, Any]:
        """What the confirm token binds: the file, the counts and the current state."""
        state = hashlib.sha256(
            json.dumps(
                sorted((k, f.status_in_source, f.last_import_id.hex) for k, f in self.known.items())
            ).encode()
        ).hexdigest()
        return {
            "sha256": self.sha256,
            "tool": self.tool,
            "counts": self.plan.counts,
            "state": state,
        }

    def samples(self) -> dict[str, list[dict[str, str]]]:
        by_key = {str(f["key"]): f for f in self.doc["findings"]}
        out: dict[str, list[dict[str, str]]] = {c: [] for c in planning.CATEGORIES}
        for key, category in self.plan.by_key.items():
            if len(out[category]) < SAMPLES:
                f = by_key[key]
                out[category].append({"key": key, "title": f["title"], "severity": f["severity"]})
        for key in self.plan.absent[:SAMPLES]:
            known = self.known[key]
            if len(out["not_retested"]) < SAMPLES:
                out["not_retested"].append(
                    {"key": key, "title": known.title, "severity": known.severity}
                )
        return out


def _catalog(db: DbSession) -> set[str]:
    return {
        f"{fw}:{ref}" for fw, ref in db.execute(select(FrameworkRef.framework, FrameworkRef.ref_id))
    }


def _known(db: DbSession, workspace: Workspace, tool: str) -> dict[str, ExternalFinding]:
    return {
        f.source_key: f
        for f in db.scalars(
            select(ExternalFinding).where(
                ExternalFinding.workspace_id == workspace.id, ExternalFinding.source_tool == tool
            )
        )
    }


def stored_hash(f: ExternalFinding) -> str:
    return planning.content_hash(
        {
            "rule_id": f.rule_id,
            "rule_version": f.rule_version,
            "title": f.title,
            "severity": f.severity,
            "confidence": f.confidence,
            "observed": f.observed,
            "inference": f.inference,
            "impact": f.impact,
            "remediation": f.remediation_hint,
            "verification": f.verification,
            "asset_hint": {
                "type": f.asset_type,
                "identifier": f.asset_identifier,
                "display": f.asset_display,
            },
            "framework_hints": f.framework_hints,
        }
    )


def preview(db: DbSession, workspace: Workspace, raw: bytes) -> Preview:
    try:
        doc, input_format, warnings = contract.load(raw)
    except contract.ContractError as exc:
        raise InvalidError(str(exc)) from None
    catalog = _catalog(db)
    dropped: set[str] = set()
    for f in doc["findings"]:
        hints = f.get("framework_hints") or []
        kept = [h for h in hints if h in catalog]
        dropped.update(h for h in hints if h not in catalog)
        f["framework_hints"] = kept
        if "display" not in f["asset_hint"]:
            f["asset_hint"]["display"] = ""
    if dropped:
        warnings.append(
            f"{len(dropped)} framework hint(s) are not in the catalog and were dropped."
        )
    known = _known(db, workspace, str(doc["source"]["tool"]))
    try:
        plan = planning.classify(
            doc["findings"],
            {k: planning.Known(f.status_in_source, stored_hash(f)) for k, f in known.items()},
        )
    except planning.DuplicateKeyError:
        raise InvalidError("The file lists the same finding key more than once.") from None
    return Preview(
        doc=doc,
        input_format=input_format,
        sha256=hashlib.sha256(raw).hexdigest(),
        size=len(raw),
        plan=plan,
        warnings=warnings,
        known=known,
    )


def issue_token(
    secret_key: str, actor: User, workspace: Workspace, p: Preview
) -> tuple[str, datetime]:
    return confirm_tokens.issue(
        secret_key,
        user=str(actor.id),
        action=IMPORT_ACTION,
        resource=str(workspace.id),
        impact=p.impact,
    )


# --- commit --------------------------------------------------------------------------------


def _apply(
    f: ExternalFinding, incoming: dict[str, Any], import_id: uuid.UUID, now: datetime
) -> None:
    hint = incoming["asset_hint"]
    f.rule_id = incoming["rule_id"]
    f.rule_version = incoming["rule_version"]
    f.title = incoming["title"]
    f.severity = incoming["severity"]
    f.confidence = incoming["confidence"]
    f.asset_type = hint["type"]
    f.asset_identifier = hint["identifier"]
    f.asset_display = hint.get("display", "")
    f.observed = incoming["observed"]
    f.inference = incoming["inference"]
    f.impact = incoming["impact"]
    f.remediation_hint = incoming["remediation"]
    f.verification = incoming["verification"]
    f.framework_hints = list(incoming.get("framework_hints") or [])
    f.last_import_id = import_id
    f.last_seen_at = now


def _attach(
    db: DbSession, actor: User, workspace: Workspace, p: Preview, raw: bytes, store: EvidenceStore
) -> Evidence:
    """The import file as evidence (`tool_report`), through the normal screened upload."""
    today = evidence_svc.today(workspace)
    evidence = evidence_svc.create(
        db,
        actor=actor,
        workspace=workspace,
        data={
            "title": f"{p.tool} findings file, run {str(p.doc['source']['run_id'])[:60]}",
            "description": "Attached at import. The findings were imported from this file.",
            "source": f"{p.tool} export",
            "source_kind": "tool_report",
            "owner_user_id": actor.id,
            "collected_at": today,
            "review_by": today + timedelta(days=90),
            "confidentiality": "internal",
        },
    )
    inspector = ContentInspector("application/json")
    pending = store.receive_bytes(raw, contract.MAX_BYTES, inspector)
    try:
        inspector.finish(pending.read_text)
    except BaseException:
        store.discard(pending)
        raise
    evidence_svc.add_file_version(
        db,
        actor=actor,
        evidence=evidence,
        store=store,
        pending=pending,
        filename=f"{p.tool}-findings.json",
        media_type="application/json",
    )
    return evidence


def commit(
    db: DbSession,
    *,
    actor: User,
    workspace: Workspace,
    raw: bytes,
    confirm_token: str,
    secret_key: str,
    attach_evidence: bool,
    store: EvidenceStore,
) -> FindingImport:
    p = preview(db, workspace, raw)
    if not confirm_tokens.verify(
        confirm_token,
        secret_key,
        user=str(actor.id),
        action=IMPORT_ACTION,
        resource=str(workspace.id),
        impact=p.impact,
    ):
        db.rollback()
        raise ConfirmationError
    evidence = _attach(db, actor, workspace, p, raw, store) if attach_evidence else None
    now = _now()
    source = p.doc["source"]
    record = FindingImport(
        workspace_id=workspace.id,
        ref=next_ref(db, workspace.id, "IMP"),
        source_tool=p.tool,
        source_format=p.input_format,
        format_version=p.doc["format_version"],
        source_run_id=source["run_id"],
        source_generated_at=source["generated_at"],
        source_is_demo=source["is_demo"],
        file_sha256=p.sha256,
        file_size=p.size,
        counts=p.plan.counts,
        warnings=len(p.warnings),
        evidence_id=evidence.id if evidence else None,
        imported_by=actor.id,
    )
    db.add(record)
    db.flush()
    for f in p.doc["findings"]:
        key = str(f["key"])
        category = p.plan.by_key[key]
        existing = p.known.get(key)
        if category == "new":
            row = ExternalFinding(
                workspace_id=workspace.id,
                ref=next_ref(db, workspace.id, "FND"),
                source_tool=p.tool,
                source_key=key,
                status_in_source="open",
                first_import_id=record.id,
                first_seen_at=now,
                status_changed_at=now,
            )
            _apply(row, f, record.id, now)
            db.add(row)
        elif existing is not None and category == "updated":
            if existing.status_in_source != "open":
                existing.status_in_source = "open"
                existing.status_changed_at = now
            _apply(existing, f, record.id, now)
        elif existing is not None and category in ("resolved", "not_retested"):
            existing.status_in_source = category
            existing.status_changed_at = now
            existing.last_import_id = record.id
            existing.last_seen_at = now
        elif existing is not None:
            existing.last_import_id = record.id
            existing.last_seen_at = now
    for key in p.plan.absent:
        existing = p.known[key]
        existing.status_in_source = "not_retested"
        existing.status_changed_at = now
        existing.last_import_id = record.id
    db.flush()
    _audit(
        db,
        actor,
        IMPORT_ACTION,
        workspace.id,
        "finding_import",
        record.id,
        {
            "ref": record.ref,
            "tool": p.tool,
            "format": p.input_format,
            "file_sha256": p.sha256,
            "file_size": p.size,
            "counts": p.plan.counts,
            "warnings": len(p.warnings),
            "evidence_id": str(evidence.id) if evidence else None,
        },
    )
    db.commit()
    db.refresh(record)
    return record


# --- reads and use -------------------------------------------------------------------------


def get(db: DbSession, workspace_id: uuid.UUID, finding_id: uuid.UUID) -> ExternalFinding:
    row = db.scalar(
        select(ExternalFinding).where(
            ExternalFinding.workspace_id == workspace_id, ExternalFinding.id == finding_id
        )
    )
    if row is None:
        raise NotFoundError
    return row


def list_findings(
    db: DbSession,
    workspace: Workspace,
    *,
    status: str | None,
    tool: str | None,
    severity: str | None,
    risk_id: uuid.UUID | None,
    asset_id: uuid.UUID | None,
    unlinked: bool | None,
    q: str | None,
    limit: int,
    offset: int,
) -> tuple[list[ExternalFinding], int]:
    stmt = select(ExternalFinding).where(ExternalFinding.workspace_id == workspace.id)
    for column, value in (
        (ExternalFinding.status_in_source, status),
        (ExternalFinding.source_tool, tool),
        (ExternalFinding.severity, severity),
        (ExternalFinding.risk_id, risk_id),
        (ExternalFinding.asset_id, asset_id),
    ):
        if value is not None:
            stmt = stmt.where(column == value)
    if unlinked is not None:
        stmt = stmt.where(
            ExternalFinding.risk_id.is_(None) if unlinked else ExternalFinding.risk_id.is_not(None)
        )
    if q:
        pattern = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        stmt = stmt.where(
            or_(
                ExternalFinding.title.ilike(pattern, escape="\\"),
                ExternalFinding.ref.ilike(pattern, escape="\\"),
                ExternalFinding.rule_id.ilike(pattern, escape="\\"),
            )
        )
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(ExternalFinding.status_in_source, ExternalFinding.ref.desc())
        .limit(limit)
        .offset(offset)
    )
    return list(rows), int(total)


def imports(db: DbSession, workspace: Workspace) -> list[FindingImport]:
    return list(
        db.scalars(
            select(FindingImport)
            .where(FindingImport.workspace_id == workspace.id)
            .order_by(FindingImport.imported_at.desc())
        )
    )


def link(
    db: DbSession,
    *,
    actor: User,
    workspace: Workspace,
    finding: ExternalFinding,
    changes: dict[str, Any],
) -> ExternalFinding:
    """Link (or unlink with null) an asset and/or a risk of this workspace."""
    try:
        if changes.get("asset_id") is not None:
            register_svc.get(db, Asset, workspace.id, changes["asset_id"])
        if changes.get("risk_id") is not None:
            register_svc.get(db, Risk, workspace.id, changes["risk_id"])
    except register_svc.NotFoundError:
        raise NotFoundError from None
    for field, value in changes.items():
        setattr(finding, field, value)
    _audit(
        db,
        actor,
        "finding.link",
        workspace.id,
        "external_finding",
        finding.id,
        {"ref": finding.ref, **{k: str(v) if v else None for k, v in changes.items()}},
    )
    db.commit()
    db.refresh(finding)
    return finding


def create_risk(
    db: DbSession,
    *,
    actor: User,
    workspace: Workspace,
    finding: ExternalFinding,
    owner_user_id: uuid.UUID,
    review_date: date,
    title: str | None,
) -> Risk:
    """A draft risk from the finding's text. It is *not* rated: the tool's severity is not a
    business risk rating, so a person rates it (ADR-006, ADR-008)."""
    if owner_user_id not in register_svc.member_ids(db, workspace.id):
        raise InvalidError("The owner must be a member of this workspace.")
    risk = register_svc.create(
        db,
        Risk,
        actor=actor,
        workspace_id=workspace.id,
        data={
            "title": (title or finding.title)[:200],
            "scenario": (finding.impact or finding.title)[:4000],
            "threat": f"Exploitation of {finding.title} ({finding.source_tool} {finding.rule_id})"[
                :4000
            ],
            "vulnerability": (finding.inference or finding.observed or finding.title)[:4000],
            "impact_description": (finding.impact or "To be assessed.")[:4000],
            "owner_user_id": owner_user_id,
            "treatment": "mitigate",
            "status": "draft",
            "review_date": review_date,
        },
    )
    finding.risk_id = risk.id
    _audit(
        db,
        actor,
        "finding.create_risk",
        workspace.id,
        "external_finding",
        finding.id,
        {"ref": finding.ref, "risk_id": str(risk.id), "risk_ref": risk.ref},
    )
    db.commit()
    db.refresh(risk)
    return risk


def create_remediation(
    db: DbSession,
    *,
    actor: User,
    workspace: Workspace,
    finding: ExternalFinding,
    owner_user_id: uuid.UUID,
    due_date: date,
    title: str | None,
) -> RemediationAction:
    try:
        action = remediation_svc.create(
            db,
            actor=actor,
            workspace=workspace,
            data={
                "title": (title or f"Fix: {finding.title}")[:200],
                "description": (finding.remediation_hint or "")[:4000],
                "risk_id": finding.risk_id,
                "control_id": None,
                "external_finding_id": finding.id,
                "owner_user_id": owner_user_id,
                "due_date": due_date,
            },
        )
    except remediation_svc.InvalidError as exc:
        raise InvalidError(str(exc)) from None
    except remediation_svc.NotFoundError:
        raise NotFoundError from None
    return action


def for_risk(db: DbSession, risk: Risk) -> list[ExternalFinding]:
    return list(
        db.scalars(
            select(ExternalFinding)
            .where(ExternalFinding.risk_id == risk.id)
            .order_by(ExternalFinding.ref)
        )
    )


def for_asset(db: DbSession, asset: Asset) -> list[ExternalFinding]:
    return list(
        db.scalars(
            select(ExternalFinding)
            .where(ExternalFinding.asset_id == asset.id)
            .order_by(ExternalFinding.ref)
        )
    )
