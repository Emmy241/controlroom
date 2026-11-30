"""Workspace deletion (ADR-007, PLAN §1.8): owner-only, dry run first, a confirm token bound to
the exact impact, the workspace name typed to confirm, and one audit row.

Everything the workspace owns goes in one statement: every table with a ``workspace_id``
cascades from ``workspaces`` (the append-only tables' guard triggers allow it once the
workspace is gone). ``audit_events`` has no foreign keys and is kept, so the trail outlives
the workspace, including the deletion itself. Stored evidence files are removed after the
commit, as for evidence deletion: a crash in between can leave unreachable files, never rows
that point at nothing.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import Table, delete, func, select
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.db import Base
from app.evidence.store import EvidenceStore
from app.models import EvidenceVersion, User, Workspace
from app.security import confirm_tokens

log = logging.getLogger("controlroom.workspaces")

DELETE_WORKSPACE = "workspace.delete"
KEPT_TABLES = frozenset({"audit_events"})


class ConfirmationError(Exception):
    """Missing, expired, another user's or another workspace's token, or the impact changed
    since the preview. Deliberately one error: preview again."""


class TypedConfirmationError(Exception):
    """The typed value is not the workspace name."""


@dataclass(frozen=True)
class WorkspaceDeletionPlan:
    impact: dict[str, Any]
    storage_keys: list[str]


def owned_tables() -> list[Table]:
    """Every table holding workspace data, found from the schema rather than a hand-kept list,
    so a table added later is counted (and its cascade tested) automatically."""
    return sorted(
        (
            t
            for t in Base.metadata.tables.values()
            if "workspace_id" in t.c and t.name not in KEPT_TABLES
        ),
        key=lambda t: t.name,
    )


def _plan(db: DbSession, workspace: Workspace) -> WorkspaceDeletionPlan:
    records = {}
    for table in owned_tables():
        count = db.scalar(
            select(func.count()).select_from(table).where(table.c.workspace_id == workspace.id)
        )
        if count:
            records[table.name] = int(count)
    files = db.execute(
        select(EvidenceVersion.storage_key, EvidenceVersion.size_bytes).where(
            EvidenceVersion.workspace_id == workspace.id,
            EvidenceVersion.storage_key.is_not(None),
        )
    ).all()
    impact: dict[str, Any] = {
        "workspace": str(workspace.id),
        "slug": workspace.slug,
        "records": records,
        "files": len(files),
        "bytes": sum(size or 0 for _key, size in files),
    }
    return WorkspaceDeletionPlan(impact=impact, storage_keys=sorted(str(k) for k, _ in files))


def preview(
    db: DbSession, *, secret_key: str, actor: User, workspace: Workspace
) -> tuple[dict[str, Any], str, datetime]:
    """Dry run: nothing changes except an audit row. Returns the impact and a 5-minute token."""
    plan = _plan(db, workspace)
    token, expires_at = confirm_tokens.issue(
        secret_key,
        user=str(actor.id),
        action=DELETE_WORKSPACE,
        resource=str(workspace.id),
        impact=plan.impact,
    )
    audit.record(
        db,
        action="workspace.delete_previewed",
        actor_id=actor.id,
        workspace_id=workspace.id,
        resource_type="workspace",
        resource_id=workspace.id,
        details={"files": plan.impact["files"], "records": sum(plan.impact["records"].values())},
    )
    db.commit()
    return plan.impact, token, expires_at


def delete_workspace(
    db: DbSession,
    *,
    secret_key: str,
    actor: User,
    workspace: Workspace,
    store: EvidenceStore,
    confirm_token: str,
    confirm: str,
) -> None:
    """Confirm step. The workspace row is locked first: a record committed before the lock
    changes the impact (409); one written during the deletion waits and is then refused by its
    foreign key, or is removed by the cascade (its file may be left unreachable, never served)."""
    db.execute(select(Workspace.id).where(Workspace.id == workspace.id).with_for_update())
    plan = _plan(db, workspace)
    if not confirm_tokens.verify(
        confirm_token,
        secret_key,
        user=str(actor.id),
        action=DELETE_WORKSPACE,
        resource=str(workspace.id),
        impact=plan.impact,
    ):
        db.rollback()
        raise ConfirmationError
    if confirm.strip() != workspace.name:
        db.rollback()
        raise TypedConfirmationError
    workspace_id = workspace.id
    audit.record(
        db,
        action=DELETE_WORKSPACE,
        actor_id=actor.id,
        workspace_id=workspace_id,
        resource_type="workspace",
        resource_id=workspace_id,
        details={
            "slug": plan.impact["slug"],
            "records": plan.impact["records"],
            "files": plan.impact["files"],
            "bytes": plan.impact["bytes"],
        },
    )
    db.execute(delete(Workspace).where(Workspace.id == workspace_id))
    db.commit()
    db.expunge_all()
    removed = 0
    for key in plan.storage_keys:
        try:
            store.delete(key)
            removed += 1
        except OSError:
            log.error("could not remove evidence file", extra={"workspace_id": str(workspace_id)})
    log.info(
        "workspace deleted",
        extra={"workspace_id": str(workspace_id), "files_removed": removed},
    )
