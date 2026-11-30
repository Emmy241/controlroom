"""Shared set-up for the evidence tests: a workspace with one actor per role."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

import httpx

from app.models import Workspace, WorkspaceRole
from tests.integration.conftest import Actor, World

OCTET = {"Content-Type": "application/octet-stream"}


def today() -> date:
    return datetime.now(UTC).date()


@dataclass
class Team:
    world: World
    workspace: Workspace
    owner: Actor
    assessor: Actor
    contributor: Actor
    viewer: Actor
    outsider: Actor

    @property
    def workspace_id(self) -> str:
        return str(self.workspace.id)

    @property
    def base(self) -> str:
        return f"/api/workspaces/{self.workspace_id}/evidence"

    def metadata(self, **overrides: Any) -> dict[str, Any]:
        body: dict[str, Any] = {
            "title": "Access review export",
            "source": "IdP admin console export",
            "source_kind": "system_export",
            "owner_user_id": str(self.contributor.id),
            "collected_at": str(today() - timedelta(days=3)),
            "review_by": str(today() + timedelta(days=90)),
            "confidentiality": "internal",
        }
        body.update(overrides)
        return body

    def create(self, actor: Actor | None = None, **overrides: Any) -> dict[str, Any]:
        resp = (actor or self.contributor).post(self.base, json=self.metadata(**overrides))
        assert resp.status_code == 201, resp.text
        body: dict[str, Any] = resp.json()
        return body

    def upload(
        self,
        evidence_id: str,
        data: bytes | Iterator[bytes],
        filename: str = "export.csv",
        actor: Actor | None = None,
    ) -> httpx.Response:
        who = actor or self.contributor
        resp: httpx.Response = who.client.post(
            f"{self.base}/{evidence_id}/versions",
            params={"filename": filename},
            content=data,
            headers={**who.headers(), **OCTET},
        )
        return resp


def make_team(world: World, slug: str = "acme") -> Team:
    owner = world.actor(f"{slug}owner")
    assessor, contributor = world.actor(f"{slug}assessor"), world.actor(f"{slug}contrib")
    viewer, outsider = world.actor(f"{slug}viewer"), world.actor(f"{slug}outsider")
    workspace = world.workspace(slug, owner.user)
    world.add_member(workspace, assessor.user, WorkspaceRole.ASSESSOR)
    world.add_member(workspace, contributor.user, WorkspaceRole.CONTRIBUTOR)
    world.add_member(workspace, viewer.user, WorkspaceRole.VIEWER)
    return Team(world, workspace, owner, assessor, contributor, viewer, outsider)
