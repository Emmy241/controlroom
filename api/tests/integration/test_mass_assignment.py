"""T2: privileged or derived fields can never be set through a request body. Every request
model forbids unknown fields, so smuggling `workspace_id`, `is_demo`, `user_id` or a role
claim is a 422 and changes nothing. Later milestones add their fields (effectiveness,
status, decided_by) to this table."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import select

from app.models import WorkspaceMember, WorkspaceRole
from tests.integration.conftest import World

SMUGGLED: list[dict[str, Any]] = [
    {"workspace_id": "00000000-0000-0000-0000-000000000000"},
    {"is_demo": False},
    {"user_id": "00000000-0000-0000-0000-000000000000"},
    {"my_role": "owner"},
    {"permissions": ["members.manage"]},
]


@pytest.mark.parametrize("extra", SMUGGLED, ids=lambda e: next(iter(e)))
def test_member_create_rejects_smuggled_fields(world: World, extra: dict[str, Any]) -> None:
    alice, bob = world.actor("alice"), world.user("bob")
    workspace = world.workspace("acme", alice.user)
    resp = alice.post(
        f"/api/workspaces/{workspace.id}/members",
        json={"email": bob.email, "role": "viewer", **extra},
    )
    assert resp.status_code == 422
    with world.database.session_factory() as db:
        members = db.scalars(
            select(WorkspaceMember).where(WorkspaceMember.workspace_id == workspace.id)
        ).all()
    assert [m.user_id for m in members] == [alice.user.id]


@pytest.mark.parametrize("extra", SMUGGLED, ids=lambda e: next(iter(e)))
def test_role_change_rejects_smuggled_fields(world: World, extra: dict[str, Any]) -> None:
    alice, bob = world.actor("alice"), world.user("bob")
    workspace = world.workspace("acme", alice.user)
    world.add_member(workspace, bob, WorkspaceRole.VIEWER)
    resp = alice.patch(
        f"/api/workspaces/{workspace.id}/members/{bob.id}",
        json={"role": "contributor", **extra},
    )
    assert resp.status_code == 422
    with world.database.session_factory() as db:
        role = db.scalar(
            select(WorkspaceMember.role).where(
                WorkspaceMember.workspace_id == workspace.id, WorkspaceMember.user_id == bob.id
            )
        )
    assert role == WorkspaceRole.VIEWER


def test_login_rejects_unknown_fields(world: World) -> None:
    alice = world.user("alice")
    resp = world.client().post(
        "/api/auth/login",
        json={"email": alice.email, "password": "x" * 20, "is_admin": True},
        headers={"Origin": "http://127.0.0.1:8080"},
    )
    assert resp.status_code == 422


def test_unknown_role_value_is_rejected(world: World) -> None:
    alice, bob = world.actor("alice"), world.user("bob")
    workspace = world.workspace("acme", alice.user)
    resp = alice.post(
        f"/api/workspaces/{workspace.id}/members", json={"email": bob.email, "role": "admin"}
    )
    assert resp.status_code == 422
