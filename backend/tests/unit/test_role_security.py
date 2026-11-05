from __future__ import annotations

import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.core.errors import AuthorizationError
from app.schemas.roles import PermissionGrant, RoleUpdate
from app.services import roles


@pytest.mark.asyncio
async def test_role_admin_cannot_change_permissions_on_a_role_they_hold(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    role_id = 17
    role = SimpleNamespace(id=role_id, name="agent_operator", permissions=[])
    actor = SimpleNamespace(
        id=uuid.uuid4(),
        user_roles=[SimpleNamespace(role_id=role_id)],
    )
    request = SimpleNamespace(
        state=SimpleNamespace(request_id="role-escalation-test"),
        client=SimpleNamespace(host="127.0.0.1"),
    )
    session = SimpleNamespace(commit=AsyncMock())
    audit = AsyncMock()

    async def get_role(_session: object, _role_id: int) -> SimpleNamespace:
        return role

    monkeypatch.setattr(roles, "get_role", get_role)
    monkeypatch.setattr(roles, "append_security_event", audit)

    with pytest.raises(AuthorizationError):
        await roles.update_role(
            session,  # type: ignore[arg-type]
            actor,  # type: ignore[arg-type]
            role_id,
            RoleUpdate(permissions=[PermissionGrant(resource="users", permission="create")]),
            request,  # type: ignore[arg-type]
        )

    audit.assert_awaited_once()
    assert audit.await_args.kwargs["event_type"] == "PRIVILEGE_CHANGE_BLOCKED"
    assert audit.await_args.kwargs["metadata_json"]["reason"] == "self_role_permissions_change"
    session.commit.assert_awaited_once()
