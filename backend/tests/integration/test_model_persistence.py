"""Persistence and constraint tests for the security data model.

All rows created here are explicitly test fixtures in the disposable database.
Passwords and API-key hashes are dummy strings, never usable credentials.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent import Agent
from app.models.enums import GatewayDecision
from app.models.policy import Policy, PolicyEffect, PolicyType, PolicyVersion
from app.models.tool import Tool
from app.models.tool_call_event import ToolCallEvent
from app.models.tool_execution import ToolExecution
from app.models.user import Role, RolePermission, User, UserRole
from app.repositories.permissions import permissions_for_user
from app.repositories.security_events import append_security_event


async def _test_user_and_agent(session: AsyncSession) -> tuple[User, Agent]:
    suffix = uuid4().hex
    user = User(
        email=f"fixture-{suffix}@example.com",
        pw_hash="test-fixture-only-not-a-password-hash",
    )
    session.add(user)
    await session.flush()
    agent = Agent(
        name=f"fixture-agent-{suffix}",
        owner_id=user.id,
        api_key_hash=f"test-fixture-hash-{suffix}",
    )
    session.add(agent)
    await session.flush()
    return user, agent


async def test_user_role_permissions_persist(db_session: AsyncSession) -> None:
    suffix = uuid4().hex
    user = User(
        email=f"fixture-{suffix}@example.com",
        pw_hash="test-fixture-only-not-a-password-hash",
    )
    role = Role(name=f"fixture-role-{suffix}")
    db_session.add_all([user, role])
    await db_session.flush()

    db_session.add(UserRole(user_id=user.id, role_id=role.id))
    db_session.add(RolePermission(role_id=role.id, resource="agents", permission="read"))
    await db_session.flush()

    permissions = await permissions_for_user(db_session, user.id)
    assert permissions == [("agents", "read")]


async def test_policy_versions_are_persisted_with_unique_numbers(
    db_session: AsyncSession,
) -> None:
    user, _ = await _test_user_and_agent(db_session)
    policy = Policy(
        name=f"fixture-policy-{uuid4().hex}",
        type=PolicyType.RBAC,
        effect=PolicyEffect.DENY,
        priority=10,
        created_by_id=user.id,
    )
    db_session.add(policy)
    await db_session.flush()
    version = PolicyVersion(
        policy_id=policy.id,
        version_number=1,
        snapshot_json={"name": policy.name, "effect": "DENY"},
        created_by_id=user.id,
    )
    db_session.add(version)
    await db_session.flush()
    assert version.id is not None

    with pytest.raises(IntegrityError):
        async with db_session.begin_nested():
            db_session.add(
                PolicyVersion(
                    policy_id=policy.id,
                    version_number=1,
                    snapshot_json={"name": policy.name, "effect": "DENY"},
                    created_by_id=user.id,
                )
            )
            await db_session.flush()

    with pytest.raises(DBAPIError):
        async with db_session.begin_nested():
            await db_session.execute(
                text("UPDATE policy_versions SET version_number = 2 WHERE id = :version_id"),
                {"version_id": version.id},
            )


async def test_execution_cannot_reference_a_denied_decision(
    db_session: AsyncSession,
) -> None:
    _, agent = await _test_user_and_agent(db_session)
    tool = Tool(name=f"fixture-tool-{uuid4().hex}", schema_json={"type": "object"})
    db_session.add(tool)
    await db_session.flush()
    call = ToolCallEvent(
        agent_id=agent.id,
        tool_id=tool.id,
        tool_name_snapshot=tool.name,
        decision=GatewayDecision.DENY,
        arguments_hash="a" * 64,
    )
    db_session.add(call)
    await db_session.flush()

    with pytest.raises(IntegrityError):
        async with db_session.begin_nested():
            db_session.add(ToolExecution(tool_call_event_id=call.id))
            await db_session.flush()

    allowed_call = ToolCallEvent(
        agent_id=agent.id,
        tool_id=tool.id,
        tool_name_snapshot=tool.name,
        decision=GatewayDecision.ALLOW,
        arguments_hash="b" * 64,
    )
    db_session.add(allowed_call)
    await db_session.flush()
    execution = ToolExecution(tool_call_event_id=allowed_call.id)
    db_session.add(execution)
    await db_session.flush()
    assert execution.id is not None


async def test_security_event_update_and_delete_are_rejected(
    db_session: AsyncSession,
) -> None:
    event = await append_security_event(
        db_session,
        event_type="test.fixture.created",
        severity="LOW",
        metadata_json={"fixture": True},
    )

    for statement in (
        "UPDATE security_events SET severity = 'HIGH' WHERE id = :event_id",
        "DELETE FROM security_events WHERE id = :event_id",
    ):
        with pytest.raises(DBAPIError):
            async with db_session.begin_nested():
                await db_session.execute(text(statement), {"event_id": event.id})


async def test_authorization_decision_update_and_delete_are_rejected(
    db_session: AsyncSession,
) -> None:
    _, agent = await _test_user_and_agent(db_session)
    event = ToolCallEvent(
        agent_id=agent.id,
        tool_name_snapshot="fixture-tool",
        decision=GatewayDecision.DENY,
        arguments_hash="c" * 64,
    )
    db_session.add(event)
    await db_session.flush()

    for statement in (
        "UPDATE tool_call_events SET decision = 'ALLOW' WHERE id = :event_id",
        "DELETE FROM tool_call_events WHERE id = :event_id",
    ):
        with pytest.raises(DBAPIError):
            async with db_session.begin_nested():
                await db_session.execute(text(statement), {"event_id": event.id})
