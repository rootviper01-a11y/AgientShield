"""GitHub catalog seeding: default risk-tier policies and idempotency (PART E).

Database-backed against the disposable test DB. Seeding registers global tool
capabilities and their default tier policies; registration never grants execution
(an admin must still grant the tool to an agent and the gateway still evaluates
policy/approval/binding). These tests prove LOW->ALLOW and MEDIUM/HIGH->
PENDING_APPROVAL, that re-seeding is additive and idempotent (no duplicates), and
that the action is audited.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from sqlalchemy import select

from app.integrations.github.seed import seed_github_catalog
from app.integrations.github.tools import GITHUB_TOOLS
from app.models.policy import Policy, PolicyEffect
from app.models.security_event import SecurityEvent
from app.models.tool import Tool
from app.models.user import User


async def _actor(factory: Any, admin_id: uuid.UUID) -> User:
    async with factory() as session:
        user = await session.get(User, admin_id)
        assert user is not None
        return user


@pytest.mark.asyncio
async def test_seed_creates_global_tools_and_default_tier_policies(
    test_session_factory: Any, registered_test_admin: dict[str, object]
) -> None:
    actor = await _actor(test_session_factory, uuid.UUID(str(registered_test_admin["id"])))
    async with test_session_factory() as session:
        result = await seed_github_catalog(session, actor)
    assert result["catalog_size"] == len(GITHUB_TOOLS) == 28
    assert result["tools_created"] == 28
    assert result["policies_created"] == 28

    async with test_session_factory() as session:
        tools = list(await session.scalars(select(Tool).where(Tool.name.in_(list(GITHUB_TOOLS)))))
        assert len(tools) == 28
        for tool in tools:
            assert tool.organization_id is None  # global capability, never tenant-bound
            assert tool.is_active is True
        for name, spec in GITHUB_TOOLS.items():
            policy = await session.scalar(
                select(Policy).where(Policy.name == f"github-tier:{name}")
            )
            assert policy is not None, name
            expected = PolicyEffect.ALLOW if spec.tier == "LOW" else PolicyEffect.PENDING_APPROVAL
            assert policy.effect == expected, f"{name} ({spec.tier})"
            assert policy.organization_id is None
        event = await session.scalar(
            select(SecurityEvent).where(SecurityEvent.event_type == "GITHUB_CATALOG_SEEDED")
        )
        assert event is not None
        assert event.metadata_json["tools_created"] == 28


@pytest.mark.asyncio
async def test_seed_is_idempotent_and_never_duplicates(
    test_session_factory: Any, registered_test_admin: dict[str, object]
) -> None:
    actor = await _actor(test_session_factory, uuid.UUID(str(registered_test_admin["id"])))
    async with test_session_factory() as session:
        first = await seed_github_catalog(session, actor)
    async with test_session_factory() as session:
        second = await seed_github_catalog(session, actor)
    assert first["tools_created"] == 28
    assert second["tools_created"] == 0
    assert second["policies_created"] == 0

    async with test_session_factory() as session:
        tools = list(await session.scalars(select(Tool).where(Tool.name.in_(list(GITHUB_TOOLS)))))
        assert len(tools) == 28  # re-seeding added no duplicates
        policies = list(
            await session.scalars(select(Policy).where(Policy.name.like("github-tier:%")))
        )
        assert len(policies) == 28
