"""Shared fixtures for the STEP 4 MCP integration suite.

Everything here drives the real ``POST /gateway/v1/mcp`` route through a real
JSON-RPC client session. Tool stacks are built with the same helper the direct
gateway tests use, so MCP and direct requests are compared against identical
agent/tool/policy rows rather than against parallel fixture implementations.
"""

from __future__ import annotations

import uuid
from typing import Any

from httpx import AsyncClient
from sqlalchemy import select

from app.models.organization import Organization
from app.models.security_event import SecurityEvent
from tests.mcp_harness import McpClientSession


async def make_organization(factory: Any, label: str) -> uuid.UUID:
    async with factory() as session:
        organization = Organization(name=f"TEST mcp {label} {uuid.uuid4().hex}")
        session.add(organization)
        await session.commit()
        return organization.id


def session_for(client: AsyncClient, stack: dict[str, Any], **headers: str) -> McpClientSession:
    return McpClientSession(
        client,
        agent_id=stack["agent_id"],
        api_key=stack["raw_key"],
        extra_headers={"X-Forwarded-For": stack["source_ip"], **headers},
    )


async def security_events(factory: Any, request_id: str) -> list[SecurityEvent]:
    async with factory() as session:
        result = await session.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.request_id == request_id)
            .order_by(SecurityEvent.occurred_at)
        )
        return list(result)
