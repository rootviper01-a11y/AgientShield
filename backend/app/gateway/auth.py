"""Gateway authentication, rate limiting, and tool resolution helpers."""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

import anyio
from fastapi import Request
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.core.errors import (
    AgentInactiveError,
    AgentSuspendedError,
    AuthenticationError,
    InvalidArgumentsError,
    RateLimitError,
    TenantSuspendedError,
    ToolNotRegisteredError,
)
from app.core.security import dummy_api_key_hash, verify_api_key
from app.models.agent import Agent, AgentToolPermission
from app.models.organization import Organization, OrganizationStatus
from app.models.tool import Tool


class GatewayAuthenticationError(AuthenticationError):
    code = "GATEWAY_AUTHENTICATION_FAILED"
    message = "Gateway authentication failed."


def arguments_hash(arguments: dict[str, Any]) -> str:
    serialized = json.dumps(arguments, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


async def authenticate_agent(session: AsyncSession, request: Request) -> Agent:
    agent_id_header = request.headers.get("X-Agent-ID")
    api_key = request.headers.get("X-Agent-API-Key")
    if not agent_id_header or not api_key:
        raise GatewayAuthenticationError()
    try:
        agent_id = uuid.UUID(agent_id_header)
    except (TypeError, ValueError) as exc:
        raise GatewayAuthenticationError() from exc
    if not api_key.startswith("ask_") or len(api_key) < 20:
        raise GatewayAuthenticationError()

    agent = await session.scalar(select(Agent).where(Agent.id == agent_id))
    if agent is None:
        # Constant-work lookup prevents agent-id enumeration by timing.
        await anyio.to_thread.run_sync(verify_api_key, api_key, dummy_api_key_hash())
        raise GatewayAuthenticationError()
    if not await anyio.to_thread.run_sync(verify_api_key, api_key, agent.api_key_hash):
        raise GatewayAuthenticationError()
    if not agent.is_active:
        raise AgentInactiveError()
    if agent.is_suspended:
        raise AgentSuspendedError()
    # Tenant lifecycle is resolved from the agent's own organization in the
    # database, never from a client header. A suspended tenant fails closed for
    # every tool call on both the direct gateway and the MCP bridge.
    if agent.organization_id is not None:
        org_status = await session.scalar(
            select(Organization.status).where(Organization.id == agent.organization_id)
        )
        if org_status == OrganizationStatus.SUSPENDED:
            raise TenantSuspendedError()
    return agent


async def check_gateway_rate_limit(
    redis: Redis,
    agent_id: uuid.UUID,
    ip: str | None,
    organization_id: uuid.UUID | None = None,
) -> None:
    settings = get_settings()
    key = f"rate:gateway:agent:{agent_id}"
    attempts = await redis.incr(key)
    if attempts == 1:
        await redis.expire(key, 60)
    if attempts > settings.rate_limit_gateway_per_minute:
        raise RateLimitError()
    if ip:
        ip_key = f"rate:gateway:ip:{ip}"
        ip_attempts = await redis.incr(ip_key)
        if ip_attempts == 1:
            await redis.expire(ip_key, 60)
        if ip_attempts > settings.rate_limit_gateway_per_minute * 2:
            raise RateLimitError()
    if organization_id is not None:
        org_key = f"rate:gateway:org:{organization_id}"
        org_attempts = await redis.incr(org_key)
        if org_attempts == 1:
            await redis.expire(org_key, 60)
        if org_attempts > settings.rate_limit_gateway_tenant_per_minute:
            raise RateLimitError()


async def resolve_tool_for_agent(session: AsyncSession, agent: Agent, tool_name: str) -> Tool:
    tool = await session.scalar(select(Tool).where(Tool.name == tool_name))
    if tool is None or not tool.is_active:
        raise ToolNotRegisteredError()
    if agent.organization_id is not None and tool.organization_id not in {
        None,
        agent.organization_id,
    }:
        raise ToolNotRegisteredError()
    if agent.organization_id is None and tool.organization_id is not None:
        raise ToolNotRegisteredError()
    permission = await session.scalar(
        select(AgentToolPermission).where(
            AgentToolPermission.agent_id == agent.id,
            AgentToolPermission.tool_id == tool.id,
            AgentToolPermission.is_allowed.is_(True),
        )
    )
    if permission is None:
        raise ToolNotRegisteredError()
    return tool


def normalize_arguments(arguments: Any) -> dict[str, Any]:
    if arguments is None:
        return {}
    if not isinstance(arguments, dict):
        raise InvalidArgumentsError()
    return arguments
