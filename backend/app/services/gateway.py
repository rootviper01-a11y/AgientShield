"""Fail-closed agent authentication, decision logging, and gateway workflow."""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import anyio
from fastapi import Request
from jsonschema import Draft7Validator, FormatChecker
from jsonschema.exceptions import SchemaError
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.core.errors import InvalidAPIKeyError, RateLimitError
from app.core.redis_client import RedisClient
from app.core.security import fingerprint_api_key, verify_api_key
from app.models.agent import Agent
from app.models.approval_request import ApprovalRequest, ApprovalStatus
from app.models.enums import GatewayDecision
from app.models.tool import Tool
from app.models.tool_call_event import ToolCallEvent
from app.models.tool_execution import ToolExecution, ToolExecutionStatus
from app.policies.engine import DecisionResult
from app.policies.risk import prompt_injection_score, scan_sensitive_values
from app.repositories.agents import get_agent_by_key_fingerprint
from app.repositories.policies import latest_policy_version_id
from app.repositories.security_events import append_security_event
from app.repositories.tools import get_tool_by_name
from app.schemas.gateway import ToolCallRequest
from app.services.approvals import agent_approval_status
from app.services.policy_evaluation import evaluate_tool_request


@dataclass(frozen=True, slots=True)
class GatewayOutcome:
    response: dict[str, object]
    http_status: int


def _arguments_hash(arguments: dict[str, object]) -> str:
    canonical = json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


async def _audit_unknown_key(session: AsyncSession, request: Request, reason: str) -> None:
    await append_security_event(
        session,
        event_type="GATEWAY_AUTH_FAILED",
        severity="HIGH",
        metadata_json={"reason": reason},
        request_id=getattr(request.state, "request_id", None),
        source_ip=request.client.host if request.client else None,
    )
    await session.commit()


async def authenticate_agent(
    session: AsyncSession,
    redis: RedisClient,
    request: Request,
    raw_key: str | None,
) -> Agent:
    if not raw_key or len(raw_key) > 256 or not raw_key.startswith("ask_"):
        await _audit_unknown_key(session, request, "invalid_or_missing_bearer")
        raise InvalidAPIKeyError()
    agent = await get_agent_by_key_fingerprint(session, fingerprint_api_key(raw_key))
    if agent is None or not await anyio.to_thread.run_sync(
        verify_api_key, raw_key, agent.api_key_hash
    ):
        await _audit_unknown_key(session, request, "invalid_key")
        raise InvalidAPIKeyError()

    if agent.is_suspended or not agent.is_active:
        await append_security_event(
            session,
            event_type="GATEWAY_SUSPENDED_AGENT_BLOCKED",
            severity="HIGH",
            metadata_json={},
            agent_id=agent.id,
            request_id=getattr(request.state, "request_id", None),
            source_ip=request.client.host if request.client else None,
        )
        await session.commit()
        raise InvalidAPIKeyError()

    rate_key = f"rate:gateway:{agent.id}"
    calls = await redis.incr(rate_key)
    if calls == 1:
        await redis.expire(rate_key, 60)
    if calls > get_settings().rate_limit_gateway_per_minute:
        await append_security_event(
            session,
            event_type="GATEWAY_RATE_LIMITED",
            severity="MEDIUM",
            metadata_json={},
            agent_id=agent.id,
            request_id=getattr(request.state, "request_id", None),
            source_ip=request.client.host if request.client else None,
        )
        await session.commit()
        raise RateLimitError()
    return agent


async def _persist_decision(
    session: AsyncSession,
    agent: Agent,
    tool: Tool | None,
    body: ToolCallRequest,
    request: Request,
    result: DecisionResult,
    risk_score: float = 0.0,
    risk_signals: dict[str, object] | None = None,
    approval_ttl: int | None = None,
) -> GatewayOutcome:
    matched_policy_id = uuid.UUID(result.policy_id) if result.policy_id else None
    matched_version_id = (
        await latest_policy_version_id(session, matched_policy_id)
        if matched_policy_id is not None
        else None
    )
    event = ToolCallEvent(
        agent_id=agent.id,
        tool_id=tool.id if tool else None,
        tool_name_snapshot=tool.name if tool else body.tool_name,
        decision=result.decision,
        decision_reason=result.reason,
        matched_policy_id=matched_policy_id,
        matched_policy_version_id=matched_version_id,
        risk_score=risk_score,
        risk_signals_json=risk_signals or {},
        arguments_hash=_arguments_hash(body.arguments),
        request_id=getattr(request.state, "request_id", None) or body.request_id,
        caller_ip=request.client.host if request.client else None,
    )
    session.add(event)
    await session.flush()

    response: dict[str, object] = {
        "decision": result.decision.value,
        "event_id": event.id,
        "reason": result.reason,
    }
    status_code = 200
    if result.decision == GatewayDecision.ALLOW:
        execution = ToolExecution(
            tool_call_event_id=event.id,
            authorized_decision=GatewayDecision.ALLOW,
            status=ToolExecutionStatus.QUEUED,
        )
        session.add(execution)
        await session.flush()
        response["execution_id"] = execution.id
    elif result.decision == GatewayDecision.PENDING_APPROVAL:
        expires_at = datetime.now(UTC) + timedelta(
            seconds=approval_ttl or get_settings().approval_ttl_seconds
        )
        approval = ApprovalRequest(
            tool_call_event_id=event.id,
            status=ApprovalStatus.PENDING,
            expires_at=expires_at,
        )
        session.add(approval)
        await session.flush()
        response.update(
            {
                "approval_id": approval.id,
                "poll_url": f"/gateway/v1/approval/{approval.id}/status",
            }
        )
        status_code = 202
    elif result.reason in {
        "TOOL_NOT_REGISTERED",
        "AGENT_TOOL_NOT_ALLOWLISTED",
        "AGENT_INACTIVE_OR_SUSPENDED",
        "ARGUMENT_SCHEMA_INVALID",
        "TOOL_SCHEMA_INVALID",
    }:
        status_code = 403

    await append_security_event(
        session,
        event_type="GATEWAY_DECISION",
        severity="HIGH" if result.decision == GatewayDecision.DENY else "LOW",
        metadata_json={
            "event_id": str(event.id),
            "decision": result.decision.value,
            "reason": result.reason,
        },
        agent_id=agent.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=request.client.host if request.client else None,
    )
    await session.commit()
    return GatewayOutcome(response=response, http_status=status_code)


async def decide_tool_call(
    session: AsyncSession,
    request: Request,
    agent: Agent,
    body: ToolCallRequest,
) -> GatewayOutcome:
    if body.agent_id != agent.id:
        await _audit_unknown_key(session, request, "agent_id_mismatch")
        raise InvalidAPIKeyError()
    if not agent.is_active or agent.is_suspended:
        return await _persist_decision(
            session,
            agent,
            None,
            body,
            request,
            DecisionResult(GatewayDecision.DENY, None, "AGENT_INACTIVE_OR_SUSPENDED"),
        )

    tool = await get_tool_by_name(session, body.tool_name)
    if tool is None or not tool.is_active:
        return await _persist_decision(
            session,
            agent,
            None,
            body,
            request,
            DecisionResult(GatewayDecision.DENY, None, "TOOL_NOT_REGISTERED"),
        )

    try:
        validator = Draft7Validator(tool.schema_json, format_checker=FormatChecker())
        try:
            next(validator.iter_errors(body.arguments))
        except StopIteration:
            pass
        else:
            return await _persist_decision(
                session,
                agent,
                tool,
                body,
                request,
                DecisionResult(GatewayDecision.DENY, None, "ARGUMENT_SCHEMA_INVALID"),
            )
    except (SchemaError, RecursionError, TypeError, ValueError):
        return await _persist_decision(
            session,
            agent,
            tool,
            body,
            request,
            DecisionResult(GatewayDecision.DENY, None, "TOOL_SCHEMA_INVALID"),
        )

    sensitive_signals = scan_sensitive_values(body.arguments)
    injection_score = prompt_injection_score(body.arguments)
    risk_signals: dict[str, object] = {
        "sensitive_data_patterns": list(sensitive_signals),
        "prompt_injection_score": injection_score,
        "scanner": "mvp_heuristics_v1",
    }
    try:
        result, _policy = await evaluate_tool_request(session, agent, tool, body.arguments)
    except (TypeError, ValueError, RecursionError):
        result = DecisionResult(GatewayDecision.DENY, None, "POLICY_CONFIGURATION_INVALID")
    if sensitive_signals:
        result = DecisionResult(GatewayDecision.DENY, result.policy_id, "SENSITIVE_DATA_DETECTED")
    elif (
        injection_score >= get_settings().injection_risk_threshold
        and result.decision != GatewayDecision.DENY
    ):
        result = DecisionResult(
            GatewayDecision.PENDING_APPROVAL,
            result.policy_id,
            "PROMPT_INJECTION_REVIEW_REQUIRED",
        )
    return await _persist_decision(
        session,
        agent,
        tool,
        body,
        request,
        result,
        risk_score=injection_score,
        risk_signals=risk_signals,
    )


async def get_agent_approval_status(
    session: AsyncSession,
    approval_id: uuid.UUID,
    agent: Agent,
    request: Request,
) -> ApprovalRequest:
    return await agent_approval_status(session, approval_id, agent.id, request)
