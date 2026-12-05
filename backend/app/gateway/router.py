"""AgentShield runtime security gateway.

The gateway is the only path through which an agent may execute a tool.
Every request is authenticated, authorized, evaluated against an immutable
policy revision, and durably audited. Any uncertainty fails closed.

Flow:
    authenticate agent -> rate limit -> size limit -> resolve tool ->
    JSON Schema validation -> agent-tool permission -> RISK checks ->
    policy evaluation -> decision record -> ALLOW / DENY / APPROVAL ->
    controlled execution -> execution outcome.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import uuid
from collections.abc import Awaitable
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, cast

import structlog
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from jsonschema import Draft7Validator
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.core.audit_context import audit_channel
from app.core.audit_redaction import redact_metadata
from app.core.client_ip import client_ip
from app.core.errors import (
    AgentInactiveError,
    AgentShieldError,
    AgentSuspendedError,
    ApprovalBindingError,
    ApprovalExpiredError,
    ApprovalNotExecutableError,
    ApprovalReplayedError,
    InvalidArgumentsError,
    NotFoundError,
    PolicyUnavailableError,
    RateLimitError,
    TenantSuspendedError,
    ToolNotRegisteredError,
)
from app.core.redis_client import get_redis
from app.db.session import DbSession
from app.gateway.auth import (
    arguments_hash,
    authenticate_agent,
    check_gateway_rate_limit,
    normalize_arguments,
    resolve_tool_for_agent,
)
from app.gateway.concurrency import execution_slot
from app.gateway.execution import AdapterContext, execute_tool
from app.gateway.security_checks import RiskAssessment, assess_risk, build_threat_event_metadata
from app.models.agent import Agent
from app.models.approval_request import ApprovalRequest, ApprovalStatus
from app.models.enums import GatewayDecision
from app.models.tool import Tool
from app.models.tool_call_event import ToolCallEvent
from app.models.tool_execution import ToolExecution, ToolExecutionStatus
from app.models.user import UserRole
from app.policies.escalation import RiskThresholds, escalate
from app.policies.evaluator import EvaluationResult, build_facts
from app.policies.service import PolicyLoadError, evaluate_snapshots, load_active_snapshots
from app.repositories.security_events import append_security_event

logger = structlog.get_logger(__name__)
router = APIRouter()
settings = get_settings()

_TOOL_NAME_PATTERN = r"^[A-Za-z][A-Za-z0-9_.-]{0,199}$"
_REQUEST_ID_PATTERN = r"^[A-Za-z0-9_-]{1,64}$"
_TOOL_NAME_RE = re.compile(_TOOL_NAME_PATTERN)
_REQUEST_ID_RE = re.compile(_REQUEST_ID_PATTERN)
_MAX_CONTEXT_DEPTH = 32


class ToolCallRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(min_length=1, max_length=200, pattern=_TOOL_NAME_PATTERN)
    arguments: dict[str, Any] = Field(default_factory=dict)
    context: dict[str, Any] = Field(default_factory=dict)
    request_id: str | None = Field(default=None, pattern=_REQUEST_ID_PATTERN)
    approval_id: uuid.UUID | None = None

    @field_validator("context")
    @classmethod
    def context_is_bounded(cls, value: dict[str, Any]) -> dict[str, Any]:
        # Caller context must not use dotted keys: resolve_path prefers the
        # longest literal key at each level, so a key like "risk.score" would
        # shadow the server-injected context.risk subtree and silently flip a
        # DENY policy to ALLOW. Nesting is also bounded to keep evaluation cheap.
        stack: list[tuple[Any, int]] = [(value, 0)]
        while stack:
            current, depth = stack.pop()
            if depth > _MAX_CONTEXT_DEPTH:
                raise ValueError("Context nesting is too deep.")
            if isinstance(current, dict):
                for key, item in current.items():
                    if not isinstance(key, str) or "." in key:
                        raise ValueError("Context keys must not contain dots.")
                    stack.append((item, depth + 1))
            elif isinstance(current, list):
                for item in current:
                    stack.append((item, depth + 1))
        return value


def _now() -> datetime:
    return datetime.now(UTC)


def _uuid(value: str | None) -> uuid.UUID | None:
    if not value:
        return None
    try:
        return uuid.UUID(value)
    except (TypeError, ValueError):
        return None


def _decision_label(decision: str) -> str:
    return "REQUIRE_APPROVAL" if decision == "PENDING_APPROVAL" else decision


def _error(status_code: int, code: str, message: str, request_id: str | None) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": {"code": code, "message": message}, "request_id": request_id},
    )


def _invalid_params(rpc_id: Any, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=200,
        content={"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32602, "message": message}},
    )


async def _translated_gateway_error(request: Request, exc: Exception) -> JSONResponse | None:
    """Render a gateway error with the application's own registered handler.

    The MCP bridge awaits ``tool_call`` in-process, so FastAPI's exception
    middleware never observes these errors. Delegating to the registered handler
    keeps MCP and direct-gateway failures identical instead of maintaining a
    second, drift-prone status-code map here.
    """
    if not isinstance(exc, AgentShieldError):
        return None
    handlers = getattr(request.app, "exception_handlers", {})
    for cls in type(exc).__mro__:
        handler = handlers.get(cls)
        if handler is not None:
            response = handler(request, exc)
            if isinstance(response, Awaitable):
                response = await response
            return cast(JSONResponse, response)
    return None


def _success(
    *,
    request_id: str,
    decision: str,
    reason: str,
    evaluation: EvaluationResult | None,
    risk: RiskAssessment | None,
    approval: ApprovalRequest | None = None,
    execution: ToolExecution | None = None,
    result: dict[str, Any] | None = None,
) -> JSONResponse:
    content: dict[str, Any] = {
        "request_id": request_id,
        "decision": _decision_label(decision),
        "reason": reason,
        "matched_policy_ids": evaluation.matched_policy_ids if evaluation else [],
        "policy_version": evaluation.matched_policy_version_id if evaluation else None,
        "evaluated_at": evaluation.evaluation_timestamp if evaluation else _now().isoformat(),
        "risk": risk.to_dict() if risk else {"score": 0.0, "signals": {}},
        "approval": _approval_payload(approval) if approval else None,
        "execution": _execution_payload(execution) if execution else None,
        # Adapter output for the authorized caller only; never persisted or logged.
        "result": result,
    }
    return JSONResponse(status_code=200, content=content)


def _approval_payload(approval: ApprovalRequest) -> dict[str, Any]:
    return {
        "id": str(approval.id),
        "status": approval.status.value,
        "requested_at": approval.requested_at.isoformat() if approval.requested_at else None,
        "expires_at": approval.expires_at.isoformat() if approval.expires_at else None,
        "tool_call_event_id": str(approval.tool_call_event_id),
        "request_id": approval.request_id,
    }


def _execution_payload(execution: ToolExecution) -> dict[str, Any]:
    return {
        "id": str(execution.id),
        "status": execution.status.value,
        "tool_call_event_id": str(execution.tool_call_event_id),
        "result_hash": execution.result_hash,
        "error_code": execution.error_code,
        "started_at": execution.started_at.isoformat() if execution.started_at else None,
        "completed_at": execution.completed_at.isoformat() if execution.completed_at else None,
    }


async def _authenticate(request: Request, session: AsyncSession) -> Agent:
    try:
        return await authenticate_agent(session, request)
    except AgentShieldError as exc:
        # Only agents whose API key was actually verified may be referenced by
        # foreign key in the audit trail. A caller-supplied agent id from a
        # failed authentication is untrusted, and dereferencing it would both
        # mis-attribute the failure and let a bogus id break audit persistence.
        verified_agent_id: uuid.UUID | None = None
        if isinstance(exc, AgentInactiveError | AgentSuspendedError | TenantSuspendedError):
            raw_id = request.headers.get("X-Agent-ID")
            try:
                verified_agent_id = uuid.UUID(raw_id) if raw_id else None
            except (TypeError, ValueError):
                verified_agent_id = None
        try:
            await append_security_event(
                session,
                event_type="GATEWAY_AUTH_FAILED",
                severity="HIGH",
                metadata_json={"reason": exc.code},
                agent_id=verified_agent_id,
                request_id=getattr(request.state, "request_id", None),
                source_ip=client_ip(request),
            )
            await session.commit()
        except Exception:
            await session.rollback()
        raise


async def _role_ids(session: AsyncSession, agent: Agent) -> list[int]:
    return list(
        (
            await session.scalars(
                select(UserRole.role_id).where(UserRole.user_id == agent.owner_id)
            )
        ).all()
    )


def _validate_arguments(tool: Tool, arguments: dict[str, Any]) -> list[str]:
    try:
        Draft7Validator.check_schema(tool.schema_json)
    except Exception as exc:
        raise PolicyUnavailableError("The registered tool schema is invalid.") from exc
    validator = Draft7Validator(tool.schema_json)
    errors = sorted(validator.iter_errors(arguments), key=lambda error: list(error.path))
    return [".".join(str(part) for part in error.path)[:128] or "(root)" for error in errors[:20]]


async def _record_decision(
    session: AsyncSession,
    *,
    agent: Agent,
    tool: Tool | None,
    tool_name: str,
    decision: GatewayDecision,
    reason: str,
    evaluation: EvaluationResult | None,
    risk: RiskAssessment,
    arguments_digest: str,
    request_id: str,
    source_ip: str | None,
) -> ToolCallEvent:
    event = ToolCallEvent(
        agent_id=agent.id,
        tool_id=tool.id if tool is not None else None,
        tool_name_snapshot=tool_name,
        decision=decision,
        decision_reason=reason[:4000],
        matched_policy_id=_uuid(evaluation.matched_policy_id) if evaluation else None,
        matched_policy_version_id=_uuid(evaluation.matched_policy_version_id)
        if evaluation
        else None,
        risk_score=risk.score,
        risk_signals_json=redact_metadata(risk.to_dict()),
        arguments_hash=arguments_digest,
        request_id=request_id,
        caller_ip=source_ip,
    )
    session.add(event)
    await session.flush()
    return event


async def _audit_decision(
    session: AsyncSession,
    *,
    event: ToolCallEvent,
    decision: str,
    risk: RiskAssessment,
    request_id: str,
    source_ip: str | None,
) -> None:
    if decision == "ALLOW":
        return
    await append_security_event(
        session,
        event_type=(
            "GATEWAY_TOOL_CALL_DENIED" if decision == "DENY" else "GATEWAY_APPROVAL_REQUIRED"
        ),
        severity="HIGH" if decision == "DENY" else "MEDIUM",
        metadata_json={
            "tool_call_event_id": str(event.id),
            "tool_name": event.tool_name_snapshot,
            "decision": decision,
            "reason": event.decision_reason,
            "risk_score": risk.score,
            "risk_signals": risk.signals,
        },
        agent_id=event.agent_id,
        request_id=request_id,
        source_ip=source_ip,
    )


async def _deny(
    session: AsyncSession,
    *,
    agent: Agent,
    tool: Tool | None,
    tool_name: str,
    reason: str,
    risk: RiskAssessment,
    arguments_digest: str,
    request_id: str,
    source_ip: str | None,
    evaluation: EvaluationResult | None = None,
    status_code: int = 200,
) -> JSONResponse:
    event = await _record_decision(
        session,
        agent=agent,
        tool=tool,
        tool_name=tool_name,
        decision=GatewayDecision.DENY,
        reason=reason,
        evaluation=evaluation,
        risk=risk,
        arguments_digest=arguments_digest,
        request_id=request_id,
        source_ip=source_ip,
    )
    await _audit_decision(
        session,
        event=event,
        decision="DENY",
        risk=risk,
        request_id=request_id,
        source_ip=source_ip,
    )
    await session.commit()
    if status_code == 200:
        return _success(
            request_id=request_id,
            decision="DENY",
            reason=reason,
            evaluation=evaluation,
            risk=risk,
        )
    return _error(status_code, "POLICY_DENIED", reason, request_id)


async def _deny_dependency_unavailable(
    session: AsyncSession,
    *,
    agent: Agent,
    stage: str,
    request_id: str | None,
    source_ip: str | None,
) -> JSONResponse:
    """Deny and leave an audit trail when an authorization dependency is down.

    Rate limiting lives in Redis and tool resolution lives in PostgreSQL, so an
    outage previously surfaced as an unhandled 500 with no ``security_events``
    row: the call still failed closed, but the denial was invisible to audit.
    The audit write itself needs the database, so it stays best-effort.
    """
    # Rollback expires loaded ORM instances, and reading an expired attribute
    # would issue synchronous IO outside the greenlet context.
    agent_id = agent.id
    try:
        await session.rollback()
        await append_security_event(
            session,
            event_type="GATEWAY_DEPENDENCY_UNAVAILABLE",
            severity="HIGH",
            metadata_json={"stage": stage},
            agent_id=agent_id,
            request_id=request_id,
            source_ip=source_ip,
        )
        await session.commit()
    except Exception:
        logger.exception("gateway.dependency_audit_failed", stage=stage)
        with contextlib.suppress(Exception):
            await session.rollback()
    return _error(
        503,
        "DEPENDENCY_UNAVAILABLE",
        "Authorization dependencies are unavailable; the request was denied.",
        request_id,
    )


async def _execute_allowed(
    session: AsyncSession,
    *,
    agent: Agent,
    tool: Tool,
    arguments: dict[str, Any],
    event: ToolCallEvent,
    request_id: str,
) -> tuple[ToolExecution, dict[str, Any] | None]:
    execution = ToolExecution(
        tool_call_event_id=event.id,
        authorized_decision=GatewayDecision.ALLOW,
        status=ToolExecutionStatus.RUNNING,
        started_at=_now(),
    )
    session.add(execution)
    await session.flush()
    await session.commit()

    outcome = await execute_tool(
        tool,
        arguments,
        AdapterContext(
            tool_id=tool.id,
            tool_name=tool.name,
            organization_id=tool.organization_id,
            agent_id=agent.id,
            request_id=request_id,
            arguments=arguments,
        ),
    )
    execution.status = outcome.status
    execution.result_hash = outcome.result_hash
    execution.error_code = outcome.error_code
    execution.completed_at = _now()
    if outcome.status != ToolExecutionStatus.SUCCEEDED:
        await append_security_event(
            session,
            event_type="GATEWAY_EXECUTION_FAILED",
            severity="HIGH",
            metadata_json={
                "tool_execution_id": str(execution.id),
                "error_code": outcome.error_code,
                "tool_name": tool.name,
            },
            agent_id=agent.id,
            request_id=request_id,
        )
    await session.commit()
    return execution, outcome.result


async def _require_approval(
    session: AsyncSession,
    *,
    agent: Agent,
    tool: Tool,
    event: ToolCallEvent,
    arguments_digest: str,
    request_id: str,
    source_ip: str | None,
    evaluation: EvaluationResult,
    risk: RiskAssessment,
) -> ApprovalRequest:
    approval = ApprovalRequest(
        tool_call_event_id=event.id,
        agent_id=agent.id,
        tool_id=tool.id,
        arguments_hash=arguments_digest,
        request_id=request_id,
        policy_version_id=_uuid(evaluation.matched_policy_version_id),
        status=ApprovalStatus.PENDING,
        expires_at=_now() + timedelta(seconds=settings.approval_ttl_seconds),
    )
    session.add(approval)
    await session.flush()
    await _audit_decision(
        session,
        event=event,
        decision="PENDING_APPROVAL",
        risk=risk,
        request_id=request_id,
        source_ip=source_ip,
    )
    await session.commit()
    return approval


async def _load_approval(
    session: AsyncSession,
    *,
    agent: Agent,
    approval_id: uuid.UUID,
) -> ApprovalRequest:
    approval = await session.scalar(
        select(ApprovalRequest)
        .where(
            ApprovalRequest.id == approval_id,
            ApprovalRequest.agent_id == agent.id,
        )
        .with_for_update()
    )
    if approval is None:
        raise NotFoundError("Approval request not found.")
    if approval.consumed_at is not None:
        raise ApprovalReplayedError()
    now = _now()
    if approval.status == ApprovalStatus.EXPIRED or approval.expires_at <= now:
        approval.status = ApprovalStatus.EXPIRED
        await session.commit()
        await append_security_event(
            session,
            event_type="APPROVAL_EXPIRED_AT_GATEWAY",
            severity="MEDIUM",
            metadata_json={"approval_id": str(approval.id)},
            agent_id=agent.id,
            request_id=approval.request_id,
        )
        await session.commit()
        raise ApprovalExpiredError()
    if approval.status == ApprovalStatus.PENDING:
        raise ApprovalNotExecutableError("This approval is still pending review.")
    if approval.status == ApprovalStatus.REJECTED:
        raise ApprovalNotExecutableError("This approval was rejected.")
    if approval.status != ApprovalStatus.APPROVED:
        raise ApprovalNotExecutableError()
    return approval


def _check_binding(
    approval: ApprovalRequest,
    *,
    tool: Tool,
    arguments_digest: str,
    request_id: str,
) -> None:
    if approval.tool_id is not None and approval.tool_id != tool.id:
        raise ApprovalBindingError()
    if approval.arguments_hash != arguments_digest:
        raise ApprovalBindingError()
    if approval.request_id is not None and approval.request_id != request_id:
        raise ApprovalBindingError()


@router.get("/health", tags=["Health"])
async def gateway_health() -> dict[str, str]:
    """Unauthenticated liveness check; exposes no dependency or config details."""
    return {"status": "ok", "service": "agentshield-gateway"}


@router.post("/tool-call")
async def tool_call(
    request: Request,
    session: DbSession,
    redis: Annotated[Redis, Depends(get_redis)],  # noqa: B008
) -> JSONResponse:
    """Authenticated, fail-closed tool-call enforcement endpoint."""
    source_ip = client_ip(request)
    agent = await _authenticate(request, session)

    try:
        await check_gateway_rate_limit(
            redis, agent.id, source_ip, organization_id=agent.organization_id
        )
    except RateLimitError:
        await append_security_event(
            session,
            event_type="GATEWAY_RATE_LIMITED",
            severity="HIGH",
            metadata_json={"reason": "gateway_rate_limit_exceeded"},
            agent_id=agent.id,
            request_id=getattr(request.state, "request_id", None),
            source_ip=source_ip,
        )
        await session.commit()
        raise
    except RedisError:
        logger.exception("gateway.rate_limit_store_unavailable")
        return await _deny_dependency_unavailable(
            session,
            agent=agent,
            stage="rate_limit",
            request_id=getattr(request.state, "request_id", None),
            source_ip=source_ip,
        )

    raw_body = await request.body()
    if len(raw_body) > settings.max_request_body_bytes:
        return _error(413, "PAYLOAD_TOO_LARGE", "Request body exceeds the allowed size.", None)
    try:
        body = ToolCallRequest.model_validate_json(raw_body)
    except ValidationError as exc:
        fields = [
            ".".join(str(part) for part in error.get("loc", ()))[:128]
            for error in exc.errors()[:20]
        ]
        await append_security_event(
            session,
            event_type="GATEWAY_INVALID_REQUEST",
            severity="MEDIUM",
            metadata_json={"fields": fields},
            agent_id=agent.id,
            request_id=getattr(request.state, "request_id", None),
            source_ip=source_ip,
        )
        await session.commit()
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "VALIDATION_ERROR",
                    "message": "Request validation failed.",
                    "fields": fields,
                },
                "request_id": getattr(request.state, "request_id", None),
            },
        )

    request_id = body.request_id or getattr(request.state, "request_id", None) or str(uuid.uuid4())
    try:
        arguments = normalize_arguments(body.arguments)
    except InvalidArgumentsError as exc:
        return _error(exc.status_code, exc.code, exc.message, request_id)

    arguments_digest = arguments_hash(arguments)
    risk = assess_risk(arguments, tool_name=body.tool_name)
    if risk.threat_signals:
        try:
            await append_security_event(
                session,
                event_type="THREAT_DETECTED",
                severity="HIGH" if risk.risk_level in {"HIGH", "CRITICAL"} else "MEDIUM",
                metadata_json=build_threat_event_metadata(risk, tool_name=body.tool_name),
                agent_id=agent.id,
                request_id=request_id,
                source_ip=source_ip,
            )
            await session.commit()
        except Exception:
            await session.rollback()

    try:
        tool = await resolve_tool_for_agent(session, agent, body.tool_name)
    except ToolNotRegisteredError as exc:
        return await _deny(
            session,
            agent=agent,
            tool=None,
            tool_name=body.tool_name,
            reason=exc.message,
            risk=risk,
            arguments_digest=arguments_digest,
            request_id=request_id,
            source_ip=source_ip,
            status_code=403,
        )
    except SQLAlchemyError:
        logger.exception("gateway.tool_resolution_unavailable")
        return await _deny_dependency_unavailable(
            session,
            agent=agent,
            stage="tool_resolution",
            request_id=request_id,
            source_ip=source_ip,
        )

    schema_errors = _validate_arguments(tool, arguments)
    if schema_errors:
        return await _deny(
            session,
            agent=agent,
            tool=tool,
            tool_name=tool.name,
            reason="Tool arguments do not match the registered JSON Schema.",
            risk=risk,
            arguments_digest=arguments_digest,
            request_id=request_id,
            source_ip=source_ip,
            status_code=422,
        )

    if (
        len(arguments_digest) == 0
        or len(str(arguments).encode("utf-8")) > settings.gateway_max_tool_arguments_bytes
    ):
        return await _deny(
            session,
            agent=agent,
            tool=tool,
            tool_name=tool.name,
            reason="Tool arguments exceed the maximum allowed size.",
            risk=risk,
            arguments_digest=arguments_digest,
            request_id=request_id,
            source_ip=source_ip,
            status_code=413,
        )

    try:
        snapshots = await load_active_snapshots(
            session,
            agent=agent,
            tool=tool,
            role_ids=await _role_ids(session, agent),
        )
        facts = build_facts(
            agent=agent,
            tool=tool,
            request={"id": request_id, "source_ip": source_ip},
            resource={"type": "tool", "id": str(tool.id), "name": tool.name},
            context={**body.context, "risk": risk.to_dict()},
        )
        evaluation = evaluate_snapshots(snapshots, facts, request_id)
    except PolicyLoadError:
        return await _deny(
            session,
            agent=agent,
            tool=tool,
            tool_name=tool.name,
            reason="Policy evaluation unavailable (invalid or missing policy revision).",
            risk=risk,
            arguments_digest=arguments_digest,
            request_id=request_id,
            source_ip=source_ip,
            status_code=503,
        )
    except Exception:
        logger.exception("gateway.policy_evaluation_error")
        return await _deny(
            session,
            agent=agent,
            tool=tool,
            tool_name=tool.name,
            reason="Policy evaluation failed closed.",
            risk=risk,
            arguments_digest=arguments_digest,
            request_id=request_id,
            source_ip=source_ip,
            status_code=503,
        )

    # Approvals are handled only after the full authorization pipeline has
    # run again. Approvals never bypass authentication, suspension, schema,
    # permission, rate limits, or policy evaluation.
    approval: ApprovalRequest | None = None
    if body.approval_id is not None:
        try:
            approval = await _load_approval(session, agent=agent, approval_id=body.approval_id)
            _check_binding(
                approval,
                tool=tool,
                arguments_digest=arguments_digest,
                request_id=request_id,
            )
        except AgentShieldError as exc:
            await append_security_event(
                session,
                event_type="GATEWAY_APPROVAL_REJECTED",
                severity="HIGH",
                metadata_json={
                    "approval_id": str(body.approval_id),
                    "reason": exc.code,
                },
                agent_id=agent.id,
                request_id=request_id,
                source_ip=source_ip,
            )
            await session.commit()
            raise
        if risk.signals.get("sensitive_data_patterns"):
            return await _deny(
                session,
                agent=agent,
                tool=tool,
                tool_name=tool.name,
                reason="Sensitive data detected in tool arguments.",
                risk=risk,
                arguments_digest=arguments_digest,
                request_id=request_id,
                source_ip=source_ip,
                evaluation=evaluation,
            )
        if evaluation.decision == "DENY":
            return await _deny(
                session,
                agent=agent,
                tool=tool,
                tool_name=tool.name,
                reason="Approval cannot override a current DENY policy.",
                risk=risk,
                arguments_digest=arguments_digest,
                request_id=request_id,
                source_ip=source_ip,
                evaluation=evaluation,
            )
        if (
            evaluation.decision == "REQUIRE_APPROVAL"
            and approval.policy_version_id is not None
            and evaluation.matched_policy_version_id is not None
            and approval.policy_version_id != _uuid(evaluation.matched_policy_version_id)
        ):
            return await _deny(
                session,
                agent=agent,
                tool=tool,
                tool_name=tool.name,
                reason="The applicable policy changed after approval; a new approval is required.",
                risk=risk,
                arguments_digest=arguments_digest,
                request_id=request_id,
                source_ip=source_ip,
                evaluation=evaluation,
                status_code=409,
            )

        event = await _record_decision(
            session,
            agent=agent,
            tool=tool,
            tool_name=tool.name,
            decision=GatewayDecision.ALLOW,
            reason=f"Executed under approved request {approval.id}.",
            evaluation=evaluation,
            risk=risk,
            arguments_digest=arguments_digest,
            request_id=request_id,
            source_ip=source_ip,
        )
        async with execution_slot(
            redis,
            agent=agent,
            session=session,
            request_id=request_id,
            source_ip=source_ip,
        ):
            approval.consumed_at = _now()
            approval.execution_tool_call_event_id = event.id
            await session.flush()
            await session.commit()
            execution, result_body = await _execute_allowed(
                session,
                agent=agent,
                tool=tool,
                arguments=arguments,
                event=event,
                request_id=request_id,
            )
        return _success(
            request_id=request_id,
            decision="ALLOW",
            reason=f"Executed under approved request {approval.id}.",
            evaluation=evaluation,
            risk=risk,
            approval=approval,
            execution=execution,
            result=result_body,
        )

    # Risk escalation can only make a decision stricter. `escalate` is the same
    # rule set the policy-simulation endpoint uses, so a dry run predicts the
    # enforced outcome instead of a parallel implementation of it.
    decision, reason = escalate(
        evaluation.decision,
        evaluation.reason,
        risk,
        RiskThresholds(
            approval_risk_score=settings.require_approval_for_risk_score_above,
            injection_risk_score=settings.injection_risk_threshold,
        ),
    )

    if decision == "DENY":
        return await _deny(
            session,
            agent=agent,
            tool=tool,
            tool_name=tool.name,
            reason=reason,
            risk=risk,
            arguments_digest=arguments_digest,
            request_id=request_id,
            source_ip=source_ip,
            evaluation=evaluation,
        )

    if decision == "REQUIRE_APPROVAL":
        event = await _record_decision(
            session,
            agent=agent,
            tool=tool,
            tool_name=tool.name,
            decision=GatewayDecision.PENDING_APPROVAL,
            reason=reason,
            evaluation=evaluation,
            risk=risk,
            arguments_digest=arguments_digest,
            request_id=request_id,
            source_ip=source_ip,
        )
        approval = await _require_approval(
            session,
            agent=agent,
            tool=tool,
            event=event,
            arguments_digest=arguments_digest,
            request_id=request_id,
            source_ip=source_ip,
            evaluation=evaluation,
            risk=risk,
        )
        return _success(
            request_id=request_id,
            decision="REQUIRE_APPROVAL",
            reason=reason,
            evaluation=evaluation,
            risk=risk,
            approval=approval,
        )

    event = await _record_decision(
        session,
        agent=agent,
        tool=tool,
        tool_name=tool.name,
        decision=GatewayDecision.ALLOW,
        reason=reason,
        evaluation=evaluation,
        risk=risk,
        arguments_digest=arguments_digest,
        request_id=request_id,
        source_ip=source_ip,
    )
    await session.commit()
    async with execution_slot(
        redis,
        agent=agent,
        session=session,
        request_id=request_id,
        source_ip=source_ip,
    ):
        execution, result_body = await _execute_allowed(
            session,
            agent=agent,
            tool=tool,
            arguments=arguments,
            event=event,
            request_id=request_id,
        )
    return _success(
        request_id=request_id,
        decision="ALLOW",
        reason=reason,
        evaluation=evaluation,
        risk=risk,
        execution=execution,
        result=result_body,
    )


@router.get("/approval/{approval_id}")
async def approval_status(
    approval_id: uuid.UUID,
    request: Request,
    session: DbSession,
    redis: Annotated[Redis, Depends(get_redis)],  # noqa: B008
) -> JSONResponse:
    """Agent-authenticated approval status polling."""
    agent = await _authenticate(request, session)
    source_ip = client_ip(request)
    try:
        await check_gateway_rate_limit(
            redis, agent.id, source_ip, organization_id=agent.organization_id
        )
    except RateLimitError:
        raise
    except RedisError:
        logger.exception("gateway.approval_poll_rate_limit_store_unavailable")
        return await _deny_dependency_unavailable(
            session,
            agent=agent,
            stage="approval_poll",
            request_id=getattr(request.state, "request_id", None),
            source_ip=source_ip,
        )
    approval = await session.scalar(
        select(ApprovalRequest).where(
            ApprovalRequest.id == approval_id,
            ApprovalRequest.agent_id == agent.id,
        )
    )
    if approval is None:
        raise NotFoundError("Approval request not found.")
    if approval.status == ApprovalStatus.PENDING and approval.expires_at <= _now():
        approval.status = ApprovalStatus.EXPIRED
        await append_security_event(
            session,
            event_type="APPROVAL_EXPIRED_AT_GATEWAY",
            severity="MEDIUM",
            metadata_json={"approval_id": str(approval.id)},
            agent_id=agent.id,
            request_id=approval.request_id,
        )
        await session.commit()
    return JSONResponse(
        status_code=200,
        content={
            "request_id": approval.request_id,
            "approval": _approval_payload(approval),
            "can_execute": approval.status == ApprovalStatus.APPROVED
            and approval.consumed_at is None
            and approval.expires_at > _now(),
        },
    )


@router.post("/mcp")
async def mcp_rpc(
    request: Request,
    session: DbSession,
    redis: Annotated[Redis, Depends(get_redis)],  # noqa: B008
) -> JSONResponse:
    """Secure MCP JSON-RPC entry point.

    Every MCP tool call is translated into the normal gateway request and
    routed through the same fail-closed enforcement path. There is no
    alternate execution route.
    """
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse(
            status_code=200,
            content={
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            },
        )

    if not isinstance(payload, dict):
        return JSONResponse(
            status_code=200,
            content={
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid request"},
            },
        )

    if payload.get("jsonrpc") != "2.0":
        return JSONResponse(
            status_code=200,
            content={
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid request: jsonrpc must be '2.0'."},
            },
        )

    rpc_id = payload.get("id")
    # bool is a subclass of int, but JSON-RPC 2.0 allows only String, Number or Null.
    if rpc_id is not None and (isinstance(rpc_id, bool) or not isinstance(rpc_id, str | int)):
        return JSONResponse(
            status_code=200,
            content={
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32600,
                    "message": "Invalid request: id must be a string or integer.",
                },
            },
        )

    method = payload.get("method")
    if method != "tools/call":
        return JSONResponse(
            status_code=200,
            content={
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {"code": -32601, "message": "Method not found"},
            },
        )

    params = payload.get("params")
    if params is not None and not isinstance(params, dict):
        return _invalid_params(rpc_id, "Invalid params: params must be a JSON object")
    if params is None:
        params = {}
    tool_name = params.get("name")
    if not isinstance(tool_name, str) or not _TOOL_NAME_RE.match(tool_name):
        return JSONResponse(
            status_code=200,
            content={
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {"code": -32602, "message": "Invalid params: valid tool name is required"},
            },
        )
    # Malformed objects are rejected, never coerced to ``{}``. The direct gateway
    # answers the same payload with 422; silently emptying it here would execute
    # the adapter with arguments the caller never sent, and would erase the facts
    # that context-conditional DENY policies match on (a missing path never
    # matches), turning a DENY into an ALLOW.
    arguments = params.get("arguments", {})
    if not isinstance(arguments, dict):
        return _invalid_params(rpc_id, "Invalid params: arguments must be a JSON object")
    context = params.get("context", {})
    if not isinstance(context, dict):
        return _invalid_params(rpc_id, "Invalid params: context must be a JSON object")
    argument_bytes = len(json.dumps(arguments, default=str).encode("utf-8"))
    if argument_bytes > settings.gateway_max_tool_arguments_bytes:
        return JSONResponse(
            status_code=200,
            content={
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {
                    "code": -32602,
                    "message": "Invalid params: arguments exceed the maximum size",
                },
            },
        )

    request_id = params.get("request_id")
    if request_id is not None:
        if not isinstance(request_id, str) or not _REQUEST_ID_RE.match(request_id):
            return JSONResponse(
                status_code=200,
                content={
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "error": {"code": -32602, "message": "Invalid params: request_id is invalid"},
                },
            )
    elif isinstance(rpc_id, str) and _REQUEST_ID_RE.match(rpc_id):
        # The JSON-RPC id doubles as the correlation key only when it is itself a
        # safe request id; otherwise it falls back to server-generated request ids
        # rather than letting a caller shape audit correlation.
        request_id = rpc_id
    approval_id = params.get("approval_id")
    if approval_id is not None:
        # Validated here so a malformed identifier is an invalid-params error rather
        # than a gateway 422 surfacing as a JSON-RPC server error.
        if not isinstance(approval_id, str):
            return _invalid_params(rpc_id, "Invalid params: approval_id must be a UUID string")
        try:
            uuid.UUID(approval_id)
        except ValueError:
            return _invalid_params(rpc_id, "Invalid params: approval_id must be a UUID string")

    gateway_body = {
        "tool_name": tool_name,
        "arguments": arguments,
        "context": context,
        "request_id": request_id,
        "approval_id": approval_id,
    }
    body_bytes = json.dumps(gateway_body).encode("utf-8")

    forwarded_headers = []
    for key, value in request.headers.items():
        if key.lower() in {"x-agent-id", "x-agent-api-key", "x-request-id", "x-forwarded-for"}:
            forwarded_headers.append((key.lower().encode("ascii"), value.encode("latin-1")))
    forwarded_headers.append((b"content-type", b"application/json"))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": request.url.scheme,
        "path": "/gateway/v1/tool-call",
        "raw_path": b"/gateway/v1/tool-call",
        "query_string": b"",
        "root_path": "",
        "headers": forwarded_headers,
        # Normally set by Starlette.__call__; the bridge builds the scope by hand, so
        # without it gateway errors cannot reach the app's registered handlers.
        "app": request.app,
        # Carry the real socket peer through unchanged: proxy trust is decided from
        # this value, so fabricating one here could make an untrusted caller look
        # like a configured trusted proxy.
        "client": (request.client.host, request.client.port) if request.client else None,
        "server": (request.url.hostname or "127.0.0.1", request.url.port or 80),
    }

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": body_bytes, "more_body": False}

    inner_request = Request(scope, receive)
    # Preserve the outer request correlation id so authentication failures that
    # occur inside the translated gateway call are still auditable.
    inner_request.state.request_id = getattr(request.state, "request_id", None)
    try:
        with audit_channel("mcp"):
            result = await asyncio.wait_for(
                tool_call(inner_request, session, redis),
                timeout=settings.gateway_execution_timeout_seconds + 5,
            )
    except Exception as exc:
        translated = await _translated_gateway_error(inner_request, exc)
        if translated is not None:
            result = translated
        else:
            # The traceback stays server-side; the JSON-RPC error below is deliberately
            # generic. Without this an audit-write or policy regression on the MCP path
            # would be invisible in the logs.
            logger.exception("mcp.gateway_error")
            return JSONResponse(
                status_code=200,
                content={
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "error": {"code": -32000, "message": "Gateway enforcement failed closed"},
                },
            )

    try:
        data = json.loads(bytes(result.body).decode("utf-8"))
    except Exception:
        data = {"error": {"code": "INVALID_RESPONSE", "message": "Invalid gateway response"}}

    # The MCP caller is the model: adapter output must never flow back to it. The
    # direct /tool-call API may return `result` to an authorized backend caller, but
    # the bridge strips it here so tool output cannot reach the LLM (STEP 4 TASK 12).
    if isinstance(data, dict):
        data.pop("result", None)

    if result.status_code >= 400:
        error = data.get("error", {}) if isinstance(data, dict) else {}
        # Authentication, throttling and dependency outages are transport-level
        # failures: keep their HTTP meaning so clients and monitoring can react.
        # Authorization decisions stay inside the JSON-RPC envelope at HTTP 200.
        transport_status = result.status_code if result.status_code in {401, 429, 503} else 200
        return JSONResponse(
            status_code=transport_status,
            content={
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {
                    "code": -32000,
                    "message": error.get("message", "Gateway request failed"),
                    "data": data,
                },
            },
        )

    return JSONResponse(
        status_code=200,
        content={"jsonrpc": "2.0", "id": rpc_id, "result": data},
    )
