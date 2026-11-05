"""Policy authoring, immutable versions, activation, and simulation."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.core.dependencies import require_permission
from app.core.errors import NotFoundError
from app.db.session import DbSession
from app.gateway.security_checks import assess_risk
from app.models.agent import Agent
from app.models.policy import Policy, PolicyEffect, PolicyType
from app.models.tool import Tool
from app.models.user import User, UserRole
from app.policies.conditions import ConditionError, validate_conditions
from app.policies.escalation import RiskThresholds, escalate
from app.policies.evaluator import PolicyEvaluator, build_facts
from app.policies.service import (
    PolicyLoadError,
    create_policy,
    latest_version_map,
    load_active_snapshots,
    set_policy_active,
    update_policy,
)
from app.repositories.security_events import append_security_event

router = APIRouter()


class PolicyDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    type: PolicyType = PolicyType.RBAC
    effect: str = Field(default="DENY")
    priority: int = Field(default=100, ge=0, le=100_000)
    conditions_json: dict[str, Any] | None = None
    role_id: int | None = Field(default=None, ge=1)
    tool_id: uuid.UUID | None = None
    agent_id: uuid.UUID | None = None
    is_active: bool = True

    @field_validator("effect")
    @classmethod
    def valid_effect(cls, value: str) -> str:
        normalized = value.upper()
        if normalized == "REQUIRE_APPROVAL":
            normalized = "PENDING_APPROVAL"
        if normalized not in {item.value for item in PolicyEffect}:
            raise ValueError("effect must be ALLOW, DENY, or REQUIRE_APPROVAL.")
        return normalized

    @field_validator("conditions_json")
    @classmethod
    def valid_conditions(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        try:
            validate_conditions(value)
        except ConditionError as exc:
            raise ValueError(str(exc)) from exc
        return value


class PolicyCreate(PolicyDefinition):
    pass


class PolicyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    type: PolicyType | None = None
    effect: str | None = None
    priority: int | None = Field(default=None, ge=0, le=100_000)
    conditions_json: dict[str, Any] | None = None
    role_id: int | None = Field(default=None, ge=1)
    tool_id: uuid.UUID | None = None
    agent_id: uuid.UUID | None = None
    is_active: bool | None = None

    @field_validator("effect")
    @classmethod
    def valid_effect(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.upper()
        if normalized == "REQUIRE_APPROVAL":
            normalized = "PENDING_APPROVAL"
        if normalized not in {item.value for item in PolicyEffect}:
            raise ValueError("effect must be ALLOW, DENY, or REQUIRE_APPROVAL.")
        return normalized

    @field_validator("conditions_json")
    @classmethod
    def valid_conditions(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        try:
            validate_conditions(value)
        except ConditionError as exc:
            raise ValueError(str(exc)) from exc
        return value

    @model_validator(mode="after")
    def at_least_one_change(self) -> PolicyUpdate:
        if not self.model_fields_set:
            raise ValueError("At least one field must be supplied.")
        return self


class SimulationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: uuid.UUID
    tool_id: uuid.UUID
    arguments: dict[str, Any] = Field(default_factory=dict)
    context: dict[str, Any] = Field(default_factory=dict)
    policy_ids: list[uuid.UUID] | None = Field(default=None, max_length=200)
    proposed_policies: list[PolicyDefinition] | None = Field(default=None, max_length=100)
    request_id: str | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def one_source(self) -> SimulationRequest:
        if self.policy_ids is not None and self.proposed_policies is not None:
            raise ValueError("Supply policy_ids or proposed_policies, not both.")
        return self


def _serialize(policy: Policy, version_number: int | None = None) -> dict[str, Any]:
    return {
        "id": policy.id,
        "name": policy.name,
        "description": policy.description,
        "type": policy.type.value,
        "effect": policy.effect.value,
        "priority": policy.priority,
        "conditions_json": policy.conditions_json,
        "role_id": policy.role_id,
        "tool_id": policy.tool_id,
        "agent_id": policy.agent_id,
        "organization_id": policy.organization_id,
        "is_active": policy.is_active,
        "version_number": version_number,
        "created_at": policy.created_at,
        "updated_at": policy.updated_at,
    }


async def _scoped_policy(session: AsyncSession, user: User, policy_id: uuid.UUID) -> Policy:
    scope = (
        Policy.organization_id == user.organization_id
        if user.organization_id is not None
        else Policy.created_by_id == user.id
    )
    policy = await session.scalar(select(Policy).where(Policy.id == policy_id, scope))
    if policy is None:
        raise NotFoundError()
    return policy


@router.post("/policies", status_code=201)
async def create_policy_route(
    body: PolicyCreate,
    request: Request,
    session: DbSession,
    user: Annotated[User, Depends(require_permission("policies", "create"))],
) -> dict[str, object]:
    policy = await create_policy(
        session,
        user,
        name=body.name,
        description=body.description,
        policy_type=body.type,
        effect=PolicyEffect(body.effect),
        priority=body.priority,
        conditions_json=body.conditions_json,
        role_id=body.role_id,
        tool_id=body.tool_id,
        agent_id=body.agent_id,
        is_active=body.is_active,
    )
    versions = await latest_version_map(session, [policy.id])
    version = versions.get(policy.id)
    return _serialize(policy, version.version_number if version else None)


@router.get("/policies/{policy_id}")
async def get_policy_route(
    policy_id: uuid.UUID,
    session: DbSession,
    user: Annotated[User, Depends(require_permission("policies", "read"))],
) -> dict[str, object]:
    policy = await _scoped_policy(session, user, policy_id)
    version = (await latest_version_map(session, [policy.id])).get(policy.id)
    return _serialize(policy, version.version_number if version else None)


@router.patch("/policies/{policy_id}")
async def update_policy_route(
    policy_id: uuid.UUID,
    body: PolicyUpdate,
    request: Request,
    session: DbSession,
    user: Annotated[User, Depends(require_permission("policies", "update"))],
) -> dict[str, object]:
    changes = body.model_dump(exclude_unset=True)
    if "effect" in changes and changes["effect"] is not None:
        changes["effect"] = PolicyEffect(changes["effect"])
    if "type" in changes and changes["type"] is None:
        changes.pop("type")
    policy = await update_policy(session, user, policy_id, changes)
    version = (await latest_version_map(session, [policy.id])).get(policy.id)
    return _serialize(policy, version.version_number if version else None)


@router.post("/policies/{policy_id}/activate")
async def activate_policy_route(
    policy_id: uuid.UUID,
    request: Request,
    session: DbSession,
    user: Annotated[User, Depends(require_permission("policies", "update"))],
) -> dict[str, object]:
    policy = await set_policy_active(session, user, policy_id, True)
    return _serialize(policy)


@router.post("/policies/{policy_id}/deactivate")
async def deactivate_policy_route(
    policy_id: uuid.UUID,
    request: Request,
    session: DbSession,
    user: Annotated[User, Depends(require_permission("policies", "update"))],
) -> dict[str, object]:
    policy = await set_policy_active(session, user, policy_id, False)
    return _serialize(policy)


@router.get("/policies/{policy_id}/versions")
async def policy_versions_route(
    policy_id: uuid.UUID,
    session: DbSession,
    user: Annotated[User, Depends(require_permission("policies", "read"))],
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
) -> dict[str, object]:
    from app.policies.service import list_policy_versions

    versions = await list_policy_versions(session, user, policy_id)
    start = (page - 1) * page_size
    return {
        "data": [
            {
                "id": version.id,
                "policy_id": version.policy_id,
                "version_number": version.version_number,
                "snapshot_json": version.snapshot_json,
                "created_by_id": version.created_by_id,
                "created_at": version.created_at,
            }
            for version in versions[start : start + page_size]
        ],
        "meta": {"page": page, "page_size": page_size, "total": len(versions)},
    }


@router.post("/policies/simulate")
async def simulate_policy_route(
    body: SimulationRequest,
    request: Request,
    session: DbSession,
    user: Annotated[User, Depends(require_permission("policies", "simulate"))],
) -> dict[str, object]:
    """Pure dry-run. Never creates approvals or executes tools."""
    agent_scope = (
        Agent.organization_id == user.organization_id
        if user.organization_id is not None
        else Agent.owner_id == user.id
    )
    agent = await session.scalar(select(Agent).where(Agent.id == body.agent_id, agent_scope))
    if agent is None:
        raise NotFoundError("Agent not found in your workspace.")
    tool_scope = (
        Tool.organization_id == user.organization_id
        if user.organization_id is not None
        else Tool.owner_id == user.id
    )
    tool = await session.scalar(select(Tool).where(Tool.id == body.tool_id, tool_scope))
    if tool is None:
        raise NotFoundError("Tool not found in your workspace.")

    risk = assess_risk(body.arguments, tool_name=tool.name)

    facts = build_facts(
        agent=agent,
        tool=tool,
        request={
            "id": body.request_id,
            "source_ip": request.client.host if request.client else None,
        },
        resource={"type": "tool", "id": str(tool.id), "name": tool.name},
        context={**body.context, "arguments": body.arguments, "risk": risk.to_dict()},
    )

    evaluator = PolicyEvaluator()
    if body.proposed_policies is not None:
        proposed: list[Policy] = []
        for definition in body.proposed_policies:
            proposed.append(
                Policy(
                    id=uuid.uuid4(),
                    name=definition.name,
                    description=definition.description,
                    type=definition.type,
                    effect=PolicyEffect(definition.effect),
                    priority=definition.priority,
                    conditions_json=definition.conditions_json,
                    role_id=definition.role_id,
                    tool_id=definition.tool_id,
                    agent_id=definition.agent_id,
                    organization_id=user.organization_id,
                    is_active=definition.is_active,
                    created_by_id=user.id,
                    created_at=datetime.now(UTC),
                    updated_at=datetime.now(UTC),
                )
            )
        evaluation = evaluator.evaluate(proposed, facts, request_id=body.request_id)
        source = "proposed"
    else:
        try:
            snapshots = await load_active_snapshots(
                session,
                agent=agent,
                tool=tool,
                role_ids=[
                    role_id
                    for (role_id,) in (
                        await session.execute(
                            select(UserRole.role_id).where(UserRole.user_id == agent.owner_id)
                        )
                    ).all()
                ],
            )
        except PolicyLoadError as exc:
            raise HTTPException(
                status_code=503,
                detail="An active policy is missing an immutable revision.",
            ) from exc
        if body.policy_ids is not None:
            wanted = set(body.policy_ids)
            snapshots = [snapshot for snapshot in snapshots if snapshot.id in wanted]
        evaluation = evaluator.evaluate(snapshots, facts, request_id=body.request_id)
        source = "live"

    await append_security_event(
        session,
        event_type="POLICY_SIMULATED",
        severity="LOW",
        metadata_json={
            "agent_id": str(agent.id),
            "tool_id": str(tool.id),
            "decision": evaluation.decision,
            "source": source,
        },
        actor_user_id=user.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=request.client.host if request.client else None,
    )
    await session.commit()
    settings = get_settings()
    decision, reason = escalate(
        evaluation.decision,
        evaluation.reason,
        risk,
        RiskThresholds(
            approval_risk_score=settings.require_approval_for_risk_score_above,
            injection_risk_score=settings.injection_risk_threshold,
        ),
    )
    result = evaluation.to_dict()
    result["decision"] = decision
    result["reason"] = reason
    result["simulated"] = True
    result["executed"] = False
    return result
