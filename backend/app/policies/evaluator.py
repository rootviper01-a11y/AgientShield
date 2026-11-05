"""Pure, deterministic policy evaluation for AgentShield.

Security invariants
--------------------
- Default deny: if no policy matches, decision is DENY.
- Deny-wins: any matching DENY short-circuits the evaluation to DENY.
- Priority: lower priority number = evaluated first (tie broken by deny-wins).
- Fail closed: malformed conditions, exceptions, or missing data never
  result in ALLOW.
- No side effects: this module never writes to the database, never calls
  tools, and never creates approvals.

The evaluator loads the active policy set (callers are responsible for
scoping by organization/agent/tool). Every decision is returned with a
machine-readable explanation and correlation metadata.
"""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

from app.models.policy import PolicyEffect
from app.policies.conditions import ConditionError, evaluate_conditions

__all__ = ["EvaluationResult", "PolicyEvaluator", "PolicySnapshot", "build_facts"]


@dataclass(slots=True)
class PolicySnapshot:
    """Immutable policy fields used for evaluation.

    Built from ``policy_versions.snapshot_json`` so authorization uses the
    exact revision that was reviewed, not a mutable row.
    """

    id: uuid.UUID
    version_id: uuid.UUID
    name: str
    effect: PolicyEffect
    priority: int
    conditions_json: dict[str, Any] | None
    is_active: bool
    created_at: datetime
    organization_id: uuid.UUID | None = None
    agent_id: uuid.UUID | None = None
    tool_id: uuid.UUID | None = None
    role_id: int | None = None


@dataclass(slots=True)
class EvaluationResult:
    decision: str
    reason: str
    matched_policy_id: str | None
    matched_policy_ids: list[str]
    matched_policy_version_id: str | None
    evaluation_timestamp: str
    request_id: str | None
    explanations: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_facts(
    *,
    agent: Any = None,
    tool: Any = None,
    organization: Any = None,
    request: dict[str, Any] | None = None,
    resource: dict[str, Any] | None = None,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a fact dictionary consumed by the ABAC condition evaluator."""

    facts: dict[str, Any] = {
        "request": request or {},
        "resource": resource or {},
        "context": context or {},
    }

    if agent is not None:
        facts["agent"] = {
            "id": agent.id,
            "name": agent.name,
            "organization_id": agent.organization_id,
            "owner_id": agent.owner_id,
            "is_active": agent.is_active,
            "is_suspended": agent.is_suspended,
            "metadata": getattr(agent, "metadata_json", None) or {},
        }
        # Also expose metadata as top-level dotted paths for convenience.
        for key, value in (facts["agent"]["metadata"] or {}).items():
            facts[f"agent.metadata.{key}"] = value
    if tool is not None:
        facts["tool"] = {
            "id": tool.id,
            "name": tool.name,
            "organization_id": tool.organization_id,
            "owner_id": tool.owner_id,
            "is_active": tool.is_active,
        }
    if organization is not None:
        facts["organization"] = {
            "id": organization.id,
            "name": organization.name,
        }
    return facts


class PolicyEvaluator:
    """Pure policy evaluator with deterministic conflict resolution."""

    def evaluate(
        self,
        policies: list[Any],
        facts: dict[str, Any],
        request_id: str | None = None,
        policy_versions: dict[uuid.UUID, uuid.UUID] | None = None,
    ) -> EvaluationResult:
        policy_versions = policy_versions or {}
        explanations: list[dict[str, Any]] = []
        matched: list[Any] = []

        for policy in policies:
            if not policy.is_active:
                continue
            try:
                conditions = policy.conditions_json
                if evaluate_conditions(conditions, facts):
                    matched.append(policy)
                    explanations.append(
                        {
                            "policy_id": str(policy.id),
                            "policy_name": policy.name,
                            "effect": policy.effect.value,
                            "priority": policy.priority,
                            "conditions_json": conditions,
                            "matched": True,
                        }
                    )
            except ConditionError as exc:
                # Fail closed: an invalid condition can never authorize access.
                explanations.append(
                    {
                        "policy_id": str(policy.id),
                        "policy_name": policy.name,
                        "effect": policy.effect.value,
                        "priority": policy.priority,
                        "matched": False,
                        "error": "invalid_conditions",
                        "reason": str(exc),
                    }
                )
            except Exception as exc:  # pragma: no cover - defensive
                explanations.append(
                    {
                        "policy_id": str(policy.id),
                        "policy_name": policy.name,
                        "effect": policy.effect.value,
                        "priority": policy.priority,
                        "matched": False,
                        "error": "evaluation_error",
                        "reason": type(exc).__name__,
                    }
                )

        if not matched:
            return EvaluationResult(
                decision="DENY",
                reason="No matching policy (default deny).",
                matched_policy_id=None,
                matched_policy_ids=[],
                matched_policy_version_id=None,
                evaluation_timestamp=datetime.now(UTC).isoformat(),
                request_id=request_id,
                explanations=explanations,
            )

        # Deterministic ordering: priority asc, then created_at asc, then id asc
        ordered = sorted(
            matched,
            key=lambda p: (p.priority, p.created_at, str(p.id)),
        )

        def _version_id(policy: Any) -> str | None:
            version_id = getattr(policy, "version_id", None) or policy_versions.get(policy.id)
            return str(version_id) if version_id else None

        # Deny-wins conflict resolution
        for policy in ordered:
            if policy.effect == PolicyEffect.DENY:
                return EvaluationResult(
                    decision="DENY",
                    reason=f"Denied by policy '{policy.name}' (deny-wins).",
                    matched_policy_id=str(policy.id),
                    matched_policy_ids=[str(p.id) for p in ordered],
                    matched_policy_version_id=_version_id(policy),
                    evaluation_timestamp=datetime.now(UTC).isoformat(),
                    request_id=request_id,
                    explanations=explanations,
                )

        for policy in ordered:
            if policy.effect == PolicyEffect.PENDING_APPROVAL:
                return EvaluationResult(
                    decision="REQUIRE_APPROVAL",
                    reason=f"Approval required by policy '{policy.name}'.",
                    matched_policy_id=str(policy.id),
                    matched_policy_ids=[str(p.id) for p in ordered],
                    matched_policy_version_id=_version_id(policy),
                    evaluation_timestamp=datetime.now(UTC).isoformat(),
                    request_id=request_id,
                    explanations=explanations,
                )

        # Explicit ALLOW only when no deny and no approval requirement remains
        for policy in ordered:
            if policy.effect == PolicyEffect.ALLOW:
                return EvaluationResult(
                    decision="ALLOW",
                    reason=f"Allowed by policy '{policy.name}'.",
                    matched_policy_id=str(policy.id),
                    matched_policy_ids=[str(p.id) for p in ordered],
                    matched_policy_version_id=_version_id(policy),
                    evaluation_timestamp=datetime.now(UTC).isoformat(),
                    request_id=request_id,
                    explanations=explanations,
                )

        return EvaluationResult(
            decision="DENY",
            reason="No explicit allow after policy resolution (default deny).",
            matched_policy_id=None,
            matched_policy_ids=[str(p.id) for p in ordered],
            matched_policy_version_id=None,
            evaluation_timestamp=datetime.now(UTC).isoformat(),
            request_id=request_id,
            explanations=explanations,
        )
