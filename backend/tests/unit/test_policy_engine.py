"""Pure policy-engine invariants: deterministic, deny-by-default, deny-wins."""

from __future__ import annotations

import uuid

import pytest

from app.models.enums import GatewayDecision
from app.models.policy import Policy, PolicyEffect, PolicyType
from app.policies.engine import DecisionResult, EvaluationContext, evaluate_policies

OWNER_ROLE_ID = 7


def _policy(
    *,
    effect: PolicyEffect,
    priority: int = 100,
    policy_type: PolicyType = PolicyType.RBAC,
    conditions: dict[str, object] | None = None,
    agent_id: uuid.UUID | None = None,
    tool_id: uuid.UUID | None = None,
    role_id: int | None = None,
    is_active: bool = True,
) -> Policy:
    return Policy(
        id=uuid.uuid4(),
        name=f"unit-policy-{uuid.uuid4().hex}",
        type=policy_type,
        effect=effect,
        priority=priority,
        conditions_json=conditions,
        agent_id=agent_id,
        tool_id=tool_id,
        role_id=role_id,
        is_active=is_active,
        created_by_id=uuid.uuid4(),
    )


def _context(
    *,
    agent_id: uuid.UUID | None = None,
    tool_id: uuid.UUID | None = None,
    arguments: dict[str, object] | None = None,
) -> EvaluationContext:
    return EvaluationContext(
        agent_id=str(agent_id or uuid.uuid4()),
        agent_name="unit-agent",
        agent_metadata={"environment": "test"},
        tool_id=str(tool_id or uuid.uuid4()),
        tool_name="unit-tool",
        owner_id=str(uuid.uuid4()),
        owner_roles=frozenset({OWNER_ROLE_ID}),
        arguments=arguments if arguments is not None else {"text": "hello"},
    )


def test_empty_policy_set_denies_by_default() -> None:
    result = evaluate_policies([], _context())
    assert result == DecisionResult(GatewayDecision.DENY, None, "NO_MATCHING_ALLOW_POLICY")


def test_matching_allow_policy_allows() -> None:
    allow = _policy(effect=PolicyEffect.ALLOW)
    assert evaluate_policies([allow], _context()).decision == GatewayDecision.ALLOW


def test_deny_wins_over_allow_regardless_of_priority() -> None:
    deny = _policy(effect=PolicyEffect.DENY, priority=999)
    allow = _policy(effect=PolicyEffect.ALLOW, priority=1)
    result = evaluate_policies([allow, deny], _context())
    assert result.decision == GatewayDecision.DENY
    assert result.policy_id == str(deny.id)


def test_pending_approval_when_no_deny_matches() -> None:
    pending = _policy(effect=PolicyEffect.PENDING_APPROVAL)
    allow = _policy(effect=PolicyEffect.ALLOW)
    assert (
        evaluate_policies([allow, pending], _context()).decision == GatewayDecision.PENDING_APPROVAL
    )


def test_inactive_policy_is_ignored() -> None:
    inactive_allow = _policy(effect=PolicyEffect.ALLOW, is_active=False)
    assert evaluate_policies([inactive_allow], _context()).decision == GatewayDecision.DENY


def test_agent_scoped_policy_only_matches_its_agent() -> None:
    agent_id = uuid.uuid4()
    policy = _policy(effect=PolicyEffect.ALLOW, agent_id=agent_id)
    assert (
        evaluate_policies([policy], _context(agent_id=agent_id)).decision == GatewayDecision.ALLOW
    )
    assert evaluate_policies([policy], _context()).decision == GatewayDecision.DENY


def test_tool_scoped_policy_only_matches_its_tool() -> None:
    tool_id = uuid.uuid4()
    policy = _policy(effect=PolicyEffect.ALLOW, tool_id=tool_id)
    assert evaluate_policies([policy], _context(tool_id=tool_id)).decision == GatewayDecision.ALLOW
    assert evaluate_policies([policy], _context()).decision == GatewayDecision.DENY


def test_role_scoped_policy_requires_owner_role() -> None:
    policy = _policy(effect=PolicyEffect.ALLOW, role_id=OWNER_ROLE_ID)
    assert evaluate_policies([policy], _context()).decision == GatewayDecision.ALLOW
    other = _policy(effect=PolicyEffect.ALLOW, role_id=OWNER_ROLE_ID + 1)
    assert evaluate_policies([other], _context()).decision == GatewayDecision.DENY


def test_abac_condition_must_match() -> None:
    conditions = {"attribute": "arguments.text", "op": "eq", "value": "hello"}
    policy = _policy(effect=PolicyEffect.ALLOW, policy_type=PolicyType.ABAC, conditions=conditions)
    assert (
        evaluate_policies([policy], _context(arguments={"text": "hello"})).decision
        == GatewayDecision.ALLOW
    )
    assert (
        evaluate_policies([policy], _context(arguments={"text": "other"})).decision
        == GatewayDecision.DENY
    )


def test_abac_compound_and_or_conditions() -> None:
    conditions = {
        "operator": "AND",
        "conditions": [
            {"attribute": "agent.metadata.environment", "op": "eq", "value": "test"},
            {
                "operator": "OR",
                "conditions": [
                    {"attribute": "arguments.text", "op": "eq", "value": "hello"},
                    {"attribute": "arguments.text", "op": "eq", "value": "world"},
                ],
            },
        ],
    }
    policy = _policy(effect=PolicyEffect.ALLOW, policy_type=PolicyType.ABAC, conditions=conditions)
    assert (
        evaluate_policies([policy], _context(arguments={"text": "world"})).decision
        == GatewayDecision.ALLOW
    )
    assert (
        evaluate_policies([policy], _context(arguments={"text": "nope"})).decision
        == GatewayDecision.DENY
    )


def test_abac_missing_conditions_fails_closed() -> None:
    policy = _policy(effect=PolicyEffect.ALLOW, policy_type=PolicyType.ABAC)
    with pytest.raises(ValueError):
        evaluate_policies([policy], _context())


def test_abac_unsupported_shape_fails_closed() -> None:
    policy = _policy(
        effect=PolicyEffect.ALLOW,
        policy_type=PolicyType.ABAC,
        conditions={"unexpected": "shape"},
    )
    with pytest.raises(ValueError):
        evaluate_policies([policy], _context())


def test_abac_unsupported_operator_fails_closed() -> None:
    policy = _policy(
        effect=PolicyEffect.ALLOW,
        policy_type=PolicyType.ABAC,
        conditions={"attribute": "arguments.text", "op": "regex", "value": ".*"},
    )
    with pytest.raises(ValueError):
        evaluate_policies([policy], _context())


def test_comparison_operators_do_not_coerce_types() -> None:
    conditions = {"attribute": "arguments.text", "op": "gt", "value": 1}
    policy = _policy(effect=PolicyEffect.ALLOW, policy_type=PolicyType.ABAC, conditions=conditions)
    assert (
        evaluate_policies([policy], _context(arguments={"text": "100"})).decision
        == GatewayDecision.DENY
    )


def test_evaluation_is_deterministic() -> None:
    policies = [
        _policy(effect=PolicyEffect.ALLOW, priority=2),
        _policy(effect=PolicyEffect.DENY, priority=2),
    ]
    context = _context()
    assert evaluate_policies(policies, context) == evaluate_policies(policies, context)
