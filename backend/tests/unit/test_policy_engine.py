"""Deterministic unit tests for the pure policy engine and condition language."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from app.models.policy import PolicyEffect
from app.policies.conditions import ConditionError, evaluate_conditions, validate_conditions
from app.policies.evaluator import PolicyEvaluator, PolicySnapshot, build_facts


def _snapshot(
    *,
    effect: PolicyEffect,
    priority: int = 100,
    conditions: dict | None = None,
    name: str = "policy",
    version_id: uuid.UUID | None = None,
) -> PolicySnapshot:
    return PolicySnapshot(
        id=uuid.uuid4(),
        version_id=version_id or uuid.uuid4(),
        name=name,
        effect=effect,
        priority=priority,
        conditions_json=conditions,
        is_active=True,
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
    )


def _facts() -> dict:
    return build_facts(
        agent=SimpleNamespace(
            id=uuid.uuid4(),
            name="billing-agent",
            organization_id=None,
            owner_id=uuid.uuid4(),
            is_active=True,
            is_suspended=False,
            metadata_json={"department": "finance", "tier": "gold"},
        ),
        tool=SimpleNamespace(
            id=uuid.uuid4(),
            name="refund.create",
            organization_id=None,
            owner_id=uuid.uuid4(),
            is_active=True,
        ),
        request={"id": "req-1", "source_ip": "10.1.2.3"},
        resource={"type": "tool", "name": "refund.create"},
        context={"amount": 250, "currency": "USD"},
    )


def test_conditions_support_operators_and_missing_paths() -> None:
    facts = _facts()
    assert evaluate_conditions({"agent.metadata.department": "finance"}, facts)
    assert evaluate_conditions({"context.amount": {"lte": 500}}, facts)
    assert evaluate_conditions({"context.amount": {"gt": 500}}, facts) is False
    assert evaluate_conditions({"tool.name": {"in": ["refund.create"]}}, facts)
    assert evaluate_conditions({"request.source_ip": {"matches": r"^10\."}}, facts)
    assert evaluate_conditions({"agent.metadata.missing": {"exists": False}}, facts)
    assert evaluate_conditions({"agent.metadata.missing": "anything"}, facts) is False
    assert evaluate_conditions(
        {"all": [{"agent.metadata.department": "finance"}, {"context.amount": {"lt": 300}}]},
        facts,
    )
    assert evaluate_conditions(
        {"any": [{"context.amount": {"gt": 1000}}, {"context.currency": "USD"}]}, facts
    )
    assert evaluate_conditions({"not": {"context.amount": {"gt": 1000}}}, facts)


@pytest.mark.parametrize(
    "conditions",
    [
        {"context.amount": {"gt": 1, "bogus": 1}},
        {"all": []},
        {"context.amount": {"in": "not-a-list"}},
        {"request.source_ip": {"matches": "("}},
        {"context.amount": {"gt": "not-a-number"}},
    ],
)
def test_invalid_conditions_are_rejected(conditions: dict) -> None:
    with pytest.raises(ConditionError):
        validate_conditions(conditions)


def test_default_deny_without_any_policy() -> None:
    result = PolicyEvaluator().evaluate([], _facts(), request_id="req-1")
    assert result.decision == "DENY"
    assert result.matched_policy_ids == []
    assert "default deny" in result.reason.lower()


def test_explicit_allow_and_version_binding() -> None:
    version_id = uuid.uuid4()
    policy = _snapshot(effect=PolicyEffect.ALLOW, version_id=version_id)
    result = PolicyEvaluator().evaluate([policy], _facts(), request_id="req-1")
    assert result.decision == "ALLOW"
    assert result.matched_policy_version_id == str(version_id)
    assert result.request_id == "req-1"


def test_deny_wins_over_allow_even_at_lower_priority() -> None:
    allow = _snapshot(effect=PolicyEffect.ALLOW, priority=1, name="allow")
    deny = _snapshot(effect=PolicyEffect.DENY, priority=999, name="deny")
    result = PolicyEvaluator().evaluate([allow, deny], _facts())
    assert result.decision == "DENY"
    assert "deny-wins" in result.reason
    assert result.matched_policy_id == str(deny.id)


def test_approval_requirement_wins_over_allow_but_not_deny() -> None:
    allow = _snapshot(effect=PolicyEffect.ALLOW, priority=1)
    approval = _snapshot(effect=PolicyEffect.PENDING_APPROVAL, priority=50)
    result = PolicyEvaluator().evaluate([allow, approval], _facts())
    assert result.decision == "REQUIRE_APPROVAL"

    deny = _snapshot(effect=PolicyEffect.DENY, priority=100)
    result = PolicyEvaluator().evaluate([allow, approval, deny], _facts())
    assert result.decision == "DENY"


def test_conditions_filter_policies_and_non_matching_conditions_never_allow() -> None:
    allow = _snapshot(
        effect=PolicyEffect.ALLOW,
        conditions={"agent.metadata.department": "engineering"},
    )
    result = PolicyEvaluator().evaluate([allow], _facts())
    assert result.decision == "DENY"
    assert result.matched_policy_ids == []


def test_invalid_policy_conditions_fail_closed_with_explanation() -> None:
    broken = _snapshot(effect=PolicyEffect.ALLOW, conditions={"all": []})
    result = PolicyEvaluator().evaluate([broken], _facts())
    assert result.decision == "DENY"
    assert result.explanations[0]["error"] == "invalid_conditions"
    assert result.explanations[0]["matched"] is False


def test_evaluation_is_deterministic_for_equal_priorities() -> None:
    policies = [
        _snapshot(effect=PolicyEffect.ALLOW, priority=10, name=f"p{index}") for index in range(5)
    ]
    evaluator = PolicyEvaluator()
    first = evaluator.evaluate(policies, _facts())
    second = evaluator.evaluate(list(reversed(policies)), _facts())
    assert first.decision == second.decision
    assert first.matched_policy_ids == second.matched_policy_ids
    assert first.matched_policy_id == second.matched_policy_id
