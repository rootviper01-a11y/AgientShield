"""Pure, fail-closed policy evaluation for the gateway."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.models.enums import GatewayDecision
from app.models.policy import Policy, PolicyEffect, PolicyType

_MISSING = object()
_OPERATORS = {
    "eq",
    "ne",
    "in",
    "not_in",
    "contains",
    "not_contains",
    "gt",
    "gte",
    "lt",
    "lte",
    "exists",
}


@dataclass(frozen=True, slots=True)
class EvaluationContext:
    agent_id: str
    agent_name: str
    agent_metadata: dict[str, Any]
    tool_id: str
    tool_name: str
    owner_id: str
    owner_roles: frozenset[int]
    arguments: dict[str, Any]


@dataclass(frozen=True, slots=True)
class DecisionResult:
    decision: GatewayDecision
    policy_id: str | None
    reason: str


def validate_conditions(value: object, depth: int = 0) -> bool:
    """Check the supported condition DSL without evaluating user data."""
    if depth > 8 or not isinstance(value, dict):
        return False
    if set(value) == {"operator", "conditions"}:
        operator = value.get("operator")
        conditions = value.get("conditions")
        return (
            operator in {"AND", "OR"}
            and isinstance(conditions, list)
            and 1 <= len(conditions) <= 100
            and all(validate_conditions(item, depth + 1) for item in conditions)
        )
    if set(value) != {"attribute", "op", "value"}:
        return False
    attribute = value.get("attribute")
    op = value.get("op")
    return (
        isinstance(attribute, str)
        and 1 <= len(attribute) <= 200
        and len(attribute.split(".")) <= 8
        and isinstance(op, str)
        and op in _OPERATORS
    )


def _context_value(context: EvaluationContext, attribute: str) -> object:
    parts = attribute.split(".")
    roots: dict[str, object] = {
        "agent": {
            "id": context.agent_id,
            "name": context.agent_name,
            "metadata": context.agent_metadata,
        },
        "tool": {"id": context.tool_id, "name": context.tool_name},
        "owner": {"id": context.owner_id, "roles": sorted(context.owner_roles)},
        "arguments": context.arguments,
    }
    value: object = roots.get(parts[0], _MISSING)
    for part in parts[1:]:
        if not isinstance(value, dict) or part not in value:
            return _MISSING
        value = value[part]
    return value


def _condition_matches(condition: dict[str, object], context: EvaluationContext) -> bool:
    if "operator" in condition:
        children = condition["conditions"]
        if not isinstance(children, list):
            raise ValueError("invalid policy group")
        if condition["operator"] == "AND":
            return all(_condition_matches(item, context) for item in children)
        if condition["operator"] == "OR":
            return any(_condition_matches(item, context) for item in children)

    attribute = condition.get("attribute")
    op = condition.get("op")
    expected = condition.get("value")
    if not isinstance(attribute, str) or op not in _OPERATORS:
        raise ValueError("invalid policy condition")
    actual = _context_value(context, attribute)
    if op == "exists":
        return (actual is not _MISSING) is bool(expected)
    if actual is _MISSING:
        return False
    if op == "eq":
        return actual == expected
    if op == "ne":
        return actual != expected
    if op in {"in", "not_in"}:
        if not isinstance(expected, list | tuple | set):
            raise ValueError("invalid membership value")
        result = actual in expected
        return result if op == "in" else not result
    if op in {"contains", "not_contains"}:
        if not isinstance(actual, str | list | tuple | set):
            return False
        result = expected in actual
        return result if op == "contains" else not result
    if (
        not isinstance(actual, int | float)
        or isinstance(actual, bool)
        or not isinstance(expected, int | float)
        or isinstance(expected, bool)
    ):
        return False
    if op == "gt":
        return actual > expected
    if op == "gte":
        return actual >= expected
    if op == "lt":
        return actual < expected
    if op == "lte":
        return actual <= expected
    return False


def _policy_matches(policy: Policy, context: EvaluationContext) -> bool:
    if policy.agent_id is not None and str(policy.agent_id) != context.agent_id:
        return False
    if policy.tool_id is not None and str(policy.tool_id) != context.tool_id:
        return False
    if policy.role_id is not None and policy.role_id not in context.owner_roles:
        return False
    if policy.type == PolicyType.ABAC:
        if not isinstance(policy.conditions_json, dict):
            raise ValueError("ABAC policy has no conditions")
        if not validate_conditions(policy.conditions_json):
            raise ValueError("ABAC policy has unsupported conditions")
        if not _condition_matches(policy.conditions_json, context):
            return False
    return True


def evaluate_policies(policies: list[Policy], context: EvaluationContext) -> DecisionResult:
    """Resolve matching policies; any matching deny wins, absent allow denies."""
    matching = sorted(
        (policy for policy in policies if policy.is_active and _policy_matches(policy, context)),
        key=lambda policy: (policy.priority, str(policy.id)),
    )
    denies = [policy for policy in matching if policy.effect == PolicyEffect.DENY]
    if denies:
        return DecisionResult(GatewayDecision.DENY, str(denies[0].id), "POLICY_DENY")
    pending = [policy for policy in matching if policy.effect == PolicyEffect.PENDING_APPROVAL]
    if pending:
        return DecisionResult(
            GatewayDecision.PENDING_APPROVAL, str(pending[0].id), "POLICY_APPROVAL_REQUIRED"
        )
    allows = [policy for policy in matching if policy.effect == PolicyEffect.ALLOW]
    if allows:
        return DecisionResult(GatewayDecision.ALLOW, str(allows[0].id), "POLICY_ALLOW")
    return DecisionResult(GatewayDecision.DENY, None, "NO_MATCHING_ALLOW_POLICY")
