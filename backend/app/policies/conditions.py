"""Deterministic ABAC condition evaluation.

Condition format
----------------
A condition document is a mapping. Every entry is ANDed together. Three
reserved keys compose sub-documents:

    {"all": [doc, doc]}       all sub-documents must match
    {"any": [doc, doc]}       at least one sub-document must match
    {"not": doc}              the sub-document must not match

Every other key is a dotted fact path. Values may be a literal (equality) or
an operator object:

    {"agent.metadata.department": "finance"}
    {"tool.name": {"in": ["refund.create", "refund.read"]}}
    {"context.amount": {"lte": 500}}
    {"agent.metadata.tier": {"exists": true}}
    {"request.source_ip": {"matches": "^10\\."}}

Supported operators: eq, neq, in, not_in, contains, not_contains, exists,
gt, gte, lt, lte, matches, starts_with, ends_with, intersects.

Missing paths never match (except ``{"exists": false}``). Invalid operators,
malformed documents, and unsafe regular expressions raise ``ConditionError``
so callers can fail closed.
"""

from __future__ import annotations

import re
from typing import Any

__all__ = ["ConditionError", "evaluate_conditions", "validate_conditions", "MISSING"]

_OPERATORS = {
    "eq",
    "neq",
    "in",
    "not_in",
    "contains",
    "not_contains",
    "exists",
    "gt",
    "gte",
    "lt",
    "lte",
    "matches",
    "starts_with",
    "ends_with",
    "intersects",
}
_RESERVED = {"all", "any", "not"}
_MAX_DEPTH = 12
_MAX_PATTERN_LENGTH = 200


class ConditionError(ValueError):
    """Raised when a condition document cannot be evaluated safely."""


class _Missing:
    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "MISSING"


MISSING = _Missing()


def resolve_path(facts: dict[str, Any], path: str) -> Any:
    """Resolve a dotted path, preferring the longest literal key.

    Metadata keys may themselves contain dots, so at each mapping we first try
    the complete remaining path before splitting on the next dot.
    """
    if not isinstance(path, str) or not path:
        raise ConditionError("Condition paths must be non-empty strings.")
    current: Any = facts
    remaining = path
    while True:
        if not isinstance(current, dict):
            return MISSING
        if remaining in current:
            return current[remaining]
        head, dot, tail = remaining.partition(".")
        if not dot:
            return MISSING
        if head not in current:
            return MISSING
        current = current[head]
        remaining = tail


def _is_number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _apply_operator(operator: str, actual: Any, expected: Any) -> bool:
    if operator == "eq":
        return actual is not MISSING and actual == expected
    if operator == "neq":
        return actual is MISSING or actual != expected
    if operator in {"in", "not_in"}:
        if not isinstance(expected, list | tuple | set):
            raise ConditionError(f"'{operator}' requires a list value.")
        contained = actual is not MISSING and actual in expected
        return contained if operator == "in" else not contained
    if operator in {"contains", "not_contains"}:
        if actual is MISSING:
            return operator == "not_contains"
        if isinstance(actual, str):
            contained = isinstance(expected, str) and expected in actual
        elif isinstance(actual, list | tuple | set | dict):
            contained = expected in actual
        else:
            contained = False
        return contained if operator == "contains" else not contained
    if operator == "exists":
        if not isinstance(expected, bool):
            raise ConditionError("'exists' requires a boolean value.")
        return (actual is not MISSING) is expected
    if operator in {"gt", "gte", "lt", "lte"}:
        if not _is_number(actual) or not _is_number(expected):
            return False
        if operator == "gt":
            return bool(actual > expected)
        if operator == "gte":
            return bool(actual >= expected)
        if operator == "lt":
            return bool(actual < expected)
        return bool(actual <= expected)
    if operator == "matches":
        if not isinstance(expected, str) or len(expected) > _MAX_PATTERN_LENGTH:
            raise ConditionError("'matches' requires a bounded string pattern.")
        if actual is MISSING or actual is None:
            return False
        try:
            return re.search(expected, str(actual)) is not None
        except re.error as exc:
            raise ConditionError("Invalid regular expression in condition.") from exc
    if operator in {"starts_with", "ends_with"}:
        if actual is MISSING or not isinstance(expected, str):
            return False
        text = str(actual)
        return text.startswith(expected) if operator == "starts_with" else text.endswith(expected)
    if operator == "intersects":
        if not isinstance(expected, list | tuple | set):
            raise ConditionError("'intersects' requires a list value.")
        if not isinstance(actual, list | tuple | set):
            return False
        return bool(set(actual).intersection(expected))
    raise ConditionError(f"Unsupported condition operator: {operator!r}")


def _evaluate_document(document: Any, facts: dict[str, Any], depth: int) -> bool:
    if depth > _MAX_DEPTH:
        raise ConditionError("Condition document exceeds the maximum nesting depth.")
    if document is None:
        return True
    if not isinstance(document, dict):
        raise ConditionError("A condition document must be a JSON object.")

    if "all" in document:
        values = document["all"]
        if not isinstance(values, list) or not values:
            raise ConditionError("'all' must be a non-empty list.")
        if not all(_evaluate_document(item, facts, depth + 1) for item in values):
            return False
    if "any" in document:
        values = document["any"]
        if not isinstance(values, list) or not values:
            raise ConditionError("'any' must be a non-empty list.")
        if not any(_evaluate_document(item, facts, depth + 1) for item in values):
            return False
    if "not" in document and _evaluate_document(document["not"], facts, depth + 1):
        return False

    for path, specification in document.items():
        if path in _RESERVED:
            continue
        actual = resolve_path(facts, path)
        if isinstance(specification, dict) and specification:
            operators = [key for key in specification if key in _OPERATORS]
            unknown = [key for key in specification if key not in _OPERATORS]
            if not operators:
                # A plain mapping is a literal equality comparison.
                if actual is MISSING or actual != specification:
                    return False
                continue
            if unknown:
                raise ConditionError(f"Unknown operator keys: {sorted(unknown)!r}.")
            for operator, expected in specification.items():
                if not _apply_operator(operator, actual, expected):
                    return False
        else:
            if actual is MISSING or actual != specification:
                return False
    return True


def evaluate_conditions(conditions: dict[str, Any] | None, facts: dict[str, Any]) -> bool:
    """Return True only when every condition matches the supplied facts.

    Raises ``ConditionError`` for malformed documents. Callers must treat the
    exception as a DENY, never as a match.
    """
    if conditions is None:
        return True
    if not isinstance(facts, dict):
        raise ConditionError("Facts must be a JSON object.")
    return _evaluate_document(conditions, facts, 0)


def validate_conditions(conditions: dict[str, Any] | None) -> None:
    """Validate structure/operators without needing real facts.

    Missing facts simply resolve to MISSING, so this catches malformed
    documents before they are persisted.
    """
    if conditions is None:
        return
    _validate_document(conditions, 0)


def _validate_document(document: Any, depth: int) -> None:
    if depth > _MAX_DEPTH:
        raise ConditionError("Condition document exceeds the maximum nesting depth.")
    if not isinstance(document, dict):
        raise ConditionError("A condition document must be a JSON object.")
    for reserved in _RESERVED:
        if reserved in document:
            values = document[reserved]
            if reserved in {"all", "any"}:
                if not isinstance(values, list) or not values:
                    raise ConditionError(f"'{reserved}' must be a non-empty list.")
                for item in values:
                    _validate_document(item, depth + 1)
            else:
                _validate_document(values, depth + 1)
    for path, specification in document.items():
        if path in _RESERVED:
            continue
        if not isinstance(path, str) or not path or len(path) > 200:
            raise ConditionError("Condition paths must be bounded strings.")
        if isinstance(specification, dict) and specification:
            operators = [key for key in specification if key in _OPERATORS]
            unknown = [key for key in specification if key not in _OPERATORS]
            if not operators:
                continue
            if unknown:
                raise ConditionError(f"Unknown operator keys: {sorted(unknown)!r}.")
            for operator, expected in specification.items():
                _validate_operator(operator, expected)


def _validate_operator(operator: str, expected: Any) -> None:
    if operator in {"in", "not_in", "intersects"} and not isinstance(expected, list | tuple | set):
        raise ConditionError(f"'{operator}' requires a list value.")
    if operator == "exists" and not isinstance(expected, bool):
        raise ConditionError("'exists' requires a boolean value.")
    if operator == "matches":
        if not isinstance(expected, str) or len(expected) > _MAX_PATTERN_LENGTH:
            raise ConditionError("'matches' requires a bounded string pattern.")
        try:
            re.compile(expected)
        except re.error as exc:
            raise ConditionError("Invalid regular expression in condition.") from exc
    if operator in {"gt", "gte", "lt", "lte"} and not _is_number(expected):
        raise ConditionError(f"'{operator}' requires a numeric value.")
    if operator in {"starts_with", "ends_with"} and not isinstance(expected, str):
        raise ConditionError(f"'{operator}' requires a string value.")
