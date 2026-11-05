"""Exhaustive unit tests for the ABAC condition language in ``app.policies.conditions``.

These cover operator semantics, path resolution, and the fail-closed validation
rules. No database or policy evaluation is involved.
"""

from __future__ import annotations

import pytest

from app.policies.conditions import (
    MISSING,
    ConditionError,
    evaluate_conditions,
    resolve_path,
    validate_conditions,
)

FACTS: dict[str, object] = {
    "agent": {
        "id": "a1",
        "name": "billing-agent",
        "metadata": {
            "department": "finance",
            "tier": "gold",
            "tags": ["payments", "refunds"],
            "owner.region": "eu",
            "limits": {"daily": 500},
        },
    },
    "tool": {"name": "refund.create", "read_only": False},
    "request": {"source_ip": "10.1.2.3", "trace": None},
    "context": {"amount": 250, "currency": "USD", "spec": {"a": 1}, "items": ["x", "y"]},
}


def facts() -> dict[str, object]:
    return dict(FACTS)


# --------------------------------------------------------------------------
# Path resolution
# --------------------------------------------------------------------------


def test_resolve_path_walks_nested_mappings() -> None:
    assert resolve_path(facts(), "context.amount") == 250
    assert resolve_path(facts(), "agent.name") == "billing-agent"


def test_resolve_path_prefers_the_longest_literal_key() -> None:
    assert resolve_path(facts(), "agent.metadata.owner.region") == "eu"


def test_resolve_path_returns_the_whole_subtree_for_a_prefix() -> None:
    assert resolve_path(facts(), "agent.metadata.limits") == {"daily": 500}


def test_resolve_path_missing_at_any_step_is_missing() -> None:
    assert resolve_path(facts(), "agent.metadata.absent") is MISSING
    assert resolve_path(facts(), "absent.deep.path") is MISSING
    assert resolve_path(facts(), "context") == facts()["context"]


def test_resolve_path_stops_at_non_mapping_values() -> None:
    assert resolve_path(facts(), "context.amount.nested") is MISSING
    assert resolve_path(facts(), "request.trace.anything") is MISSING


@pytest.mark.parametrize("path", ["", 7, None, ["a"]])
def test_resolve_path_rejects_bad_paths(path: object) -> None:
    with pytest.raises(ConditionError):
        resolve_path(facts(), path)  # type: ignore[arg-type]


# --------------------------------------------------------------------------
# Equality and existence
# --------------------------------------------------------------------------


def test_literal_equality_and_inequality() -> None:
    assert evaluate_conditions({"context.currency": "USD"}, facts())
    assert evaluate_conditions({"context.currency": {"eq": "USD"}}, facts())
    assert evaluate_conditions({"context.currency": {"eq": "EUR"}}, facts()) is False
    assert evaluate_conditions({"context.currency": {"neq": "EUR"}}, facts())
    assert evaluate_conditions({"agent.metadata.absent": {"neq": "x"}}, facts())


def test_empty_mapping_literal_is_a_plain_equality_comparison() -> None:
    assert evaluate_conditions({"agent.metadata.limits": {}}, facts()) is False
    document: dict[str, object] = {"agent": {"metadata": {"limits": {}}}}
    assert evaluate_conditions({"agent": {"metadata": {"limits": {}}}}, document)


def test_explicit_and_implicit_existence() -> None:
    assert evaluate_conditions({"request.trace": {"exists": True}}, facts())
    assert evaluate_conditions({"request.source_ip": {"exists": True}}, facts())
    assert evaluate_conditions({"agent.metadata.absent": {"exists": False}}, facts())
    assert evaluate_conditions({"agent.metadata.absent": {"exists": True}}, facts()) is False
    with pytest.raises(ConditionError):
        evaluate_conditions({"request.trace": {"exists": "yes"}}, facts())


def test_missing_paths_never_match_a_value_condition() -> None:
    assert evaluate_conditions({"agent.metadata.absent": "anything"}, facts()) is False
    assert evaluate_conditions({"agent.metadata.absent": {"gt": 0}}, facts()) is False
    assert evaluate_conditions({"agent.metadata.absent": {"in": [1, 2]}}, facts()) is False


# --------------------------------------------------------------------------
# Collection operators
# --------------------------------------------------------------------------


def test_membership_operators() -> None:
    assert evaluate_conditions({"tool.name": {"in": ["refund.create", "other"]}}, facts())
    assert evaluate_conditions({"tool.name": {"not_in": ["other"]}}, facts())
    assert evaluate_conditions({"tool.name": {"in": ["other"]}}, facts()) is False
    assert evaluate_conditions({"tool.name": {"not_in": ["refund.create"]}}, facts()) is False
    assert evaluate_conditions({"agent.metadata.absent": {"not_in": ["x"]}}, facts())


@pytest.mark.parametrize(
    ("path", "expected", "matched"),
    [
        ("agent.metadata.department", {"contains": "nan"}, True),
        ("agent.metadata.department", {"contains": "absent"}, False),
        ("agent.metadata.tags", {"contains": "refunds"}, True),
        ("agent.metadata.tags", {"contains": "chargebacks"}, False),
        ("agent.metadata.tags", {"not_contains": "chargebacks"}, True),
        ("agent.metadata.tags", {"not_contains": "refunds"}, False),
        ("agent.metadata.limits", {"contains": "daily"}, True),
        ("context.amount", {"contains": 1}, False),
        ("agent.metadata.absent", {"contains": "x"}, False),
        ("agent.metadata.absent", {"not_contains": "x"}, True),
    ],
)
def test_contains_operator_over_every_actual_shape(
    path: str, expected: dict[str, object], matched: bool
) -> None:
    assert evaluate_conditions({path: expected}, facts()) is matched


def test_membership_operator_requires_a_list_operand() -> None:
    with pytest.raises(ConditionError):
        evaluate_conditions({"agent.metadata.tags": {"in": "not-a-list"}}, facts())
    with pytest.raises(ConditionError):
        evaluate_conditions({"agent.metadata.tags": {"not_in": "not-a-list"}}, facts())


def test_intersects_operator() -> None:
    assert evaluate_conditions({"agent.metadata.tags": {"intersects": ["refunds"]}}, facts())
    assert evaluate_conditions({"context.items": {"intersects": ["y", "z"]}}, facts())
    assert (
        evaluate_conditions({"agent.metadata.tags": {"intersects": ["nothing"]}}, facts()) is False
    )
    assert evaluate_conditions({"tool.name": {"intersects": ["refund.create"]}}, facts()) is False
    assert evaluate_conditions({"agent.metadata.absent": {"intersects": ["x"]}}, facts()) is False
    with pytest.raises(ConditionError):
        evaluate_conditions({"agent.metadata.tags": {"intersects": "x"}}, facts())


# --------------------------------------------------------------------------
# Comparison and string operators
# --------------------------------------------------------------------------


def test_numeric_comparisons() -> None:
    assert evaluate_conditions({"context.amount": {"gte": 250}}, facts())
    assert evaluate_conditions({"context.amount": {"lte": 250}}, facts())
    assert evaluate_conditions({"context.amount": {"lt": 250}}, facts()) is False
    assert evaluate_conditions({"context.amount": {"gt": 250}}, facts()) is False
    assert evaluate_conditions({"context.amount": {"gt": 100, "lt": 500}}, facts())
    assert evaluate_conditions({"context.amount": {"gte": "100"}}, facts()) is False


@pytest.mark.parametrize("path", ["context.currency", "tool.read_only", "request.trace"])
def test_comparisons_against_non_numbers_are_false_not_errors(path: str) -> None:
    assert evaluate_conditions({path: {"gt": 1}}, facts()) is False
    assert evaluate_conditions({path: {"lte": 1}}, facts()) is False


def test_booleans_are_not_treated_as_numbers() -> None:
    assert evaluate_conditions({"tool.read_only": {"lt": 1}}, facts()) is False


def test_regex_operator() -> None:
    assert evaluate_conditions({"request.source_ip": {"matches": r"^10\."}}, facts())
    assert evaluate_conditions({"request.source_ip": {"matches": r"^192\."}}, facts()) is False
    assert evaluate_conditions({"request.trace": {"matches": "."}}, facts()) is False
    assert evaluate_conditions({"agent.metadata.absent": {"matches": "."}}, facts()) is False
    assert evaluate_conditions({"context.amount": {"matches": r"^\d+$"}}, facts())


def test_regex_operator_rejects_unsafe_patterns() -> None:
    with pytest.raises(ConditionError):
        evaluate_conditions({"request.source_ip": {"matches": "("}}, facts())
    with pytest.raises(ConditionError):
        evaluate_conditions({"request.source_ip": {"matches": "x" * 201}}, facts())
    with pytest.raises(ConditionError):
        evaluate_conditions({"request.source_ip": {"matches": 42}}, facts())


def test_prefix_and_suffix_operators() -> None:
    assert evaluate_conditions({"tool.name": {"starts_with": "refund."}}, facts())
    assert evaluate_conditions({"tool.name": {"ends_with": ".create"}}, facts())
    assert evaluate_conditions({"tool.name": {"starts_with": "grant."}}, facts()) is False
    assert evaluate_conditions({"tool.name": {"ends_with": ".read"}}, facts()) is False
    assert evaluate_conditions({"agent.metadata.absent": {"starts_with": "x"}}, facts()) is False


def test_mixed_operator_sets_reject_unknown_names() -> None:
    with pytest.raises(ConditionError):
        evaluate_conditions({"context.amount": {"gt": 100, "bogus": 1}}, facts())
    with pytest.raises(ConditionError):
        validate_conditions({"context.amount": {"gt": 100, "bogus": 1}})


def test_operator_shaped_mapping_without_a_known_operator_is_a_literal() -> None:
    # A mapping whose keys are none of the known operators is read as a literal
    # equality target, so a misspelled operator fails closed instead of matching.
    assert evaluate_conditions({"tool.name": {"bogus": 1}}, facts()) is False
    assert evaluate_conditions({"agent.metadata.limits": {"daily": 500}}, facts())


def test_unknown_operator_names_cannot_reach_the_dispatcher() -> None:
    # Defensive: the public path filters operator keys first, so the dispatcher's
    # own guard must be exercised directly.
    from app.policies.conditions import _apply_operator

    with pytest.raises(ConditionError):
        _apply_operator("regex_not_supported", "value", "pattern")


# --------------------------------------------------------------------------
# Composition
# --------------------------------------------------------------------------


def test_entries_are_anded() -> None:
    assert evaluate_conditions(
        {"agent.metadata.department": "finance", "context.amount": {"lte": 500}}, facts()
    )
    assert (
        evaluate_conditions(
            {"agent.metadata.department": "finance", "context.amount": {"gt": 500}}, facts()
        )
        is False
    )


def test_any_all_and_not_compose() -> None:
    assert evaluate_conditions({"all": [{"context.currency": "USD"}]}, facts())
    assert evaluate_conditions(
        {"any": [{"context.currency": "EUR"}, {"context.amount": {"gt": 200}}]}, facts()
    )
    assert (
        evaluate_conditions(
            {"any": [{"context.currency": "EUR"}, {"context.amount": {"gt": 900}}]}, facts()
        )
        is False
    )
    assert evaluate_conditions({"not": {"context.currency": "EUR"}}, facts())
    assert evaluate_conditions({"not": {"context.currency": "USD"}}, facts()) is False
    assert evaluate_conditions(
        {"all": [{"any": [{"tool.name": {"starts_with": "refund."}}]}], "not": {"tool": {}}},
        facts(),
    )


def test_reserved_keys_mixed_with_paths() -> None:
    assert (
        evaluate_conditions(
            {"agent.metadata.tier": "gold", "any": [{"context.amount": {"lt": 1}}]}, facts()
        )
        is False
    )
    assert evaluate_conditions(
        {"agent.metadata.tier": "gold", "any": [{"context.amount": {"lt": 1000}}]}, facts()
    )


def test_none_conditions_match_everything() -> None:
    assert evaluate_conditions(None, facts())


@pytest.mark.parametrize(
    "document",
    [
        "not-a-document",
        ["list"],
        42,
        {"all": []},
        {"all": "x"},
        {"any": []},
        {"any": 5},
        {"not": "x"},
        {"agent.name": {"in": "x"}},
        {"agent.name": {"intersects": "x"}},
        {"agent.name": {"exists": "true"}},
        {"agent.name": {"matches": "("}},
        {"agent.name": {"matches": "y" * 300}},
        {"agent.name": {"matches": 42}},
        {"context.amount": {"gt": 1, "bogus": 1}},
        {"": "x"},
        {"all": [{"any": [{"all": []}]}]},
    ],
)
def test_malformed_documents_raise(document: object) -> None:
    with pytest.raises(ConditionError):
        evaluate_conditions(document, facts())  # type: ignore[arg-type]
    with pytest.raises(ConditionError):
        validate_conditions(document)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "document",
    [
        {"agent.name": {"gt": "x"}},
        {"agent.name": {"starts_with": 3}},
        {"agent.metadata.limits": {"intersects": ["a"], "gt": "b"}},
        {"x" * 201: "value"},
    ],
)
def test_type_mismatched_operands_fail_closed_then_rejected_by_validation(
    document: dict[str, object],
) -> None:
    # Evaluation cannot know the fact's type in advance, so it denies rather than
    # raising; validation is what keeps such documents out of storage.
    assert evaluate_conditions(document, facts()) is False
    with pytest.raises(ConditionError):
        validate_conditions(document)


def test_malformed_facts_raise() -> None:
    with pytest.raises(ConditionError):
        evaluate_conditions({"a": 1}, "not-a-dict")  # type: ignore[arg-type]


def test_nesting_depth_is_bounded() -> None:
    at_the_limit: dict[str, object] = {"tool.name": "refund.create"}
    for _ in range(12):
        at_the_limit = {"not": at_the_limit}
    assert evaluate_conditions(at_the_limit, facts()) is True
    validate_conditions(at_the_limit)

    too_deep: dict[str, object] = {"tool.name": "refund.create"}
    for _ in range(13):
        too_deep = {"not": too_deep}
    with pytest.raises(ConditionError):
        evaluate_conditions(too_deep, facts())
    with pytest.raises(ConditionError):
        validate_conditions(too_deep)

    inside = {"any": [{"all": [{"tool.name": "refund.create"}]}]}
    assert evaluate_conditions({"not": {"any": [inside]}}, facts()) is False


def test_paths_are_bounded_strings() -> None:
    with pytest.raises(ConditionError):
        validate_conditions({"x" * 201: "value"})
    with pytest.raises(ConditionError):
        validate_conditions({"": "value"})


def test_validation_is_fact_independent() -> None:
    document = {"agent.metadata.department": "finance", "context.amount": {"lte": 500}}
    validate_conditions(document)
    assert evaluate_conditions(document, facts())
    validate_conditions({"agent.metadata.absent": {"exists": False}})
    validate_conditions(None)
