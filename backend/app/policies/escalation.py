"""The single risk-escalation rule set shared by enforcement and simulation.

The gateway (`app/gateway/router.py`) and the policy-simulation endpoint
(`app/api/policies.py`) both need to turn an engine decision plus a risk
assessment into the decision an operator is told about. Duplicating those rules
let the two paths drift, so a dry run could report ALLOW while the gateway
returned REQUIRE_APPROVAL for the identical call. Both now call
:func:`escalate`, which can only make a decision stricter - never looser.

Policy authors may express tighter rules of their own with ``context.risk``
conditions; those run inside the evaluator and are the input to this function.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.gateway.security_checks import RiskAssessment

DENY = "DENY"
REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
ALLOW = "ALLOW"

_SENSITIVE_DATA_REASON = "Sensitive data detected in tool arguments."


def _approval_reason(risk: RiskAssessment) -> str:
    return (
        "Risk checks require human approval "
        f"(risk={risk.score:.2f}, injection={risk.injection_score:.2f})."
    )


@dataclass(frozen=True, slots=True)
class RiskThresholds:
    """Operator-configured escalation thresholds."""

    approval_risk_score: float
    injection_risk_score: float


def normalize_decision(decision: str) -> str:
    """Map the engine's persisted label onto the API-facing one."""
    return REQUIRE_APPROVAL if decision == "PENDING_APPROVAL" else decision


def escalate(
    decision: str, reason: str, risk: RiskAssessment, thresholds: RiskThresholds
) -> tuple[str, str]:
    """Return the enforced ``(decision, reason)`` for an evaluated call.

    Order matters and is part of the contract:

    1. Sensitive data is an unconditional deterministic deny. An ALLOW policy,
       prompt text, or agent-supplied context cannot override it.
    2. Only an ALLOW can be escalated; DENY and REQUIRE_APPROVAL already are
       at least as strict as what the thresholds would ask for.
    """
    normalized = normalize_decision(decision)

    if risk.signals.get("sensitive_data_patterns"):
        return DENY, _SENSITIVE_DATA_REASON

    if normalized != ALLOW:
        return normalized, reason

    if risk.score >= thresholds.approval_risk_score or (
        risk.injection_score >= thresholds.injection_risk_score
    ):
        return REQUIRE_APPROVAL, _approval_reason(risk)

    return normalized, reason
