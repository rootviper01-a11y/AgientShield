"""Risk escalation is one rule set, not two.

The gateway enforces it; ``POST /api/v1/policies/simulate`` predicts it. These
tests pin the shared function so the two cannot drift apart again - a simulation
that reports ALLOW for a call the gateway will send to the approval queue makes
the dry-run endpoint actively misleading.
"""

from __future__ import annotations

import pytest

from app.gateway.security_checks import RiskAssessment
from app.policies.escalation import RiskThresholds, escalate, normalize_decision

THRESHOLDS = RiskThresholds(approval_risk_score=0.7, injection_risk_score=0.6)


def _risk(
    score: float = 0.0,
    injection_score: float = 0.0,
    *,
    sensitive: bool = False,
) -> RiskAssessment:
    signals: dict[str, object] = {}
    if sensitive:
        signals["sensitive_data_patterns"] = ["ssn"]
    return RiskAssessment(
        score=score,
        injection_score=injection_score,
        signals=signals,
        risk_level="LOW",
    )


class TestNormalization:
    def test_pending_approval_is_rendered_as_require_approval(self) -> None:
        assert normalize_decision("PENDING_APPROVAL") == "REQUIRE_APPROVAL"

    @pytest.mark.parametrize("decision", ["ALLOW", "DENY", "REQUIRE_APPROVAL"])
    def test_other_labels_pass_through(self, decision: str) -> None:
        assert normalize_decision(decision) == decision


class TestSensitiveDataDeny:
    def test_sensitive_data_denies_an_allow_policy(self) -> None:
        decision, reason = escalate("ALLOW", "matched ALLOW", _risk(sensitive=True), THRESHOLDS)
        assert decision == "DENY"
        assert reason == "Sensitive data detected in tool arguments."

    def test_sensitive_data_is_checked_before_the_thresholds(self) -> None:
        decision, _ = escalate(
            "ALLOW", "matched ALLOW", _risk(score=0.95, sensitive=True), THRESHOLDS
        )
        assert decision == "DENY"

    def test_sensitive_data_never_loosens_a_deny(self) -> None:
        decision, _ = escalate("DENY", "matched DENY", _risk(sensitive=True), THRESHOLDS)
        assert decision == "DENY"


class TestApprovalEscalation:
    def test_risk_score_at_the_threshold_escalates(self) -> None:
        decision, reason = escalate("ALLOW", "matched ALLOW", _risk(score=0.7), THRESHOLDS)
        assert decision == "REQUIRE_APPROVAL"
        assert "risk=0.70" in reason

    def test_injection_score_at_the_threshold_escalates(self) -> None:
        decision, _ = escalate("ALLOW", "matched ALLOW", _risk(injection_score=0.6), THRESHOLDS)
        assert decision == "REQUIRE_APPROVAL"

    def test_just_below_both_thresholds_is_allowed(self) -> None:
        decision, reason = escalate(
            "ALLOW", "matched ALLOW", _risk(score=0.69, injection_score=0.59), THRESHOLDS
        )
        assert decision == "ALLOW"
        assert reason == "matched ALLOW"

    def test_high_risk_does_not_weaken_an_existing_deny(self) -> None:
        decision, reason = escalate(
            "DENY", "matched DENY", _risk(score=1.0, injection_score=1.0), THRESHOLDS
        )
        assert (decision, reason) == ("DENY", "matched DENY")

    def test_high_risk_does_not_replace_a_policy_approval_requirement(self) -> None:
        decision, reason = escalate(
            "REQUIRE_APPROVAL", "matched approval policy", _risk(score=1.0), THRESHOLDS
        )
        assert (decision, reason) == ("REQUIRE_APPROVAL", "matched approval policy")

    def test_pending_approval_is_not_allowed_through(self) -> None:
        decision, _ = escalate("PENDING_APPROVAL", "engine", _risk(score=0.0), THRESHOLDS)
        assert decision == "REQUIRE_APPROVAL"
