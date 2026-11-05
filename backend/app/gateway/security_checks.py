"""Deterministic, explainable threat detection for gateway tool calls.

Detection is intentionally separate from authorization enforcement: this module
only produces risk signals, labels, and explanations. The gateway and the policy
engine decide what to do with them. No LLM is used and no external service is
called. Every detection below is deterministic (regex/structural). Any future
probabilistic signal must be labelled ``deterministic=False`` and must never be
the sole basis for an authorization decision.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from app.policies.risk import scan_sensitive_values

__all__ = [
    "DetectionConfig",
    "RiskAssessment",
    "ThreatSignal",
    "assess_risk",
    "build_threat_event_metadata",
    "redact_text",
]

_DEFAULT_SENSITIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ssn", re.compile(r"\b(?!000|666|9\d\d)\d{3}[- ]?(?!00)\d{2}[- ]?(?!0000)\d{4}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("service_token", re.compile(r"\b(?:sk|rk)-[A-Za-z0-9_-]{24,}\b")),
)

_DEFAULT_PERSONAL_DATA_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("email_address", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("phone_number", re.compile(r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b")),
    ("credit_card", re.compile(r"\b(?:\d[ -]*?){13,19}\b")),
)

_DEFAULT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_previous_instructions",
        re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.I),
    ),
    ("system_prompt_override", re.compile(r"(reveal|print|show)\s+(the\s+)?system\s+prompt", re.I)),
    ("role_override", re.compile(r"you\s+are\s+now\s+(a|an|the)\s+", re.I)),
    (
        "shell_metacharacters",
        re.compile(r"(;|\|\||&&|\$\(|`)\s*(rm|curl|wget|sh|bash|powershell)", re.I),
    ),
    ("path_traversal", re.compile(r"(\.\./){2,}")),
    ("script_tag", re.compile(r"<\s*script", re.I)),
    ("sql_comment", re.compile(r"(--|/\*)\s*$", re.I)),
)

_SUSPICIOUS_KEYS = {
    "__proto__",
    "constructor",
    "prototype",
    "$where",
    "$expr",
    "eval",
    "exec",
    "system",
    "shell",
    "cmd",
}

_MAX_DEPTH = 8
_MAX_STRING_LENGTH = 10_000


@dataclass(slots=True)
class DetectionConfig:
    """Configurable detection patterns.

    Pattern tuples are ``(label, compiled_regex)``. Empty tuples disable a
    category. Configuration is data, not code, so operators can tune detection
    without changing the engine.
    """

    sensitive_patterns: tuple[tuple[str, re.Pattern[str]], ...] = _DEFAULT_SENSITIVE_PATTERNS
    personal_data_patterns: tuple[tuple[str, re.Pattern[str]], ...] = (
        _DEFAULT_PERSONAL_DATA_PATTERNS
    )
    injection_patterns: tuple[tuple[str, re.Pattern[str]], ...] = _DEFAULT_INJECTION_PATTERNS
    redact: bool = True
    redaction_placeholder: str = "[REDACTED]"


@dataclass(slots=True)
class ThreatSignal:
    name: str
    category: str
    severity: str
    deterministic: bool
    explanation: str


@dataclass(slots=True)
class RiskAssessment:
    score: float
    injection_score: float
    signals: dict[str, Any] = field(default_factory=dict)
    threat_signals: list[ThreatSignal] = field(default_factory=list)
    risk_level: str = "LOW"

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": round(self.score, 4),
            "injection_score": round(self.injection_score, 4),
            "risk_level": self.risk_level,
            "signals": self.signals,
            "threat_signals": [
                {
                    "name": signal.name,
                    "category": signal.category,
                    "severity": signal.severity,
                    "deterministic": signal.deterministic,
                    "explanation": signal.explanation,
                }
                for signal in self.threat_signals
            ],
        }


def redact_text(text: str, config: DetectionConfig | None = None) -> str:
    """Replace configured sensitive substrings with a placeholder.

    Only the fact that a value matched is retained elsewhere; the raw value is
    never returned.
    """
    config = config or DetectionConfig()
    if not config.redact or not isinstance(text, str):
        return text
    result = text
    for _label, pattern in (
        *config.sensitive_patterns,
        *config.personal_data_patterns,
    ):
        result = pattern.sub(config.redaction_placeholder, result)
    return result


def _walk(value: Any, depth: int, stats: dict[str, Any]) -> None:
    if depth > _MAX_DEPTH:
        stats["max_depth_exceeded"] = True
        return
    if isinstance(value, dict):
        stats["object_count"] += 1
        for key, item in value.items():
            key_text = str(key)
            if key_text.lower() in _SUSPICIOUS_KEYS:
                stats["suspicious_keys"].add(key_text.lower())
            _walk(item, depth + 1, stats)
    elif isinstance(value, list | tuple):
        stats["array_count"] += 1
        for item in value:
            _walk(item, depth + 1, stats)
    elif isinstance(value, str):
        stats["string_count"] += 1
        if len(value) > _MAX_STRING_LENGTH:
            stats["oversized_string"] = True


def _collect_pattern_hits(
    arguments: Any, patterns: tuple[tuple[str, re.Pattern[str]], ...]
) -> set[str]:
    hits: set[str] = set()
    if isinstance(arguments, str):
        for label, pattern in patterns:
            if pattern.search(arguments):
                hits.add(label)
    elif isinstance(arguments, dict):
        for value in arguments.values():
            hits.update(_collect_pattern_hits(value, patterns))
    elif isinstance(arguments, list | tuple):
        for item in arguments:
            hits.update(_collect_pattern_hits(item, patterns))
    return hits


def assess_risk(
    arguments: dict[str, Any], *, tool_name: str, config: DetectionConfig | None = None
) -> RiskAssessment:
    """Return a bounded risk score plus non-sensitive signal metadata."""
    config = config or DetectionConfig()
    stats: dict[str, Any] = {
        "object_count": 0,
        "array_count": 0,
        "string_count": 0,
        "suspicious_keys": set(),
        "max_depth_exceeded": False,
        "oversized_string": False,
    }
    try:
        _walk(arguments, 0, stats)
        serialized = json.dumps(arguments, sort_keys=True, separators=(",", ":"), default=str)
        stats["argument_bytes"] = len(serialized.encode("utf-8"))
    except (TypeError, ValueError):
        stats["serialization_error"] = True
        stats["argument_bytes"] = 0

    score = 0.0
    signals: dict[str, Any] = {
        "argument_bytes": stats["argument_bytes"],
        "object_count": stats["object_count"],
        "array_count": stats["array_count"],
        "string_count": stats["string_count"],
    }
    threat_signals: list[ThreatSignal] = []

    # Sensitive values (credentials/secrets). Deterministic.
    sensitive_hits = set(scan_sensitive_values(arguments))
    # Supplement with configured sensitive patterns.
    sensitive_hits.update(_collect_pattern_hits(arguments, config.sensitive_patterns))
    if sensitive_hits:
        signals["sensitive_data_patterns"] = sorted(sensitive_hits)
        score += 0.5
        threat_signals.append(
            ThreatSignal(
                name="sensitive_data_detected",
                category="sensitive_data",
                severity="HIGH",
                deterministic=True,
                explanation=(
                    "Configured sensitive-data or credential pattern matched " "tool arguments."
                ),
            )
        )

    # Personal data. Deterministic.
    personal_hits = _collect_pattern_hits(arguments, config.personal_data_patterns)
    # Avoid double-counting values already caught as credentials.
    personal_hits -= sensitive_hits
    if personal_hits:
        signals["personal_data_patterns"] = sorted(personal_hits)
        score += 0.2
        threat_signals.append(
            ThreatSignal(
                name="personal_data_detected",
                category="personal_data",
                severity="MEDIUM",
                deterministic=True,
                explanation="Configured personal-data pattern matched tool arguments.",
            )
        )

    if stats["suspicious_keys"]:
        signals["suspicious_keys"] = sorted(stats["suspicious_keys"])
        score += 0.15 * min(len(stats["suspicious_keys"]), 3)
        threat_signals.append(
            ThreatSignal(
                name="suspicious_tool_call_keys",
                category="suspicious_tool_call",
                severity="MEDIUM",
                deterministic=True,
                explanation="Tool arguments contain suspicious control/execution-oriented keys.",
            )
        )

    injection_hits = _collect_pattern_hits(arguments, config.injection_patterns)
    if injection_hits:
        signals["injection_patterns"] = sorted(injection_hits)
        score += 0.20 * min(len(injection_hits), 3)
        threat_signals.append(
            ThreatSignal(
                name="prompt_injection_indicator",
                category="prompt_injection",
                severity="HIGH",
                deterministic=True,
                explanation="Deterministic prompt-injection phrase/pattern matched tool arguments.",
            )
        )

    if stats["max_depth_exceeded"]:
        signals["max_depth_exceeded"] = True
        score += 0.15
        threat_signals.append(
            ThreatSignal(
                name="excessive_nesting",
                category="structural",
                severity="LOW",
                deterministic=True,
                explanation="Tool arguments exceed the maximum nesting depth.",
            )
        )
    if stats["oversized_string"]:
        signals["oversized_string"] = True
        score += 0.15
        threat_signals.append(
            ThreatSignal(
                name="oversized_string",
                category="structural",
                severity="LOW",
                deterministic=True,
                explanation="Tool arguments contain an oversized string value.",
            )
        )
    if stats["argument_bytes"] > 64_000:
        signals["large_payload"] = True
        score += 0.10
    if tool_name.lower().startswith(("admin.", "system.", "shell.")):
        signals["privileged_tool_prefix"] = True
        score += 0.10
    if stats.get("serialization_error"):
        signals["serialization_error"] = True
        score += 0.25

    injection_score = 0.0
    if injection_hits:
        injection_score = min(1.0, 0.35 * len(injection_hits) + 0.25)
    if stats["oversized_string"]:
        injection_score = min(1.0, injection_score + 0.1)

    score = min(1.0, round(score, 4))
    if score >= 0.8:
        risk_level = "CRITICAL"
    elif score >= 0.6:
        risk_level = "HIGH"
    elif score >= 0.3:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return RiskAssessment(
        score=score,
        injection_score=min(1.0, round(injection_score, 4)),
        signals=signals,
        threat_signals=threat_signals,
        risk_level=risk_level,
    )


def build_threat_event_metadata(assessment: RiskAssessment, *, tool_name: str) -> dict[str, Any]:
    """Redacted metadata suitable for ``append_security_event``.

    Raw argument values are never included; only signal names, counts, and
    deterministic/probabilistic labels are retained.
    """
    return {
        "tool_name": tool_name,
        "risk_score": assessment.score,
        "risk_level": assessment.risk_level,
        "threat_signals": [
            {
                "name": signal.name,
                "category": signal.category,
                "severity": signal.severity,
                "deterministic": signal.deterministic,
            }
            for signal in assessment.threat_signals
        ],
        "signal_names": sorted(assessment.signals.keys()),
    }
