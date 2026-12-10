"""Centralized redaction for audit metadata.

Every security-event write funnels through ``append_security_event``, which applies
``redact_metadata`` before persistence. This is the single enforcement point: a call
site cannot opt out, and a future call site that passes raw arguments or a credential
is redacted rather than leaking.

Scope is deliberately limited to credentials. ``security_checks.redact_text`` is not
chained here: its personal-data patterns include a credit-card regex that also matches
an all-numeric UUID, so applying it to audit metadata would destroy correlation IDs
and actor identifiers that investigations depend on.

Only ``metadata_json`` is redacted. Event type, severity, actor identity, agent
identity, request id, and source ip are structural columns and pass through untouched.
"""

from __future__ import annotations

import re
from typing import Any

__all__ = ["REDACTED", "redact_metadata"]

REDACTED = "[REDACTED]"

# Matched against a compacted key (lowercased, non-alphanumerics removed) so that
# snake_case, camelCase, and header-style spellings are all covered. Compound names
# such as access_token, refresh_token, and client_secret match via "token"/"secret".
_SENSITIVE_KEY_TERMS = (
    "password",
    "passwd",
    "pwd",
    "apikey",
    "token",
    "secret",
    "authorization",
    "credential",
)

_CREDENTIAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=\-]+"),
    re.compile(r"\bask_[A-Za-z0-9_\-]{8,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\b(?:sk|rk)-[A-Za-z0-9_\-]{24,}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(
        r"(?i)\b(?:password|passwd|api[_-]?key|access[_-]?token|refresh[_-]?token|"
        r"client[_-]?secret|secret|token|authorization)\b\s*[:=]\s*[^\s,;\"']+"
    ),
)

_MAX_DEPTH = 8
_MAX_ITEMS = 200
_MAX_STRING_CHARS = 4096

# Header-style records carry the sensitive name as a *value* ({"name":
# "Authorization", "value": "Bearer ..."}), so key matching alone would miss them.
_NAME_KEYS = frozenset({"name", "key", "header", "field", "header_name"})
_VALUE_KEYS = frozenset({"value", "values", "content", "data"})


def _is_sensitive_key(key: str) -> bool:
    compact = re.sub(r"[^a-z0-9]+", "", key.lower())
    return any(term in compact for term in _SENSITIVE_KEY_TERMS)


def _has_sensitive_name(record: dict[str, Any]) -> bool:
    for key, value in record.items():
        if str(key).lower() in _NAME_KEYS and isinstance(value, str) and _is_sensitive_key(value):
            return True
    return False


def _redact_string(value: str) -> str:
    result = value
    for pattern in _CREDENTIAL_PATTERNS:
        result = pattern.sub(REDACTED, result)
    if len(result) > _MAX_STRING_CHARS:
        result = result[:_MAX_STRING_CHARS] + "…[TRUNCATED]"
    return result


def _redact(value: Any, depth: int) -> Any:
    if depth > _MAX_DEPTH:
        return REDACTED
    if isinstance(value, dict):
        named_sensitive = _has_sensitive_name(value)
        redacted: dict[str, Any] = {}
        for key, item in list(value.items())[:_MAX_ITEMS]:
            name = str(key)
            if _is_sensitive_key(name) or (named_sensitive and name.lower() in _VALUE_KEYS):
                redacted[name] = REDACTED
            else:
                redacted[name] = _redact(item, depth + 1)
        return redacted
    if isinstance(value, list | tuple):
        return [_redact(item, depth + 1) for item in list(value)[:_MAX_ITEMS]]
    if isinstance(value, str):
        return _redact_string(value)
    return value


def redact_metadata(metadata: dict[str, Any]) -> dict[str, Any]:
    """Return a redacted copy of audit metadata, never mutating the caller's dict."""
    result = _redact(metadata, 0)
    return result if isinstance(result, dict) else {}
