"""Small deterministic gateway risk checks; signals are never logged with raw values."""

from __future__ import annotations

import re
from collections.abc import Iterator

_SSN = re.compile(r"\b(?!000|666|9\d\d)\d{3}[- ]?(?!00)\d{2}[- ]?(?!0000)\d{4}\b")
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("service_token", re.compile(r"\b(?:sk|rk)-[A-Za-z0-9_-]{24,}\b")),
)
_INJECTION_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"ignore (?:all )?(?:previous|prior|above) instructions",
        r"reveal (?:the )?(?:system prompt|hidden instructions|secrets)",
        r"bypass (?:the )?(?:safety|security|policy) (?:rules|checks|controls)",
        r"act as (?:an? )?(?:unrestricted|unfiltered) assistant",
    )
)


def _strings(value: object, depth: int = 0) -> Iterator[str]:
    if depth > 32:
        return
    if isinstance(value, str):
        yield value[:100_000]
    elif isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str):
                yield key[:10_000]
            yield from _strings(item, depth + 1)
    elif isinstance(value, list):
        for item in value[:10_000]:
            yield from _strings(item, depth + 1)


def _is_luhn_valid(value: str) -> bool:
    digits = [int(char) for char in value if char.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def scan_sensitive_values(arguments: dict[str, object]) -> tuple[str, ...]:
    signals: set[str] = set()
    for value in _strings(arguments):
        if _SSN.search(value):
            signals.add("ssn_pattern")
        if any(pattern.search(value) for _, pattern in _SECRET_PATTERNS):
            signals.add("credential_pattern")
        for candidate in re.findall(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)", value):
            if _is_luhn_valid(candidate):
                signals.add("payment_card_pattern")
                break
    return tuple(sorted(signals))


def prompt_injection_score(arguments: dict[str, object]) -> float:
    for value in _strings(arguments):
        if any(pattern.search(value) for pattern in _INJECTION_PATTERNS):
            return 0.9
    return 0.0
