"""Shared database-backed model enums."""

from __future__ import annotations

import enum


class GatewayDecision(str, enum.Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    EXPIRED = "EXPIRED"
