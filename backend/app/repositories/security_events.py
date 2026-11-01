"""Append-only persistence helpers for sanitized security events."""

from __future__ import annotations

import ipaddress
import uuid
from typing import Literal

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.security_event import SecurityEvent

SecuritySeverity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


async def append_security_event(
    session: AsyncSession,
    *,
    event_type: str,
    severity: SecuritySeverity,
    metadata_json: dict[str, object],
    actor_user_id: uuid.UUID | None = None,
    agent_id: uuid.UUID | None = None,
    request_id: str | None = None,
    source_ip: str | None = None,
) -> SecurityEvent:
    """Add a sanitized event without committing the caller's transaction.

    Callers must omit passwords, API keys, raw arguments, and tool results from
    ``metadata_json``. Only identifiers, hashes, and redacted signal metadata
    belong in the security event stream.
    """
    try:
        normalized_ip = ipaddress.ip_address(source_ip).compressed if source_ip else None
    except ValueError:
        normalized_ip = None
    event = SecurityEvent(
        event_type=event_type,
        severity=severity,
        metadata_json=metadata_json,
        actor_user_id=actor_user_id,
        agent_id=agent_id,
        request_id=request_id,
        source_ip=normalized_ip,
    )
    session.add(event)
    await session.flush()
    return event
