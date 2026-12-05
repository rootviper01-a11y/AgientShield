"""Append-only persistence helpers for sanitized security events."""

from __future__ import annotations

import ipaddress
import uuid
from typing import Literal

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit_context import current_audit_channel
from app.core.audit_redaction import redact_metadata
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

    ``metadata_json`` is passed through centralized credential redaction before it
    reaches the database, so a call site cannot persist a raw password, API key, or
    token even by mistake. Identifiers, hashes, and redacted signal metadata are
    preserved for investigation.
    """
    try:
        normalized_ip = ipaddress.ip_address(source_ip).compressed if source_ip else None
    except ValueError:
        normalized_ip = None
    payload = dict(metadata_json)
    channel = current_audit_channel()
    if channel is not None:
        payload.setdefault("channel", channel)
    event = SecurityEvent(
        event_type=event_type,
        severity=severity,
        metadata_json=redact_metadata(payload),
        actor_user_id=actor_user_id,
        agent_id=agent_id,
        request_id=request_id,
        source_ip=normalized_ip,
    )
    session.add(event)
    await session.flush()
    return event
