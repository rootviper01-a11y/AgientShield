"""GitHub webhook security (PART G).

Trust boundary: the HMAC-SHA256 signature (``X-Hub-Signature-256``) verified in
constant time against the configured webhook secret. An unverified payload is
never parsed for effect, never trusted, and never authorizes an agent operation.

Defense in depth:
- Per-source-IP rate limit (Redis fixed window) bounds flooding before any work.
- ``X-GitHub-Delivery`` is claimed atomically (SET NX) so a replayed/duplicate
  delivery is acknowledged once and never reprocessed.
- Events only mutate the state of an installation ALREADY bound to a tenant by the
  admin connect flow. A webhook can never create a tenant binding, grant a tool,
  create an approval, or execute anything. Retrieved content is inert data.
- Redis/DB failures fail closed (503) so GitHub redelivers; they never bypass
  verification or dedupe.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime
from typing import Any

import structlog
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.core.errors import RateLimitError
from app.integrations.github.credentials import clear_cached_token
from app.integrations.github.errors import (
    GithubWebhookUnavailableError,
    GithubWebhookVerificationError,
)
from app.integrations.github.service import repo_fields
from app.models.github import (
    GithubInstallation,
    GithubInstallationStatus,
    GithubRepository,
)
from app.repositories.security_events import append_security_event

logger = structlog.get_logger(__name__)

__all__ = ["process_webhook", "verify_signature"]

_DELIVERY_PREFIX = "github:webhook-delivery:"
_DELIVERY_TTL_SECONDS = 600
_RATE_PREFIX = "rate:github-webhook:ip:"
_RATE_LIMIT_PER_MINUTE = 600
_KNOWN_EVENTS = frozenset({"ping", "installation", "installation_repositories", "repository"})


def verify_signature(secret: str, payload: bytes, signature_header: str | None) -> bool:
    """Constant-time HMAC-SHA256 verification of the raw request body."""
    if not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    provided = signature_header[len("sha256=") :]
    # Compare as bytes: a non-ASCII header would make compare_digest raise on
    # str inputs (an unhandled 500). Bytes comparison rejects it cleanly instead.
    return hmac.compare_digest(expected.encode("ascii"), provided.encode("utf-8"))


async def check_webhook_rate_limit(redis: Redis, ip: str | None) -> None:
    key = f"{_RATE_PREFIX}{ip or 'unknown'}"
    try:
        attempts = await redis.incr(key)
        if attempts == 1:
            await redis.expire(key, 60)
    except RedisError as exc:
        logger.warning("github.webhook_rate_limit_unavailable")
        raise GithubWebhookUnavailableError() from exc
    if attempts > _RATE_LIMIT_PER_MINUTE:
        raise RateLimitError()


async def _claim_delivery(redis: Redis, delivery_id: str) -> bool:
    """Atomically claim a delivery id; False means it was already seen (replay)."""
    try:
        claimed = await redis.set(
            f"{_DELIVERY_PREFIX}{delivery_id}", "1", nx=True, ex=_DELIVERY_TTL_SECONDS
        )
    except RedisError as exc:
        logger.warning("github.webhook_dedupe_unavailable")
        raise GithubWebhookUnavailableError() from exc
    return bool(claimed)


async def _bound_installation(
    session: AsyncSession, installation_id: Any
) -> GithubInstallation | None:
    if not isinstance(installation_id, int):
        return None
    installation: GithubInstallation | None = await session.scalar(
        select(GithubInstallation).where(GithubInstallation.installation_id == installation_id)
    )
    return installation


async def _apply_installation_event(
    session: AsyncSession, installation: GithubInstallation, action: str, payload: dict[str, Any]
) -> str:
    now = datetime.now(UTC)
    if action == "deleted":
        installation.status = GithubInstallationStatus.REVOKED
        installation.revoked_at = now
        await clear_cached_token(_redis(), installation.installation_id)
        for row in (
            await session.scalars(
                select(GithubRepository).where(GithubRepository.installation_id == installation.id)
            )
        ).all():
            row.is_active = False
        return "revoked"
    if action == "suspend":
        # A revoked (deleted) installation cannot be suspended; transitioning it
        # would leave revoked_at set and violate the revoked-state constraint.
        if installation.status == GithubInstallationStatus.REVOKED:
            return "ignored"
        installation.status = GithubInstallationStatus.SUSPENDED
        installation.suspended_at = now
        await clear_cached_token(_redis(), installation.installation_id)
        return "suspended"
    if action == "unsuspend":
        # Never resurrect a revoked installation, and never let a GitHub
        # unsuspend clear a local administrative suspension's revoked state.
        if installation.status == GithubInstallationStatus.REVOKED:
            return "ignored"
        installation.status = GithubInstallationStatus.ACTIVE
        installation.suspended_at = None
        return "resumed"
    if action == "new_permissions_accepted":
        permissions = payload.get("installation", {}).get("permissions")
        if isinstance(permissions, dict):
            installation.permissions_json = permissions
        return "permissions_updated"
    # 'created' and any other action never bind a tenant or grant access.
    return "ignored"


async def _apply_repositories_event(
    session: AsyncSession, installation: GithubInstallation, action: str, payload: dict[str, Any]
) -> str:
    if action == "added":
        for repo in payload.get("repositories_added", []) or []:
            if not isinstance(repo, dict):
                continue
            fields = repo_fields(repo)
            if fields is None:
                continue
            existing = await session.scalar(
                select(GithubRepository).where(
                    GithubRepository.installation_id == installation.id,
                    GithubRepository.github_repo_id == fields["github_repo_id"],
                )
            )
            if existing is None:
                session.add(
                    GithubRepository(
                        installation_id=installation.id,
                        organization_id=installation.organization_id,
                        is_active=True,
                        **fields,
                    )
                )
            else:
                for key, value in fields.items():
                    setattr(existing, key, value)
                existing.is_active = True
        return "repositories_added"
    if action == "removed":
        for repo in payload.get("repositories_removed", []) or []:
            if not isinstance(repo, dict):
                continue
            github_repo_id = repo.get("id")
            if not isinstance(github_repo_id, int):
                continue
            existing = await session.scalar(
                select(GithubRepository).where(
                    GithubRepository.installation_id == installation.id,
                    GithubRepository.github_repo_id == github_repo_id,
                )
            )
            if existing is not None:
                existing.is_active = False
        return "repositories_removed"
    return "ignored"


async def _apply_repository_event(
    session: AsyncSession, installation: GithubInstallation, action: str, payload: dict[str, Any]
) -> str:
    if action not in {"deleted", "renamed", "transferred", "archived"}:
        return "ignored"
    repo = payload.get("repository") or {}
    full_name = repo.get("full_name")
    if not isinstance(full_name, str):
        return "ignored"
    existing = await session.scalar(
        select(GithubRepository).where(
            GithubRepository.installation_id == installation.id,
            GithubRepository.full_name == full_name,
        )
    )
    if existing is not None:
        existing.is_active = False
    return "repository_deactivated"


def _redis() -> Redis:
    from app.core.redis_client import get_redis

    return get_redis()


async def process_webhook(
    session: AsyncSession,
    redis: Redis,
    *,
    event: str,
    delivery_id: str,
    payload: dict[str, Any],
    source_ip: str | None = None,
    request_id: str | None = None,
) -> dict[str, Any]:
    """Verify-then-process a GitHub webhook. Never authorizes an agent operation."""
    if not await _claim_delivery(redis, delivery_id):
        return {"status": "duplicate", "event": event}

    if event not in _KNOWN_EVENTS:
        await append_security_event(
            session,
            event_type="GITHUB_WEBHOOK_IGNORED",
            severity="LOW",
            metadata_json={"event": event, "delivery_id": delivery_id, "reason": "unknown_event"},
            request_id=request_id,
            source_ip=source_ip,
        )
        await session.commit()
        return {"status": "ignored", "event": event}

    if event == "ping":
        await append_security_event(
            session,
            event_type="GITHUB_WEBHOOK_RECEIVED",
            severity="LOW",
            metadata_json={"event": "ping", "delivery_id": delivery_id},
            request_id=request_id,
            source_ip=source_ip,
        )
        await session.commit()
        return {"status": "accepted", "event": event, "effect": "ping"}

    installation_id = (payload.get("installation") or {}).get("id")
    installation = await _bound_installation(session, installation_id)
    if installation is None:
        # Unbound installation: a webhook never creates a tenant binding.
        await append_security_event(
            session,
            event_type="GITHUB_WEBHOOK_UNBOUND",
            severity="MEDIUM",
            metadata_json={"event": event, "delivery_id": delivery_id},
            request_id=request_id,
            source_ip=source_ip,
        )
        await session.commit()
        return {"status": "unbound", "event": event}

    action = str(payload.get("action", ""))
    if event == "installation":
        effect = await _apply_installation_event(session, installation, action, payload)
    elif event == "installation_repositories":
        effect = await _apply_repositories_event(session, installation, action, payload)
    else:
        effect = await _apply_repository_event(session, installation, action, payload)

    await append_security_event(
        session,
        event_type="GITHUB_WEBHOOK_PROCESSED",
        severity="MEDIUM",
        metadata_json={
            "event": event,
            "action": action,
            "installation_id": installation.installation_id,
            "organization_id": str(installation.organization_id)
            if installation.organization_id
            else None,
            "effect": effect,
            "delivery_id": delivery_id,
        },
        request_id=request_id,
        source_ip=source_ip,
    )
    await session.commit()
    return {"status": "accepted", "event": event, "effect": effect}


def parse_payload(raw: bytes) -> dict[str, Any]:
    """Parse a verified webhook body as inert data; reject malformed JSON."""
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise GithubWebhookVerificationError("Webhook payload is not valid JSON.") from exc
    if not isinstance(data, dict):
        raise GithubWebhookVerificationError("Webhook payload must be a JSON object.")
    return data


def webhook_secret() -> str | None:
    return get_settings().github_webhook_secret
