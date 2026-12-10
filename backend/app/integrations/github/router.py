"""GitHub integration HTTP surface.

Two routers:
- ``router``: tenant-scoped administration (connect/callback/list/sync/suspend/
  resume/disconnect). Every mutation requires an authenticated session with the
  ``integrations`` permission; CSRF is enforced by ``current_user`` for non-GET
  methods. No credential material is ever returned. Installation binding happens
  ONLY through the state-validated callback; an installation id alone is never
  ownership proof (STEP 7.1 / C-V2).
- ``webhook_router``: the public GitHub webhook receiver. Its trust boundary is the
  constant-time HMAC signature, not a session. It never authorizes agent operations.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import RedirectResponse

from app.config import get_settings
from app.core.client_ip import client_ip
from app.core.dependencies import require_permission
from app.core.errors import AuthorizationError, InvalidRequestError
from app.core.redis_client import get_redis
from app.db.session import DbSession
from app.integrations.github.errors import (
    GithubNotConfiguredError,
    GithubWebhookVerificationError,
)
from app.integrations.github.seed import seed_github_catalog
from app.integrations.github.service import (
    bind_verified_installation,
    build_connect_state,
    consume_connect_state,
    installation_view,
    integration_status,
    list_installations,
    list_repositories,
    set_installation_status,
    sync_repositories,
)
from app.integrations.github.webhooks import (
    check_webhook_rate_limit,
    parse_payload,
    process_webhook,
    verify_signature,
)
from app.models.github import GithubInstallationStatus
from app.models.user import User
from app.repositories.security_events import append_security_event

router = APIRouter()
webhook_router = APIRouter()

_MANAGE = Depends(require_permission("integrations", "manage"))
_READ = Depends(require_permission("integrations", "read"))


def _request_id(request: Request) -> str | None:
    return getattr(request.state, "request_id", None)


# ---------------------------------------------------------------
# Administration
# ---------------------------------------------------------------
@router.get("/status")
async def github_status(
    _user: Annotated[User, _READ],
) -> dict[str, Any]:
    return integration_status()


@router.post("/catalog", status_code=201)
async def seed_github_catalog_route(
    session: DbSession,
    user: Annotated[User, _MANAGE],
) -> dict[str, Any]:
    """Idempotently register the GitHub tool catalog and default tier policies."""
    return await seed_github_catalog(session, user)


@router.post("/installations/connect", status_code=201)
async def connect_github(
    request: Request,
    session: DbSession,
    user: Annotated[User, _MANAGE],
) -> dict[str, Any]:
    result = await build_connect_state(get_redis(), user)
    await append_security_event(
        session,
        event_type="GITHUB_CONNECT_INITIATED",
        severity="MEDIUM",
        metadata_json={"account_scope": "installation"},
        actor_user_id=user.id,
        request_id=_request_id(request),
        source_ip=client_ip(request),
    )
    await session.commit()
    return result


@router.get("/installations/callback")
async def github_callback(
    request: Request,
    session: DbSession,
    installation_id: Annotated[int, Query(ge=1)],
    state: Annotated[str, Query(min_length=1, max_length=128)],
    code: Annotated[str, Query(min_length=1, max_length=256)],
    setup_action: Annotated[str, Query(max_length=32)] = "install",
) -> RedirectResponse:
    """State-validated GitHub App installation redirect (public; state is the proof).

    ``code`` is the single-use user-to-server OAuth authorization code GitHub appends
    when "Request user authorization (OAuth) during installation" is enabled. Binding
    is permitted only after the initiating GitHub user's ownership/authority over the
    installation account is independently verified (STEP 7.2); the code is exchanged
    exactly once and the resulting user token is never persisted or returned.
    """
    redis = get_redis()
    state_data = await consume_connect_state(redis, state)
    user = await session.get(User, state_data["user_id"])
    if user is None or not user.is_active:
        raise AuthorizationError("Invalid or expired GitHub installation state.")
    if user.organization_id != state_data["organization_id"]:
        raise AuthorizationError("Invalid or expired GitHub installation state.")
    await bind_verified_installation(
        session,
        user,
        installation_id,
        code=code,
        request_id=_request_id(request),
        source_ip=client_ip(request),
    )
    settings = get_settings()
    origin = settings.allowed_origins[0] if settings.allowed_origins else ""
    return RedirectResponse(f"{origin}/integrations?github=connected", status_code=303)


@router.get("/installations")
async def list_github_installations(
    session: DbSession,
    user: Annotated[User, _READ],
) -> dict[str, Any]:
    return {"data": await list_installations(session, user)}


@router.get("/installations/{installation_id}/repositories")
async def list_github_repositories(
    installation_id: uuid.UUID,
    session: DbSession,
    user: Annotated[User, _READ],
) -> dict[str, Any]:
    return {"data": await list_repositories(session, user, installation_id)}


@router.post("/installations/{installation_id}/sync")
async def sync_github_repositories(
    installation_id: uuid.UUID,
    request: Request,
    session: DbSession,
    user: Annotated[User, _MANAGE],
) -> dict[str, Any]:
    return await sync_repositories(
        session,
        user,
        installation_id,
        request_id=_request_id(request),
        source_ip=client_ip(request),
    )


@router.post("/installations/{installation_id}/suspend")
async def suspend_github_installation(
    installation_id: uuid.UUID,
    request: Request,
    session: DbSession,
    user: Annotated[User, _MANAGE],
) -> dict[str, Any]:
    installation = await set_installation_status(
        session,
        user,
        installation_id,
        GithubInstallationStatus.SUSPENDED,
        request_id=_request_id(request),
        source_ip=client_ip(request),
    )
    return await installation_view(session, installation)


@router.post("/installations/{installation_id}/resume")
async def resume_github_installation(
    installation_id: uuid.UUID,
    request: Request,
    session: DbSession,
    user: Annotated[User, _MANAGE],
) -> dict[str, Any]:
    installation = await set_installation_status(
        session,
        user,
        installation_id,
        GithubInstallationStatus.ACTIVE,
        request_id=_request_id(request),
        source_ip=client_ip(request),
    )
    return await installation_view(session, installation)


@router.delete("/installations/{installation_id}")
async def disconnect_github_installation(
    installation_id: uuid.UUID,
    request: Request,
    session: DbSession,
    user: Annotated[User, _MANAGE],
) -> dict[str, Any]:
    installation = await set_installation_status(
        session,
        user,
        installation_id,
        GithubInstallationStatus.REVOKED,
        request_id=_request_id(request),
        source_ip=client_ip(request),
    )
    return await installation_view(session, installation)


# ---------------------------------------------------------------
# Public webhook receiver (HMAC is the trust boundary)
# ---------------------------------------------------------------
@webhook_router.post("")
async def github_webhook(request: Request, session: DbSession) -> dict[str, Any]:
    settings = get_settings()
    redis = get_redis()
    ip = client_ip(request)
    request_id = _request_id(request)

    await check_webhook_rate_limit(redis, ip)
    secret = settings.github_webhook_secret
    if not secret:
        raise GithubNotConfiguredError("GitHub webhook secret is not configured.")

    raw = await request.body()
    if not verify_signature(secret, raw, request.headers.get("X-Hub-Signature-256")):
        await append_security_event(
            session,
            event_type="GITHUB_WEBHOOK_REJECTED",
            severity="MEDIUM",
            metadata_json={"reason": "invalid_signature"},
            request_id=request_id,
            source_ip=ip,
        )
        await session.commit()
        raise GithubWebhookVerificationError()

    event = request.headers.get("X-GitHub-Event", "")
    delivery_id = request.headers.get("X-GitHub-Delivery", "")
    if not event or not delivery_id or len(delivery_id) > 128:
        raise InvalidRequestError("Missing or invalid webhook delivery headers.")

    payload = parse_payload(raw)
    return await process_webhook(
        session,
        redis,
        event=event,
        delivery_id=delivery_id,
        payload=payload,
        source_ip=ip,
        request_id=request_id,
    )
