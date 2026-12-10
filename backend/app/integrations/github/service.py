"""GitHub installation management service (PART B/F).

Security contract:
- The tenant-bound, single-use OAuth-state **callback is the only binding path**.
  An installation id supplied on its own is never ownership proof: the direct
  id-only attach endpoint was removed (STEP 7.1 / C-V2). ``attach_installation``
  is an internal primitive reachable only after the callback has validated state.
- An installation is bound to exactly one tenant. ``installation_id`` is globally
  unique, so an installation already claimed by another tenant can never be
  re-bound (cross-tenant takeover is rejected, including under concurrency).
- Binding requires trusted GitHub-side evidence: the App-JWT metadata call must
  return an installation that belongs to THIS App (``app_id`` match). A forged or
  enumerated id that is not a genuine installation of our App is rejected.
- The connect flow uses a random, single-use, tenant-bound ``state`` stored in
  Redis; the callback validates it in constant time and consumes it, preventing
  CSRF/forgery/replay of the installation redirect.
- No credential material is persisted. The App private key stays in deployment
  config; short-lived installation tokens are minted on demand and cached
  encrypted. Suspending/revoking purges the cached token immediately.
- Every lifecycle change is recorded through the centralized, redacted audit funnel.
"""

from __future__ import annotations

import json
import secrets
import uuid
from datetime import UTC, datetime
from typing import Any

import structlog
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.core.errors import AuthorizationError, ConflictError, NotFoundError
from app.integrations.github.client import GithubClient, get_github_client
from app.integrations.github.credentials import clear_cached_token
from app.integrations.github.errors import (
    GithubApiError,
    GithubIdentityVerificationError,
    GithubInstallationAccessError,
    GithubNotConfiguredError,
    GithubOAuthExchangeError,
    GithubOrganizationAuthorityError,
    GithubOwnershipVerificationError,
)
from app.models.github import (
    GithubInstallation,
    GithubInstallationStatus,
    GithubRepository,
)
from app.models.user import User
from app.repositories.security_events import append_security_event

logger = structlog.get_logger(__name__)

__all__ = [
    "attach_installation",
    "bind_verified_installation",
    "build_connect_state",
    "consume_connect_state",
    "integration_status",
    "installation_view",
    "list_installations",
    "list_repositories",
    "repo_fields",
    "set_installation_status",
    "sync_repositories",
    "verify_installation_ownership",
]

_STATE_PREFIX = "github:install-state:"
_STATE_TTL_SECONDS = 600
_INSTALL_URL_TEMPLATE = "https://github.com/apps/{slug}/installations/new"


def _state_key(state: str) -> str:
    return f"{_STATE_PREFIX}{state}"


def _scope(user: User) -> Any:
    """Tenant filter mirroring Tool/Policy scoping (NULL org = creator-owned)."""
    if user.organization_id is not None:
        return GithubInstallation.organization_id == user.organization_id
    return GithubInstallation.created_by_id == user.id


def integration_status() -> dict[str, Any]:
    settings = get_settings()
    return {
        "configured": settings.github_enabled,
        "app_slug": settings.github_app_slug,
        "callback_configured": bool(settings.github_callback_url),
        "webhook_secret_configured": bool(settings.github_webhook_secret),
        "user_oauth_configured": settings.github_user_oauth_enabled,
    }


# ---------------------------------------------------------------
# Connect flow: state-validated installation redirect
# ---------------------------------------------------------------
async def build_connect_state(redis: Redis, user: User) -> dict[str, Any]:
    """Mint a single-use, tenant-bound state and the GitHub App install URL."""
    settings = get_settings()
    if not settings.github_enabled or not settings.github_app_slug:
        raise GithubNotConfiguredError()
    state = secrets.token_urlsafe(32)
    payload = json.dumps(
        {
            "user_id": str(user.id),
            "organization_id": str(user.organization_id) if user.organization_id else None,
            "issued_at": int(datetime.now(UTC).timestamp()),
        }
    )
    try:
        await redis.set(_state_key(state), payload, ex=_STATE_TTL_SECONDS)
    except RedisError as exc:
        # Fail closed: without a durable state we cannot prevent forgery/replay.
        logger.warning("github.state_store_unavailable")
        raise GithubNotConfiguredError("Installation state could not be secured.") from exc
    install_url = f"{_INSTALL_URL_TEMPLATE.format(slug=settings.github_app_slug)}?state={state}"
    return {"install_url": install_url, "state": state, "expires_in": _STATE_TTL_SECONDS}


async def consume_connect_state(redis: Redis, state: str) -> dict[str, Any]:
    """Validate and consume the installation state; reject forgery/replay.

    The state is a 256-bit random, single-use, short-TTL secret minted only by an
    authenticated administrator. It binds the user and tenant, so it is itself the
    CSRF/forgery proof for the browser redirect callback (no session cookie needed,
    which avoids SameSite loss on the cross-site GitHub redirect).
    """
    if not state or len(state) > 128:
        raise AuthorizationError("Invalid or expired GitHub installation state.")
    key = _state_key(state)
    try:
        raw = await redis.get(key)
        if raw is not None:
            await redis.delete(key)  # single-use: consume even on mismatch
    except RedisError as exc:
        logger.warning("github.state_read_unavailable")
        raise GithubNotConfiguredError("Installation state could not be verified.") from exc
    if raw is None:
        raise AuthorizationError("Invalid or expired GitHub installation state.")
    try:
        data = json.loads(raw)
        user_id = uuid.UUID(str(data["user_id"]))
        org_raw = data.get("organization_id")
        organization_id = uuid.UUID(org_raw) if org_raw else None
    except (ValueError, TypeError, KeyError) as exc:
        raise AuthorizationError("Invalid or expired GitHub installation state.") from exc
    return {"user_id": user_id, "organization_id": organization_id}


# ---------------------------------------------------------------
# Installation metadata + repository discovery
# ---------------------------------------------------------------
def repo_fields(repo: dict[str, Any]) -> dict[str, Any] | None:
    github_repo_id = repo.get("id")
    full_name = repo.get("full_name")
    owner = (repo.get("owner") or {}).get("login") if isinstance(repo.get("owner"), dict) else None
    name = repo.get("name")
    if not isinstance(github_repo_id, int) or not full_name or not owner or not name:
        return None
    default_branch = repo.get("default_branch")
    return {
        "github_repo_id": github_repo_id,
        "full_name": str(full_name)[:400],
        "owner": str(owner)[:200],
        "name": str(name)[:200],
        "private": bool(repo.get("private", False)),
        "default_branch": str(default_branch)[:200] if default_branch else None,
    }


async def _fetch_installation(installation_id: int) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Read installation metadata and discover its repositories (App-scoped)."""
    redis = _redis()
    async with get_github_client() as client:
        metadata = await client.get_installation(installation_id)
        token = await client.installation_token(redis, installation_id)
        repositories = await client.list_installation_repositories(token)
    return metadata, repositories


def _redis() -> Redis:
    from app.core.redis_client import get_redis

    return get_redis()


async def _store_repositories(
    session: AsyncSession,
    installation: GithubInstallation,
    repositories: list[dict[str, Any]],
    *,
    reconcile: bool,
) -> dict[str, int]:
    """Upsert the discovered allowlist. ``reconcile`` deactivates vanished repos."""
    existing = {
        row.github_repo_id: row
        for row in (
            await session.scalars(
                select(GithubRepository).where(GithubRepository.installation_id == installation.id)
            )
        ).all()
    }
    seen: set[int] = set()
    added = 0
    for repo in repositories:
        fields = repo_fields(repo)
        if fields is None:
            continue
        seen.add(fields["github_repo_id"])
        row = existing.get(fields["github_repo_id"])
        if row is None:
            session.add(
                GithubRepository(
                    installation_id=installation.id,
                    organization_id=installation.organization_id,
                    is_active=True,
                    **fields,
                )
            )
            added += 1
        else:
            for key, value in fields.items():
                setattr(row, key, value)
            row.is_active = True
    deactivated = 0
    if reconcile:
        for github_repo_id, row in existing.items():
            if github_repo_id not in seen and row.is_active:
                row.is_active = False
                deactivated += 1
    await session.flush()
    total_active = await session.scalar(
        select(func.count())
        .select_from(GithubRepository)
        .where(
            GithubRepository.installation_id == installation.id,
            GithubRepository.is_active.is_(True),
        )
    )
    return {
        "discovered": len(seen),
        "added": added,
        "deactivated": deactivated,
        "total_active": int(total_active or 0),
    }


async def attach_installation(
    session: AsyncSession,
    user: User,
    installation_id: int,
    *,
    request_id: str | None = None,
    source_ip: str | None = None,
    metadata: dict[str, Any] | None = None,
    repositories: list[dict[str, Any]] | None = None,
    verified_github_user_id: int | None = None,
    ownership_verified_at: datetime | None = None,
    verification_method: str | None = None,
) -> GithubInstallation:
    """Bind a GitHub App installation to the caller's tenant and discover repos.

    This is an internal binding primitive. In production it is reached only through
    ``bind_verified_installation`` (the state-validated callback), which independently
    verifies the initiating GitHub user's ownership/authority first and passes the
    verified identity plus pre-fetched trusted metadata. Called without those, the row
    is recorded as **unverified** (``ownership_verified_at`` NULL) and the gateway
    refuses to execute through it. A same-tenant ACTIVE legacy row re-run through the
    verified callback is stamped verified in place (the documented re-verification
    path); it is never re-bound.
    """
    settings = get_settings()
    if not settings.github_enabled:
        raise GithubNotConfiguredError()

    # Capture identity as plain values: a rollback in the concurrent-claim path
    # expires ORM instances, and lazy-refreshing them outside greenlet context
    # would raise MissingGreenlet.
    user_org = user.organization_id
    user_pk = user.id

    existing = await session.scalar(
        select(GithubInstallation).where(GithubInstallation.installation_id == installation_id)
    )
    if existing is not None:
        # Globally unique: an installation can never be claimed by two tenants.
        same_tenant = existing.organization_id == user_org and (
            user_org is not None or existing.created_by_id == user_pk
        )
        if same_tenant and existing.status == GithubInstallationStatus.ACTIVE:
            # Re-verification of a legacy (unverified) installation: the caller has
            # just completed the full ownership chain, so stamp the verified identity
            # onto the existing row. Never re-bind, never touch an already-verified
            # row, and never stamp without verified evidence.
            if (
                existing.ownership_verified_at is None
                and verified_github_user_id is not None
                and ownership_verified_at is not None
                and verification_method is not None
            ):
                existing.github_user_id = verified_github_user_id
                existing.ownership_verified_at = ownership_verified_at
                existing.verification_method = verification_method
                await append_security_event(
                    session,
                    event_type="GITHUB_INSTALLATION_OWNERSHIP_VERIFIED",
                    severity="HIGH",
                    metadata_json={
                        "installation_id": installation_id,
                        "account_login": existing.account_login,
                        "verification_method": verification_method,
                    },
                    actor_user_id=user_pk,
                    request_id=request_id,
                    source_ip=source_ip,
                )
                await session.commit()
            return existing
        raise ConflictError("This GitHub installation is already connected.")

    if metadata is None or repositories is None:
        metadata, repositories = await _fetch_installation(installation_id)
    # Trusted GitHub-side ownership evidence: the App-JWT metadata call only
    # succeeds for an installation belonging to THIS App. Require the app identity
    # to match so a forged/enumerated id can never establish ownership (C-V2).
    if str(metadata.get("app_id")) != str(settings.github_app_id):
        raise AuthorizationError("GitHub installation could not be verified.")
    account = metadata.get("account") or {}
    installation = GithubInstallation(
        installation_id=installation_id,
        organization_id=user_org,
        account_login=str(account.get("login", "unknown"))[:200],
        account_type=str(account.get("type", "Organization"))[:50],
        account_id=account.get("id") if isinstance(account.get("id"), int) else None,
        repository_selection=(
            metadata.get("repository_selection")
            if metadata.get("repository_selection") in {"all", "selected"}
            else "selected"
        ),
        permissions_json=metadata.get("permissions") or {},
        status=GithubInstallationStatus.ACTIVE,
        credential_ref=f"github-app:{settings.github_app_id}",
        app_id=str(metadata.get("app_id")) if metadata.get("app_id") is not None else None,
        created_by_id=user_pk,
        github_user_id=verified_github_user_id,
        ownership_verified_at=ownership_verified_at,
        verification_method=verification_method,
    )
    session.add(installation)
    try:
        await session.flush()
        counts = await _store_repositories(session, installation, repositories, reconcile=False)
        await append_security_event(
            session,
            event_type="GITHUB_INSTALLATION_CONNECTED",
            severity="HIGH",
            metadata_json={
                "installation_id": installation_id,
                "account_login": installation.account_login,
                "repository_selection": installation.repository_selection,
                "repositories_discovered": counts["discovered"],
            },
            actor_user_id=user_pk,
            request_id=request_id,
            source_ip=source_ip,
        )
        await session.commit()
    except IntegrityError:
        # Concurrent claim: the globally-unique installation_id lets exactly one
        # transaction bind. Roll back and resolve against the winner so the loser
        # gets a clean conflict (or the idempotent same-tenant row), never a 500.
        await session.rollback()
        winner = await session.scalar(
            select(GithubInstallation).where(GithubInstallation.installation_id == installation_id)
        )
        if winner is not None:
            same_tenant = winner.organization_id == user_org and (
                user_org is not None or winner.created_by_id == user_pk
            )
            if same_tenant and winner.status == GithubInstallationStatus.ACTIVE:
                return winner
            raise ConflictError("This GitHub installation is already connected.") from None
        raise
    return installation


async def verify_installation_ownership(
    client: GithubClient,
    user_token: str,
    installation_id: int,
    metadata: dict[str, Any],
) -> tuple[int, str]:
    """Independently verify the authenticated GitHub user's authority over the
    installation account. Returns ``(github_user_id, verification_method)``.

    Every check fails CLOSED: missing, mismatched, or incomplete evidence raises.
    Identity is taken only from GitHub's own responses (``GET /user``), never from
    the frontend. Appearing in ``GET /user/installations`` proves *access*, not
    organization *authority*; an Organization account additionally requires an
    ``active`` membership with ``role == "admin"``. The user access token is used
    only within this function and is never persisted, cached, returned, or logged.
    """
    settings = get_settings()

    # (1) Trusted identity from GitHub.
    user = await client.get_user(user_token)
    github_user_id = user.get("id")
    if not isinstance(github_user_id, int):
        raise GithubIdentityVerificationError()

    # (2) The installation must be one THIS user can access, and must belong to our
    #     App (defense-in-depth alongside the App-JWT metadata check).
    installations = await client.list_user_installations(user_token)
    matched: dict[str, Any] | None = None
    for entry in installations:
        if entry.get("id") == installation_id:
            matched = entry
            break
    if matched is None:
        raise GithubInstallationAccessError()
    if str(matched.get("app_id")) != str(settings.github_app_id):
        raise GithubInstallationAccessError()

    # (3) Account identity must agree across BOTH trusted sources (the user-scoped
    #     installation entry and the App-JWT metadata); any gap fails closed.
    account = matched.get("account") if isinstance(matched.get("account"), dict) else None
    meta_account = metadata.get("account") if isinstance(metadata.get("account"), dict) else None
    if account is None or meta_account is None:
        raise GithubOwnershipVerificationError()
    account_id = account.get("id")
    account_type = account.get("type")
    if not isinstance(account_id, int) or account_id != meta_account.get("id"):
        raise GithubOwnershipVerificationError()
    if not isinstance(account_type, str) or account_type != meta_account.get("type"):
        raise GithubOwnershipVerificationError()

    if account_type == "User":
        # Personal account: the authenticated user MUST be the account owner.
        if github_user_id != account_id:
            raise GithubOwnershipVerificationError()
        return github_user_id, "personal_account_owner"

    if account_type == "Organization":
        # Organization account: require an ACTIVE ADMIN membership of the exact org.
        org_login = account.get("login")
        if not isinstance(org_login, str) or not org_login:
            raise GithubOwnershipVerificationError()
        try:
            membership = await client.get_org_membership(user_token, org_login)
        except GithubApiError as exc:
            # Non-member, pending member, or missing ``Members: read`` permission:
            # authority cannot be confirmed, so binding is denied (never weakened).
            raise GithubOrganizationAuthorityError() from exc
        organization = membership.get("organization")
        org_id = organization.get("id") if isinstance(organization, dict) else None
        if (
            membership.get("role") != "admin"
            or membership.get("state") != "active"
            or org_id != account_id
        ):
            raise GithubOrganizationAuthorityError()
        return github_user_id, "organization_admin"

    # Unknown account type: ownership cannot be established.
    raise GithubOwnershipVerificationError()


async def bind_verified_installation(
    session: AsyncSession,
    user: User,
    installation_id: int,
    *,
    code: str,
    request_id: str | None = None,
    source_ip: str | None = None,
) -> GithubInstallation:
    """Verify GitHub user ownership/authority, then bind the installation.

    This is the ONLY production binding path (reached by the state-validated
    callback). It exchanges the single-use OAuth authorization code for an
    ephemeral user token, independently verifies the initiating GitHub user's
    authority over the installation account, then delegates to
    ``attach_installation`` with the verified identity and pre-fetched trusted
    metadata. The authorization code is exchanged exactly once and never retried;
    the user token is discarded immediately after verification and is never
    persisted, cached, returned to the frontend, or written to audit/logs.
    """
    settings = get_settings()
    if not settings.github_enabled or not settings.github_user_oauth_enabled:
        # Fail closed: without user-to-server OAuth the initiating GitHub user
        # cannot be independently verified, so no binding is permitted.
        raise GithubNotConfiguredError()
    if not code:
        raise GithubOAuthExchangeError()

    redis = _redis()
    verified_at = datetime.now(UTC)
    async with get_github_client() as client:
        # Exchange the authorization code EXACTLY once (the client never retries it).
        user_token = await client.exchange_oauth_code(code)
        try:
            # App-JWT installation metadata proves the installation belongs to our App.
            metadata = await client.get_installation(installation_id)
            if str(metadata.get("app_id")) != str(settings.github_app_id):
                raise AuthorizationError("GitHub installation could not be verified.")
            # Independent ownership/authority verification against GitHub.
            github_user_id, verification_method = await verify_installation_ownership(
                client, user_token, installation_id, metadata
            )
            # Repository discovery needs an installation token (App-scoped).
            installation_token = await client.installation_token(redis, installation_id)
            repositories = await client.list_installation_repositories(installation_token)
        finally:
            # Ephemeral: drop the user token the moment verification finishes.
            user_token = ""

    return await attach_installation(
        session,
        user,
        installation_id,
        request_id=request_id,
        source_ip=source_ip,
        metadata=metadata,
        repositories=repositories,
        verified_github_user_id=github_user_id,
        ownership_verified_at=verified_at,
        verification_method=verification_method,
    )


async def list_installations(session: AsyncSession, user: User) -> list[dict[str, Any]]:
    rows = (
        await session.scalars(
            select(GithubInstallation).where(_scope(user)).order_by(GithubInstallation.created_at)
        )
    ).all()
    return [await installation_view(session, installation) for installation in rows]


async def installation_view(
    session: AsyncSession, installation: GithubInstallation
) -> dict[str, Any]:
    count = await session.scalar(
        select(func.count())
        .select_from(GithubRepository)
        .where(
            GithubRepository.installation_id == installation.id,
            GithubRepository.is_active.is_(True),
        )
    )
    return _installation_data(installation, int(count or 0))


def _installation_data(installation: GithubInstallation, repository_count: int) -> dict[str, Any]:
    return {
        "id": installation.id,
        "installation_id": installation.installation_id,
        "account_login": installation.account_login,
        "account_type": installation.account_type,
        "repository_selection": installation.repository_selection,
        "status": installation.status.value,
        "permissions": installation.permissions_json,
        "app_id": installation.app_id,
        "repository_count": repository_count,
        "github_user_id": installation.github_user_id,
        "ownership_verified": installation.ownership_verified_at is not None,
        "ownership_verified_at": installation.ownership_verified_at,
        "verification_method": installation.verification_method,
        "created_at": installation.created_at,
        "updated_at": installation.updated_at,
    }


async def _scoped_installation(
    session: AsyncSession, user: User, installation_pk: uuid.UUID
) -> GithubInstallation:
    installation = await session.scalar(
        select(GithubInstallation).where(GithubInstallation.id == installation_pk, _scope(user))
    )
    if installation is None:
        raise NotFoundError()
    return installation


async def list_repositories(
    session: AsyncSession, user: User, installation_pk: uuid.UUID
) -> list[dict[str, Any]]:
    installation = await _scoped_installation(session, user, installation_pk)
    rows = (
        await session.scalars(
            select(GithubRepository)
            .where(GithubRepository.installation_id == installation.id)
            .order_by(GithubRepository.full_name)
        )
    ).all()
    return [
        {
            "id": row.id,
            "github_repo_id": row.github_repo_id,
            "full_name": row.full_name,
            "owner": row.owner,
            "name": row.name,
            "private": row.private,
            "default_branch": row.default_branch,
            "is_active": row.is_active,
        }
        for row in rows
    ]


async def sync_repositories(
    session: AsyncSession,
    user: User,
    installation_pk: uuid.UUID,
    *,
    request_id: str | None = None,
    source_ip: str | None = None,
) -> dict[str, Any]:
    installation = await _scoped_installation(session, user, installation_pk)
    if installation.status != GithubInstallationStatus.ACTIVE:
        raise ConflictError("Only an active installation can be synced.")
    _, repositories = await _fetch_installation(installation.installation_id)
    counts = await _store_repositories(session, installation, repositories, reconcile=True)
    await append_security_event(
        session,
        event_type="GITHUB_REPOSITORIES_SYNCED",
        severity="MEDIUM",
        metadata_json={"installation_id": installation.installation_id, **counts},
        actor_user_id=user.id,
        request_id=request_id,
        source_ip=source_ip,
    )
    await session.commit()
    return {"installation_id": installation.installation_id, **counts}


async def set_installation_status(
    session: AsyncSession,
    user: User,
    installation_pk: uuid.UUID,
    status: GithubInstallationStatus,
    *,
    request_id: str | None = None,
    source_ip: str | None = None,
) -> GithubInstallation:
    """Suspend/resume/revoke an installation; purge its cached token immediately."""
    installation = await _scoped_installation(session, user, installation_pk)
    now = datetime.now(UTC)
    installation.status = status
    if status == GithubInstallationStatus.SUSPENDED:
        installation.suspended_at = now
        installation.revoked_at = None
    elif status == GithubInstallationStatus.REVOKED:
        installation.revoked_at = now
        installation.suspended_at = None
    else:
        installation.suspended_at = None
        installation.revoked_at = None
    if status != GithubInstallationStatus.ACTIVE:
        await clear_cached_token(_redis(), installation.installation_id)
        if status == GithubInstallationStatus.REVOKED:
            for row in (
                await session.scalars(
                    select(GithubRepository).where(
                        GithubRepository.installation_id == installation.id
                    )
                )
            ).all():
                row.is_active = False
    await append_security_event(
        session,
        event_type="GITHUB_INSTALLATION_STATUS_CHANGED",
        severity="HIGH",
        metadata_json={
            "installation_id": installation.installation_id,
            "status": status.value,
        },
        actor_user_id=user.id,
        request_id=request_id,
        source_ip=source_ip,
    )
    await session.commit()
    return installation
