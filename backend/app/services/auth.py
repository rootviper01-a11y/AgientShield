"""Authentication and Redis-backed server-side session services."""

from __future__ import annotations

import hashlib
import json
import secrets
import time
import uuid
from datetime import UTC, datetime
from typing import Any

import anyio
import structlog
from fastapi import Request, Response
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.core.client_ip import client_ip
from app.core.errors import (
    AuthenticationError,
    CSRFValidationError,
    InvalidCredentialsError,
    InvalidRequestError,
    MfaRequiredError,
    RateLimitError,
    SessionExpiredError,
)
from app.core.security import (
    dummy_password_hash,
    generate_session_token,
    hash_password,
    hash_session_token,
    verify_password,
)
from app.models.user import User
from app.repositories.security_events import append_security_event
from app.repositories.users import get_user_by_email, get_user_by_id

log = structlog.get_logger(__name__)
SESSION_COOKIE = "agentshield_session"
CSRF_HEADER = "X-CSRF-Token"


def csrf_digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _lockout_key(user_id: uuid.UUID) -> str:
    return f"authfail:{user_id}"


async def _account_is_locked(redis: Redis, user_id: uuid.UUID) -> bool:
    settings = get_settings()
    failures = await redis.get(_lockout_key(user_id))
    return failures is not None and int(failures) >= settings.account_lockout_max_failures


async def _record_failed_login(
    redis: Redis,
    session: AsyncSession,
    user_id: uuid.UUID,
    request: Request,
    ip: str,
) -> None:
    """Count a failed attempt; lock the account when the threshold is reached.

    The counter's TTL is set on the first failure, so the lockout window is
    bounded and a legitimate user is never locked out permanently. Redis INCR is
    atomic, so concurrent failed attempts cannot race past the threshold.
    """
    settings = get_settings()
    key = _lockout_key(user_id)
    count = await redis.incr(key)
    if count == 1:
        await redis.expire(key, settings.account_lockout_seconds)
    if count == settings.account_lockout_max_failures:
        await append_security_event(
            session,
            event_type="AUTH_ACCOUNT_LOCKED",
            severity="HIGH",
            metadata_json={"lockout_seconds": settings.account_lockout_seconds},
            actor_user_id=user_id,
            request_id=getattr(request.state, "request_id", None),
            source_ip=ip,
        )
        log.warning("auth.account_locked", user_id=str(user_id))


def _absolute_deadline(data: dict[str, Any], now: int) -> int:
    """Hard expiry for a session regardless of activity.

    Sessions issued before absolute lifetimes existed carry no ``issued_at``;
    they are granted one full window starting now rather than being killed
    mid-request, and the field is persisted on the next write.
    """
    try:
        issued_at = int(data["issued_at"])
    except (KeyError, TypeError, ValueError):
        issued_at = now
    data["issued_at"] = issued_at
    return issued_at + get_settings().session_absolute_ttl_seconds


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(
        SESSION_COOKIE,
        path="/",
        httponly=True,
        secure=get_settings().is_production,
        samesite="strict",
    )


def serialize_user(user: User) -> dict[str, object]:
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "is_active": user.is_active,
        "roles": sorted({assignment.role.name for assignment in user.user_roles}),
        "mfa_enabled": user.mfa_enabled,
    }


async def login(
    session: AsyncSession,
    redis: Redis,
    request: Request,
    response: Response,
    email: str,
    password: str,
) -> tuple[User, str]:
    settings = get_settings()
    ip = client_ip(request) or "unknown"
    rate_key = f"rate:login:{ip}"
    attempts = await redis.incr(rate_key)
    if attempts == 1:
        await redis.expire(rate_key, 60)
    if attempts > settings.rate_limit_login_per_minute:
        if attempts == settings.rate_limit_login_per_minute + 1:
            await append_security_event(
                session,
                event_type="AUTH_LOGIN_RATE_LIMITED",
                severity="HIGH",
                metadata_json={"reason": "login_rate_limit_exceeded"},
                request_id=getattr(request.state, "request_id", None),
                source_ip=ip,
            )
            await session.commit()
        raise RateLimitError()

    user = await get_user_by_email(session, email.lower())

    # Always perform exactly one argon2 verification, even when the account does
    # not exist, so response time cannot be used to enumerate valid emails. A
    # cached dummy hash stands in for the missing account's hash.
    password_matches = await anyio.to_thread.run_sync(
        verify_password, password, user.pw_hash if user is not None else dummy_password_hash()
    )

    # A failed sign-in (unknown account, inactive account, or wrong password)
    # always counts toward lockout, even when the account is already locked, so
    # the counter reflects every attempt and atomic Redis INCR crosses the
    # threshold exactly once under concurrency. The lock check below gates only a
    # correct password; it must never short-circuit the failure counting.
    if user is None or not user.is_active or not password_matches:
        if user is not None and user.is_active:
            await _record_failed_login(redis, session, user.id, request, ip)
        await append_security_event(
            session,
            event_type="AUTH_LOGIN_FAILED",
            severity="MEDIUM",
            metadata_json={"reason": "invalid_credentials"},
            request_id=getattr(request.state, "request_id", None),
            source_ip=ip,
        )
        await session.commit()
        log.warning("auth.login_failed", source_ip=ip)
        raise InvalidCredentialsError()

    # Account lockout: a known account that has exceeded its failed-attempt
    # threshold is refused even with the correct password. The response is the
    # same generic invalid-credentials error as a wrong password, so an attacker
    # cannot distinguish "locked" from "wrong password" or enumerate accounts.
    if await _account_is_locked(redis, user.id):
        await append_security_event(
            session,
            event_type="AUTH_LOGIN_FAILED",
            severity="MEDIUM",
            metadata_json={"reason": "account_locked"},
            actor_user_id=user.id,
            request_id=getattr(request.state, "request_id", None),
            source_ip=ip,
        )
        await session.commit()
        log.warning("auth.login_locked", user_id=str(user.id))
        raise InvalidCredentialsError()

    # Successful authentication clears any accumulated failure count.
    await redis.delete(_lockout_key(user.id))
    user.last_login = datetime.now(UTC)
    mfa_pending = user.mfa_enabled
    if mfa_pending:
        ttl = settings.mfa_pending_ttl_seconds
    else:
        ttl = (
            settings.admin_session_ttl_seconds
            if "super_admin" in {r.role.name for r in user.user_roles}
            else settings.session_ttl_seconds
        )
    token = generate_session_token()
    csrf = secrets.token_urlsafe(32)
    auth_version = await redis.get(f"auth-version:{user.id}") or "0"
    session_key = f"session:{hash_session_token(token)}"
    prior_token = request.cookies.get(SESSION_COOKIE)
    if prior_token:
        await redis.delete(f"session:{hash_session_token(prior_token)}")
    await redis.set(
        session_key,
        json.dumps(
            {
                "user_id": str(user.id),
                "csrf_hash": csrf_digest(csrf),
                "auth_version": auth_version,
                "issued_at": int(time.time()),
                "expires_at": int(time.time()) + ttl,
                "mfa_pending": mfa_pending,
            }
        ),
        ex=ttl,
    )
    try:
        await append_security_event(
            session,
            event_type="AUTH_MFA_REQUIRED" if mfa_pending else "AUTH_LOGIN_SUCCEEDED",
            severity="LOW",
            metadata_json={},
            actor_user_id=user.id,
            request_id=getattr(request.state, "request_id", None),
            source_ip=ip,
        )
        await session.commit()
    except Exception:
        await redis.delete(session_key)
        await session.rollback()
        raise
    response.set_cookie(
        SESSION_COOKIE,
        token,
        httponly=True,
        secure=settings.is_production,
        samesite="strict",
        max_age=ttl,
        path="/",
    )
    log.info("auth.login_succeeded", user_id=str(user.id), mfa_pending=mfa_pending)
    return user, csrf


async def current_user(
    session: AsyncSession, redis: Redis, request: Request, response: Response
) -> User:
    settings = get_settings()
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise AuthenticationError()
    key = f"session:{hash_session_token(token)}"
    stored = await redis.get(key)
    if stored is None:
        clear_session_cookie(response)
        raise AuthenticationError()
    try:
        data = json.loads(stored)
        user = await get_user_by_id(session, uuid.UUID(data["user_id"]))
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        await redis.delete(key)
        clear_session_cookie(response)
        raise AuthenticationError() from None
    if user is None or not user.is_active:
        await redis.delete(key)
        clear_session_cookie(response)
        raise AuthenticationError()
    ttl_limit = (
        settings.admin_session_ttl_seconds
        if "super_admin" in {role.role.name for role in user.user_roles}
        else settings.session_ttl_seconds
    )
    try:
        expires_at = int(data["expires_at"])
    except (KeyError, TypeError, ValueError):
        await redis.delete(key)
        clear_session_cookie(response)
        raise AuthenticationError() from None
    now = int(time.time())
    absolute_deadline = _absolute_deadline(data, now)
    if now >= absolute_deadline:
        await append_security_event(
            session,
            event_type="AUTH_SESSION_ABSOLUTE_EXPIRED",
            severity="LOW",
            metadata_json={"session_age_seconds": now - int(data["issued_at"])},
            actor_user_id=user.id,
            request_id=getattr(request.state, "request_id", None),
            source_ip=client_ip(request),
        )
        await session.commit()
        await redis.delete(key)
        clear_session_cookie(response)
        raise SessionExpiredError()
    if now >= expires_at:
        await append_security_event(
            session,
            event_type="AUTH_SESSION_EXPIRED",
            severity="LOW",
            metadata_json={},
            actor_user_id=user.id,
            request_id=getattr(request.state, "request_id", None),
            source_ip=client_ip(request),
        )
        await session.commit()
        await redis.delete(key)
        clear_session_cookie(response)
        raise SessionExpiredError()
    if data.get("mfa_pending"):
        # Half-authenticated: the password was accepted but the second factor is
        # still outstanding. Keep the session (the verify route needs it) but
        # refuse every authenticated API until MFA completes.
        raise MfaRequiredError()
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        csrf = request.headers.get(CSRF_HEADER, "")
        if not csrf or not secrets.compare_digest(csrf_digest(csrf), data.get("csrf_hash", "")):
            await append_security_event(
                session,
                event_type="AUTH_CSRF_REJECTED",
                severity="MEDIUM",
                metadata_json={"method": request.method},
                actor_user_id=user.id,
                request_id=getattr(request.state, "request_id", None),
                source_ip=client_ip(request),
            )
            await session.commit()
            raise CSRFValidationError()
    if data.get("auth_version", "0") != (await redis.get(f"auth-version:{user.id}") or "0"):
        await redis.delete(key)
        await append_security_event(
            session,
            event_type="AUTH_SESSION_REVOKED",
            severity="LOW",
            metadata_json={"reason": "credential_version_changed"},
            actor_user_id=user.id,
            request_id=getattr(request.state, "request_id", None),
            source_ip=client_ip(request),
        )
        await session.commit()
        clear_session_cookie(response)
        raise AuthenticationError()
    renewed_expires = min(now + ttl_limit, absolute_deadline)
    remaining = max(1, renewed_expires - now)
    data["expires_at"] = renewed_expires
    await redis.set(key, json.dumps(data), ex=remaining)
    response.set_cookie(
        SESSION_COOKIE,
        token,
        httponly=True,
        secure=settings.is_production,
        samesite="strict",
        max_age=remaining,
        path="/",
    )
    return user


async def resolve_pending_mfa_session(
    session: AsyncSession, redis: Redis, request: Request, response: Response
) -> tuple[User, dict[str, Any], str, str]:
    """Resolve the half-authenticated session for the MFA verify route.

    Returns ``(user, payload, redis_key, token)``. Unlike ``current_user`` this
    accepts ``mfa_pending`` sessions, but still enforces expiry, revocation and
    CSRF so a pending session is never a bypass.
    """
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise AuthenticationError()
    key = f"session:{hash_session_token(token)}"
    stored = await redis.get(key)
    if stored is None:
        clear_session_cookie(response)
        raise AuthenticationError()
    try:
        data = json.loads(stored)
        user = await get_user_by_id(session, uuid.UUID(data["user_id"]))
        expires_at = int(data["expires_at"])
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        await redis.delete(key)
        clear_session_cookie(response)
        raise AuthenticationError() from None
    if user is None or not user.is_active or not user.mfa_enabled:
        await redis.delete(key)
        clear_session_cookie(response)
        raise AuthenticationError()
    if not data.get("mfa_pending"):
        raise AuthenticationError()
    now = int(time.time())
    if now >= expires_at or now >= _absolute_deadline(data, now):
        await redis.delete(key)
        clear_session_cookie(response)
        raise SessionExpiredError()
    if data.get("auth_version", "0") != (await redis.get(f"auth-version:{user.id}") or "0"):
        await redis.delete(key)
        clear_session_cookie(response)
        raise AuthenticationError()
    csrf = request.headers.get(CSRF_HEADER, "")
    if not csrf or not secrets.compare_digest(csrf_digest(csrf), data.get("csrf_hash", "")):
        raise CSRFValidationError()
    return user, data, key, token


async def complete_mfa_login(
    session: AsyncSession,
    redis: Redis,
    request: Request,
    response: Response,
    user: User,
    data: dict[str, Any],
    key: str,
    token: str,
) -> str:
    """Promote a verified pending session to a full one; returns a fresh CSRF token.

    ``issued_at`` is preserved so the absolute lifetime still runs from the
    original password sign-in, not from the MFA completion.
    """
    settings = get_settings()
    now = int(time.time())
    ttl = (
        settings.admin_session_ttl_seconds
        if "super_admin" in {role.role.name for role in user.user_roles}
        else settings.session_ttl_seconds
    )
    csrf = secrets.token_urlsafe(32)
    data["csrf_hash"] = csrf_digest(csrf)
    data.pop("mfa_pending", None)
    renewed_expires = min(now + ttl, _absolute_deadline(data, now))
    remaining = max(1, renewed_expires - now)
    data["expires_at"] = renewed_expires
    await redis.set(key, json.dumps(data), ex=remaining)
    user.last_login = datetime.now(UTC)
    await append_security_event(
        session,
        event_type="AUTH_LOGIN_SUCCEEDED",
        severity="LOW",
        metadata_json={"mfa": True},
        actor_user_id=user.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=client_ip(request),
    )
    await session.commit()
    response.set_cookie(
        SESSION_COOKIE,
        token,
        httponly=True,
        secure=settings.is_production,
        samesite="strict",
        max_age=remaining,
        path="/",
    )
    return csrf


async def logout(
    session: AsyncSession, redis: Redis, request: Request, response: Response, user: User
) -> None:
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        await redis.delete(f"session:{hash_session_token(token)}")
    await append_security_event(
        session,
        event_type="AUTH_LOGOUT",
        severity="LOW",
        metadata_json={},
        actor_user_id=user.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=client_ip(request),
    )
    await session.commit()
    clear_session_cookie(response)


async def issue_csrf_token(redis: Redis, request: Request, user: User) -> str:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise AuthenticationError()
    key = f"session:{hash_session_token(token)}"
    stored = await redis.get(key)
    if stored is None:
        raise AuthenticationError()
    data = json.loads(stored)
    csrf = secrets.token_urlsafe(32)
    data["csrf_hash"] = csrf_digest(csrf)
    ttl = (
        get_settings().admin_session_ttl_seconds
        if "super_admin" in {role.role.name for role in user.user_roles}
        else get_settings().session_ttl_seconds
    )
    now = int(time.time())
    data["expires_at"] = min(now + ttl, _absolute_deadline(data, now))
    await redis.set(key, json.dumps(data), ex=max(1, data["expires_at"] - now))
    return csrf


async def refresh_session(
    session: AsyncSession, redis: Redis, request: Request, response: Response, user: User
) -> str:
    old_token = request.cookies.get(SESSION_COOKIE)
    if not old_token:
        raise AuthenticationError()
    old_key = f"session:{hash_session_token(old_token)}"
    stored = await redis.get(old_key)
    if stored is None:
        raise AuthenticationError()
    old_data = json.loads(stored)
    now = int(time.time())
    absolute_deadline = _absolute_deadline(old_data, now)
    if now >= absolute_deadline:
        await redis.delete(old_key)
        clear_session_cookie(response)
        raise SessionExpiredError()
    new_token = generate_session_token()
    csrf = secrets.token_urlsafe(32)
    old_data["csrf_hash"] = csrf_digest(csrf)
    ttl = (
        get_settings().admin_session_ttl_seconds
        if "super_admin" in {role.role.name for role in user.user_roles}
        else get_settings().session_ttl_seconds
    )
    renewed_expires = min(now + ttl, absolute_deadline)
    remaining = max(1, renewed_expires - now)
    old_data["expires_at"] = renewed_expires
    await redis.set(f"session:{hash_session_token(new_token)}", json.dumps(old_data), ex=remaining)
    await redis.delete(old_key)
    await append_security_event(
        session,
        event_type="AUTH_SESSION_REFRESHED",
        severity="LOW",
        metadata_json={},
        actor_user_id=user.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=client_ip(request),
    )
    await session.commit()
    response.set_cookie(
        SESSION_COOKIE,
        new_token,
        httponly=True,
        secure=get_settings().is_production,
        samesite="strict",
        max_age=remaining,
        path="/",
    )
    return csrf


async def change_password(
    session: AsyncSession,
    redis: Redis,
    request: Request,
    response: Response,
    user: User,
    current_password_value: str,
    new_password_value: str,
) -> None:
    if not await anyio.to_thread.run_sync(verify_password, current_password_value, user.pw_hash):
        await append_security_event(
            session,
            event_type="AUTH_PASSWORD_CHANGE_FAILED",
            severity="MEDIUM",
            metadata_json={"reason": "invalid_current_password"},
            actor_user_id=user.id,
            request_id=getattr(request.state, "request_id", None),
            source_ip=client_ip(request),
        )
        await session.commit()
        raise InvalidCredentialsError()
    if current_password_value == new_password_value:
        raise InvalidRequestError("New password must differ from the current password.")
    user.pw_hash = await anyio.to_thread.run_sync(hash_password, new_password_value)
    await redis.incr(f"auth-version:{user.id}")
    await append_security_event(
        session,
        event_type="USER_PASSWORD_CHANGED",
        severity="HIGH",
        metadata_json={},
        actor_user_id=user.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=client_ip(request),
    )
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        await redis.delete(f"session:{hash_session_token(token)}")
    clear_session_cookie(response)
