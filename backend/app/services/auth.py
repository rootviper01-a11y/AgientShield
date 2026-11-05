"""Authentication and Redis-backed server-side session services."""

from __future__ import annotations

import hashlib
import json
import secrets
import time
import uuid
from datetime import UTC, datetime

import anyio
import structlog
from fastapi import Request, Response
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.core.errors import (
    AuthenticationError,
    CSRFValidationError,
    InvalidCredentialsError,
    InvalidRequestError,
    RateLimitError,
    SessionExpiredError,
)
from app.core.security import (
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
    ip = request.client.host if request.client else "unknown"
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
    password_matches = (
        await anyio.to_thread.run_sync(verify_password, password, user.pw_hash) if user else False
    )
    if user is None or not user.is_active or not password_matches:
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

    user.last_login = datetime.now(UTC)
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
                "expires_at": int(time.time()) + ttl,
            }
        ),
        ex=ttl,
    )
    try:
        await append_security_event(
            session,
            event_type="AUTH_LOGIN_SUCCEEDED",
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
    log.info("auth.login_succeeded", user_id=str(user.id))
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
    if now >= expires_at:
        await append_security_event(
            session,
            event_type="AUTH_SESSION_EXPIRED",
            severity="LOW",
            metadata_json={},
            actor_user_id=user.id,
            request_id=getattr(request.state, "request_id", None),
            source_ip=request.client.host if request.client else None,
        )
        await session.commit()
        await redis.delete(key)
        clear_session_cookie(response)
        raise SessionExpiredError()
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
                source_ip=request.client.host if request.client else None,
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
            source_ip=request.client.host if request.client else None,
        )
        await session.commit()
        clear_session_cookie(response)
        raise AuthenticationError()
    data["expires_at"] = now + ttl_limit
    await redis.set(key, json.dumps(data), ex=ttl_limit)
    response.set_cookie(
        SESSION_COOKIE,
        token,
        httponly=True,
        secure=settings.is_production,
        samesite="strict",
        max_age=ttl_limit,
        path="/",
    )
    return user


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
        source_ip=request.client.host if request.client else None,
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
    data["expires_at"] = int(time.time()) + ttl
    await redis.set(key, json.dumps(data), ex=ttl)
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
    new_token = generate_session_token()
    csrf = secrets.token_urlsafe(32)
    old_data["csrf_hash"] = csrf_digest(csrf)
    ttl = (
        get_settings().admin_session_ttl_seconds
        if "super_admin" in {role.role.name for role in user.user_roles}
        else get_settings().session_ttl_seconds
    )
    old_data["expires_at"] = int(time.time()) + ttl
    await redis.set(f"session:{hash_session_token(new_token)}", json.dumps(old_data), ex=ttl)
    await redis.delete(old_key)
    await append_security_event(
        session,
        event_type="AUTH_SESSION_REFRESHED",
        severity="LOW",
        metadata_json={},
        actor_user_id=user.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=request.client.host if request.client else None,
    )
    await session.commit()
    response.set_cookie(
        SESSION_COOKIE,
        new_token,
        httponly=True,
        secure=get_settings().is_production,
        samesite="strict",
        max_age=ttl,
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
            source_ip=request.client.host if request.client else None,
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
        source_ip=request.client.host if request.client else None,
    )
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        await redis.delete(f"session:{hash_session_token(token)}")
    clear_session_cookie(response)
