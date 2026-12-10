"""TOTP multi-factor authentication services.

Secrets and recovery codes are never logged or returned after their one-time
provisioning response. Recovery codes are stored only as argon2 hashes and are
single-use. TOTP replay is blocked by persisting the last accepted timestep.
"""

from __future__ import annotations

import secrets
from typing import Any

import anyio
import structlog
from fastapi import Request
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.core.client_ip import client_ip
from app.core.errors import (
    ConflictError,
    InvalidCredentialsError,
    InvalidRequestError,
    MfaVerificationError,
    RateLimitError,
)
from app.core.security import hash_password, verify_password
from app.core.totp import generate_totp_secret, provisioning_uri, verify_totp
from app.models.user import User
from app.repositories.mfa import (
    claim_totp_timestep,
    count_unused_recovery_codes,
    delete_recovery_codes,
    mark_recovery_code_used,
    replace_recovery_codes,
    unused_recovery_codes,
)
from app.repositories.security_events import SecuritySeverity, append_security_event

log = structlog.get_logger(__name__)


def _looks_like_totp(code: str) -> bool:
    return len(code) == 6 and code.isdigit()


def _generate_recovery_codes(count: int) -> list[str]:
    return [secrets.token_hex(6) for _ in range(count)]


async def _audit(
    session: AsyncSession,
    user: User,
    request: Request,
    event_type: str,
    severity: SecuritySeverity,
    metadata: dict[str, Any] | None = None,
) -> None:
    await append_security_event(
        session,
        event_type=event_type,
        severity=severity,
        metadata_json=metadata or {},
        actor_user_id=user.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=client_ip(request),
    )


async def enroll(session: AsyncSession, user: User, request: Request) -> dict[str, str]:
    """Provision a fresh TOTP secret (not yet enabled) and its otpauth URI."""
    if user.mfa_enabled:
        raise ConflictError("MFA is already enabled for this account.")
    secret = generate_totp_secret()
    user.mfa_secret = secret
    user.mfa_last_timestep = None
    await _audit(session, user, request, "MFA_ENROLLMENT_STARTED", "MEDIUM")
    await session.flush()
    return {"secret": secret, "provisioning_uri": provisioning_uri(secret, user.email)}


async def enable(session: AsyncSession, user: User, request: Request, code: str) -> list[str]:
    """Confirm enrollment with a live TOTP code, then issue recovery codes once."""
    if user.mfa_enabled:
        raise ConflictError("MFA is already enabled for this account.")
    if not user.mfa_secret:
        raise InvalidRequestError("Start MFA enrollment before enabling it.")
    timestep = verify_totp(user.mfa_secret, code.strip())
    if timestep is None:
        await _audit(session, user, request, "MFA_ENABLE_FAILED", "MEDIUM")
        await session.commit()
        raise MfaVerificationError()
    user.mfa_enabled = True
    user.mfa_last_timestep = timestep
    codes = _generate_recovery_codes(get_settings().mfa_recovery_code_count)
    await replace_recovery_codes(
        session, user.id, [await anyio.to_thread.run_sync(hash_password, c) for c in codes]
    )
    await _audit(
        session, user, request, "MFA_ENABLED", "HIGH", {"recovery_codes_issued": len(codes)}
    )
    await session.commit()
    return codes


async def _consume_recovery_code(session: AsyncSession, user: User, code: str) -> bool:
    for recovery in await unused_recovery_codes(session, user.id):
        if await anyio.to_thread.run_sync(verify_password, code, recovery.code_hash):
            return await mark_recovery_code_used(session, recovery)
    return False


async def verify_login_code(
    session: AsyncSession, redis: Redis, user: User, request: Request, code: str
) -> str:
    """Validate a TOTP or recovery code during sign-in; returns the method used.

    Rate-limited per account and replay-protected. Raises MfaVerificationError on
    any failure without revealing which factor was wrong.
    """
    settings = get_settings()
    rate_key = f"rate:mfa:{user.id}"
    attempts = await redis.incr(rate_key)
    if attempts == 1:
        await redis.expire(rate_key, 60)
    if attempts > settings.mfa_verify_rate_limit_per_minute:
        if attempts == settings.mfa_verify_rate_limit_per_minute + 1:
            await _audit(session, user, request, "MFA_RATE_LIMITED", "HIGH")
            await session.commit()
        raise RateLimitError()

    code = code.strip()
    method: str | None = None
    if _looks_like_totp(code) and user.mfa_secret:
        timestep = verify_totp(user.mfa_secret, code)
        if timestep is not None and await claim_totp_timestep(session, user.id, timestep):
            method = "totp"
    elif not _looks_like_totp(code):
        if await _consume_recovery_code(session, user, code):
            method = "recovery_code"

    if method is None:
        await _audit(session, user, request, "MFA_LOGIN_FAILED", "MEDIUM")
        await session.commit()
        raise MfaVerificationError()

    await _audit(session, user, request, "MFA_LOGIN_SUCCEEDED", "MEDIUM", {"method": method})
    await session.flush()
    return method


async def disable(
    session: AsyncSession,
    redis: Redis,
    user: User,
    request: Request,
    password: str,
    code: str,
) -> None:
    """Disable MFA after re-authenticating with password plus a live TOTP code."""
    if not user.mfa_enabled:
        raise InvalidRequestError("MFA is not enabled for this account.")
    if not await anyio.to_thread.run_sync(verify_password, password, user.pw_hash):
        await _audit(session, user, request, "MFA_DISABLE_FAILED", "MEDIUM")
        await session.commit()
        raise InvalidCredentialsError()
    timestep = verify_totp(user.mfa_secret or "", code.strip())
    if timestep is None or (
        user.mfa_last_timestep is not None and timestep <= user.mfa_last_timestep
    ):
        await _audit(session, user, request, "MFA_DISABLE_FAILED", "MEDIUM")
        await session.commit()
        raise MfaVerificationError()
    user.mfa_enabled = False
    user.mfa_secret = None
    user.mfa_last_timestep = None
    await delete_recovery_codes(session, user.id)
    await redis.incr(f"auth-version:{user.id}")
    await _audit(session, user, request, "MFA_DISABLED", "HIGH")
    await session.commit()


async def regenerate_recovery_codes(
    session: AsyncSession, user: User, request: Request, password: str
) -> list[str]:
    if not user.mfa_enabled:
        raise InvalidRequestError("MFA is not enabled for this account.")
    if not await anyio.to_thread.run_sync(verify_password, password, user.pw_hash):
        await _audit(session, user, request, "MFA_RECOVERY_REGEN_FAILED", "MEDIUM")
        await session.commit()
        raise InvalidCredentialsError()
    codes = _generate_recovery_codes(get_settings().mfa_recovery_code_count)
    await replace_recovery_codes(
        session, user.id, [await anyio.to_thread.run_sync(hash_password, c) for c in codes]
    )
    await _audit(
        session, user, request, "MFA_RECOVERY_CODES_REGENERATED", "HIGH", {"count": len(codes)}
    )
    await session.commit()
    return codes


async def status(session: AsyncSession, user: User) -> dict[str, Any]:
    return {
        "mfa_enabled": user.mfa_enabled,
        "recovery_codes_remaining": await count_unused_recovery_codes(session, user.id)
        if user.mfa_enabled
        else 0,
    }
