"""Persistence for one-time MFA recovery codes (hashes only)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import delete, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import MfaRecoveryCode, User


async def replace_recovery_codes(
    session: AsyncSession, user_id: uuid.UUID, code_hashes: list[str]
) -> None:
    await session.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user_id))
    for code_hash in code_hashes:
        session.add(MfaRecoveryCode(user_id=user_id, code_hash=code_hash))
    await session.flush()


async def unused_recovery_codes(session: AsyncSession, user_id: uuid.UUID) -> list[MfaRecoveryCode]:
    result = await session.execute(
        select(MfaRecoveryCode).where(
            MfaRecoveryCode.user_id == user_id, MfaRecoveryCode.used_at.is_(None)
        )
    )
    return list(result.scalars())


async def count_unused_recovery_codes(session: AsyncSession, user_id: uuid.UUID) -> int:
    return len(await unused_recovery_codes(session, user_id))


async def mark_recovery_code_used(session: AsyncSession, code: MfaRecoveryCode) -> bool:
    """Atomically claim a recovery code; return False if another request spent it.

    The conditional UPDATE takes a row lock so two concurrent sign-ins cannot
    both consume the same single-use code under READ COMMITTED.
    """
    result = await session.execute(
        update(MfaRecoveryCode)
        .where(MfaRecoveryCode.id == code.id, MfaRecoveryCode.used_at.is_(None))
        .values(used_at=datetime.now(UTC))
    )
    return result.rowcount == 1


async def claim_totp_timestep(session: AsyncSession, user_id: uuid.UUID, timestep: int) -> bool:
    """Atomically advance the last accepted TOTP timestep; False on replay/race.

    Only succeeds when the stored timestep is older, so a code cannot be reused
    even when two verifications run concurrently.
    """
    result = await session.execute(
        update(User)
        .where(
            User.id == user_id,
            or_(User.mfa_last_timestep.is_(None), User.mfa_last_timestep < timestep),
        )
        .values(mfa_last_timestep=timestep)
    )
    return result.rowcount == 1


async def delete_recovery_codes(session: AsyncSession, user_id: uuid.UUID) -> None:
    await session.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user_id))
    await session.flush()
