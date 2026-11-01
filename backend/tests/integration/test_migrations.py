"""Integration checks for the schema on the disposable migrated test database."""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession


async def test_latest_migration_is_applied(db_session: AsyncSession) -> None:
    result = await db_session.execute(text("SELECT version_num FROM alembic_version"))
    assert result.scalar_one() == "0003_agent_key_fingerprint"


async def test_required_security_tables_exist(db_session: AsyncSession) -> None:
    for table in (
        "role_permissions",
        "policy_versions",
        "tool_executions",
        "security_events",
    ):
        result = await db_session.execute(
            text("SELECT to_regclass(:table_name)"),
            {"table_name": f"public.{table}"},
        )
        assert result.scalar_one() is not None


async def test_audit_tables_have_append_only_triggers(db_session: AsyncSession) -> None:
    result = await db_session.execute(
        text(
            "SELECT count(*) FROM pg_trigger "
            "WHERE tgname IN ('tool_call_events_append_only', 'security_events_append_only', "
            "'policy_versions_append_only') "
            "AND NOT tgisinternal"
        )
    )
    assert result.scalar_one() == 3


async def test_critical_foreign_keys_exist(db_session: AsyncSession) -> None:
    result = await db_session.execute(
        text(
            "SELECT count(*) FROM pg_constraint "
            "WHERE conname IN ('fk_user_roles_user_id_users', "
            "'fk_user_roles_role_id_roles', 'fk_tool_executions_authorized_call')"
        )
    )
    assert result.scalar_one() == 3
