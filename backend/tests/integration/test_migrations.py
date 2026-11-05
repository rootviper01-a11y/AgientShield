"""Integration checks for the schema on the disposable migrated test database."""

from __future__ import annotations

from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession


def _head_revisions() -> set[str]:
    """Return the revision(s) that ``alembic upgrade head`` would apply."""
    backend_root = Path(__file__).resolve().parents[2]
    config = Config(str(backend_root / "alembic.ini"))
    config.set_main_option("script_location", str(backend_root / "migrations"))
    return set(ScriptDirectory.from_config(config).get_heads())


async def test_latest_migration_is_applied(db_session: AsyncSession) -> None:
    result = await db_session.execute(text("SELECT version_num FROM alembic_version"))
    assert result.scalar_one() in _head_revisions()


async def test_required_security_tables_exist(db_session: AsyncSession) -> None:
    for table in (
        "role_permissions",
        "policy_versions",
        "tool_executions",
        "security_events",
        "agents",
        "tools",
        "organizations",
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
            "'fk_user_roles_role_id_roles', 'fk_tool_executions_authorized_call', "
            "'fk_users_organization_id', 'fk_agents_organization_id', 'fk_tools_organization_id', "
            "'fk_policies_organization_id', 'fk_approval_requests_agent_id', "
            "'fk_approval_requests_tool_id', 'fk_approval_requests_policy_version_id')"
        )
    )
    assert result.scalar_one() == 10
