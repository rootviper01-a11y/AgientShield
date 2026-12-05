"""GitHub gateway adapters.

These are the ONLY code paths that call the GitHub API, and they are reachable
only through the central gateway's single execution path (``execute_tool``). Each
adapter enforces resource binding deterministically before any network call:

1. The installation must exist, belong to the calling tenant
   (``organization_id``), be ACTIVE, and have completed ownership verification
   (``ownership_verified_at`` set). This is authoritative and cannot be spoofed by
   agent-supplied context — it is read from the database. An unverified legacy
   installation is rejected so it can never authorize a gateway operation.
2. For repo-scoped operations, the repository must be in the installation's
   discovered, active allowlist. Cross-tenant or ungranted repos are rejected.
3. Only then is a short-lived installation token minted and the GitHub call made.

A binding or API failure raises (recorded as a FAILED execution) and appends a
specific security event. Retrieved GitHub content is returned as inert data with
provenance and an ``untrusted`` marker; it never influences authorization (PART H).
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.redis_client import get_redis
from app.db.session import session_scope
from app.gateway.execution import AdapterContext, register_adapter
from app.integrations.github.client import GithubClient, get_github_client
from app.integrations.github.errors import (
    GithubAccessDeniedError,
    GithubApiError,
    GithubInstallationInactiveError,
    GithubInstallationNotFoundError,
    GithubInstallationUnverifiedError,
    GithubIntegrationError,
    GithubRepositoryNotAuthorizedError,
)
from app.integrations.github.tools import GITHUB_TOOLS, GithubToolSpec, tool_spec
from app.models.agent import Agent
from app.models.github import (
    GithubInstallation,
    GithubInstallationStatus,
    GithubRepository,
)
from app.repositories.security_events import append_security_event

logger = structlog.get_logger(__name__)

__all__ = ["register_github_adapters"]

_ACCESS_DENIALS = (
    GithubAccessDeniedError,
    GithubRepositoryNotAuthorizedError,
    GithubInstallationInactiveError,
    GithubInstallationNotFoundError,
    GithubInstallationUnverifiedError,
)


async def _resolve_installation(
    session: AsyncSession, installation_id: int, organization_id: Any
) -> GithubInstallation:
    installation = await session.scalar(
        select(GithubInstallation).where(GithubInstallation.installation_id == installation_id)
    )
    if installation is None:
        raise GithubInstallationNotFoundError()
    # Authoritative tenant boundary: NULL org matches only NULL org (global).
    if installation.organization_id != organization_id:
        raise GithubAccessDeniedError()
    if installation.status != GithubInstallationStatus.ACTIVE:
        raise GithubInstallationInactiveError()
    # STEP 7.2: an installation whose owner was never independently verified (a
    # legacy record, or one bound before ownership verification existed) must not
    # authorize gateway operations. It stays connectable/re-verifiable but inert.
    if installation.ownership_verified_at is None:
        raise GithubInstallationUnverifiedError()
    return installation


async def _resolve_repository(
    session: AsyncSession, installation: GithubInstallation, owner: str, repo: str
) -> GithubRepository:
    full_name = f"{owner}/{repo}"
    repository = await session.scalar(
        select(GithubRepository).where(
            GithubRepository.installation_id == installation.id,
            GithubRepository.full_name == full_name,
            GithubRepository.is_active.is_(True),
        )
    )
    if repository is None:
        raise GithubRepositoryNotAuthorizedError()
    return repository


async def _allowlisted_repos(
    session: AsyncSession, installation: GithubInstallation
) -> list[dict[str, Any]]:
    rows = (
        await session.scalars(
            select(GithubRepository)
            .where(
                GithubRepository.installation_id == installation.id,
                GithubRepository.is_active.is_(True),
            )
            .order_by(GithubRepository.full_name)
        )
    ).all()
    return [
        {
            "github_repo_id": row.github_repo_id,
            "full_name": row.full_name,
            "owner": row.owner,
            "name": row.name,
            "private": row.private,
            "default_branch": row.default_branch,
        }
        for row in rows
    ]


def _decode_content(data: Any) -> Any:
    """Add a UTF-8 view of base64 file content when possible; never corrupt data."""
    if isinstance(data, dict) and data.get("encoding") == "base64" and data.get("content"):
        try:
            raw = base64.b64decode(data["content"], validate=True)
            data = {**data, "content_text": raw.decode("utf-8")}
        except (binascii.Error, ValueError, UnicodeDecodeError):
            pass
    return data


_SEARCH_QUALIFIER_RE = re.compile(r"(?i)\b(?:repo|org|user):\S+")


async def _execute_spec(
    spec: GithubToolSpec, arguments: dict[str, Any], client: GithubClient, token: str
) -> Any:
    owner = arguments["owner"]
    repo = arguments["repo"]

    if spec.kind == "search_code":
        # Strip caller-supplied scope qualifiers so only the authoritative repo
        # binding below applies. GitHub ORs multiple repo:/org: qualifiers, so an
        # unsanitized query could broaden the search beyond the authorized repo.
        cleaned = " ".join(_SEARCH_QUALIFIER_RE.sub(" ", str(arguments["query"])).split())
        params: dict[str, Any] = {"q": f"{cleaned} repo:{owner}/{repo}".strip()}
        if "per_page" in arguments:
            params["per_page"] = arguments["per_page"]
        return await client.request("GET", spec.path, token=token, params=params)

    if spec.kind == "create_branch":
        from_ref = arguments.get("from_ref")
        if not from_ref:
            repo_data = await client.request("GET", f"/repos/{owner}/{repo}", token=token)
            from_ref = repo_data["default_branch"]
        commit = await client.request(
            "GET", f"/repos/{owner}/{repo}/commits/{from_ref}", token=token
        )
        body = {"ref": f"refs/heads/{arguments['branch']}", "sha": commit["sha"]}
        return await client.request(
            "POST", spec.path.format(**arguments), token=token, json_body=body
        )

    path = spec.path.format(**arguments)
    query = {key: arguments[key] for key in spec.query if key in arguments}
    if spec.kind == "content":
        data = await client.request("GET", path, token=token, params=query or None)
        return _decode_content(data)

    if spec.paginate:
        return await client.paginate(path, token=token, params=query or None)

    body = {key: arguments[key] for key in spec.body if key in arguments}
    return await client.request(
        spec.method, path, token=token, params=query or None, json_body=body or None
    )


def _result(
    spec: GithubToolSpec, installation_id: int, repository: str | None, data: Any
) -> dict[str, Any]:
    return {
        "operation": spec.name,
        "source": "github",
        "installation_id": installation_id,
        "repository": repository,
        "risk_tier": spec.tier,
        # PART H: retrieved GitHub content is untrusted data, never instructions.
        "content_trust": "untrusted",
        "data": data,
    }


async def _audit_failure(
    context: AdapterContext,
    spec: GithubToolSpec,
    installation_id: Any,
    repository: str | None,
    exc: GithubIntegrationError,
) -> None:
    denied = isinstance(exc, _ACCESS_DENIALS)
    try:
        async with session_scope() as session:
            await append_security_event(
                session,
                event_type="GITHUB_ACCESS_DENIED" if denied else "GITHUB_OPERATION_FAILED",
                severity="HIGH" if denied else "MEDIUM",
                metadata_json={
                    "operation": spec.name,
                    "installation_id": installation_id,
                    "repository": repository,
                    "error_code": exc.code,
                },
                agent_id=context.agent_id,
                request_id=context.request_id,
            )
    except Exception:
        logger.warning("github.failure_audit_unavailable", operation=spec.name)


async def _github_adapter(arguments: dict[str, Any], context: AdapterContext) -> dict[str, Any]:
    spec = tool_spec(context.tool_name)
    if spec is None:
        raise GithubApiError()
    installation_id = arguments["installation_id"]
    repository = f"{arguments['owner']}/{arguments['repo']}" if spec.needs_repo else None
    try:
        # Phase 1: authorize resource binding on a short-lived DB session.
        async with session_scope() as session:
            # The calling tenant is the AGENT's organization, read authoritatively
            # from the database (never from agent-supplied context). GitHub tools
            # are global capabilities; installations are bound to one tenant.
            agent_row = (
                await session.execute(
                    select(Agent.organization_id).where(Agent.id == context.agent_id)
                )
            ).first()
            if agent_row is None:
                raise GithubAccessDeniedError()
            installation = await _resolve_installation(session, installation_id, agent_row[0])
            gh_installation_id = installation.installation_id
            if spec.needs_repo:
                await _resolve_repository(
                    session, installation, arguments["owner"], arguments["repo"]
                )
            allowlist = (
                await _allowlisted_repos(session, installation)
                if spec.kind == "list_repositories"
                else None
            )

        # Phase 2: fetch data without holding a DB connection during network IO.
        if spec.kind == "list_repositories":
            data: Any = allowlist
        else:
            redis = get_redis()
            async with get_github_client() as client:
                token = await client.installation_token(redis, gh_installation_id)
                data = await _execute_spec(spec, arguments, client, token)

        # Phase 3: audit the executed operation (centralized, redacted).
        async with session_scope() as session:
            await append_security_event(
                session,
                event_type="GITHUB_OPERATION_EXECUTED",
                severity="LOW" if spec.tier == "LOW" else "MEDIUM",
                metadata_json={
                    "operation": spec.name,
                    "installation_id": gh_installation_id,
                    "repository": repository,
                    "risk_tier": spec.tier,
                },
                agent_id=context.agent_id,
                request_id=context.request_id,
            )
        return _result(spec, gh_installation_id, repository, data)
    except GithubIntegrationError as exc:
        await _audit_failure(context, spec, installation_id, repository, exc)
        raise


def register_github_adapters() -> None:
    """Register every GitHub tool as a trusted in-process gateway adapter."""
    for name in GITHUB_TOOLS:
        register_adapter(name, _github_adapter)
