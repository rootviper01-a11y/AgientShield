"""Operations-console listings, audit export filters, and the tool registry.

The console endpoints are read-only projections of the audit stream, so each one
has to be exercised with every filter branch and with a second tenant, because a
filter that silently ignores ``organization_id`` would leak another tenant's
history. Registry endpoints are the write side of the same surface.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient

from app.core.security import hash_password
from app.models.organization import Organization
from app.models.user import Role, RolePermission, User, UserRole

_PASSWORD = "Console-Test-987!"


async def _login(client: AsyncClient, principal: dict[str, Any]) -> dict[str, str]:
    response = await client.post(
        "/auth/login", json={"email": principal["email"], "password": principal["password"]}
    )
    assert response.status_code == 200, response.text
    return {"X-CSRF-Token": response.json()["csrf_token"]}


async def _setup(client: AsyncClient, csrf: dict[str, str]) -> dict[str, str]:
    """One agent, one tool, an approval policy and a deny policy."""
    suffix = uuid.uuid4().hex[:8]
    agent = await client.post(
        "/api/v1/agents", json={"name": f"console-agent-{suffix}"}, headers=csrf
    )
    assert agent.status_code == 201, agent.text
    agent_id = agent.json()["data"]["id"]
    api_key = agent.json()["api_key"]

    tool = await client.post(
        "/api/v1/registry/tools",
        json={
            "name": f"console.tool.{suffix}",
            "description": "test tool",
            "schema_json": {
                "type": "object",
                "properties": {"value": {"type": "string"}},
                "additionalProperties": False,
            },
        },
        headers=csrf,
    )
    assert tool.status_code == 201, tool.text
    tool_id = tool.json()["id"]

    associated = await client.put(
        f"/api/v1/registry/agents/{agent_id}/tools", json={"tool_ids": [tool_id]}, headers=csrf
    )
    assert associated.status_code == 200, associated.text

    approval_policy = await client.post(
        "/api/v1/policies",
        json={
            "name": f"console-approval-{suffix}",
            "type": "ABAC",
            "effect": "REQUIRE_APPROVAL",
            "priority": 10,
            "agent_id": agent_id,
        },
        headers=csrf,
    )
    assert approval_policy.status_code == 201, approval_policy.text

    return {
        "agent_id": agent_id,
        "agent_name": f"console-agent-{suffix}",
        "api_key": api_key,
        "tool_id": tool_id,
        "tool_name": f"console.tool.{suffix}",
        "policy_id": approval_policy.json()["id"],
        "suffix": suffix,
    }


async def _call(
    client: AsyncClient, setup: dict[str, str], arguments: dict[str, Any]
) -> dict[str, Any]:
    response = await client.post(
        "/gateway/v1/tool-call",
        json={
            "tool_name": setup["tool_name"],
            "arguments": arguments,
            "request_id": f"req-{uuid.uuid4().hex[:12]}",
        },
        headers={"X-Agent-ID": setup["agent_id"], "X-Agent-API-Key": setup["api_key"]},
    )
    assert response.status_code == 200, response.text
    return response.json()


@pytest.mark.asyncio
async def test_me_permissions_are_server_derived(
    client: AsyncClient, registered_test_admin: dict[str, Any], test_session_factory: Any
) -> None:
    csrf = await _login(client, registered_test_admin)
    response = await client.get("/api/v1/me/permissions", headers=csrf)
    assert response.status_code == 200, response.text
    pairs = {tuple(item) for item in response.json()}
    assert ("policies", "simulate") in pairs and ("approvals", "approve") in pairs

    suffix = uuid.uuid4().hex
    async with test_session_factory() as session:
        role = Role(name=f"console_limited_{suffix[:10]}", description="TEST FIXTURE")
        scoped = User(
            email=f"console-limited-{suffix}@example.com",
            pw_hash=hash_password(_PASSWORD),
            full_name="TEST limited",
        )
        session.add_all([role, scoped])
        await session.flush()
        session.add_all(
            [
                UserRole(user_id=scoped.id, role_id=role.id),
                RolePermission(role_id=role.id, resource="agents", permission="read"),
            ]
        )
        await session.commit()

    as_scoped = await _login(
        client, {"email": f"console-limited-{suffix}@example.com", "password": _PASSWORD}
    )
    mine = await client.get("/api/v1/me/permissions", headers=as_scoped)
    assert mine.status_code == 200, mine.text
    assert [tuple(item) for item in mine.json()] == [("agents", "read")]

    client.cookies.clear()
    anonymous = await client.get("/api/v1/me/permissions")
    assert anonymous.status_code == 401, anonymous.text


@pytest.mark.asyncio
async def test_console_listings_and_filters(
    client: AsyncClient, registered_test_admin: dict[str, Any]
) -> None:
    csrf = await _login(client, registered_test_admin)
    setup = await _setup(client, csrf)
    deny_policy = await client.post(
        "/api/v1/policies",
        json={
            "name": f"console-deny-{setup['suffix']}",
            "type": "ABAC",
            "effect": "DENY",
            "priority": 1,
            "agent_id": setup["agent_id"],
        },
        headers=csrf,
    )
    assert deny_policy.status_code == 201, deny_policy.text
    denied = await _call(client, setup, {"value": "x" * 300})
    assert denied["decision"] == "DENY", denied

    tools = await client.get(
        "/api/v1/tools", params={"search": setup["tool_name"], "page": 1, "page_size": 10}
    )
    assert tools.status_code == 200, tools.text
    assert tools.json()["meta"]["total"] == 1
    assert tools.json()["data"][0]["can_update"] is True

    other_tool = await client.post(
        "/api/v1/registry/tools",
        json={"name": f"console.other.{setup['suffix']}"},
        headers=csrf,
    )
    assert other_tool.status_code == 201

    policies = await client.get(
        "/api/v1/policies", params={"search": "console-approval", "page": 1, "page_size": 5}
    )
    assert policies.status_code == 200, policies.text
    assert policies.json()["meta"]["total"] == 1
    assert policies.json()["data"][0]["id"] == setup["policy_id"]

    events = await client.get("/api/v1/authorization-events", params={"decision": "deny"})
    assert events.status_code == 200, events.text
    assert all(item["decision"] == "DENY" for item in events.json()["data"])
    assert denied["request_id"] in {item["request_id"] for item in events.json()["data"]}

    filtered = await client.get(
        "/api/v1/authorization-events",
        params={
            "search": setup["tool_name"],
            "agent_id": setup["agent_id"],
            "request_id": denied["request_id"],
            "date_from": "2020-01-01T00:00:00Z",
            "date_to": "2099-01-01T00:00:00Z",
        },
    )
    assert filtered.json()["meta"]["total"] == 1

    empty = await client.get(
        "/api/v1/authorization-events", params={"request_id": "no-such-request"}
    )
    assert empty.json()["data"] == []

    audit = await client.get(
        "/api/v1/audit-log",
        params={
            "search": "AGENT",
            "severity": "medium",
            "decision": "DENY",
            "agent_id": setup["agent_id"],
            "page": 1,
            "page_size": 50,
        },
    )
    assert audit.status_code == 200, audit.text
    kinds = {item["kind"] for item in audit.json()["data"]}
    assert kinds == {"SECURITY"}

    dated = await client.get(
        "/api/v1/audit-log",
        params={
            "date_from": "2020-01-01T00:00:00Z",
            "date_to": "2099-01-01T00:00:00Z",
            "request_id": denied["request_id"],
        },
    )
    assert dated.status_code == 200, dated.text
    assert dated.json()["meta"]["total"] >= 1

    signals = await client.get("/api/v1/threat-signals", params={"search": "TOOLS"})
    assert signals.status_code == 200, signals.text
    # AGENT_TOOLS_CONFIGURED is MEDIUM; threat signals only surface HIGH/CRITICAL.
    assert signals.json()["data"] == []

    high = await client.get("/api/v1/threat-signals", params={"search": "DENIED"})
    assert high.status_code == 200, high.text
    assert {item["event_type"] for item in high.json()["data"]} == {"GATEWAY_TOOL_CALL_DENIED"}
    assert all(item["severity"] in {"HIGH", "CRITICAL"} for item in high.json()["data"])

    no_signals = await client.get("/api/v1/threat-signals", params={"search": "nothing-matches"})
    assert no_signals.json()["data"] == []


@pytest.mark.asyncio
async def test_listing_pagination_is_bounded(
    client: AsyncClient, registered_test_admin: dict[str, Any]
) -> None:
    csrf = await _login(client, registered_test_admin)
    for path in (
        "/api/v1/tools",
        "/api/v1/policies",
        "/api/v1/authorization-events",
        "/api/v1/approvals",
        "/api/v1/threat-signals",
        "/api/v1/audit-log",
    ):
        assert (await client.get(path, headers=csrf)).status_code == 200
        for query in ("page=0", "page_size=0", "page_size=101", "page=x"):
            response = await client.get(f"{path}?{query}", headers=csrf)
            assert response.status_code == 422, (path, query, response.text)


@pytest.mark.asyncio
async def test_approvals_listing_and_review_flow(
    client: AsyncClient, registered_test_admin: dict[str, Any]
) -> None:
    csrf = await _login(client, registered_test_admin)
    setup = await _setup(client, csrf)
    pending = await _call(client, setup, {"value": "needs-approval"})
    assert pending["decision"] == "REQUIRE_APPROVAL", pending
    approval_id = pending["approval"]["id"]

    listed = await client.get("/api/v1/approvals", params={"search": setup["agent_name"]})
    assert listed.status_code == 200, listed.text
    assert listed.json()["meta"]["total"] == 1
    record = listed.json()["data"][0]
    assert record["status"] == "PENDING"
    assert record["tool_name"] == setup["tool_name"]

    no_match = await client.get("/api/v1/approvals", params={"search": "unseen-agent"})
    assert no_match.json()["data"] == []

    rejected = await client.post(
        f"/api/v1/approvals/{approval_id}/reject", json={"note": "too risky"}, headers=csrf
    )
    assert rejected.status_code == 200, rejected.text
    assert rejected.json()["reviewed_by_id"] == str(registered_test_admin["id"])

    high_severity = await client.get("/api/v1/threat-signals", params={"search": "APPROVAL"})
    assert "APPROVAL_REJECTED" in {item["event_type"] for item in high_severity.json()["data"]}

    approved = await _call(client, setup, {"value": "second"})
    ok = await client.post(
        f"/api/v1/approvals/{approved['approval']['id']}/approve",
        json={"note": "looks fine"},
        headers=csrf,
    )
    assert ok.status_code == 200, ok.text
    assert ok.json()["status"] == "APPROVED"

    page = await client.get("/api/v1/approvals?page=1&page_size=1")
    assert len(page.json()["data"]) == 1


@pytest.mark.asyncio
async def test_registry_validation_and_scoping(
    client: AsyncClient, registered_test_admin: dict[str, Any]
) -> None:
    csrf = await _login(client, registered_test_admin)
    suffix = uuid.uuid4().hex[:8]
    name = f"registry.tool.{suffix}"

    created = await client.post(
        "/api/v1/registry/tools",
        json={"name": name, "schema_json": {"type": "object", "properties": {}}},
        headers=csrf,
    )
    assert created.status_code == 201, created.text
    tool_id = created.json()["id"]

    duplicate = await client.post("/api/v1/registry/tools", json={"name": name}, headers=csrf)
    assert duplicate.status_code == 409

    for payload in (
        {"name": f"bad.a.{suffix}", "schema_json": {"type": "string"}},
        {"name": f"bad.b.{suffix}", "schema_json": {"type": "object", "pattern": "("}},
    ):
        response = await client.post("/api/v1/registry/tools", json=payload, headers=csrf)
        assert response.status_code == 422, (payload, response.text)

    normalized = await client.post(
        "/api/v1/registry/tools",
        json={"name": f"bad.c.{suffix}", "schema_json": {}},
        headers=csrf,
    )
    assert normalized.status_code == 201, normalized.text
    assert normalized.json()["schema_json"] == {"type": "object", "additionalProperties": False}

    patched = await client.patch(
        f"/api/v1/registry/tools/{tool_id}",
        json={"description": "updated", "schema_json": {"type": "object", "required": ["a"]}},
        headers=csrf,
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["description"] == "updated"

    bad_schema = await client.patch(
        f"/api/v1/registry/tools/{tool_id}", json={"schema_json": {"type": "array"}}, headers=csrf
    )
    assert bad_schema.status_code == 422
    null_schema = await client.patch(
        f"/api/v1/registry/tools/{tool_id}", json={"schema_json": None}, headers=csrf
    )
    assert null_schema.status_code == 422
    missing_tool = await client.patch(
        f"/api/v1/registry/tools/{uuid.uuid4()}", json={"description": "x"}, headers=csrf
    )
    assert missing_tool.status_code == 404

    agent = await client.post(
        "/api/v1/agents", json={"name": f"registry-agent-{suffix}"}, headers=csrf
    )
    agent_id = agent.json()["data"]["id"]

    listed = await client.get(f"/api/v1/registry/agents/{agent_id}/tools")
    assert listed.status_code == 200
    assert listed.json()["data"] == []

    set_tools = await client.put(
        f"/api/v1/registry/agents/{agent_id}/tools", json={"tool_ids": [tool_id]}, headers=csrf
    )
    assert set_tools.status_code == 200, set_tools.text
    scoped = await client.get(f"/api/v1/registry/agents/{agent_id}/tools")
    assert scoped.json()["data"][0]["is_allowed"] is True

    without_csrf = await client.put(
        f"/api/v1/registry/agents/{agent_id}/tools", json={"tool_ids": []}
    )
    assert without_csrf.status_code == 403, without_csrf.text
    assert without_csrf.json()["error"]["code"] == "CSRF_VALIDATION_FAILED"

    cleared = await client.put(
        f"/api/v1/registry/agents/{agent_id}/tools", json={"tool_ids": []}, headers=csrf
    )
    assert cleared.status_code == 200, cleared.text
    assert cleared.json()["data"] == []
    after_clear = await client.get(f"/api/v1/registry/agents/{agent_id}/tools", headers=csrf)
    assert after_clear.json()["data"] == []

    foreign = await client.put(
        f"/api/v1/registry/agents/{agent_id}/tools",
        json={"tool_ids": [str(uuid.uuid4())]},
        headers=csrf,
    )
    assert foreign.status_code == 404
    repeats = await client.put(
        f"/api/v1/registry/agents/{agent_id}/tools",
        json={"tool_ids": [tool_id, tool_id]},
        headers=csrf,
    )
    assert repeats.status_code == 422
    unknown_agent = await client.put(
        f"/api/v1/registry/agents/{uuid.uuid4()}/tools", json={"tool_ids": []}, headers=csrf
    )
    assert unknown_agent.status_code == 404
    assert (
        await client.get(f"/api/v1/registry/agents/{uuid.uuid4()}/tools", headers=csrf)
    ).status_code == 404


@pytest.mark.asyncio
async def test_console_listings_are_tenant_scoped(
    client: AsyncClient, registered_test_admin: dict[str, Any], test_session_factory: Any
) -> None:
    owner_csrf = await _login(client, registered_test_admin)
    setup = await _setup(client, owner_csrf)
    await _call(client, setup, {"value": "secret-ish"})

    suffix = uuid.uuid4().hex
    async with test_session_factory() as session:
        tenant = Organization(name=f"TEST console tenant {suffix}")
        role = Role(name=f"console_tenant_{suffix[:10]}", description="TEST FIXTURE")
        other = User(
            email=f"console-tenant-{suffix}@example.com",
            pw_hash=hash_password(_PASSWORD),
            full_name="TEST tenant admin",
        )
        session.add_all([tenant, role, other])
        await session.flush()
        other.organization_id = tenant.id
        session.add(UserRole(user_id=other.id, role_id=role.id))
        for resource, permission in (
            ("tools", "read"),
            ("policies", "read"),
            ("agents", "read"),
            ("approvals", "read"),
            ("audit_log", "read"),
        ):
            session.add(RolePermission(role_id=role.id, resource=resource, permission=permission))
        await session.commit()

    tenant_csrf = await _login(
        client, {"email": f"console-tenant-{suffix}@example.com", "password": _PASSWORD}
    )
    for path in (
        "/api/v1/authorization-events",
        "/api/v1/approvals",
        "/api/v1/threat-signals",
        "/api/v1/audit-log",
    ):
        response = await client.get(path, params={"search": setup["suffix"]}, headers=tenant_csrf)
        assert response.status_code == 200, (path, response.text)
        assert response.json()["data"] == [], (path, response.text)

    tools = await client.get("/api/v1/tools", params={"search": setup["tool_name"]})
    assert tools.json()["data"] == []
    policies = await client.get("/api/v1/policies", params={"search": setup["tool_name"]})
    assert policies.json()["data"] == []


@pytest.mark.asyncio
async def test_audit_export_filters_both_formats(
    client: AsyncClient, registered_test_admin: dict[str, Any]
) -> None:
    csrf = await _login(client, registered_test_admin)
    setup = await _setup(client, csrf)
    call = await _call(client, setup, {"value": "export-me"})

    for export_format in ("csv", "json"):
        response = await client.get(
            "/api/v1/audit-log/export",
            params={
                "format": export_format,
                "search": setup["suffix"],
                "severity": "HIGH",
                "decision": "DENY",
                "agent_id": setup["agent_id"],
                "request_id": call["request_id"],
                "date_from": "2020-01-01T00:00:00Z",
                "date_to": "2099-01-01T00:00:00Z",
            },
            headers=csrf,
        )
        assert response.status_code == 200, (export_format, response.text)
        assert "attachment" in response.headers["content-disposition"]
        assert response.text.strip() != ""

    bad_format = await client.get("/api/v1/audit-log/export", params={"format": "xml"})
    assert bad_format.status_code == 422
    assert (await client.get("/api/v1/audit-log/export", headers=csrf)).status_code == 200


@pytest.mark.asyncio
async def test_console_requires_permissions(client: AsyncClient) -> None:
    for path in (
        "/api/v1/tools",
        "/api/v1/policies",
        "/api/v1/approvals",
        "/api/v1/audit-log",
        "/api/v1/threat-signals",
        "/api/v1/authorization-events",
        "/api/v1/audit-log/export",
    ):
        assert (await client.get(path)).status_code == 401, path


@pytest.mark.asyncio
async def test_client_supplied_privileges_are_ignored(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """Effective permissions come from stored grants, never from request headers."""
    suffix = uuid.uuid4().hex
    email = f"console-claim-{suffix}@example.com"
    async with test_session_factory() as session:
        role = Role(name=f"console_claim_{suffix[:10]}", description="TEST FIXTURE")
        claimant = User(email=email, pw_hash=hash_password(_PASSWORD), full_name="TEST claimant")
        session.add_all([role, claimant])
        await session.flush()
        session.add(UserRole(user_id=claimant.id, role_id=role.id))
        session.add(RolePermission(role_id=role.id, resource="agents", permission="read"))
        await session.commit()

    csrf = await _login(client, {"email": email, "password": _PASSWORD})
    forged = {
        **csrf,
        "X-Role": "super_admin",
        "X-Permissions": "users:create,users:assign_role",
        "X-Organization-ID": str(uuid.uuid4()),
    }
    mine = await client.get("/api/v1/me/permissions", headers=forged)
    assert mine.status_code == 200, mine.text
    assert [tuple(item) for item in mine.json()] == [("agents", "read")]

    escalation = await client.post(
        "/api/v1/users",
        json={
            "email": f"escalated-{suffix}@example.com",
            "full_name": "TEST escalated",
            "password": _PASSWORD,
        },
        headers=forged,
    )
    assert escalation.status_code == 403, escalation.text
    assert escalation.json()["error"]["code"] == "FORBIDDEN"
