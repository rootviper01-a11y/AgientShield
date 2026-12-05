"""Trusted-proxy client IP resolution (STEP 3 TASK 1).

Two layers are tested. Unit tests drive ``client_ip`` with fabricated ASGI scopes so
every chain-parsing branch is reachable without a database. Integration tests drive
the real ``/gateway/v1/tool-call`` and ``/gateway/v1/mcp`` routes and assert on the
persisted ``caller_ip`` and on adapter invocation counts, because the security
property that matters is that a forged header cannot escape an IP-scoped DENY.

The test transport's socket peer is 127.0.0.1 (see tests/conftest.py). Configuring
that address as a trusted proxy therefore models a real reverse-proxy deployment.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from fastapi import Request
from httpx import AsyncClient
from sqlalchemy import select

from app.config import Settings, get_settings
from app.core.client_ip import client_ip
from app.models.policy import PolicyEffect
from app.models.tool_call_event import ToolCallEvent
from tests.recording_adapter import calls, clear_calls
from tests.security.test_gateway_adapter_enforcement import _add_policy
from tests.security.test_gateway_flow import _call, _create_fixture, _mcp_call

PEER = "127.0.0.1"


def _request(peer: str | None, headers: list[tuple[str, str]]) -> Request:
    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/gateway/v1/tool-call",
        "raw_path": b"/gateway/v1/tool-call",
        "query_string": b"",
        "root_path": "",
        "headers": [(k.lower().encode("ascii"), v.encode("latin-1")) for k, v in headers],
        "client": (peer, 12345) if peer is not None else None,
        "server": ("127.0.0.1", 80),
    }
    return Request(scope)


def _trust(monkeypatch: pytest.MonkeyPatch, entries: list[str]) -> None:
    monkeypatch.setattr(get_settings(), "trusted_proxies", entries)


# --------------------------------------------------------------------------
# Unit: no trusted proxy configured — forwarding headers are never believed
# --------------------------------------------------------------------------


def test_forged_forwarded_header_is_ignored_without_a_trusted_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _trust(monkeypatch, [])
    request = _request(PEER, [("x-forwarded-for", "203.0.113.9")])
    assert client_ip(request) == PEER


def test_untrusted_proxy_peer_cannot_introduce_a_forwarded_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _trust(monkeypatch, ["10.9.9.9"])
    request = _request("198.51.100.7", [("x-forwarded-for", "203.0.113.9")])
    assert client_ip(request) == "198.51.100.7"


def test_missing_forwarding_header_uses_the_socket_peer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _trust(monkeypatch, [PEER])
    assert client_ip(_request(PEER, [])) == PEER


def test_absent_socket_peer_resolves_to_none(monkeypatch: pytest.MonkeyPatch) -> None:
    _trust(monkeypatch, [PEER])
    assert client_ip(_request(None, [("x-forwarded-for", "203.0.113.9")])) is None


# --------------------------------------------------------------------------
# Unit: a configured trusted proxy — chain walking
# --------------------------------------------------------------------------


def test_trusted_proxy_forwarded_address_is_used(monkeypatch: pytest.MonkeyPatch) -> None:
    _trust(monkeypatch, [PEER])
    request = _request(PEER, [("x-forwarded-for", "203.0.113.9")])
    assert client_ip(request) == "203.0.113.9"


def test_valid_chain_returns_the_rightmost_untrusted_entry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _trust(monkeypatch, [PEER, "10.0.0.0/8"])
    request = _request(PEER, [("x-forwarded-for", "203.0.113.9, 10.1.2.3, 10.4.5.6")])
    assert client_ip(request) == "203.0.113.9"


def test_multiple_trusted_proxies_are_all_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    _trust(monkeypatch, ["10.0.0.1", "10.0.0.2", "10.0.0.3"])
    request = _request("10.0.0.1", [("x-forwarded-for", "198.51.100.4, 10.0.0.3, 10.0.0.2")])
    assert client_ip(request) == "198.51.100.4"


def test_chain_of_only_trusted_proxies_falls_back_to_the_peer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _trust(monkeypatch, [PEER, "10.0.0.0/8"])
    request = _request(PEER, [("x-forwarded-for", "10.1.2.3, 10.4.5.6")])
    assert client_ip(request) == PEER


def test_cidr_trusted_proxy_entry_is_honoured(monkeypatch: pytest.MonkeyPatch) -> None:
    _trust(monkeypatch, ["127.0.0.0/8"])
    request = _request(PEER, [("x-forwarded-for", "203.0.113.9")])
    assert client_ip(request) == "203.0.113.9"


# --------------------------------------------------------------------------
# Unit: malformed, invalid, repeated, and oversized input
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    ["999.1.1.1", "10.0.0.256", "not-an-ip", "1.2.3", "1.2.3.4.5", "::gggg", "1.2.3.4:8080"],
)
def test_invalid_forwarded_values_never_become_the_caller_ip(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    _trust(monkeypatch, [PEER])
    request = _request(PEER, [("x-forwarded-for", value)])
    resolved = client_ip(request)
    assert resolved == PEER
    assert resolved != value


@pytest.mark.parametrize("value", ["", "   ", ",", ", ,", "  ,  "])
def test_empty_or_whitespace_forwarding_header_uses_the_peer(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    _trust(monkeypatch, [PEER])
    assert client_ip(_request(PEER, [("x-forwarded-for", value)])) == PEER


def test_malformed_chain_entry_stops_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    """A broken chain of custody makes everything to its left unverifiable."""
    _trust(monkeypatch, [PEER, "10.0.0.0/8"])
    request = _request(PEER, [("x-forwarded-for", "203.0.113.9, garbage, 10.1.2.3")])
    assert client_ip(request) == PEER


def test_repeated_forwarding_headers_are_concatenated(monkeypatch: pytest.MonkeyPatch) -> None:
    _trust(monkeypatch, [PEER, "10.0.0.0/8"])
    request = _request(
        PEER,
        [("x-forwarded-for", "203.0.113.9"), ("x-forwarded-for", "10.1.2.3")],
    )
    assert client_ip(request) == "203.0.113.9"


def test_oversized_forwarding_chain_falls_back_to_the_peer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _trust(monkeypatch, [PEER])
    chain = ", ".join(f"203.0.113.{i}" for i in range(1, 40))
    assert client_ip(_request(PEER, [("x-forwarded-for", chain)])) == PEER


def test_oversized_forwarding_header_falls_back_to_the_peer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _trust(monkeypatch, [PEER])
    assert client_ip(_request(PEER, [("x-forwarded-for", "1.1.1.1," + "x" * 4000)])) == PEER


def test_ipv6_addresses_are_normalized(monkeypatch: pytest.MonkeyPatch) -> None:
    _trust(monkeypatch, [PEER])
    request = _request(PEER, [("x-forwarded-for", "2001:0DB8:0000:0000:0000:0000:0000:0001")])
    assert client_ip(request) == "2001:db8::1"


def test_ipv6_socket_peer_is_normalized(monkeypatch: pytest.MonkeyPatch) -> None:
    _trust(monkeypatch, [])
    assert client_ip(_request("2001:0DB8::0001", [])) == "2001:db8::1"


def test_ipv6_trusted_proxy_network_is_honoured(monkeypatch: pytest.MonkeyPatch) -> None:
    _trust(monkeypatch, ["2001:db8::/32"])
    request = _request("2001:db8::5", [("x-forwarded-for", "203.0.113.9")])
    assert client_ip(request) == "203.0.113.9"


def test_ipv4_peer_is_not_trusted_by_an_ipv6_network(monkeypatch: pytest.MonkeyPatch) -> None:
    _trust(monkeypatch, ["::/1"])
    assert client_ip(_request(PEER, [("x-forwarded-for", "203.0.113.9")])) == PEER


# --------------------------------------------------------------------------
# Unit: Forwarded header and precedence
# --------------------------------------------------------------------------


def test_forged_forwarded_header_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    _trust(monkeypatch, [PEER])
    request = _request(PEER, [("forwarded", "for=203.0.113.9;proto=https;by=10.0.0.1")])
    assert client_ip(request) == PEER


def test_forwarded_header_cannot_override_x_forwarded_for(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _trust(monkeypatch, [PEER])
    request = _request(
        PEER,
        [("forwarded", "for=203.0.113.99"), ("x-forwarded-for", "203.0.113.9")],
    )
    assert client_ip(request) == "203.0.113.9"


def test_socket_peer_wins_over_forwarding_headers_when_untrusted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _trust(monkeypatch, [])
    request = _request(
        PEER,
        [("x-forwarded-for", "203.0.113.9"), ("forwarded", "for=203.0.113.99")],
    )
    assert client_ip(request) == PEER


# --------------------------------------------------------------------------
# Configuration validation
# --------------------------------------------------------------------------


def test_trusted_proxies_default_to_trusting_nothing() -> None:
    assert Settings.model_fields["trusted_proxies"].default == []


@pytest.mark.parametrize("entry", ["*", "all", "any", "0.0.0.0/0", "::/0"])
def test_wildcard_trusted_proxies_are_rejected(entry: str) -> None:
    with pytest.raises(ValueError, match="TRUSTED_PROXIES"):
        Settings(
            database_url="postgresql+asyncpg://u:p@localhost:5432/d",
            database_url_sync="postgresql://u:p@localhost:5432/d",
            redis_url="redis://localhost:6379/0",
            secret_key="x" * 40,
            trusted_proxies=[entry],
        )


@pytest.mark.parametrize("entry", ["not-an-ip", "999.1.1.1", "10.0.0.0/99", "::gggg"])
def test_invalid_trusted_proxy_entries_are_rejected(entry: str) -> None:
    with pytest.raises(ValueError, match="TRUSTED_PROXIES"):
        Settings(
            database_url="postgresql+asyncpg://u:p@localhost:5432/d",
            database_url_sync="postgresql://u:p@localhost:5432/d",
            redis_url="redis://localhost:6379/0",
            secret_key="x" * 40,
            trusted_proxies=[entry],
        )


def test_valid_trusted_proxy_entries_are_normalized() -> None:
    settings = Settings(
        database_url="postgresql+asyncpg://u:p@localhost:5432/d",
        database_url_sync="postgresql://u:p@localhost:5432/d",
        redis_url="redis://localhost:6379/0",
        secret_key="x" * 40,
        trusted_proxies=["10.0.0.5", "192.168.1.0/24", "2001:db8::1"],
    )
    assert settings.trusted_proxies == ["10.0.0.5/32", "192.168.1.0/24", "2001:db8::1/128"]


# --------------------------------------------------------------------------
# Integration: real gateway routes, persisted caller_ip, adapter counts
# --------------------------------------------------------------------------


async def _caller_ip(factory: Any, request_id: str) -> str | None:
    async with factory() as session:
        event = await session.scalar(
            select(ToolCallEvent).where(ToolCallEvent.request_id == request_id)
        )
        assert event is not None
        return event.caller_ip


@pytest.mark.asyncio
async def test_gateway_audit_records_the_socket_peer_not_a_forged_header(
    client: AsyncClient,
    test_session_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _trust(monkeypatch, [])
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    response, request_id = await _call(
        client, fixture, headers_extra={"X-Forwarded-For": "203.0.113.9"}
    )
    assert response.status_code == 200
    assert await _caller_ip(test_session_factory, request_id) == PEER
    assert len(calls()) == 1


@pytest.mark.asyncio
async def test_gateway_audit_records_the_forwarded_client_behind_a_trusted_proxy(
    client: AsyncClient,
    test_session_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _trust(monkeypatch, [PEER])
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    response, request_id = await _call(
        client, fixture, headers_extra={"X-Forwarded-For": "203.0.113.9"}
    )
    assert response.status_code == 200
    assert await _caller_ip(test_session_factory, request_id) == "203.0.113.9"
    assert len(calls()) == 1


@pytest.mark.asyncio
async def test_forged_header_cannot_escape_an_ip_scoped_deny(
    client: AsyncClient,
    test_session_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The DENY targets the real peer; forging XFF must not escape it."""
    _trust(monkeypatch, [])
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    await _add_policy(
        test_session_factory,
        fixture,
        effect=PolicyEffect.DENY,
        priority=1,
        conditions={"request.source_ip": PEER},
    )
    clear_calls()

    response, request_id = await _call(
        client, fixture, headers_extra={"X-Forwarded-For": "203.0.113.9"}
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "DENY"
    assert calls() == []
    assert await _caller_ip(test_session_factory, request_id) == PEER


@pytest.mark.asyncio
async def test_ip_scoped_abac_still_works_through_a_trusted_proxy(
    client: AsyncClient,
    test_session_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Positive control: the same DENY no longer matches a genuine forwarded client."""
    _trust(monkeypatch, [PEER])
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    await _add_policy(
        test_session_factory,
        fixture,
        effect=PolicyEffect.DENY,
        priority=1,
        conditions={"request.source_ip": PEER},
    )
    clear_calls()

    response, request_id = await _call(
        client, fixture, headers_extra={"X-Forwarded-For": "203.0.113.9"}
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "ALLOW"
    assert len(calls()) == 1
    assert await _caller_ip(test_session_factory, request_id) == "203.0.113.9"


@pytest.mark.asyncio
async def test_mcp_audit_uses_the_same_ip_resolution_as_the_direct_gateway(
    client: AsyncClient,
    test_session_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _trust(monkeypatch, [])
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    response, request_id = await _mcp_call(
        client, fixture, headers_extra={"X-Forwarded-For": "203.0.113.9"}
    )
    assert response.status_code == 200
    assert not response.json().get("error"), response.text
    assert await _caller_ip(test_session_factory, request_id) == PEER
    assert len(calls()) == 1


@pytest.mark.asyncio
async def test_mcp_cannot_escape_an_ip_scoped_deny_with_a_forged_header(
    client: AsyncClient,
    test_session_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _trust(monkeypatch, [])
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    await _add_policy(
        test_session_factory,
        fixture,
        effect=PolicyEffect.DENY,
        priority=1,
        conditions={"request.source_ip": PEER},
    )
    clear_calls()

    response, request_id = await _mcp_call(
        client, fixture, headers_extra={"X-Forwarded-For": "203.0.113.9"}
    )
    assert response.status_code == 200
    assert response.json()["result"]["decision"] == "DENY"
    assert calls() == []
    assert await _caller_ip(test_session_factory, request_id) == PEER


@pytest.mark.asyncio
async def test_mcp_bridge_does_not_fabricate_a_trusted_peer(
    client: AsyncClient,
    test_session_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With 127.0.0.1 trusted, a forged chain must still resolve to the real client."""
    _trust(monkeypatch, [PEER])
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    response, request_id = await _mcp_call(
        client,
        fixture,
        headers_extra={"X-Forwarded-For": "203.0.113.9, 127.0.0.1"},
    )
    assert response.status_code == 200
    assert await _caller_ip(test_session_factory, request_id) == "203.0.113.9"
    assert len(calls()) == 1


@pytest.mark.asyncio
async def test_invalid_forwarded_value_cannot_mint_a_rate_limit_key(
    client: AsyncClient,
    test_session_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A non-IP header must never reach Redis as a rate-limit key or the audit row."""
    _trust(monkeypatch, [])
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    hostile = f"not-an-ip-{uuid.uuid4().hex}"
    response, request_id = await _call(client, fixture, headers_extra={"X-Forwarded-For": hostile})
    assert response.status_code == 200
    recorded = await _caller_ip(test_session_factory, request_id)
    assert recorded == PEER
    assert hostile not in str(recorded)
    assert len(calls()) == 1
