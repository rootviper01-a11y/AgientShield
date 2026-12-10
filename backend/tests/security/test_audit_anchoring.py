"""TASK 5 — external audit-chain anchoring.

These tests prove that a checkpoint copied to an external store detects tampering,
deletion, and reordering of the anchored prefix, that legitimately appended events
are reported as growth rather than tampering, that the local provider is write-once,
and that an unconfigured or unreachable store fails closed without fabricating a
guarantee. The internal hash chain itself is exercised in ``test_audit_chain.py``.

A mock provider and the real write-once file provider are both used. No operating
system, network, or filesystem access beyond a pytest temporary directory.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import select, text

from app.audit.anchoring import (
    CHECKPOINT_SCHEMA_VERSION,
    AnchorUnavailableError,
    FileAnchorProvider,
    build_checkpoint,
    create_anchor,
    get_anchor_provider,
    links_from_payload,
    verify_anchor,
)
from app.audit.chain import GENESIS_HASH, chain_root, compute_chain
from app.models.security_event import SecurityEvent
from app.repositories.security_events import append_security_event


class MockProvider:
    """In-memory append-only checkpoint store used to isolate service behaviour."""

    name = "mock"

    def __init__(self) -> None:
        self.store: dict[str, dict[str, Any]] = {}

    async def write(self, anchor_id: str, payload: Any) -> None:
        if anchor_id in self.store:
            raise AnchorUnavailableError("anchor already exists")
        self.store[anchor_id] = json.loads(json.dumps(payload))

    async def read(self, anchor_id: str) -> dict[str, Any] | None:
        return self.store.get(anchor_id)

    async def list_ids(self) -> list[str]:
        return sorted(self.store)


class _WriteOutageProvider:
    name = "write-outage"

    async def write(self, anchor_id: str, payload: Any) -> None:
        raise OSError("external store unreachable")

    async def read(self, anchor_id: str) -> dict[str, Any] | None:
        return None

    async def list_ids(self) -> list[str]:
        return []


class _ReadOutageProvider:
    name = "read-outage"

    async def write(self, anchor_id: str, payload: Any) -> None:
        return None

    async def read(self, anchor_id: str) -> dict[str, Any] | None:
        raise OSError("external store unreachable")

    async def list_ids(self) -> list[str]:
        return []


async def _persist(factory: Any, count: int, request_id: str) -> None:
    async with factory() as session:
        for index in range(count):
            await append_security_event(
                session,
                event_type="TEST_ANCHOR_EVENT",
                severity="LOW",
                metadata_json={"index": index},
                request_id=request_id,
                source_ip="203.0.113.7",
            )
        await session.commit()


async def _event_types(factory: Any, request_id: str) -> list[str]:
    async with factory() as session:
        result = await session.scalars(
            select(SecurityEvent.event_type).where(SecurityEvent.request_id == request_id)
        )
        return list(result)


# --------------------------------------------------------------------------
# Checkpoint construction
# --------------------------------------------------------------------------


def test_build_checkpoint_matches_the_internal_chain() -> None:
    records = [
        {
            "id": f"00000000-0000-0000-0000-{index:012d}",
            "occurred_at": f"2026-01-01 00:00:0{index}+00:00",
            "event_type": "TEST_ANCHOR_EVENT",
            "severity": "LOW",
            "request_id": f"req-{index}",
            "metadata_json": {"index": index},
        }
        for index in range(3)
    ]
    checkpoint = build_checkpoint(records, anchor_id="anchor-fixed")
    links = compute_chain(records)
    assert checkpoint["root"] == chain_root(links)
    assert checkpoint["length"] == 3
    assert checkpoint["schema_version"] == CHECKPOINT_SCHEMA_VERSION
    assert links_from_payload(checkpoint) == links


def test_empty_checkpoint_root_is_genesis() -> None:
    checkpoint = build_checkpoint([], anchor_id="anchor-empty")
    assert checkpoint["root"] == GENESIS_HASH
    assert checkpoint["length"] == 0
    assert links_from_payload(checkpoint) == []


# --------------------------------------------------------------------------
# Write-once local provider
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_file_provider_is_write_once(tmp_path: Path) -> None:
    provider = FileAnchorProvider(tmp_path)
    payload = {"schema_version": CHECKPOINT_SCHEMA_VERSION, "root": "a" * 64, "links": []}
    await provider.write("anchor-1", payload)
    assert await provider.read("anchor-1") == payload

    with pytest.raises(AnchorUnavailableError):
        await provider.write("anchor-1", {"root": "b" * 64})
    # The original checkpoint must be untouched after the refused overwrite.
    assert await provider.read("anchor-1") == payload
    assert await provider.list_ids() == ["anchor-1"]


@pytest.mark.asyncio
async def test_file_provider_read_missing_returns_none(tmp_path: Path) -> None:
    provider = FileAnchorProvider(tmp_path)
    assert await provider.read("does-not-exist") is None
    assert await provider.list_ids() == []


@pytest.mark.asyncio
async def test_file_provider_rejects_path_traversal(tmp_path: Path) -> None:
    provider = FileAnchorProvider(tmp_path)
    with pytest.raises(AnchorUnavailableError):
        await provider.write("../escape", {"root": "x"})
    with pytest.raises(AnchorUnavailableError):
        await provider.read("..%2fescape")


def test_get_anchor_provider_unconfigured_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "app.audit.anchoring.get_settings", lambda: SimpleNamespace(audit_anchor_dir=None)
    )
    with pytest.raises(AnchorUnavailableError):
        get_anchor_provider()


def test_get_anchor_provider_configured_returns_file_provider(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        "app.audit.anchoring.get_settings",
        lambda: SimpleNamespace(audit_anchor_dir=str(tmp_path)),
    )
    provider = get_anchor_provider()
    assert isinstance(provider, FileAnchorProvider)
    assert provider.name == "file"


# --------------------------------------------------------------------------
# Create + verify round trip over real persisted rows
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_create_and_verify_round_trip(test_session_factory: Any) -> None:
    request_id = uuid.uuid4().hex
    await _persist(test_session_factory, 3, request_id)
    provider = MockProvider()

    async with test_session_factory() as session:
        checkpoint = await create_anchor(session, provider, request_id=request_id)
    anchor_id = checkpoint["anchor_id"]
    assert checkpoint["length"] == 3
    assert anchor_id in provider.store
    assert "AUDIT_ANCHOR_CREATED" in await _event_types(test_session_factory, request_id)

    async with test_session_factory() as session:
        result = await verify_anchor(session, provider, anchor_id, request_id=request_id)
    assert result.ok is True, result.reason
    assert result.anchored_length == 3
    # The AUDIT_ANCHOR_CREATED event was appended after the snapshot: legitimate growth.
    assert result.new_events == 1
    assert result.broken_position is None


@pytest.mark.asyncio
async def test_file_provider_end_to_end(test_session_factory: Any, tmp_path: Path) -> None:
    request_id = uuid.uuid4().hex
    await _persist(test_session_factory, 2, request_id)
    provider = FileAnchorProvider(tmp_path)

    async with test_session_factory() as session:
        checkpoint = await create_anchor(session, provider, request_id=request_id)
    async with test_session_factory() as session:
        result = await verify_anchor(session, provider, checkpoint["anchor_id"])
    assert result.ok is True, result.reason
    assert result.anchored_length == 2


# --------------------------------------------------------------------------
# Tampering, deletion, and reorder detection
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_verify_detects_backdated_insert(test_session_factory: Any) -> None:
    request_id = uuid.uuid4().hex
    await _persist(test_session_factory, 3, request_id)
    provider = MockProvider()
    async with test_session_factory() as session:
        checkpoint = await create_anchor(session, provider, request_id=request_id)

    async with test_session_factory() as session:
        session.add(
            SecurityEvent(
                event_type="TEST_ANCHOR_EVENT",
                severity="LOW",
                metadata_json={"index": 99},
                request_id=request_id,
                occurred_at=datetime.now(UTC) - timedelta(hours=1),
            )
        )
        await session.commit()

    async with test_session_factory() as session:
        result = await verify_anchor(session, provider, checkpoint["anchor_id"])
    assert result.ok is False
    assert result.broken_position == 0
    assert "reordered" in (result.reason or "")


@pytest.mark.asyncio
async def test_verify_detects_wholesale_deletion(test_session_factory: Any) -> None:
    request_id = uuid.uuid4().hex
    await _persist(test_session_factory, 3, request_id)
    provider = MockProvider()
    async with test_session_factory() as session:
        checkpoint = await create_anchor(session, provider, request_id=request_id)

    # TRUNCATE is the gap the append-only row triggers do not cover; the external
    # anchor must still detect that the anchored events are gone.
    async with test_session_factory() as session:
        await session.execute(text("TRUNCATE TABLE security_events"))
        await session.commit()

    async with test_session_factory() as session:
        result = await verify_anchor(session, provider, checkpoint["anchor_id"])
    assert result.ok is False
    assert result.broken_position == 0
    assert result.current_length == 0
    assert "missing" in (result.reason or "")


@pytest.mark.asyncio
async def test_verify_detects_tampered_anchor_payload(test_session_factory: Any) -> None:
    request_id = uuid.uuid4().hex
    await _persist(test_session_factory, 3, request_id)
    provider = MockProvider()
    async with test_session_factory() as session:
        checkpoint = await create_anchor(session, provider, request_id=request_id)

    # An attacker who edits the stored root but not the links is caught by the
    # checkpoint's internal consistency check.
    provider.store[checkpoint["anchor_id"]]["root"] = "f" * 64
    async with test_session_factory() as session:
        result = await verify_anchor(session, provider, checkpoint["anchor_id"])
    assert result.ok is False
    assert "tampered" in (result.reason or "")


@pytest.mark.asyncio
async def test_verify_missing_anchor_is_detected(test_session_factory: Any) -> None:
    request_id = uuid.uuid4().hex
    await _persist(test_session_factory, 2, request_id)
    provider = MockProvider()
    async with test_session_factory() as session:
        result = await verify_anchor(session, provider, "anchor-never-written")
    assert result.ok is False
    assert "missing from the external store" in (result.reason or "")


@pytest.mark.asyncio
async def test_verify_rejects_unsupported_schema(test_session_factory: Any) -> None:
    request_id = uuid.uuid4().hex
    await _persist(test_session_factory, 1, request_id)
    provider = MockProvider()
    provider.store["anchor-bad-schema"] = {"schema_version": 999, "root": "a" * 64, "links": []}
    async with test_session_factory() as session:
        result = await verify_anchor(session, provider, "anchor-bad-schema")
    assert result.ok is False
    assert "schema version" in (result.reason or "")


# --------------------------------------------------------------------------
# Outages fail closed and stay auditable
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_create_anchor_store_outage_fails_closed(test_session_factory: Any) -> None:
    request_id = uuid.uuid4().hex
    await _persist(test_session_factory, 2, request_id)
    async with test_session_factory() as session:
        with pytest.raises(AnchorUnavailableError):
            await create_anchor(session, _WriteOutageProvider(), request_id=request_id)
    assert "AUDIT_ANCHOR_FAILED" in await _event_types(test_session_factory, request_id)


@pytest.mark.asyncio
async def test_verify_store_outage_fails_closed(test_session_factory: Any) -> None:
    request_id = uuid.uuid4().hex
    await _persist(test_session_factory, 2, request_id)
    async with test_session_factory() as session:
        with pytest.raises(AnchorUnavailableError):
            await verify_anchor(session, _ReadOutageProvider(), "anchor-x", request_id=request_id)
    assert "AUDIT_ANCHOR_VERIFY_FAILED" in await _event_types(test_session_factory, request_id)
