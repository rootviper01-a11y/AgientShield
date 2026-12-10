"""Tamper-evident audit chain (STEP 3 TASK 4).

Unit tests pin the canonical serialization and ordering rules with an independent
hash vector. Database tests write real ``security_events`` rows, verify the chain
across separate sessions, prove the append-only triggers reject UPDATE/DELETE, and
prove that a backdated INSERT — which the append-only design legitimately allows —
is still detected by the chain.

The limitation these tests deliberately do NOT hide: a privileged administrator who
rewrites every row and the externally held root together is undetectable here. See
``app/audit/chain.py`` and the consolidated report.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app.audit.chain import (
    GENESIS_HASH,
    ChainLink,
    canonical_record,
    chain_root,
    compute_chain,
    event_record,
    verify_chain,
)
from app.models.security_event import SecurityEvent
from app.repositories.security_events import append_security_event

SECRET = "chain-test-secret-do-not-log"


def _record(index: int, **overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "id": f"00000000-0000-0000-0000-{index:012d}",
        "occurred_at": f"2026-01-01 00:00:0{index}+00:00",
        "event_type": "TEST_CHAIN_EVENT",
        "severity": "LOW",
        "actor_user_id": None,
        "agent_id": None,
        "request_id": f"req-{index}",
        "source_ip": "203.0.113.7",
        "metadata_json": {"index": index},
    }
    record.update(overrides)
    return record


def _records(count: int = 4) -> list[dict[str, Any]]:
    return [_record(index) for index in range(count)]


# --------------------------------------------------------------------------
# Canonical serialization and deterministic ordering
# --------------------------------------------------------------------------


def test_empty_chain_root_is_genesis() -> None:
    assert compute_chain([]) == []
    assert chain_root([]) == GENESIS_HASH
    assert verify_chain([], GENESIS_HASH).ok is True


def test_hash_matches_an_independently_computed_vector() -> None:
    """The digest is pinned to a literal canonical JSON string, not to the helper."""
    canonical = (
        '{"actor_user_id":null,"agent_id":null,"event_type":"TEST_EVENT",'
        '"id":"11111111-1111-1111-1111-111111111111",'
        '"metadata_json":{"a":1,"b":2},"occurred_at":"2026-01-01 00:00:00+00:00",'
        '"request_id":"req-1","severity":"LOW","source_ip":"203.0.113.7"}'
    )
    expected = hashlib.sha256((GENESIS_HASH + canonical).encode("utf-8")).hexdigest()
    record = {
        "id": "11111111-1111-1111-1111-111111111111",
        "occurred_at": "2026-01-01 00:00:00+00:00",
        "event_type": "TEST_EVENT",
        "severity": "LOW",
        "request_id": "req-1",
        "source_ip": "203.0.113.7",
        "metadata_json": {"b": 2, "a": 1},
    }
    links = compute_chain([record])
    assert links[0].event_hash == expected
    assert links[0].previous_hash == GENESIS_HASH


def test_metadata_key_order_does_not_change_the_digest() -> None:
    left = compute_chain([_record(0, metadata_json={"a": 1, "b": {"c": 2, "d": 3}})])
    right = compute_chain([_record(0, metadata_json={"b": {"d": 3, "c": 2}, "a": 1})])
    assert left == right


def test_input_order_does_not_change_the_chain() -> None:
    records = _records()
    forward = compute_chain(records)
    assert compute_chain(list(reversed(records))) == forward
    assert compute_chain([records[2], records[0], records[3], records[1]]) == forward


def test_identical_timestamps_are_tie_broken_by_id() -> None:
    same_time = "2026-01-01 00:00:00+00:00"
    records = [_record(index, occurred_at=same_time) for index in (3, 1, 2)]
    links = compute_chain(records)
    assert [link.record_id for link in links] == [
        _record(1)["id"],
        _record(2)["id"],
        _record(3)["id"],
    ]
    assert compute_chain(list(reversed(records))) == links


def test_non_json_values_are_normalized_deterministically() -> None:
    moment = datetime(2026, 1, 1, tzinfo=UTC)
    identifier = uuid.UUID("22222222-2222-2222-2222-222222222222")
    record = _record(0, occurred_at=moment, actor_user_id=identifier)
    canonical = canonical_record(record)
    assert canonical["occurred_at"] == str(moment)
    assert canonical["actor_user_id"] == str(identifier)
    assert json.dumps(canonical, sort_keys=True)


def test_unicode_metadata_is_serialized_without_ascii_escaping() -> None:
    links = compute_chain([_record(0, metadata_json={"note": "café 日本語"})])
    assert verify_chain([_record(0, metadata_json={"note": "café 日本語"})], chain_root(links)).ok


def test_each_chained_field_participates_in_the_digest() -> None:
    baseline = chain_root(compute_chain(_records(2)))
    replacements: dict[str, Any] = {
        "id": "99999999-9999-9999-9999-999999999999",
        "occurred_at": "2030-01-01 00:00:00+00:00",
        "event_type": "DIFFERENT_EVENT",
        "severity": "CRITICAL",
        "actor_user_id": "33333333-3333-3333-3333-333333333333",
        "agent_id": "44444444-4444-4444-4444-444444444444",
        "request_id": "req-tampered",
        "source_ip": "198.51.100.9",
        "metadata_json": {"index": 0, "extra": True},
    }
    for field, value in replacements.items():
        tampered = _records(2)
        tampered[1][field] = value
        assert chain_root(compute_chain(tampered)) != baseline, field


def test_links_are_linked_by_previous_hash() -> None:
    links = compute_chain(_records(3))
    assert links[0].previous_hash == GENESIS_HASH
    assert links[1].previous_hash == links[0].event_hash
    assert links[2].previous_hash == links[1].event_hash
    assert [link.position for link in links] == [0, 1, 2]


# --------------------------------------------------------------------------
# Tampering detection
# --------------------------------------------------------------------------


def test_modified_content_is_detected_and_localized() -> None:
    records = _records()
    checkpoint = compute_chain(records)
    records[2]["metadata_json"] = {"index": 2, "decision": "ALLOW"}
    result = verify_chain(records, chain_root(checkpoint), checkpoint)
    assert result.ok is False
    assert result.broken_position == 2
    assert result.reason == "record content modified at this position"


def test_deleted_record_is_detected_and_localized() -> None:
    records = _records()
    checkpoint = compute_chain(records)
    del records[-1]
    result = verify_chain(records, chain_root(checkpoint), checkpoint)
    assert result.ok is False
    assert result.broken_position == 3
    assert result.reason == "record missing: the checkpoint expects an event at this position"


def test_middle_deletion_shifts_the_chain_and_is_detected() -> None:
    records = _records()
    checkpoint = compute_chain(records)
    del records[1]
    result = verify_chain(records, chain_root(checkpoint), checkpoint)
    assert result.ok is False
    assert result.broken_position == 1
    assert result.length == 3


def test_inserted_record_is_detected_and_localized() -> None:
    records = _records()
    checkpoint = compute_chain(records)
    records.append(_record(9))
    result = verify_chain(records, chain_root(checkpoint), checkpoint)
    assert result.ok is False
    assert result.broken_position == 4
    assert result.reason == "record inserted beyond the checkpointed chain length"


def test_backdated_insert_is_detected_at_the_front() -> None:
    records = _records()
    checkpoint = compute_chain(records)
    records.insert(0, _record(8, occurred_at="2025-12-31 23:59:59+00:00"))
    result = verify_chain(records, chain_root(checkpoint), checkpoint)
    assert result.ok is False
    assert result.broken_position == 0
    assert result.reason == "record reordered, replaced, or inserted at this position"


def test_reordered_timestamps_are_detected() -> None:
    records = _records()
    checkpoint = compute_chain(records)
    records[0]["occurred_at"] = "2026-01-01 00:00:09+00:00"
    result = verify_chain(records, chain_root(checkpoint), checkpoint)
    assert result.ok is False
    assert result.broken_position == 0


def test_whole_chain_removal_is_detected() -> None:
    checkpoint = compute_chain(_records())
    result = verify_chain([], chain_root(checkpoint), checkpoint)
    assert result.ok is False
    assert result.broken_position == 0
    assert result.length == 0


def test_root_mismatch_without_a_checkpoint_cannot_localize() -> None:
    records = _records()
    root = chain_root(compute_chain(records))
    records[1]["severity"] = "HIGH"
    result = verify_chain(records, root)
    assert result.ok is False
    assert result.broken_position is None
    assert "supply a checkpoint" in (result.reason or "")


def test_matching_checkpoint_cannot_override_a_wrong_root() -> None:
    records = _records()
    checkpoint = compute_chain(records)
    result = verify_chain(records, "f" * 64, checkpoint)
    assert result.ok is False
    assert result.root == chain_root(checkpoint)


def test_untampered_chain_verifies_with_and_without_a_checkpoint() -> None:
    records = _records()
    checkpoint = compute_chain(records)
    root = chain_root(checkpoint)
    assert verify_chain(records, root).ok is True
    assert verify_chain(records, root, checkpoint).ok is True
    assert verify_chain(records, root, checkpoint).length == 4


def test_checkpoint_from_a_different_chain_is_rejected() -> None:
    foreign: list[ChainLink] = compute_chain([_record(0, event_type="OTHER")])
    result = verify_chain(_records(), chain_root(compute_chain(_records())), foreign)
    assert result.ok is False
    assert result.broken_position == 0


# --------------------------------------------------------------------------
# Real persisted rows
# --------------------------------------------------------------------------


async def _persist(factory: Any, count: int, request_id: str) -> None:
    async with factory() as session:
        for index in range(count):
            await append_security_event(
                session,
                event_type="TEST_CHAIN_EVENT",
                severity="LOW",
                metadata_json={"index": index, "password": SECRET},
                request_id=request_id,
                source_ip="203.0.113.7",
            )
        await session.commit()


async def _load(factory: Any, request_id: str) -> list[dict[str, Any]]:
    async with factory() as session:
        statement = select(SecurityEvent).where(SecurityEvent.request_id == request_id)
        events = (await session.scalars(statement)).all()
        return [event_record(event) for event in events]


@pytest.mark.asyncio
async def test_persisted_events_verify_across_separate_sessions(test_session_factory: Any) -> None:
    request_id = uuid.uuid4().hex
    await _persist(test_session_factory, 5, request_id)

    first = await _load(test_session_factory, request_id)
    second = await _load(test_session_factory, request_id)
    assert len(first) == 5
    checkpoint = compute_chain(first)
    assert verify_chain(second, chain_root(checkpoint), checkpoint).ok is True


@pytest.mark.asyncio
async def test_persisted_chain_covers_only_redacted_metadata(test_session_factory: Any) -> None:
    request_id = uuid.uuid4().hex
    await _persist(test_session_factory, 2, request_id)
    records = await _load(test_session_factory, request_id)
    serialized = json.dumps([canonical_record(record) for record in records], sort_keys=True)
    assert SECRET not in serialized
    assert "[REDACTED]" in serialized


@pytest.mark.asyncio
async def test_backdated_insert_into_the_real_table_is_detected(test_session_factory: Any) -> None:
    """INSERT is allowed by the append-only design; the chain must still catch it."""
    request_id = uuid.uuid4().hex
    await _persist(test_session_factory, 3, request_id)
    checkpoint = compute_chain(await _load(test_session_factory, request_id))

    async with test_session_factory() as session:
        session.add(
            SecurityEvent(
                event_type="TEST_CHAIN_EVENT",
                severity="LOW",
                metadata_json={"index": 99},
                request_id=request_id,
                occurred_at=datetime.now(UTC) - timedelta(hours=1),
            )
        )
        await session.commit()

    result = verify_chain(
        await _load(test_session_factory, request_id), chain_root(checkpoint), checkpoint
    )
    assert result.ok is False
    assert result.broken_position == 0
    assert result.length == 4


@pytest.mark.asyncio
async def test_rewriting_a_persisted_row_is_detected(test_session_factory: Any) -> None:
    request_id = uuid.uuid4().hex
    await _persist(test_session_factory, 3, request_id)
    records = await _load(test_session_factory, request_id)
    checkpoint = compute_chain(records)

    # Rows written in one transaction share occurred_at, so chain position follows
    # the id tiebreak rather than the order the SELECT happened to return.
    target = checkpoint[1].record_id
    for record in records:
        if str(record["id"]) == target:
            record["event_type"] = "GATEWAY_CALL_ALLOWED"
    result = verify_chain(records, chain_root(checkpoint), checkpoint)
    assert result.ok is False
    assert result.broken_position == 1


@pytest.mark.asyncio
async def test_application_update_of_an_audit_row_is_rejected(test_session_factory: Any) -> None:
    request_id = uuid.uuid4().hex
    await _persist(test_session_factory, 1, request_id)
    async with test_session_factory() as session:
        statement = select(SecurityEvent).where(SecurityEvent.request_id == request_id)
        event = (await session.scalars(statement)).one()
        event.severity = "CRITICAL"
        with pytest.raises(DBAPIError) as excinfo:
            await session.flush()
        assert "append-only" in str(excinfo.value.orig)
        await session.rollback()


@pytest.mark.asyncio
async def test_application_delete_of_an_audit_row_is_rejected(test_session_factory: Any) -> None:
    request_id = uuid.uuid4().hex
    await _persist(test_session_factory, 1, request_id)
    async with test_session_factory() as session:
        statement = select(SecurityEvent).where(SecurityEvent.request_id == request_id)
        event = (await session.scalars(statement)).one()
        await session.delete(event)
        with pytest.raises(DBAPIError) as excinfo:
            await session.flush()
        assert "append-only" in str(excinfo.value.orig)
        await session.rollback()


@pytest.mark.asyncio
async def test_append_only_trigger_does_not_cover_truncate(test_session_factory: Any) -> None:
    """Documents the real gap: row triggers fire on UPDATE/DELETE, never on TRUNCATE."""
    async with test_session_factory() as session:
        result = await session.execute(
            text("SELECT tgtype FROM pg_trigger WHERE tgname = 'security_events_append_only'")
        )
        tgtype = result.scalar_one()
    assert tgtype & 1, "must be a row-level trigger"
    assert tgtype & 2, "must fire BEFORE the statement"
    assert tgtype & 8, "must cover DELETE"
    assert tgtype & 16, "must cover UPDATE"
    assert not tgtype & 32, "TRUNCATE is not covered; external anchoring is required"
