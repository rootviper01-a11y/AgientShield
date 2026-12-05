"""Deterministic hash-chain verification over append-only audit events.

This module computes a canonical hash chain across audit records and verifies it
against a previously recorded root digest. It detects modification, deletion,
insertion, and reordering of events relative to that root.

Trust limitations, stated plainly:

* The chain is recomputed from the rows themselves. No per-event hash is persisted,
  because adding ``event_hash``/``previous_hash`` columns requires a migration and a
  serialization point on every audit write. See the project report for the exact
  migration that would be needed.
* A root digest is only meaningful if it is anchored somewhere the database cannot
  reach. Storing the root in the same database provides no protection against a
  privileged administrator, who can rewrite every row and the root together.
* Row-level append-only triggers do not cover ``TRUNCATE``, and a superuser can
  disable triggers or restore a backup. External anchoring is therefore a
  requirement, not an optional extra.

What this does provide: a reproducible, order-independent-of-insertion integrity
check that an operator can run against an independently held root digest.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

__all__ = [
    "GENESIS_HASH",
    "ChainLink",
    "ChainVerification",
    "canonical_record",
    "chain_root",
    "compute_chain",
    "event_record",
    "verify_chain",
]

GENESIS_HASH = "0" * 64

# Field order is fixed by canonical serialization (sort_keys), but the field set is
# explicit so that adding a column later cannot silently change existing digests.
_CHAIN_FIELDS = (
    "id",
    "occurred_at",
    "event_type",
    "severity",
    "actor_user_id",
    "agent_id",
    "request_id",
    "source_ip",
    "metadata_json",
)


@dataclass(frozen=True, slots=True)
class ChainLink:
    position: int
    record_id: str
    previous_hash: str
    event_hash: str


@dataclass(frozen=True, slots=True)
class ChainVerification:
    ok: bool
    root: str
    length: int
    broken_position: int | None
    reason: str | None


def _normalize(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _normalize(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_normalize(item) for item in value]
    if value is None or isinstance(value, str | int | float | bool):
        return value
    return str(value)


def canonical_record(record: Mapping[str, Any]) -> dict[str, Any]:
    """Project a record onto the chained field set with stable primitive types."""
    return {field: _normalize(record.get(field)) for field in _CHAIN_FIELDS}


def event_record(event: Any) -> dict[str, Any]:
    """Project a persisted ``SecurityEvent`` row onto the chained field set."""
    return {field: getattr(event, field, None) for field in _CHAIN_FIELDS}


def _serialize(record: Mapping[str, Any]) -> str:
    return json.dumps(
        canonical_record(record), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def _ordered(records: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    # occurred_at alone is not unique; the id tiebreak makes ordering deterministic.
    return sorted(records, key=lambda item: (str(item.get("occurred_at")), str(item.get("id"))))


def compute_chain(records: Iterable[Mapping[str, Any]]) -> list[ChainLink]:
    links: list[ChainLink] = []
    previous = GENESIS_HASH
    for position, record in enumerate(_ordered(records)):
        digest = hashlib.sha256((previous + _serialize(record)).encode("utf-8")).hexdigest()
        links.append(
            ChainLink(
                position=position,
                record_id=str(record.get("id")),
                previous_hash=previous,
                event_hash=digest,
            )
        )
        previous = digest
    return links


def chain_root(links: Sequence[ChainLink]) -> str:
    return links[-1].event_hash if links else GENESIS_HASH


def _divergence_reason(actual: ChainLink | None, expected: ChainLink | None) -> str:
    if actual is None:
        return "record missing: the checkpoint expects an event at this position"
    if expected is None:
        return "record inserted beyond the checkpointed chain length"
    if actual.record_id != expected.record_id:
        return "record reordered, replaced, or inserted at this position"
    return "record content modified at this position"


def verify_chain(
    records: Iterable[Mapping[str, Any]],
    expected_root: str,
    checkpoint: Sequence[ChainLink] | None = None,
) -> ChainVerification:
    """Recompute the chain and compare it against independently held evidence.

    A root digest alone proves a mismatch but cannot localize it. Pass the
    previously exported ``checkpoint`` links to identify the first divergent
    position and classify the kind of tampering.
    """
    links = compute_chain(records)
    root = chain_root(links)

    if checkpoint is not None:
        for position in range(max(len(links), len(checkpoint))):
            actual = links[position] if position < len(links) else None
            expected = checkpoint[position] if position < len(checkpoint) else None
            if actual != expected:
                return ChainVerification(
                    False, root, len(links), position, _divergence_reason(actual, expected)
                )

    if root != expected_root:
        return ChainVerification(
            False,
            root,
            len(links),
            None,
            "chain root does not match the expected digest; supply a checkpoint to localize it",
        )
    return ChainVerification(True, root, len(links), None, None)
