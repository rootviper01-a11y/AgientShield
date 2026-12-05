"""External anchoring of the audit hash chain.

The internal chain (``app.audit.chain``) proves that a set of audit rows matches a
root digest, but a root held only in the same database gives no protection against
a privileged administrator who can rewrite every row and the root together. This
module copies a point-in-time *checkpoint* (the root plus every chain link) into an
external store the database cannot reach, and later verifies the live chain against
that independently held evidence.

Trust model, stated plainly:

* A checkpoint is a snapshot. Verification compares the anchored prefix of the
  chain; legitimately appended events grow the chain beyond it and are reported as
  ``new_events`` rather than treated as tampering. A backdated insert, deletion,
  reorder, or content change inside the anchored prefix is detected and localized.
* The local ``FileAnchorProvider`` is write-once (it refuses to overwrite an
  existing anchor) and is suitable for development, tests, and a write-once volume.
  It is **not** a substitute for a genuinely external immutable store in production.
* When no store is configured, anchoring is unavailable and says so. This module
  never fabricates a guarantee: an unreachable or unconfigured store fails closed.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.chain import (
    GENESIS_HASH,
    ChainLink,
    chain_root,
    compute_chain,
    event_record,
)
from app.config import get_settings
from app.models.security_event import SecurityEvent
from app.repositories.security_events import SecuritySeverity, append_security_event

logger = structlog.get_logger(__name__)

__all__ = [
    "CHECKPOINT_SCHEMA_VERSION",
    "AnchorProvider",
    "AnchorUnavailableError",
    "AnchorVerification",
    "FileAnchorProvider",
    "build_checkpoint",
    "create_anchor",
    "get_anchor_provider",
    "links_from_payload",
    "load_event_records",
    "verify_anchor",
]

CHECKPOINT_SCHEMA_VERSION = 1

# Anchor ids become filenames; restrict them so a caller cannot traverse paths.
_ANCHOR_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


class AnchorUnavailableError(RuntimeError):
    """The external anchor store is unconfigured, unreachable, or refused a write."""


class AnchorProvider(Protocol):
    """Interface for an external, append-only checkpoint store.

    Implementations may target a write-once volume, object storage with object-lock,
    or any immutable backend. ``write`` must refuse to overwrite an existing anchor.
    """

    name: str

    async def write(self, anchor_id: str, payload: Mapping[str, Any]) -> None: ...

    async def read(self, anchor_id: str) -> dict[str, Any] | None: ...

    async def list_ids(self) -> list[str]: ...


def _new_anchor_id() -> str:
    return f"{datetime.now(UTC).strftime('%Y%m%dT%H%M%S%fZ')}-{uuid.uuid4().hex[:12]}"


def _validate_anchor_id(anchor_id: str) -> None:
    if ".." in anchor_id or not _ANCHOR_ID_RE.fullmatch(anchor_id):
        raise AnchorUnavailableError(f"Invalid anchor id: {anchor_id!r}")


@dataclass(frozen=True, slots=True)
class AnchorVerification:
    ok: bool
    anchor_id: str
    expected_root: str
    actual_root: str
    anchored_length: int
    current_length: int
    new_events: int
    broken_position: int | None
    reason: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "anchor_id": self.anchor_id,
            "expected_root": self.expected_root,
            "actual_root": self.actual_root,
            "anchored_length": self.anchored_length,
            "current_length": self.current_length,
            "new_events": self.new_events,
            "broken_position": self.broken_position,
            "reason": self.reason,
        }


class FileAnchorProvider:
    """Write-once local checkpoint store.

    Each anchor is a separate JSON file created with ``O_EXCL`` so an existing
    checkpoint can never be silently replaced. Intended for development, tests, and
    write-once volumes; production should use a genuinely external immutable store.
    """

    name = "file"

    def __init__(self, directory: str | Path) -> None:
        self._dir = Path(directory)

    def _path(self, anchor_id: str) -> Path:
        _validate_anchor_id(anchor_id)
        return self._dir / f"{anchor_id}.json"

    async def write(self, anchor_id: str, payload: Mapping[str, Any]) -> None:
        await asyncio.to_thread(self._write_sync, anchor_id, payload)

    def _write_sync(self, anchor_id: str, payload: Mapping[str, Any]) -> None:
        path = self._path(anchor_id)
        self._dir.mkdir(parents=True, exist_ok=True)
        data = json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=False).encode("utf-8")
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError as exc:
            raise AnchorUnavailableError(
                f"Anchor {anchor_id!r} already exists; refusing to overwrite it."
            ) from exc
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())

    async def read(self, anchor_id: str) -> dict[str, Any] | None:
        return await asyncio.to_thread(self._read_sync, anchor_id)

    def _read_sync(self, anchor_id: str) -> dict[str, Any] | None:
        path = self._path(anchor_id)
        if not path.exists():
            return None
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise AnchorUnavailableError(f"Anchor {anchor_id!r} is not a JSON object.")
        return loaded

    async def list_ids(self) -> list[str]:
        return await asyncio.to_thread(self._list_sync)

    def _list_sync(self) -> list[str]:
        if not self._dir.exists():
            return []
        return sorted(path.stem for path in self._dir.glob("*.json"))


def get_anchor_provider() -> AnchorProvider:
    """Return the configured provider, or fail closed when none is configured."""
    directory = get_settings().audit_anchor_dir
    if not directory:
        raise AnchorUnavailableError(
            "External audit anchoring is not configured (AUDIT_ANCHOR_DIR is unset)."
        )
    return FileAnchorProvider(directory)


def build_checkpoint(
    records: Sequence[Mapping[str, Any]], *, anchor_id: str | None = None
) -> dict[str, Any]:
    """Compute a serializable checkpoint over the given audit records."""
    links = compute_chain(records)
    resolved_id = anchor_id or _new_anchor_id()
    _validate_anchor_id(resolved_id)
    return {
        "schema_version": CHECKPOINT_SCHEMA_VERSION,
        "anchor_id": resolved_id,
        "created_at": datetime.now(UTC).isoformat(),
        "root": chain_root(links),
        "length": len(links),
        "links": [
            {
                "position": link.position,
                "record_id": link.record_id,
                "previous_hash": link.previous_hash,
                "event_hash": link.event_hash,
            }
            for link in links
        ],
    }


def links_from_payload(payload: Mapping[str, Any]) -> list[ChainLink]:
    """Reconstruct chain links from a stored checkpoint payload."""
    raw_links = payload.get("links", [])
    return [
        ChainLink(
            position=int(link["position"]),
            record_id=str(link["record_id"]),
            previous_hash=str(link["previous_hash"]),
            event_hash=str(link["event_hash"]),
        )
        for link in raw_links
    ]


async def load_event_records(session: AsyncSession) -> list[dict[str, Any]]:
    events = (await session.scalars(select(SecurityEvent))).all()
    return [event_record(event) for event in events]


async def _audit(
    session: AsyncSession,
    event_type: str,
    severity: SecuritySeverity,
    metadata: dict[str, Any],
    request_id: str | None,
    source_ip: str | None,
) -> None:
    await append_security_event(
        session,
        event_type=event_type,
        severity=severity,
        metadata_json=metadata,
        request_id=request_id,
        source_ip=source_ip,
    )
    await session.commit()


def _divergence_reason(actual: ChainLink | None, expected: ChainLink) -> str:
    if actual is None:
        return "record missing: the anchor expects an event at this position"
    if actual.record_id != expected.record_id:
        return "record reordered, replaced, or inserted at this position"
    return "record content modified at this position"


async def create_anchor(
    session: AsyncSession,
    provider: AnchorProvider,
    *,
    request_id: str | None = None,
    source_ip: str | None = None,
) -> dict[str, Any]:
    """Snapshot the current chain and write it to the external store.

    Fails closed: if the store cannot accept the checkpoint, an audit event records
    the failure and ``AnchorUnavailableError`` is raised. The anchoring audit event
    is appended only after a successful write, so it is not part of its own anchor.
    """
    records = await load_event_records(session)
    checkpoint = build_checkpoint(records)
    anchor_id = str(checkpoint["anchor_id"])
    try:
        await provider.write(anchor_id, checkpoint)
    except AnchorUnavailableError as exc:
        await _audit(
            session,
            "AUDIT_ANCHOR_FAILED",
            "HIGH",
            {"anchor_id": anchor_id, "provider": provider.name, "reason": str(exc)},
            request_id,
            source_ip,
        )
        raise
    except Exception as exc:
        await _audit(
            session,
            "AUDIT_ANCHOR_FAILED",
            "HIGH",
            {"anchor_id": anchor_id, "provider": provider.name, "reason": "store unavailable"},
            request_id,
            source_ip,
        )
        raise AnchorUnavailableError(f"Anchor store {provider.name!r} is unavailable.") from exc

    await _audit(
        session,
        "AUDIT_ANCHOR_CREATED",
        "MEDIUM",
        {
            "anchor_id": anchor_id,
            "provider": provider.name,
            "root": checkpoint["root"],
            "length": checkpoint["length"],
        },
        request_id,
        source_ip,
    )
    logger.info("audit.anchor_created", anchor_id=anchor_id, provider=provider.name)
    return checkpoint


async def verify_anchor(
    session: AsyncSession,
    provider: AnchorProvider,
    anchor_id: str,
    *,
    request_id: str | None = None,
    source_ip: str | None = None,
) -> AnchorVerification:
    """Verify the live chain against an independently held checkpoint.

    The anchored prefix must match exactly; events appended after the anchor are
    reported as ``new_events``. A missing checkpoint, a tampered payload, or any
    divergence inside the prefix yields ``ok=False``. A store outage fails closed
    with ``AnchorUnavailableError``.
    """
    records = await load_event_records(session)
    current_links = compute_chain(records)
    current_root = chain_root(current_links)

    try:
        payload = await provider.read(anchor_id)
    except AnchorUnavailableError:
        await _audit(
            session,
            "AUDIT_ANCHOR_VERIFY_FAILED",
            "HIGH",
            {"anchor_id": anchor_id, "provider": provider.name, "reason": "store unavailable"},
            request_id,
            source_ip,
        )
        raise
    except Exception as exc:
        await _audit(
            session,
            "AUDIT_ANCHOR_VERIFY_FAILED",
            "HIGH",
            {"anchor_id": anchor_id, "provider": provider.name, "reason": "store unavailable"},
            request_id,
            source_ip,
        )
        raise AnchorUnavailableError(f"Anchor store {provider.name!r} is unavailable.") from exc

    if payload is None:
        result = AnchorVerification(
            ok=False,
            anchor_id=anchor_id,
            expected_root="",
            actual_root=current_root,
            anchored_length=0,
            current_length=len(current_links),
            new_events=0,
            broken_position=None,
            reason="anchor checkpoint is missing from the external store",
        )
        await _audit(
            session,
            "AUDIT_ANCHOR_VERIFY_FAILED",
            "HIGH",
            {"anchor_id": anchor_id, "provider": provider.name, "reason": result.reason},
            request_id,
            source_ip,
        )
        return result

    if payload.get("schema_version") != CHECKPOINT_SCHEMA_VERSION:
        result = AnchorVerification(
            ok=False,
            anchor_id=anchor_id,
            expected_root=str(payload.get("root", "")),
            actual_root=current_root,
            anchored_length=0,
            current_length=len(current_links),
            new_events=0,
            broken_position=None,
            reason="unsupported checkpoint schema version",
        )
        await _audit(
            session,
            "AUDIT_ANCHOR_VERIFY_FAILED",
            "HIGH",
            {"anchor_id": anchor_id, "provider": provider.name, "reason": result.reason},
            request_id,
            source_ip,
        )
        return result

    expected = links_from_payload(payload)
    expected_root = str(payload.get("root", ""))
    consistent_root = expected[-1].event_hash if expected else GENESIS_HASH

    broken_position: int | None = None
    reason: str | None = None
    if expected_root != consistent_root:
        reason = "checkpoint root does not match its own links; the anchor was tampered with"
        broken_position = None
    else:
        for position, expected_link in enumerate(expected):
            actual = current_links[position] if position < len(current_links) else None
            if actual != expected_link:
                broken_position = position
                reason = _divergence_reason(actual, expected_link)
                break

    ok = reason is None
    result = AnchorVerification(
        ok=ok,
        anchor_id=anchor_id,
        expected_root=expected_root,
        actual_root=current_root,
        anchored_length=len(expected),
        current_length=len(current_links),
        new_events=max(0, len(current_links) - len(expected)),
        broken_position=broken_position,
        reason=reason,
    )
    await _audit(
        session,
        "AUDIT_ANCHOR_VERIFIED" if ok else "AUDIT_ANCHOR_VERIFY_FAILED",
        "LOW" if ok else "HIGH",
        {
            "anchor_id": anchor_id,
            "provider": provider.name,
            "anchored_length": result.anchored_length,
            "current_length": result.current_length,
            "new_events": result.new_events,
            "broken_position": broken_position,
            "reason": reason,
        },
        request_id,
        source_ip,
    )
    return result
