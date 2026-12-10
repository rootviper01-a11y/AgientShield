"""Operator CLI for external audit-chain anchoring.

Examples:
    python anchor_audit.py create
    python anchor_audit.py list
    python anchor_audit.py verify --anchor-id <id>

The provider is taken from ``AUDIT_ANCHOR_DIR`` (a write-once local directory) or
from ``--dir``. When neither is set, anchoring is unavailable and the command exits
non-zero rather than pretending to succeed. ``verify`` exits 0 only when the live
chain matches the anchored checkpoint; tampering or a missing anchor exits 1, and an
unconfigured/unreachable store exits 2.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.audit.anchoring import (
    AnchorProvider,
    AnchorUnavailableError,
    FileAnchorProvider,
    create_anchor,
    get_anchor_provider,
    verify_anchor,
)
from app.config import get_settings


def _provider(directory: str | None) -> AnchorProvider:
    if directory:
        return FileAnchorProvider(directory)
    return get_anchor_provider()


async def _run(args: argparse.Namespace) -> int:
    settings = get_settings()
    provider = _provider(args.dir)
    engine = create_async_engine(str(settings.database_url), echo=False)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        if args.command == "list":
            for anchor_id in await provider.list_ids():
                print(anchor_id)  # noqa: T201
            return 0
        async with factory() as session:
            if args.command == "create":
                checkpoint = await create_anchor(session, provider)
                print(  # noqa: T201
                    json.dumps(
                        {
                            "anchor_id": checkpoint["anchor_id"],
                            "root": checkpoint["root"],
                            "length": checkpoint["length"],
                            "provider": provider.name,
                        },
                        indent=2,
                    )
                )
                return 0
            result = await verify_anchor(session, provider, args.anchor_id)
            print(json.dumps(result.to_dict(), indent=2))  # noqa: T201
            return 0 if result.ok else 1
    finally:
        await engine.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(description="Anchor and verify the audit hash chain.")
    parser.add_argument("command", choices=["create", "verify", "list"])
    parser.add_argument("--anchor-id", dest="anchor_id", default=None)
    parser.add_argument("--dir", default=None, help="Override AUDIT_ANCHOR_DIR.")
    args = parser.parse_args()
    if args.command == "verify" and not args.anchor_id:
        parser.error("verify requires --anchor-id")
    try:
        return asyncio.run(_run(args))
    except AnchorUnavailableError as exc:
        print(f"anchoring unavailable: {exc}", file=sys.stderr)  # noqa: T201
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
