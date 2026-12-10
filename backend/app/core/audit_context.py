"""Request-scoped audit channel marker.

MCP and the direct gateway share one pipeline and one audit trail, so the transport
that produced a row is recorded here rather than threaded through every gateway
helper or added as a column. The variable is task-local: concurrent requests cannot
inherit each other's value.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

__all__ = ["audit_channel", "current_audit_channel"]

_channel: ContextVar[str | None] = ContextVar("agentshield_audit_channel", default=None)


def current_audit_channel() -> str | None:
    """The transport label for the current request, or None when unlabelled."""
    return _channel.get()


@contextmanager
def audit_channel(name: str) -> Iterator[None]:
    token = _channel.set(name)
    try:
        yield
    finally:
        _channel.reset(token)
