"""Controlled in-process tool adapter used by gateway integration tests.

This adapter deliberately has no operating-system, network, or filesystem
access. It records the invocation it received and returns a deterministic
dictionary so tests can prove that only authorized calls reach execution.

It is test-only code and is registered under a name that is not created by
the application automatically.
"""

from __future__ import annotations

from typing import Any

from app.gateway.execution import AdapterContext, register_adapter

DEFAULT_ADAPTER_NAME = "test.recording"

_CALLS: dict[str, list[dict[str, Any]]] = {}


def register_recording_adapter(name: str = DEFAULT_ADAPTER_NAME) -> str:
    """Register (or replace) the recording adapter under ``name``."""

    async def recording_adapter(
        arguments: dict[str, Any], context: AdapterContext
    ) -> dict[str, Any]:
        _CALLS.setdefault(name, []).append(
            {
                "arguments": dict(arguments),
                "tool_id": str(context.tool_id),
                "tool_name": context.tool_name,
                "agent_id": str(context.agent_id),
                "request_id": context.request_id,
            }
        )
        return {"accepted": True, "tool": context.tool_name}

    register_adapter(name, recording_adapter)
    return name


def calls(name: str = DEFAULT_ADAPTER_NAME) -> list[dict[str, Any]]:
    """Return a snapshot of recorded adapter invocations."""

    return list(_CALLS.get(name, []))


def clear_calls(name: str = DEFAULT_ADAPTER_NAME) -> None:
    """Clear recorded invocations for one adapter name."""

    _CALLS[name] = []
