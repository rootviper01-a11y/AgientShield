"""Controlled execution engine.

Only tools with an explicitly registered server-side adapter can execute.
The gateway never evaluates arbitrary code, shell commands, or URLs from tool
arguments. Unknown adapters fail closed and are recorded as FAILED.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from app.config import get_settings
from app.models.tool import Tool
from app.models.tool_execution import ToolExecutionStatus

__all__ = [
    "AdapterContext",
    "ExecutionOutcome",
    "execute_tool",
    "register_adapter",
    "registered_adapters",
]

Adapter = Callable[[dict[str, Any], "AdapterContext"], Awaitable[dict[str, Any]]]


@dataclass(slots=True)
class AdapterContext:
    tool_id: uuid.UUID
    tool_name: str
    organization_id: uuid.UUID | None
    agent_id: uuid.UUID
    request_id: str | None
    arguments: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ExecutionOutcome:
    status: ToolExecutionStatus
    result_hash: str | None
    error_code: str | None
    # The adapter's result body, returned to the authorized caller only. It is
    # never persisted (only result_hash is) and never logged. None on failure.
    result: dict[str, Any] | None = None


_ADAPTERS: dict[str, Adapter] = {}


def register_adapter(name: str, adapter: Adapter) -> None:
    """Register a trusted in-process adapter by name."""
    if not name or len(name) > 100:
        raise ValueError("Adapter names must be 1-100 characters.")
    _ADAPTERS[name] = adapter


def registered_adapters() -> frozenset[str]:
    return frozenset(_ADAPTERS)


async def _echo_adapter(arguments: dict[str, Any], context: AdapterContext) -> dict[str, Any]:
    """Built-in side-effect-free adapter used for safe end-to-end verification."""
    return {"echo": arguments}


register_adapter("echo", _echo_adapter)


def _hash_result(result: dict[str, Any]) -> str:
    serialized = json.dumps(result, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


async def execute_tool(
    tool: Tool, arguments: dict[str, Any], context: AdapterContext
) -> ExecutionOutcome:
    adapter_name = tool.adapter or tool.name
    adapter = _ADAPTERS.get(adapter_name)
    if adapter is None:
        return ExecutionOutcome(
            status=ToolExecutionStatus.FAILED,
            result_hash=None,
            error_code="ADAPTER_NOT_CONFIGURED",
        )
    timeout = get_settings().gateway_execution_timeout_seconds
    try:
        result = await asyncio.wait_for(adapter(arguments, context), timeout=timeout)
    except TimeoutError:
        return ExecutionOutcome(
            status=ToolExecutionStatus.FAILED,
            result_hash=None,
            error_code="ADAPTER_TIMEOUT",
        )
    except Exception:
        # Exception text may contain secrets or raw arguments; never persist it.
        return ExecutionOutcome(
            status=ToolExecutionStatus.FAILED,
            result_hash=None,
            error_code="ADAPTER_ERROR",
        )
    if not isinstance(result, dict):
        return ExecutionOutcome(
            status=ToolExecutionStatus.FAILED,
            result_hash=None,
            error_code="ADAPTER_INVALID_RESULT",
        )
    return ExecutionOutcome(
        status=ToolExecutionStatus.SUCCEEDED,
        result_hash=_hash_result(result),
        error_code=None,
        result=result,
    )
