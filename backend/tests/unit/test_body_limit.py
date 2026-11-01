"""Request size limit tests for declared and streamed request bodies."""

from __future__ import annotations

import pytest
from starlette.types import Message, Scope

from app.core.middleware import RequestBodyLimitMiddleware


async def _invoke(chunks: list[bytes], headers: list[tuple[bytes, bytes]]) -> list[Message]:
    messages: list[Message] = []

    async def endpoint(scope: Scope, receive, send) -> None:
        await receive()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async def receive() -> Message:
        if chunks:
            chunk = chunks.pop(0)
            return {"type": "http.request", "body": chunk, "more_body": bool(chunks)}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: Message) -> None:
        messages.append(message)

    app = RequestBodyLimitMiddleware(endpoint, max_body_bytes=4)
    scope: Scope = {"type": "http", "method": "POST", "path": "/", "headers": headers}
    await app(scope, receive, send)
    return messages


@pytest.mark.asyncio
async def test_declared_oversized_body_is_rejected() -> None:
    messages = await _invoke([b"12345"], [(b"content-length", b"5")])
    assert messages[0]["status"] == 413


@pytest.mark.asyncio
async def test_lengthless_chunked_oversized_body_is_rejected() -> None:
    messages = await _invoke([b"123", b"45"], [(b"transfer-encoding", b"chunked")])
    assert messages[0]["status"] == 413


@pytest.mark.asyncio
async def test_body_at_limit_without_content_length_reaches_endpoint() -> None:
    messages = await _invoke([b"1234"], [])
    assert messages[0]["status"] == 200
