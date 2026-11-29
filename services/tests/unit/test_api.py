"""HTTP contract tests for the OpenAI-compatible chat endpoint."""

from __future__ import annotations

import httpx
import pytest
from app.api.chat import (
    MAX_REQUEST_ID_LENGTH,
    PayloadTooLargeError,
    read_limited_body,
    request_id_from_headers,
)
from app.main import create_app
from gateway_support import app_with_lifespan, client, make_settings


class StreamRequest:
    def __init__(self, chunks: list[bytes], headers: dict[str, str] | None = None):
        self.chunks = chunks
        self.headers = headers or {}

    async def stream(self):
        for chunk in self.chunks:
            yield chunk


@pytest.mark.asyncio
async def test_read_limited_body_accepts_boundary_and_rejects_overflow():
    request = StreamRequest([b"12345", b"67890"])
    assert await read_limited_body(request, 10) == b"1234567890"

    with pytest.raises(PayloadTooLargeError):
        await read_limited_body(StreamRequest([b"12345", b"678901"]), 10)

    oversized_header = StreamRequest([], {"content-length": "11"})
    with pytest.raises(PayloadTooLargeError):
        await read_limited_body(oversized_header, 10)

    invalid_header = StreamRequest([b"ok"], {"content-length": "bad"})
    assert await read_limited_body(invalid_header, 10) == b"ok"


def test_request_id_from_headers_sanitizes_and_bounds_client_values():
    assert request_id_from_headers({}).startswith("req_")
    assert request_id_from_headers({"x-request-id": "client-1"}) == "client-1"
    assert request_id_from_headers({"x-request-id": "  client-2  "}) == "client-2"
    assert request_id_from_headers({"x-request-id": "\x00\x01"}).startswith("req_")
    long_id = "x" * (MAX_REQUEST_ID_LENGTH + 50)
    assert (
        len(request_id_from_headers({"x-request-id": long_id})) == MAX_REQUEST_ID_LENGTH
    )


@pytest.mark.asyncio
async def test_payload_too_large_returns_openai_413():
    settings = make_settings(max_request_body_bytes=32)
    async with app_with_lifespan(settings) as app, client(app) as c:
        response = await c.post(
            "/v1/chat/completions",
            headers={"X-Request-Id": "req-large"},
            json={"messages": [{"role": "user", "content": "x" * 100}]},
        )
    assert response.status_code == 413
    assert response.headers["X-Request-Id"] == "req-large"
    assert response.json()["error"]["code"] == "payload_too_large"


@pytest.mark.asyncio
async def test_chunked_oversized_body_returns_413():
    settings = make_settings(max_request_body_bytes=32)
    async with app_with_lifespan(settings) as app, client(app) as c:

        async def chunks():
            yield b'{"messages":[{"role":"user","content":"'
            yield b"x" * 100
            yield b'"}]}'

        response = await c.post(
            "/v1/chat/completions",
            headers={"Content-Type": "application/json"},
            content=chunks(),
        )
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "payload_too_large"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload",
    [
        b"not json",
        b"{}",
        b'{"messages": []}',
    ],
)
async def test_invalid_chat_payloads_return_422(payload):
    async with app_with_lifespan() as app, client(app) as c:
        response = await c.post(
            "/v1/chat/completions",
            content=payload,
            headers={"Content-Type": "application/json"},
        )
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_openapi_documents_chat_json_body_as_messages_array_with_example():
    async with app_with_lifespan() as app, client(app) as c:
        response = await c.get("/openapi.json")

    assert response.status_code == 200
    operation = response.json()["paths"]["/v1/chat/completions"]["post"]
    request_body = operation["requestBody"]
    assert request_body["required"] is True
    media_type = request_body["content"]["application/json"]
    schema = media_type["schema"]
    assert schema["properties"]["messages"]["type"] == "array"
    assert media_type["example"]["messages"] == [
        {"role": "user", "content": "Explain what Docker Compose does"}
    ]


@pytest.mark.asyncio
async def test_client_request_id_is_echoed_and_mock_response_is_openai_shaped():
    settings = make_settings(allow_header_group_override=True)
    async with app_with_lifespan(settings) as app, client(app) as c:
        response = await c.post(
            "/v1/chat/completions",
            headers={"X-Request-Id": "client-trace-1", "X-User-Group": "employee"},
            json={
                "messages": [{"role": "user", "content": "ping"}],
                "model": "mock",
                "tools": [{"type": "function", "function": {"name": "lookup"}}],
            },
        )
    assert response.status_code == 200
    assert response.headers["X-Request-Id"] == "client-trace-1"
    assert response.headers["X-Cache-Status"] in {"HIT", "MISS", "BYPASS"}
    assert response.headers["X-Security-Action"] == "allow"
    body = response.json()
    assert body["object"] == "chat.completion"
    assert body["choices"][0]["message"]["content"] == "ping"


@pytest.mark.asyncio
async def test_ready_without_lifespan_fails_closed_but_health_works():
    app = create_app(make_settings())
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        assert (await c.get("/health")).status_code == 200
        assert (await c.get("/ready")).status_code == 503
