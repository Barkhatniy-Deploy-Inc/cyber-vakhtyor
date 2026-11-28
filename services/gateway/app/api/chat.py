"""OpenAI-compatible chat completions endpoint."""

from __future__ import annotations

from typing import Annotated
from uuid import uuid4

from fastapi import APIRouter, BackgroundTasks, Depends, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from ..core.auth import client_from_request
from ..schemas.chat import ChatCompletionRequest
from ..schemas.context import GatewayContext

router = APIRouter()


class PayloadTooLargeError(Exception):
    """Raised when the request body exceeds the configured limit."""


MAX_REQUEST_ID_LENGTH = 128


def request_id_from_headers(headers: dict[str, str]) -> str:
    """Return a safe request id, never echoing control characters.

    A client-supplied id is useful for tracing, but it becomes a response
    header, so control characters are stripped and the value is bounded.
    """

    supplied = headers.get("x-request-id", "").strip()
    sanitized = "".join(char for char in supplied if char.isprintable())[
        :MAX_REQUEST_ID_LENGTH
    ]
    return sanitized or f"req_{uuid4().hex}"


async def read_limited_body(request: Request, max_bytes: int) -> bytes:
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > max_bytes:
                raise PayloadTooLargeError
        except ValueError:
            pass
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise PayloadTooLargeError
        chunks.append(chunk)
    return b"".join(chunks)


async def parse_chat_request(request: Request) -> ChatCompletionRequest:
    settings = request.app.state.settings
    body = await read_limited_body(request, settings.max_request_body_bytes)
    try:
        return ChatCompletionRequest.model_validate_json(body)
    except ValidationError as exc:
        raise RequestValidationError(exc.errors()) from exc


async def authenticate_request(request: Request) -> None:
    """Reject unauthenticated requests before the body is read or processed."""

    headers = {key.lower(): value for key, value in request.headers.items()}
    client_from_request(request, headers)


@router.post("/v1/chat/completions")
async def chat_completions(
    request: Request,
    background_tasks: BackgroundTasks,
    _authenticated: Annotated[None, Depends(authenticate_request)] = None,
    payload: Annotated[ChatCompletionRequest, Depends(parse_chat_request)] = None,
) -> JSONResponse:
    headers = {key.lower(): value for key, value in request.headers.items()}
    client = client_from_request(request, headers)
    ctx = GatewayContext(
        request_id=request_id_from_headers(headers),
        headers=headers,
        request=payload,
    )
    if client is not None:
        # A valid credential pins the identity and group; header-based group
        # claims are not allowed to override it.
        ctx.user_group = client.user_group
        ctx.headers["x-authenticated-key-id"] = client.key_id
    pipeline = request.app.state.pipeline
    result = await pipeline.execute(ctx, background_tasks)
    return JSONResponse(
        status_code=result.status_code,
        content=result.body,
        headers=result.headers,
    )
