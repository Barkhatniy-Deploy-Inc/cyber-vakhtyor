"""OpenAI-compatible request, response, and error schemas."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ChatMessage(BaseModel):
    """A single OpenAI chat message.

    ``extra="allow"`` intentionally preserves agentic fields such as
    ``tool_call_id`` and ``name`` that clients may send.
    """

    role: str
    content: str | list[dict[str, Any]] | None = None

    model_config = ConfigDict(extra="allow")


class ChatCompletionRequest(BaseModel):
    """OpenAI-compatible chat completion request.

    Unknown top-level fields are preserved so that tools, tool_choice, response
    format, and vendor extensions survive the proxy hop.
    """

    messages: list[ChatMessage] = Field(min_length=1)
    model: str = "mock"
    temperature: float | None = None
    max_tokens: int | None = None
    stream: bool = False
    user: str | None = None

    model_config = ConfigDict(
        extra="allow",
        json_schema_extra={
            "examples": [
                {
                    "model": "mock",
                    "messages": [
                        {"role": "user", "content": "Explain what Docker Compose does"}
                    ],
                }
            ]
        },
    )


class ErrorDetail(BaseModel):
    message: str
    type: str = "gateway_error"
    param: str | None = None
    code: str | None = None
    request_id: str | None = None


class GatewayErrorResponse(BaseModel):
    error: ErrorDetail


def openai_error(
    message: str,
    *,
    error_type: str = "gateway_error",
    code: str | None = None,
    request_id: str | None = None,
    param: str | None = None,
) -> dict[str, Any]:
    """Return a serialisable OpenAI-compatible error envelope."""

    return GatewayErrorResponse(
        error=ErrorDetail(
            message=message,
            type=error_type,
            param=param,
            code=code,
            request_id=request_id,
        )
    ).model_dump()


def content_to_text(content: str | list[dict[str, Any]] | None) -> str:
    """Flatten text content from a string or multimodal content list."""

    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return ""
    parts: list[str] = []
    for part in content:
        if not isinstance(part, dict):
            continue
        text = part.get("text")
        if isinstance(text, str):
            parts.append(text)
    return "\n".join(parts)


def extract_request_text(messages: list[ChatMessage]) -> str:
    """Extract text that security modules should inspect.

    User, system, developer, and tool messages are included; assistant turns
    are excluded because they are not untrusted input. The result is stable for
    hashing and auditing.
    """

    inspected_roles = {"user", "system", "developer", "tool"}
    texts = [
        text
        for message in messages
        if message.role in inspected_roles
        for text in (content_to_text(message.content),)
        if text
    ]
    return "\n".join(texts)
