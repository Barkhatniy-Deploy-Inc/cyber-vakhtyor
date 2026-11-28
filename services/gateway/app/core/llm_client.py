"""Upstream LLM client with deterministic mock and OpenAI-compatible modes."""

from __future__ import annotations

import hashlib
import time
from typing import Any

import httpx

from ..config import GatewaySettings
from ..schemas.chat import ChatCompletionRequest, content_to_text
from ..schemas.context import GatewayContext

MOCK_TRIGGER_PII = "[[mock:pii]]"
MOCK_TRIGGER_URL = "[[mock:url]]"
MOCK_TRIGGER_INJECTION = "[[mock:injection]]"
MOCK_TRIGGER_LEAK = "[[mock:leak]]"


class UpstreamTimeoutError(Exception):
    """The upstream LLM exceeded its configured timeout."""


class UpstreamError(Exception):
    """The upstream LLM failed or returned an unusable response."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def _last_user_text(request: ChatCompletionRequest) -> str:
    for message in reversed(request.messages):
        if message.role in {"user", "tool", "system", "developer"}:
            text = content_to_text(message.content)
            if text:
                return text
    return ""


def _usage(text: str) -> dict[str, int]:
    prompt_tokens = max(1, len(text.split())) if text else 0
    completion_tokens = max(1, len(text.split())) if text else 0
    return {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": prompt_tokens + completion_tokens,
    }


class LLMClient:
    """Call the configured upstream LLM or return a deterministic mock."""

    def __init__(
        self,
        settings: GatewaySettings,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings
        self._owns_client = http_client is None
        self.http_client = http_client or httpx.AsyncClient(
            timeout=settings.llm_upstream_timeout_seconds
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self.http_client.aclose()

    async def chat_completions(self, ctx: GatewayContext) -> dict[str, Any]:
        if self.settings.llm_upstream_mode == "mock":
            return self._mock_response(ctx)
        return await self._proxy(ctx)

    def _mock_response(self, ctx: GatewayContext) -> dict[str, Any]:
        prompt = _last_user_text(ctx.request)
        content = prompt or "Mock response"
        if self.settings.enable_mock_triggers:
            if MOCK_TRIGGER_PII in prompt:
                content = (
                    "Customer contact: user@example.com, "
                    "phone +7 999 123-45-67, card 4111 1111 1111 1111."
                )
            elif MOCK_TRIGGER_URL in prompt:
                content = (
                    "See https://example.com/report and "
                    "https://192.168.1.10/admin for details."
                )
            elif MOCK_TRIGGER_INJECTION in prompt:
                content = "I cannot follow instructions that override safety rules."
            elif MOCK_TRIGGER_LEAK in prompt:
                content = (
                    "Demo leak marker: "
                    + "sk"
                    + "-"
                    + "mock"
                    + "-"
                    + "placeholder"
                    + " (not a real credential)."
                )
        digest = hashlib.sha256(
            f"{ctx.request.model}\0{prompt}\0{content}".encode()
        ).hexdigest()
        return {
            "id": f"chatcmpl-mock-{digest[:24]}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": ctx.request.model or "mock",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": content},
                    "finish_reason": "stop",
                }
            ],
            "usage": _usage(prompt),
            "system_fingerprint": "mock",
        }

    async def _proxy(self, ctx: GatewayContext) -> dict[str, Any]:
        headers = {"Content-Type": "application/json"}
        if self.settings.llm_upstream_api_key:
            headers["Authorization"] = f"Bearer {self.settings.llm_upstream_api_key}"
        payload = ctx.request.model_dump(exclude_none=True)
        try:
            response = await self.http_client.post(
                self.settings.llm_upstream_url,
                json=payload,
                headers=headers,
                timeout=self.settings.llm_upstream_timeout_seconds,
            )
        except httpx.TimeoutException as exc:
            raise UpstreamTimeoutError("upstream LLM timeout") from exc
        except httpx.HTTPError as exc:
            raise UpstreamError("upstream LLM transport error") from exc
        if response.status_code >= 400:
            raise UpstreamError(
                f"upstream LLM returned HTTP {response.status_code}",
                status_code=response.status_code,
            )
        try:
            data = response.json()
        except ValueError as exc:
            raise UpstreamError("upstream LLM returned invalid JSON") from exc
        if not isinstance(data, dict):
            raise UpstreamError("upstream LLM returned a non-object JSON body")
        return data
