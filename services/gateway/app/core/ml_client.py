"""Async client for the local ``ml-inference`` service."""

from __future__ import annotations

from typing import Any

import httpx


class MLClient:
    """Small fail-open client for embeddings and prompt-injection scoring.

    ML inference is an optimization/security signal, not a hard dependency of
    the proxy. Transport errors return ``None`` so the caller can continue with
    no-op behavior while readiness separately reports the dependency state.
    """

    def __init__(
        self,
        base_url: str,
        *,
        timeout_seconds: float = 2.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self._owns_client = http_client is None
        self.http_client = http_client or httpx.AsyncClient(
            base_url=self.base_url, timeout=timeout_seconds
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self.http_client.aclose()

    async def get_embedding(self, text: str) -> list[float] | None:
        payload = await self._post("/v1/embeddings", {"text": text})
        if payload is None:
            return None
        embedding = payload.get("embedding")
        if not isinstance(embedding, list) or not embedding:
            return None
        try:
            return [float(value) for value in embedding]
        except (TypeError, ValueError):
            return None

    async def get_embeddings(self, texts: list[str]) -> list[list[float]] | None:
        payload = await self._post("/v1/embeddings", {"texts": texts})
        if payload is None:
            return None
        embeddings = payload.get("embeddings")
        if not isinstance(embeddings, list) or len(embeddings) != len(texts):
            return None
        try:
            result = [[float(value) for value in row] for row in embeddings]
        except (TypeError, ValueError):
            return None
        return result if all(result) else None

    async def detect_prompt_injection(self, text: str) -> bool | None:
        detected, _mock, _score = await self.detect_prompt_injection_verdict(text)
        return detected

    async def detect_prompt_injection_verdict(
        self, text: str
    ) -> tuple[bool | None, bool, float | None]:
        """Return ``(detected, mock, score)``; ``None`` means unknown.

        The score is optional for compatibility with older inference services.
        When supplied, it must be a finite number in the classifier's [0, 1]
        range; malformed scores are represented as an unknown verdict.
        """

        payload = await self._post("/v1/detect/prompt-injection", {"text": text})
        if payload is None:
            return None, False, None
        detected = payload.get("detected")
        if not isinstance(detected, bool):
            return None, False, None
        score = payload.get("score")
        if score is None:
            return detected, bool(payload.get("mock", False)), None
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            return None, bool(payload.get("mock", False)), None
        score = float(score)
        if not 0.0 <= score <= 1.0:
            return None, bool(payload.get("mock", False)), None
        return detected, bool(payload.get("mock", False)), score

    async def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any] | None:
        try:
            response = await self.http_client.post(
                path, json=body, timeout=self.timeout_seconds
            )
        except httpx.HTTPError:
            return None
        if response.status_code != 200:
            return None
        try:
            payload = response.json()
        except ValueError:
            return None
        return payload if isinstance(payload, dict) else None
