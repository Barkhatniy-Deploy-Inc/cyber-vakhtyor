"""Fast embedding-based topic guardrails implementing TopicRailsProtocol.

Instead of an LLM-based rails model inside the request path, each group's
denied topics are embedded lazily (one batched call per group/version) and
compared against the already-computed ``ctx.prompt_embedding`` with cosine
similarity - a handful of dot products, well under 0.2 ms.
"""

from __future__ import annotations

import asyncio
import logging
import math
from collections import OrderedDict
from typing import Any

from ...schemas.context import GatewayContext, SecurityDecision

logger = logging.getLogger("gateway.topic_rails")

MAX_CACHED_MATRICES = 64


def _normalize(vector: list[float]) -> list[float] | None:
    try:
        values = [float(value) for value in vector]
    except (TypeError, ValueError):
        return None
    norm = math.sqrt(sum(value * value for value in values))
    if norm <= 1e-12:
        return None
    return [value / norm for value in values]


class EmbeddingTopicRails:
    """Block prompts whose embedding matches a group-denied topic."""

    def __init__(self, ml_client: Any | None, *, build_timeout: float = 2.0) -> None:
        self.ml_client = ml_client
        self.build_timeout = build_timeout
        self._matrices: OrderedDict[tuple[str, int], list[tuple[str, list[float]]]]
        self._matrices = OrderedDict()
        self._locks: dict[tuple[str, int], asyncio.Lock] = {}

    async def check(self, ctx: GatewayContext) -> SecurityDecision:
        rails = ctx.policy.topic_rails
        if not rails.enabled:
            return self._allow("disabled")
        topics = rails.effective_topics
        if not topics:
            return self._allow("no_denied_topics")
        if not ctx.prompt_embedding:
            # Without a vector there is no cheap semantic signal; the prompt
            # filter already inspected the raw text. The allow is explicit
            # but degraded, so the pipeline mirrors it into an audit entry.
            return self._degraded_allow("no_embedding", "missing_embedding")
        matrix = await self._topic_matrix(ctx.user_group, ctx.policy.version, topics)
        if matrix is None:
            return self._degraded_allow("embeddings_unavailable", "ml_unavailable")
        prompt_vector = _normalize(ctx.prompt_embedding)
        if prompt_vector is None:
            return self._degraded_allow("invalid_embedding", "invalid_embedding")
        best_topic: str | None = None
        best_score = -1.0
        for topic, topic_vector in matrix:
            if len(topic_vector) != len(prompt_vector):
                continue
            score = sum(a * b for a, b in zip(topic_vector, prompt_vector, strict=True))
            if score > best_score:
                best_score = score
                best_topic = topic
        if best_topic is not None and best_score >= rails.similarity_threshold:
            return SecurityDecision(
                module="topic_rails",
                action="block",
                reason="denied_topic_for_group",
                score=best_score,
                http_status=403,
                metadata={"topic": best_topic, "group": ctx.user_group},
            )
        return SecurityDecision(
            module="topic_rails",
            action="allow",
            reason="no_denied_topic_match",
            score=max(0.0, best_score),
        )

    @staticmethod
    def _allow(reason: str) -> SecurityDecision:
        return SecurityDecision(module="topic_rails", action="allow", reason=reason)

    @staticmethod
    def _degraded_allow(reason: str, degraded: str) -> SecurityDecision:
        return SecurityDecision(
            module="topic_rails",
            action="allow",
            reason=reason,
            metadata={"degraded": degraded},
        )

    async def _topic_matrix(
        self, group_id: str, version: int, topics: list[str]
    ) -> list[tuple[str, list[float]]] | None:
        key = (group_id, version)
        cached = self._matrices.get(key)
        if cached is not None:
            self._matrices.move_to_end(key)
            return cached
        if self.ml_client is None:
            return None
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            cached = self._matrices.get(key)
            if cached is not None:
                self._matrices.move_to_end(key)
                return cached
            try:
                vectors = await asyncio.wait_for(
                    asyncio.gather(
                        *(self.ml_client.get_embedding(topic) for topic in topics)
                    ),
                    timeout=self.build_timeout,
                )
            except Exception:  # noqa: BLE001 - topic rails fail-open on ML errors
                return None
            matrix: list[tuple[str, list[float]]] = []
            for topic, vector in zip(topics, vectors, strict=True):
                if isinstance(vector, list):
                    normalized = _normalize(vector)
                    if normalized is not None:
                        matrix.append((topic, normalized))
            if not matrix:
                return None
            self._matrices[key] = matrix
            self._locks.pop(key, None)
            while len(self._matrices) > MAX_CACHED_MATRICES:
                self._matrices.popitem(last=False)
            return matrix

    def invalidate(self, group_id: str | None = None) -> int:
        """Drop cached topic matrices (all groups or one group)."""

        if group_id is None:
            removed = len(self._matrices)
            self._matrices.clear()
            self._locks.clear()
            return removed
        removed = 0
        for key in [k for k in self._matrices if k[0] == group_id]:
            self._matrices.pop(key, None)
            removed += 1
        for key in [k for k in self._locks if k[0] == group_id]:
            self._locks.pop(key, None)
        return removed
