"""Semantic cache service implementing ``SemanticCacheProtocol`` (stage 5).

The service reuses the embedding already computed by ``SecurityPipeline``
(``ctx.prompt_embedding`` from stage 4) — zero extra calls to ``ml-inference``.
``lookup`` runs inside the pre-LLM stage, ``store`` is scheduled as a
background task after the client has been answered, so cache writes never add
latency to the response path.

Every path is counted with Prometheus:

* ``gateway_semantic_cache_requests_total{result="hit|miss|bypass|error"}``
* ``gateway_semantic_cache_saved_llm_calls_total``
"""

from __future__ import annotations

import json
import logging
from typing import Any

import numpy as np
from prometheus_client import CollectorRegistry, Counter
from redis.asyncio import Redis

from ...core.metrics import GatewayMetrics
from ...schemas.context import GatewayContext
from .keying import build_namespace, is_cacheable_request, is_cacheable_response
from .vector_store import (
    CacheHit,
    CacheVectorStore,
    InMemoryVectorStore,
    RedisNumpyVectorStore,
)

logger = logging.getLogger("gateway.semantic_cache")

#: Used when a policy omits the similarity threshold.
DEFAULT_SIMILARITY_THRESHOLD = 0.92

#: Used when a policy omits the per-entry TTL (seconds).
DEFAULT_TTL_SECONDS = 3600


class SemanticCacheService:
    """Safe semantic cache: isolated namespaces, strict cacheability rules.

    Satisfies :class:`app.modules.base.SemanticCacheProtocol` structurally —
    ``lookup`` returns the cached OpenAI-compatible response dict or ``None``,
    ``store`` persists the sanitized response in the background.
    """

    def __init__(
        self,
        *,
        vector_store: CacheVectorStore | None = None,
        redis_client: Redis | None = None,
        metrics: GatewayMetrics | None = None,
        single_turn_only: bool = True,
        registry: CollectorRegistry | None = None,
    ) -> None:
        if vector_store is None:
            if redis_client is not None:
                vector_store = RedisNumpyVectorStore(redis_client)
            else:
                vector_store = InMemoryVectorStore()
        self.vector_store = vector_store
        self.single_turn_only = single_turn_only
        self._registry = (
            registry
            or (metrics.registry if metrics is not None else None)
            or CollectorRegistry()
        )
        self.requests_total = (
            metrics.semantic_cache_requests_total
            if metrics is not None
            else Counter(
                "gateway_semantic_cache_requests_total",
                "Semantic cache lookups by result",
                ("result",),
                registry=self._registry,
            )
        )
        for result in ("hit", "miss", "bypass", "error"):
            self.requests_total.labels(result=result)
        self.saved_llm_calls_total = (
            metrics.semantic_cache_saved_llm_calls_total
            if metrics is not None
            else Counter(
                "gateway_semantic_cache_saved_llm_calls_total",
                "Upstream LLM calls avoided by semantic cache hits",
                registry=self._registry,
            )
        )

    # -- metrics helpers -----------------------------------------------------

    def _count(self, result: str) -> None:
        self.requests_total.labels(result=result).inc()

    # -- policy helpers ------------------------------------------------------

    def _threshold(self, ctx: GatewayContext) -> float:
        threshold = ctx.policy.semantic_cache.similarity_threshold
        if threshold is None:
            return DEFAULT_SIMILARITY_THRESHOLD
        return float(threshold)

    def _ttl(self, ctx: GatewayContext) -> int:
        ttl = ctx.policy.semantic_cache.ttl_seconds
        if ttl is None:
            return DEFAULT_TTL_SECONDS
        return max(1, int(ttl))

    def is_cacheable_request(self, ctx: GatewayContext) -> bool:
        return is_cacheable_request(ctx, single_turn_only=self.single_turn_only)

    # -- protocol: lookup ------------------------------------------------------

    async def lookup(self, ctx: GatewayContext) -> dict[str, Any] | None:
        """Serve a semantically similar previous answer, or ``None``.

        Bypasses (without touching Redis) when the request is not cacheable;
        otherwise searches the isolated namespace for the best cosine match at
        or above the policy threshold.
        """

        if not self.is_cacheable_request(ctx):
            self._count("bypass")
            return None
        namespace = build_namespace(ctx)
        vector = np.asarray(ctx.prompt_embedding, dtype=np.float32)
        try:
            hit: CacheHit | None = await self.vector_store.search(
                namespace, vector, self._threshold(ctx)
            )
        except Exception as error:  # noqa: BLE001 - cache never fails a request
            self._count("error")
            self._log_error("lookup", error)
            return None
        if hit is None:
            self._count("miss")
            return None
        ctx.cache_hit = True
        ctx.cache_similarity = round(hit.similarity, 6)
        self._count("hit")
        self.saved_llm_calls_total.inc()
        return hit.payload

    # -- protocol: store -------------------------------------------------------

    async def store(self, ctx: GatewayContext, response: dict[str, Any]) -> None:
        """Persist a cacheable answer; never raises into the request path."""

        if not self.is_cacheable_request(ctx) or not is_cacheable_response(ctx):
            return
        if not isinstance(response, dict) or not response.get("choices"):
            return
        namespace = build_namespace(ctx)
        vector = np.asarray(ctx.prompt_embedding, dtype=np.float32)
        entry_id = f"{namespace[:8]}_{build_namespace(ctx)}"
        try:
            await self.vector_store.upsert(
                namespace, entry_id, vector, response, self._ttl(ctx)
            )
        except Exception as error:  # noqa: BLE001 - cache writes are best effort
            self._log_error("store", error)

    # -- administration ------------------------------------------------------

    async def clear(self, namespace: str | None = None) -> int:
        """Drop cached entries (one namespace or all); used by ops/tests."""

        return await self.vector_store.clear(namespace)

    @staticmethod
    def _log_error(operation: str, error: Exception) -> None:
        logger.warning(
            json.dumps(
                {
                    "event": "semantic_cache_error",
                    "operation": operation,
                    "error": type(error).__name__,
                },
                separators=(",", ":"),
            )
        )
