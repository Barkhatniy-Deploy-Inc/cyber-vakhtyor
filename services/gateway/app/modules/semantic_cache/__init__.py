"""Semantic cache module (stage 5): safe LLM answer reuse for similar prompts.

Public surface:

* :func:`build_namespace` / :func:`is_cacheable_request` /
  :func:`is_cacheable_response` — isolation and cacheability rules.
* :class:`CacheVectorStore` with :class:`RedisNumpyVectorStore` (stock
  ``redis:7.4-alpine`` + NumPy) and :class:`InMemoryVectorStore` fallback.
* :class:`SemanticCacheService` — implementation of ``SemanticCacheProtocol``
  with Prometheus hit/miss/bypass metrics.
"""

from __future__ import annotations

from .keying import (
    MAX_CACHEABLE_TEMPERATURE,
    build_namespace,
    has_bypass_cache_control,
    history_hash,
    is_cacheable_request,
    is_cacheable_response,
    is_multi_turn,
    system_hash,
)
from .service import (
    DEFAULT_SIMILARITY_THRESHOLD,
    DEFAULT_TTL_SECONDS,
    SemanticCacheService,
)
from .vector_store import (
    CacheHit,
    CacheVectorStore,
    InMemoryVectorStore,
    RedisNumpyVectorStore,
)

__all__ = [
    "DEFAULT_SIMILARITY_THRESHOLD",
    "DEFAULT_TTL_SECONDS",
    "MAX_CACHEABLE_TEMPERATURE",
    "CacheHit",
    "CacheVectorStore",
    "InMemoryVectorStore",
    "RedisNumpyVectorStore",
    "SemanticCacheService",
    "build_namespace",
    "has_bypass_cache_control",
    "history_hash",
    "is_cacheable_request",
    "is_cacheable_response",
    "is_multi_turn",
    "system_hash",
]
