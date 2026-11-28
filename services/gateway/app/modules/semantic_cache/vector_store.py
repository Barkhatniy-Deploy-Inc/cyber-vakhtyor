"""Vector storage for the semantic cache (stage 5).

``RedisNumpyVectorStore`` runs on a stock ``redis:7.4-alpine`` — no RediSearch
module required. Each namespace keeps:

* ``scache:ver:{ns}``   — integer version, ``INCR``-ed on every write/clean;
* ``scache:vecs:{ns}``  — HASH ``entry_id -> float32 vector bytes`` (LRU cap);
* ``scache:order:{ns}`` — LIST of ``entry_id`` in insertion order for eviction;
* ``scache:item:{ns}:{id}`` — JSON answer with its own per-entry TTL.

Search stays under ~2 ms by caching the (version, ids, matrix) triple in the
gateway process: one cheap ``GET scache:ver:{ns}`` decides whether the local
float32 matrix is fresh, and cosine scoring is a single NumPy matmul.

If Redis errors out, every operation transparently falls back to
``InMemoryVectorStore`` (also NumPy-backed) behind a short circuit breaker, so
the cache degrades to a per-process cache instead of adding latency or errors
to the request path.
"""

from __future__ import annotations

import json
import logging
import time
from abc import ABC, abstractmethod
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

import numpy as np
from redis.asyncio import Redis
from redis.exceptions import RedisError

logger = logging.getLogger("gateway.semantic_cache")

#: Upper bound of live vectors per namespace (LRU-evicted beyond this).
DEFAULT_MAX_ENTRIES = 500

#: How long the circuit breaker skips Redis after a failure, in seconds.
DEFAULT_BREAKER_SECONDS = 30.0

KEY_PREFIX = "scache"


@dataclass(frozen=True)
class CacheHit:
    """One semantic-cache match: stored payload plus cosine similarity."""

    entry_id: str
    similarity: float
    payload: dict[str, Any]


def normalized(vector: Any) -> np.ndarray:
    """float32 unit-length vector for dot-product == cosine scoring."""

    array = np.asarray(vector, dtype=np.float32).reshape(-1)
    norm = float(np.linalg.norm(array))
    if norm <= np.finfo(np.float32).tiny:
        return array
    return array / norm


class CacheVectorStore(ABC):
    """Abstract async interface used by :class:`SemanticCacheService`."""

    @abstractmethod
    async def search(
        self, namespace: str, vector: np.ndarray, threshold: float
    ) -> CacheHit | None:
        """Return the best entry with ``cosine >= threshold`` or ``None``."""

    @abstractmethod
    async def upsert(
        self,
        namespace: str,
        entry_id: str,
        vector: np.ndarray,
        payload: dict[str, Any],
        ttl_sec: int,
    ) -> None:
        """Insert/replace one entry with a per-entry TTL in seconds."""

    @abstractmethod
    async def clear(self, namespace: str | None = None) -> int:
        """Drop one namespace (or all) and return how many entries went."""


@dataclass
class _MemoryEntry:
    vector: np.ndarray
    payload: dict[str, Any]
    expires_at: float


class InMemoryVectorStore(CacheVectorStore):
    """NumPy store kept inside the gateway process.

    Used as the Redis-failure fallback and in tests/development; entries are
    TTL-expiring and LRU-capped exactly like the Redis variant.
    """

    def __init__(self, *, max_entries: int = DEFAULT_MAX_ENTRIES) -> None:
        self.max_entries = max_entries
        self._namespaces: dict[str, OrderedDict[str, _MemoryEntry]] = {}

    def _live(self, namespace: str) -> OrderedDict[str, _MemoryEntry]:
        entries = self._namespaces.get(namespace)
        if entries is None:
            return OrderedDict()
        now = time.monotonic()
        for entry_id in [
            entry_id for entry_id, entry in entries.items() if entry.expires_at <= now
        ]:
            del entries[entry_id]
        return entries

    async def search(
        self, namespace: str, vector: np.ndarray, threshold: float
    ) -> CacheHit | None:
        entries = self._live(namespace)
        if not entries:
            return None
        query = normalized(vector)
        ids = list(entries)
        matrix = np.stack([entries[entry_id].vector for entry_id in ids])
        scores = matrix @ query
        best_idx = int(np.argmax(scores))
        score = float(scores[best_idx])
        if score < threshold:
            return None
        entry_id = ids[best_idx]
        return CacheHit(
            entry_id=entry_id,
            similarity=score,
            payload=entries[entry_id].payload,
        )

    async def upsert(
        self,
        namespace: str,
        entry_id: str,
        vector: np.ndarray,
        payload: dict[str, Any],
        ttl_sec: int,
    ) -> None:
        entries = self._namespaces.setdefault(namespace, OrderedDict())
        entries[entry_id] = _MemoryEntry(
            vector=normalized(vector),
            payload=payload,
            expires_at=time.monotonic() + max(1, ttl_sec),
        )
        entries.move_to_end(entry_id)
        while len(entries) > self.max_entries:
            entries.popitem(last=False)

    async def clear(self, namespace: str | None = None) -> int:
        if namespace is None:
            removed = sum(len(entries) for entries in self._namespaces.values())
            self._namespaces.clear()
            return removed
        entries = self._namespaces.pop(namespace, None)
        return len(entries) if entries else 0


@dataclass
class _NamespaceIndex:
    version: int
    ids: list[str]
    matrix: np.ndarray


class RedisNumpyVectorStore(CacheVectorStore):
    """Redis-backed NumPy cosine store with a local matrix cache.

    :param redis: an ``redis.asyncio.Redis`` client (e.g. ``RedisPool.client``).
    :param max_entries: LRU cap of vectors per namespace.
    :param fallback: store used while the breaker is open; defaults to a
        process-local :class:`InMemoryVectorStore`.
    """

    def __init__(
        self,
        redis: Redis,
        *,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        fallback: CacheVectorStore | None = None,
        breaker_seconds: float = DEFAULT_BREAKER_SECONDS,
    ) -> None:
        self._redis = redis
        self.max_entries = max_entries
        if fallback is None:
            fallback = InMemoryVectorStore(max_entries=max_entries)
        self._fallback = fallback
        self.breaker_seconds = breaker_seconds
        self._breaker_until = 0.0
        self._local: dict[str, _NamespaceIndex] = {}

    # -- key helpers ---------------------------------------------------------

    @staticmethod
    def _ver_key(namespace: str) -> str:
        return f"{KEY_PREFIX}:ver:{namespace}"

    @staticmethod
    def _vecs_key(namespace: str) -> str:
        return f"{KEY_PREFIX}:vecs:{namespace}"

    @staticmethod
    def _order_key(namespace: str) -> str:
        return f"{KEY_PREFIX}:order:{namespace}"

    @staticmethod
    def _item_key(namespace: str, entry_id: str) -> str:
        return f"{KEY_PREFIX}:item:{namespace}:{entry_id}"

    def _breaker_open(self) -> bool:
        return time.monotonic() < self._breaker_until

    def _trip_breaker(self, operation: str, error: Exception) -> None:
        self._breaker_until = time.monotonic() + self.breaker_seconds
        logger.warning(
            json.dumps(
                {
                    "event": "semantic_cache_redis_unavailable",
                    "operation": operation,
                    "error": type(error).__name__,
                },
                separators=(",", ":"),
            )
        )

    # -- read path -----------------------------------------------------------

    async def search(
        self, namespace: str, vector: np.ndarray, threshold: float
    ) -> CacheHit | None:
        if self._breaker_open():
            return await self._fallback.search(namespace, vector, threshold)
        try:
            return await self._search(namespace, vector, threshold)
        except (RedisError, OSError, TimeoutError) as error:
            self._trip_breaker("search", error)
            return await self._fallback.search(namespace, vector, threshold)

    async def _search(
        self, namespace: str, vector: np.ndarray, threshold: float
    ) -> CacheHit | None:
        raw_version = await self._redis.get(self._ver_key(namespace))
        if raw_version is None:
            self._local.pop(namespace, None)
            return None
        version = int(raw_version)
        index = self._local.get(namespace)
        if index is None or index.version != version:
            index = await self._rebuild(namespace, version)
        if index is None or index.matrix.size == 0:
            return None
        query = normalized(vector)
        if query.shape != index.matrix.shape[1:]:
            self._local.pop(namespace, None)
            return None
        scores = index.matrix @ query
        best_idx = int(np.argmax(scores))
        score = float(scores[best_idx])
        if score < threshold:
            return None
        entry_id = index.ids[best_idx]
        raw_item = await self._redis.get(self._item_key(namespace, entry_id))
        if raw_item is None:
            # Per-entry TTL expired before the index did: self-clean and miss.
            await self._evict(namespace, entry_id)
            return None
        try:
            payload = json.loads(raw_item)
        except ValueError:
            await self._evict(namespace, entry_id)
            return None
        if not isinstance(payload, dict):
            await self._evict(namespace, entry_id)
            return None
        return CacheHit(entry_id=entry_id, similarity=score, payload=payload)

    async def _rebuild(self, namespace: str, version: int) -> _NamespaceIndex | None:
        """Re-materialize the local float32 matrix from ``scache:vecs:{ns}``."""

        stored = await self._redis.hgetall(self._vecs_key(namespace))
        if stored is None:
            self._local.pop(namespace, None)
            return None
        ids: list[str] = []
        rows: list[np.ndarray] = []
        for raw_id, raw_vector in stored.items():
            entry_id = raw_id.decode() if isinstance(raw_id, bytes) else str(raw_id)
            blob = (
                raw_vector
                if isinstance(raw_vector, bytes)
                else bytes(raw_vector, "latin-1")
            )
            if len(blob) % 4:
                continue
            vector = np.frombuffer(blob, dtype=np.float32)
            if vector.size == 0:
                continue
            ids.append(entry_id)
            rows.append(vector)
        if ids:
            matrix = np.stack(rows)
            norms = np.linalg.norm(matrix, axis=1, keepdims=True)
            matrix = matrix / np.maximum(norms, np.finfo(np.float32).tiny)
        else:
            matrix = np.empty((0, 0), dtype=np.float32)
        index = _NamespaceIndex(version=version, ids=ids, matrix=matrix)
        self._local[namespace] = index
        return index

    # -- write path ----------------------------------------------------------

    async def upsert(
        self,
        namespace: str,
        entry_id: str,
        vector: np.ndarray,
        payload: dict[str, Any],
        ttl_sec: int,
    ) -> None:
        if self._breaker_open():
            await self._fallback.upsert(namespace, entry_id, vector, payload, ttl_sec)
            return
        try:
            await self._upsert(namespace, entry_id, vector, payload, ttl_sec)
        except (RedisError, OSError, TimeoutError) as error:
            self._trip_breaker("upsert", error)
            await self._fallback.upsert(namespace, entry_id, vector, payload, ttl_sec)

    async def _upsert(
        self,
        namespace: str,
        entry_id: str,
        vector: np.ndarray,
        payload: dict[str, Any],
        ttl_sec: int,
    ) -> None:
        ttl = max(1, int(ttl_sec))
        unit = normalized(vector)
        order_key = self._order_key(namespace)
        pipe = self._redis.pipeline(transaction=False)
        pipe.hset(self._vecs_key(namespace), entry_id, unit.tobytes())
        pipe.setex(self._item_key(namespace, entry_id), ttl, json.dumps(payload))
        pipe.lrem(order_key, 0, entry_id)
        pipe.lpush(order_key, entry_id)
        pipe.lrange(order_key, self.max_entries, -1)
        pipe.ltrim(order_key, 0, self.max_entries - 1)
        pipe.incr(self._ver_key(namespace))
        _, _, _, _, evicted, _, _ = await pipe.execute()
        if evicted:
            await self._remove_entries(namespace, evicted, bump_version=False)
        self._local.pop(namespace, None)

    async def _evict(self, namespace: str, entry_id: str) -> None:
        await self._remove_entries(namespace, [entry_id], bump_version=True)

    async def _remove_entries(
        self, namespace: str, entry_ids: list[Any], *, bump_version: bool
    ) -> None:
        decoded = [
            raw.decode() if isinstance(raw, bytes) else str(raw) for raw in entry_ids
        ]
        if not decoded:
            return
        pipe = self._redis.pipeline(transaction=False)
        pipe.hdel(self._vecs_key(namespace), *decoded)
        for entry_id in decoded:
            pipe.lrem(self._order_key(namespace), 0, entry_id)
            pipe.delete(self._item_key(namespace, entry_id))
        if bump_version:
            pipe.incr(self._ver_key(namespace))
        await pipe.execute()
        self._local.pop(namespace, None)

    # -- administration --------------------------------------------------------

    async def clear(self, namespace: str | None = None) -> int:
        try:
            if namespace is None:
                return await self._clear_all()
            return await self._clear_namespace(namespace)
        except (RedisError, OSError, TimeoutError) as error:
            self._trip_breaker("clear", error)
            return await self._fallback.clear(namespace)

    async def _clear_namespace(self, namespace: str) -> int:
        stored = await self._redis.hgetall(self._vecs_key(namespace))
        removed = len(stored or {})
        keys = [
            self._ver_key(namespace),
            self._vecs_key(namespace),
            self._order_key(namespace),
        ]
        async for item_key in self._redis.scan_iter(
            match=f"{KEY_PREFIX}:item:{namespace}:*", count=200
        ):
            keys.append(item_key)
        await self._redis.delete(*keys)
        self._local.pop(namespace, None)
        return removed

    async def _clear_all(self) -> int:
        removed = 0
        namespaces: list[str] = []
        async for ver_key in self._redis.scan_iter(
            match=f"{KEY_PREFIX}:ver:*", count=200
        ):
            name = ver_key.decode() if isinstance(ver_key, bytes) else ver_key
            namespaces.append(name.removeprefix(f"{KEY_PREFIX}:ver:"))
        for namespace in namespaces:
            removed += await self._clear_namespace(namespace)
        return removed
