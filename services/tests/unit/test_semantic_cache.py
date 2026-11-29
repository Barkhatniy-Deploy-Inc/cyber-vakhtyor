"""Unit tests for the stage-5 semantic cache: keying, vector store, service.

Covers the exit-gate matrix from docs/05_5_semantic_cache.md §4:
exact repeat hit, paraphrase hit, dissimilar miss, group/model/system
isolation, PII response exclusion, Cache-Control bypass, and TTL expiry with
self-cleaning of the stale index entry. The pipeline tests inject the real
SemanticCacheService into the untouched SecurityPipeline to prove it satisfies
``SemanticCacheProtocol`` end to end.
"""

from __future__ import annotations

import hashlib
import math
from typing import Any

import pytest
from app.core.metrics import GatewayMetrics
from app.core.pipeline import SecurityPipeline
from app.modules.semantic_cache import (
    InMemoryVectorStore,
    RedisNumpyVectorStore,
    SemanticCacheService,
    build_namespace,
    has_bypass_cache_control,
    history_hash,
    is_cacheable_request,
    is_cacheable_response,
    is_multi_turn,
    system_hash,
)
from app.schemas.context import GatewayContext, SecurityDecision
from app.schemas.policy import PolicyProfile
from gateway_support import make_context, make_settings
from prometheus_client import CollectorRegistry
from redis.exceptions import RedisError


def chat_response(content: str = "cached answer") -> dict[str, Any]:
    return {
        "id": "chatcmpl-cache",
        "object": "chat.completion",
        "created": 1,
        "model": "mock",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 2, "completion_tokens": 3, "total_tokens": 5},
    }


def unit_vector(angle_rad: float) -> list[float]:
    """2-D unit vector; dot product of two of them is their cosine."""

    return [math.cos(angle_rad), math.sin(angle_rad)]


def sample(
    registry: CollectorRegistry, name: str, labels: dict[str, str] | None = None
) -> float:
    """Read one counter value out of a private CollectorRegistry."""

    total = 0.0
    for collected in registry.collect():
        for metric in collected.samples:
            if metric.name != name:
                continue
            if labels and any(metric.labels.get(k) != v for k, v in labels.items()):
                continue
            total += metric.value
    return total


# ---------------------------------------------------------------------------
# keying.py — namespace isolation and cacheability rules
# ---------------------------------------------------------------------------


def test_namespace_isolated_by_user_group_model_system():
    base = make_context(
        request={
            "model": "gpt-mini",
            "messages": [
                {"role": "system", "content": "You are IT support."},
                {"role": "user", "content": "how do I reset my password?"},
            ],
        },
        user_group="admin",
    )
    same = build_namespace(base)
    assert same == build_namespace(base)
    assert len(same) == 24

    other_group = base.model_copy(update={"user_group": "guest"})
    assert build_namespace(other_group) != same

    other_user = base.model_copy(update={"user_id": "another-account"})
    assert build_namespace(other_user) != same

    # Accounts sharing one policy group must never share cached user data.
    same_scope_other_account = make_context(
        request={
            "model": "gpt-mini",
            "messages": [
                {"role": "system", "content": "You are IT support."},
                {"role": "user", "content": "how do I reset my password?"},
            ],
        },
        user_id="different-account",
        user_group="admin",
    )
    assert build_namespace(same_scope_other_account) != same

    other_model = make_context(
        request={
            "model": "other",
            "messages": [m.model_dump() for m in base.request.messages],
        },
        user_group="admin",
    )
    assert build_namespace(other_model) != same

    other_system = make_context(
        request={
            "model": "gpt-mini",
            "messages": [
                {"role": "system", "content": "You are HR."},
                {"role": "user", "content": "how do I reset my password?"},
            ],
        },
        user_group="admin",
    )
    assert build_namespace(other_system) != same


def test_namespace_includes_dialog_history():
    single = make_context(request={"messages": [{"role": "user", "content": "next?"}]})
    with_history = make_context(
        request={
            "messages": [
                {"role": "user", "content": "my VPN keeps dropping"},
                {"role": "assistant", "content": "try reconnecting"},
                {"role": "user", "content": "next?"},
            ]
        }
    )
    assert build_namespace(single) != build_namespace(with_history)
    # Empty history hashes are identical regardless of system presence.
    assert history_hash(single) == history_hash(
        make_context(request={"messages": [{"role": "system", "content": "x"}]})
    )


def test_system_hash_none_when_absent_and_multimodal_content():
    no_system = make_context(request={"messages": [{"role": "user", "content": "hi"}]})
    assert system_hash(no_system) == hashlib.sha256(b"none").hexdigest()
    assert is_multi_turn(no_system) is False

    multimodal = make_context(
        request={
            "messages": [
                {
                    "role": "system",
                    "content": [{"type": "text", "text": "part1"}, {"text": "part2"}],
                },
                {"role": "user", "content": "hi"},
            ]
        }
    )
    assert system_hash(multimodal) != system_hash(no_system)


def test_multi_turn_detection():
    multi = make_context(
        request={
            "messages": [
                {"role": "user", "content": "a"},
                {"role": "assistant", "content": "b"},
                {"role": "user", "content": "c"},
            ]
        }
    )
    assert is_multi_turn(multi) is True


def test_cacheable_request_rules():
    ctx = make_context(request={"messages": [{"role": "user", "content": "hi"}]})
    ctx.prompt_embedding = unit_vector(0.1)

    assert is_cacheable_request(ctx) is True

    ctx.policy.semantic_cache.enabled = False
    assert is_cacheable_request(ctx) is False
    ctx.policy.semantic_cache.enabled = True

    ctx.prompt_embedding = None
    assert is_cacheable_request(ctx) is False
    ctx.prompt_embedding = []
    assert is_cacheable_request(ctx) is False
    ctx.prompt_embedding = unit_vector(0.1)

    ctx.request.temperature = 0.8
    assert is_cacheable_request(ctx) is False
    ctx.request.temperature = 0.7  # boundary value stays cacheable
    assert is_cacheable_request(ctx) is True
    ctx.request.temperature = None

    ctx.request.stream = True
    assert is_cacheable_request(ctx) is False
    ctx.request.stream = False

    ctx.headers = {"cache-control": "no-cache"}
    assert is_cacheable_request(ctx) is False


def test_cacheable_request_multi_turn_modes():
    ctx = make_context(
        request={
            "messages": [
                {"role": "user", "content": "a"},
                {"role": "assistant", "content": "b"},
                {"role": "user", "content": "c"},
            ]
        }
    )
    ctx.prompt_embedding = unit_vector(0.2)
    assert is_cacheable_request(ctx, single_turn_only=True) is False
    assert is_cacheable_request(ctx, single_turn_only=False) is True


@pytest.mark.parametrize(
    ("header", "bypass"),
    [
        ("no-cache", True),
        ("no-store", True),
        ("must-revalidate", True),
        ("max-age=0", True),
        ("No-Cache", True),
        ("private, no-store", True),
        ("max-age=60", False),
        ("", False),
    ],
)
def test_bypass_cache_control_directives(header: str, bypass: bool):
    ctx = make_context(
        request={"messages": [{"role": "user", "content": "hi"}]},
        headers={"cache-control": header} if header else {},
    )
    assert has_bypass_cache_control(ctx) is bypass


def test_cacheable_response_excludes_pii_and_malicious_urls():
    ctx = make_context(request={"messages": [{"role": "user", "content": "hi"}]})
    assert is_cacheable_response(ctx) is True

    pii_ctx = make_context(request={"messages": [{"role": "user", "content": "hi"}]})
    pii_ctx.add_decision(
        SecurityDecision(module="pii_masking", action="mask", reason="email found")
    )
    assert is_cacheable_response(pii_ctx) is False

    audit_pii = make_context(request={"messages": [{"role": "user", "content": "hi"}]})
    audit_pii.add_decision(
        SecurityDecision(module="pii_masking", action="audit", reason="input masked")
    )
    # Any pii_masking event, regardless of action, excludes the answer.
    assert is_cacheable_response(audit_pii) is False

    url_block = make_context(request={"messages": [{"role": "user", "content": "hi"}]})
    url_block.add_decision(
        SecurityDecision(module="url_verifier", action="block", reason="bad url")
    )
    assert is_cacheable_response(url_block) is False

    url_mask = make_context(request={"messages": [{"role": "user", "content": "hi"}]})
    url_mask.add_decision(
        SecurityDecision(module="url_verifier", action="mask", reason="private ip")
    )
    assert is_cacheable_response(url_mask) is False

    url_audit = make_context(request={"messages": [{"role": "user", "content": "hi"}]})
    url_audit.add_decision(
        SecurityDecision(module="url_verifier", action="audit", reason="checked")
    )
    assert is_cacheable_response(url_audit) is True

    blocked = make_context(request={"messages": [{"role": "user", "content": "hi"}]})
    blocked.add_decision(
        SecurityDecision(module="prompt_filter", action="block", reason="jailbreak")
    )
    assert is_cacheable_response(blocked) is False


# ---------------------------------------------------------------------------
# vector_store.py — in-memory implementation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_in_memory_store_hit_miss_and_namespace_isolation():
    store = InMemoryVectorStore()
    await store.upsert("ns", "e1", unit_vector(0.0), chat_response(), 60)

    hit = await store.search("ns", unit_vector(0.05), 0.92)
    assert hit is not None
    assert hit.entry_id == "e1"
    assert hit.similarity >= 0.99
    assert hit.payload["choices"][0]["message"]["content"] == "cached answer"

    assert await store.search("ns", unit_vector(math.radians(60)), 0.92) is None
    assert await store.search("other-ns", unit_vector(0.0), 0.5) is None


@pytest.mark.asyncio
async def test_in_memory_store_ttl_expiry_and_clear():
    store = InMemoryVectorStore()
    await store.upsert("ns", "e1", unit_vector(0.0), chat_response(), 60)
    store._namespaces["ns"]["e1"].expires_at -= 120  # force expiry
    assert await store.search("ns", unit_vector(0.0), 0.5) is None
    assert store._namespaces["ns"] == {}

    await store.upsert("ns", "e2", unit_vector(0.1), chat_response(), 60)
    await store.upsert("ns2", "e3", unit_vector(0.1), chat_response(), 60)
    assert await store.clear("ns") == 1
    assert await store.clear() == 1
    assert await store.clear("missing") == 0


@pytest.mark.asyncio
async def test_in_memory_store_lru_and_zero_vector():
    store = InMemoryVectorStore(max_entries=2)
    await store.upsert("ns", "a", unit_vector(0.0), {"n": 1}, 60)
    await store.upsert("ns", "b", unit_vector(0.1), {"n": 2}, 60)
    await store.upsert("ns", "c", unit_vector(0.2), {"n": 3}, 60)
    assert list(store._namespaces["ns"]) == ["b", "c"]

    await store.upsert("ns", "b", unit_vector(0.1), {"n": 22}, 60)
    assert list(store._namespaces["ns"]) == ["c", "b"]

    await store.upsert("zero", "z", [0.0, 0.0], {"n": 0}, 60)
    assert await store.search("zero", [0.0, 0.0], 0.1) is None
    assert await store.search("zero", unit_vector(0.0), 0.1) is None


# ---------------------------------------------------------------------------
# vector_store.py — Redis-backed implementation (in-process fake redis)
# ---------------------------------------------------------------------------


class FakePipeline:
    def __init__(self, redis: FakeRedis) -> None:
        self.redis = redis
        self.queue: list[tuple[str, tuple[Any, ...]]] = []

    def __getattr__(self, name: str):
        def command(*args: Any) -> None:
            self.queue.append((name, args))

        return command

    async def execute(self) -> list[Any]:
        results = []
        for name, args in self.queue:
            results.append(await getattr(self.redis, name)(*args))
        self.queue.clear()
        return results


class FakeRedis:
    """Minimal async Redis stub for the exact command set the store uses."""

    def __init__(self) -> None:
        self.strings: dict[str, tuple[str, float | None]] = {}
        self.hashes: dict[str, dict[str, bytes]] = {}
        self.lists: dict[str, list[str]] = {}
        self.now = 0.0
        self.fail: Exception | None = None
        self.command_log: list[str] = []

    def _guard(self, command: str) -> None:
        self.command_log.append(command)
        if self.fail is not None:
            raise self.fail

    def _expired(self, key: str) -> bool:
        _, expires = self.strings[key]
        return expires is not None and expires <= self.now

    async def get(self, key: str) -> bytes | None:
        self._guard("get")
        if key not in self.strings or self._expired(key):
            return None
        return str(self.strings[key][0]).encode()

    async def setex(self, key: str, ttl: int, value: str) -> bool:
        self._guard("setex")
        self.strings[key] = (value, self.now + ttl)
        return True

    async def incr(self, key: str) -> int:
        self._guard("incr")
        current, expires = self.strings.get(key, ("0", None))
        value = int(current) + 1
        self.strings[key] = (str(value), expires)
        return value

    async def delete(self, *keys: str) -> int:
        self._guard("delete")
        removed = 0
        for key in keys:
            for store in (self.strings, self.hashes, self.lists):
                if key in store:
                    del store[key]
                    removed += 1
        return removed

    async def hset(self, key: str, field: str, value: bytes) -> int:
        self._guard("hset")
        self.hashes.setdefault(key, {})[field] = value
        return 1

    async def hgetall(self, key: str) -> dict[str, bytes]:
        self._guard("hgetall")
        return dict(self.hashes.get(key, {}))

    async def hdel(self, key: str, *fields: str) -> int:
        self._guard("hdel")
        stored = self.hashes.get(key, {})
        return sum(stored.pop(field, None) is not None for field in fields)

    async def lpush(self, key: str, *values: str) -> int:
        self._guard("lpush")
        listing = self.lists.setdefault(key, [])
        for value in values:
            listing.insert(0, value)
        return len(listing)

    async def ltrim(self, key: str, start: int, stop: int) -> bool:
        self._guard("ltrim")
        self.lists[key] = self.lists.get(key, [])[start : stop + 1]
        return True

    async def lrange(self, key: str, start: int, stop: int) -> list[str]:
        self._guard("lrange")
        listing = self.lists.get(key, [])
        end = len(listing) if stop == -1 else stop + 1
        return listing[start:end]

    async def lrem(self, key: str, count: int, value: str) -> int:
        self._guard("lrem")
        listing = self.lists.get(key, [])
        removed = listing.count(value)
        self.lists[key] = [item for item in listing if item != value]
        return removed

    def pipeline(self, transaction: bool = False) -> FakePipeline:
        return FakePipeline(self)

    async def scan_iter(self, match: str = "*", count: int = 10):
        prefix = match.decode() if isinstance(match, bytes) else match
        prefix = prefix.removesuffix("*")
        all_keys = list(self.strings) + list(self.hashes) + list(self.lists)
        for key in all_keys:
            if key.startswith(prefix):
                yield key


@pytest.fixture
def redis_store() -> tuple[FakeRedis, RedisNumpyVectorStore]:
    redis = FakeRedis()
    store = RedisNumpyVectorStore(redis, max_entries=3, breaker_seconds=0.0)
    return redis, store


@pytest.mark.asyncio
async def test_redis_store_hit_miss_and_fast_version_path(redis_store):
    redis, store = redis_store
    await store.upsert("ns", "e1", unit_vector(0.0), chat_response("x"), 60)
    assert await store.search("ns", unit_vector(0.0), 0.9) is not None  # warm matrix

    redis.command_log.clear()
    hit = await store.search("ns", unit_vector(0.04), 0.92)
    assert hit is not None
    assert hit.similarity >= 0.99
    # Local-cache fast path: two GETs (version + item), no HGETALL rebuild.
    assert "hgetall" not in redis.command_log
    assert redis.command_log.count("get") == 2

    assert await store.search("ns", unit_vector(math.radians(50)), 0.92) is None
    assert await store.search("unknown-ns", unit_vector(0.0), 0.5) is None


@pytest.mark.asyncio
async def test_redis_store_local_cache_rebuilds_on_version_bump(redis_store):
    redis, store = redis_store
    await store.upsert("ns", "e1", unit_vector(0.0), chat_response(), 60)
    assert await store.search("ns", unit_vector(0.0), 0.9) is not None

    await redis.incr("scache:ver:ns")  # another writer bumps the version
    redis.command_log.clear()
    hit = await store.search("ns", unit_vector(0.0), 0.9)
    assert hit is not None
    assert "hgetall" in redis.command_log  # stale matrix was refreshed


@pytest.mark.asyncio
async def test_redis_store_ttl_expiry_self_cleans_index(redis_store):
    redis, store = redis_store
    await store.upsert("ns", "e1", unit_vector(0.0), chat_response(), 60)
    assert (await store.search("ns", unit_vector(0.0), 0.9)) is not None

    redis.now += 61  # per-entry TTL expired; index version unchanged
    assert await store.search("ns", unit_vector(0.0), 0.9) is None
    # Self-cleaning: stale entry dropped from the vector hash and item keys.
    assert "e1" not in await redis.hgetall("scache:vecs:ns")
    assert "scache:item:ns:e1" not in redis.strings
    assert int(redis.strings["scache:ver:ns"][0]) >= 2  # peers must rebuild too
    assert await store.search("ns", unit_vector(0.0), 0.9) is None


@pytest.mark.asyncio
async def test_redis_store_lru_eviction(redis_store):
    redis, store = redis_store
    for index in range(5):
        await store.upsert(
            "ns", f"e{index}", unit_vector(index * 0.5), {"n": index}, 60
        )
    remaining = await redis.hgetall("scache:vecs:ns")
    assert set(remaining) == {"e2", "e3", "e4"}
    assert "scache:item:ns:e0" not in redis.strings


@pytest.mark.asyncio
async def test_redis_store_clear_namespace_and_all(redis_store):
    _redis, store = redis_store
    await store.upsert("a", "e1", unit_vector(0.0), {"n": 1}, 60)
    await store.upsert("b", "e2", unit_vector(0.0), {"n": 2}, 60)
    assert await store.clear("a") == 1
    assert await store.clear("a") == 0
    assert await store.search("a", unit_vector(0.0), 0.1) is None
    assert await store.clear() == 1
    assert await store.search("b", unit_vector(0.0), 0.1) is None
    assert store._local == {}


@pytest.mark.asyncio
async def test_redis_store_skips_corrupt_vectors(redis_store):
    redis, store = redis_store
    await redis.hset("scache:vecs:ns", "bad", b"xyz")  # length % 4 != 0
    await redis.hset("scache:vecs:ns", "empty", b"")
    await redis.incr("scache:ver:ns")
    assert await store.search("ns", unit_vector(0.0), 0.1) is None


@pytest.mark.asyncio
async def test_redis_store_dimension_mismatch(redis_store):
    _redis, store = redis_store
    await store.upsert("ns", "e1", [1.0, 2.0, 3.0], {"n": 1}, 60)
    assert await store.search("ns", unit_vector(0.0), 0.1) is None  # 2-D query
    # Same store, matching dimensionality works again.
    assert (await store.search("ns", [1.0, 2.0, 3.0], 0.9)) is not None


@pytest.mark.asyncio
async def test_redis_store_corrupt_item_payload(redis_store):
    redis, store = redis_store
    await store.upsert("ns", "e1", unit_vector(0.0), {"n": 1}, 60)
    redis.strings["scache:item:ns:e1"] = ("not-json", None)
    assert await store.search("ns", unit_vector(0.0), 0.9) is None
    assert "e1" not in await redis.hgetall("scache:vecs:ns")

    await store.upsert("ns", "e2", unit_vector(0.0), {"n": 2}, 60)
    redis.strings["scache:item:ns:e2"] = ('"just-a-string"', None)
    assert await store.search("ns", unit_vector(0.0), 0.9) is None


@pytest.mark.asyncio
async def test_redis_store_breaker_falls_back_to_memory():
    redis = FakeRedis()
    store = RedisNumpyVectorStore(redis, breaker_seconds=0.0)
    redis.fail = RedisError("boom")

    await store.upsert("ns", "e1", unit_vector(0.0), {"n": 1}, 60)  # -> fallback
    hit = await store.search("ns", unit_vector(0.0), 0.9)
    assert hit is not None  # served from the in-memory fallback
    assert await store.clear("ns") == 1

    redis.fail = None  # breaker (0s) closed: real Redis never saw the entry
    assert await store.search("ns", unit_vector(0.0), 0.9) is None


@pytest.mark.asyncio
async def test_redis_store_breaker_trips_on_search_and_skips_writes():
    redis = FakeRedis()
    store = RedisNumpyVectorStore(redis, breaker_seconds=60.0)
    await store.upsert("ns", "e1", unit_vector(0.0), {"n": 1}, 60)

    redis.fail = OSError("connection reset")
    assert await store.search("ns", unit_vector(0.0), 0.9) is None  # trips breaker
    assert await store.clear() == 0  # breaker open -> fallback (empty) is used
    log_before = len(redis.command_log)
    await store.upsert("ns", "e2", unit_vector(0.0), {"n": 2}, 60)
    assert len(redis.command_log) == log_before  # no redis traffic while open
    assert (await store.search("ns", unit_vector(0.0), 0.9)) is not None


# ---------------------------------------------------------------------------
# service.py — protocol behaviour and metrics
# ---------------------------------------------------------------------------


def cache_ctx(
    text: str = "how do I reset my password?",
    *,
    embedding: list[float] | None = None,
    headers: dict[str, str] | None = None,
    user_group: str = "staff",
    model: str = "gpt-mini",
    temperature: float | None = None,
    policy: PolicyProfile | None = None,
) -> GatewayContext:
    ctx = make_context(
        headers=headers or {},
        user_group=user_group,
        request={
            "model": model,
            "messages": [{"role": "user", "content": text}],
        },
    )
    if temperature is not None:
        ctx.request.temperature = temperature
    if policy is not None:
        ctx.policy = policy
    ctx.prompt_embedding = embedding if embedding is not None else unit_vector(0.0)
    return ctx


@pytest.mark.asyncio
async def test_service_exact_hit_counts_metrics_and_saved_calls():
    metrics = GatewayMetrics()
    service = SemanticCacheService(metrics=metrics)
    response = chat_response("reset it in settings")

    assert await service.lookup(cache_ctx()) is None  # cold cache -> miss
    await service.store(cache_ctx(), response)

    hit = await service.lookup(cache_ctx())
    assert hit == response
    assert (
        sample(
            metrics.registry, "gateway_semantic_cache_requests_total", {"result": "hit"}
        )
        == 1
    )
    assert (
        sample(
            metrics.registry,
            "gateway_semantic_cache_requests_total",
            {"result": "miss"},
        )
        == 1
    )
    assert sample(metrics.registry, "gateway_semantic_cache_saved_llm_calls_total") == 1


@pytest.mark.asyncio
async def test_service_sets_cache_fields_on_hit():
    service = SemanticCacheService()
    await service.store(cache_ctx(), chat_response())
    ctx = cache_ctx()
    assert (await service.lookup(ctx)) is not None
    assert ctx.cache_hit is True
    assert ctx.cache_similarity is not None
    assert ctx.cache_similarity >= 0.99
    assert ctx.cache_status == "HIT"


@pytest.mark.asyncio
async def test_service_paraphrase_hit_and_dissimilar_miss():
    metrics = GatewayMetrics()
    service = SemanticCacheService(metrics=metrics)
    await service.store(cache_ctx(embedding=unit_vector(0.0)), chat_response("answer"))

    paraphrase = cache_ctx(
        "tell me how to recover a forgotten password",
        embedding=unit_vector(math.radians(18)),  # cos ~= 0.951
    )
    hit = await service.lookup(paraphrase)
    assert hit is not None
    assert 0.94 < paraphrase.cache_similarity < 0.96

    unrelated = cache_ctx(
        "what is the weather",
        embedding=unit_vector(math.radians(53)),  # cos ~= 0.60
    )
    assert await service.lookup(unrelated) is None
    assert unrelated.cache_hit is False
    assert (
        sample(
            metrics.registry, "gateway_semantic_cache_requests_total", {"result": "hit"}
        )
        == 1
    )
    assert (
        sample(
            metrics.registry,
            "gateway_semantic_cache_requests_total",
            {"result": "miss"},
        )
        == 1
    )


@pytest.mark.asyncio
async def test_service_respects_policy_threshold():
    policy = PolicyProfile()
    policy.semantic_cache.similarity_threshold = 0.99
    service = SemanticCacheService()
    await service.store(
        cache_ctx(policy=policy, embedding=unit_vector(0.0)), chat_response()
    )

    borderline = cache_ctx(
        policy=policy,
        embedding=unit_vector(math.radians(10)),  # cos ~= 0.985
    )
    assert await service.lookup(borderline) is None

    looser = cache_ctx(embedding=unit_vector(math.radians(10)))  # default 0.95
    assert await service.lookup(looser) is not None


@pytest.mark.asyncio
async def test_service_group_isolation():
    service = SemanticCacheService()
    await service.store(cache_ctx(user_group="admin"), chat_response("admin answer"))
    guest = cache_ctx(user_group="guest")
    assert await service.lookup(guest) is None
    assert guest.cache_hit is False


@pytest.mark.asyncio
async def test_service_bypass_rules_count_metric():
    metrics = GatewayMetrics()
    service = SemanticCacheService(metrics=metrics)

    disabled = cache_ctx()
    disabled.policy.semantic_cache.enabled = False
    assert await service.lookup(disabled) is None

    no_embedding = cache_ctx()
    no_embedding.prompt_embedding = None
    assert await service.lookup(no_embedding) is None

    no_cache = cache_ctx(headers={"cache-control": "no-cache"})
    assert await service.lookup(no_cache) is None

    hot = cache_ctx(temperature=0.9)
    assert await service.lookup(hot) is None

    bypass_count = sample(
        metrics.registry, "gateway_semantic_cache_requests_total", {"result": "bypass"}
    )
    assert bypass_count == 4
    assert (
        sample(
            metrics.registry, "gateway_semantic_cache_requests_total", {"result": "hit"}
        )
        == 0
    )


@pytest.mark.asyncio
async def test_service_store_skips_unsafe_responses():
    service = SemanticCacheService()
    await service.store(cache_ctx(), chat_response())  # clean answer stored

    pii_ctx = cache_ctx()
    pii_ctx.add_decision(
        SecurityDecision(module="pii_masking", action="mask", reason="email")
    )
    await service.store(pii_ctx, chat_response())  # must be skipped

    blocked_ctx = cache_ctx()
    blocked_ctx.add_decision(
        SecurityDecision(module="prompt_filter", action="block", reason="x")
    )
    await service.store(blocked_ctx, chat_response())  # must be skipped

    hit = await service.lookup(cache_ctx())
    assert hit is not None
    assert len(service.vector_store._namespaces[build_namespace(cache_ctx())]) == 1


@pytest.mark.asyncio
async def test_service_store_ignores_invalid_responses():
    service = SemanticCacheService()
    await service.store(cache_ctx(), {})
    await service.store(cache_ctx(), {"choices": []})
    assert await service.lookup(cache_ctx()) is None


@pytest.mark.asyncio
async def test_service_store_skips_uncacheable_requests():
    service = SemanticCacheService()
    no_cache = cache_ctx(headers={"cache-control": "no-store"})
    await service.store(no_cache, chat_response())
    assert await service.lookup(cache_ctx()) is None


@pytest.mark.asyncio
async def test_service_lookup_error_counts_and_never_raises():
    metrics = GatewayMetrics()

    class BrokenStore(InMemoryVectorStore):
        async def search(self, namespace, vector, threshold):
            raise RuntimeError("store exploded")

    service = SemanticCacheService(vector_store=BrokenStore(), metrics=metrics)
    assert await service.lookup(cache_ctx()) is None
    assert (
        sample(
            metrics.registry,
            "gateway_semantic_cache_requests_total",
            {"result": "error"},
        )
        == 1
    )


@pytest.mark.asyncio
async def test_service_store_error_never_raises():
    class BrokenStore(InMemoryVectorStore):
        async def upsert(self, *args, **kwargs):
            raise RuntimeError("write exploded")

    service = SemanticCacheService(vector_store=BrokenStore())
    await service.store(cache_ctx(), chat_response())  # swallowed, no raise


@pytest.mark.asyncio
async def test_service_defaults_to_memory_without_redis():
    service = SemanticCacheService()
    assert isinstance(service.vector_store, InMemoryVectorStore)
    service_with_registry = SemanticCacheService(registry=CollectorRegistry())
    await service_with_registry.store(cache_ctx(), chat_response())
    assert (await service_with_registry.lookup(cache_ctx())) is not None


@pytest.mark.asyncio
async def test_service_uses_redis_store_when_client_provided(redis_store):
    redis, _ = redis_store
    service = SemanticCacheService(redis_client=redis)
    assert isinstance(service.vector_store, RedisNumpyVectorStore)
    await service.store(cache_ctx(), chat_response())
    assert (await service.lookup(cache_ctx())) is not None
    assert await service.clear() == 1


@pytest.mark.asyncio
async def test_service_policy_values_reach_store_and_defaults():
    captured: dict[str, Any] = {}

    class SpyStore(InMemoryVectorStore):
        async def upsert(self, namespace, entry_id, vector, payload, ttl_sec):
            captured["ttl"] = ttl_sec
            await super().upsert(namespace, entry_id, vector, payload, ttl_sec)

    policy = PolicyProfile()
    policy.semantic_cache.ttl_seconds = 120
    service = SemanticCacheService(vector_store=SpyStore())
    await service.store(cache_ctx(policy=policy), chat_response())
    assert captured["ttl"] == 120

    # Missing policy scalars fall back to safe defaults (3600s / 0.92).
    object.__setattr__(policy.semantic_cache, "ttl_seconds", None)
    object.__setattr__(policy.semantic_cache, "similarity_threshold", None)
    await service.store(cache_ctx(policy=policy), chat_response())
    assert captured["ttl"] == 3600
    assert service._threshold(cache_ctx(policy=policy)) == 0.92


# ---------------------------------------------------------------------------
# pipeline integration — real service injected into the untouched pipeline
# ---------------------------------------------------------------------------


class FakeLLM:
    def __init__(self) -> None:
        self.calls = 0

    async def chat_completions(self, ctx: GatewayContext) -> dict[str, Any]:
        self.calls += 1
        text = ctx.extracted_text or "hello"
        return chat_response(f"answer to: {text}")


class FakeMLClient:
    def __init__(self, mapping: dict[str, list[float]], default: list[float]):
        self.mapping = mapping
        self.default = default
        self.calls = 0

    async def get_embedding(self, text: str) -> list[float] | None:
        self.calls += 1
        return self.mapping.get(text, self.default)


class FakePIIMasker:
    def __init__(self, decisions: list[SecurityDecision]):
        self.decisions = decisions

    async def mask_output(
        self, text: str, ctx: GatewayContext
    ) -> tuple[str, list[SecurityDecision]]:
        return text, list(self.decisions)

    async def mask_input(
        self, text: str, ctx: GatewayContext
    ) -> tuple[str, list[SecurityDecision]]:
        return text, []


def build_pipeline(
    *,
    embedding_map: dict[str, list[float]] | None = None,
    pii_decisions: list[SecurityDecision] | None = None,
    vector_store: Any | None = None,
    policy: PolicyProfile | None = None,
) -> tuple[SecurityPipeline, FakeLLM, SemanticCacheService, GatewayMetrics]:
    metrics = GatewayMetrics()
    service = SemanticCacheService(
        vector_store=vector_store or InMemoryVectorStore(), metrics=metrics
    )
    llm = FakeLLM()
    pipeline = SecurityPipeline(
        llm,
        semantic_cache=service,
        ml_client=FakeMLClient(embedding_map or {}, default=unit_vector(0.4)),
        metrics=metrics,
        pii_masker=FakePIIMasker(pii_decisions or []),
        settings=make_settings(),
        policy_resolver=StaticResolver(policy),
    )
    return pipeline, llm, service, metrics


class StaticResolver:
    """Keeps the test-supplied policy alive across pipeline runs."""

    def __init__(self, policy: PolicyProfile | None) -> None:
        self.policy = policy or PolicyProfile()

    async def resolve(self, headers: dict[str, str]):
        group = headers.get("x-user-group") or "default"
        return "user-1", group, self.policy.model_copy(deep=True)


def pipe_ctx(
    text: str,
    *,
    user_id: str = "user-1",
    group: str = "staff",
    headers: dict[str, str] | None = None,
) -> GatewayContext:
    extra = {"x-user-group": group}
    extra.update(headers or {})
    return make_context(
        headers=extra,
        user_id=user_id,
        user_group=group,
        request={"model": "gpt-mini", "messages": [{"role": "user", "content": text}]},
    )


async def ask(pipeline: SecurityPipeline, text: str, **kwargs: Any) -> str:
    result = await pipeline.execute(pipe_ctx(text, **kwargs))
    return result.headers["X-Cache-Status"]


@pytest.mark.asyncio
async def test_pipeline_exact_repeat_hits_without_second_llm_call():
    pipeline, llm, _, _ = build_pipeline()
    result1 = await pipeline.execute(pipe_ctx("reset pwd"))
    assert result1.status_code == 200
    assert result1.headers["X-Cache-Status"] == "MISS"
    assert llm.calls == 1

    result2 = await pipeline.execute(pipe_ctx("reset pwd"))
    assert result2.headers["X-Cache-Status"] == "HIT"
    assert (
        result2.body["choices"][0]["message"]["content"]
        == result1.body["choices"][0]["message"]["content"]
    )
    assert llm.calls == 1  # one upstream call for two client requests
    assert result2.ctx.cache_similarity is not None
    assert result2.ctx.cache_similarity >= 0.99


@pytest.mark.asyncio
async def test_pipeline_paraphrase_hit_and_dissimilar_miss():
    embedding_map = {
        "Как сбросить пароль от корпоративной почты?": unit_vector(0.0),
        "Подскажи способ восстановления забытого пароля почты": unit_vector(
            math.radians(18)  # cos ~= 0.95 against the first
        ),
        "Погода сегодня?": unit_vector(math.radians(53)),  # cos ~= 0.60
    }
    policy = PolicyProfile()
    policy.semantic_cache.similarity_threshold = 0.92
    pipeline, llm, _, _ = build_pipeline(embedding_map=embedding_map, policy=policy)

    assert await ask(pipeline, "Как сбросить пароль от корпоративной почты?") == "MISS"
    assert (
        await ask(pipeline, "Подскажи способ восстановления забытого пароля почты")
        == "HIT"
    )
    assert await ask(pipeline, "Погода сегодня?") == "MISS"
    assert llm.calls == 2


@pytest.mark.asyncio
async def test_pipeline_group_isolation_guest_misses_admin_cache():
    pipeline, llm, _, _ = build_pipeline()
    assert await ask(pipeline, "payroll policy", group="admin") == "MISS"
    assert await ask(pipeline, "payroll policy", group="admin") == "HIT"
    # Security-critical: the same prompt from another group must never hit.
    assert await ask(pipeline, "payroll policy", group="guest") == "MISS"
    assert llm.calls == 2


@pytest.mark.asyncio
async def test_pipeline_system_prompt_and_model_isolation():
    pipeline, _, _, _ = build_pipeline()

    async def ask_with(model: str, system: str) -> str:
        ctx = make_context(
            headers={"x-user-group": "staff"},
            request={
                "model": model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": "same question"},
                ],
            },
        )
        result = await pipeline.execute(ctx)
        return result.headers["X-Cache-Status"]

    assert await ask_with("gpt-mini", "You are IT.") == "MISS"
    assert await ask_with("gpt-mini", "You are IT.") == "HIT"
    assert await ask_with("gpt-mini", "You are HR.") == "MISS"
    assert await ask_with("other-model", "You are IT.") == "MISS"


@pytest.mark.asyncio
async def test_pipeline_pii_answer_never_cached():
    pii = [SecurityDecision(module="pii_masking", action="mask", reason="email found")]
    pipeline, llm, _, metrics = build_pipeline(pii_decisions=pii)
    assert await ask(pipeline, "who is john") == "MISS"
    assert await ask(pipeline, "who is john") == "MISS"  # never stored
    assert llm.calls == 2
    assert sample(metrics.registry, "gateway_semantic_cache_saved_llm_calls_total") == 0


@pytest.mark.asyncio
async def test_pipeline_no_cache_header_bypasses_every_time():
    pipeline, llm, _, metrics = build_pipeline()
    assert (
        await ask(pipeline, "fresh please", headers={"cache-control": "no-cache"})
        != "HIT"
    )
    assert (
        await ask(pipeline, "fresh please", headers={"cache-control": "no-cache"})
        != "HIT"
    )
    assert llm.calls == 2  # always goes upstream
    assert (
        sample(
            metrics.registry,
            "gateway_semantic_cache_requests_total",
            {"result": "bypass"},
        )
        == 2
    )


@pytest.mark.asyncio
async def test_pipeline_ttl_expiry_falls_back_to_upstream():
    store = InMemoryVectorStore()
    pipeline, llm, _, _ = build_pipeline(vector_store=store)
    assert await ask(pipeline, "ttl question") == "MISS"
    assert await ask(pipeline, "ttl question") == "HIT"

    namespace = build_namespace(pipe_ctx("ttl question"))
    entry = next(iter(store._namespaces[namespace].values()))
    entry.expires_at -= 3602  # simulate the policy TTL elapsing
    assert await ask(pipeline, "ttl question") == "MISS"
    assert llm.calls == 2  # first miss and post-expiry miss; the middle call hit cache
