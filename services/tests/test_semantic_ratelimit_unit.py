import sys
from pathlib import Path

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "gateway"))

from app.modules.semantic_ratelimit.anchors import (
    AnchorMatrix,
    build_anchor_matrix,
    l2_normalize,
    normalize_matrix,
)
from app.modules.semantic_ratelimit.service import SemanticRateLimiterService
from app.modules.semantic_ratelimit.store import (
    SemanticRateLimitStore,
    decode_history_record,
    encode_history_record,
)
from app.schemas.context import GatewayContext


class FakePipeline:
    def __init__(self, redis):
        self.redis = redis
        self.ops = []

    def __getattr__(self, name):
        def add(*args):
            self.ops.append((name, args))
            return self

        return add

    async def execute(self):
        result = []
        for name, args in self.ops:
            result.append(await getattr(self.redis, f"_{name}")(*args))
        return result


class FakeRedis:
    def __init__(self):
        self.zsets = {}
        self.lists = {}

    def pipeline(self):
        return FakePipeline(self)

    async def _zremrangebyscore(self, key, _low, high):
        self.zsets[key] = {
            m: t for m, t in self.zsets.get(key, {}).items() if t > float(high)
        }
        return 0

    async def _zcard(self, key):
        return len(self.zsets.get(key, {}))

    async def _zadd(self, key, values):
        self.zsets.setdefault(key, {}).update(values)
        return len(values)

    async def _expire(self, *_args):
        return True

    async def _lrange(self, key, start, end):
        return self.lists.get(key, [])[start : end + 1]

    async def _lpush(self, key, value):
        self.lists.setdefault(key, []).insert(0, value)
        return len(self.lists[key])

    async def _ltrim(self, key, start, end):
        self.lists[key] = self.lists.get(key, [])[start : end + 1]
        return True


def ctx(user="u", request_id="r", embedding=None, policy=None):
    return GatewayContext(
        request_id=request_id,
        user_id=user,
        prompt_embedding=embedding,
        request={"messages": [{"role": "user", "content": "test"}]},
        policy=policy or {},
    )


def test_binary_vector_roundtrip_and_invalid_data():
    vector = np.array([1.0, 2.0], dtype=np.float32)
    encoded = encode_history_record(12.5, vector)
    timestamp, decoded = decode_history_record(encoded)
    assert timestamp == 12.5
    assert np.allclose(decoded, vector)
    assert decode_history_record(b"bad") is None
    assert decode_history_record(b"123456789") is None


@pytest.mark.asyncio
async def test_store_reads_and_records_state():
    redis = FakeRedis()
    store = SemanticRateLimitStore(redis)
    await store.record_request("u", "r1", 10, vector=[1, 0], probe_hit=True)
    state = await store.read_state("u", 11)
    assert state.rpm_count == 1
    assert state.probe_count == 1
    assert np.allclose(state.history[0][1], [1, 0])


class FakeAnchors:
    async def get(self):
        return np.array([[1.0, 0.0]], dtype=np.float32)


@pytest.mark.asyncio
async def test_rate_limiter_allows_then_blocks_repeated_anchor_probe():
    redis = FakeRedis()
    limiter = SemanticRateLimiterService(
        redis,
        anchors=FakeAnchors(),
        clock=lambda: 100.0,
    )
    policy = {
        "rate_limit": {
            "enabled": True,
            "requests_per_minute": 60,
            "probe_threshold": 0.7,
            "probe_max_hits": 2,
        }
    }
    first = await limiter.check_and_record(
        ctx(request_id="a", embedding=[1, 0], policy=policy)
    )
    second = await limiter.check_and_record(
        ctx(request_id="b", embedding=[1, 0], policy=policy)
    )
    assert first.action == "allow"
    assert second.action == "rate_limit"
    assert second.reason == "semantic_prompt_extraction_rate_limit"
    assert second.metadata["retry_after"] > 0


@pytest.mark.asyncio
async def test_rate_limiter_uses_rpm_when_embedding_missing():
    redis = FakeRedis()
    policy = {"rate_limit": {"enabled": True, "requests_per_minute": 1}}
    limiter = SemanticRateLimiterService(redis, clock=lambda: 100.0)
    assert (
        await limiter.check_and_record(ctx(request_id="a", policy=policy))
    ).action == "allow"
    decision = await limiter.check_and_record(ctx(request_id="b", policy=policy))
    assert decision.action == "rate_limit"
    assert decision.reason == "rpm_limit_exceeded"


@pytest.mark.asyncio
async def test_anchor_matrix_degrades_without_batch_embedding_client():
    anchors = AnchorMatrix(None)
    assert await anchors.get() is None
    assert anchors.degraded is True


def test_anchor_vector_normalization_and_matrix_validation():
    assert l2_normalize([0.0, 0.0]) is None
    assert l2_normalize([float("nan")]) is None
    matrix = normalize_matrix([[3.0, 4.0], [0.0, 2.0]])
    assert matrix is not None
    assert matrix.shape == (2, 2)
    assert np.allclose(np.linalg.norm(matrix, axis=1), [1.0, 1.0])
    assert normalize_matrix([]) is None
    assert normalize_matrix([[1, 2], [1]]) is None
    assert build_anchor_matrix([[1.0, 0.0]]) is not None


@pytest.mark.asyncio
async def test_anchor_matrix_fetches_once_and_caches_result():
    class MLClient:
        calls = 0

        async def get_embeddings(self, texts):
            self.calls += 1
            return [[1.0, 2.0] for _ in texts]

    ml = MLClient()
    anchors = AnchorMatrix(ml, phrases=["one", "two"])
    first = await anchors.get()
    second = await anchors.get()
    assert first is second
    assert ml.calls == 1
    assert anchors.degraded is False
    anchors.reset()
    assert anchors.matrix is None


@pytest.mark.asyncio
async def test_anchor_matrix_handles_failed_provider_and_bad_dimensions():
    class FailingML:
        async def get_embeddings(self, texts):
            raise OSError("offline")

    assert await AnchorMatrix(FailingML(), ["x"]).get() is None

    class BadML:
        async def get_embeddings(self, texts):
            return [[1.0], [1.0, 2.0]]

    assert await AnchorMatrix(BadML(), ["x", "y"]).get() is None
