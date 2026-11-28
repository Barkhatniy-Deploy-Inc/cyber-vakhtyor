"""Unit tests for the foundation pipeline orchestrator."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from app.core.llm_client import UpstreamError, UpstreamTimeoutError
from app.core.metrics import GatewayMetrics
from app.core.pipeline import SecurityPipeline
from app.schemas.context import GatewayContext, SecurityDecision
from app.schemas.policy import PolicyProfile
from gateway_support import make_context, make_settings
from starlette.background import BackgroundTasks


def chat_response(content: str = "hello") -> dict[str, Any]:
    return {
        "id": "chatcmpl-test",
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
        "usage": {
            "prompt_tokens": 1,
            "completion_tokens": 1,
            "total_tokens": 2,
        },
    }


class FakeLLM:
    def __init__(
        self,
        response: dict[str, Any] | None = None,
        error: Exception | None = None,
    ) -> None:
        self.response = chat_response() if response is None else response
        self.error = error
        self.calls = 0

    async def chat_completions(self, ctx: GatewayContext) -> dict[str, Any]:
        self.calls += 1
        if self.error is not None:
            raise self.error
        return self.response


class FakeAudit:
    def __init__(self) -> None:
        self.events: list[GatewayContext] = []

    async def log(self, ctx: GatewayContext) -> None:
        self.events.append(ctx)


class FakePromptFilter:
    def __init__(
        self,
        decision: SecurityDecision | None = None,
        *,
        delay: float = 0.0,
        error: Exception | None = None,
    ) -> None:
        self.decision = decision or SecurityDecision(
            module="prompt_filter", action="allow", reason="ok"
        )
        self.delay = delay
        self.error = error
        self.calls = 0

    async def check(self, ctx: GatewayContext) -> SecurityDecision:
        self.calls += 1
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.error is not None:
            raise self.error
        return self.decision


class FakeRateLimiter:
    def __init__(
        self,
        decision: SecurityDecision | None = None,
        *,
        delay: float = 0.0,
        error: Exception | None = None,
    ) -> None:
        self.decision = decision or SecurityDecision(
            module="rate_limit", action="allow", reason="ok"
        )
        self.delay = delay
        self.error = error
        self.calls = 0

    async def check_and_record(self, ctx: GatewayContext) -> SecurityDecision:
        self.calls += 1
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.error is not None:
            raise self.error
        return self.decision


class FakeTopicRails:
    def __init__(
        self,
        decision: SecurityDecision | None = None,
        *,
        delay: float = 0.0,
        error: Exception | None = None,
    ) -> None:
        self.decision = decision or SecurityDecision(
            module="topic_rails", action="allow", reason="ok"
        )
        self.delay = delay
        self.error = error
        self.calls = 0

    async def check(self, ctx: GatewayContext) -> SecurityDecision:
        self.calls += 1
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.error is not None:
            raise self.error
        return self.decision


class FakeCache:
    def __init__(
        self,
        cached: dict[str, Any] | None = None,
        *,
        lookup_error: Exception | None = None,
        store_error: Exception | None = None,
        lookup_delay: float = 0.0,
    ) -> None:
        self.cached = cached
        self.lookup_error = lookup_error
        self.store_error = store_error
        self.lookup_delay = lookup_delay
        self.lookup_calls = 0
        self.stored: list[dict[str, Any]] = []

    async def lookup(self, ctx: GatewayContext) -> dict[str, Any] | None:
        self.lookup_calls += 1
        if self.lookup_delay:
            await asyncio.sleep(self.lookup_delay)
        if self.lookup_error is not None:
            raise self.lookup_error
        return self.cached

    async def store(self, ctx: GatewayContext, response: dict[str, Any]) -> None:
        if self.store_error is not None:
            raise self.store_error
        self.stored.append(response)


class FakePIIMasker:
    def __init__(
        self,
        output: str = "masked",
        *,
        error: Exception | None = None,
    ) -> None:
        self.output = output
        self.error = error
        self.calls = 0
        self.input_calls = 0

    async def mask_output(
        self, text: str, ctx: GatewayContext
    ) -> tuple[str, list[SecurityDecision]]:
        self.calls += 1
        if self.error is not None:
            raise self.error
        return self.output, [
            SecurityDecision(module="pii_masking", action="mask", reason="pii_found")
        ]

    async def mask_input(
        self, text: str, ctx: GatewayContext
    ) -> tuple[str, list[SecurityDecision]]:
        self.input_calls += 1
        return text, []


class FakeURLVerifier:
    def __init__(
        self,
        output: str = "sanitized",
        *,
        error: Exception | None = None,
        action: str = "mask",
    ) -> None:
        self.output = output
        self.error = error
        self.action = action
        self.calls = 0

    async def verify_and_sanitize(
        self, text: str, ctx: GatewayContext
    ) -> tuple[str, list[SecurityDecision]]:
        self.calls += 1
        if self.error is not None:
            raise self.error
        return self.output, [
            SecurityDecision(
                module="url_verifier", action=self.action, reason="url_blocked"
            )
        ]


class FakeResolver:
    def __init__(
        self,
        *,
        user_id: str = "user-1",
        user_group: str = "team",
        policy: PolicyProfile | None = None,
        error: Exception | None = None,
    ) -> None:
        self.user_id = user_id
        self.user_group = user_group
        self.policy = policy or PolicyProfile()
        self.error = error

    async def resolve(self, headers: dict[str, str]) -> tuple[str, str, PolicyProfile]:
        if self.error is not None:
            raise self.error
        return self.user_id, self.user_group, self.policy


class FakeMLClient:
    def __init__(
        self,
        embedding: list[float] | None = None,
        *,
        error: Exception | None = None,
    ) -> None:
        self.embedding = embedding
        self.error = error
        self.calls = 0

    async def get_embedding(self, text: str) -> list[float] | None:
        self.calls += 1
        if self.error is not None:
            raise self.error
        return self.embedding


def build_pipeline(
    llm: FakeLLM | None = None,
    *,
    settings=None,
    **kwargs: Any,
) -> tuple[SecurityPipeline, FakeLLM, FakeAudit, GatewayMetrics]:
    llm = llm or FakeLLM()
    audit = FakeAudit()
    metrics = GatewayMetrics()
    pipeline = SecurityPipeline(
        llm,
        settings=settings or make_settings(),
        audit_logger=audit,
        metrics=metrics,
        **kwargs,
    )
    return pipeline, llm, audit, metrics


@pytest.mark.asyncio
async def test_successful_mock_pipeline_sets_contract_headers():
    pipeline, llm, audit, metrics = build_pipeline()
    ctx = make_context()
    background = BackgroundTasks()

    result = await pipeline.execute(ctx, background)

    assert result.status_code == 200
    assert result.body["object"] == "chat.completion"
    assert result.body["choices"][0]["message"]["content"] == "hello"
    assert result.headers["X-Request-Id"] == "req_test"
    assert result.headers["X-Security-Action"] == "allow"
    assert result.headers["X-Cache-Status"] == "MISS"
    assert float(result.headers["X-Gateway-Overhead-Ms"]) >= 0.0
    assert llm.calls == 1
    assert ctx.final_response == result.body
    assert ctx.overhead_ms >= 0.0
    assert any(timing.stage == "total" for timing in ctx.timings)
    await background()
    assert len(audit.events) == 1
    assert (
        metrics.registry.get_sample_value(
            "gateway_stage_duration_seconds_count", {"stage": "total"}
        )
        == 1.0
    )
    assert metrics.registry.get_sample_value("gateway_overhead_seconds_count") == 1.0


@pytest.mark.asyncio
async def test_prompt_filter_block_skips_upstream_and_audits():
    filter_module = FakePromptFilter(
        SecurityDecision(
            module="prompt_filter",
            action="block",
            reason="injection",
            rule_id="pi-1",
        )
    )
    rate = FakeRateLimiter()
    pipeline, llm, audit, _ = build_pipeline(
        prompt_filter=filter_module, rate_limiter=rate
    )
    ctx = make_context()
    background = BackgroundTasks()

    result = await pipeline.execute(ctx, background)

    assert result.status_code == 403
    assert result.body["error"]["code"] == "prompt_blocked"
    assert result.headers["X-Security-Action"] == "blocked"
    assert llm.calls == 0
    assert rate.calls == 0
    await background()
    assert len(audit.events) == 1
    assert audit.events[0].security_action == "blocked"


@pytest.mark.asyncio
async def test_rate_limit_returns_429_with_retry_after():
    rate = FakeRateLimiter(
        SecurityDecision(
            module="rate_limit",
            action="rate_limit",
            reason="too_many",
            metadata={"retry_after": 7},
        )
    )
    pipeline, llm, _, _ = build_pipeline(rate_limiter=rate)
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 429
    assert result.headers["Retry-After"] == "7"
    assert result.headers["X-Security-Action"] == "rate_limited"
    assert result.body["error"]["type"] == "rate_limit_error"
    assert llm.calls == 0


@pytest.mark.asyncio
async def test_topic_rails_block_returns_403():
    topic = FakeTopicRails(
        SecurityDecision(module="topic_rails", action="block", reason="topic")
    )
    pipeline, llm, _, _ = build_pipeline(topic_rails=topic)
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 403
    assert result.body["error"]["code"] == "topic_blocked"
    assert llm.calls == 0


@pytest.mark.asyncio
async def test_cache_hit_skips_upstream_and_reports_hit():
    cached = chat_response("cached")
    cache = FakeCache(cached=cached)
    pipeline, llm, _, _ = build_pipeline(semantic_cache=cache)
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    assert result.body["choices"][0]["message"]["content"] == "cached"
    assert result.headers["X-Cache-Status"] == "HIT"
    assert llm.calls == 0
    assert cache.lookup_calls == 1
    assert cache.stored == []


@pytest.mark.asyncio
async def test_pii_masker_modifies_output_and_marks_response():
    masker = FakePIIMasker("redacted")
    pipeline, _, _, _ = build_pipeline(pii_masker=masker)
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    assert result.body["choices"][0]["message"]["content"] == "redacted"
    assert result.headers["X-Security-Action"] == "masked"
    assert masker.calls == 1
    assert any(d.module == "pii_masking" for d in ctx.decisions)


@pytest.mark.asyncio
async def test_url_verifier_modifies_output_and_marks_response():
    verifier = FakeURLVerifier("safe-url")
    pipeline, _, _, _ = build_pipeline(url_verifier=verifier)
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.body["choices"][0]["message"]["content"] == "safe-url"
    assert result.headers["X-Security-Action"] == "masked"
    assert verifier.calls == 1


@pytest.mark.asyncio
async def test_url_verifier_block_policy_suppresses_unsafe_response():
    verifier = FakeURLVerifier("unsafe response", action="block")
    pipeline, _, _, _ = build_pipeline(url_verifier=verifier)
    result = await pipeline.execute(make_context())

    assert result.status_code == 403
    assert result.body["error"]["code"] == "unsafe_output_blocked"
    assert "unsafe response" not in str(result.body)


@pytest.mark.asyncio
async def test_upstream_timeout_returns_openai_style_504():
    pipeline, llm, _, _ = build_pipeline(FakeLLM(error=UpstreamTimeoutError()))
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 504
    assert result.body["error"]["type"] == "upstream_timeout"
    assert result.body["error"]["request_id"] == "req_test"
    assert llm.calls == 1


@pytest.mark.asyncio
async def test_upstream_error_returns_openai_style_502():
    pipeline, _, _, _ = build_pipeline(
        FakeLLM(error=UpstreamError("boom", status_code=400))
    )
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 502
    assert result.body["error"]["type"] == "upstream_error"


@pytest.mark.asyncio
async def test_invalid_upstream_body_returns_502():
    pipeline, _, _, _ = build_pipeline(FakeLLM(response=[]))
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 502
    assert result.body["error"]["code"] == "bad_gateway"


@pytest.mark.asyncio
async def test_successful_response_is_stored_in_cache():
    cache = FakeCache()
    pipeline, _, _, _ = build_pipeline(semantic_cache=cache)
    ctx = make_context()
    background = BackgroundTasks()

    result = await pipeline.execute(ctx, background)
    await background()

    assert result.status_code == 200
    assert len(cache.stored) == 1
    assert cache.stored[0] == result.body


@pytest.mark.asyncio
async def test_blocked_response_is_not_stored_in_cache():
    cache = FakeCache()
    pipeline, _, _, _ = build_pipeline(
        prompt_filter=FakePromptFilter(
            SecurityDecision(module="prompt_filter", action="block", reason="x")
        ),
        semantic_cache=cache,
    )
    ctx = make_context()
    background = BackgroundTasks()

    await pipeline.execute(ctx, background)
    await background()

    assert cache.stored == []


@pytest.mark.asyncio
async def test_cache_store_failure_never_breaks_response():
    cache = FakeCache(store_error=RuntimeError("redis down"))
    pipeline, _, _, _ = build_pipeline(semantic_cache=cache)
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200


@pytest.mark.asyncio
async def test_policy_resolver_populates_identity_and_policy():
    policy = PolicyProfile()
    policy.semantic_cache.enabled = False
    pipeline, _, _, _ = build_pipeline(
        policy_resolver=FakeResolver(
            user_id="alice", user_group="security", policy=policy
        )
    )
    ctx = make_context(headers={"x-user-id": "ignored"})

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    assert ctx.user_id == "alice"
    assert ctx.user_group == "security"
    assert result.headers["X-Cache-Status"] == "BYPASS"


@pytest.mark.asyncio
async def test_policy_resolver_failure_uses_safe_defaults():
    pipeline, _, _, _ = build_pipeline(
        policy_resolver=FakeResolver(error=RuntimeError("bad headers"))
    )
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    assert ctx.user_id == "anonymous"
    assert any(
        timing.stage == "policy" and timing.status == "error" for timing in ctx.timings
    )


@pytest.mark.asyncio
async def test_prompt_filter_timeout_fails_open():
    filter_module = FakePromptFilter(delay=0.05)
    pipeline, llm, _, _ = build_pipeline(
        prompt_filter=filter_module,
        settings=make_settings(security_stage_timeout_ms=1.0),
    )
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    assert llm.calls == 1
    reasons = {decision.reason for decision in ctx.decisions}
    assert "stage_timeout_fail_open" in reasons
    assert "security_stage_timeout" in reasons


@pytest.mark.asyncio
async def test_rate_limiter_timeout_fails_open():
    rate = FakeRateLimiter(delay=0.05)
    pipeline, llm, _, _ = build_pipeline(
        rate_limiter=rate,
        settings=make_settings(security_stage_timeout_ms=1.0),
    )
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    assert llm.calls == 1
    assert any(
        decision.module == "rate_limit" and decision.action == "audit"
        for decision in ctx.decisions
    )


@pytest.mark.asyncio
async def test_cache_lookup_error_fails_open():
    cache = FakeCache(lookup_error=RuntimeError("redis down"))
    pipeline, llm, _, _ = build_pipeline(semantic_cache=cache)
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    assert llm.calls == 1
    assert any(
        decision.module == "semantic_cache" and decision.action == "audit"
        for decision in ctx.decisions
    )


@pytest.mark.asyncio
async def test_cache_lookup_timeout_fails_open():
    cache = FakeCache(lookup_delay=0.05)
    pipeline, llm, _, _ = build_pipeline(
        semantic_cache=cache,
        settings=make_settings(security_stage_timeout_ms=1.0),
    )
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    assert llm.calls == 1
    assert any(
        decision.module == "semantic_cache" and decision.action == "audit"
        for decision in ctx.decisions
    )


@pytest.mark.asyncio
async def test_post_processing_errors_fail_open_per_module():
    masker = FakePIIMasker(error=RuntimeError("pii failed"))
    verifier = FakeURLVerifier(error=RuntimeError("url failed"))
    pipeline, _, _, _ = build_pipeline(pii_masker=masker, url_verifier=verifier)
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    assert result.body["choices"][0]["message"]["content"] == "hello"
    modules = {decision.module for decision in ctx.decisions}
    assert {"pii_masking", "url_verifier"} <= modules


@pytest.mark.asyncio
async def test_input_masking_runs_before_upstream_when_enabled():
    policy = PolicyProfile()
    policy.pii_masking.mask_input = True
    masker = FakePIIMasker()
    pipeline, llm, _, _ = build_pipeline(
        pii_masker=masker, policy_resolver=FakeResolver(policy=policy)
    )
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    assert masker.input_calls == 1
    assert llm.calls == 1


@pytest.mark.asyncio
async def test_input_masking_block_stops_before_upstream():
    class BlockingMasker(FakePIIMasker):
        async def mask_input(self, text, ctx):
            self.input_calls += 1
            return "[MASKED_SECRET]", [
                SecurityDecision(
                    module="pii_masking", action="block", reason="secret_detected"
                )
            ]

    policy = PolicyProfile()
    policy.pii_masking.mask_input = True
    policy.pii_masking.mode = "block_on_secret"
    masker = BlockingMasker()
    pipeline, llm, _, _ = build_pipeline(
        pii_masker=masker, policy_resolver=FakeResolver(policy=policy)
    )

    result = await pipeline.execute(make_context())

    assert result.status_code == 403
    assert result.body["error"]["code"] == "secret_input_blocked"
    assert llm.calls == 0


@pytest.mark.asyncio
async def test_disabled_policy_sections_are_not_invoked():
    policy = PolicyProfile()
    policy.prompt_filter.enabled = False
    policy.rate_limit.enabled = False
    policy.topic_rails.enabled = False
    policy.semantic_cache.enabled = False
    policy.pii_masking.enabled = False
    policy.url_verifier.enabled = False
    prompt = FakePromptFilter()
    rate = FakeRateLimiter()
    topic = FakeTopicRails()
    cache = FakeCache(cached=chat_response("cached"))
    masker = FakePIIMasker()
    verifier = FakeURLVerifier()
    pipeline, llm, _, _ = build_pipeline(
        prompt_filter=prompt,
        rate_limiter=rate,
        topic_rails=topic,
        semantic_cache=cache,
        pii_masker=masker,
        url_verifier=verifier,
        policy_resolver=FakeResolver(policy=policy),
    )
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    assert llm.calls == 1
    assert prompt.calls == 0
    assert rate.calls == 0
    assert topic.calls == 0
    assert cache.lookup_calls == 0
    assert masker.calls == 0
    assert verifier.calls == 0
    assert result.headers["X-Cache-Status"] == "BYPASS"


@pytest.mark.asyncio
async def test_embedding_runs_in_parallel_when_a_consumer_exists():
    ml = FakeMLClient([0.1, 0.2, 0.3])
    pipeline, _, _, _ = build_pipeline(rate_limiter=FakeRateLimiter(), ml_client=ml)
    ctx = make_context()

    await pipeline.execute(ctx)

    assert ml.calls == 1
    assert ctx.prompt_embedding == [0.1, 0.2, 0.3]


@pytest.mark.asyncio
async def test_embedding_is_not_requested_for_noop_modules():
    ml = FakeMLClient([0.1])
    pipeline, _, _, _ = build_pipeline(ml_client=ml)
    ctx = make_context()

    await pipeline.execute(ctx)

    assert ml.calls == 0
    assert ctx.prompt_embedding is None


@pytest.mark.asyncio
async def test_execute_without_background_tasks_awaits_audit_and_cache():
    cache = FakeCache()
    pipeline, _, audit, _ = build_pipeline(semantic_cache=cache)
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    assert len(audit.events) == 1
    assert len(cache.stored) == 1
