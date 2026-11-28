"""BE-2 security pipeline contract tests (issue #1).

Every explicit result of the contract is covered here:

* ``allow``  - only from an explicit clean verdict of a real component;
* ``block``  - enforced rejection with 403;
* ``unknown``/mock - never a silent allow: an ``audit`` decision with
  ``metadata["degraded"]`` marks the degradation in decisions and audit;
* ``error``  - module exceptions are audited, never swallowed as allow;
* ``timeout`` - ``SECURITY_STAGE_TIMEOUT_MS`` breaches are audited.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from app.core.audit import audit_event_for_tests
from app.modules.guardrails.topic_rails import EmbeddingTopicRails
from app.modules.prompt_filter.service import PromptFilterService
from app.modules.semantic_ratelimit.service import SemanticRateLimiterService
from app.modules.url_verifier.service import URLVerifierService
from app.schemas.context import GatewayContext, SecurityDecision
from app.schemas.policy import PolicyProfile, TopicRailsPolicy, URLVerifierPolicy
from gateway_support import make_context, make_settings
from test_pipeline import (
    FakeLLM,
    FakePromptFilter,
    FakeRateLimiter,
    FakeResolver,
    FakeTopicRails,
    build_pipeline,
)

FAST_TIMEOUT = make_settings(security_stage_timeout_ms=1.0)


def audit_decisions(ctx: GatewayContext) -> list[SecurityDecision]:
    return [decision for decision in ctx.decisions if decision.action == "audit"]


def degraded_reasons(ctx: GatewayContext) -> set[str]:
    return {
        str(decision.metadata.get("degraded"))
        for decision in audit_decisions(ctx)
        if decision.metadata.get("degraded")
    }


# --------------------------------------------------------------------------
# allow: explicit clean verdict from a real component
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_contract_allow_only_from_explicit_clean_verdicts():
    prompt = FakePromptFilter(
        SecurityDecision(module="prompt_filter", action="allow", reason="clean")
    )
    rate = FakeRateLimiter(
        SecurityDecision(module="rate_limit", action="allow", reason="within_limits")
    )
    topic = FakeTopicRails(
        SecurityDecision(
            module="topic_rails", action="allow", reason="no_denied_topic_match"
        )
    )
    pipeline, llm, _, _ = build_pipeline(
        prompt_filter=prompt, rate_limiter=rate, topic_rails=topic
    )
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    assert llm.calls == 1
    assert result.headers["X-Security-Action"] == "allow"
    actions = {decision.action for decision in ctx.decisions}
    assert actions == {"allow"}
    assert not audit_decisions(ctx)
    assert audit_event_for_tests(ctx)["modules_triggered"] == "[]"


@pytest.mark.asyncio
async def test_contract_noop_mock_allows_are_tagged_as_noop_not_verified():
    """Placeholder NoOp modules must say ``noop``, never a verified verdict."""

    pipeline, _, _, _ = build_pipeline(FakeLLM())
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    reasons = {decision.reason for decision in ctx.decisions}
    assert "noop" in reasons


# --------------------------------------------------------------------------
# block: explicit deny
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_contract_block_is_enforced_with_403_and_blocked_header():
    prompt = FakePromptFilter(
        SecurityDecision(
            module="prompt_filter",
            action="block",
            reason="tier1_attack",
            http_status=403,
        )
    )
    pipeline, llm, _, _ = build_pipeline(prompt_filter=prompt)
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 403
    assert result.body["error"]["code"] == "prompt_blocked"
    assert result.headers["X-Security-Action"] == "blocked"
    assert llm.calls == 0
    assert "prompt_filter" in audit_event_for_tests(ctx)["modules_triggered"]


@pytest.mark.asyncio
async def test_contract_mask_result_keeps_response_and_marks_header():
    class MaskingVerifier:
        async def verify_and_sanitize(
            self, text: str, ctx: GatewayContext
        ) -> tuple[str, list[SecurityDecision]]:
            return "[REDACTED_URL]", [
                SecurityDecision(module="url_verifier", action="mask", reason="redact")
            ]

    pipeline, _, _, _ = build_pipeline(url_verifier=MaskingVerifier())
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    assert result.headers["X-Security-Action"] == "masked"
    assert result.body["choices"][0]["message"]["content"] == "[REDACTED_URL]"


# --------------------------------------------------------------------------
# unknown / mock results are never silently allowed
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_contract_unknown_audit_decision_passes_but_stays_visible():
    prompt = FakePromptFilter(
        SecurityDecision(
            module="prompt_filter",
            action="audit",
            reason="ml_unknown_degraded",
            metadata={"degraded": "ml_unknown"},
        )
    )
    pipeline, llm, _, _ = build_pipeline(prompt_filter=prompt)
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    assert llm.calls == 1
    assert "ml_unknown" in degraded_reasons(ctx)
    assert "prompt_filter" in audit_event_for_tests(ctx)["modules_triggered"]


@pytest.mark.asyncio
async def test_contract_degraded_allow_is_mirrored_into_audit_decision():
    rate = FakeRateLimiter(
        SecurityDecision(
            module="rate_limit",
            action="allow",
            reason="embedding_unavailable",
            metadata={"degraded": "missing_embedding"},
        )
    )
    pipeline, _, _, _ = build_pipeline(rate_limiter=rate)
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    mirrors = [
        decision
        for decision in audit_decisions(ctx)
        if decision.reason == "degraded_allow:embedding_unavailable"
    ]
    assert mirrors and mirrors[0].metadata["degraded"] == "missing_embedding"
    assert "rate_limit" in audit_event_for_tests(ctx)["modules_triggered"]


class InvalidDecisionModule:
    async def check_and_record(
        self, ctx: GatewayContext
    ) -> dict[str, Any]:  # not a SecurityDecision
        return {"verdict": "maybe"}

    async def check(self, ctx: GatewayContext) -> dict[str, Any]:
        return {"verdict": "maybe"}


@pytest.mark.asyncio
async def test_contract_invalid_decision_from_module_is_audited_not_allowed():
    pipeline, llm, _, _ = build_pipeline(
        rate_limiter=InvalidDecisionModule(),
        topic_rails=InvalidDecisionModule(),
        settings=make_settings(),
    )
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    assert llm.calls == 1
    invalid = [
        decision
        for decision in audit_decisions(ctx)
        if decision.reason
        in {"invalid_decision_fail_open", "invalid_decision_degraded"}
    ]
    assert {decision.module for decision in invalid} == {"rate_limit", "topic_rails"}
    assert not any(
        decision.action == "allow" and decision.reason.endswith("fail_open")
        for decision in ctx.decisions
    )


# --------------------------------------------------------------------------
# module errors
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_contract_module_errors_are_audited_and_fail_open():
    prompt = FakePromptFilter(error=RuntimeError("filter crashed"))
    rate = FakeRateLimiter(error=RuntimeError("redis crashed"))
    topic = FakeTopicRails(error=RuntimeError("ml crashed"))
    pipeline, llm, _, _ = build_pipeline(
        prompt_filter=prompt, rate_limiter=rate, topic_rails=topic
    )
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    assert llm.calls == 1
    modules = {decision.module for decision in audit_decisions(ctx)}
    assert {"prompt_filter", "rate_limit", "topic_rails"} <= modules
    for decision in ctx.decisions:
        if decision.reason.endswith("fail_open"):
            assert decision.action == "audit"
            assert decision.metadata.get("degraded") == "module_error"
    assert "module_error" in degraded_reasons(ctx)


@pytest.mark.asyncio
async def test_contract_policy_resolver_error_audits_degradation():
    resolver = FakeResolver(error=RuntimeError("guardrails down"))
    pipeline, _, _, _ = build_pipeline(policy_resolver=resolver)
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    policies = [
        decision for decision in audit_decisions(ctx) if decision.module == "policy"
    ]
    assert policies
    assert policies[0].reason == "policy_resolve_error_default_policy"
    assert policies[0].metadata["degraded"] == "policy_error"


# --------------------------------------------------------------------------
# SECURITY_STAGE_TIMEOUT_MS breaches
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_contract_prompt_filter_timeout_is_audited_not_allowed():
    prompt = FakePromptFilter(delay=0.05)
    pipeline, llm, _, _ = build_pipeline(prompt_filter=prompt, settings=FAST_TIMEOUT)
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    assert llm.calls == 1
    reasons = {decision.reason for decision in ctx.decisions}
    assert "security_stage_timeout" in reasons
    assert "stage_timeout_fail_open" in reasons
    assert "stage_timeout" in degraded_reasons(ctx)


@pytest.mark.asyncio
async def test_contract_rate_limiter_timeout_is_audited_not_allowed():
    rate = FakeRateLimiter(delay=0.05)
    pipeline, llm, _, _ = build_pipeline(rate_limiter=rate, settings=FAST_TIMEOUT)
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    assert llm.calls == 1
    timeouts = [
        decision
        for decision in audit_decisions(ctx)
        if decision.module == "rate_limit"
        and decision.reason == "stage_timeout_fail_open"
    ]
    assert any(
        decision.metadata.get("degraded") == "stage_timeout" for decision in timeouts
    )


@pytest.mark.asyncio
async def test_contract_topic_rails_timeout_is_audited_not_allowed():
    topic = FakeTopicRails(delay=0.05)
    pipeline, llm, _, _ = build_pipeline(topic_rails=topic, settings=FAST_TIMEOUT)
    ctx = make_context()

    result = await pipeline.execute(ctx)

    assert result.status_code == 200
    assert llm.calls == 1
    assert any(
        decision.module == "topic_rails"
        and decision.action == "audit"
        and decision.metadata.get("degraded") == "stage_timeout"
        for decision in ctx.decisions
    )


# --------------------------------------------------------------------------
# Module-level contract: PromptFilterService
# --------------------------------------------------------------------------


class UnknownML:
    async def detect_prompt_injection(self, text: str) -> bool | None:
        return None


class BrokenML:
    async def detect_prompt_injection(self, text: str) -> bool | None:
        raise OSError("ml-inference offline")


class MockML:
    """A mock classifier with an explicit clean bool - still not protection."""

    async def detect_prompt_injection_verdict(self, text: str) -> tuple[bool, bool]:
        return False, True


class RealCleanML:
    async def detect_prompt_injection(self, text: str) -> bool:
        return False


@pytest.mark.asyncio
async def test_prompt_filter_unknown_ml_is_audit_not_silent_allow():
    decision = await PromptFilterService(UnknownML()).check(make_context())
    assert decision.action == "audit"
    assert decision.reason == "ml_unknown_degraded"
    assert decision.metadata["degraded"] == "ml_unknown"


@pytest.mark.asyncio
async def test_prompt_filter_ml_error_is_audit_not_silent_allow():
    decision = await PromptFilterService(BrokenML()).check(make_context())
    assert decision.action == "audit"
    assert decision.reason == "ml_error_degraded"
    assert decision.metadata["degraded"] == "ml_unavailable"


@pytest.mark.asyncio
async def test_prompt_filter_mock_ml_clean_is_audit_not_verified_allow():
    decision = await PromptFilterService(MockML()).check(make_context())
    assert decision.action == "audit"
    assert decision.reason == "ml_mock_degraded"
    assert decision.metadata["degraded"] == "ml_mock"


@pytest.mark.asyncio
async def test_prompt_filter_real_clean_verdict_is_allow():
    decision = await PromptFilterService(RealCleanML()).check(make_context())
    assert decision.action == "allow"
    assert decision.reason == "clean"


@pytest.mark.asyncio
async def test_prompt_filter_fail_closed_blocks_unknown():
    ctx = make_context()
    ctx.policy.prompt_filter.fail_closed = True
    decision = await PromptFilterService(UnknownML()).check(ctx)
    assert decision.action == "block"
    assert decision.reason == "ml_unavailable_fail_closed"
    assert decision.http_status == 503


# --------------------------------------------------------------------------
# Module-level contract: URLVerifierService
# --------------------------------------------------------------------------


class DeadProvider:
    async def check_batch(self, urls, timeout_ms: int = 200):
        raise OSError("threat intel offline")


class EmptyProvider:
    async def check_batch(self, urls, timeout_ms: int = 200):
        return {}


def url_ctx(**policy_kwargs: Any) -> GatewayContext:
    return make_context(
        policy=PolicyProfile(url_verifier=URLVerifierPolicy(**policy_kwargs))
    )


@pytest.mark.asyncio
async def test_url_verifier_provider_timeout_is_audited():
    _, decisions = await URLVerifierService(DeadProvider()).verify_and_sanitize(
        "See https://reputation-needed.test/doc for details",
        url_ctx(),
    )
    assert [decision.action for decision in decisions] == ["audit"]
    assert decisions[0].reason == "url_verdict_timeout"
    assert decisions[0].metadata["degraded"] == "provider_timeout"


@pytest.mark.asyncio
async def test_url_verifier_unknown_verdict_is_audited():
    _, decisions = await URLVerifierService(EmptyProvider()).verify_and_sanitize(
        "See https://reputation-needed.test/doc for details",
        url_ctx(),
    )
    assert [decision.action for decision in decisions] == ["audit"]
    assert decisions[0].reason == "url_verdict_unknown"


@pytest.mark.asyncio
async def test_url_verifier_mock_safe_verdict_is_audited_as_mock():
    _, decisions = await URLVerifierService().verify_and_sanitize(
        "See https://some-random-host.test/doc for details",
        url_ctx(),
    )
    assert [decision.action for decision in decisions] == ["audit"]
    assert decisions[0].reason == "url_verdict_mock"
    assert decisions[0].metadata["degraded"] == "mock_safe"


@pytest.mark.asyncio
async def test_url_verifier_allowlisted_domain_is_a_verified_pass():
    _, decisions = await URLVerifierService().verify_and_sanitize(
        "See https://example.com/docs for details",
        url_ctx(allowed_domains=["example.com"]),
    )
    assert decisions == []


# --------------------------------------------------------------------------
# Module-level contract: topic rails and semantic rate limiter
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_topic_rails_unavailable_embeddings_allow_is_marked_degraded():
    rails = EmbeddingTopicRails(BrokenML())
    ctx = make_context(
        policy=PolicyProfile(topic_rails=TopicRailsPolicy(denied_topics=["salaries"])),
        prompt_embedding=[1.0, 0.0],
    )

    decision = await rails.check(ctx)

    assert decision.action == "allow"
    assert decision.reason == "embeddings_unavailable"
    assert decision.metadata["degraded"] == "ml_unavailable"


@pytest.mark.asyncio
async def test_topic_rails_missing_embedding_allow_is_marked_degraded():
    rails = EmbeddingTopicRails(RealCleanML())
    ctx = make_context(
        policy=PolicyProfile(topic_rails=TopicRailsPolicy(denied_topics=["salaries"])),
        prompt_embedding=None,
    )

    decision = await rails.check(ctx)

    assert decision.action == "allow"
    assert decision.reason == "no_embedding"
    assert decision.metadata["degraded"] == "missing_embedding"


class StubState:
    def __init__(self) -> None:
        self.rpm_count = 0
        self.probe_count = 0
        self.history: list = []


class StubStore:
    async def read_state(self, user_id, now, **kwargs):
        return StubState()

    async def record_request(self, *args, **kwargs):
        return None


class DeadAnchors:
    async def get(self):
        return None


def rate_limiter(**kwargs: Any) -> SemanticRateLimiterService:
    return SemanticRateLimiterService(
        redis=SimpleNamespace(client=None),
        ml_client=None,
        store=StubStore(),
        **kwargs,
    )


@pytest.mark.asyncio
async def test_rate_limiter_missing_embedding_allow_is_marked_degraded():
    limiter = rate_limiter(anchors=DeadAnchors())
    ctx = make_context(prompt_embedding=None)

    decision = await limiter.check_and_record(ctx)

    assert decision.action == "allow"
    assert decision.reason == "embedding_unavailable"
    assert decision.metadata["degraded"] == "missing_embedding"


@pytest.mark.asyncio
async def test_rate_limiter_anchor_failure_allow_is_marked_degraded():
    limiter = rate_limiter(anchors=DeadAnchors())
    ctx = make_context(prompt_embedding=[1.0, 0.0])

    decision = await limiter.check_and_record(ctx)

    assert decision.action == "allow"
    assert decision.reason == "within_limits"
    assert decision.metadata["degraded"] == "anchor_unavailable"


@pytest.mark.asyncio
async def test_rate_limiter_full_verdict_within_limits_has_no_degradation():
    class LiveAnchors:
        async def get(self):
            import numpy as np

            return np.array([[1.0, 0.0]], dtype=np.float32)

    limiter = rate_limiter(anchors=LiveAnchors())
    ctx = make_context(prompt_embedding=[0.0, 1.0])
    ctx.policy.rate_limit.probe_threshold = 0.99

    decision = await limiter.check_and_record(ctx)

    assert decision.action == "allow"
    assert decision.reason == "within_limits"
    assert "degraded" not in decision.metadata
