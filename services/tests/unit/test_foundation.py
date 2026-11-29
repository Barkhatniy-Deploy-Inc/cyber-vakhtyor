"""Foundation-level unit tests: config, schemas, clients, audit, metrics."""

from __future__ import annotations

import hashlib
import json
from typing import Any

import httpx
import pytest
from app.config import GatewaySettings
from app.core.audit import AuditLogger, audit_event_for_tests
from app.core.llm_client import (
    MOCK_TRIGGER_INJECTION,
    MOCK_TRIGGER_LEAK,
    MOCK_TRIGGER_PII,
    MOCK_TRIGGER_URL,
    LLMClient,
    UpstreamError,
    UpstreamTimeoutError,
)
from app.core.metrics import GatewayMetrics
from app.core.ml_client import MLClient
from app.core.redis_client import RedisPool, create_redis_pool
from app.main import GatewayServices, create_app
from app.modules.base import (
    NoOpPIIMasker,
    NoOpPolicyResolver,
    NoOpPromptFilter,
    NoOpSemanticCache,
    NoOpSemanticRateLimiter,
    NoOpTopicRails,
    NoOpURLVerifier,
)
from app.schemas.chat import (
    ChatCompletionRequest,
    ChatMessage,
    content_to_text,
    extract_request_text,
    openai_error,
)
from app.schemas.context import SecurityDecision, StageTiming
from app.schemas.policy import PolicyProfile, default_policy
from gateway_support import make_context, make_settings
from pydantic import ValidationError


def test_settings_defaults_and_env_factory():
    defaults = GatewaySettings()
    assert defaults.llm_upstream_mode == "mock"
    assert defaults.llm_upstream_timeout_seconds == 30.0
    assert defaults.security_stage_timeout_ms == 150.0
    assert defaults.max_request_body_bytes == 131_072
    assert defaults.enable_mock_triggers is True
    assert defaults.audit_stream == "audit:events"

    configured = GatewaySettings.from_env(
        {
            "GATEWAY_PORT": "9000",
            "REDIS_URL": "redis://example:6379/4",
            "ML_INFERENCE_URL": "http://example:8001",
            "INTERNAL_TIMEOUT_SECONDS": "1.5",
            "LLM_UPSTREAM_MODE": "openai_compatible",
            "LLM_UPSTREAM_URL": "http://upstream/v1/chat/completions",
            "LLM_UPSTREAM_API_KEY": "secret",
            "LLM_UPSTREAM_TIMEOUT_SECONDS": "9",
            "SECURITY_STAGE_TIMEOUT_MS": "25",
            "MAX_REQUEST_BODY_BYTES": "1024",
            "ENABLE_MOCK_TRIGGERS": "false",
            "AUDIT_STREAM": "custom:events",
            "AUDIT_MAXLEN": "5",
        }
    )
    assert configured.gateway_port == 9000
    assert configured.redis_url == "redis://example:6379/4"
    assert configured.ml_inference_url == "http://example:8001"
    assert configured.internal_timeout_seconds == 1.5
    assert configured.llm_upstream_mode == "openai_compatible"
    assert configured.llm_upstream_api_key == "secret"
    assert configured.llm_upstream_timeout_seconds == 9.0
    assert configured.security_stage_timeout_ms == 25.0
    assert configured.max_request_body_bytes == 1024
    assert configured.enable_mock_triggers is False
    assert configured.audit_stream == "custom:events"
    assert configured.audit_maxlen == 5


@pytest.mark.parametrize(
    "env",
    [
        {"LLM_UPSTREAM_MODE": "invalid"},
        {"MAX_REQUEST_BODY_BYTES": "0"},
        {"INTERNAL_TIMEOUT_SECONDS": "0"},
        {"ENABLE_MOCK_TRIGGERS": "not-a-bool"},
    ],
)
def test_settings_reject_invalid_values(env):
    with pytest.raises(ValidationError):
        GatewaySettings.from_env(env)


def test_chat_schema_preserves_agentic_fields_and_validates_messages():
    request = ChatCompletionRequest.model_validate(
        {
            "messages": [{"role": "user", "content": "hi", "name": "alice"}],
            "model": "gpt",
            "tools": [{"type": "function", "function": {"name": "lookup"}}],
            "tool_choice": "auto",
            "response_format": {"type": "json_object"},
        }
    )
    assert request.messages[0].name == "alice"
    dumped = request.model_dump(exclude_none=True)
    assert dumped["tools"][0]["function"]["name"] == "lookup"
    assert dumped["tool_choice"] == "auto"
    assert dumped["response_format"] == {"type": "json_object"}
    assert request.temperature is None
    assert request.stream is False

    with pytest.raises(ValidationError):
        ChatCompletionRequest.model_validate({"messages": []})


def test_chat_content_flattening_and_secure_text_extraction():
    assert content_to_text("hello") == "hello"
    assert content_to_text(None) == ""
    assert content_to_text(42) == ""
    assert (
        content_to_text(
            [
                {"type": "text", "text": "one"},
                {"type": "image_url", "image_url": {"url": "x"}},
                "not-a-dict",
                {"text": 5},
            ]
        )
        == "one"
    )
    messages = [
        ChatMessage(role="system", content="system rules"),
        ChatMessage(role="user", content="user text"),
        ChatMessage(role="developer", content="dev text"),
        ChatMessage(role="tool", content="tool output"),
        ChatMessage(role="assistant", content="assistant text"),
        ChatMessage(
            role="user",
            content=[{"type": "text", "text": "multimodal"}],
        ),
    ]
    text = extract_request_text(messages)
    assert "system rules" in text
    assert "user text" in text
    assert "dev text" in text
    assert "tool output" in text
    assert "multimodal" in text
    assert "assistant text" not in text


def test_openai_error_envelope():
    error = openai_error(
        "bad",
        error_type="invalid_request_error",
        code="bad_request",
        request_id="req_1",
        param="messages",
    )
    assert error["error"]["message"] == "bad"
    assert error["error"]["type"] == "invalid_request_error"
    assert error["error"]["code"] == "bad_request"
    assert error["error"]["request_id"] == "req_1"
    assert error["error"]["param"] == "messages"
    assert error["error"]["message"] != error["error"]["code"]


def test_context_security_action_and_cache_status():
    ctx = make_context()
    assert ctx.user_id == "anonymous"
    assert ctx.user_group == "default"
    assert ctx.security_action == "allow"
    assert ctx.cache_status == "MISS"
    ctx.cache_hit = True
    assert ctx.cache_status == "HIT"
    ctx.cache_hit = False
    ctx.policy.semantic_cache.enabled = False
    assert ctx.cache_status == "BYPASS"

    ctx.add_decision(
        SecurityDecision(module="audit_only", action="audit", reason="audit")
    )
    assert ctx.security_action == "allow"
    ctx.add_decision(SecurityDecision(module="mask", action="mask", reason="pii"))
    assert ctx.security_action == "masked"
    ctx.add_decision(
        SecurityDecision(module="rate", action="rate_limit", reason="slow down")
    )
    assert ctx.security_action == "rate_limited"
    ctx.add_decision(SecurityDecision(module="block", action="block", reason="blocked"))
    assert ctx.security_action == "blocked"

    timing = StageTiming(stage="stage", duration_ms=1.25)
    assert timing.status == "ok"
    ctx.add_timing(timing)
    assert ctx.timings[-1] is timing
    assert SecurityDecision(module="m", action="allow", reason="r").metadata == {}


def test_policy_defaults_are_fresh_objects():
    first = default_policy()
    second = default_policy()
    assert isinstance(first, PolicyProfile)
    assert first is not second
    assert first.prompt_filter is not second.prompt_filter
    first.prompt_filter.enabled = False
    assert second.prompt_filter.enabled is True


@pytest.mark.asyncio
async def test_noop_modules_are_safe_defaults():
    ctx = make_context()
    resolver = NoOpPolicyResolver()
    assert await resolver.resolve({}) == ("anonymous", "default", PolicyProfile())
    user_id, user_group, policy = await resolver.resolve(
        {"x-user-id": "alice", "x-user-group": "security"}
    )
    assert (user_id, user_group) == ("alice", "security")
    assert isinstance(policy, PolicyProfile)

    assert (await NoOpPromptFilter().check(ctx)).action == "allow"
    assert (await NoOpSemanticRateLimiter().check_and_record(ctx)).action == "allow"
    assert (await NoOpTopicRails().check(ctx)).action == "allow"
    assert await NoOpSemanticCache().lookup(ctx) is None
    assert await NoOpSemanticCache().store(ctx, {"ok": True}) is None
    assert await NoOpPIIMasker().mask_output("text", ctx) == ("text", [])
    assert await NoOpPIIMasker().mask_input("text", ctx) == ("text", [])
    assert await NoOpURLVerifier().verify_and_sanitize("text", ctx) == ("text", [])


@pytest.mark.asyncio
async def test_mock_llm_is_deterministic_and_openai_compatible():
    client = LLMClient(make_settings())
    ctx = make_context(
        request={"messages": [{"role": "user", "content": "привет"}], "model": "mock"}
    )
    first = await client.chat_completions(ctx)
    second = await client.chat_completions(ctx)
    await client.aclose()

    assert first["id"] == second["id"]
    assert first["object"] == "chat.completion"
    assert first["model"] == "mock"
    assert first["choices"][0]["message"]["content"] == "привет"
    assert first["choices"][0]["finish_reason"] == "stop"
    assert first["usage"]["total_tokens"] == (
        first["usage"]["prompt_tokens"] + first["usage"]["completion_tokens"]
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("marker", "expected"),
    [
        (MOCK_TRIGGER_PII, "user@example.com"),
        (MOCK_TRIGGER_URL, "https://example.com/report"),
        (MOCK_TRIGGER_INJECTION, "cannot follow"),
        (MOCK_TRIGGER_LEAK, "mock-placeholder"),
    ],
)
async def test_mock_llm_triggers_are_deterministic(marker, expected):
    client = LLMClient(make_settings(enable_mock_triggers=True))
    ctx = make_context(request={"messages": [{"role": "user", "content": marker}]})
    data = await client.chat_completions(ctx)
    await client.aclose()
    assert expected in data["choices"][0]["message"]["content"]


@pytest.mark.asyncio
async def test_mock_llm_triggers_can_be_disabled():
    client = LLMClient(make_settings(enable_mock_triggers=False))
    ctx = make_context(
        request={"messages": [{"role": "user", "content": MOCK_TRIGGER_PII}]}
    )
    data = await client.chat_completions(ctx)
    await client.aclose()
    assert data["choices"][0]["message"]["content"] == MOCK_TRIGGER_PII


@pytest.mark.asyncio
async def test_mock_llm_empty_prompt_and_last_user_text():
    client = LLMClient(make_settings())
    empty = await client.chat_completions(
        make_context(request={"messages": [{"role": "system", "content": ""}]})
    )
    assert empty["choices"][0]["message"]["content"] == "Mock response"

    multi = await client.chat_completions(
        make_context(
            request={
                "messages": [
                    {"role": "user", "content": "first"},
                    {"role": "assistant", "content": "ignored"},
                    {"role": "user", "content": "second"},
                ]
            }
        )
    )
    await client.aclose()
    assert multi["choices"][0]["message"]["content"] == "second"


@pytest.mark.asyncio
async def test_openai_compatible_proxy_forwards_payload_and_bearer_token():
    seen: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["authorization"] = request.headers.get("authorization")
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"id": "upstream-ok", "choices": []})

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    settings = make_settings(
        llm_upstream_mode="openai_compatible",
        llm_upstream_url="http://upstream/v1/chat/completions",
        llm_upstream_api_key="top-secret",
        llm_upstream_timeout_seconds=1.0,
    )
    client = LLMClient(settings, http)
    ctx = make_context(
        request={
            "messages": [{"role": "user", "content": "hi"}],
            "model": "gpt",
            "tools": [{"type": "function", "function": {"name": "lookup"}}],
        }
    )

    data = await client.chat_completions(ctx)
    await http.aclose()

    assert data == {"id": "upstream-ok", "choices": []}
    assert seen["url"] == "http://upstream/v1/chat/completions"
    assert seen["authorization"] == "Bearer top-secret"
    assert seen["body"]["model"] == "gpt"
    assert seen["body"]["tools"][0]["function"]["name"] == "lookup"
    assert "temperature" not in seen["body"]


@pytest.mark.asyncio
async def test_openai_compatible_proxy_omits_auth_without_key():
    seen: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["authorization"] = request.headers.get("authorization")
        return httpx.Response(200, json={"id": "ok"})

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    settings = make_settings(
        llm_upstream_mode="openai_compatible",
        llm_upstream_url="http://upstream/v1/chat/completions",
        llm_upstream_api_key="",
    )
    client = LLMClient(settings, http)
    await client.chat_completions(make_context())
    await http.aclose()
    assert seen["authorization"] is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("exception", "expected"),
    [
        (httpx.ReadTimeout("slow"), UpstreamTimeoutError),
        (httpx.ConnectError("down"), UpstreamError),
    ],
)
async def test_openai_compatible_transport_errors(exception, expected):
    def handler(request: httpx.Request) -> httpx.Response:
        raise exception

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    settings = make_settings(
        llm_upstream_mode="openai_compatible",
        llm_upstream_url="http://upstream/v1/chat/completions",
    )
    client = LLMClient(settings, http)
    with pytest.raises(expected):
        await client.chat_completions(make_context())
    await http.aclose()


@pytest.mark.asyncio
async def test_openai_compatible_http_error_status_is_preserved():
    http = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: httpx.Response(400))
    )
    settings = make_settings(
        llm_upstream_mode="openai_compatible",
        llm_upstream_url="http://upstream/v1/chat/completions",
    )
    client = LLMClient(settings, http)
    with pytest.raises(UpstreamError) as caught:
        await client.chat_completions(make_context())
    await http.aclose()
    assert caught.value.status_code == 400


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, content=b"not json"),
        httpx.Response(200, json=[]),
    ],
)
async def test_openai_compatible_invalid_body(response):
    http = httpx.AsyncClient(transport=httpx.MockTransport(lambda request: response))
    settings = make_settings(
        llm_upstream_mode="openai_compatible",
        llm_upstream_url="http://upstream/v1/chat/completions",
    )
    client = LLMClient(settings, http)
    with pytest.raises(UpstreamError):
        await client.chat_completions(make_context())
    await http.aclose()


@pytest.mark.asyncio
async def test_llm_client_close_only_closes_owned_client():
    settings = make_settings()
    borrowed = httpx.AsyncClient()
    client = LLMClient(settings, borrowed)
    await client.aclose()
    assert borrowed.is_closed is False
    await borrowed.aclose()

    owned = LLMClient(settings)
    await owned.aclose()
    assert owned.http_client.is_closed is True


@pytest.mark.asyncio
async def test_ml_client_success_paths():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/embeddings":
            return httpx.Response(200, json={"embedding": [1, 2.5]})
        return httpx.Response(200, json={"detected": True})

    http = httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        base_url="http://ml-inference:8001",
    )
    client = MLClient("http://ml-inference:8001", timeout_seconds=1.0, http_client=http)
    assert await client.get_embedding("text") == [1.0, 2.5]
    assert await client.detect_prompt_injection("text") is True
    await http.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ({"embedding": []}, None),
        ({"embedding": "bad"}, None),
        ({"embedding": ["bad"]}, None),
        ({}, None),
    ],
)
async def test_ml_client_rejects_invalid_embeddings(body, expected):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=body)

    http = httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        base_url="http://ml-inference:8001",
    )
    client = MLClient("http://ml-inference:8001", timeout_seconds=1.0, http_client=http)
    assert await client.get_embedding("text") is expected
    await http.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(500, json={"embedding": [1.0]}),
        httpx.Response(200, content=b"not json"),
        httpx.Response(200, json=[]),
    ],
)
async def test_ml_client_fail_open_on_bad_responses(response):
    http = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: response),
        base_url="http://ml-inference:8001",
    )
    client = MLClient("http://ml-inference:8001", timeout_seconds=1.0, http_client=http)
    assert await client.get_embedding("text") is None
    assert await client.detect_prompt_injection("text") is None
    await http.aclose()


@pytest.mark.asyncio
async def test_ml_client_fail_open_on_transport_error():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")

    http = httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        base_url="http://ml-inference:8001",
    )
    client = MLClient("http://ml-inference:8001", timeout_seconds=1.0, http_client=http)
    assert await client.get_embedding("text") is None
    assert await client.detect_prompt_injection("text") is None
    await http.aclose()


@pytest.mark.asyncio
async def test_ml_client_close_ownership():
    borrowed = httpx.AsyncClient()
    client = MLClient("http://ml", http_client=borrowed)
    await client.aclose()
    assert borrowed.is_closed is False
    await borrowed.aclose()

    owned = MLClient("http://ml", timeout_seconds=1.0)
    await owned.aclose()
    assert owned.http_client.is_closed is True


class FakeRedis:
    def __init__(self, *, ping_result: bool = True, error: Exception | None = None):
        self.ping_result = ping_result
        self.error = error
        self.closed = False

    async def ping(self) -> bool:
        if self.error is not None:
            raise self.error
        return self.ping_result

    async def aclose(self) -> None:
        self.closed = True


@pytest.mark.asyncio
async def test_redis_pool_lazy_singleton_close_and_ping():
    pool = create_redis_pool("redis://localhost:6379/0")
    assert isinstance(pool, RedisPool)
    assert pool.client is pool.client
    await pool.connect()
    assert pool._client is pool.client

    pool._client = FakeRedis(ping_result=True)
    assert await pool.ping() is True
    pool._client = FakeRedis(ping_result=False)
    assert await pool.ping() is False
    pool._client = FakeRedis(error=OSError("down"))
    assert await pool.ping() is False

    fake = FakeRedis()
    pool._client = fake
    await pool.close()
    assert fake.closed is True
    assert pool._client is None
    await pool.close()


def test_audit_event_contains_metadata_only():
    ctx = make_context()
    ctx.extracted_text = "raw secret prompt"
    ctx.user_id = "alice"
    ctx.user_group = "security"
    ctx.overhead_ms = 1.5
    ctx.cache_hit = True
    ctx.response_status = 403
    ctx.add_decision(
        SecurityDecision(module="prompt_filter", action="block", reason="x")
    )
    ctx.add_decision(SecurityDecision(module="pii_masking", action="mask", reason="y"))
    ctx.add_decision(
        SecurityDecision(module="allowed_only", action="allow", reason="z")
    )

    event = AuditLogger(None).build_event(ctx)

    assert set(event) == {
        "request_id",
        "timestamp",
        "user_id",
        "user_group",
        "action",
        "modules_triggered",
        "overhead_ms",
        "cache_hit",
        "prompt_sha256",
        "response_status",
        "policy_profile",
        "policy_version",
        "terminal_stage",
        "detector",
        "reason",
        "rule_id",
        "decisions",
        "stages",
    }
    assert event["request_id"] == "req_test"
    assert event["user_id"] == "alice"
    assert event["user_group"] == "security"
    assert event["action"] == "blocked"
    assert event["response_status"] == "403"
    assert event["detector"] == "prompt_filter"
    assert event["reason"] == "x"
    assert json.loads(event["modules_triggered"]) == [
        "pii_masking",
        "prompt_filter",
    ]
    assert event["overhead_ms"] == "1.500"
    assert event["cache_hit"] == "true"
    assert event["prompt_sha256"] == hashlib.sha256(b"raw secret prompt").hexdigest()
    assert "raw secret prompt" not in json.dumps(event)

    helper_event = audit_event_for_tests(ctx)
    assert {
        key: value for key, value in helper_event.items() if key != "timestamp"
    } == {key: value for key, value in event.items() if key != "timestamp"}


class FakeAuditRedis:
    def __init__(self, *, error: Exception | None = None) -> None:
        self.error = error
        self.calls: list[tuple[str, dict[str, str], int, bool]] = []

    async def xadd(
        self,
        stream: str,
        event: dict[str, str],
        *,
        maxlen: int,
        approximate: bool,
    ) -> None:
        if self.error is not None:
            raise self.error
        self.calls.append((stream, event, maxlen, approximate))


class FakeAuditPool:
    def __init__(self, client: FakeAuditRedis) -> None:
        self.client = client


@pytest.mark.asyncio
async def test_audit_writes_stream_with_maxlen():
    client = FakeAuditRedis()
    audit = AuditLogger(FakeAuditPool(client), stream="audit:events", maxlen=25)
    await audit.log(make_context())
    assert len(client.calls) == 1
    stream, event, maxlen, approximate = client.calls[0]
    assert stream == "audit:events"
    assert maxlen == 25
    assert approximate is True
    assert event["request_id"] == "req_test"


@pytest.mark.asyncio
async def test_audit_no_pool_and_redis_failure_are_non_fatal(caplog):
    await AuditLogger(None).log(make_context())

    client = FakeAuditRedis(error=OSError("redis down"))
    audit = AuditLogger(FakeAuditPool(client))
    with caplog.at_level("WARNING", logger="gateway.audit"):
        await audit.log(make_context())
    assert "audit_write_failed" in caplog.text


def test_metrics_observe_fixed_labels_and_clamp_negative_values():
    metrics = GatewayMetrics()
    metrics.observe_http(
        method="GET", route="/health", status=200, duration_seconds=0.25
    )
    metrics.observe_dependency("redis", True)
    metrics.observe_dependency("ml_inference", False)
    metrics.record_stage("total", 10.0)
    metrics.record_stage("total", -5.0)
    metrics.observe_overhead(0.5)
    metrics.observe_overhead(-1.0)
    metrics.record_security_action("prompt_filter", "block")

    registry = metrics.registry
    assert (
        registry.get_sample_value(
            "gateway_http_requests_total",
            {"method": "GET", "route": "/health", "status": "200"},
        )
        == 1.0
    )
    assert (
        registry.get_sample_value(
            "gateway_dependency_checks_total",
            {"dependency": "redis", "result": "success"},
        )
        == 1.0
    )
    assert (
        registry.get_sample_value(
            "gateway_dependency_checks_total",
            {"dependency": "ml_inference", "result": "failure"},
        )
        == 1.0
    )
    assert (
        registry.get_sample_value(
            "gateway_stage_duration_seconds_count", {"stage": "total"}
        )
        == 2.0
    )
    assert registry.get_sample_value(
        "gateway_stage_duration_seconds_sum", {"stage": "total"}
    ) == pytest.approx(0.01)
    assert registry.get_sample_value("gateway_overhead_seconds_count") == 2.0
    assert registry.get_sample_value("gateway_overhead_seconds_sum") == 0.5
    assert (
        registry.get_sample_value(
            "gateway_security_actions_total",
            {"module": "prompt_filter", "action": "block"},
        )
        == 1.0
    )


class FakeHTTPClient:
    def __init__(
        self,
        *,
        error: Exception | None = None,
        close_error: Exception | None = None,
    ) -> None:
        self.error = error
        self.close_error = close_error
        self.closed = 0

    async def aclose(self) -> None:
        if self.close_error is not None:
            raise self.close_error
        self.closed += 1

    async def get(self, *args: Any, **kwargs: Any) -> httpx.Response:
        if self.error is not None:
            raise self.error
        return httpx.Response(200, json={"status": "ready"})


class FakeRedisPool:
    def __init__(self, client: Any = None) -> None:
        self.client = client or FakeRedis()
        self.close_calls = 0

    async def close(self) -> None:
        self.close_calls += 1


@pytest.mark.asyncio
async def test_gateway_services_checks_and_close_are_idempotent():
    llm_http = FakeHTTPClient()
    ml_http = FakeHTTPClient()
    redis_pool = FakeRedisPool(FakeRedis())
    services = GatewayServices(
        make_settings(),
        GatewayMetrics(),
        llm_http=llm_http,
        ml_http=ml_http,
        redis_pool=redis_pool,
    )

    assert await services.check_redis() is True
    assert await services.check_ml() is True
    redis_pool.client = FakeRedis(ping_result=False)
    assert await services.check_redis() is False
    redis_pool.client = FakeRedis(error=OSError("down"))
    assert await services.check_redis() is False
    ml_http.error = httpx.ConnectError("down")
    assert await services.check_ml() is False
    ml_http.error = None
    ml_http.get = lambda *a, **k: httpx.Response(503)  # type: ignore[method-assign]
    assert await services.check_ml() is False

    await services.close()
    assert llm_http.closed == 1
    assert ml_http.closed == 1
    assert redis_pool.close_calls == 1
    await services.close()
    assert llm_http.closed == 1


@pytest.mark.asyncio
async def test_gateway_services_close_swallows_client_errors():
    llm_http = FakeHTTPClient(close_error=RuntimeError("llm close"))
    ml_http = FakeHTTPClient(close_error=RuntimeError("ml close"))
    redis_pool = FakeRedisPool(FakeRedis())
    services = GatewayServices(
        make_settings(),
        GatewayMetrics(),
        llm_http=llm_http,
        ml_http=ml_http,
        redis_pool=redis_pool,
    )
    await services.close()
    assert redis_pool.close_calls == 1


@pytest.mark.asyncio
async def test_create_app_uses_injected_services_and_settings():
    services = GatewayServices(
        make_settings(),
        GatewayMetrics(),
        llm_http=FakeHTTPClient(),
        ml_http=FakeHTTPClient(),
        redis_pool=FakeRedisPool(FakeRedis()),
    )
    app = create_app(services=services)
    assert app.state.settings is services.settings
    assert app.state.metrics is services.metrics
    assert app.state.services is services
    assert app.state.pipeline is services.pipeline
    assert app.state.audit_logger is services.audit_logger

    async with app.router.lifespan_context(app):
        assert app.state.services is services
    assert app.state.services._closed is True


@pytest.mark.asyncio
async def test_create_app_lifespan_creates_and_closes_singletons():
    app = create_app(make_settings())
    assert app.state.services is None
    assert app.state.pipeline is None
    async with app.router.lifespan_context(app):
        services = app.state.services
        assert isinstance(services, GatewayServices)
        assert app.state.pipeline is services.pipeline
        assert app.state.audit_logger is services.audit_logger
        assert services.llm_http.is_closed is False
        assert services.ml_http.is_closed is False
    assert services.llm_http.is_closed is True
    assert services.ml_http.is_closed is True
