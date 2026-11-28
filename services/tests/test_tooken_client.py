import json

import httpx
import pytest
from app.config import GatewaySettings
from app.core.llm_client import LLMClient, UpstreamError, UpstreamTimeoutError
from app.schemas.context import GatewayContext
from pydantic import ValidationError


def make_context(**overrides):
    values = {
        "request_id": "test",
        "request": {"messages": [{"role": "user", "content": "hello"}]},
    }
    values.update(overrides)
    return GatewayContext(**values)


def test_tooken_settings_require_explicit_url_and_validate_mode():
    assert GatewaySettings.from_env({}).llm_upstream_mode == "mock"
    with pytest.raises(ValidationError):
        GatewaySettings.from_env({"TOOKEN_MODE": "openai_compatible"})
    with pytest.raises(ValidationError):
        GatewaySettings.from_env({"TOOKEN_MODE": "other"})


@pytest.mark.parametrize(
    "override",
    [
        {"TOOKEN_API_URL": "http://club.example/chat"},
        {"TOOKEN_API_URL": "https://user:pass@club.example/chat"},
        {"TOOKEN_API_URL": "https://[invalid"},
        {"TOOKEN_API_TOKEN": ""},
        {"TOOKEN_API_TOKEN": "   "},
        {"TOOKEN_MODEL": ""},
        {"TOOKEN_MODEL": "  "},
    ],
)
def test_real_tooken_rejects_insecure_or_incomplete_configuration_without_secret(
    override,
):
    env = {
        "TOOKEN_MODE": "openai_compatible",
        "TOOKEN_API_URL": "https://club.example/chat",
        "TOOKEN_API_TOKEN": "secret-token",
        "TOOKEN_MODEL": "club-model",
    }
    env.update(override)
    with pytest.raises(ValidationError) as caught:
        GatewaySettings.from_env(env)
    assert "secret-token" not in str(caught.value)


def test_resolve_model_before_cache_preserves_explicit_selection():
    settings = GatewaySettings.from_env(
        {
            "TOOKEN_MODE": "openai_compatible",
            "TOOKEN_API_URL": "https://club.example/chat",
            "TOOKEN_API_TOKEN": "secret-token",
            "TOOKEN_MODEL": "club-model",
        }
    )
    client = LLMClient(settings)
    default = make_context()
    client.resolve_model(default)
    assert default.request.model == "club-model"
    explicit = make_context(
        request={"model": "mock", "messages": [{"role": "user", "content": "hi"}]}
    )
    client.resolve_model(explicit)
    assert explicit.request.model == "mock"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "model,expected", [(None, "club-model"), ("mock", "mock"), ("chosen", "chosen")]
)
async def test_tooken_proxy_preserves_request_and_model(model, expected):
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, json={"choices": []})

    settings = GatewaySettings.from_env(
        {
            "TOOKEN_MODE": "openai_compatible",
            "TOOKEN_API_URL": "https://club.example/custom/chat",
            "TOOKEN_API_TOKEN": "secret-token",
            "TOOKEN_MODEL": "club-model",
            "TOOKEN_TIMEOUT_SECONDS": "7",
            "LLM_UPSTREAM_URL": "https://legacy.example/chat",
            "LLM_UPSTREAM_API_KEY": "legacy",
        }
    )
    request = {"messages": [{"role": "user", "content": "hi"}], "custom": 123}
    if model is not None:
        request["model"] = model
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        result = await LLMClient(settings, http).chat_completions(
            make_context(request=request)
        )
    assert result == {"choices": []}
    assert str(seen[0].url) == "https://club.example/custom/chat"
    assert seen[0].headers["Authorization"] == "Bearer secret-token"
    assert json.loads(seen[0].content)["model"] == expected
    assert json.loads(seen[0].content)["custom"] == 123
    assert seen[0].extensions["timeout"]["read"] == 7


@pytest.mark.asyncio
async def test_tooken_errors_do_not_expose_response_or_transport_secrets():
    settings = GatewaySettings.from_env(
        {
            "TOOKEN_MODE": "openai_compatible",
            "TOOKEN_API_URL": "https://club.example/chat",
            "TOOKEN_API_TOKEN": "secret-token",
            "TOOKEN_MODEL": "club-model",
        }
    )
    for error, exception in [
        (httpx.ReadTimeout("secret-token"), UpstreamTimeoutError),
        (httpx.ConnectError("secret-token"), UpstreamError),
        (None, UpstreamError),
    ]:

        def handler(request, error=error):
            if error:
                raise error
            return httpx.Response(401, text="secret-token")

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            with pytest.raises(exception) as caught:
                await LLMClient(settings, http).chat_completions(make_context())
            assert "secret-token" not in str(caught.value)


@pytest.mark.asyncio
async def test_legacy_settings_and_tooken_mock_precedence():
    legacy = GatewaySettings.from_env(
        {
            "LLM_UPSTREAM_MODE": "openai_compatible",
            "LLM_UPSTREAM_URL": "https://legacy.example/chat",
            "LLM_UPSTREAM_API_KEY": "legacy",
        }
    )

    def handler(request):
        assert str(request.url) == "https://legacy.example/chat"
        assert request.headers["Authorization"] == "Bearer legacy"
        return httpx.Response(200, json={"legacy": True})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        assert await LLMClient(legacy, http).chat_completions(make_context()) == {
            "legacy": True
        }
        mock = GatewaySettings.from_env(
            {"TOOKEN_MODE": "mock", "LLM_UPSTREAM_MODE": "openai_compatible"}
        )
        assert (await LLMClient(mock, http).chat_completions(make_context()))[
            "model"
        ] == "mock"
