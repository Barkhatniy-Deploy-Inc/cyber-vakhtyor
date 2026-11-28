import asyncio

import httpx
import pytest
from app.config import GatewaySettings
from gateway_support import app_with_lifespan, client, make_services, make_settings


@pytest.mark.asyncio
async def test_gateway_health_chat_metrics():
    settings = make_settings(allow_header_group_override=True)
    async with app_with_lifespan(settings) as app, client(app) as c:
        assert (await c.get("/health")).status_code == 200
        response = await c.post(
            "/v1/chat/completions",
            headers={"X-User-Group": "employee"},
            json={"messages": [{"role": "user", "content": "hi"}]},
        )
        assert response.status_code == 200
        body = response.json()
        assert body["object"] == "chat.completion"
        assert body["model"] == "mock"
        assert body["choices"][0]["message"]["role"] == "assistant"
        assert body["choices"][0]["message"]["content"] == "hi"
        assert response.headers["X-Request-Id"].startswith("req_")
        assert "X-Gateway-Overhead-Ms" in response.headers
        assert response.headers["X-Security-Action"] == "allow"
        assert (await c.post("/v1/chat/completions", json={})).status_code == 422
        assert (await c.get("/metrics")).status_code == 200


@pytest.mark.asyncio
async def test_gateway_ready_success_and_failure(monkeypatch):
    async def ok():
        return True

    async def fail():
        raise OSError("down")

    async with app_with_lifespan() as app, client(app) as c:
        services = app.state.services
        monkeypatch.setattr(services, "check_redis", ok)
        monkeypatch.setattr(services, "check_ml", ok)
        assert (await c.get("/ready")).status_code == 200
        monkeypatch.setattr(services, "check_redis", fail)
        assert (await c.get("/ready")).status_code == 503
        monkeypatch.setattr(services, "check_redis", ok)
        monkeypatch.setattr(services, "check_ml", fail)
        assert (await c.get("/ready")).status_code == 503


@pytest.mark.asyncio
async def test_gateway_ready_timeout(monkeypatch):
    async def slow():
        await asyncio.sleep(1)
        return True

    async def ok():
        return True

    async with (
        app_with_lifespan(make_settings(internal_timeout_seconds=0.01)) as app,
        client(app) as c,
    ):
        services = app.state.services
        monkeypatch.setattr(services, "check_redis", slow)
        monkeypatch.setattr(services, "check_ml", ok)
        assert (await c.get("/ready")).status_code == 503


@pytest.mark.asyncio
async def test_gateway_ready_without_dependencies():
    settings = make_settings(
        redis_url="redis://127.0.0.1:1/0",
        ml_inference_url="http://127.0.0.1:1",
        internal_timeout_seconds=0.2,
    )
    async with app_with_lifespan(settings) as app, client(app) as c:
        assert (await c.get("/ready")).status_code == 503


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "body", "expected"),
    [
        (200, b'{"status":"ready"}', 200),
        (204, b"", 503),
        (201, b'{"status":"ready"}', 503),
        (503, b'{"status":"ready"}', 503),
        (200, b'{"status":"not ready"}', 503),
        (200, b"{}", 503),
        (200, b"not json", 503),
        (200, b"[]", 503),
        (200, b"null", 503),
        (200, b'"ready"', 503),
    ],
)
async def test_gateway_ready_checks_actual_ml_response(
    monkeypatch, status, body, expected
):
    async def redis_ok():
        return True

    def handle(request):
        assert str(request.url) == "http://ml-inference:8001/ready"
        return httpx.Response(status, content=body)

    ml_http = httpx.AsyncClient(
        transport=httpx.MockTransport(handle),
        base_url="http://ml-inference:8001",
    )
    settings = make_settings(ml_inference_url="http://ml-inference:8001/")
    services = make_services(settings, ml_http=ml_http)
    monkeypatch.setattr(services, "check_redis", redis_ok)
    async with app_with_lifespan(settings, services=services) as app, client(app) as c:
        assert (await c.get("/ready")).status_code == expected


def test_environment_configuration():
    configured = GatewaySettings.from_env(
        {
            "REDIS_URL": "redis://example:6379/4",
            "ML_INFERENCE_URL": "http://example:8001",
            "INTERNAL_TIMEOUT_SECONDS": "1.5",
        }
    )
    assert configured.redis_url == "redis://example:6379/4"
    assert configured.ml_inference_url == "http://example:8001"
    assert configured.internal_timeout_seconds == 1.5
