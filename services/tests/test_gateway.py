import asyncio
import importlib.util
from pathlib import Path

import httpx
import pytest


def load_service(name):
    path = Path(__file__).parents[1] / name / "app.py"
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def gateway():
    return load_service("gateway")


def client(app):
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    )


@pytest.mark.asyncio
async def test_gateway_health_chat_metrics(gateway):
    async with client(gateway.app) as c:
        assert (await c.get("/health")).status_code == 200
        response = await c.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": "hi"}]},
        )
        assert response.status_code == 501
        assert "not implemented" in response.json()["detail"].lower()
        assert (await c.post("/v1/chat/completions", json={})).status_code == 422
        assert (await c.get("/metrics")).status_code == 200


@pytest.mark.asyncio
async def test_gateway_ready_success_and_failure(gateway, monkeypatch):
    async def ok():
        return True

    async def fail():
        raise OSError("down")

    monkeypatch.setattr(gateway, "check_redis", ok)
    monkeypatch.setattr(gateway, "check_ml", ok)
    async with client(gateway.app) as c:
        assert (await c.get("/ready")).status_code == 200
        monkeypatch.setattr(gateway, "check_redis", fail)
        assert (await c.get("/ready")).status_code == 503
        monkeypatch.setattr(gateway, "check_redis", ok)
        monkeypatch.setattr(gateway, "check_ml", fail)
        assert (await c.get("/ready")).status_code == 503


@pytest.mark.asyncio
async def test_gateway_ready_timeout(gateway, monkeypatch):
    async def slow():
        await asyncio.sleep(1)
        return True

    async def ok():
        return True

    monkeypatch.setattr(gateway, "INTERNAL_TIMEOUT_SECONDS", 0.01)
    monkeypatch.setattr(gateway, "check_redis", slow)
    monkeypatch.setattr(gateway, "check_ml", ok)
    async with client(gateway.app) as c:
        assert (await c.get("/ready")).status_code == 503


@pytest.mark.asyncio
async def test_gateway_ready_without_dependencies(gateway, monkeypatch):
    monkeypatch.setattr(gateway, "REDIS_URL", "redis://127.0.0.1:1/0")
    monkeypatch.setattr(gateway, "ML_INFERENCE_URL", "http://127.0.0.1:1")
    monkeypatch.setattr(gateway, "INTERNAL_TIMEOUT_SECONDS", 0.2)
    async with client(gateway.app) as c:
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
    gateway, monkeypatch, status, body, expected
):
    async def redis_ok():
        return True

    def handle(request):
        assert str(request.url) == "http://ml-inference:8001/ready"
        return httpx.Response(status, content=body)

    real_client = httpx.AsyncClient
    gateway_client = client(gateway.app)
    monkeypatch.setattr(gateway, "ML_INFERENCE_URL", "http://ml-inference:8001/")
    monkeypatch.setattr(gateway, "check_redis", redis_ok)
    monkeypatch.setattr(
        gateway.httpx,
        "AsyncClient",
        lambda **kwargs: real_client(transport=httpx.MockTransport(handle), **kwargs),
    )
    async with gateway_client as c:
        assert (await c.get("/ready")).status_code == expected


def test_environment_configuration(gateway, monkeypatch):
    monkeypatch.setenv("REDIS_URL", "redis://example:6379/4")
    monkeypatch.setenv("ML_INFERENCE_URL", "http://example:8001")
    monkeypatch.setenv("INTERNAL_TIMEOUT_SECONDS", "1.5")
    configured = load_service("gateway")
    assert configured.REDIS_URL == "redis://example:6379/4"
    assert configured.ML_INFERENCE_URL == "http://example:8001"
    assert configured.INTERNAL_TIMEOUT_SECONDS == 1.5
