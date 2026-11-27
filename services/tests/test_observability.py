import asyncio
import json
import logging

import httpx
import pytest
from test_gateway import client, load_service


@pytest.fixture
def gateway():
    return load_service("gateway")


@pytest.mark.asyncio
async def test_metrics_limit_untrusted_labels_and_record_duration(gateway):
    async with client(gateway.app) as c:
        await c.get(
            "/unknown-secret?token=query-secret", headers={"x-secret": "header-secret"}
        )
        await c.request("EVILSECRET", "/health")
        await c.get("/health")
        metrics = (await c.get("/metrics")).text
    assert (
        'gateway_http_requests_total{method="GET",route="unmatched",status="404"} 1.0'
        in metrics
    )
    assert (
        'gateway_http_requests_total{method="OTHER",route="/health",status="405"} 1.0'
        in metrics
    )
    assert (
        'gateway_http_request_duration_seconds_count{method="GET",route="/health",status="200"} 1.0'
        in metrics
    )
    for secret in ("unknown-secret", "query-secret", "header-secret", "EVILSECRET"):
        assert secret not in metrics


@pytest.mark.asyncio
async def test_readiness_metrics_track_each_dependency_and_timeout(
    gateway, monkeypatch
):
    async def ok():
        return True

    async def slow():
        await asyncio.sleep(1)
        return True

    monkeypatch.setattr(gateway, "INTERNAL_TIMEOUT_SECONDS", 0.01)
    monkeypatch.setattr(gateway, "check_redis", ok)
    monkeypatch.setattr(gateway, "check_ml", slow)
    async with client(gateway.app) as c:
        assert (await c.get("/ready")).status_code == 503
        metrics = (await c.get("/metrics")).text
    assert (
        'gateway_dependency_checks_total{dependency="redis",result="success"} 1.0'
        in metrics
    )
    assert (
        'gateway_dependency_checks_total{dependency="ml_inference",result="failure"} 1.0'
        in metrics
    )


@pytest.mark.asyncio
async def test_concurrent_readiness_checks_count_both_results(gateway, monkeypatch):
    started = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def redis_check():
        nonlocal calls
        calls += 1
        if calls == 1:
            started.set()
            await release.wait()
            return False
        return True

    async def ok():
        return True

    monkeypatch.setattr(gateway, "check_redis", redis_check)
    monkeypatch.setattr(gateway, "check_ml", ok)
    async with client(gateway.app) as c:
        first = asyncio.create_task(c.get("/ready"))
        await started.wait()
        assert (await c.get("/ready")).status_code == 200
        release.set()
        assert (await first).status_code == 503
        metrics = (await c.get("/metrics")).text
    assert (
        'gateway_dependency_checks_total{dependency="redis",result="success"} 1.0'
        in metrics
    )
    assert (
        'gateway_dependency_checks_total{dependency="redis",result="failure"} 1.0'
        in metrics
    )
    assert (
        'gateway_dependency_checks_total{dependency="ml_inference",result="success"} 2.0'
        in metrics
    )
    assert "gateway_dependency_ready{" not in metrics


@pytest.mark.asyncio
async def test_structured_logs_never_include_request_data(gateway, caplog):
    with caplog.at_level(logging.INFO, logger="gateway.observability"):
        async with client(gateway.app) as c:
            await c.post(
                "/v1/chat/completions?token=query-secret",
                headers={"authorization": "Bearer header-secret"},
                json={"messages": [{"role": "user", "content": "prompt-secret"}]},
            )
            await c.get("/path-secret")
    entries = [
        json.loads(record.getMessage())
        for record in caplog.records
        if record.name == "gateway.observability"
    ]
    assert len(entries) == 2
    assert entries[0]["route"] == "/v1/chat/completions"
    assert entries[1]["route"] == "unmatched"
    assert all(
        set(entry) == {"event", "method", "route", "status", "duration_seconds"}
        for entry in entries
    )
    for secret in ("query-secret", "header-secret", "prompt-secret", "path-secret"):
        assert secret not in caplog.text


@pytest.mark.asyncio
async def test_unhandled_exception_is_logged_without_exception_details(gateway, caplog):
    @gateway.app.get("/failure")
    async def failure():
        raise RuntimeError("exception-secret")

    with caplog.at_level(logging.INFO, logger="gateway.observability"):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=gateway.app, raise_app_exceptions=False),
            base_url="http://test",
        ) as c:
            assert (await c.get("/failure")).status_code == 500
    assert "exception-secret" not in caplog.text
    assert any(
        json.loads(r.getMessage())["status"] == 500
        for r in caplog.records
        if r.name == "gateway.observability"
    )
