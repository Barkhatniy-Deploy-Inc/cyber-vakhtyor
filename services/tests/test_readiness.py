"""Gateway readiness must separate dependency health from protection mode."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from app.core.readiness import (
    ComponentReadiness,
    assess_protection,
    normalize_mode,
    parse_ml_readiness,
)
from gateway_support import app_with_lifespan, client, make_services, make_settings

ML_URL = "http://ml-inference:8001"


@pytest.mark.parametrize(
    ("raw", "mock", "expected"),
    [
        ("enforced", False, "enforced"),
        ("onnx", False, "enforced"),
        ("production", False, "enforced"),
        ("HEURISTIC", True, "heuristic"),
        ("mock", True, "mock"),
        ("unknown", None, "unknown"),
        (None, True, "mock"),
        (None, False, "unknown"),
        ("nonsense", False, "unknown"),
        (42, None, "unknown"),
    ],
)
def test_normalize_mode_is_fail_closed(raw, mock, expected):
    assert normalize_mode(raw, mock=mock) == expected


def test_parse_ml_readiness_rejects_malformed_payloads():
    assert parse_ml_readiness(500, {"status": "ready"}).ok is False
    assert parse_ml_readiness(200, None).ok is False
    assert parse_ml_readiness(200, []).ok is False
    assert parse_ml_readiness(200, {"status": "starting"}).ok is False


def test_parse_ml_readiness_cannot_be_stronger_than_components():
    parsed = parse_ml_readiness(
        200,
        {
            "status": "ready",
            "mock": False,
            "protection_mode": "enforced",
            "protection_ready": True,
            "components": {
                "embeddings": {"ok": True, "mode": "mock", "mock": True},
                "prompt_injection": {"ok": True, "mode": "enforced"},
            },
        },
    )

    assert parsed.protection_mode == "mock"
    assert parsed.protection_ready is False


def test_parse_ml_readiness_derives_enforced_only_from_explicit_components():
    parsed = parse_ml_readiness(
        200,
        {
            "status": "ready",
            "components": {
                "embeddings": {"ok": True, "mode": "enforced"},
                "prompt_injection": {"ok": True, "mode": "enforced"},
            },
        },
    )

    assert parsed.protection_mode == "enforced"
    assert parsed.protection_ready is True


def test_assess_protection_fails_closed_without_dependencies():
    status = assess_protection(
        {
            "prompt_filter": ComponentReadiness(
                name="prompt_filter", ok=True, mode="enforced"
            )
        },
        dependencies_ready=False,
    )

    assert status.ready is False
    assert status.mode == "unknown"
    assert status.as_dict()["ready"] is False


@pytest.mark.parametrize(
    ("components", "expected"),
    [
        (
            {
                "a": ComponentReadiness(name="a", ok=True, mode="enforced"),
                "b": ComponentReadiness(name="b", ok=True, mode="mock"),
            },
            "mock",
        ),
        (
            {
                "a": ComponentReadiness(name="a", ok=True, mode="enforced"),
                "b": ComponentReadiness(name="b", ok=True, mode="heuristic"),
            },
            "heuristic",
        ),
        (
            {
                "a": ComponentReadiness(name="a", ok=True, mode="enforced"),
                "b": ComponentReadiness(name="b", ok=True, mode="unknown"),
            },
            "unknown",
        ),
        (
            {
                "a": ComponentReadiness(name="a", ok=False, mode="enforced"),
            },
            "unknown",
        ),
        ({}, "unknown"),
    ],
)
def test_assess_protection_aggregates_component_modes(components, expected):
    status = assess_protection(components)

    assert status.mode == expected
    assert status.ready is (expected == "enforced")


def test_heuristic_protection_is_reported_as_not_enforced():
    status = assess_protection(
        {
            "prompt_filter": ComponentReadiness(
                name="prompt_filter", ok=True, mode="heuristic"
            )
        }
    )

    assert status.mode == "heuristic"
    assert status.ready is False
    assert "not enforced protection" in status.detail


def test_parse_ml_readiness_ignores_malformed_components():
    parsed = parse_ml_readiness(
        200,
        {
            "status": "ready",
            "components": {
                "embeddings": "not-a-dict",
                "prompt_injection": {"ok": "yes", "mode": "enforced"},
            },
        },
    )

    # The malformed embeddings entry is dropped, and the missing component
    # keeps the aggregate state at "unknown" instead of trusting the detector.
    assert parsed.protection_mode == "unknown"
    assert parsed.protection_ready is False
    assert parsed.components["prompt_injection"].ok is True
    assert parsed.components["prompt_injection"].as_dict()["mode"] == "enforced"
    assert parsed.components["embeddings"].mode == "unknown"


def test_parse_ml_readiness_explicit_ready_without_mode_is_enforced():
    parsed = parse_ml_readiness(
        200,
        {"status": "ready", "protection_ready": True, "mock": False},
    )

    assert parsed.protection_mode == "enforced"
    assert parsed.protection_ready is True
    assert parsed.as_dict()["protection_ready"] is True


def test_parse_ml_readiness_explicit_mode_without_components_is_kept():
    parsed = parse_ml_readiness(
        200,
        {"status": "ready", "protection_mode": "heuristic", "mock": True},
    )

    assert parsed.protection_mode == "heuristic"
    assert parsed.protection_ready is False


def ml_client(body, status: int = 200) -> httpx.AsyncClient:
    def handle(request):
        assert str(request.url) == ML_URL + "/ready"
        return httpx.Response(status, json=body)

    return httpx.AsyncClient(
        transport=httpx.MockTransport(handle),
        base_url=ML_URL,
    )


async def ready_response(
    monkeypatch,
    body,
    *,
    status: int = 200,
    url_provider=None,
):
    settings = make_settings(ml_inference_url=ML_URL)
    services = make_services(settings, ml_http=ml_client(body, status))
    if url_provider is not None:
        services.url_verifier.provider = url_provider

    async def redis_ok() -> bool:
        return True

    monkeypatch.setattr(services, "check_redis", redis_ok)
    async with app_with_lifespan(settings, services=services) as app, client(app) as c:
        response = await c.get("/ready")
    return response, response.json()


@pytest.mark.asyncio
async def test_ready_reports_mock_instead_of_enforced_protection(monkeypatch):
    response, body = await ready_response(
        monkeypatch,
        {
            "status": "ready",
            "mock": True,
            "protection_mode": "mock",
            "protection_ready": False,
            "components": {
                "embeddings": {"ok": True, "mode": "mock", "mock": True},
                "prompt_injection": {
                    "ok": True,
                    "mode": "heuristic",
                    "mock": True,
                },
            },
        },
    )

    assert response.status_code == 200
    assert body["status"] == "degraded"
    assert body["dependencies_ready"] is True
    assert body["protection_mode"] == "mock"
    assert body["protection_ready"] is False
    assert body["mock"] is True
    assert body["degraded"] is True
    assert body["components"]["semantic_ratelimit"]["mode"] == "mock"
    assert body["components"]["url_verifier"]["mode"] == "mock"
    assert body["components"]["prompt_filter"]["mode"] == "heuristic"
    assert body["dependencies"]["ml_inference"]["mock"] is True


@pytest.mark.asyncio
async def test_ready_reports_enforced_protection_for_real_components(monkeypatch):
    class RealURLReputation:
        mock = False
        mode = "enforced"
        detail = "real reputation feed"

    response, body = await ready_response(
        monkeypatch,
        {
            "status": "ready",
            "mock": False,
            "protection_mode": "enforced",
            "protection_ready": True,
            "components": {
                "embeddings": {"ok": True, "mode": "enforced", "mock": False},
                "prompt_injection": {
                    "ok": True,
                    "mode": "enforced",
                    "mock": False,
                },
            },
        },
        url_provider=RealURLReputation(),
    )

    assert response.status_code == 200
    assert body["status"] == "ready"
    assert body["protection_mode"] == "enforced"
    assert body["protection_ready"] is True
    assert body["mock"] is False
    assert body["degraded"] is False
    assert body["components"]["prompt_filter"]["mode"] == "enforced"
    assert body["components"]["semantic_ratelimit"]["mode"] == "enforced"
    assert body["components"]["url_verifier"]["mode"] == "enforced"
    assert body["components"]["pii_masking"]["mode"] == "enforced"


@pytest.mark.asyncio
async def test_mock_reputation_provider_degrades_otherwise_real_ml(monkeypatch):
    response, body = await ready_response(
        monkeypatch,
        {
            "status": "ready",
            "mock": False,
            "protection_mode": "enforced",
            "protection_ready": True,
            "components": {
                "embeddings": {"ok": True, "mode": "enforced"},
                "prompt_injection": {"ok": True, "mode": "enforced"},
            },
        },
    )

    assert response.status_code == 200
    assert body["status"] == "degraded"
    assert body["protection_mode"] == "mock"
    assert body["protection_ready"] is False
    assert body["components"]["url_verifier"]["mode"] == "mock"


@pytest.mark.asyncio
async def test_missing_component_is_not_upgraded_to_enforced(monkeypatch):
    response, body = await ready_response(
        monkeypatch,
        {
            "status": "ready",
            "mock": False,
            "protection_mode": "enforced",
            "protection_ready": True,
            "components": {
                "embeddings": {"ok": True, "mode": "enforced", "mock": False},
            },
        },
    )

    assert response.status_code == 200
    assert body["status"] == "degraded"
    assert body["protection_mode"] == "unknown"
    assert body["protection_ready"] is False
    assert body["components"]["prompt_filter"]["mode"] == "unknown"
    assert body["components"]["prompt_filter"]["ok"] is False


@pytest.mark.asyncio
async def test_legacy_mock_body_is_classified_as_mock(monkeypatch):
    response, body = await ready_response(
        monkeypatch,
        {"status": "ready", "mock": True},
    )

    assert response.status_code == 200
    assert body["status"] == "degraded"
    assert body["protection_mode"] == "mock"
    assert body["protection_ready"] is False


@pytest.mark.asyncio
async def test_ml_dependency_failure_never_reports_protection_ready(monkeypatch):
    settings = make_settings(ml_inference_url=ML_URL)
    services = make_services(settings, ml_http=ml_client({}, status=503))

    async def redis_ok() -> bool:
        return True

    monkeypatch.setattr(services, "check_redis", redis_ok)
    async with app_with_lifespan(settings, services=services) as app, client(app) as c:
        response = await c.get("/ready")

    body = response.json()
    assert response.status_code == 503
    assert body["status"] == "unavailable"
    assert body["dependencies_ready"] is False
    assert body["protection_mode"] == "unknown"
    assert body["protection_ready"] is False
    assert body["degraded"] is False


@pytest.mark.asyncio
async def test_health_stays_live_when_readiness_is_unavailable(monkeypatch):
    settings = make_settings(ml_inference_url=ML_URL)
    services = make_services(settings, ml_http=ml_client({}, status=503))

    async def redis_ok() -> bool:
        return True

    monkeypatch.setattr(services, "check_redis", redis_ok)
    async with app_with_lifespan(settings, services=services) as app, client(app) as c:
        assert (await c.get("/health")).status_code == 200
        ready = await c.get("/ready")

    assert ready.status_code == 503
    assert ready.json()["protection_ready"] is False


@pytest.mark.asyncio
async def test_dependency_timeout_never_reports_protection_ready(monkeypatch):
    async def slow_redis() -> bool:
        await asyncio.sleep(1)
        return True

    settings = make_settings(ml_inference_url=ML_URL, internal_timeout_seconds=0.01)
    services = make_services(
        settings,
        ml_http=ml_client(
            {
                "status": "ready",
                "mock": False,
                "protection_mode": "enforced",
                "protection_ready": True,
                "components": {
                    "embeddings": {"ok": True, "mode": "enforced"},
                    "prompt_injection": {"ok": True, "mode": "enforced"},
                },
            }
        ),
    )
    monkeypatch.setattr(services, "check_redis", slow_redis)
    async with app_with_lifespan(settings, services=services) as app, client(app) as c:
        response = await c.get("/ready")

    body = response.json()
    assert response.status_code == 503
    assert body["status"] == "unavailable"
    assert body["protection_mode"] == "unknown"
    assert body["protection_ready"] is False
