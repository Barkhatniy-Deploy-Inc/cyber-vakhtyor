"""Small helpers shared by gateway API and observability tests."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

import httpx
from app.config import GatewaySettings
from app.core.metrics import GatewayMetrics
from app.main import GatewayServices, create_app
from app.schemas.context import GatewayContext


def make_settings(**overrides: Any) -> GatewaySettings:
    """Settings safe for tests: no real Redis or upstream LLM is used."""

    values: dict[str, Any] = {
        "redis_url": "redis://127.0.0.1:1/0",
        "ml_inference_url": "http://ml-inference:8001",
        "internal_timeout_seconds": 0.2,
        "llm_upstream_mode": "mock",
        "llm_upstream_timeout_seconds": 0.5,
        "security_stage_timeout_ms": 150.0,
        "max_request_body_bytes": 131_072,
        "enable_mock_triggers": True,
        "allow_header_group_override": False,
        "admin_api_token": "test-admin-token",
        "policies_file": "",
        "guardrails_update_channel": "policies:updates",
        "policy_cache_ttl_seconds": 10.0,
    }
    values.update(overrides)
    return GatewaySettings(**values)


def make_services(
    settings: GatewaySettings | None = None,
    *,
    llm_http: httpx.AsyncClient | None = None,
    ml_http: httpx.AsyncClient | None = None,
    metrics: GatewayMetrics | None = None,
) -> GatewayServices:
    resolved = settings or make_settings()
    return GatewayServices(
        resolved,
        metrics or GatewayMetrics(),
        llm_http=llm_http,
        ml_http=ml_http,
    )


def make_context(**overrides: Any) -> GatewayContext:
    """Build a request context without going through HTTP."""

    values: dict[str, Any] = {
        "request_id": "req_test",
        "headers": {},
        "request": {
            "messages": [{"role": "user", "content": "hello"}],
        },
    }
    values.update(overrides)
    return GatewayContext(**values)


def client(app: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    )


@asynccontextmanager
async def app_with_lifespan(
    settings: GatewaySettings | None = None,
    *,
    services: GatewayServices | None = None,
    disable_audit: bool = True,
):
    """Run the app's real lifespan so singleton clients are created/closed."""

    app = create_app(settings, services=services)
    async with app.router.lifespan_context(app):
        if disable_audit:
            app.state.services.audit_logger.redis_pool = None
        yield app
