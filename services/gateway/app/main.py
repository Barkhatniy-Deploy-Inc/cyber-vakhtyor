"""FastAPI application assembly, lifespan clients, and observability."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from .api.chat import PayloadTooLargeError, request_id_from_headers, router
from .config import GatewaySettings
from .core.audit import AuditLogger
from .core.llm_client import LLMClient
from .core.metrics import GatewayMetrics
from .core.ml_client import MLClient
from .core.pipeline import SecurityPipeline
from .core.redis_client import RedisPool
from .modules.pii_masking import PIIMaskerService
from .modules.prompt_filter import PromptFilterService
from .modules.semantic_ratelimit import SemanticRateLimiterService
from .modules.url_verifier import URLVerifierService
from .schemas.chat import openai_error

logger = logging.getLogger("gateway.observability")
logger.setLevel(logging.INFO)
if not logger.handlers:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)

SAFE_ROUTES = frozenset(("/health", "/ready", "/metrics", "/v1/chat/completions"))
SAFE_METHODS = frozenset(("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"))


class GatewayServices:
    """Singleton clients and module implementations for one application."""

    def __init__(
        self,
        settings: GatewaySettings,
        metrics: GatewayMetrics,
        *,
        llm_http: httpx.AsyncClient | None = None,
        ml_http: httpx.AsyncClient | None = None,
        redis_pool: RedisPool | None = None,
    ) -> None:
        self.settings = settings
        self.metrics = metrics
        self.llm_http = llm_http or httpx.AsyncClient(
            timeout=settings.llm_upstream_timeout_seconds,
            limits=httpx.Limits(max_connections=100, max_keepalive_connections=50),
        )
        self.ml_http = ml_http or httpx.AsyncClient(
            base_url=settings.ml_inference_url,
            timeout=settings.internal_timeout_seconds,
        )
        self.redis_pool = redis_pool or RedisPool(
            settings.redis_url,
            connect_timeout=settings.internal_timeout_seconds,
            socket_timeout=settings.internal_timeout_seconds,
        )
        self.llm_client = LLMClient(settings, self.llm_http)
        self.ml_client = MLClient(
            settings.ml_inference_url,
            timeout_seconds=settings.internal_timeout_seconds,
            http_client=self.ml_http,
        )
        self.audit_logger = AuditLogger(
            self.redis_pool,
            stream=settings.audit_stream,
            maxlen=settings.audit_maxlen,
        )
        self.prompt_filter = PromptFilterService(self.ml_client)
        self.pii_masker = PIIMaskerService(metrics=metrics)
        self.rate_limiter = SemanticRateLimiterService(
            self.redis_pool,
            self.ml_client,
            metrics=metrics,
        )
        self.url_verifier = URLVerifierService()
        self.pipeline = SecurityPipeline(
            self.llm_client,
            prompt_filter=self.prompt_filter,
            pii_masker=self.pii_masker,
            rate_limiter=self.rate_limiter,
            url_verifier=self.url_verifier,
            ml_client=self.ml_client,
            metrics=metrics,
            audit_logger=self.audit_logger,
            settings=settings,
        )
        self._closed = False

    async def check_redis(self) -> bool:
        try:
            result = await asyncio.wait_for(
                self.redis_pool.client.ping(),
                timeout=self.settings.internal_timeout_seconds,
            )
            return bool(result)
        except Exception:  # noqa: BLE001 - readiness must fail closed
            return False

    async def check_ml(self) -> bool:
        try:
            response = await asyncio.wait_for(
                self.ml_http.get("/ready"),
                timeout=self.settings.internal_timeout_seconds,
            )
        except Exception:  # noqa: BLE001 - readiness must fail closed
            return False
        if response.status_code != 200:
            return False
        try:
            body = response.json()
        except ValueError:
            return False
        return isinstance(body, dict) and body.get("status") == "ready"

    async def close(self) -> None:
        """Close every pooled client exactly once, without masking shutdown."""

        if self._closed:
            return
        self._closed = True
        closers = (
            ("llm_client", self.llm_client.aclose),
            ("ml_client", self.ml_client.aclose),
            ("llm_http", self.llm_http.aclose),
            ("ml_http", self.ml_http.aclose),
            ("redis", self.redis_pool.close),
        )
        for name, closer in closers:
            try:
                await closer()
            except Exception:  # noqa: BLE001 - shutdown must continue
                logger.warning(
                    json.dumps(
                        {"event": "client_close_failed", "client": name},
                        separators=(",", ":"),
                    )
                )


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Create the singleton clients once and close them on shutdown."""

    services: GatewayServices | None = getattr(app.state, "services", None)
    if services is None:
        services = GatewayServices(app.state.settings, app.state.metrics)
        app.state.services = services
    app.state.pipeline = services.pipeline
    app.state.audit_logger = services.audit_logger
    try:
        yield
    finally:
        await services.close()


def create_app(
    settings: GatewaySettings | None = None,
    *,
    services: GatewayServices | None = None,
) -> FastAPI:
    if settings is None:
        settings = (
            services.settings if services is not None else GatewaySettings.from_env()
        )
    resolved_metrics = services.metrics if services else GatewayMetrics()
    app = FastAPI(title="Gateway", lifespan=lifespan)
    app.state.settings = settings
    app.state.metrics = resolved_metrics
    app.state.services = services
    app.state.pipeline = services.pipeline if services else None
    app.state.audit_logger = services.audit_logger if services else None

    @app.middleware("http")
    async def observe_request(request: Request, call_next: Any) -> Response:
        start = time.monotonic()
        method = request.method if request.method in SAFE_METHODS else "OTHER"
        # Fixed route allowlist avoids exposing untrusted paths, including 404s.
        route = request.url.path if request.url.path in SAFE_ROUTES else "unmatched"
        status = 500
        try:
            response = await call_next(request)
            status = response.status_code
            return response
        except Exception:  # noqa: BLE001 - do not leak exception details
            return Response(status_code=500)
        finally:
            duration = time.monotonic() - start
            labels = {
                "method": method,
                "route": route,
                "status": str(status),
            }
            resolved_metrics.observe_http(
                method=method,
                route=route,
                status=status,
                duration_seconds=duration,
            )
            logger.info(
                json.dumps(
                    {
                        "event": "http_request",
                        **labels,
                        "status": status,
                        "duration_seconds": duration,
                    }
                )
            )

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/ready")
    async def ready(request: Request) -> dict[str, str]:
        services: GatewayServices | None = request.app.state.services
        settings: GatewaySettings = request.app.state.settings
        metrics: GatewayMetrics = request.app.state.metrics
        if services is None:
            raise HTTPException(status_code=503, detail="Dependencies unavailable")

        async def probe(name: str, check: Any) -> bool:
            try:
                result = await asyncio.wait_for(
                    check(),
                    timeout=settings.internal_timeout_seconds,
                )
                healthy = result is True
            except Exception:  # noqa: BLE001 - fail readiness closed
                healthy = False
            metrics.observe_dependency(name, healthy)
            return healthy

        checks = await asyncio.gather(
            probe("redis", services.check_redis),
            probe("ml_inference", services.check_ml),
        )
        if not all(checks):
            raise HTTPException(status_code=503, detail="Dependencies unavailable")
        return {"status": "ready"}

    @app.get("/metrics")
    async def metrics() -> Response:
        return Response(
            content=generate_latest() + generate_latest(resolved_metrics.registry),
            headers={"Content-Type": CONTENT_TYPE_LATEST},
        )

    @app.exception_handler(PayloadTooLargeError)
    async def payload_too_large(
        request: Request, _exc: PayloadTooLargeError
    ) -> JSONResponse:
        headers = {key.lower(): value for key, value in request.headers.items()}
        request_id = request_id_from_headers(headers)
        return JSONResponse(
            status_code=413,
            content=openai_error(
                "Request body too large",
                error_type="invalid_request_error",
                code="payload_too_large",
                request_id=request_id,
            ),
            headers={"X-Request-Id": request_id},
        )

    app.include_router(router)
    return app


app = create_app()
