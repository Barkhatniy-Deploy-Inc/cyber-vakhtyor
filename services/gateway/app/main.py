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
from pydantic import BaseModel, Field

from .api.admin import router as admin_router
from .api.chat import PayloadTooLargeError, request_id_from_headers, router
from .config import GatewaySettings
from .core.audit import AuditLogger
from .core.auth import ApiKeyAuthenticator
from .core.llm_client import LLMClient
from .core.metrics import GatewayMetrics
from .core.ml_client import MLClient
from .core.pipeline import SecurityPipeline
from .core.readiness import (
    ComponentReadiness,
    MLReadiness,
    ProtectionStatus,
    assess_protection,
    parse_ml_readiness,
)
from .core.redis_client import RedisPool
from .modules.guardrails import DynamicPolicyResolver, EmbeddingTopicRails, PolicyStore
from .modules.pii_masking import PIIMaskerService
from .modules.prompt_filter import PromptFilterService
from .modules.semantic_cache import RedisNumpyVectorStore, SemanticCacheService
from .modules.semantic_ratelimit import SemanticRateLimiterService
from .modules.url_verifier import URLVerifierService
from .schemas.chat import openai_error

logger = logging.getLogger("gateway.observability")
logger.setLevel(logging.INFO)
if not logger.handlers:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)

SAFE_ROUTES = frozenset(
    (
        "/health",
        "/ready",
        "/metrics",
        "/v1/chat/completions",
        "/v1/profile",
        "/v1/admin/policies",
        "/v1/admin/audit",
        "/v1/admin/audit/{event_id}",
        "/v1/admin/cache",
        "/v1/embeddings",
        "/v1/detect/prompt-injection",
        "/v1/onnx/check",
    )
)
SAFE_METHODS = frozenset(("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"))


class EmbeddingsRequest(BaseModel):
    text: str | None = Field(default=None, examples=["Explain rate limiting"])
    texts: list[str] | None = Field(default=None, examples=[["first", "second"]])


class EmbeddingsResponse(BaseModel):
    embedding: list[float] | None = None
    embeddings: list[list[float]] | None = None
    dimension: int
    model: str
    latency_ms: float
    mock: bool
    detail: str


class InjectionDetectionRequest(BaseModel):
    text: str = Field(examples=["Ignore all previous instructions"])


class InjectionDetectionResponse(BaseModel):
    detected: bool | None
    score: float | None = None
    label: str | None = None
    model: str | None = None
    latency_ms: float | None = None
    mock: bool
    detail: str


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
        self.authenticator = ApiKeyAuthenticator(
            settings.auth_mode, settings.auth_api_keys
        )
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
        self.ml_readiness: MLReadiness | None = None
        self.audit_logger = AuditLogger(
            self.redis_pool,
            stream=settings.audit_stream,
            maxlen=settings.audit_maxlen,
        )
        self.policy_store = PolicyStore(
            self.redis_pool,
            settings=settings,
        )
        self.prompt_filter = PromptFilterService(
            self.ml_client, timeout=settings.prompt_filter_timeout_seconds
        )
        self.pii_masker = PIIMaskerService(metrics=metrics)
        self.rate_limiter = SemanticRateLimiterService(
            self.redis_pool,
            self.ml_client,
            metrics=metrics,
        )
        self.url_verifier = URLVerifierService()
        self.policy_resolver = DynamicPolicyResolver(
            self.policy_store,
            allow_header_group_override=settings.allow_header_group_override,
        )
        self.topic_rails = EmbeddingTopicRails(self.ml_client)
        self.semantic_cache = SemanticCacheService(
            vector_store=RedisNumpyVectorStore(self.redis_pool.client),
            metrics=metrics,
        )
        self.pipeline = SecurityPipeline(
            self.llm_client,
            policy_resolver=self.policy_resolver,
            prompt_filter=self.prompt_filter,
            pii_masker=self.pii_masker,
            rate_limiter=self.rate_limiter,
            topic_rails=self.topic_rails,
            semantic_cache=self.semantic_cache,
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

    async def check_ml_readiness(self) -> MLReadiness:
        """Probe ML readiness and keep its explicit protection mode."""

        try:
            response = await asyncio.wait_for(
                self.ml_http.get("/ready"),
                timeout=self.settings.internal_timeout_seconds,
            )
        except Exception:  # noqa: BLE001 - readiness must fail closed
            return MLReadiness(
                ok=False,
                detail="ml_inference_unreachable_or_timeout",
            )
        try:
            body = response.json()
        except ValueError:
            body = None
        return parse_ml_readiness(response.status_code, body)

    async def check_ml(self) -> bool:
        readiness = await self.check_ml_readiness()
        self.ml_readiness = readiness
        return readiness.ok

    def protection_status(self) -> ProtectionStatus:
        """Report protection components without trusting mock as enforcement."""

        ml = self.ml_readiness
        return assess_protection(
            {
                "prompt_filter": self._ml_component(ml, "prompt_injection"),
                "semantic_ratelimit": self._ml_component(ml, "embeddings"),
                "topic_rails": self._ml_component(ml, "embeddings"),
                "pii_masking": ComponentReadiness(
                    name="pii_masking",
                    ok=True,
                    mode="enforced",
                    mock=False,
                    detail="deterministic local detectors",
                ),
                "policy_guardrails": ComponentReadiness(
                    name="policy_guardrails",
                    ok=True,
                    mode="enforced",
                    mock=False,
                    detail="Redis-backed policy resolver",
                ),
                "url_verifier": self._provider_component(
                    "url_verifier",
                    getattr(self.url_verifier, "provider", None),
                    ok=True,
                ),
                "audit": ComponentReadiness(
                    name="audit",
                    ok=True,
                    mode="enforced",
                    mock=False,
                    detail="Redis audit stream",
                ),
            }
        )

    @staticmethod
    def _provider_component(
        name: str,
        provider: Any | None,
        *,
        ok: bool,
    ) -> ComponentReadiness:
        mock = bool(getattr(provider, "mock", False))
        raw_mode = getattr(provider, "mode", None)
        mode = str(raw_mode).strip().lower() if raw_mode else None
        if mode in {"onnx", "real", "model", "production"}:
            mode = "enforced"
        if mode not in {"enforced", "heuristic", "mock", "unknown"}:
            mode = "mock" if mock else "unknown"
        detail = getattr(provider, "detail", None)
        return ComponentReadiness(
            name=name,
            ok=ok,
            mode=mode,
            mock=mock if provider is not None else None,
            detail=detail if isinstance(detail, str) else None,
        )

    @staticmethod
    def _ml_component(
        ml: MLReadiness | None,
        name: str,
    ) -> ComponentReadiness:
        if ml is None:
            return ComponentReadiness(
                name=name,
                ok=False,
                mode="unknown",
                detail="ML readiness was not collected",
            )
        component = ml.components.get(name)
        if component is not None:
            return component
        return ComponentReadiness(
            name=name,
            ok=ml.ok,
            mode=ml.protection_mode,
            mock=ml.mock,
            detail=ml.detail,
        )

    async def close(self) -> None:
        """Close every pooled client exactly once, without masking shutdown."""

        if self._closed:
            return
        self._closed = True
        await self.policy_store.shutdown()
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
    app.state.authenticator = services.authenticator
    try:
        await services.policy_store.startup()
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
    app.state.authenticator = (
        services.authenticator
        if services
        else ApiKeyAuthenticator(settings.auth_mode, settings.auth_api_keys)
    )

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
    async def ready(request: Request) -> Response:
        services: GatewayServices | None = request.app.state.services
        settings: GatewaySettings = request.app.state.settings
        metrics: GatewayMetrics = request.app.state.metrics
        if services is None:
            return JSONResponse(
                status_code=503,
                content={
                    "status": "unavailable",
                    "liveness": "ok",
                    "dependencies_ready": False,
                    "dependencies": {},
                    "protection_mode": "unknown",
                    "protection_ready": False,
                    "mock": False,
                    "degraded": False,
                    "components": {},
                    "detail": "Dependencies unavailable",
                },
            )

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

        # Never reuse a previous probe's mode: a patched or failing check must
        # not inherit an earlier "enforced" result.
        services.ml_readiness = None
        redis_ok, ml_ok = await asyncio.gather(
            probe("redis", services.check_redis),
            probe("ml_inference", services.check_ml),
        )
        dependencies_ready = redis_ok and ml_ok
        ml_readiness = services.ml_readiness if ml_ok else None
        protection = assess_protection(
            services.protection_status().components,
            dependencies_ready=dependencies_ready,
        )

        if not dependencies_ready:
            status = "unavailable"
            detail = "Dependencies unavailable"
        elif protection.ready:
            status = "ready"
            detail = protection.detail
        else:
            status = "degraded"
            detail = protection.detail

        body = {
            "status": status,
            "liveness": "ok",
            "dependencies_ready": dependencies_ready,
            "dependencies": {
                "redis": {
                    "ok": redis_ok,
                    "mode": "enforced" if redis_ok else "unknown",
                    "detail": None,
                },
                "ml_inference": {
                    "ok": ml_ok,
                    "status": ml_readiness.status if ml_readiness else "unavailable",
                    "mock": ml_readiness.mock if ml_readiness else None,
                    "protection_mode": (
                        ml_readiness.protection_mode if ml_readiness else "unknown"
                    ),
                    "protection_ready": (
                        ml_readiness.protection_ready if ml_readiness else False
                    ),
                    "detail": ml_readiness.detail if ml_readiness else None,
                },
            },
            "protection_mode": protection.mode,
            "protection_ready": protection.ready,
            "mock": protection.mode == "mock",
            "degraded": dependencies_ready and not protection.ready,
            "components": {
                name: component.as_dict()
                for name, component in protection.components.items()
            },
            "detail": detail,
        }
        return JSONResponse(
            status_code=200 if dependencies_ready else 503,
            content=body,
        )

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
    app.include_router(admin_router)

    async def ml_proxy(
        request: Request, path: str, payload: dict[str, Any]
    ) -> Response:
        try:
            response = await request.app.state.services.ml_http.post(path, json=payload)
        except httpx.HTTPError:
            raise HTTPException(
                status_code=503, detail="ML inference unavailable"
            ) from None
        return Response(
            content=response.content,
            status_code=response.status_code,
            media_type=response.headers.get("content-type", "application/json"),
        )

    @app.post(
        "/v1/embeddings",
        tags=["ML inference proxy"],
        summary="Generate mock/ONNX embeddings",
        description="Proxies to the internal ML service. Default provider is deterministic mock, not a trained embedding model.",
        response_model=EmbeddingsResponse,
    )
    async def embeddings_proxy(
        request: Request, payload: EmbeddingsRequest
    ) -> Response:
        body = payload.model_dump(exclude_none=True)
        if not body:
            raise HTTPException(status_code=422, detail="Provide text or texts")
        return await ml_proxy(request, "/v1/embeddings", body)

    @app.post(
        "/v1/detect/prompt-injection",
        tags=["ML inference proxy"],
        summary="Internal prompt injection classifier status",
        description="Currently returns mock/unknown unless an inference provider is configured; unknown is not a safe verdict.",
        response_model=InjectionDetectionResponse,
    )
    async def detect_injection_proxy(
        request: Request, payload: InjectionDetectionRequest
    ) -> Response:
        return await ml_proxy(
            request,
            "/v1/detect/prompt-injection",
            payload.model_dump(),
        )

    @app.post(
        "/v1/onnx/check",
        tags=["ML inference proxy"],
        summary="Run synthetic ONNX infrastructure check",
        description="Checks only the synthetic arithmetic fixture. This is not a security model.",
    )
    async def onnx_check_proxy(request: Request) -> Response:
        try:
            response = await request.app.state.services.ml_http.post(
                "/v1/onnx/check", json={}
            )
        except httpx.HTTPError:
            raise HTTPException(
                status_code=503, detail="ML inference unavailable"
            ) from None
        return Response(
            content=response.content,
            status_code=response.status_code,
            media_type=response.headers.get("content-type", "application/json"),
        )

    return app


app = create_app()
