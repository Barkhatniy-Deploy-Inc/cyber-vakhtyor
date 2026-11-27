import asyncio
import json
import logging
import os
import time
from typing import Optional, Protocol

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import Response
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Histogram,
    generate_latest,
)
from pydantic import BaseModel
from redis.asyncio import Redis

REDIS_URL = os.getenv("REDIS_URL", "redis://redis:6379/0")
ML_INFERENCE_URL = os.getenv("ML_INFERENCE_URL", "http://ml-inference:8001")
INTERNAL_TIMEOUT_SECONDS = float(os.getenv("INTERNAL_TIMEOUT_SECONDS", "2"))


class RateLimiter(Protocol):
    async def allow(self, key: str) -> bool: ...


class Cache(Protocol):
    async def get(self, key: str) -> Optional[bytes]: ...  # noqa: UP045 - Python 3.9

    async def set(self, key: str, value: bytes, ttl_seconds: int) -> None: ...


app = FastAPI(title="Gateway")
registry = CollectorRegistry()
requests_total = Counter(
    "gateway_http_requests_total",
    "Gateway HTTP requests",
    ("method", "route", "status"),
    registry=registry,
)
request_duration = Histogram(
    "gateway_http_request_duration_seconds",
    "Gateway HTTP request duration",
    ("method", "route", "status"),
    registry=registry,
)
dependency_checks = Counter(
    "gateway_dependency_checks_total",
    "Completed dependency checks by result",
    ("dependency", "result"),
    registry=registry,
)
for dependency in ("redis", "ml_inference"):
    for result in ("success", "failure"):
        dependency_checks.labels(dependency=dependency, result=result)

logger = logging.getLogger("gateway.observability")
logger.setLevel(logging.INFO)
if not logger.handlers:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
SAFE_ROUTES = frozenset(("/health", "/ready", "/metrics", "/v1/chat/completions"))
SAFE_METHODS = frozenset(("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"))


@app.middleware("http")
async def observe_request(request, call_next):
    start = time.monotonic()
    method = request.method if request.method in SAFE_METHODS else "OTHER"
    # Fixed route allowlist avoids exposing untrusted paths, including 404s.
    route = request.url.path if request.url.path in SAFE_ROUTES else "unmatched"
    status = 500
    try:
        response = await call_next(request)
        status = response.status_code
        return response
    except Exception:  # noqa: BLE001 - do not leak exception details to server logs
        return Response(status_code=500)
    finally:
        duration = time.monotonic() - start
        labels = {"method": method, "route": route, "status": str(status)}
        requests_total.labels(**labels).inc()
        request_duration.labels(**labels).observe(duration)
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


class ChatMessage(BaseModel):
    role: str
    content: str


class ChatRequest(BaseModel):
    messages: list[ChatMessage]
    model: Optional[str] = None  # noqa: UP045 - Python 3.9


class ChatUnavailableResponse(BaseModel):
    detail: str


async def check_redis() -> bool:
    redis = Redis.from_url(
        REDIS_URL,
        socket_connect_timeout=INTERNAL_TIMEOUT_SECONDS,
        socket_timeout=INTERNAL_TIMEOUT_SECONDS,
    )
    try:
        return bool(await redis.ping())
    finally:
        await redis.aclose()


async def check_ml() -> bool:
    async with httpx.AsyncClient(timeout=INTERNAL_TIMEOUT_SECONDS) as client:
        response = await client.get(f"{ML_INFERENCE_URL.rstrip('/')}/ready")
        if response.status_code != 200:
            return False
        try:
            body = response.json()
        except ValueError:
            return False
        return isinstance(body, dict) and body.get("status") == "ready"


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/ready")
async def ready():
    async def probe(name, check):
        try:
            result = await asyncio.wait_for(check(), timeout=INTERNAL_TIMEOUT_SECONDS)
            healthy = result is True
        except Exception:  # noqa: BLE001 - dependency failures must fail readiness closed
            healthy = False
        dependency_checks.labels(
            dependency=name, result="success" if healthy else "failure"
        ).inc()
        return healthy

    checks = await asyncio.gather(
        probe("redis", check_redis), probe("ml_inference", check_ml)
    )
    if not all(checks):
        raise HTTPException(status_code=503, detail="Dependencies unavailable")
    return {"status": "ready"}


@app.post(
    "/v1/chat/completions", status_code=501, response_model=ChatUnavailableResponse
)
async def chat(request: ChatRequest):
    return ChatUnavailableResponse(detail="Chat is not implemented")


@app.get("/metrics")
async def metrics():
    return Response(
        content=generate_latest() + generate_latest(registry),
        headers={"Content-Type": CONTENT_TYPE_LATEST},
    )
