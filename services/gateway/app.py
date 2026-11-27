import asyncio
import os
from typing import Optional, Protocol

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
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
    try:
        checks = await asyncio.wait_for(
            asyncio.gather(check_redis(), check_ml(), return_exceptions=True),
            timeout=INTERNAL_TIMEOUT_SECONDS,
        )
        if any(result is not True for result in checks):
            raise HTTPException(status_code=503, detail="Dependencies unavailable")
    except asyncio.TimeoutError as exc:  # noqa: UP041 - Python 3.9 compatibility
        raise HTTPException(status_code=503, detail="Dependencies timed out") from exc
    return {"status": "ready"}


@app.post(
    "/v1/chat/completions", status_code=501, response_model=ChatUnavailableResponse
)
async def chat(request: ChatRequest):
    return ChatUnavailableResponse(detail="Chat is not implemented")


@app.get("/metrics")
async def metrics():
    return Response(
        content=generate_latest(), headers={"Content-Type": CONTENT_TYPE_LATEST}
    )
