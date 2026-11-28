import asyncio
import hashlib
import json
import logging
import math
import os
import re
import struct
import time
from dataclasses import dataclass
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
from redis.exceptions import RedisError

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
APP_ENV = os.getenv("APP_ENV", "dev")
RATE_LIMIT_FAIL_CLOSED = os.getenv(
    "RATE_LIMIT_FAIL_CLOSED", "true"
).strip().lower() not in {"0", "false", "no"}
_ENV_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{1,32}$")

_RATE_LIMIT_LUA = """
local current = tonumber(redis.call("GET", KEYS[1]) or "0")
local limit = tonumber(ARGV[1])
local ttl_ms = tonumber(ARGV[2])
if current >= limit then
    local pttl = redis.call("PTTL", KEYS[1])
    if pttl <= 0 then
        redis.call("PEXPIRE", KEYS[1], ttl_ms)
        pttl = ttl_ms
    end
    return {0, current, pttl}
end
current = redis.call("INCR", KEYS[1])
local pttl = redis.call("PTTL", KEYS[1])
if current == 1 or pttl <= 0 then
    redis.call("PEXPIRE", KEYS[1], ttl_ms)
    pttl = ttl_ms
end
if current > limit then
    return {0, current, pttl}
end
return {1, current, pttl}
"""


def _hash_segment(value: str) -> str:
    if not value or not value.strip():
        raise ValueError("Key segment and subject must be non-empty")
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:32]


def build_redis_key(env: str, namespace: str, subject: str, key: str) -> str:
    if not _ENV_PATTERN.match(env):
        raise ValueError("Invalid environment name")
    if namespace not in {"rl", "cache", "vec"}:
        raise ValueError(f"Unsupported Redis namespace: {namespace}")
    return f"cv:{env}:{namespace}:{_hash_segment(subject)}:{_hash_segment(key)}"


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    status: str
    retry_after_seconds: int
    remaining: int = 0


RATE_LIMIT_REQUESTS_TOTAL = Counter(
    "gateway_rate_limit_requests_total",
    "Total rate limiter evaluations by decision",
    ("decision",),
    registry=registry,
)
REDIS_ERRORS_TOTAL = Counter(
    "gateway_redis_errors_total",
    "Total Redis errors encountered by component",
    ("component",),
    registry=registry,
)


class RedisRateLimiter:
    def __init__(
        self,
        redis_client: Redis,
        *,
        limit: int = 60,
        window_seconds: float = 60.0,
        env: str = APP_ENV,
        default_subject: str = "anonymous",
        fail_closed: bool = RATE_LIMIT_FAIL_CLOSED,
    ) -> None:
        if limit <= 0 or window_seconds <= 0 or window_seconds > 3600:
            raise ValueError("Invalid rate limiter bounds")
        self._redis, self.limit, self.window_ms = (
            redis_client,
            limit,
            max(1, int(window_seconds * 1000)),
        )
        self.env, self.default_subject, self.fail_closed = (
            env,
            default_subject,
            fail_closed,
        )

    def format_key(
        self,
        key: str,
        subject: Optional[str] = None,  # noqa: UP045
    ) -> str:
        return build_redis_key(
            self.env, "rl", self.default_subject if subject is None else subject, key
        )

    async def check(
        self,
        key: str,
        *,
        subject: Optional[str] = None,  # noqa: UP045
    ) -> RateLimitDecision:
        fb = max(1, math.ceil(self.window_ms / 1000.0))
        try:
            raw = await self._redis.eval(
                _RATE_LIMIT_LUA,
                1,
                self.format_key(key, subject),
                str(self.limit),
                str(self.window_ms),
            )
            if (
                not isinstance(raw, list)
                or len(raw) < 3
                or not all(
                    isinstance(x, int) and not isinstance(x, bool) for x in raw[:3]
                )
            ):
                raise RedisError("Malformed eval response")
            flag, cur, pttl = int(raw[0]), int(raw[1]), int(raw[2])
            if flag not in (0, 1) or cur < 0 or pttl <= 0:
                raise RedisError("Invalid eval bounds")
            if flag == 1:
                RATE_LIMIT_REQUESTS_TOTAL.labels(decision="allowed").inc()
                return RateLimitDecision(
                    allowed=True,
                    status="allowed",
                    retry_after_seconds=0,
                    remaining=max(0, self.limit - cur),
                )
            RATE_LIMIT_REQUESTS_TOTAL.labels(decision="denied").inc()
            return RateLimitDecision(
                allowed=False,
                status="denied",
                retry_after_seconds=max(1, math.ceil(pttl / 1000.0)),
                remaining=0,
            )
        except (RedisError, OSError, asyncio.TimeoutError):  # noqa: UP041
            REDIS_ERRORS_TOTAL.labels(component="rate_limiter").inc()
            RATE_LIMIT_REQUESTS_TOTAL.labels(
                decision="error_denied" if self.fail_closed else "error_allowed"
            ).inc()
            return RateLimitDecision(
                allowed=not self.fail_closed,
                status="backend_error",
                retry_after_seconds=fb if self.fail_closed else 0,
                remaining=0,
            )

    async def allow(
        self,
        key: str,
        *,
        subject: Optional[str] = None,  # noqa: UP045
    ) -> bool:
        return (await self.check(key, subject=subject)).allowed


MAX_CACHE_TTL_SECONDS, MAX_CACHE_VALUE_BYTES, MAX_CACHE_ENTRIES = 3600, 65536, 512
_CACHE_GET_LUA = """
local tk, lru_key, seq_key, ittl, pfx = KEYS[1], KEYS[2], KEYS[3], tonumber(ARGV[1]), ARGV[2]
if redis.call("EXISTS", lru_key) == 0 then local cur, sc = "0", 0 repeat local r = redis.call("SCAN", cur, "MATCH", pfx .. "*", "COUNT", 100) cur = r[1] local f = r[2] table.sort(f) for _, k in ipairs(f) do if k ~= lru_key and k ~= seq_key then local s = redis.pcall("INCR", seq_key) if type(s) == "number" then redis.pcall("ZADD", lru_key, s, k) end end end sc = sc + 1 until cur == "0" or sc >= 20 end
local val = redis.call("GET", tk)
if not val then redis.call("ZREM", lru_key, tk) return false end
local top = redis.call("ZRANGE", lru_key, -1, -1, "WITHSCORES")
local mx = tonumber(top[2] or "0")
local seq = redis.pcall("INCR", seq_key)
if type(seq) ~= "number" or seq <= mx then seq = mx + 1 redis.pcall("SET", seq_key, tostring(seq)) end
redis.pcall("ZADD", lru_key, seq, tk)
redis.pcall("EXPIRE", lru_key, ittl)
redis.pcall("EXPIRE", seq_key, ittl)
return val
"""
_CACHE_SET_LUA = """
local tk, lru_key, seq_key, val, ttl, max_e, ittl, pfx, ev = KEYS[1], KEYS[2], KEYS[3], ARGV[1], tonumber(ARGV[2]), tonumber(ARGV[3]), tonumber(ARGV[4]), ARGV[5], 0
if redis.call("EXISTS", lru_key) == 0 then local cur, sc = "0", 0 repeat local r = redis.call("SCAN", cur, "MATCH", pfx .. "*", "COUNT", 100) cur = r[1] local f = r[2] table.sort(f) for _, k in ipairs(f) do if k ~= lru_key and k ~= seq_key then local s = redis.pcall("INCR", seq_key) if type(s) == "number" then redis.pcall("ZADD", lru_key, s, k) end end end sc = sc + 1 until cur == "0" or sc >= 20 end
local cap = (redis.call("EXISTS", tk) == 0) and math.max(0, max_e - 1) or max_e
if redis.call("ZCARD", lru_key) > cap then
    for _, m in ipairs(redis.call("ZRANGE", lru_key, 0, 15)) do if redis.call("EXISTS", m) == 0 then redis.call("ZREM", lru_key, m) end end
end
while redis.call("ZCARD", lru_key) > cap do
    local p = redis.call("ZPOPMIN", lru_key, 1)
    if not p or #p == 0 then break end
    if p[1] ~= tk and redis.call("DEL", p[1]) > 0 then ev = ev + 1 end
end
local top = redis.call("ZRANGE", lru_key, -1, -1, "WITHSCORES")
local mx = tonumber(top[2] or "0")
local seq = redis.pcall("INCR", seq_key)
if type(seq) == "table" and seq.err then return redis.error_reply(seq.err) end
if seq <= mx then seq = mx + 1 local sr = redis.pcall("SET", seq_key, tostring(seq)) if type(sr) == "table" and sr.err then return redis.error_reply(sr.err) end end
local zr = redis.pcall("ZADD", lru_key, seq, tk)
if type(zr) == "table" and zr.err then return redis.error_reply(zr.err) end
local wr = redis.pcall("SET", tk, val, "EX", ttl)
if type(wr) == "table" and wr.err then redis.call("ZREM", lru_key, tk) return redis.error_reply(wr.err) end
redis.pcall("EXPIRE", lru_key, ittl)
redis.pcall("EXPIRE", seq_key, ittl)
return ev
"""


class CacheBackendError(RuntimeError):
    pass


CACHE_OPERATIONS_TOTAL = Counter(
    "gateway_cache_operations_total",
    "Cache ops",
    ("operation", "result"),
    registry=registry,
)


class RedisCache:
    def __init__(
        self,
        redis_client: Redis,
        *,
        env: str = APP_ENV,
        default_subject: str = "anonymous",
        max_ttl_seconds: int = MAX_CACHE_TTL_SECONDS,
        max_value_bytes: int = MAX_CACHE_VALUE_BYTES,
        max_entries: int = MAX_CACHE_ENTRIES,
        raise_on_error: bool = True,
    ) -> None:
        if (
            not _ENV_PATTERN.match(env)
            or max_ttl_seconds <= 0
            or max_value_bytes <= 0
            or max_entries <= 0
            or max_entries > 4096
        ):
            raise ValueError("Invalid cache config")
        (
            self._redis,
            self.env,
            self.default_subject,
            self.max_ttl_seconds,
            self.max_value_bytes,
            self.max_entries,
            self.raise_on_error,
        ) = (
            redis_client,
            env,
            default_subject,
            max_ttl_seconds,
            max_value_bytes,
            max_entries,
            raise_on_error,
        )
        self._lru_key, self._seq_key, self._data_prefix = (
            f"cv:{env}:cache:_lru",
            f"cv:{env}:cache:_seq",
            f"cv:{env}:cache:",
        )

    def format_key(
        self,
        key: str,
        subject: Optional[str] = None,  # noqa: UP045
    ) -> str:
        return build_redis_key(
            self.env, "cache", self.default_subject if subject is None else subject, key
        )

    async def get(
        self,
        key: str,
        *,
        subject: Optional[str] = None,  # noqa: UP045
    ) -> Optional[bytes]:  # noqa: UP045
        try:
            raw = await self._redis.eval(
                _CACHE_GET_LUA,
                3,
                self.format_key(key, subject),
                self._lru_key,
                self._seq_key,
                str(self.max_ttl_seconds),
                self._data_prefix,
            )
        except (RedisError, OSError, asyncio.TimeoutError) as exc:  # noqa: UP041
            REDIS_ERRORS_TOTAL.labels(component="cache").inc()
            CACHE_OPERATIONS_TOTAL.labels(operation="get", result="error").inc()
            if self.raise_on_error:
                raise CacheBackendError("Redis cache failed") from exc
            return None
        CACHE_OPERATIONS_TOTAL.labels(
            operation="get", result="miss" if raw is None else "hit"
        ).inc()
        return (
            None
            if raw is None
            else (raw if isinstance(raw, bytes) else str(raw).encode("utf-8"))
        )

    async def set(
        self,
        key: str,
        value: bytes,
        ttl_seconds: int,
        *,
        subject: Optional[str] = None,  # noqa: UP045
    ) -> None:
        if not isinstance(value, bytes) and not isinstance(value, bytearray):
            raise TypeError("bytes required")
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
            raise TypeError("int ttl required")
        if ttl_seconds <= 0 or ttl_seconds > self.max_ttl_seconds:
            raise ValueError("ttl_seconds out of bounds")
        if len(value) > self.max_value_bytes:
            CACHE_OPERATIONS_TOTAL.labels(operation="set", result="rejected_size").inc()
            raise ValueError("Cache value size exceeds limit")
        try:
            ev = await self._redis.eval(
                _CACHE_SET_LUA,
                3,
                self.format_key(key, subject),
                self._lru_key,
                self._seq_key,
                bytes(value),
                str(ttl_seconds),
                str(self.max_entries),
                str(self.max_ttl_seconds),
                self._data_prefix,
            )
            CACHE_OPERATIONS_TOTAL.labels(operation="set", result="stored").inc()
            if int(ev) > 0:
                CACHE_OPERATIONS_TOTAL.labels(operation="set", result="evicted").inc(
                    int(ev)
                )
        except (RedisError, OSError, asyncio.TimeoutError) as exc:  # noqa: UP041
            REDIS_ERRORS_TOTAL.labels(component="cache").inc()
            CACHE_OPERATIONS_TOTAL.labels(operation="set", result="error").inc()
            if self.raise_on_error:
                raise CacheBackendError("Redis cache failed") from exc


def validate_embedding_for_indexing(
    *, embedding: list[float], mock: bool, model_name: str, expected_dim: int
) -> None:
    if mock or model_name.strip().lower() in {"", "mock"}:
        raise ValueError("Mock embeddings prohibited")
    if expected_dim <= 0 or len(embedding) != expected_dim:
        raise ValueError("dimension mismatch")
    nsq = 0.0
    for v in embedding:
        if isinstance(v, bool) or (not isinstance(v, float) and not isinstance(v, int)):
            raise TypeError("numeric required")
        if not math.isfinite(float(v)):
            raise ValueError("NaN or Inf")
        try:
            f32 = struct.unpack("<f", struct.pack("<f", float(v)))[0]
        except OverflowError as e:
            raise ValueError("FLOAT32 overflow") from e
        if not math.isfinite(f32):
            raise ValueError("FLOAT32 not finite")
        nsq += f32 * f32
    if not math.isfinite(nsq) or nsq <= 0.0:
        raise ValueError("Zero-norm")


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
