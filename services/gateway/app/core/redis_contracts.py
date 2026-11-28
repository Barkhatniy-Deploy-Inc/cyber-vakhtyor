"""Redis key, rate-limit and bounded cache contracts used by ops tooling.

The request pipeline has its own semantic limiter/cache modules. These small
primitives preserve the DATA-1/2/3 public contracts for integrations and tests.
"""

from __future__ import annotations

import hashlib
import math
import re
import struct
from dataclasses import dataclass
from typing import Any, Protocol

from prometheus_client import CollectorRegistry, Counter
from redis.exceptions import RedisError

APP_ENV = "dev"
RATE_LIMIT_FAIL_CLOSED = True
MAX_CACHE_TTL_SECONDS = 3600
MAX_CACHE_VALUE_BYTES = 65_536
MAX_CACHE_ENTRIES = 512
_ENV_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{1,32}$")
_registry = CollectorRegistry()

RATE_LIMIT_REQUESTS_TOTAL = Counter(
    "gateway_rate_limit_requests_total",
    "Rate limiter decisions",
    ("decision",),
    registry=_registry,
)
REDIS_ERRORS_TOTAL = Counter(
    "gateway_redis_errors_total",
    "Redis errors by component",
    ("component",),
    registry=_registry,
)
CACHE_OPERATIONS_TOTAL = Counter(
    "gateway_cache_operations_total",
    "Cache operations",
    ("operation", "result"),
    registry=_registry,
)

_RATE_LIMIT_LUA = """
local current = tonumber(redis.call('GET', KEYS[1]) or '0')
local limit = tonumber(ARGV[1])
local ttl_ms = tonumber(ARGV[2])
if current >= limit then
  local pttl = redis.call('PTTL', KEYS[1])
  if pttl <= 0 then redis.call('PEXPIRE', KEYS[1], ttl_ms); pttl = ttl_ms end
  return {0, current, pttl}
end
current = redis.call('INCR', KEYS[1])
local pttl = redis.call('PTTL', KEYS[1])
if current == 1 or pttl <= 0 then redis.call('PEXPIRE', KEYS[1], ttl_ms); pttl = ttl_ms end
if current > limit then return {0, current, pttl} end
return {1, current, pttl}
"""


def _hash_segment(value: str) -> str:
    if not value or not value.strip():
        raise ValueError("Key segment and subject must be non-empty")
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:32]


def build_redis_key(env: str, namespace: str, subject: str, key: str) -> str:
    if not _ENV_PATTERN.fullmatch(env):
        raise ValueError("Invalid environment name")
    if namespace not in {"rl", "cache", "vec"}:
        raise ValueError("Unsupported Redis namespace")
    return f"cv:{env}:{namespace}:{_hash_segment(subject)}:{_hash_segment(key)}"


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    status: str
    retry_after_seconds: int
    remaining: int = 0


class RedisRateLimiter:
    def __init__(
        self,
        redis_client: Any,
        *,
        limit: int = 60,
        window_seconds: float = 60.0,
        env: str = APP_ENV,
        default_subject: str = "anonymous",
        fail_closed: bool = RATE_LIMIT_FAIL_CLOSED,
    ) -> None:
        if limit <= 0 or window_seconds <= 0 or window_seconds > 3600:
            raise ValueError("Invalid rate limiter bounds")
        self._redis = redis_client
        self.limit = limit
        self.window_ms = max(1, int(window_seconds * 1000))
        self.env, self.default_subject, self.fail_closed = (
            env,
            default_subject,
            fail_closed,
        )

    def format_key(self, key: str, subject: str | None = None) -> str:
        return build_redis_key(self.env, "rl", subject or self.default_subject, key)

    async def check(self, key: str, *, subject: str | None = None) -> RateLimitDecision:
        fallback = max(1, math.ceil(self.window_ms / 1000))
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
                or len(raw) != 3
                or any(
                    isinstance(value, bool) or not isinstance(value, int)
                    for value in raw
                )
            ):
                raise RedisError("Malformed rate-limit response")
            allowed, current, pttl = raw
            if allowed not in (0, 1) or current < 0 or pttl <= 0:
                raise RedisError("Invalid rate-limit response")
            if allowed:
                RATE_LIMIT_REQUESTS_TOTAL.labels(decision="allowed").inc()
                return RateLimitDecision(
                    True, "allowed", 0, max(0, self.limit - current)
                )
            RATE_LIMIT_REQUESTS_TOTAL.labels(decision="denied").inc()
            return RateLimitDecision(False, "denied", max(1, math.ceil(pttl / 1000)), 0)
        except (RedisError, OSError, TimeoutError):
            REDIS_ERRORS_TOTAL.labels(component="rate_limiter").inc()
            RATE_LIMIT_REQUESTS_TOTAL.labels(
                decision="error_denied" if self.fail_closed else "error_allowed"
            ).inc()
            return RateLimitDecision(
                not self.fail_closed,
                "backend_error",
                fallback if self.fail_closed else 0,
                0,
            )

    async def allow(self, key: str, *, subject: str | None = None) -> bool:
        return (await self.check(key, subject=subject)).allowed


class CacheBackendError(RuntimeError):
    pass


class Cache(Protocol):
    async def get(self, key: str) -> bytes | None: ...

    async def set(self, key: str, value: bytes, ttl_seconds: int) -> None: ...


_CACHE_SET_LUA = """
local key,lru,seq=KEYS[1],KEYS[2],KEYS[3]
local max_entries=tonumber(ARGV[3])
local value=ARGV[1]
local ttl=tonumber(ARGV[2])
local prefix=ARGV[5]
if redis.call('EXISTS',lru)==0 then
 local cursor='0'
 local loops=0
 repeat
  local result=redis.call('SCAN',cursor,'MATCH',prefix..'*','COUNT',100)
  cursor=result[1]
  table.sort(result[2])
  for _,existing in ipairs(result[2]) do
   if existing~=lru and existing~=seq and redis.call('EXISTS',existing)==1 then
    local oldscore=redis.call('INCR',seq)
    redis.call('ZADD',lru,oldscore,existing)
   end
  end
  loops=loops+1
 until cursor=='0' or loops>=20
 for _, stale in ipairs(redis.call('ZRANGE',lru,0,-1)) do
  if redis.call('EXISTS',stale)==0 then redis.call('ZREM',lru,stale) end
 end
end
local score=redis.call('INCR',seq)
redis.call('ZADD',lru,score,key)
redis.call('SET',key,value,'EX',ttl)
while redis.call('ZCARD',lru)>max_entries do
 local oldest=redis.call('ZPOPMIN',lru,1)
 if oldest and #oldest>0 and oldest[1]~=key then redis.call('DEL',oldest[1]) end
end
redis.call('EXPIRE',lru,tonumber(ARGV[4]))
redis.call('EXPIRE',seq,tonumber(ARGV[4]))
return 1
"""
_CACHE_GET_LUA = """
local lru,seq,prefix=KEYS[2],KEYS[3],ARGV[2]
if redis.call('EXISTS',lru)==0 then
 local cursor='0'
 local loops=0
 repeat
  local result=redis.call('SCAN',cursor,'MATCH',prefix..'*','COUNT',100)
  cursor=result[1]
  table.sort(result[2])
  for _,existing in ipairs(result[2]) do
   if existing~=lru and existing~=seq and redis.call('EXISTS',existing)==1 then
    local score=redis.call('INCR',seq)
    redis.call('ZADD',lru,score,existing)
   end
  end
  loops=loops+1
 until cursor=='0' or loops>=20
 for _,stale in ipairs(redis.call('ZRANGE',lru,0,-1)) do
  if redis.call('EXISTS',stale)==0 then redis.call('ZREM',lru,stale) end
 end
end
local value=redis.call('GET',KEYS[1])
if not value then redis.call('ZREM',KEYS[2],KEYS[1]); return false end
local score=redis.call('INCR',KEYS[3])
redis.call('ZADD',KEYS[2],score,KEYS[1])
redis.call('EXPIRE',KEYS[2],tonumber(ARGV[1]))
redis.call('EXPIRE',KEYS[3],tonumber(ARGV[1]))
return value
"""


class RedisCache:
    def __init__(
        self,
        redis_client: Any,
        *,
        env: str = APP_ENV,
        default_subject: str = "anonymous",
        max_ttl_seconds: int = MAX_CACHE_TTL_SECONDS,
        max_value_bytes: int = MAX_CACHE_VALUE_BYTES,
        max_entries: int = MAX_CACHE_ENTRIES,
        raise_on_error: bool = True,
    ) -> None:
        if (
            not _ENV_PATTERN.fullmatch(env)
            or not 0 < max_ttl_seconds <= 86400
            or not 0 < max_entries <= 4096
            or max_value_bytes <= 0
        ):
            raise ValueError("Invalid cache config")
        self._redis, self.env, self.default_subject = redis_client, env, default_subject
        self.max_ttl_seconds, self.max_value_bytes, self.max_entries = (
            max_ttl_seconds,
            max_value_bytes,
            max_entries,
        )
        self.raise_on_error = raise_on_error
        self._lru_key, self._seq_key, self._prefix = (
            f"cv:{env}:cache:_lru",
            f"cv:{env}:cache:_seq",
            f"cv:{env}:cache:",
        )

    def format_key(self, key: str, subject: str | None = None) -> str:
        return build_redis_key(self.env, "cache", subject or self.default_subject, key)

    async def get(self, key: str, *, subject: str | None = None) -> bytes | None:
        item_key = self.format_key(key, subject)
        try:
            value = await self._redis.eval(
                _CACHE_GET_LUA,
                3,
                item_key,
                self._lru_key,
                self._seq_key,
                str(self.max_ttl_seconds),
                self._prefix,
            )
        except (RedisError, OSError, TimeoutError) as exc:
            REDIS_ERRORS_TOTAL.labels(component="cache").inc()
            CACHE_OPERATIONS_TOTAL.labels(operation="get", result="error").inc()
            if self.raise_on_error:
                raise CacheBackendError("Redis cache failed") from exc
            return None
        CACHE_OPERATIONS_TOTAL.labels(
            operation="get", result="miss" if value is None else "hit"
        ).inc()
        return (
            value if value is None or isinstance(value, bytes) else str(value).encode()
        )

    async def set(
        self, key: str, value: bytes, ttl_seconds: int, *, subject: str | None = None
    ) -> None:
        if not isinstance(value, (bytes, bytearray)):
            raise TypeError("bytes required")
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, int)
            or not 0 < ttl_seconds <= self.max_ttl_seconds
        ):
            raise ValueError("ttl_seconds out of bounds")
        if len(value) > self.max_value_bytes:
            raise ValueError("Cache value size exceeds limit")
        try:
            await self._redis.eval(
                _CACHE_SET_LUA,
                3,
                self.format_key(key, subject),
                self._lru_key,
                self._seq_key,
                bytes(value),
                str(ttl_seconds),
                str(self.max_entries),
                str(self.max_ttl_seconds),
                self._prefix,
            )
            CACHE_OPERATIONS_TOTAL.labels(operation="set", result="stored").inc()
        except (RedisError, OSError, TimeoutError) as exc:
            REDIS_ERRORS_TOTAL.labels(component="cache").inc()
            CACHE_OPERATIONS_TOTAL.labels(operation="set", result="error").inc()
            if self.raise_on_error:
                raise CacheBackendError("Redis cache failed") from exc


def validate_embedding_for_indexing(
    *, embedding: list[float], mock: bool, model_name: str, expected_dim: int
) -> None:
    if mock or not model_name.strip() or model_name.strip().lower() == "mock":
        raise ValueError("Mock embeddings prohibited")
    if expected_dim <= 0 or len(embedding) != expected_dim:
        raise ValueError("dimension mismatch")
    norm = 0.0
    for value in embedding:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise TypeError("numeric embedding required")
        if not math.isfinite(value):
            raise ValueError("finite numeric embedding required")
        try:
            value32 = struct.unpack("<f", struct.pack("<f", float(value)))[0]
        except OverflowError as exc:
            raise ValueError("FLOAT32 overflow") from exc
        if not math.isfinite(value32):
            raise ValueError("FLOAT32 not finite")
        norm += value32 * value32
    if not math.isfinite(norm) or norm <= 0:
        raise ValueError("Zero-norm")
