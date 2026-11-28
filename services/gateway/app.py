"""Backward-compatible Uvicorn entry point for the packaged gateway app."""

from __future__ import annotations

import sys
from pathlib import Path

_GATEWAY_DIR = str(Path(__file__).resolve().parent)
if _GATEWAY_DIR not in sys.path:
    sys.path.insert(0, _GATEWAY_DIR)

from app.config import GatewaySettings
from app.core.redis_contracts import (
    CACHE_OPERATIONS_TOTAL,
    MAX_CACHE_ENTRIES,
    MAX_CACHE_TTL_SECONDS,
    MAX_CACHE_VALUE_BYTES,
    RATE_LIMIT_REQUESTS_TOTAL,
    REDIS_ERRORS_TOTAL,
    Cache,
    CacheBackendError,
    RateLimitDecision,
    RedisCache,
    RedisRateLimiter,
    build_redis_key,
    validate_embedding_for_indexing,
)
from app.main import GatewayServices, app, create_app

__all__ = [
    "CACHE_OPERATIONS_TOTAL",
    "MAX_CACHE_ENTRIES",
    "MAX_CACHE_TTL_SECONDS",
    "MAX_CACHE_VALUE_BYTES",
    "RATE_LIMIT_REQUESTS_TOTAL",
    "REDIS_ERRORS_TOTAL",
    "Cache",
    "CacheBackendError",
    "GatewayServices",
    "GatewaySettings",
    "RateLimitDecision",
    "RedisCache",
    "RedisRateLimiter",
    "app",
    "build_redis_key",
    "create_app",
    "validate_embedding_for_indexing",
]
