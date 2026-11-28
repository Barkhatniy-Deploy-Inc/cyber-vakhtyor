"""Redis storage and compact binary encoding for semantic rate limiting.

Only plain ``redis:7.4-alpine`` commands are used: sorted sets for the two
sliding windows, a list for recent embeddings, and one pipeline per read/write
round-trip.  Vectors are stored as ``float64 timestamp + float32[D]`` records,
which costs about 1.2 KB for a 312-dimensional model.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

import numpy as np

RPM_KEY = "srl:rpm:{user_id}"
PROBE_KEY = "srl:probe:{user_id}"
HISTORY_KEY = "srl:history:{user_id}"
RPM_WINDOW_SECONDS = 60
DEFAULT_HISTORY_LIMIT = 20

_TIMESTAMP = struct.Struct("<d")


@dataclass(frozen=True)
class RateLimitState:
    """State read from one Redis pipeline round-trip."""

    rpm_count: int = 0
    probe_count: int = 0
    history: list[tuple[float, np.ndarray]] = field(default_factory=list)


def encode_history_record(timestamp: float, vector: Any) -> bytes:
    """Encode one history entry as ``double ts + float32 vector``."""

    array = np.asarray(vector, dtype=np.float32).reshape(-1)
    return _TIMESTAMP.pack(float(timestamp)) + array.tobytes(order="C")


def decode_history_record(record: bytes) -> tuple[float, np.ndarray] | None:
    """Decode one history entry, rejecting truncated or malformed blobs."""

    if not isinstance(record, (bytes, bytearray, memoryview)):
        return None
    data = bytes(record)
    if len(data) < _TIMESTAMP.size:
        return None
    vector_bytes = len(data) - _TIMESTAMP.size
    if vector_bytes == 0 or vector_bytes % 4:
        return None
    timestamp = _TIMESTAMP.unpack_from(data, 0)[0]
    vector = np.frombuffer(data, dtype=np.float32, offset=_TIMESTAMP.size).copy()
    if not np.all(np.isfinite(vector)):
        return None
    return timestamp, vector


# Short aliases keep the public surface convenient for unit tests and future
# modules (semantic cache reuses the same binary format).
encode_record = encode_history_record
decode_record = decode_history_record


def _client(redis: Any) -> Any:
    """Accept either a raw Redis client or the gateway ``RedisPool``."""

    return getattr(redis, "client", redis)


class SemanticRateLimitStore:
    """Small repository around the three per-user Redis keys."""

    def __init__(
        self,
        redis: Any,
        *,
        history_limit: int = DEFAULT_HISTORY_LIMIT,
    ) -> None:
        self.redis = _client(redis)
        self.history_limit = max(1, int(history_limit))

    @staticmethod
    def rpm_key(user_id: str) -> str:
        return RPM_KEY.format(user_id=user_id)

    @staticmethod
    def probe_key(user_id: str) -> str:
        return PROBE_KEY.format(user_id=user_id)

    @staticmethod
    def history_key(user_id: str) -> str:
        return HISTORY_KEY.format(user_id=user_id)

    async def read_state(
        self,
        user_id: str,
        now: float,
        *,
        rpm_window_sec: int = RPM_WINDOW_SECONDS,
        probe_window_sec: int = 300,
        history_limit: int | None = None,
    ) -> RateLimitState:
        """Read all traffic-window state in exactly one Redis RTT."""

        limit = max(1, int(history_limit or self.history_limit))
        rpm_key = self.rpm_key(user_id)
        probe_key = self.probe_key(user_id)
        history_key = self.history_key(user_id)
        pipeline = self.redis.pipeline()
        pipeline.zremrangebyscore(rpm_key, "-inf", now - rpm_window_sec)
        pipeline.zcard(rpm_key)
        pipeline.zremrangebyscore(probe_key, "-inf", now - probe_window_sec)
        pipeline.zcard(probe_key)
        pipeline.lrange(history_key, 0, limit - 1)
        results = await pipeline.execute()
        rpm_count = int(results[1] or 0)
        probe_count = int(results[3] or 0)
        history: list[tuple[float, np.ndarray]] = []
        for raw in results[4] or []:
            decoded = decode_history_record(raw)
            if decoded is not None:
                history.append(decoded)
        return RateLimitState(
            rpm_count=rpm_count,
            probe_count=probe_count,
            history=history,
        )

    async def record_request(
        self,
        user_id: str,
        request_id: str,
        now: float,
        *,
        vector: Any | None = None,
        probe_hit: bool = False,
        rpm_window_sec: int = RPM_WINDOW_SECONDS,
        probe_window_sec: int = 300,
        paraphrase_window_sec: int = 120,
        history_limit: int | None = None,
    ) -> None:
        """Record RPM, probe hit, and the current vector in one pipeline."""

        limit = max(1, int(history_limit or self.history_limit))
        rpm_key = self.rpm_key(user_id)
        probe_key = self.probe_key(user_id)
        pipeline = self.redis.pipeline()
        pipeline.zadd(rpm_key, {request_id: float(now)})
        pipeline.expire(rpm_key, rpm_window_sec)
        if probe_hit:
            pipeline.zadd(probe_key, {request_id: float(now)})
        pipeline.expire(probe_key, probe_window_sec)
        if vector is not None:
            history_key = self.history_key(user_id)
            pipeline.lpush(
                history_key,
                encode_history_record(now, vector),
            )
            pipeline.ltrim(history_key, 0, limit - 1)
            pipeline.expire(history_key, paraphrase_window_sec)
        await pipeline.execute()

    # Alias used by the service and by future consumers that think in terms of
    # "record one request" without the longer name.
    record = record_request

    async def clear(self, user_id: str) -> None:
        await self.redis.delete(
            self.rpm_key(user_id),
            self.probe_key(user_id),
            self.history_key(user_id),
        )


__all__ = [
    "DEFAULT_HISTORY_LIMIT",
    "HISTORY_KEY",
    "PROBE_KEY",
    "RPM_KEY",
    "RPM_WINDOW_SECONDS",
    "RateLimitState",
    "SemanticRateLimitStore",
    "decode_history_record",
    "decode_record",
    "encode_history_record",
    "encode_record",
]
