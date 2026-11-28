"""Non-blocking audit trail without raw prompts or response text."""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import UTC, datetime
from typing import Any

from ..schemas.context import GatewayContext
from .redis_client import RedisPool

logger = logging.getLogger("gateway.audit")


class AuditLogger:
    """Write privacy-preserving events to a Redis Stream.

    Only metadata and a prompt hash are persisted. Raw prompts, model output,
    secrets, and PII never reach the stream. Redis failures are swallowed so an
    audit outage cannot break a client response.
    """

    def __init__(
        self,
        redis_pool: RedisPool | None,
        *,
        stream: str = "audit:events",
        maxlen: int = 10_000,
    ) -> None:
        self.redis_pool = redis_pool
        self.stream = stream
        self.maxlen = maxlen

    def build_event(self, ctx: GatewayContext) -> dict[str, str]:
        modules = sorted(
            {
                decision.module
                for decision in ctx.decisions
                if decision.module and decision.action != "allow"
            }
        )
        prompt_hash = hashlib.sha256(
            (ctx.extracted_text or "").encode("utf-8")
        ).hexdigest()
        return {
            "request_id": ctx.request_id,
            "timestamp": datetime.now(UTC).isoformat(),
            "user_id": ctx.user_id,
            "user_group": ctx.user_group,
            "action": ctx.security_action,
            "modules_triggered": json.dumps(modules, separators=(",", ":")),
            "overhead_ms": f"{max(0.0, ctx.overhead_ms):.3f}",
            "cache_hit": "true" if ctx.cache_hit else "false",
            "prompt_sha256": prompt_hash,
        }

    async def log(self, ctx: GatewayContext) -> None:
        if self.redis_pool is None:
            return
        try:
            event = self.build_event(ctx)
            await self.redis_pool.client.xadd(
                self.stream,
                event,
                maxlen=self.maxlen,
                approximate=True,
            )
        except Exception:  # noqa: BLE001 - audit must never fail a response
            logger.warning(
                json.dumps({"event": "audit_write_failed"}, separators=(",", ":"))
            )


def audit_event_for_tests(ctx: GatewayContext) -> dict[str, Any]:
    """Small helper for tests and diagnostics; contains no prompt text."""

    return AuditLogger(None).build_event(ctx)
