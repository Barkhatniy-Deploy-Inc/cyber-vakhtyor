"""Non-blocking audit trail without raw prompts or response text."""

from __future__ import annotations

import hashlib
import json
import logging
import re
from datetime import UTC, datetime
from typing import Any

from ..schemas.context import GatewayContext
from .redis_client import RedisPool

logger = logging.getLogger("gateway.audit")
AUDIT_CODE = re.compile(r"[a-z][a-z0-9_:-]{0,95}", re.ASCII)
DETAIL_LIMIT = 24


def _code(value: str | None) -> str:
    """Keep diagnostic codes; omit free text and unbounded values."""
    return value if value and AUDIT_CODE.fullmatch(value) else ""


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
                code
                for decision in ctx.decisions
                if decision.action != "allow" and (code := _code(decision.module))
            }
        )
        decisions = [
            {
                "module": _code(decision.module),
                "action": decision.action,
                "reason": _code(decision.reason),
                "rule_id": _code(decision.rule_id),
            }
            for decision in ctx.decisions
            if decision.action != "allow"
        ][-DETAIL_LIMIT:]
        stages = [
            {
                "stage": _code(timing.stage),
                "status": timing.status,
                "duration_ms": round(timing.duration_ms, 3),
            }
            for timing in ctx.timings[-DETAIL_LIMIT:]
        ]
        terminal_action = next(
            (
                item
                for item in reversed(decisions)
                if item["action"] in {"block", "rate_limit"}
            ),
            None,
        )
        stage = (
            next(
                (
                    item["stage"]
                    for item in reversed(stages)
                    if item["stage"] != "total"
                    and item["status"] in {"blocked", "error", "timeout"}
                ),
                "",
            )
            if (ctx.response_status or 0) >= 400
            else ""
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
            "response_status": ""
            if ctx.response_status is None
            else str(ctx.response_status),
            "policy_profile": ctx.policy.profile_id,
            "policy_version": str(ctx.policy.version),
            "terminal_stage": stage,
            "detector": terminal_action["module"] if terminal_action else "",
            "reason": terminal_action["reason"] if terminal_action else "",
            "rule_id": terminal_action["rule_id"] if terminal_action else "",
            "decisions": json.dumps(decisions, separators=(",", ":")),
            "stages": json.dumps(stages, separators=(",", ":")),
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
