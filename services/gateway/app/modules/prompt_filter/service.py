"""Cascade Prompt Filter implementation."""

from __future__ import annotations

import asyncio
from typing import Any

from ...schemas.chat import content_to_text
from ...schemas.context import GatewayContext, SecurityDecision
from .normalizer import normalize_and_extract
from .rules import evaluate_tier1


class PromptFilterService:
    def __init__(self, ml_client: Any | None = None, *, timeout: float = 0.15) -> None:
        self.ml_client = ml_client
        self.timeout = timeout

    async def check(self, ctx: GatewayContext) -> SecurityDecision:
        policy = ctx.policy.prompt_filter
        if not getattr(policy, "enabled", True):
            return SecurityDecision(
                module="prompt_filter", action="allow", reason="disabled"
            )
        texts = [
            content_to_text(message.content)
            for message in ctx.request.messages
            if message.role == "user"
            or (
                message.role == "tool" and getattr(policy, "check_tool_messages", False)
            )
        ]
        threshold = float(
            getattr(policy, "tier1_threshold", getattr(policy, "block_threshold", 0.85))
        )
        payloads = [normalize_and_extract(text) for text in texts if text]
        tier = [evaluate_tier1(payload) for payload in payloads]
        best = max(tier, key=lambda item: item.score, default=None)
        if best and best.score >= threshold:
            action = "audit" if getattr(policy, "mode", "block") == "audit" else "block"
            return SecurityDecision(
                module="prompt_filter",
                action=action,
                reason="tier1_attack",
                rule_id=best.matched_rules[0] if best.matched_rules else None,
                score=best.score,
                http_status=403 if action == "block" else None,
                metadata={"matched_rules": best.matched_rules},
            )
        if self.ml_client is None or not texts:
            return SecurityDecision(
                module="prompt_filter",
                action="allow",
                reason="tier1_clean",
                score=best.score if best else 0.0,
            )
        try:
            results = await asyncio.wait_for(
                asyncio.gather(
                    *(
                        self.ml_client.detect_prompt_injection(
                            normalize_and_extract(text).text
                        )
                        for text in texts
                    )
                ),
                self.timeout,
            )
            if any(result is True for result in results):
                action = (
                    "audit" if getattr(policy, "mode", "block") == "audit" else "block"
                )
                return SecurityDecision(
                    module="prompt_filter",
                    action=action,
                    reason="ml_attack",
                    score=float(getattr(policy, "ml_threshold", 0.75)),
                    http_status=403 if action == "block" else None,
                )
            if any(result is None for result in results):
                if getattr(policy, "fail_closed", False):
                    return SecurityDecision(
                        module="prompt_filter",
                        action="block",
                        reason="ml_unavailable_fail_closed",
                        http_status=503,
                    )
                fallback_threshold = float(getattr(policy, "degraded_threshold", 0.60))
                if best and best.score >= fallback_threshold:
                    action = (
                        "audit"
                        if getattr(policy, "mode", "block") == "audit"
                        else "block"
                    )
                    return SecurityDecision(
                        module="prompt_filter",
                        action=action,
                        reason="tier1_degraded_fallback",
                        score=best.score,
                        http_status=403 if action == "block" else None,
                        metadata={"matched_rules": best.matched_rules},
                    )
        except (TimeoutError, OSError):
            if getattr(policy, "fail_closed", False):
                return SecurityDecision(
                    module="prompt_filter",
                    action="block",
                    reason="ml_unavailable_fail_closed",
                    http_status=503,
                )
        return SecurityDecision(module="prompt_filter", action="allow", reason="clean")
