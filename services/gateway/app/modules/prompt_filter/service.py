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
        detector = (
            getattr(self.ml_client, "detect_prompt_injection_verdict", None)
            or self.ml_client.detect_prompt_injection
        )

        async def detect_messages() -> list[Any]:
            return [await detector(normalize_and_extract(text).text) for text in texts]

        try:
            results = await asyncio.wait_for(detect_messages(), self.timeout)
            verdicts = [self._as_verdict(result) for result in results]
            ml_threshold = float(getattr(policy, "ml_threshold", 0.75))
            evaluated = [
                (
                    self._evaluate_verdict(detected, score, ml_threshold),
                    mock,
                    score,
                )
                for detected, mock, score in verdicts
            ]
            if any(detected is True for detected, _, _ in evaluated):
                action = (
                    "audit" if getattr(policy, "mode", "block") == "audit" else "block"
                )
                return SecurityDecision(
                    module="prompt_filter",
                    action=action,
                    reason="ml_attack",
                    score=max(
                        (
                            score
                            for detected, _, score in evaluated
                            if detected is True and score is not None
                        ),
                        default=None,
                    ),
                    http_status=403 if action == "block" else None,
                )
            if any(detected is None for detected, _, _ in evaluated):
                # Unknown is not a safe verdict (BE-2): fail closed when the
                # policy demands it, otherwise keep the tier1 signal and mark
                # the decision as degraded instead of a plain allow.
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
                        metadata={
                            "matched_rules": best.matched_rules,
                            "degraded": "ml_unknown",
                        },
                    )
                return SecurityDecision(
                    module="prompt_filter",
                    action="audit",
                    reason="ml_unknown_degraded",
                    score=best.score if best else 0.0,
                    metadata={"degraded": "ml_unknown"},
                )
            if any(mock for _, mock, _ in evaluated):
                # A mock/heuristic classifier is not real protection: its
                # "clean" answer must not look like a verified allow.
                return SecurityDecision(
                    module="prompt_filter",
                    action="audit",
                    reason="ml_mock_degraded",
                    score=best.score if best else 0.0,
                    metadata={"degraded": "ml_mock"},
                )
        except (TimeoutError, OSError):
            if getattr(policy, "fail_closed", False):
                return SecurityDecision(
                    module="prompt_filter",
                    action="block",
                    reason="ml_unavailable_fail_closed",
                    http_status=503,
                )
            return SecurityDecision(
                module="prompt_filter",
                action="audit",
                reason="ml_error_degraded",
                score=best.score if best else 0.0,
                metadata={"degraded": "ml_unavailable"},
            )
        return SecurityDecision(module="prompt_filter", action="allow", reason="clean")

    @staticmethod
    def _as_verdict(result: Any) -> tuple[bool | None, bool, float | None]:
        """Normalise old and new detector response shapes."""

        if isinstance(result, tuple):
            if len(result) == 3:
                detected, mock, score = result
                return (
                    (detected if isinstance(detected, bool) else None),
                    bool(mock),
                    score,
                )
            if len(result) != 2:
                return None, False, None
            detected, mock = result
            return (detected if isinstance(detected, bool) else None), bool(mock), None
        return (result if isinstance(result, bool) else None), False, None

    @staticmethod
    def _evaluate_verdict(
        detected: bool | None, score: float | None, threshold: float
    ) -> bool | None:
        if detected is None:
            return None
        if score is None:
            return detected
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            return None
        if not 0.0 <= score <= 1.0:
            return None
        return float(score) >= threshold
