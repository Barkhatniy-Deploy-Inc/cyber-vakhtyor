from __future__ import annotations

import asyncio
from typing import Any

from ...schemas.context import GatewayContext, SecurityDecision
from .extractor import check_local_rules, extract_urls
from .providers import MockThreatIntelProvider, ThreatVerdict


class URLVerifierService:
    def __init__(self, provider: Any | None = None, *, timeout_ms: int = 200) -> None:
        self.provider = provider or MockThreatIntelProvider()
        self.timeout_ms = timeout_ms

    async def verify_and_sanitize(
        self, text: str, ctx: GatewayContext
    ) -> tuple[str, list[SecurityDecision]]:
        policy = ctx.policy.url_verifier
        if not getattr(policy, "enabled", True):
            return text, []
        urls = extract_urls(text)
        if not urls:
            return text, []
        verdicts: dict[str, ThreatVerdict] = {}
        unknown = []
        results = [(item, check_local_rules(item, policy)) for item in urls]
        for item, local in results:
            if local.verdict == "unknown":
                unknown.append(item.normalized)
            else:
                verdicts[item.normalized] = ThreatVerdict(local.verdict, local.reason)
        if unknown:
            try:
                verdicts.update(
                    await asyncio.wait_for(
                        self.provider.check_batch(unknown, self.timeout_ms),
                        self.timeout_ms / 1000,
                    )
                )
            except (TimeoutError, OSError):
                verdicts.update(
                    {
                        url: ThreatVerdict("timeout", "provider_timeout")
                        for url in unknown
                    }
                )
        action = getattr(policy, "action", "redact")
        replacements: list[tuple[int, int, str]] = []
        decisions: list[SecurityDecision] = []
        for item in urls:
            verdict = verdicts.get(item.normalized, ThreatVerdict("unknown"))
            if verdict.verdict == "malicious":
                decisions.append(
                    SecurityDecision(
                        module="url_verifier",
                        action="block"
                        if action == "block"
                        else "mask"
                        if action == "redact"
                        else "audit",
                        reason=verdict.reason,
                        metadata={"url_count": 1},
                    )
                )
                if action == "redact":
                    replacements.append(
                        (
                            item.start,
                            item.end,
                            f"[BLOCKED_MALICIOUS_URL: {verdict.reason}]",
                        )
                    )
                continue
            # Unknown, provider timeout, and mock reputation answers are not
            # proof of safety: surface them as audit decisions (BE-2 contract)
            # so a pass-through is never silently treated as a clean verdict.
            if verdict.verdict != "safe" or verdict.reason == "mock_safe":
                degraded = verdict.reason or verdict.verdict
                reason = (
                    "url_verdict_mock"
                    if verdict.reason == "mock_safe"
                    else f"url_verdict_{verdict.verdict}"
                )
                decisions.append(
                    SecurityDecision(
                        module="url_verifier",
                        action="audit",
                        reason=reason,
                        metadata={"url_count": 1, "degraded": degraded},
                    )
                )
        for start, end, replacement in reversed(replacements):
            text = text[:start] + replacement + text[end:]
        return text, decisions
