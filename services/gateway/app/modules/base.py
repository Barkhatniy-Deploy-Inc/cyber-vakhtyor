"""Async protocols and no-op implementations for pluggable security modules.

Stages 2-7 replace these implementations without changing the pipeline or
module signatures. Every method is intentionally side-effect free in the no-op
version so the foundation can be exercised safely.
"""

from __future__ import annotations

from typing import Any, Protocol

from ..schemas.context import GatewayContext, SecurityDecision
from ..schemas.policy import PolicyProfile, default_policy


class PolicyResolverProtocol(Protocol):
    async def resolve(
        self, headers: dict[str, str]
    ) -> tuple[str, str, PolicyProfile]: ...


class PromptFilterProtocol(Protocol):
    async def check(self, ctx: GatewayContext) -> SecurityDecision: ...


class SemanticRateLimiterProtocol(Protocol):
    async def check_and_record(self, ctx: GatewayContext) -> SecurityDecision: ...


class TopicRailsProtocol(Protocol):
    async def check(self, ctx: GatewayContext) -> SecurityDecision: ...


class SemanticCacheProtocol(Protocol):
    async def lookup(self, ctx: GatewayContext) -> dict[str, Any] | None: ...

    async def store(self, ctx: GatewayContext, response: dict[str, Any]) -> None: ...


class PIIMaskerProtocol(Protocol):
    async def mask_output(
        self, text: str, ctx: GatewayContext
    ) -> tuple[str, list[SecurityDecision]]: ...

    async def mask_input(
        self, text: str, ctx: GatewayContext
    ) -> tuple[str, list[SecurityDecision]]: ...


class URLVerifierProtocol(Protocol):
    async def verify_and_sanitize(
        self, text: str, ctx: GatewayContext
    ) -> tuple[str, list[SecurityDecision]]: ...


def _allow(module: str, reason: str = "noop") -> SecurityDecision:
    return SecurityDecision(module=module, action="allow", reason=reason)


class NoOpPolicyResolver:
    """Resolve a static default policy, optionally honouring identity headers."""

    async def resolve(self, headers: dict[str, str]) -> tuple[str, str, PolicyProfile]:
        user_id = headers.get("x-user-id") or "anonymous"
        user_group = headers.get("x-user-group") or "default"
        return user_id, user_group, default_policy()


class NoOpPromptFilter:
    async def check(self, ctx: GatewayContext) -> SecurityDecision:
        return _allow("prompt_filter")


class NoOpSemanticRateLimiter:
    async def check_and_record(self, ctx: GatewayContext) -> SecurityDecision:
        return _allow("rate_limit")


class NoOpTopicRails:
    async def check(self, ctx: GatewayContext) -> SecurityDecision:
        return _allow("topic_rails")


class NoOpSemanticCache:
    async def lookup(self, ctx: GatewayContext) -> dict[str, Any] | None:
        return None

    async def store(self, ctx: GatewayContext, response: dict[str, Any]) -> None:
        return None


class NoOpPIIMasker:
    async def mask_output(
        self, text: str, ctx: GatewayContext
    ) -> tuple[str, list[SecurityDecision]]:
        return text, []

    async def mask_input(
        self, text: str, ctx: GatewayContext
    ) -> tuple[str, list[SecurityDecision]]:
        return text, []


class NoOpURLVerifier:
    async def verify_and_sanitize(
        self, text: str, ctx: GatewayContext
    ) -> tuple[str, list[SecurityDecision]]:
        return text, []
