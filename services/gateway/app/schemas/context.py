"""Request-scoped gateway context shared by all pipeline stages."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from .chat import ChatCompletionRequest
from .policy import PolicyProfile, default_policy

StageStatus = Literal["ok", "blocked", "skipped", "error", "timeout"]
DecisionAction = Literal["allow", "block", "mask", "rate_limit", "audit"]


class StageTiming(BaseModel):
    stage: str
    duration_ms: float
    status: StageStatus = "ok"


class SecurityDecision(BaseModel):
    module: str
    action: DecisionAction
    reason: str
    rule_id: str | None = None
    score: float | None = None
    http_status: int | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class GatewayContext(BaseModel):
    """Mutable state for one request as it moves through the pipeline."""

    request_id: str
    headers: dict[str, str] = Field(default_factory=dict)
    user_id: str = "anonymous"
    user_group: str = "default"
    policy: PolicyProfile = Field(default_factory=default_policy)
    request: ChatCompletionRequest
    extracted_text: str = ""
    prompt_embedding: list[float] | None = None
    decisions: list[SecurityDecision] = Field(default_factory=list)
    timings: list[StageTiming] = Field(default_factory=list)
    cache_hit: bool = False
    cache_similarity: float | None = None
    upstream_latency_ms: float = 0.0
    overhead_ms: float = 0.0
    response_status: int | None = None
    upstream_response: dict[str, Any] | None = None
    final_response: dict[str, Any] | None = None

    def add_decision(self, decision: SecurityDecision) -> None:
        self.decisions.append(decision)

    def add_timing(self, timing: StageTiming) -> None:
        self.timings.append(timing)

    @property
    def security_action(self) -> str:
        """Collapse module decisions into one response header value."""

        actions = {decision.action for decision in self.decisions}
        if "block" in actions:
            return "blocked"
        if "rate_limit" in actions:
            return "rate_limited"
        if "mask" in actions:
            return "masked"
        return "allow"

    @property
    def cache_status(self) -> str:
        if self.cache_hit:
            return "HIT"
        if not self.policy.semantic_cache.enabled:
            return "BYPASS"
        return "MISS"
