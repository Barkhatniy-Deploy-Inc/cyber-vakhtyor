"""Static policy profile used by every security stage.

The structure is intentionally stable so later stages can replace the static
resolver with dynamic guardrails without changing module signatures.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class PromptFilterPolicy(BaseModel):
    enabled: bool = True
    mode: Literal["block", "audit"] = "block"
    tier1_threshold: float = Field(default=0.85, ge=0.0, le=1.0)
    ml_threshold: float = Field(default=0.75, ge=0.0, le=1.0)
    fail_closed: bool = False
    check_tool_messages: bool = False
    block_threshold: float = Field(default=0.85, ge=0.0, le=1.0)
    max_prompt_chars: int = Field(default=32_000, gt=0)


class PIIMaskingPolicy(BaseModel):
    enabled: bool = True
    mask_input: bool = False
    mask_output: bool = True
    mask_token: str = "[REDACTED]"
    mode: Literal["placeholder", "partial", "block_on_secret"] = "placeholder"
    block_on_secret: bool = False
    entities: list[str] | None = None


class RateLimitPolicy(BaseModel):
    enabled: bool = True
    requests_per_minute: int = Field(default=60, gt=0)
    retry_after_seconds: int = Field(default=60, gt=0)
    probe_threshold: float = Field(default=0.78, ge=0.0, le=1.0)
    probe_max_hits: int = Field(default=3, gt=0)
    probe_window_sec: int = Field(default=300, gt=0)
    paraphrase_threshold: float = Field(default=0.85, ge=0.0, le=1.0)
    paraphrase_max_hits: int = Field(default=5, gt=0)
    paraphrase_window_sec: int = Field(default=120, gt=0)
    history_limit: int = Field(default=20, gt=0, le=100)


class SemanticCachePolicy(BaseModel):
    enabled: bool = True
    similarity_threshold: float = Field(default=0.95, ge=0.0, le=1.0)
    ttl_seconds: int = Field(default=3600, gt=0)


class URLVerifierPolicy(BaseModel):
    enabled: bool = True
    action: Literal["redact", "block", "audit"] = "redact"
    allowed_domains: list[str] = Field(default_factory=list)
    denied_domains: list[str] = Field(default_factory=list)
    allow_private_networks: bool = False
    timeout_ms: int = Field(default=500, gt=0)


class TopicRailsPolicy(BaseModel):
    enabled: bool = True
    blocked_topics: list[str] = Field(default_factory=list)


class PolicyProfile(BaseModel):
    """Effective policy for one request."""

    profile_id: str = "default"
    prompt_filter: PromptFilterPolicy = Field(default_factory=PromptFilterPolicy)
    pii_masking: PIIMaskingPolicy = Field(default_factory=PIIMaskingPolicy)
    rate_limit: RateLimitPolicy = Field(default_factory=RateLimitPolicy)
    semantic_cache: SemanticCachePolicy = Field(default_factory=SemanticCachePolicy)
    url_verifier: URLVerifierPolicy = Field(default_factory=URLVerifierPolicy)
    topic_rails: TopicRailsPolicy = Field(default_factory=TopicRailsPolicy)


def default_policy() -> PolicyProfile:
    """Return a fresh default policy instance."""

    return PolicyProfile()
