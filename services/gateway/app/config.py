"""Environment-backed gateway configuration.

The project deliberately keeps ``pydantic-settings`` out of the runtime
dependency set: :class:`GatewaySettings` is a small Pydantic model with an
explicit ``from_env`` factory. This keeps lock files unchanged while still
providing typed, validated configuration.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Any, Literal

from pydantic import BaseModel, Field

_ENV_TO_FIELD: dict[str, str] = {
    "GATEWAY_PORT": "gateway_port",
    "REDIS_URL": "redis_url",
    "ML_INFERENCE_URL": "ml_inference_url",
    "INTERNAL_TIMEOUT_SECONDS": "internal_timeout_seconds",
    "LLM_UPSTREAM_MODE": "llm_upstream_mode",
    "LLM_UPSTREAM_URL": "llm_upstream_url",
    "LLM_UPSTREAM_API_KEY": "llm_upstream_api_key",
    "LLM_UPSTREAM_TIMEOUT_SECONDS": "llm_upstream_timeout_seconds",
    "SECURITY_STAGE_TIMEOUT_MS": "security_stage_timeout_ms",
    "MAX_REQUEST_BODY_BYTES": "max_request_body_bytes",
    "ENABLE_MOCK_TRIGGERS": "enable_mock_triggers",
    "AUDIT_STREAM": "audit_stream",
    "AUDIT_MAXLEN": "audit_maxlen",
    "ALLOW_HEADER_GROUP_OVERRIDE": "allow_header_group_override",
    "ADMIN_API_TOKEN": "admin_api_token",
    "POLICIES_FILE": "policies_file",
    "GUARDRAILS_UPDATE_CHANNEL": "guardrails_update_channel",
    "POLICY_CACHE_TTL_SECONDS": "policy_cache_ttl_seconds",
    "AUTH_MODE": "auth_mode",
    "AUTH_API_KEYS": "auth_api_keys",
}


class GatewaySettings(BaseModel):
    """Validated gateway settings with safe defaults for local development."""

    gateway_port: int = Field(default=8000, ge=1, le=65535)
    redis_url: str = "redis://redis:6379/0"
    ml_inference_url: str = "http://ml-inference:8001"
    internal_timeout_seconds: float = Field(default=2.0, gt=0)
    llm_upstream_mode: Literal["mock", "openai_compatible"] = "mock"
    llm_upstream_url: str = "https://api.openai.com/v1/chat/completions"
    llm_upstream_api_key: str = ""
    llm_upstream_timeout_seconds: float = Field(default=30.0, gt=0)
    security_stage_timeout_ms: float = Field(default=150.0, gt=0)
    max_request_body_bytes: int = Field(default=131_072, gt=0)
    enable_mock_triggers: bool = True
    audit_stream: str = "audit:events"
    audit_maxlen: int = Field(default=10_000, ge=1)
    allow_header_group_override: bool = False
    admin_api_token: str = ""
    policies_file: str = ""
    guardrails_update_channel: str = "policies:updates"
    policy_cache_ttl_seconds: float = Field(default=10.0, gt=0)
    # Inbound authentication. ``off`` keeps the local demo open; ``api_key``
    # requires a valid ``X-API-Key`` and fails closed on any resolution error.
    auth_mode: Literal["off", "api_key"] = "off"
    auth_api_keys: str = ""

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> GatewaySettings:
        """Build settings from environment variables.

        Pydantic performs type conversion and validation, so an invalid value
        fails fast instead of silently weakening a security limit.
        """
        source = os.environ if env is None else env
        values: dict[str, Any] = {}
        for env_name, field_name in _ENV_TO_FIELD.items():
            if env_name in source:
                values[field_name] = source[env_name]
        return cls(**values)


settings = GatewaySettings.from_env()
