"""PII masking service implementing the gateway ``PIIMaskerProtocol``.

The service reads request policy from ``ctx.policy.pii_masking`` and masks both
input and output text.  Security decisions and logs contain only aggregate
entity counts; raw PII and secret values never leave this module.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from prometheus_client import REGISTRY, Counter

from ...schemas.context import SecurityDecision
from .detectors import SECRET_ENTITY_TYPES, DetectedSpan, detect_spans
from .masker import (
    BLOCK_ON_SECRET_MODE,
    MASK_MODES,
    PLACEHOLDER_MODE,
    MaskOutcome,
    mask_text,
)

logger = logging.getLogger("gateway.pii_masking")

_METRIC_NAME = "gateway_pii_masked_total"
_METRIC_HELP = "PII and secret values masked by entity type"
_MISSING = object()
_DEFAULT_COUNTER: Counter | None = None


@dataclass(frozen=True)
class _PolicyConfig:
    enabled: bool = True
    mask_input: bool = False
    mask_output: bool = True
    mode: str = PLACEHOLDER_MODE
    entities: object | None = None


def _build_counter(registry: Any | None) -> Counter:
    try:
        return Counter(
            _METRIC_NAME,
            _METRIC_HELP,
            ("entity_type",),
            registry=registry,
        )
    except ValueError:
        target = registry if registry is not None else REGISTRY
        existing = getattr(target, "_names_to_collectors", {}).get(_METRIC_NAME)
        if existing is None:
            raise
        return existing


def _counter_for(registry: Any | None) -> Counter:
    global _DEFAULT_COUNTER
    if registry is not None:
        return _build_counter(registry)
    if _DEFAULT_COUNTER is None:
        _DEFAULT_COUNTER = _build_counter(None)
    return _DEFAULT_COUNTER


def _read(policy: Any, name: str, default: Any = _MISSING) -> Any:
    if policy is None:
        return None if default is _MISSING else default
    if isinstance(policy, Mapping):
        value = policy.get(name, _MISSING)
    else:
        value = getattr(policy, name, _MISSING)
    if value is _MISSING:
        return None if default is _MISSING else default
    return value


def _policy_config(ctx: Any) -> _PolicyConfig:
    policy = _read(ctx, "policy")
    pii = _read(policy, "pii_masking")
    if pii is None:
        return _PolicyConfig()

    mode = str(_read(pii, "mode", PLACEHOLDER_MODE) or PLACEHOLDER_MODE).strip()
    mode = mode.lower().replace("-", "_")
    if mode not in MASK_MODES:
        mode = PLACEHOLDER_MODE
    if _read(pii, "block_on_secret", False) and mode == PLACEHOLDER_MODE:
        mode = BLOCK_ON_SECRET_MODE

    return _PolicyConfig(
        enabled=bool(_read(pii, "enabled", True)),
        mask_input=bool(_read(pii, "mask_input", False)),
        mask_output=bool(_read(pii, "mask_output", True)),
        mode=mode,
        entities=_read(pii, "entities", None),
    )


def _validate_direction(config: _PolicyConfig, direction: str) -> bool:
    if direction not in {"input", "output"}:
        raise ValueError(f"unsupported direction: {direction}")
    if not config.enabled:
        return False
    if direction == "input":
        return config.mask_input
    return config.mask_output


class PIIMaskerService:
    """High-speed deterministic PII/secret masker for gateway text fields.

    Implements the two coroutines required by ``PIIMaskerProtocol``:
    ``mask_output(text, ctx)`` and ``mask_input(text, ctx)``.
    """

    module_name = "pii_masking"

    def __init__(
        self,
        metrics: Any | None = None,
        *,
        registry: Any | None = None,
        counter: Any | None = None,
    ) -> None:
        if counter is None and metrics is not None:
            counter = getattr(metrics, "pii_masked_total", None)
        if counter is None:
            if registry is None and metrics is not None:
                registry = getattr(metrics, "registry", None)
            counter = _counter_for(registry)
        self._counter = counter

    # -- Protocol ---------------------------------------------------------
    async def mask_output(
        self, text: str, ctx: Any
    ) -> tuple[str, list[SecurityDecision]]:
        return self._process(text, ctx, direction="output")

    async def mask_input(
        self, text: str, ctx: Any
    ) -> tuple[str, list[SecurityDecision]]:
        return self._process(text, ctx, direction="input")

    # -- Synchronous helpers ---------------------------------------------
    def scan(self, text: str, ctx: Any | None = None) -> list[DetectedSpan]:
        """Detect spans without changing text (useful for tests/diagnostics)."""

        config = _policy_config(ctx) if ctx is not None else _PolicyConfig()
        return detect_spans(text, config.entities)

    def analyse(
        self,
        text: str,
        ctx: Any | None = None,
        *,
        direction: str = "output",
    ) -> MaskOutcome:
        """Return the masking outcome without producing a security decision."""

        config = _policy_config(ctx) if ctx is not None else _PolicyConfig()
        if not _validate_direction(config, direction):
            return MaskOutcome(text=text, mode=config.mode)
        spans = detect_spans(text, config.entities)
        return mask_text(text, spans, mode=config.mode)

    def _process(
        self,
        text: str,
        ctx: Any,
        *,
        direction: str,
    ) -> tuple[str, list[SecurityDecision]]:
        config = _policy_config(ctx)
        if not _validate_direction(config, direction):
            return text, []
        if not text:
            return text, []

        spans = detect_spans(text, config.entities)
        if not spans:
            return text, []

        outcome = mask_text(text, spans, mode=config.mode)
        self._record_metrics(outcome)
        self._log_safe(outcome, direction)

        entity_types = sorted({span.entity_type for span in outcome.spans})
        metadata = {
            "counts": outcome.counts,
            "mode": outcome.mode,
            "direction": direction,
            "entity_types": entity_types,
        }
        if outcome.blocked:
            decision = SecurityDecision(
                module=self.module_name,
                action="block",
                reason="secret_detected",
                rule_id="pii.secret_block",
                http_status=403,
                metadata=metadata,
            )
            return outcome.text, [decision]

        decision = SecurityDecision(
            module=self.module_name,
            action="mask",
            reason="pii_detected",
            rule_id="pii.mask",
            metadata=metadata,
        )
        return outcome.text, [decision]

    def _record_metrics(self, outcome: MaskOutcome) -> None:
        if self._counter is None:
            return
        for entity_type, count in outcome.counts.items():
            self._counter.labels(entity_type=entity_type).inc(count)

    @staticmethod
    def _log_safe(outcome: MaskOutcome, direction: str) -> None:
        # Counts and entity names are safe; text and values are never logged.
        logger.info(
            json.dumps(
                {
                    "event": "pii_masked",
                    "direction": direction,
                    "mode": outcome.mode,
                    "counts": outcome.counts,
                    "blocked": outcome.blocked,
                },
                separators=(",", ":"),
                sort_keys=True,
            )
        )


__all__ = [
    "SECRET_ENTITY_TYPES",
    "PIIMaskerService",
    "SecurityDecision",
]
