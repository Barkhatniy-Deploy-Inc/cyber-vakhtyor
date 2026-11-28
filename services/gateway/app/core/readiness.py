"""Readiness classification that never mistakes mock for protection.

The gateway has three distinct states:

* liveness: the process answers ``/health``;
* dependency readiness: Redis and the ML service answer ``/ready``;
* protection readiness: every active security component runs in an enforced,
  non-mock mode.

This module only classifies already-collected facts. It performs no I/O so it
can be unit-tested independently from FastAPI and HTTP clients.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

PROTECTION_MODES = frozenset({"enforced", "heuristic", "mock", "unknown"})

#: Provider/component mode aliases that mean "a real implementation is active".
_ENFORCED_ALIASES = frozenset({"enforced", "real", "model", "onnx", "production"})

_COMPONENT_NAMES = ("embeddings", "prompt_injection")


def normalize_mode(value: Any, *, mock: bool | None = None) -> str:
    """Map a provider/body mode to one of :data:`PROTECTION_MODES`.

    ``mock`` is only used as a fallback when the source does not provide an
    explicit mode. Anything unrecognised stays ``unknown`` instead of being
    optimistically treated as enforced.
    """

    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in _ENFORCED_ALIASES:
            return "enforced"
        if normalized in PROTECTION_MODES:
            return normalized
    if mock is True:
        return "mock"
    return "unknown"


@dataclass(frozen=True)
class ComponentReadiness:
    """One active protection component and the mode it currently runs in."""

    name: str
    ok: bool
    mode: str = "unknown"
    mock: bool | None = None
    detail: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "mode": self.mode,
            "mock": self.mock,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class MLReadiness:
    """Parsed ``/ready`` response of the ML inference service."""

    ok: bool
    status: str = "unavailable"
    mock: bool | None = None
    protection_mode: str = "unknown"
    protection_ready: bool = False
    components: Mapping[str, ComponentReadiness] = field(default_factory=dict)
    detail: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "mock": self.mock,
            "protection_mode": self.protection_mode,
            "protection_ready": self.protection_ready,
            "components": {
                name: component.as_dict() for name, component in self.components.items()
            },
            "detail": self.detail,
        }


@dataclass(frozen=True)
class ProtectionStatus:
    """Overall protection state derived from all active components."""

    mode: str
    ready: bool
    components: Mapping[str, ComponentReadiness] = field(default_factory=dict)
    detail: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "ready": self.ready,
            "components": {
                name: component.as_dict() for name, component in self.components.items()
            },
            "detail": self.detail,
        }


def _parse_components(raw: Any) -> dict[str, ComponentReadiness]:
    if not isinstance(raw, dict):
        return {}
    parsed: dict[str, ComponentReadiness] = {}
    for name, value in raw.items():
        if not isinstance(name, str) or not isinstance(value, dict):
            continue
        mock = value.get("mock")
        if not isinstance(mock, bool):
            mock = None
        ok = value.get("ok")
        if not isinstance(ok, bool):
            ok = True
        detail = value.get("detail")
        parsed[name] = ComponentReadiness(
            name=name,
            ok=ok,
            mode=normalize_mode(value.get("mode"), mock=mock),
            mock=mock,
            detail=detail if isinstance(detail, str) else None,
        )
    return parsed


def _mode_from_components(components: Mapping[str, ComponentReadiness]) -> str:
    if not components:
        return "unknown"
    modes = {component.mode for component in components.values()}
    if any(not component.ok for component in components.values()):
        return "unknown"
    if "unknown" in modes:
        return "unknown"
    if "mock" in modes:
        return "mock"
    if "heuristic" in modes:
        return "heuristic"
    if modes == {"enforced"}:
        return "enforced"
    return "unknown"


def _weakest_mode(*modes: str) -> str:
    """Return the least-assuring mode; unknown wins, then mock, heuristic."""

    if "unknown" in modes:
        return "unknown"
    if "mock" in modes:
        return "mock"
    if "heuristic" in modes:
        return "heuristic"
    if all(mode == "enforced" for mode in modes):
        return "enforced"
    return "unknown"


def _ensure_components(
    components: Mapping[str, ComponentReadiness],
    mode: str,
    mock: bool | None,
    *,
    derived: bool,
) -> dict[str, ComponentReadiness]:
    """Fill missing ML component entries without assuming they are enforced.

    Older ML responses only expose ``mock``/``status``. In that case the
    aggregate mode is mirrored onto the known components. If a response *does*
    list components but omits one, the missing component is marked unknown:
    absence of evidence is not evidence of enforced protection.
    """

    resolved = dict(components)
    for name in _COMPONENT_NAMES:
        if name in resolved:
            continue
        resolved[name] = ComponentReadiness(
            name=name,
            ok=derived and mode != "unknown",
            mode=mode if derived else "unknown",
            mock=(True if mode == "mock" else mock) if derived else None,
            detail=(
                "derived from aggregate ML readiness"
                if derived
                else "missing from ML readiness"
            ),
        )
    return resolved


def parse_ml_readiness(status_code: int, body: Any) -> MLReadiness:
    """Parse an ML ``/ready`` response, failing closed on malformed input."""

    if status_code != 200:
        return MLReadiness(
            ok=False,
            detail=f"ml_inference_http_{status_code}",
        )
    if not isinstance(body, dict):
        return MLReadiness(ok=False, detail="ml_inference_invalid_response")

    status = body.get("status")
    if status not in {"ready", "degraded"}:
        return MLReadiness(ok=False, detail="ml_inference_not_ready")

    mock = body.get("mock")
    if not isinstance(mock, bool):
        mock = None
    components_present = "components" in body
    raw_components = _parse_components(body.get("components"))
    explicit_ready = body.get("protection_ready")
    if not isinstance(explicit_ready, bool):
        explicit_ready = None

    explicit_mode = normalize_mode(body.get("protection_mode"))
    initial_mode = explicit_mode
    if initial_mode == "unknown" and mock is True:
        initial_mode = "mock"
    if initial_mode == "unknown" and explicit_ready is True:
        initial_mode = "enforced"

    components = _ensure_components(
        raw_components,
        initial_mode,
        mock,
        derived=not components_present,
    )
    component_mode = _mode_from_components(components) if components_present else None
    if explicit_mode == "unknown":
        mode = component_mode if component_mode is not None else initial_mode
    elif component_mode is not None:
        # An explicitly advertised mode cannot be stronger than its own
        # component report (for example, "enforced" with a mock embedding).
        mode = _weakest_mode(explicit_mode, component_mode)
    else:
        mode = explicit_mode

    ready = explicit_ready if explicit_ready is not None else mode == "enforced"
    if mode != "enforced":
        ready = False

    detail = body.get("detail")
    return MLReadiness(
        ok=True,
        status=str(status),
        mock=mock,
        protection_mode=mode,
        protection_ready=ready,
        components=components,
        detail=detail if isinstance(detail, str) else None,
    )


def assess_protection(
    components: Mapping[str, ComponentReadiness],
    *,
    dependencies_ready: bool = True,
) -> ProtectionStatus:
    """Combine component modes into one fail-closed protection state."""

    if not dependencies_ready:
        return ProtectionStatus(
            mode="unknown",
            ready=False,
            components=components,
            detail="dependencies unavailable; protection state is unknown",
        )

    mode = _mode_from_components(components)
    if mode == "enforced":
        detail = "all active protection components run in enforced mode"
    elif mode == "mock":
        detail = (
            "mock protection components are active; this is not enforced protection"
        )
    elif mode == "heuristic":
        detail = "heuristic protection components are active; this is not enforced protection"
    else:
        detail = "protection mode could not be verified"
    return ProtectionStatus(
        mode=mode,
        ready=mode == "enforced",
        components=components,
        detail=detail,
    )


__all__ = [
    "PROTECTION_MODES",
    "ComponentReadiness",
    "MLReadiness",
    "ProtectionStatus",
    "assess_protection",
    "normalize_mode",
    "parse_ml_readiness",
]
