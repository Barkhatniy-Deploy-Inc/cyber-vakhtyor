"""Protected admin endpoints for live policy management (stage 7).

All routes require the ``X-Admin-Token`` header compared against
``settings.admin_api_token`` with ``hmac.compare_digest``. When no token is
configured the whole API is disabled (403), so the safe default is "closed".
The browser ingress forwards a limited set of admin routes. Every call
requires token verification regardless of ingress.
"""

from __future__ import annotations

import hmac
import json
import logging
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi import Path as PathParam

from ..config import GatewaySettings
from ..modules.guardrails.store import (
    GROUP_ID_RE,
    PolicyConfigError,
    PolicyStore,
)
from ..schemas.policy import PolicyProfile

logger = logging.getLogger("gateway.admin")

router = APIRouter(prefix="/v1/admin", tags=["admin"])
ADMIN_TOKEN_HEADER = "x-admin-token"
AUDIT_LIMIT_DEFAULT = 50
AUDIT_LIMIT_MAX = 500
AUDIT_ID_PATTERN = r"^[0-9]{1,20}-[0-9]{1,20}$"
AUDIT_DETAIL_FIELDS = frozenset({"decisions", "stages"})
AUDIT_SUMMARY_FIELDS = frozenset(
    {
        "request_id",
        "timestamp",
        "user_id",
        "user_group",
        "action",
        "modules_triggered",
        "overhead_ms",
        "cache_hit",
        "prompt_sha256",
        "response_status",
        "policy_profile",
        "policy_version",
        "terminal_stage",
        "detector",
        "reason",
        "rule_id",
    }
)
SEMANTIC_CACHE_PREFIXES = ("scache:*", "cache:semantic:*")


def _services(request: Request) -> Any:
    services = getattr(request.app.state, "services", None)
    if services is None:
        raise HTTPException(status_code=503, detail="Gateway not initialised")
    return services


async def require_admin_token(request: Request) -> None:
    """Fail-closed admin authentication shared by every admin endpoint."""

    settings: GatewaySettings = request.app.state.settings
    configured = settings.admin_api_token
    supplied = request.headers.get(ADMIN_TOKEN_HEADER, "")
    if not configured:
        raise HTTPException(status_code=403, detail="Admin API disabled")
    if not supplied:
        raise HTTPException(status_code=401, detail="Missing admin token")
    if not hmac.compare_digest(supplied.encode("utf-8"), configured.encode("utf-8")):
        raise HTTPException(status_code=403, detail="Invalid admin token")


def _store(request: Request) -> PolicyStore:
    store: PolicyStore | None = getattr(_services(request), "policy_store", None)
    if store is None:
        raise HTTPException(status_code=503, detail="Policy store unavailable")
    return store


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


@router.get("/policies", dependencies=[Depends(require_admin_token)])
async def list_policies(request: Request) -> dict[str, Any]:
    store = _store(request)
    return {
        "count": len(store.group_ids),
        "groups": {
            group: profile.model_dump(mode="json")
            for group, profile in store.all_profiles().items()
        },
    }


@router.put("/policies/{group_id}", dependencies=[Depends(require_admin_token)])
async def put_policy(
    request: Request, group_id: Annotated[str, PathParam(min_length=1)]
) -> dict[str, Any]:
    """Create or hot-update one group policy without a restart."""

    if not GROUP_ID_RE.match(group_id):
        raise HTTPException(status_code=422, detail="Invalid group id")
    store = _store(request)
    body = await _json_body(request)
    current = store.get_profile(group_id)
    base = (current or PolicyProfile(profile_id=group_id)).model_dump(mode="json")
    merged = _deep_merge(base, body)
    merged["profile_id"] = group_id
    merged.pop("version", None)  # version is owned by the store
    try:
        profile = PolicyProfile.model_validate(merged)
    except Exception:  # noqa: BLE001 - map schema errors to 422
        raise HTTPException(status_code=422, detail="Invalid policy profile") from None
    try:
        updated = await store.update_profile(profile)
    except PolicyConfigError:
        raise HTTPException(
            status_code=503, detail="Policy store unavailable"
        ) from None
    _invalidate_topic_matrices(request, group_id)
    logger.info(
        json.dumps(
            {
                "event": "policy_updated",
                "group": GROUP_ID_RE.fullmatch(group_id).group(0),
                "version": updated.version,
            },
            separators=(",", ":"),
        )
    )
    return {"group_id": group_id, "profile": updated.model_dump(mode="json")}


@router.get("/audit", dependencies=[Depends(require_admin_token)])
async def read_audit(
    request: Request,
    response: Response,
    limit: Annotated[int, Query(ge=1, le=AUDIT_LIMIT_MAX)] = AUDIT_LIMIT_DEFAULT,
) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    services = _services(request)
    redis_pool = services.redis_pool
    if redis_pool is None:
        return {"events": [], "redis_available": False}
    try:
        entries = await redis_pool.client.xrevrange(
            services.settings.audit_stream, "+", "-", count=limit
        )
    except Exception:  # noqa: BLE001 - never leak raw errors to callers
        raise HTTPException(
            status_code=503, detail="Audit backend unavailable"
        ) from None
    return {
        "events": [_audit_event(entry) for entry in entries or []],
        "redis_available": True,
    }


@router.get("/audit/{event_id}", dependencies=[Depends(require_admin_token)])
async def read_audit_detail(
    request: Request,
    response: Response,
    event_id: Annotated[str, PathParam(pattern=AUDIT_ID_PATTERN)],
) -> dict[str, Any]:
    """Read a single metadata-only event from the existing Redis journal."""
    services = _services(request)
    if services.redis_pool is None:
        raise HTTPException(status_code=503, detail="Audit backend unavailable")
    try:
        entries = await services.redis_pool.client.xrange(
            services.settings.audit_stream, event_id, event_id, count=1
        )
    except Exception:  # noqa: BLE001 - never leak raw errors to callers
        raise HTTPException(
            status_code=503, detail="Audit backend unavailable"
        ) from None
    if not entries:
        raise HTTPException(status_code=404, detail="Audit event not found")
    response.headers["Cache-Control"] = "no-store"
    logger.info(
        json.dumps(
            {"event": "audit_detail_read", "event_id": event_id}, separators=(",", ":")
        )
    )
    return {"event": _audit_event(entries[0], detail=True)}


@router.delete("/cache", dependencies=[Depends(require_admin_token)])
async def flush_caches(request: Request) -> dict[str, Any]:
    """Clear semantic cache entries and topic rails matrices before a demo."""

    services = _services(request)
    redis_pool = services.redis_pool
    deleted = 0
    redis_available = True
    if redis_pool is not None:
        try:
            semantic_cache = getattr(services, "semantic_cache", None)
            if semantic_cache is not None:
                try:
                    deleted = int(await semantic_cache.clear())
                except Exception:  # noqa: BLE001 - continue with namespace scan fallback
                    redis_available = False
            keys: list[bytes | str] = []
            for prefix in SEMANTIC_CACHE_PREFIXES:
                async for key in redis_pool.client.scan_iter(match=prefix):
                    keys.append(key)
            if keys:
                deleted += int(await redis_pool.client.delete(*keys) or 0)
        except Exception:  # noqa: BLE001 - report, do not crash the endpoint
            redis_available = False
    matrices = 0
    topic_rails = getattr(services, "topic_rails", None)
    invalidate = getattr(topic_rails, "invalidate", None)
    if callable(invalidate):
        matrices = int(invalidate())
    return {
        "deleted_cache_keys": deleted,
        "invalidated_topic_matrices": matrices,
        "redis_available": redis_available,
    }


async def _json_body(request: Request) -> dict[str, Any]:
    raw = await request.body()
    if not raw:
        raise HTTPException(status_code=400, detail="Body required")
    try:
        payload = json.loads(raw)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid JSON body") from None
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="Body must be an object")
    return payload


def _invalidate_topic_matrices(request: Request, group_id: str) -> None:
    services = _services(request)
    topic_rails = getattr(services, "topic_rails", None)
    invalidate = getattr(topic_rails, "invalidate", None)
    if callable(invalidate):
        invalidate(group_id)


def _audit_event(entry: Any, *, detail: bool = False) -> dict[str, Any]:
    """Project a Redis Stream entry into a structured, PII-free event."""

    try:
        entry_id, fields = entry
    except (TypeError, ValueError):
        return {"id": "unavailable"}
    event: dict[str, Any] = {
        "id": entry_id.decode() if isinstance(entry_id, bytes) else str(entry_id)
    }
    if isinstance(fields, dict):
        for key, value in fields.items():
            name = key.decode() if isinstance(key, bytes) else str(key)
            if name not in AUDIT_SUMMARY_FIELDS and (
                not detail or name not in AUDIT_DETAIL_FIELDS
            ):
                continue
            text = value.decode() if isinstance(value, bytes) else str(value)
            if name == "modules_triggered" or name in AUDIT_DETAIL_FIELDS:
                try:
                    event[name] = json.loads(text)
                    continue
                except ValueError:
                    continue
            event[name] = text
    return event
