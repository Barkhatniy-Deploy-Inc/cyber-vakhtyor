"""Dynamic guardrails policy store.

Responsibilities (stage 7):

* Load declarative group profiles from ``config/default_policies.yaml``.
* Seed them into Redis with ``SETNX`` (an admin customisation stored in Redis
  is never overwritten at boot).
* Keep an in-memory ``group_id -> PolicyProfile`` cache so the hot request
  path performs zero Redis round-trips.
* Subscribe to the Redis Pub/Sub channel ``policies:updates`` in a background
  asyncio task for hot reloads, with a TTL safety net in case a message is
  lost.
* Resolve ``X-API-Key`` identities from ``apikey:{sha256(key)}`` mappings,
  cached in memory with a short TTL.

Every Redis failure is contained: the store degrades to the YAML defaults
(and finally to the strict guest profile) instead of breaking requests.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import time
from pathlib import Path
from typing import Any

import yaml

from ...config import GatewaySettings
from ...core.redis_client import RedisPool
from ...schemas.policy import PolicyProfile, strict_guest_policy

logger = logging.getLogger("gateway.guardrails")

GROUP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
DEFAULT_POLICY_FILENAME = "default_policies.yaml"
FALLBACK_GROUP = "guest"
APIKEY_CACHE_TTL_SECONDS = 30.0
_RECONNECT_DELAY_SECONDS = 5.0


class PolicyConfigError(RuntimeError):
    """Raised when the declarative policy file is missing or invalid."""


def default_policies_path() -> Path:
    """Package-relative path of the shipped ``default_policies.yaml``."""

    return Path(__file__).resolve().parents[3] / "config" / DEFAULT_POLICY_FILENAME


def load_policy_file(path: str | Path) -> dict[str, PolicyProfile]:
    """Parse and validate the declarative YAML into group profiles."""

    try:
        raw = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyConfigError(f"policy file unreadable: {path}") from exc
    try:
        document = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise PolicyConfigError(f"policy file is not valid YAML: {path}") from exc
    groups = document.get("groups") if isinstance(document, dict) else None
    if not isinstance(groups, dict) or not groups:
        raise PolicyConfigError(f"policy file has no groups: {path}")
    profiles: dict[str, PolicyProfile] = {}
    for group_id, body in groups.items():
        group = str(group_id).strip().lower()
        if not GROUP_ID_RE.match(group):
            raise PolicyConfigError(f"invalid group id: {group_id!r}")
        if not isinstance(body, dict):
            raise PolicyConfigError(f"group {group} must be a mapping")
        try:
            profile = PolicyProfile.model_validate({**body, "profile_id": group})
        except Exception as exc:
            raise PolicyConfigError(
                f"group {group} is not a valid policy profile"
            ) from exc
        profiles[group] = profile
    if FALLBACK_GROUP not in profiles:
        raise PolicyConfigError(f"policy file must define the {FALLBACK_GROUP} group")
    return profiles


def apikey_redis_key(api_key: str) -> str:
    return f"apikey:{hashlib.sha256(api_key.encode('utf-8')).hexdigest()}"


def policy_redis_key(group_id: str) -> str:
    return f"policies:group:{group_id}"


def _decode(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


class PolicyStore:
    """Hot-updatable policy cache in front of Redis."""

    def __init__(
        self,
        redis_pool: RedisPool | None,
        *,
        settings: GatewaySettings | None = None,
        profiles: dict[str, PolicyProfile] | None = None,
        apikey_cache_ttl: float = APIKEY_CACHE_TTL_SECONDS,
    ) -> None:
        self.settings = settings or GatewaySettings()
        self.redis_pool = redis_pool
        self.channel = self.settings.guardrails_update_channel
        self.cache_ttl = self.settings.policy_cache_ttl_seconds
        self.apikey_cache_ttl = apikey_cache_ttl
        path = self.settings.policies_file or default_policies_path()
        self._defaults = profiles if profiles is not None else load_policy_file(path)
        stamp = time.monotonic()
        self._cache: dict[str, tuple[PolicyProfile, float]] = {
            group: (profile, stamp) for group, profile in self._defaults.items()
        }
        self._apikeys: dict[str, tuple[tuple[str, str] | None, float]] = {}
        self._listener: asyncio.Task[None] | None = None
        self._pubsub: Any | None = None
        self._stopping = False

    # ------------------------------------------------------------------ reads

    @property
    def group_ids(self) -> set[str]:
        return set(self._cache)

    def get_profile(self, group_id: str) -> PolicyProfile | None:
        """Pure in-memory lookup; never touches Redis on the hot path."""

        entry = self._cache.get(group_id)
        if entry is None:
            return None
        return entry[0]

    def guest_policy(self) -> PolicyProfile:
        return self.get_profile(FALLBACK_GROUP) or strict_guest_policy()

    def all_profiles(self) -> dict[str, PolicyProfile]:
        return {
            group: profile for group, (profile, _stamp) in sorted(self._cache.items())
        }

    def is_stale(self, group_id: str) -> bool:
        entry = self._cache.get(group_id)
        if entry is None:
            return True
        return time.monotonic() - entry[1] >= self.cache_ttl

    # ------------------------------------------------------------- lifecycle

    async def startup(self) -> None:
        """Seed Redis, re-hydrate from Redis, and launch the Pub/Sub task."""

        await self._seed_redis()
        await self.reload_all()
        if self.redis_pool is not None and self._listener is None:
            self._stopping = False
            self._listener = asyncio.create_task(self._listen_for_updates())

    async def shutdown(self) -> None:
        self._stopping = True
        listener = self._listener
        self._listener = None
        if listener is not None:
            listener.cancel()
            try:
                await listener
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                logger.debug('{"event":"policy_listener_stopped"}')
        pubsub = self._pubsub
        self._pubsub = None
        if pubsub is not None:
            try:
                await pubsub.aclose()
            except Exception:  # noqa: BLE001 - shutdown must not raise
                logger.debug('{"event":"policy_pubsub_close_skipped"}')

    async def _seed_redis(self) -> None:
        if self.redis_pool is None:
            return
        for group, profile in self._defaults.items():
            try:
                await self.redis_pool.client.set(
                    policy_redis_key(group),
                    profile.model_dump_json(),
                    nx=True,
                )
            except Exception:  # noqa: BLE001 - Redis may be down at boot
                logger.warning(
                    json.dumps(
                        {"event": "policy_seed_failed", "group": group},
                        separators=(",", ":"),
                    )
                )
                return

    async def reload_all(self) -> None:
        if self.redis_pool is None:
            return
        for group in list(self._defaults):
            await self._reload_group(group)

    async def _reload_group(self, group_id: str) -> PolicyProfile | None:
        if self.redis_pool is None or not GROUP_ID_RE.match(group_id):
            return None
        try:
            raw = await self.redis_pool.client.get(policy_redis_key(group_id))
        except Exception:  # noqa: BLE001 - keep serving the cached profile
            return self.get_profile(group_id)
        if raw is None:
            return None
        try:
            profile = PolicyProfile.model_validate(
                {**json.loads(_decode(raw)), "profile_id": group_id}
            )
        except Exception:  # noqa: BLE001 - corrupt entry falls back to YAML
            logger.warning(
                json.dumps(
                    {"event": "policy_invalid_json", "group": group_id},
                    separators=(",", ":"),
                )
            )
            profile = self._defaults.get(group_id)
            if profile is None:
                return None
        self._cache[group_id] = (profile, time.monotonic())
        return profile

    async def refresh(self, group_id: str) -> PolicyProfile | None:
        """Refresh one group when its in-memory entry exceeded the TTL."""

        profile = await self._reload_group(group_id)
        return profile or self.get_profile(group_id)

    # --------------------------------------------------------------- updates

    async def update_profile(self, profile: PolicyProfile) -> PolicyProfile:
        """Persist an admin update (version bump) and broadcast invalidation."""

        group_id = profile.profile_id
        current = self.get_profile(group_id)
        next_version = (current.version if current else 0) + 1
        updated = profile.model_copy(update={"version": next_version})
        if self.redis_pool is not None:
            try:
                await self.redis_pool.client.set(
                    policy_redis_key(group_id), updated.model_dump_json()
                )
                await self.redis_pool.client.publish(
                    self.channel, group_id.encode("utf-8")
                )
            except Exception as exc:
                raise PolicyConfigError("policy store unavailable") from exc
        self._cache[group_id] = (updated, time.monotonic())
        return updated

    # ---------------------------------------------------------- pub/sub loop

    async def _listen_for_updates(self) -> None:
        while not self._stopping:
            try:
                pubsub = self.redis_pool.client.pubsub()  # type: ignore[union-attr]
                self._pubsub = pubsub
                await pubsub.subscribe(self.channel)
                async for message in pubsub.listen():
                    if self._stopping:
                        break
                    if not isinstance(message, dict):
                        continue
                    if message.get("type") not in ("message", "pmessage"):
                        continue
                    group_id = _decode(message.get("data", b"")).strip().lower()
                    if group_id:
                        await self._reload_group(group_id)
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001 - reconnect with backoff
                logger.warning(
                    json.dumps(
                        {"event": "policy_pubsub_reconnect"},
                        separators=(",", ":"),
                    )
                )
                await asyncio.sleep(_RECONNECT_DELAY_SECONDS)
            finally:
                pubsub = self._pubsub
                self._pubsub = None
                if pubsub is not None:
                    try:
                        await pubsub.aclose()
                    except Exception:  # noqa: BLE001
                        logger.debug('{"event":"policy_pubsub_close_skipped"}')

    # -------------------------------------------------------- api-key lookup

    async def resolve_api_key(self, api_key: str) -> tuple[str, str] | None:
        """Return ``(user_id, group_id)`` for a key, or ``None``.

        Results (including negative ones) are cached so the hot path avoids
        Redis after the first lookup within the TTL window.
        """

        if not api_key:
            return None
        digest = apikey_redis_key(api_key)
        cached = self._apikeys.get(digest)
        if cached is not None and time.monotonic() - cached[1] < self.apikey_cache_ttl:
            return cached[0]
        mapping: tuple[str, str] | None = None
        if self.redis_pool is not None:
            try:
                raw = await self.redis_pool.client.get(digest)
            except Exception:  # noqa: BLE001 - unknown key fails safe to guest
                raw = None
            if raw is not None:
                mapping = self._parse_apikey_value(_decode(raw))
        self._apikeys[digest] = (mapping, time.monotonic())
        return mapping

    @staticmethod
    def _parse_apikey_value(raw: str) -> tuple[str, str] | None:
        try:
            payload = json.loads(raw)
        except ValueError:
            payload = None
        if isinstance(payload, dict):
            user_id = str(payload.get("user_id", "")).strip()
            group_id = str(payload.get("group_id", "")).strip().lower()
            if GROUP_ID_RE.match(group_id):
                return (user_id or "api-client", group_id)
        elif isinstance(payload, str) and GROUP_ID_RE.match(payload.strip().lower()):
            return ("api-client", payload.strip().lower())
        return None
