"""Dynamic identity/group resolution implementing PolicyResolverProtocol.

Priority (stage 7 spec):

1. ``X-API-Key`` mapped in Redis (``apikey:{sha256}`` -> identity).
2. ``X-User-Id`` / ``X-User-Group`` headers, honoured *only* when
   ``ALLOW_HEADER_GROUP_OVERRIDE`` is enabled (hackathon demo stand).
3. Otherwise the strict ``guest`` fallback — unknown clients, unknown groups
   and internal failures all resolve to the most restrictive profile.

Resolution is purely in-memory; the policy store owns the only Redis reads
and caches them itself.
"""

from __future__ import annotations

import logging

from ...schemas.policy import PolicyProfile, strict_guest_policy
from .store import FALLBACK_GROUP, GROUP_ID_RE, PolicyStore

logger = logging.getLogger("gateway.guardrails")

MAX_USER_ID_CHARS = 128
ANONYMOUS_USER = "anonymous"


def sanitize_user_id(raw: str | None) -> str:
    """Keep user ids loggable and bounded (never echo control characters)."""

    if not raw:
        return ANONYMOUS_USER
    cleaned = "".join(char for char in raw.strip() if char.isprintable())
    return cleaned[:MAX_USER_ID_CHARS] or ANONYMOUS_USER


class DynamicPolicyResolver:
    """Resolve ``(user_id, group_id, policy)`` for every request."""

    def __init__(
        self,
        store: PolicyStore,
        *,
        allow_header_group_override: bool = False,
    ) -> None:
        self.store = store
        self.allow_header_group_override = allow_header_group_override

    async def resolve(self, headers: dict[str, str]) -> tuple[str, str, PolicyProfile]:
        try:
            return await self._resolve(headers)
        except Exception:  # noqa: BLE001 - identity failures fail safe
            logger.warning('{"event":"policy_resolve_failed"}')
            return ANONYMOUS_USER, FALLBACK_GROUP, self._guest_profile()

    async def _resolve(self, headers: dict[str, str]) -> tuple[str, str, PolicyProfile]:
        api_key = headers.get("x-api-key") or ""
        if api_key:
            mapping = await self.store.resolve_api_key(api_key)
            if mapping is None:
                # Unknown/revoked key: treat as an unidentified client and
                # do not fall through to header-based group claims.
                return (
                    sanitize_user_id(headers.get("x-user-id")),
                    FALLBACK_GROUP,
                    self._guest_profile(),
                )
            user_id, group_id = mapping
            if group_id in self.store.group_ids:
                return user_id, group_id, await self._profile_for(group_id)
            # Mapped to an unknown group: strict fallback, keep the id.
            return user_id, FALLBACK_GROUP, self._guest_profile()

        if self.allow_header_group_override:
            user_id = sanitize_user_id(headers.get("x-user-id"))
            group_id = (headers.get("x-user-group") or "").strip().lower()
            if GROUP_ID_RE.match(group_id) and group_id in self.store.group_ids:
                return user_id, group_id, await self._profile_for(group_id)
            return user_id, FALLBACK_GROUP, self._guest_profile()

        return ANONYMOUS_USER, FALLBACK_GROUP, self._guest_profile()

    async def _profile_for(self, group_id: str) -> PolicyProfile:
        if self.store.is_stale(group_id):
            refreshed = await self.store.refresh(group_id)
            return refreshed or self._guest_profile()
        return self.store.get_profile(group_id) or self._guest_profile()

    def _guest_profile(self) -> PolicyProfile:
        return self.store.guest_policy() or strict_guest_policy()
