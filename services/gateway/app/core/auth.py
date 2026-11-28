"""Inbound API-key authentication for the gateway.

``AUTH_MODE=off`` keeps the local demo open. ``AUTH_MODE=api_key`` requires a
valid ``X-API-Key`` header and fails closed: a missing, malformed or unknown
credential is rejected before any security stage or upstream call runs.

The configured key list is parsed once at startup. Comparisons use
``hmac.compare_digest`` over fixed-width digests so timing does not leak how
much of a candidate key matched.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Any

from fastapi import HTTPException, Request

API_KEY_HEADER = "x-api-key"
AUTH_ERROR_CODE = "invalid_api_key"
AUTH_DISABLED_CODE = "auth_not_configured"
MAX_API_KEY_LENGTH = 512


@dataclass(frozen=True)
class AuthenticatedClient:
    """Identity resolved from a valid inbound credential."""

    key_id: str
    user_group: str


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8")).digest()


def parse_api_keys(raw: str) -> dict[bytes, str]:
    """Parse ``key:group,key2:group2`` into ``{sha256(key): group}``.

    Malformed entries are skipped rather than failing startup: an empty result
    in ``api_key`` mode means every request is rejected, which is the safe
    outcome.
    """

    keys: dict[bytes, str] = {}
    for item in raw.split(","):
        entry = item.strip()
        if not entry or ":" not in entry:
            continue
        key, _, group = entry.partition(":")
        key = key.strip()
        group = group.strip().lower()
        if not key or len(key) > MAX_API_KEY_LENGTH or not group:
            continue
        keys[_digest(key)] = group
    return keys


class ApiKeyAuthenticator:
    """Resolve an inbound ``X-API-Key`` to a client identity."""

    def __init__(self, mode: str = "off", api_keys: str = "") -> None:
        self.mode = mode
        self._keys = parse_api_keys(api_keys)

    @property
    def enabled(self) -> bool:
        return self.mode == "api_key"

    def authenticate(self, headers: dict[str, str]) -> AuthenticatedClient | None:
        """Return the authenticated client, or ``None`` when auth is disabled."""

        if not self.enabled:
            return None
        if not self._keys:
            # Configured to require auth but no usable keys exist: fail closed
            # instead of silently allowing traffic.
            raise HTTPException(
                status_code=503,
                detail={
                    "code": AUTH_DISABLED_CODE,
                    "message": "Authentication is required but not configured",
                },
            )
        supplied = headers.get(API_KEY_HEADER, "")
        if not supplied or len(supplied) > MAX_API_KEY_LENGTH:
            raise HTTPException(
                status_code=401,
                detail={
                    "code": AUTH_ERROR_CODE,
                    "message": "Missing or invalid API key",
                },
            )
        candidate = _digest(supplied)
        matched_group: str | None = None
        for known, group in self._keys.items():
            if hmac.compare_digest(candidate, known):
                matched_group = group
        if matched_group is None:
            raise HTTPException(
                status_code=401,
                detail={
                    "code": AUTH_ERROR_CODE,
                    "message": "Missing or invalid API key",
                },
            )
        return AuthenticatedClient(
            key_id=candidate.hex()[:16],
            user_group=matched_group,
        )


def authenticator_from_app(request: Request) -> ApiKeyAuthenticator:
    authenticator = getattr(request.app.state, "authenticator", None)
    if not isinstance(authenticator, ApiKeyAuthenticator):
        raise HTTPException(
            status_code=503,
            detail={
                "code": AUTH_DISABLED_CODE,
                "message": "Authentication is not initialised",
            },
        )
    return authenticator


def client_from_request(request: Request, headers: dict[str, Any]) -> Any:
    """Authenticate a request and expose the result for the pipeline."""

    return authenticator_from_app(request).authenticate(
        {key: str(value) for key, value in headers.items()}
    )
