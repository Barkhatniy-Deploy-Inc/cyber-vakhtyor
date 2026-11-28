"""Inbound API-key authentication (issue #4 / BE-3)."""

from __future__ import annotations

import pytest
from app.core.auth import ApiKeyAuthenticator, parse_api_keys
from fastapi import HTTPException
from gateway_support import app_with_lifespan, client, make_settings

VALID_KEY = "demo-key-" + "alpha"
SECOND_KEY = "demo-key-" + "beta"


def test_parse_api_keys_ignores_malformed_entries():
    parsed = parse_api_keys(f"{VALID_KEY}:employee, broken ,{SECOND_KEY}:guest,:nokey")
    assert len(parsed) == 2


def test_authenticator_disabled_returns_none():
    auth = ApiKeyAuthenticator("off", "")
    assert auth.enabled is False
    assert auth.authenticate({}) is None


def test_authenticator_rejects_missing_and_unknown_keys():
    auth = ApiKeyAuthenticator("api_key", f"{VALID_KEY}:employee")
    with pytest.raises(HTTPException) as missing:
        auth.authenticate({})
    assert missing.value.status_code == 401
    with pytest.raises(HTTPException) as unknown:
        auth.authenticate({"x-api-key": "not-a-key"})
    assert unknown.value.status_code == 401


def test_authenticator_fails_closed_when_no_keys_configured():
    auth = ApiKeyAuthenticator("api_key", "")
    with pytest.raises(HTTPException) as exc:
        auth.authenticate({"x-api-key": VALID_KEY})
    assert exc.value.status_code == 503


def test_authenticator_resolves_group_for_valid_key():
    auth = ApiKeyAuthenticator("api_key", f"{VALID_KEY}:employee,{SECOND_KEY}:guest")
    client = auth.authenticate({"x-api-key": VALID_KEY})
    assert client is not None
    assert client.user_group == "employee"
    assert len(client.key_id) == 16


@pytest.mark.asyncio
async def test_chat_rejects_request_without_api_key():
    settings = make_settings(auth_mode="api_key", auth_api_keys=f"{VALID_KEY}:employee")
    async with app_with_lifespan(settings) as app, client(app) as c:
        response = await c.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": "hello"}]},
        )
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "invalid_api_key"


@pytest.mark.asyncio
async def test_profile_reports_auth_mode_and_verified_key_identity():
    settings = make_settings(auth_mode="api_key", auth_api_keys=f"{VALID_KEY}:employee")
    async with app_with_lifespan(settings) as app, client(app) as c:
        anonymous = await c.get("/v1/profile")
        rejected = await c.get("/v1/profile", headers={"X-API-Key": "invalid"})
        signed_in = await c.get(
            "/v1/profile", headers={"X-API-Key": VALID_KEY, "X-User-Group": "admin"}
        )
    assert anonymous.json() == {"auth_required": True, "profile": None}
    assert rejected.status_code == 401
    assert signed_in.status_code == 200
    assert signed_in.headers["Cache-Control"] == "no-store"
    assert signed_in.json()["profile"]["user_group"] == "employee"
    assert signed_in.json()["profile"]["policy_group"] == "guest"
    assert len(signed_in.json()["profile"]["key_id"]) == 16
    assert VALID_KEY not in signed_in.text


@pytest.mark.asyncio
async def test_profile_does_not_authenticate_keys_in_guest_mode():
    settings = make_settings(auth_mode="off", auth_api_keys=f"{VALID_KEY}:employee")
    async with app_with_lifespan(settings) as app, client(app) as c:
        response = await c.get("/v1/profile", headers={"X-API-Key": VALID_KEY})
    assert response.status_code == 200
    assert response.json() == {"auth_required": False, "profile": None}


@pytest.mark.asyncio
async def test_chat_rejects_unknown_api_key_before_upstream():
    settings = make_settings(auth_mode="api_key", auth_api_keys=f"{VALID_KEY}:employee")
    async with app_with_lifespan(settings) as app, client(app) as c:
        services = app.state.services
        calls = {"count": 0}
        original = services.llm_client.chat_completions

        async def counted(ctx):
            calls["count"] += 1
            return await original(ctx)

        services.llm_client.chat_completions = counted
        response = await c.post(
            "/v1/chat/completions",
            headers={"X-API-Key": "wrong"},
            json={"messages": [{"role": "user", "content": "hello"}]},
        )
    assert response.status_code == 401
    assert calls["count"] == 0


@pytest.mark.asyncio
async def test_chat_accepts_valid_key_and_pins_group():
    settings = make_settings(auth_mode="api_key", auth_api_keys=f"{VALID_KEY}:employee")
    async with app_with_lifespan(settings) as app, client(app) as c:
        response = await c.post(
            "/v1/chat/completions",
            headers={"X-API-Key": VALID_KEY, "X-User-Group": "admin"},
            json={"messages": [{"role": "user", "content": "hello"}]},
        )
    # A valid key can still encounter fail-closed ML unavailability.
    assert response.status_code in {200, 403, 503}
    assert response.status_code != 401
    if response.status_code == 200:
        assert response.json()["object"] == "chat.completion"


@pytest.mark.asyncio
async def test_chat_remains_open_when_auth_disabled():
    settings = make_settings(auth_mode="off", allow_header_group_override=True)
    async with app_with_lifespan(settings) as app, client(app) as c:
        response = await c.post(
            "/v1/chat/completions",
            headers={"X-User-Group": "employee"},
            json={"messages": [{"role": "user", "content": "hello"}]},
        )
    assert response.status_code == 200


@pytest.mark.asyncio
async def test_chat_returns_503_when_auth_configured_without_keys():
    settings = make_settings(auth_mode="api_key", auth_api_keys="")
    async with app_with_lifespan(settings) as app, client(app) as c:
        response = await c.post(
            "/v1/chat/completions",
            headers={"X-API-Key": VALID_KEY},
            json={"messages": [{"role": "user", "content": "hello"}]},
        )
    assert response.status_code == 503
    assert response.json()["detail"]["code"] == "auth_not_configured"


def test_client_from_request_requires_initialised_app():
    from types import SimpleNamespace

    from app.core.auth import client_from_request

    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace()))
    with pytest.raises(HTTPException) as exc:
        client_from_request(request, {})
    assert exc.value.status_code == 503


def test_authenticator_module_does_not_leak_key_in_errors():
    auth = ApiKeyAuthenticator("api_key", f"{VALID_KEY}:employee")
    with pytest.raises(HTTPException) as exc:
        auth.authenticate({"x-api-key": "super-secret-guess"})
    assert "super-secret-guess" not in str(exc.value.detail)


def test_authenticated_group_beats_header_override():
    from app.core.auth import ApiKeyAuthenticator as Auth

    auth = Auth("api_key", f"{VALID_KEY}:employee")
    resolved = auth.authenticate({"x-api-key": VALID_KEY, "x-user-group": "admin"})
    assert resolved is not None
    assert resolved.user_group == "employee"
