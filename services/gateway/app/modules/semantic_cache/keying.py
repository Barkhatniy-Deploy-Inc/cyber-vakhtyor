"""Cache-key isolation and cacheability rules for the semantic cache (stage 5).

The namespace collapses every context that changes the meaning or
authorization scope of a cached answer into one hash: model, stable user
identity, user group, system prompt, and multi-turn history. Two requests
can share a cache entry only when all five match, which prevents
cross-user and cross-tenant leakage (OWASP LLM02).

Cacheability rules additionally refuse to serve or store entries when the
client opted out (``Cache-Control: no-cache``), when sampling makes answers
non-deterministic (``temperature > 0.7``), when the response is streamed, or
when any security module masked PII or tampered with URLs — those answers are
personalized or sanitized for one user only and must never be reused for
another (OWASP LLM02, LLM10).
"""

from __future__ import annotations

import hashlib
import json

from ...schemas.chat import content_to_text
from ...schemas.context import GatewayContext

#: Requests above this sampling temperature produce non-deterministic answers,
#: so re-serving a cached completion would surprise the caller.
MAX_CACHEABLE_TEMPERATURE = 0.7

#: ``Cache-Control`` directives that forbid any cache from serving or storing.
BYPASS_CACHE_CONTROL_DIRECTIVES = frozenset({"no-cache", "no-store", "must-revalidate"})

#: Roles whose content defines the "persona" part of the cached answer.
SYSTEM_ROLES = frozenset({"system", "developer"})

#: Roles counted as dialog turns for the multi-turn history hash.
CONVERSATION_ROLES = frozenset({"user", "assistant"})


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def system_hash(ctx: GatewayContext) -> str:
    """Hash over every system/developer message (``"none"`` when absent)."""

    parts = [
        f"{message.role}\x1f{content_to_text(message.content)}"
        for message in ctx.request.messages
        if message.role in SYSTEM_ROLES
    ]
    return _sha256("\x1e".join(parts) if parts else "none")


def conversation_turn_count(ctx: GatewayContext) -> int:
    """Number of user turns in the request (multi-turn when greater than one)."""

    return sum(
        1
        for message in ctx.request.messages
        if message.role == "user" and content_to_text(message.content)
    )


def is_multi_turn(ctx: GatewayContext) -> bool:
    return conversation_turn_count(ctx) > 1


def history_hash(ctx: GatewayContext) -> str:
    """Hash over all turns preceding the last user message.

    The last user message is the part the cache is actually keyed on (it is
    encoded in the embedding); earlier turns only narrow the namespace so two
    different conversations can never collide on the same "next question".
    """

    turns = [
        message
        for message in ctx.request.messages
        if message.role in CONVERSATION_ROLES and content_to_text(message.content)
    ]
    history = turns[:-1] if len(turns) > 1 else []
    if not history:
        return _sha256("none")
    serialized = json.dumps(
        [
            {"role": message.role, "content": content_to_text(message.content)}
            for message in history
        ],
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    )
    return _sha256(serialized)


def build_namespace(ctx: GatewayContext) -> str:
    """Return the isolated cache namespace for one request context.

    ``namespace = sha256(model:user_id:user_group:system_hash:history_hash)[:24]``.
    User and group values are hashed as part of the namespace; callers must not
    derive Redis keys from raw user-controllable strings.
    """

    model = ctx.request.model or "default"
    user_id = ctx.user_id or "anonymous"
    group = ctx.user_group or "default"
    return _sha256(f"{model}:{user_id}:{group}:{system_hash(ctx)}:{history_hash(ctx)}")[
        :24
    ]


def has_bypass_cache_control(ctx: GatewayContext) -> bool:
    """True when the client sent ``Cache-Control: no-cache``/``no-store``."""

    value = ctx.headers.get("cache-control", "")
    if not value:
        return False
    directives = {part.strip().lower() for part in value.split(",")}
    return bool(directives & BYPASS_CACHE_CONTROL_DIRECTIVES) or "max-age=0" in {
        part.replace(" ", "") for part in value.split(",")
    }


def is_cacheable_request(ctx: GatewayContext, *, single_turn_only: bool = True) -> bool:
    """Decide whether ``ctx`` may consult or populate the semantic cache.

    Returns ``False`` (bypass) when the policy disables the cache, when no
    embedding was computed, when the client opted out, when temperature makes
    the answer non-deterministic, when the response is streamed, or — with
    ``single_turn_only`` — for long multi-turn dialogs whose cached answer
    would be context-free.
    """

    if not ctx.policy.semantic_cache.enabled:
        return False
    if not ctx.prompt_embedding:
        return False
    if has_bypass_cache_control(ctx):
        return False
    temperature = ctx.request.temperature
    if temperature is not None and temperature > MAX_CACHEABLE_TEMPERATURE:
        return False
    if ctx.request.stream:
        return False
    return not (single_turn_only and is_multi_turn(ctx))


def is_cacheable_response(ctx: GatewayContext) -> bool:
    """Decide whether the (post-sanitized) answer may enter the cache.

    Any ``pii_masking`` event excludes the entry: a response that was masked
    for one user leaks that user's personal context if re-served to another.
    Malicious URLs (blocked or masked by the URL verifier) are the same
    reasoning, and blocked requests never produced a real answer at all.
    """

    if ctx.security_action == "blocked":
        return False
    for decision in ctx.decisions:
        if decision.module == "pii_masking":
            return False
        if decision.module == "url_verifier" and decision.action in {"block", "mask"}:
            return False
    return True
