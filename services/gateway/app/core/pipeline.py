"""Security pipeline orchestrator for OpenAI-compatible chat requests."""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass
from typing import Any

from starlette.background import BackgroundTasks

from ..config import GatewaySettings
from ..modules.base import (
    NoOpPIIMasker,
    NoOpPolicyResolver,
    NoOpPromptFilter,
    NoOpSemanticCache,
    NoOpSemanticRateLimiter,
    NoOpTopicRails,
    NoOpURLVerifier,
)
from ..schemas.chat import extract_request_text, openai_error
from ..schemas.context import (
    GatewayContext,
    SecurityDecision,
    StageStatus,
    StageTiming,
)
from .audit import AuditLogger
from .llm_client import LLMClient, UpstreamError, UpstreamTimeoutError
from .metrics import GatewayMetrics
from .ml_client import MLClient

logger = logging.getLogger("gateway.pipeline")


@dataclass
class PipelineResult:
    status_code: int
    body: dict[str, Any]
    headers: dict[str, str]
    ctx: GatewayContext


class SecurityPipeline:
    """Run policy, pre-LLM, upstream, and post-LLM stages.

    All optional modules default to no-op implementations so the foundation is
    usable before stages 2-7 land.
    """

    def __init__(
        self,
        llm_client: LLMClient,
        *,
        policy_resolver: Any | None = None,
        prompt_filter: Any | None = None,
        rate_limiter: Any | None = None,
        topic_rails: Any | None = None,
        semantic_cache: Any | None = None,
        pii_masker: Any | None = None,
        url_verifier: Any | None = None,
        ml_client: MLClient | None = None,
        metrics: GatewayMetrics | None = None,
        audit_logger: AuditLogger | None = None,
        settings: GatewaySettings | None = None,
    ) -> None:
        self.settings = settings or GatewaySettings()
        self.llm_client = llm_client
        self.policy_resolver = policy_resolver or NoOpPolicyResolver()
        self.prompt_filter = prompt_filter or NoOpPromptFilter()
        self.rate_limiter = rate_limiter or NoOpSemanticRateLimiter()
        self.topic_rails = topic_rails or NoOpTopicRails()
        self.semantic_cache = semantic_cache or NoOpSemanticCache()
        self.pii_masker = pii_masker or NoOpPIIMasker()
        self.url_verifier = url_verifier or NoOpURLVerifier()
        self.ml_client = ml_client
        self.metrics = metrics or GatewayMetrics()
        self.audit_logger = audit_logger or AuditLogger(None)

    async def execute(
        self,
        ctx: GatewayContext,
        background_tasks: BackgroundTasks | None = None,
    ) -> PipelineResult:
        t_start = time.perf_counter()
        resolver = getattr(self.llm_client, "resolve_model", None)
        if resolver is not None:
            resolver(ctx)
        await self._resolve_policy(ctx)

        blocked = await self._pre_llm(ctx, t_start, background_tasks)
        if blocked is not None:
            return blocked

        if not ctx.cache_hit:
            failed = await self._upstream(ctx, t_start, background_tasks)
            if failed is not None:
                return failed

        failed = await self._post_llm(ctx, t_start, background_tasks)
        if failed is not None:
            return failed

        return await self._finish(
            ctx,
            status_code=200,
            body=ctx.final_response or {},
            t_start=t_start,
            background_tasks=background_tasks,
        )

    async def _resolve_policy(self, ctx: GatewayContext) -> None:
        start = time.perf_counter()
        try:
            user_id, user_group, policy = await self.policy_resolver.resolve(
                ctx.headers
            )
            ctx.user_id = user_id
            ctx.user_group = user_group
            ctx.policy = policy
            self._record_stage(ctx, "policy", start, "ok")
        except Exception:  # noqa: BLE001 - policy failures use safe defaults
            # Degradation must be explicit: running with the default policy is
            # not an explicit allow from a security component (BE-2 contract).
            ctx.add_decision(
                SecurityDecision(
                    module="policy",
                    action="audit",
                    reason="policy_resolve_error_default_policy",
                    metadata={"degraded": "policy_error"},
                )
            )
            self._record_stage(ctx, "policy", start, "error")

    async def _pre_llm(
        self,
        ctx: GatewayContext,
        t_start: float,
        background_tasks: BackgroundTasks | None,
    ) -> PipelineResult | None:
        start = time.perf_counter()
        input_block = await self._mask_input_messages(ctx)
        if input_block:
            self._record_stage(ctx, "pre_llm", start, "blocked")
            return await self._finish(
                ctx,
                status_code=403,
                body=openai_error(
                    "Request blocked because input contains a secret",
                    error_type="security_error",
                    code="secret_input_blocked",
                    request_id=ctx.request_id,
                ),
                t_start=t_start,
                background_tasks=background_tasks,
            )
        ctx.extracted_text = extract_request_text(ctx.request.messages)
        prompt_decision = await self._run_pre_checks(ctx)

        if prompt_decision is not None and prompt_decision.action == "block":
            self._record_stage(ctx, "pre_llm", start, "blocked")
            return await self._finish(
                ctx,
                status_code=prompt_decision.http_status or 403,
                body=openai_error(
                    "Request blocked by security policy",
                    error_type="security_error",
                    code="prompt_blocked",
                    request_id=ctx.request_id,
                ),
                t_start=t_start,
                background_tasks=background_tasks,
            )

        if ctx.policy.rate_limit.enabled:
            rate_decision = await self._safe_rate_check(ctx)
            ctx.add_decision(rate_decision)
            if rate_decision.action in {"block", "rate_limit"}:
                self._record_stage(ctx, "pre_llm", start, "blocked")
                status = 429 if rate_decision.action == "rate_limit" else 403
                retry_after = rate_decision.metadata.get(
                    "retry_after",
                    ctx.policy.rate_limit.retry_after_seconds,
                )
                return await self._finish(
                    ctx,
                    status_code=status,
                    body=openai_error(
                        "Rate limit exceeded"
                        if status == 429
                        else "Request blocked by security policy",
                        error_type=(
                            "rate_limit_error" if status == 429 else "security_error"
                        ),
                        code=(
                            "rate_limited" if status == 429 else "rate_limited_block"
                        ),
                        request_id=ctx.request_id,
                    ),
                    t_start=t_start,
                    background_tasks=background_tasks,
                    headers_extra={"Retry-After": str(retry_after)},
                )

        if ctx.policy.topic_rails.enabled:
            topic_decision = await self._safe_topic_check(ctx)
            ctx.add_decision(topic_decision)
            if topic_decision.action == "block":
                self._record_stage(ctx, "pre_llm", start, "blocked")
                return await self._finish(
                    ctx,
                    status_code=403,
                    body=openai_error(
                        "Request blocked by topic policy",
                        error_type="security_error",
                        code="topic_blocked",
                        request_id=ctx.request_id,
                    ),
                    t_start=t_start,
                    background_tasks=background_tasks,
                )

        if ctx.policy.semantic_cache.enabled:
            cached = await self._cache_lookup(ctx)
            if cached:
                ctx.cache_hit = True
                ctx.final_response = cached
                self._record_stage(ctx, "pre_llm", start, "ok")
                return None

        self._record_stage(ctx, "pre_llm", start, "ok")
        return None

    async def _mask_input_messages(self, ctx: GatewayContext) -> bool:
        policy = ctx.policy.pii_masking
        if not policy.enabled or not policy.mask_input:
            return False
        timeout = self._stage_timeout_seconds()
        for message in ctx.request.messages:
            if message.role == "assistant":
                continue
            content = message.content
            if isinstance(content, str):
                updated, decisions = await asyncio.wait_for(
                    self.pii_masker.mask_input(content, ctx), timeout=timeout
                )
                message.content = updated
            elif isinstance(content, list):
                updated_parts = [dict(part) for part in content]
                for part in updated_parts:
                    value = part.get("text")
                    if isinstance(value, str):
                        masked, decisions = await asyncio.wait_for(
                            self.pii_masker.mask_input(value, ctx), timeout=timeout
                        )
                        part["text"] = masked
                        ctx.decisions.extend(decisions)
                message.content = updated_parts
                continue
            else:
                continue
            ctx.decisions.extend(decisions)
            if any(
                decision.module == "pii_masking" and decision.action == "block"
                for decision in decisions
            ):
                return True
        return False

    async def _run_pre_checks(self, ctx: GatewayContext) -> SecurityDecision | None:
        prompt_enabled = ctx.policy.prompt_filter.enabled
        embedding_requested = (
            self._embedding_requested(ctx) and self.ml_client is not None
        )
        if not prompt_enabled and not embedding_requested:
            return None

        tasks: list[Any] = []
        labels: list[str] = []
        if prompt_enabled:
            tasks.append(self.prompt_filter.check(ctx))
            labels.append("prompt")
        if embedding_requested:
            tasks.append(self.ml_client.get_embedding(ctx.extracted_text))
            labels.append("embedding")
        timeout = self._stage_timeout_seconds()
        try:
            results = await asyncio.wait_for(
                asyncio.gather(*tasks, return_exceptions=True), timeout=timeout
            )
        except TimeoutError:
            ctx.add_decision(
                SecurityDecision(
                    module="pre_llm",
                    action="audit",
                    reason="security_stage_timeout",
                )
            )
            if not prompt_enabled:
                return None
            fail_closed = ctx.policy.prompt_filter.fail_closed
            decision = SecurityDecision(
                module="prompt_filter",
                action="block" if fail_closed else "audit",
                reason="stage_timeout_fail_closed"
                if fail_closed
                else "stage_timeout_fail_open",
                http_status=503 if fail_closed else None,
                metadata={"degraded": "stage_timeout"},
            )
            ctx.add_decision(decision)
            return decision

        result_map = dict(zip(labels, results, strict=True))
        prompt_decision: SecurityDecision | None = None
        if "prompt" in result_map:
            prompt_result = result_map["prompt"]
            if isinstance(prompt_result, SecurityDecision):
                prompt_decision = prompt_result
            else:
                # A raised module error is not a clean verdict: mirror it as an
                # explicit audit decision so the fail-open allow stays visible.
                ctx.add_decision(
                    SecurityDecision(
                        module="prompt_filter",
                        action="audit",
                        reason="module_error_degraded",
                        metadata={"degraded": "module_error"},
                    )
                )
                prompt_decision = SecurityDecision(
                    module="prompt_filter",
                    action="allow",
                    reason="module_error_fail_open",
                )
            ctx.add_decision(prompt_decision)
            self._mirror_degraded_allow(ctx, prompt_decision)

        if "embedding" in result_map:
            embedding = result_map["embedding"]
            if isinstance(embedding, list) and embedding:
                ctx.prompt_embedding = embedding
        return prompt_decision

    def _stage_timeout_seconds(self) -> float:
        return self.settings.security_stage_timeout_ms / 1000.0

    def _mirror_degraded_allow(
        self, ctx: GatewayContext, decision: SecurityDecision
    ) -> None:
        """Make module-declared degraded allows explicit in decisions/audit.

        A module may still fail open with ``action="allow"``, but when it
        marks the verdict as degraded (``metadata["degraded"]``) the pipeline
        mirrors that into an audit decision so it shows up in the audit trail
        (``modules_triggered`` only lists non-allow decisions).
        """

        if decision.action == "allow" and decision.metadata.get("degraded"):
            ctx.add_decision(
                SecurityDecision(
                    module=decision.module,
                    action="audit",
                    reason=f"degraded_allow:{decision.reason}",
                    metadata={"degraded": decision.metadata["degraded"]},
                )
            )

    def _embedding_requested(self, ctx: GatewayContext) -> bool:
        policy = ctx.policy
        if not (
            policy.rate_limit.enabled
            or policy.semantic_cache.enabled
            or policy.topic_rails.enabled
        ):
            return False
        # Stage 1 ships only no-op modules; there is no consumer for a vector.
        noop_types = (
            NoOpSemanticRateLimiter,
            NoOpSemanticCache,
            NoOpTopicRails,
        )
        modules = (self.rate_limiter, self.semantic_cache, self.topic_rails)
        return not all(isinstance(module, noop_types) for module in modules)

    async def _safe_rate_check(self, ctx: GatewayContext) -> SecurityDecision:
        try:
            decision = await asyncio.wait_for(
                self.rate_limiter.check_and_record(ctx),
                timeout=self._stage_timeout_seconds(),
            )
        except TimeoutError:
            ctx.add_decision(
                SecurityDecision(
                    module="rate_limit",
                    action="audit",
                    reason="stage_timeout_fail_open",
                )
            )
            return SecurityDecision(
                module="rate_limit",
                action="audit",
                reason="stage_timeout_fail_open",
                metadata={"degraded": "stage_timeout"},
            )
        except Exception:  # noqa: BLE001 - security modules fail open here
            ctx.add_decision(
                SecurityDecision(
                    module="rate_limit",
                    action="audit",
                    reason="module_error_degraded",
                    metadata={"degraded": "module_error"},
                )
            )
            return SecurityDecision(
                module="rate_limit",
                action="audit",
                reason="module_error_fail_open",
                metadata={"degraded": "module_error"},
            )
        if isinstance(decision, SecurityDecision):
            self._mirror_degraded_allow(ctx, decision)
            return decision
        ctx.add_decision(
            SecurityDecision(
                module="rate_limit",
                action="audit",
                reason="invalid_decision_degraded",
                metadata={"degraded": "invalid_decision"},
            )
        )
        return SecurityDecision(
            module="rate_limit",
            action="audit",
            reason="invalid_decision_fail_open",
            metadata={"degraded": "invalid_decision"},
        )

    async def _safe_topic_check(self, ctx: GatewayContext) -> SecurityDecision:
        try:
            decision = await asyncio.wait_for(
                self.topic_rails.check(ctx),
                timeout=self._stage_timeout_seconds(),
            )
        except TimeoutError:
            ctx.add_decision(
                SecurityDecision(
                    module="topic_rails",
                    action="audit",
                    reason="stage_timeout_fail_open",
                )
            )
            return SecurityDecision(
                module="topic_rails",
                action="audit",
                reason="stage_timeout_fail_open",
                metadata={"degraded": "stage_timeout"},
            )
        except Exception:  # noqa: BLE001 - security modules fail open here
            ctx.add_decision(
                SecurityDecision(
                    module="topic_rails",
                    action="audit",
                    reason="module_error_degraded",
                    metadata={"degraded": "module_error"},
                )
            )
            return SecurityDecision(
                module="topic_rails",
                action="audit",
                reason="module_error_fail_open",
                metadata={"degraded": "module_error"},
            )
        if isinstance(decision, SecurityDecision):
            self._mirror_degraded_allow(ctx, decision)
            return decision
        ctx.add_decision(
            SecurityDecision(
                module="topic_rails",
                action="audit",
                reason="invalid_decision_degraded",
                metadata={"degraded": "invalid_decision"},
            )
        )
        return SecurityDecision(
            module="topic_rails",
            action="audit",
            reason="invalid_decision_fail_open",
            metadata={"degraded": "invalid_decision"},
        )

    async def _cache_lookup(self, ctx: GatewayContext) -> dict[str, Any] | None:
        try:
            cached = await asyncio.wait_for(
                self.semantic_cache.lookup(ctx),
                timeout=self._stage_timeout_seconds(),
            )
        except TimeoutError:
            ctx.add_decision(
                SecurityDecision(
                    module="semantic_cache",
                    action="audit",
                    reason="stage_timeout_fail_open",
                )
            )
            return None
        except Exception:  # noqa: BLE001 - cache is an optimization
            ctx.add_decision(
                SecurityDecision(
                    module="semantic_cache",
                    action="audit",
                    reason="lookup_error_fail_open",
                )
            )
            return None
        return cached if isinstance(cached, dict) and cached else None

    async def _upstream(
        self,
        ctx: GatewayContext,
        t_start: float,
        background_tasks: BackgroundTasks | None,
    ) -> PipelineResult | None:
        if ctx.cache_hit:
            ctx.add_timing(
                StageTiming(stage="upstream", duration_ms=0.0, status="skipped")
            )
            self.metrics.record_stage("upstream", 0.0)
            return None
        start = time.perf_counter()
        try:
            ctx.upstream_response = await self.llm_client.chat_completions(ctx)
            ctx.upstream_latency_ms = (time.perf_counter() - start) * 1000.0
            self._record_stage(ctx, "upstream", start, "ok")
        except UpstreamTimeoutError:
            ctx.upstream_latency_ms = (time.perf_counter() - start) * 1000.0
            self._record_stage(ctx, "upstream", start, "timeout")
            return await self._finish(
                ctx,
                status_code=504,
                body=openai_error(
                    "Upstream LLM timeout",
                    error_type="upstream_timeout",
                    code="gateway_timeout",
                    request_id=ctx.request_id,
                ),
                t_start=t_start,
                background_tasks=background_tasks,
            )
        except UpstreamError:
            ctx.upstream_latency_ms = (time.perf_counter() - start) * 1000.0
            self._record_stage(ctx, "upstream", start, "error")
            return await self._finish(
                ctx,
                status_code=502,
                body=openai_error(
                    "Upstream LLM error",
                    error_type="upstream_error",
                    code="bad_gateway",
                    request_id=ctx.request_id,
                ),
                t_start=t_start,
                background_tasks=background_tasks,
            )
        if not isinstance(ctx.upstream_response, dict):
            self._record_stage(ctx, "upstream", start, "error")
            return await self._finish(
                ctx,
                status_code=502,
                body=openai_error(
                    "Upstream LLM returned an invalid response",
                    error_type="upstream_error",
                    code="bad_gateway",
                    request_id=ctx.request_id,
                ),
                t_start=t_start,
                background_tasks=background_tasks,
            )
        return None

    async def _post_llm(
        self,
        ctx: GatewayContext,
        t_start: float,
        background_tasks: BackgroundTasks | None,
    ) -> PipelineResult | None:
        start = time.perf_counter()
        response = ctx.upstream_response or ctx.final_response
        if not isinstance(response, dict):
            self._record_stage(ctx, "post_llm", start, "error")
            return await self._finish(
                ctx,
                status_code=502,
                body=openai_error(
                    "Upstream LLM returned an invalid response",
                    error_type="upstream_error",
                    code="bad_gateway",
                    request_id=ctx.request_id,
                ),
                t_start=t_start,
                background_tasks=background_tasks,
            )
        try:
            await self._sanitize_response(ctx, response)
            blocked = any(
                decision.action == "block"
                for decision in ctx.decisions
                if decision.module in {"pii_masking", "url_verifier"}
            )
            if blocked:
                self._record_stage(ctx, "post_llm", start, "blocked")
                return await self._finish(
                    ctx,
                    status_code=403,
                    body=openai_error(
                        "Response blocked by security policy",
                        error_type="security_error",
                        code="unsafe_output_blocked",
                        request_id=ctx.request_id,
                    ),
                    t_start=t_start,
                    background_tasks=background_tasks,
                )
            ctx.final_response = response
            self._record_stage(ctx, "post_llm", start, "ok")
        except Exception:  # noqa: BLE001 - fail open on post-processing errors
            ctx.final_response = response
            self._record_stage(ctx, "post_llm", start, "error")
        return None

    async def _sanitize_response(
        self, ctx: GatewayContext, response: dict[str, Any]
    ) -> None:
        choices = response.get("choices")
        if not isinstance(choices, list):
            return
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            message = choice.get("message")
            if not isinstance(message, dict):
                continue
            content = message.get("content")
            if isinstance(content, str):
                message["content"] = await self._sanitize_text(content, ctx)
            elif isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                        part["text"] = await self._sanitize_text(part["text"], ctx)

    async def _sanitize_text(self, text: str, ctx: GatewayContext) -> str:
        result = text
        timeout = self._stage_timeout_seconds()
        if ctx.policy.pii_masking.enabled:
            try:
                result, decisions = await asyncio.wait_for(
                    self.pii_masker.mask_output(result, ctx), timeout=timeout
                )
                ctx.decisions.extend(decisions)
            except TimeoutError:
                ctx.add_decision(
                    SecurityDecision(
                        module="pii_masking",
                        action="audit",
                        reason="stage_timeout_fail_open",
                    )
                )
            except Exception:  # noqa: BLE001 - post-processing fails open
                ctx.add_decision(
                    SecurityDecision(
                        module="pii_masking",
                        action="audit",
                        reason="module_error_fail_open",
                    )
                )
        if ctx.policy.url_verifier.enabled:
            try:
                result, url_decisions = await asyncio.wait_for(
                    self.url_verifier.verify_and_sanitize(result, ctx),
                    timeout=timeout,
                )
                ctx.decisions.extend(url_decisions)
            except TimeoutError:
                ctx.add_decision(
                    SecurityDecision(
                        module="url_verifier",
                        action="audit",
                        reason="stage_timeout_fail_open",
                    )
                )
            except Exception:  # noqa: BLE001 - post-processing fails open
                ctx.add_decision(
                    SecurityDecision(
                        module="url_verifier",
                        action="audit",
                        reason="module_error_fail_open",
                    )
                )
        return result

    async def _finish(
        self,
        ctx: GatewayContext,
        *,
        status_code: int,
        body: dict[str, Any],
        t_start: float,
        background_tasks: BackgroundTasks | None,
        headers_extra: dict[str, str] | None = None,
    ) -> PipelineResult:
        total_ms = (time.perf_counter() - t_start) * 1000.0
        ctx.overhead_ms = max(0.0, total_ms - ctx.upstream_latency_ms)
        ctx.response_status = status_code
        if status_code >= 500:
            status = "error"
        elif status_code >= 400:
            status = "blocked"
        else:
            status = "ok"
        ctx.add_timing(StageTiming(stage="total", duration_ms=total_ms, status=status))
        self.metrics.record_stage("total", total_ms)
        self.metrics.observe_overhead(ctx.overhead_ms / 1000.0)
        for decision in ctx.decisions:
            self.metrics.record_security_action(decision.module, decision.action)
        if not ctx.decisions:
            self.metrics.record_security_action("pipeline", "allow")

        headers = {
            "X-Request-Id": ctx.request_id,
            "X-Gateway-Overhead-Ms": f"{ctx.overhead_ms:.3f}",
            "X-Cache-Status": ctx.cache_status,
            "X-Security-Action": ctx.security_action,
        }
        if headers_extra:
            headers.update(headers_extra)

        if background_tasks is not None:
            background_tasks.add_task(self.audit_logger.log, ctx)
            if self._should_store(ctx, status_code):
                background_tasks.add_task(self._store_cache_safe, ctx)
        else:
            await self.audit_logger.log(ctx)
            if self._should_store(ctx, status_code):
                await self._store_cache_safe(ctx)
        return PipelineResult(
            status_code=status_code, body=body, headers=headers, ctx=ctx
        )

    def _should_store(self, ctx: GatewayContext, status_code: int) -> bool:
        return bool(
            status_code == 200
            and not ctx.cache_hit
            and ctx.policy.semantic_cache.enabled
            and ctx.final_response
        )

    async def _store_cache_safe(self, ctx: GatewayContext) -> None:
        try:
            await self.semantic_cache.store(ctx, ctx.final_response or {})
        except Exception:  # noqa: BLE001 - cache writes never fail a response
            logger.warning('{"event":"semantic_cache_store_failed"}')

    def _record_stage(
        self,
        ctx: GatewayContext,
        stage: str,
        start: float,
        status: StageStatus,
    ) -> None:
        duration_ms = (time.perf_counter() - start) * 1000.0
        ctx.add_timing(
            StageTiming(
                stage=stage,
                duration_ms=duration_ms,
                status=status,
            )
        )
        self.metrics.record_stage(stage, duration_ms)
