"""Three-contour semantic rate limiter.

* Contour A (anchor probing) detects a series of paraphrased attempts to pull
  the system prompt out.
* Contour B (paraphrase window) detects semantic flooding / repeated probing.
* Contour C (classic RPM) always protects the gateway, even when embeddings are
  unavailable.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from typing import Any

import numpy as np

from ...schemas.context import GatewayContext, SecurityDecision
from .anchors import AnchorMatrix, l2_normalize
from .store import RPM_WINDOW_SECONDS, SemanticRateLimitStore

logger = logging.getLogger("gateway.semantic_ratelimit")


class SemanticRateLimiterService:
    """Implementation of ``SemanticRateLimiterProtocol``."""

    def __init__(
        self,
        redis: Any,
        ml_client: Any | None = None,
        *,
        anchors: AnchorMatrix | None = None,
        anchor_matrix: AnchorMatrix | None = None,
        metrics: Any | None = None,
        clock: Callable[[], float] | None = None,
        store: SemanticRateLimitStore | None = None,
        history_limit: int = 20,
    ) -> None:
        self.redis = getattr(redis, "client", redis)
        self.ml_client = ml_client
        self.anchors = anchors or anchor_matrix or AnchorMatrix(ml_client)
        self.metrics = metrics
        self.clock = clock or time.time
        self.store = store or SemanticRateLimitStore(
            self.redis, history_limit=history_limit
        )

    async def check_and_record(self, ctx: GatewayContext) -> SecurityDecision:
        policy = ctx.policy.rate_limit
        if not policy.enabled:
            return self._allow("disabled")

        now = float(self.clock())
        rpm_limit = max(1, int(policy.requests_per_minute))
        state = await self.store.read_state(
            ctx.user_id,
            now,
            rpm_window_sec=RPM_WINDOW_SECONDS,
            probe_window_sec=policy.probe_window_sec,
            history_limit=policy.history_limit,
        )

        # Contour C is deliberately first: it must work without any ML/vector.
        if state.rpm_count >= rpm_limit:
            self._hit("rpm")
            return self._rate_limit(
                "rpm_limit_exceeded",
                retry_after=RPM_WINDOW_SECONDS,
                remaining=0,
                limit=rpm_limit,
                contour="rpm",
            )

        vector = self._query_vector(ctx.prompt_embedding)
        if vector is None:
            self._degraded("missing_embedding")
            await self._record(
                ctx,
                now,
                vector=None,
                probe_hit=False,
            )
            return self._allow(
                "embedding_unavailable",
                metadata={
                    "remaining": max(0, rpm_limit - state.rpm_count - 1),
                    "degraded": "missing_embedding",
                },
            )

        anchor_matrix = await self._anchor_matrix()
        probe_hit, probe_score = self._probe(
            anchor_matrix, vector, float(policy.probe_threshold)
        )
        probe_count = state.probe_count + (1 if probe_hit else 0)
        similar_count, paraphrase_score = self._paraphrase_count(
            state.history,
            vector,
            now,
            float(policy.paraphrase_threshold),
            int(policy.paraphrase_window_sec),
        )

        decision: SecurityDecision | None = None
        if probe_hit and probe_count >= int(policy.probe_max_hits):
            self._hit("probe")
            decision = self._rate_limit(
                "semantic_prompt_extraction_rate_limit",
                retry_after=int(policy.probe_window_sec),
                remaining=0,
                score=probe_score,
                limit=int(policy.probe_max_hits),
                contour="probe",
            )
        elif similar_count >= int(policy.paraphrase_max_hits):
            self._hit("paraphrase")
            decision = self._rate_limit(
                "semantic_paraphrase_rate_limit",
                retry_after=int(policy.paraphrase_window_sec),
                remaining=0,
                score=paraphrase_score,
                limit=int(policy.paraphrase_max_hits),
                contour="paraphrase",
            )

        # Record even a blocked attempt: it keeps the sliding windows honest
        # for a client that immediately retries with another paraphrase.
        await self._record(
            ctx,
            now,
            vector=vector,
            probe_hit=probe_hit,
        )
        if decision is not None:
            return decision
        within_metadata: dict[str, Any] = {
            "remaining": max(0, rpm_limit - state.rpm_count - 1),
            "probe_score": probe_score,
            "similar_count": similar_count,
        }
        if anchor_matrix is None:
            # Probe contour could not run: the allow is real for contours B/C
            # but degraded for anchor probing, so mark it for the audit trail.
            within_metadata["degraded"] = "anchor_unavailable"
        return self._allow("within_limits", metadata=within_metadata)

    async def _anchor_matrix(self) -> np.ndarray | None:
        try:
            return await self.anchors.get()
        except Exception:  # noqa: BLE001 - anchors degrade fail-open
            logger.warning('{"event":"semantic_ratelimit_anchor_unavailable"}')
            self._degraded("anchor_unavailable")
            return None

    def _probe(
        self,
        anchor_matrix: np.ndarray | None,
        vector: np.ndarray,
        threshold: float,
    ) -> tuple[bool, float | None]:
        if anchor_matrix is None:
            return False, None
        if anchor_matrix.ndim != 2 or anchor_matrix.shape[1] != vector.size:
            self._degraded("dimension_mismatch")
            return False, None
        similarities = anchor_matrix @ vector
        if similarities.size == 0:
            return False, None
        score = float(np.max(similarities))
        return score >= threshold, score

    def _paraphrase_count(
        self,
        history: list[tuple[float, np.ndarray]],
        vector: np.ndarray,
        now: float,
        threshold: float,
        window_seconds: int,
    ) -> tuple[int, float | None]:
        count = 0
        best: float | None = None
        for timestamp, historical in history:
            if now - timestamp > window_seconds:
                continue
            if historical.size != vector.size:
                continue
            normalized = l2_normalize(historical)
            if normalized is None:
                continue
            similarity = float(np.dot(normalized, vector))
            if best is None or similarity > best:
                best = similarity
            if similarity >= threshold:
                count += 1
        return count, best

    async def _record(
        self,
        ctx: GatewayContext,
        now: float,
        *,
        vector: np.ndarray | None,
        probe_hit: bool,
    ) -> None:
        try:
            await self.store.record_request(
                ctx.user_id,
                ctx.request_id,
                now,
                vector=vector,
                probe_hit=probe_hit,
                probe_window_sec=ctx.policy.rate_limit.probe_window_sec,
                paraphrase_window_sec=(ctx.policy.rate_limit.paraphrase_window_sec),
                history_limit=ctx.policy.rate_limit.history_limit,
            )
        except Exception:  # noqa: BLE001 - write trouble must not hide a block
            logger.warning('{"event":"semantic_ratelimit_record_failed"}')

    @staticmethod
    def _query_vector(embedding: Any) -> np.ndarray | None:
        if embedding is None:
            return None
        return l2_normalize(embedding)

    def _hit(self, contour: str) -> None:
        record = getattr(self.metrics, "record_ratelimit_hit", None)
        if record is not None:
            record(contour)

    def _degraded(self, reason: str) -> None:
        record = getattr(self.metrics, "record_ratelimit_degraded", None)
        if record is not None:
            record(reason)

    @staticmethod
    def _allow(
        reason: str, *, metadata: dict[str, Any] | None = None
    ) -> SecurityDecision:
        return SecurityDecision(
            module="rate_limit",
            action="allow",
            reason=reason,
            metadata=metadata or {},
        )

    @staticmethod
    def _rate_limit(
        reason: str,
        *,
        retry_after: int,
        remaining: int,
        score: float | None = None,
        limit: int | None = None,
        contour: str,
    ) -> SecurityDecision:
        return SecurityDecision(
            module="rate_limit",
            action="rate_limit",
            reason=reason,
            score=score,
            http_status=429,
            metadata={
                "retry_after": retry_after,
                "remaining": remaining,
                "limit": limit,
                "contour": contour,
            },
        )


__all__ = ["SemanticRateLimiterService"]
