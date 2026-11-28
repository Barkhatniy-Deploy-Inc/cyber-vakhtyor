"""Prometheus metrics for the gateway pipeline."""

from __future__ import annotations

from prometheus_client import CollectorRegistry, Counter, Histogram


class GatewayMetrics:
    """Metrics registry scoped to one application instance.

    A dedicated registry keeps unit tests isolated and lets the application
    expose its own metrics alongside the default process metrics.
    """

    def __init__(self, registry: CollectorRegistry | None = None) -> None:
        self.registry = registry or CollectorRegistry()
        self.http_requests_total = Counter(
            "gateway_http_requests_total",
            "Gateway HTTP requests",
            ("method", "route", "status"),
            registry=self.registry,
        )
        self.http_request_duration_seconds = Histogram(
            "gateway_http_request_duration_seconds",
            "Gateway HTTP request duration",
            ("method", "route", "status"),
            registry=self.registry,
        )
        self.dependency_checks_total = Counter(
            "gateway_dependency_checks_total",
            "Completed dependency checks by result",
            ("dependency", "result"),
            registry=self.registry,
        )
        for dependency in ("redis", "ml_inference"):
            for result in ("success", "failure"):
                self.dependency_checks_total.labels(
                    dependency=dependency, result=result
                )
        self.stage_duration_seconds = Histogram(
            "gateway_stage_duration_seconds",
            "Gateway pipeline stage duration",
            ("stage",),
            registry=self.registry,
        )
        self.overhead_seconds = Histogram(
            "gateway_overhead_seconds",
            "Gateway orchestration overhead excluding upstream LLM latency",
            registry=self.registry,
        )
        self.security_actions_total = Counter(
            "gateway_security_actions_total",
            "Security module decisions",
            ("module", "action"),
            registry=self.registry,
        )
        self.ratelimit_hits_total = Counter(
            "gateway_ratelimit_hits_total",
            "Semantic or classic rate-limit decisions by contour",
            ("contour",),
            registry=self.registry,
        )
        self.ratelimit_degraded_total = Counter(
            "gateway_ratelimit_degraded_total",
            "Rate limiter degraded-mode events",
            ("reason",),
            registry=self.registry,
        )
        self.semantic_cache_requests_total = Counter(
            "gateway_semantic_cache_requests_total",
            "Semantic cache lookups by result",
            ("result",),
            registry=self.registry,
        )
        self.semantic_cache_saved_llm_calls_total = Counter(
            "gateway_semantic_cache_saved_llm_calls_total",
            "LLM calls avoided by semantic cache hits",
            registry=self.registry,
        )
        try:
            self.pii_masked_total = Counter(
                "gateway_pii_masked_total",
                "PII and secret values masked by entity type",
                ("entity_type",),
                registry=self.registry,
            )
        except ValueError:
            self.pii_masked_total = self.registry._names_to_collectors[
                "gateway_pii_masked_total"
            ]

    def observe_http(
        self,
        *,
        method: str,
        route: str,
        status: int,
        duration_seconds: float,
    ) -> None:
        labels = {"method": method, "route": route, "status": str(status)}
        self.http_requests_total.labels(**labels).inc()
        self.http_request_duration_seconds.labels(**labels).observe(duration_seconds)

    def observe_dependency(self, dependency: str, healthy: bool) -> None:
        self.dependency_checks_total.labels(
            dependency=dependency,
            result="success" if healthy else "failure",
        ).inc()

    def record_stage(self, stage: str, duration_ms: float) -> None:
        self.stage_duration_seconds.labels(stage=stage).observe(
            max(0.0, duration_ms) / 1000.0
        )

    def observe_overhead(self, duration_seconds: float) -> None:
        self.overhead_seconds.observe(max(0.0, duration_seconds))

    def record_security_action(self, module: str, action: str) -> None:
        self.security_actions_total.labels(module=module, action=action).inc()

    def record_ratelimit_hit(self, contour: str) -> None:
        self.ratelimit_hits_total.labels(contour=contour).inc()

    def record_ratelimit_degraded(self, reason: str) -> None:
        self.ratelimit_degraded_total.labels(reason=reason).inc()
