# Gateway metrics: short guide

## Where to look

- `GET /metrics` is the machine-readable Prometheus scrape format. It is not a human dashboard.
- For a dashboard-like view, start the optional collector with `make observability-up`, then open `http://127.0.0.1:9090/graph` and select **Table**. Prometheus is intentionally bound to loopback only.
- Send some traffic first (`make demo` or use the chat UI). Counters and latency histograms are meaningful after requests arrive.

## Metric groups

| Group | Metrics | How to explain them |
| --- | --- | --- |
| Traffic and errors | `gateway_http_requests_total` | How many HTTP requests reached each fixed route and status. Compare 2xx with 4xx/5xx. |
| Request latency | `gateway_http_request_duration_seconds` | End-to-end HTTP response time. `_count` is observations, `_sum` is total seconds, `_bucket` enables percentiles such as p95. |
| Dependencies | `gateway_dependency_checks_total` | Successful/failed Redis and ML readiness probes. It updates when `/ready` is called. |
| Pipeline time | `gateway_stage_duration_seconds`, `gateway_overhead_seconds` | Per-stage processing time; overhead excludes time spent waiting for the upstream LLM. Values are seconds. |
| Security decisions | `gateway_security_actions_total` | Counts allow, block, mask, audit and rate-limit decisions by module. No prompt text is recorded. |
| Rate limiting | `gateway_ratelimit_hits_total`, `gateway_ratelimit_degraded_total` | Rate-limit decisions by contour and cases where the limiter degraded. |
| Cache | `gateway_semantic_cache_requests_total`, `gateway_semantic_cache_saved_llm_calls_total` | Cache hit/miss/bypass/error totals and upstream calls avoided by hits. |
| Data masking | `gateway_pii_masked_total` | Number of values masked by entity category. It does not contain the values themselves. |
| Process resources | `process_resident_memory_bytes`, `process_cpu_seconds_total` | Gateway process RSS memory and accumulated CPU time; these are not whole-container or whole-host measurements. |

## Fast presentation

1. Run `make demo` to produce safe example traffic.
2. Open `/graph`, select `gateway_http_requests_total`, and click **Execute**: explain it as request count, split by route/status.
3. Select `gateway_security_actions_total`: explain the security pipeline decisions.
4. Select `gateway_semantic_cache_requests_total`: show hit/miss outcomes.
5. Select `gateway_http_request_duration_seconds_bucket`; use a p95 query only after enough traffic has been generated.

Example PromQL for error percentage over five minutes:

```promql
100 * sum(rate(gateway_http_requests_total{status=~"5.."}[5m]))
  / clamp_min(sum(rate(gateway_http_requests_total[5m])), 1e-9)
```

Example PromQL for p95 chat latency:

```promql
histogram_quantile(0.95,
  sum by (le) (rate(gateway_http_request_duration_seconds_bucket{
    route="/v1/chat/completions"
  }[5m])))
```

Avoid labels with user IDs, tokens, prompts, request bodies, or arbitrary URLs: they can leak data and create unbounded time series.
