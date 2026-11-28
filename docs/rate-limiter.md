# Rate Limiter (DATA-2)
- `RedisRateLimiter` не подключён к HTTP middleware `gateway` и не выдаёт 429 сам по себе.
- Контракт `check() -> RateLimitDecision(allowed, status, retry_after_seconds, remaining)` различает `allowed`, `denied` (429 + `Retry-After`), `backend_error` (503 при `fail_closed=True`; `fail_closed=False` — демо-режим). Некорректный `eval`, `OOM` и `PTTL<=0` в `fail_closed=True` возвращают `allowed=False`.
