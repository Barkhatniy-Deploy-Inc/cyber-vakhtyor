# Контракты Redis и политика хранения (DATA-1)

## 1. Назначение и ограничения
- **Redis (`redis:7.4-alpine`)** — общее хранилище состояния Rate Limiter и временного кэша (Cache-Aside). **PostgreSQL не используется.**
- Ключи, значения, промпты и секреты никогда не логируются и не попадают в исключения.

## 2. Ключи и изоляция
Шаблон `build_redis_key(env, namespace, subject, key)`: `cv:{env}:{namespace}:{subject_hash}:{key_hash}` (`SHA-256[:32]`, домены `rl`, `cache`, `vec`). Служебные ключи LRU: `cv:{env}:cache:_lru` и `cv:{env}:cache:_seq`.

## 3. Политика памяти (`noeviction` вместо `volatile-lru`)
Так как и `cache`, и `rl` имеют TTL, политика `volatile-lru` могла бы вытеснить ключи `rl` и сбросить лимиты. Поэтому:
1. В `docker-compose.yml` заданы `--maxmemory 128mb --maxmemory-policy noeviction` (ключи `rl` никогда не вытесняются).
2. Кэш ограничен на уровне приложения (`MAX_CACHE_ENTRIES=512`, `MAX_CACHE_VALUE_BYTES=65536`, <= 32 МБ) и вытесняет по LRU в Lua только `cv:{env}:cache:*`.
3. При `OOM` Redis возвращает `RedisError`, которую лимитер (`fail_closed=True`) переводит в `status="backend_error", allowed=False`.

## 4. Контракты для Backend
- **Rate Limiter (`DATA-2`):** `check() -> RateLimitDecision(allowed, status, retry_after_seconds, remaining)` различает `"allowed"`, `"denied"` (`HTTP 429` + `Retry-After`) и `"backend_error"` (`HTTP 503` + `Retry-After`). Не подключён к HTTP middleware `gateway`.
- **Cache (`DATA-3`):** `get()` возвращает `None` только при Cache Miss; при ошибке Redis `get()` и `set()` выбрасывают `CacheBackendError`.
