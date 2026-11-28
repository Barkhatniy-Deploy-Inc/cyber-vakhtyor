# Этап 5 (Дополнительное №1): Semantic Cache — семантический кэш для снижения нагрузки на LLM

* **Порядок выполнения:** 5 из 8.
* **Зависимости (Preconditions):** завершён Этап 4 (работает `ctx.prompt_embedding` из `ml-inference` и пул Redis).
* **Бюджет задержки:** lookup $\le 2\text{ ms}$ (повторный похожий запрос отвечает без вызова внешней LLM за общие $10\text{--}20\text{ ms}$).
* **Покрытие OWASP LLM:** `LLM10:2025 Unbounded Consumption` + защита от кросс-пользовательской утечки контекста через кэш (`LLM02`).
* **Субагент:** `Agent-Semantic-Cache`.

---

## 1. Цель и границы этапа

### Что делаем на этом этапе
* Реализуем безопасный семантический кэш, который переиспользует уже вычисленный на Этапе 4 вектор `ctx.prompt_embedding` (0 дополнительных обращений к ML!).
* Строим быстрый векторный поиск поверх текущего `redis:7.4-alpine` + `numpy` с локальной синхронизацией по ключу версии (`scache:version:{namespace}`), чтобы lookup выполнялся за $< 2\text{ ms}$.
* Закладываем строгие **инварианты безопасности кэша**:
  * Изоляция по пространству имён: `namespace = sha256(model + user_group + sha256(system_prompt))`.
  * Запрет кэширования ответов, где сработали `PII Masking`, `Prompt Filter` или (на Этапе 6) `URL Verifier`.
  * Учёт заголовка `Cache-Control: no-cache`, высокой температуры (`temperature > 0.7`) и длины multi-turn истории.
* Подключаем `SemanticCacheService` в `SecurityPipeline` и добавляем метрики cache hit rate.

### Чего НЕ делаем на этом этапе
* Не ломаем `docker-compose.yml` обязательным переходом на Redis Stack (адаптер под RediSearch HNSW делаем опциональным за feature-флагом).

---

## 2. Затрагиваемые файлы

* `services/gateway/app/modules/semantic_cache/__init__.py`
* `services/gateway/app/modules/semantic_cache/keying.py` — вычисление безопасного `namespace`, правила кэшируемости (`is_cacheable_request`, `is_cacheable_response`).
* `services/gateway/app/modules/semantic_cache/vector_store.py` — абстракция `CacheVectorStore` + дефолтная реализация `RedisNumpyVectorStore` (и опциональный задел под RediSearch).
* `services/gateway/app/modules/semantic_cache/service.py` — `SemanticCacheService` (реализация `SemanticCacheProtocol`).
* `services/gateway/app/main.py` — подключение `SemanticCacheService`.
* `services/tests/unit/test_semantic_cache.py`.

---

## 3. Пошаговый план разработки

### Шаг 5.1. Правила изоляции и кэшируемости (`keying.py`)
1. `build_namespace(ctx: GatewayContext) -> str`:
   * Извлечь `model = ctx.request.model`, `group = ctx.user_group`.
   * Вычислить `system_hash = sha256(...)` по всем сообщениям с `role == "system"` (если их нет — `"none"`).
   * Для multi-turn диалогов (больше одного сообщения `user`/`assistant`): либо включать хэш предыдущих ходов диалога `history_hash`, либо (по настройке `cache_single_turn_only=True`) пропускать кэш для длинных диалогов, чтобы не выдавать нерелевантный ответ.
   * Вернуть `sha256(f"{model}:{group}:{system_hash}:{history_hash}")[:24]`.
2. `is_cacheable_request(ctx) -> bool`:
   * `ctx.policy.semantic_cache.enabled` истинно.
   * `ctx.prompt_embedding` не пуст.
   * Нет заголовка `Cache-Control: no-cache` / `no-store`.
   * `ctx.request.temperature` не превышает `0.7` (или `None`).
   * `ctx.request.stream` равен `False`.
3. `is_cacheable_response(ctx) -> bool`:
   * Запрос не был заблокирован.
   * В `ctx.decisions` нет ни одного события `pii_masking` (защита от утечки персонального контекста другому пользователю!).
   * В `ctx.decisions` нет вредоносных ссылок (`url_verifier` с `action in {"block", "mask"}`).

### Шаг 5.2. Быстрое векторное хранилище на `redis:7.4-alpine` (`vector_store.py`)
1. Определить интерфейс `CacheVectorStore`:
   * `search(namespace: str, vector: np.ndarray, threshold: float) -> CacheHit | None`
   * `upsert(namespace: str, entry_id: str, vector: np.ndarray, payload: dict, ttl_sec: int) -> None`
   * `clear(namespace: str | None = None) -> int`
2. Реализовать `RedisNumpyVectorStore`:
   * Ключи в Redis:
     * `scache:ver:{ns}` — целочисленная версия namespace (`INCR` при каждой записи/очистке).
     * `scache:vecs:{ns}` — `HASH` `{entry_id: packed_ts_and_float32_vector}` (ограничение LRU до $N = 500$ записей на namespace).
     * `scache:item:{ns}:{entry_id}` — JSON-ответ LLM с индивидуальным TTL `ttl_sec`.
   * **Оптимизация скорости поиска ($< 1.5\text{ ms}$):**
     * В памяти процесса `gateway` хранится локальный кэш `(cached_version, entry_ids, matrix_float32)` для каждого `ns`.
     * При `search()` делаем 1 быстрый `GET scache:ver:{ns}` ($< 0.5\text{ ms}$). Если версия совпала — считаем `scores = matrix @ vector` локально в `numpy` за $< 0.2\text{ ms}$!
     * Если найден `best_idx` с `score >= threshold` — забираем тело ответа `GET scache:item:{ns}:{best_id}`. Если ключ уже истёк по TTL — чистим `entry_id` из `scache:vecs:{ns}` и возвращаем `None` (cache miss).

### Шаг 5.3. Сервис кэширования и метрики (`service.py`)
1. `lookup(ctx)`:
   * Если `not is_cacheable_request(ctx)` -> увеличить метрику `gateway_semantic_cache_requests_total{result="bypass"}`, вернуть `None`.
   * Вызвать `vector_store.search(ns, vec, ctx.policy.semantic_cache.similarity_threshold)` (дефолт `0.92`).
   * При попадании: выставить `ctx.cache_hit = True`, `ctx.cache_similarity = hit.similarity`, увеличить `gateway_semantic_cache_requests_total{result="hit"}` и `gateway_semantic_cache_saved_llm_calls_total`, вернуть сохранённый ответ.
   * При промахе: увеличить `result="miss"`, вернуть `None`.
2. `store(ctx, response)` (вызывается в `BackgroundTasks` после ответа клиенту!):
   * Проверить `is_cacheable_request(ctx)` и `is_cacheable_response(ctx)`.
   * Записать вектор и ответ в Redis с TTL из `ctx.policy.semantic_cache.ttl_sec` (дефолт `3600s`).
   * Любые ошибки Redis перехватывать и логировать без влияния на основной поток.
3. Убедиться, что `SecurityPipeline` выставляет заголовки `X-Cache-Status` (`HIT`/`MISS`/`BYPASS`) и `X-Cache-Similarity` (при `HIT`).

---

## 4. Тестирование этапа

В `services/tests/unit/test_semantic_cache.py`:
1. Точный повтор запроса -> `HIT`, `similarity >= 0.99`, upstream LLM вызван 1 раз из 2.
2. Семантический парафраз (вектор с $\cos = 0.95$ при пороге `0.92`) -> `HIT`, `X-Cache-Status: HIT`.
3. Непохожий запрос ($\cos = 0.60$) -> `MISS`, вызывается upstream LLM.
4. **Изоляция групп (критичный security-тест):** `admin` прогревает кэш, `guest` отправляет тот же промпт -> для `guest` обязан быть `MISS`!
5. **Изоляция по `system`-промпту и `model`:** разный системный промпт или модель -> `MISS`.
6. **Запрет кэширования ответов с PII:** ответ, где сработал `PIIMasker`, НЕ попадает в Redis-кэш.
7. Заголовок `Cache-Control: no-cache` -> `BYPASS`.
8. Истечение TTL записи -> `MISS` и самоочистка устаревшего индекса.

---

## 5. Exit Gate (критерии перехода к Этапу 6)

```bash
make lint && make check && make test && make lock-check && make security
# Ручная проверка на стенде:
# 1) Первый запрос: "Как сбросить пароль от корпоративной почты?" -> X-Cache-Status: MISS
# 2) Второй запрос (парафраз): "Подскажи способ восстановления забытого пароля почты" -> X-Cache-Status: HIT, X-Gateway-Overhead-Ms < 20
```
После успешного прогона — коммит и переход к `docs/plan/06_url_verifier.md`.

---

## 6. Промпт для субагента `Agent-Semantic-Cache`

```text
Ты — субагент Agent-Semantic-Cache в проекте cyber-vakhtyor (FastAPI Gateway + Redis).
Этапы 1–4 уже завершены (реальный ctx.prompt_embedding уже вычисляется в SecurityPipeline). Сейчас выполняется строго Этап 5 по файлу docs/plan/05_semantic_cache.md.

Твоя задача:
1. В services/gateway/app/modules/semantic_cache/ реализуй:
   - keying.py: построение изолированного namespace из (model, user_group, sha256(system_prompt), history_hash) и проверки is_cacheable_request / is_cacheable_response (запрет кэширования при Cache-Control: no-cache, высокой temperature, наличии PII-событий или вредоносных ссылок).
   - vector_store.py: интерфейс CacheVectorStore и быструю реализацию RedisNumpyVectorStore поверх стандартного redis:7.4-alpine с локальным кэшем матрицы векторов и синхронизацией через scache:ver:{ns} (lookup <= 2 ms, LRU лимит, TTL на записи).
   - service.py: SemanticCacheService (реализация SemanticCacheProtocol), переиспользующий ctx.prompt_embedding без повторных вызовов ml-inference, с фоновым store и Prometheus-метриками hit/miss/bypass.
2. Подключи SemanticCacheService в services/gateway/app/main.py и проверь выставление заголовков X-Cache-Status и X-Cache-Similarity.
3. Напиши unit-тесты в services/tests/unit/test_semantic_cache.py (exact hit, paraphrase hit, miss, изоляция групп/моделей/system-промпта, запрет кэширования ответов с PII, no-cache bypass, TTL expiration).
4. Проверь make lint, make check, make test, make lock-check, make security.
```