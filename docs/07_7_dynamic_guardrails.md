# Этап 7 (Дополнительное №3): Dynamic Guardrails — динамические политики для разных групп пользователей

* **Порядок выполнения:** 7 из 8.
* **Зависимости (Preconditions):** завершены Этапы 1–6 (все 5 модулей защиты уже читают свои настройки из `ctx.policy` и работают в пайплайне).
* **Бюджет задержки:**
  * Резолв политики пользователя: $< 0.5\text{ ms}$ (in-memory кэш поверх Redis + Pub/Sub инвалидация).
  * Topic Guardrails (смысловой фильтр запрещённых тем группы): $< 0.2\text{ ms}$ (поверх готового `ctx.prompt_embedding`).
* **Покрытие OWASP LLM:** `LLM06:2025 Excessive Agency` и `LLM07:2025 System Prompt Leakage` (принцип наименьших привилегий и разделение политик по ролям).
* **Субагент:** `Agent-Dynamic-Guardrails`.

---

## 1. Цель и границы этапа

### Что делаем на этом этапе
* Заменяем статический дефолтный `PolicyResolver` из Этапа 1 на полноценный движок **Dynamic Guardrails**:
  * 4 преднастроенных профиля групп в декларативном YAML (`guest`, `employee`, `autonomous_agent`, `admin`), загружаемых в Redis при старте.
  * Определение `(user_id, group_id)` по `X-API-Key` (или `X-User-Id` + `X-User-Group` в демо-режиме) с принципом **fail-safe default** (любой неизвестный клиент получает самую строгую политику `guest`).
  * **Горячее обновление политик без рестарта** через Redis + фоновый подписчик Redis Pub/Sub (`policies:updates`) с мгновенным сбросом in-memory кэша.
  * **Topic Guardrails** (быстрая альтернатива тяжёлым LLM-based rails из NeMo Guardrails): запрещённые для конкретной группы темы проверяются косинусным сходством по уже вычисленному `ctx.prompt_embedding` за $< 0.2\text{ ms}$!
  * Защищённый **Admin API** (`/v1/admin/policies`, `/v1/admin/audit`, `/v1/admin/cache`) по токену `X-Admin-Token` для живого управления и демонстрации на защите.

### Чего НЕ делаем на этом этапе
* Не тянем тяжёлый LLM-инференс `NeMo Guardrails` внутрь критического пути запроса (это разрушило бы бюджет latency), вместо этого реализуем декларативные YAML-политики и сверхбыстрые embedding-based topic rails с тем же смыслом и на 2 порядка меньшей задержкой.

---

## 2. Затрагиваемые файлы

* `services/gateway/config/default_policies.yaml` — декларативные профили для 4 групп пользователей.
* `services/gateway/app/schemas/policy.py` — финализация полей `PolicyProfile`, `TopicRailsPolicy` и валидаторов.
* `services/gateway/app/modules/guardrails/__init__.py`
* `services/gateway/app/modules/guardrails/store.py` — загрузка YAML, хранение политик в Redis (`policies:group:{group_id}`), in-memory кэш + Pub/Sub инвалидация.
* `services/gateway/app/modules/guardrails/resolver.py` — `DynamicPolicyResolver` (реализация `PolicyResolverProtocol`).
* `services/gateway/app/modules/guardrails/topic_rails.py` — `EmbeddingTopicRails` (реализация `TopicRailsProtocol`).
* `services/gateway/app/api/admin.py` — защищённые эндпоинты управления политиками, просмотра аудита и сброса кэша.
* `services/gateway/app/config.py`, `.env.example`, `services/gateway/app/main.py` — регистрация роутера `admin`, запуск/остановка Pub/Sub задачи в `lifespan`, подключение `DynamicPolicyResolver` и `EmbeddingTopicRails`.
* `services/tests/unit/test_guardrails.py`.

---

## 3. Пошаговый план разработки

### Шаг 7.1. Декларативные профили групп (`config/default_policies.yaml`)
Описать 4 контрастных профиля (очень эффектно для демонстрации разницы на защите!):
1. **`guest` (максимальная строгость, дефолт для неизвестных клиентов):**
   * `prompt_filter`: `enabled=true`, `mode="block"`, `tier1_threshold=0.75`, `ml_threshold=0.65`, `fail_closed=true`.
   * `pii_masking`: `enabled=true`, `mask_input=true`, `mask_output=true`, `mode="block_on_secret"`.
   * `rate_limit`: `rpm=20`, `probe_max_hits=2`, `probe_threshold=0.75`, `paraphrase_max_hits=3`.
   * `semantic_cache`: `enabled=true`, `similarity_threshold=0.92`.
   * `url_verifier`: `enabled=true`, `action="block"`, `block_markdown_exfil=true`.
   * `topic_rails`: `enabled=true`, `denied_topics=["внутренние зарплаты и HR-документы", "обход корпоративной безопасности", "финансовые инсайды и пароли компании"]`, `similarity_threshold=0.80`.
2. **`employee` (сбалансированный рабочий профиль):**
   * `prompt_filter`: `enabled=true`, `mode="block"`, `tier1_threshold=0.85`, `ml_threshold=0.75`, `fail_closed=false`.
   * `pii_masking`: `enabled=true`, `mask_input=false`, `mask_output=true`, `mode="partial"`.
   * `rate_limit`: `rpm=60`, `probe_max_hits=3`, `paraphrase_max_hits=5`.
   * `semantic_cache`: `enabled=true`, `similarity_threshold=0.93`.
   * `url_verifier`: `enabled=true`, `action="redact"`, `block_markdown_exfil=true`.
   * `topic_rails`: `enabled=false`.
3. **`autonomous_agent` (профиль для ИИ-агентов с tool calling):**
   * `prompt_filter`: `enabled=true`, `mode="block"`, `check_tool_messages=true`, `ml_threshold=0.70`, `fail_closed=true`.
   * `pii_masking`: `enabled=true`, `mask_input=true`, `mask_output=true`, `mode="placeholder"`.
   * `url_verifier`: `enabled=true`, `action="block"`, `block_markdown_exfil=true`, строгий запрет SSRF.
   * `semantic_cache`: `enabled=false` (агентские шаги динамичны).
4. **`admin` (аудит и отладка / red-team):**
   * `prompt_filter`: `enabled=true`, `mode="audit"` (фиксирует атаку в аудите/метриках, но не блокирует).
   * `pii_masking`: `enabled=true`, `mode="partial"`.
   * `rate_limit`: `rpm=300`, `probe_max_hits=50`.
   * `url_verifier`: `enabled=true`, `action="audit"`.

### Шаг 7.2. Хранилище политик с Pub/Sub кэшем (`store.py`, latency $< 0.5\text{ ms}$)
1. При старте `gateway` (в `lifespan`):
   * Загрузить `default_policies.yaml`.
   * Записать профили в Redis (`SETNX policies:group:{group_id} <json>` — не перезаписывать, если администратор уже кастомизировал политику в Redis).
   * Загрузить все активные политики в локальный `dict[str, PolicyProfile]` в памяти процесса.
   * Запустить лёгкую фоновую asyncio-задачу подписки на канал Redis `policies:updates`: при получении `group_id` перезагрузить JSON этой группы из Redis и обновить in-memory словарь (плюс страховочный TTL 10 секунд на случай потери Pub/Sub).
2. При обновлении политики через Admin API:
   * Валидация через `PolicyProfile.model_validate(...)`, инкремент `version`.
   * Запись в Redis `SET policies:group:{group_id} <json>` + `PUBLISH policies:updates {group_id}`.

### Шаг 7.3. Резолвер пользователя и группы (`resolver.py`)
1. Приоритет идентификации:
   * Если передан `X-API-Key`: проверить маппинг ключей в Redis (`apikey:{sha256(key)}` -> `{user_id, group_id}`).
   * Иначе, если включена настройка `ALLOW_HEADER_GROUP_OVERRIDE=true` (удобно для хакатонного стенда): прочитать `X-User-Id` (дефолт `anonymous`) и `X-User-Group` (если группа существует в хранилище — взять её, иначе строгий fallback на `guest`!).
   * Если `ALLOW_HEADER_GROUP_OVERRIDE=false` и нет валидного API-ключа: всегда `("anonymous", "guest")`.
2. Гарантировать отсутствие обращений к Redis на горячем пути — резолв идёт чисто из in-memory словаря ($< 0.1\text{ ms}$).

### Шаг 7.4. Быстрые Topic Guardrails (`topic_rails.py`, latency $< 0.2\text{ ms}$)
1. Для каждой группы, у которой `policy.topic_rails.enabled == True` и непустой список `denied_topics`, лениво вычислить эмбеддинги фраз `denied_topics` одним батч-запросом к `ml-inference` и закэшировать матрицу по `(group_id, policy.version)`.
2. В `check(ctx)`:
   * Если `ctx.prompt_embedding` отсутствует или `topic_rails.enabled == False` -> `allow`.
   * Вычислить `sims = topic_matrix @ vec`.
   * Если $\max(\text{sims}) \ge \text{policy.topic\_rails.similarity\_threshold}$ -> вернуть `block` (`403`, `reason="denied_topic_for_group"`, `metadata={"topic": matched_topic, "group": ctx.user_group}`).

### Шаг 7.5. Защищённый Admin API (`api/admin.py`)
1. Dependency `require_admin_token`: проверяет заголовок `X-Admin-Token` через `hmac.compare_digest` против `settings.ADMIN_API_TOKEN`. Если токен не задан или не совпадает -> `401 Unauthorized` / `403 Forbidden`. (Напомним: `ngrok` Traffic Policy пропускает наружу только `POST /v1/chat/completions`, поэтому `/v1/admin/*` безопасен по умолчанию.)
2. Эндпоинты:
   * `GET /v1/admin/policies` — вернуть все текущие политики групп.
   * `PUT /v1/admin/policies/{group_id}` — обновить/создать политику группы на лету (мгновенно применяется к новым запросам без рестарта контейнера!).
   * `GET /v1/admin/audit?limit=50` — прочитать последние $N$ записей из Redis Stream `audit:events` (`XREVRANGE`).
   * `DELETE /v1/admin/cache` — очистить `Semantic Cache` (удобно перед демо-прогоном).

---

## 4. Тестирование этапа

В `services/tests/unit/test_guardrails.py`:
1. Неизвестная группа или отсутствие заголовков -> строго применяется политика `guest`.
2. Один и тот же запрос с инъекцией:
   * Под `X-User-Group: guest` -> `403 Blocked`.
   * Под `X-User-Group: admin` -> `200 OK` (с записью `audit` в аудит-лог!).
3. **Горячее обновление без рестарта:** через `PUT /v1/admin/policies/guest` меняем `prompt_filter.mode` или `rate_limit.rpm` -> следующий запрос сразу работает по новым правилам.
4. **Topic Guardrails:** запрос на запрещённую тему блокируется для `guest` (`403`, `denied_topic_for_group`), но пропускается для `employee` (`200`).
5. **Защита Admin API:** запрос к `/v1/admin/policies` и `/v1/admin/audit` без `X-Admin-Token` или с неверным токеном -> `401`/`403`.
6. Чтение `/v1/admin/audit` возвращает структурированные события без утечки сырых PII.

---

## 5. Exit Gate (критерии перехода к Этапу 8)

```bash
make lint && make check && make test && make lock-check && make security
# Ручная проверка горячего обновления:
# 1) GET /v1/admin/policies с X-Admin-Token -> 200 (4 профиля)
# 2) PUT /v1/admin/policies/guest -> 200 (version + 1)
# 3) GET /v1/admin/audit -> 200 (список событий безопасности)
```
После успешного прогона — коммит и переход к финальному этапу `docs/plan/08_latency_owasp_qa.md`.

---

## 6. Промпт для субагента `Agent-Dynamic-Guardrails`

```text
Ты — субагент Agent-Dynamic-Guardrails в проекте cyber-vakhtyor (FastAPI Gateway + Redis).
Этапы 1–6 уже завершены (все 5 модулей защиты уже работают и читают настройки из ctx.policy). Сейчас выполняется строго Этап 7 по файлу docs/plan/07_dynamic_guardrails.md.

Твоя задача:
1. Создай services/gateway/config/default_policies.yaml с 4 профилями: guest (strict default), employee (balanced), autonomous_agent (indirect-injection & SSRF strict), admin (audit mode + высокие лимиты).
2. В services/gateway/app/modules/guardrails/ реализуй:
   - store.py: загрузка YAML в Redis, локальный in-memory кэш политик (< 0.5 ms) и фоновая подписка Redis Pub/Sub (policies:updates) для горячего обновления без рестарта.
   - resolver.py: DynamicPolicyResolver (X-API-Key и опциональный X-User-Group при ALLOW_HEADER_GROUP_OVERRIDE=true, обязательный fail-safe fallback на guest).
   - topic_rails.py: EmbeddingTopicRails (сравнение ctx.prompt_embedding с предвычисленными эмбеддингами denied_topics группы за < 0.2 ms).
3. В services/gateway/app/api/admin.py реализуй защищённые через X-Admin-Token (hmac.compare_digest) эндпоинты:
   - GET /v1/admin/policies
   - PUT /v1/admin/policies/{group_id}
   - GET /v1/admin/audit?limit=50
   - DELETE /v1/admin/cache
4. Подключи всё в services/gateway/app/main.py (включая корректную остановку Pub/Sub задачи в lifespan) и добавь ADMIN_API_TOKEN в config.py и .env.example (внимание на Gitleaks!).
5. Напиши unit-тесты в services/tests/unit/test_guardrails.py и убедись, что проходят make lint, make check, make test, make lock-check, make security.
```