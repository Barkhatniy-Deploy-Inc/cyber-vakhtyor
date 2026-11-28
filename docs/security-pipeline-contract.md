# Контракт security pipeline (BE-2 / issue #1)

Документ фиксирует вход, явные результаты и обработку отказов конвейера
защиты. Главное правило: **mock, unknown, ошибка и таймаут никогда не
превращаются в успешный `allow` защитного компонента**.

## 1. Вход

Конвейер получает `GatewayContext` со следующими значимыми полями:

| Поле | Назначение |
| --- | --- |
| `request_id` | Идентификатор запроса (санитизированный клиентский или сгенерированный) |
| `headers` | Заголовки в нижнем регистре (аутентификация, группы, `cache-control`) |
| `user_id`, `user_group` | Идентичность; при включённой аутентификации группа фиксируется credential |
| `policy` | `PolicyProfile` из резолвера (по умолчанию строгий `guest`) |
| `request` | Валидированный `ChatCompletionRequest` |
| `prompt_embedding` | Эмбеддинг промпта, вычисляется один раз на запрос |
| `decisions`, `timings` | Накопленные решения и тайминги стадий |

Бюджет времени стадии задаётся `SECURITY_STAGE_TIMEOUT_MS` (по умолчанию 150 мс).

## 2. Результаты

Каждый модуль возвращает `SecurityDecision` с явным `action`:

| `action` | Смысл | HTTP-эффект |
| --- | --- | --- |
| `allow` | Модуль явно подтвердил, что нарушений нет | запрос продолжается |
| `block` | Обнаружено нарушение, запрос отклоняется | `403` |
| `mask` | Контент изменён (PII, URL) | `200` + `X-Security-Action: masked` |
| `rate_limit` | Превышен лимит | `429` + `Retry-After` |
| `audit` | Решение зафиксировано, но запрос не блокируется (audit-режим или деградация) | запрос продолжается |

Правила:
- `allow` возвращается только при **явном** успешном решении компонента.
- Audit-режим политики даёт `audit`, а не `allow`.
- Деградация (таймаут, исключение, невалидный ответ, неизвестный результат)
  даёт `audit` с `metadata.degraded`, чтобы событие было видно в decisions и
  аудите. Такой запрос не считается «проверенным и безопасным».

## 3. Ошибки и таймауты

| Ситуация | Результат | Поведение |
| --- | --- | --- |
| Модуль бросил исключение | `audit` + `reason="module_error_fail_open"` | запрос продолжается, деградация логируется |
| Стадия превысила таймаут | `audit` + `reason="stage_timeout_fail_open"` | запрос продолжается, метрика деградации |
| Модуль вернул не-`SecurityDecision` | `audit` + `reason="invalid_decision_fail_open"` | как деградация |
| Prompt Filter: `fail_closed=true` и ML недоступен | `block` (`503`) | запрос отклоняется |
| Prompt Filter: `fail_closed=false`, ML unknown/ошибка/mock | `audit` (`ml_unknown_degraded` / `ml_error_degraded` / `ml_mock_degraded`) | запрос продолжается, деградация в аудите |
| Rate limit: RPM/семантика превышены | `rate_limit` (`429`) | заголовок `Retry-After` |
| Зависимость (Redis/ML) недоступна на `/ready` | `503`, `protection_mode="unknown"` | готовность защиты не подтверждена |

### 3.1 Fail-open vs fail-closed по модулям

| Модуль | По умолчанию | Условие fail-closed | Поведение при отказе |
| --- | --- | --- | --- |
| `policy` (резолвер) | fail-safe | — | дефолтный/strict-guest профиль + `audit` (`policy_resolve_error_default_policy`) |
| `prompt_filter` | fail-open | `policy.fail_closed=true` → `block` `503` | `audit` с `metadata.degraded` (`module_error`, `stage_timeout`, `ml_unknown`, `ml_unavailable`, `ml_mock`) |
| `pii_masking` | fail-open | `mode=block_on_secret` блокирует находки, не отказы | `audit` (`stage_timeout_fail_open` / `module_error_fail_open`) |
| `rate_limit` | fail-open | лимиты работают и без ML (контур RPM) | `audit` (`degraded_allow:*`, `invalid_decision_*`, `module_error_*`, `stage_timeout_*`) |
| `topic_rails` | fail-open | вектор + матрица тем обязательны для решения | allow обязан иметь `metadata.degraded` (`missing_embedding`, `ml_unavailable`, `invalid_embedding`); pipeline дублирует его как `audit` (`degraded_allow:<reason>`) |
| `semantic_cache` | fail-open (это оптимизация) | — | `audit` (`stage_timeout_fail_open` / `lookup_error_fail_open`), запрос идёт на upstream |
| `url_verifier` | fail-open | `action=block` при `malicious` | `audit` для `url_verdict_unknown` / `url_verdict_timeout` / `url_verdict_mock` (mock-вердикт — не доказательство безопасности) |
| upstream LLM | fail-closed | — | `502` / `504`, ответ не отдаётся клиенту |

Общее правило: **ни один отказ (unknown, ошибка, таймаут, mock, невалидный
ответ модуля) не фиксируется как `allow`** — он либо отклоняет запрос
(fail-closed), либо проходит с явным `audit`-решением и
`metadata.degraded`, либо (для allow с маркером деградации) зеркалится
в отдельное `audit`-решение (`_mirror_degraded_allow`), чтобы попасть в
`modules_triggered` аудита.

### 3.2 Ограничения по времени

- `SECURITY_STAGE_TIMEOUT_MS` (default `150` мс) — бюджет одной
  security-стадии: pre-check (prompt filter + embedding считаются
  параллельно в одном бюджете), rate limit, topic rails, cache lookup,
  mask/verify на входе и на выходе.
- Превышение не отменяет запрос: стадия прерывается `asyncio.wait_for`,
  фиксируется `audit` с `reason="stage_timeout_fail_open"` (в pre-check —
  дополнительно `security_stage_timeout`) и `StageTiming(status="timeout")`.
- `LLM_UPSTREAM_TIMEOUT_SECONDS` (default 30 с) — отдельный бюджет
  upstream; его превышение даёт `504 upstream_timeout`.
- `INTERNAL_TIMEOUT_SECONDS` (default 2 с) — бюджеты Redis/ML клиентов.

### 3.3 Соответствие результатов HTTP-статусам и кодам ошибок

| Результат конвейера | Статус | `error.code` | `X-Security-Action` |
| --- | --- | --- | --- |
| Явный allow / degraded-allow / audit | `200` | — | `allow` |
| Mask (PII/URL-redact) | `200` | — | `masked` |
| Block: secret на входе | `403` | `secret_input_blocked` | `blocked` |
| Block: prompt filter | `403` | `prompt_blocked` | `blocked` |
| Block: topic rails | `403` | `topic_blocked` | `blocked` |
| Block: unsafe output | `403` | `unsafe_output_blocked` | `blocked` |
| Block от rate limiter | `403` | `rate_limited_block` | `rate_limited` |
| Rate limit | `429` | `rate_limited` | `rate_limited` |
| Тело запроса слишком большое | `413` | `payload_too_large` | — |
| Невалидный payload | `422` | (FastAPI) | — |
| Ошибка upstream | `502` | `bad_gateway` | — |
| Таймаут upstream | `504` | `gateway_timeout` | — |
| Нет валидного API-ключа (`AUTH_MODE=api_key`) | `401` | — | — |

## 4. Готовность

`GET /health` — только liveness, всегда `200`.
`GET /ready` — три независимых факта:

- `liveness`: процесс отвечает;
- `dependencies_ready`: Redis и ML доступны;
- `protection_ready` / `protection_mode`: `enforced` только если **все**
  активные компоненты работают в реальном режиме.

Mock/heuristic-стек даёт `200` + `status="degraded"` и
`protection_ready=false`. Ошибка зависимости даёт `503`.

## 5. Аутентификация

При `AUTH_MODE=api_key` запрос без валидного `X-API-Key` отклоняется `401`
до чтения тела и до любых стадий защиты. Если auth требуется, но ключи не
сконфигурированы — `503` (fail closed). Группа из credential имеет приоритет
над заголовком `X-User-Group`.

## 6. Заголовки ответа

| Заголовок | Значения |
| --- | --- |
| `X-Request-Id` | идентификатор запроса |
| `X-Gateway-Overhead-Ms` | накладные расходы шлюза без upstream |
| `X-Cache-Status` | `HIT` / `MISS` / `BYPASS` |
| `X-Security-Action` | `allow` / `masked` / `blocked` / `rate_limited` |

## 7. Тесты

Контракт покрыт тестами: `services/tests/unit/test_pipeline_contract.py` —
по одному сценарию на каждый результат (`allow`, `block`, `mask`, unknown/
mock, ошибка модуля, таймаут `SECURITY_STAGE_TIMEOUT_MS`, отказ резолвера
политик, невалидный ответ модуля) и module-level проверки, что mock, unknown, ошибка и таймаут никогда не фиксируются как проверенный
`allow`. Дополнительно:
`services/tests/unit/test_pipeline.py`, `test_guardrails.py`,
`test_readiness.py`, `test_auth_unit.py`, `test_pii_masking.py`,
`test_semantic_cache.py` — блокировки, rate limit, mask, таймауты и
исключения модулей в сборке полного конвейера.

Видимость деградации в аудите (`AuditLogger.build_event`) обеспечивается тем,
что все отказы логируются решением `action="audit"`: поле
`modules_triggered` содержит модули с любым не-`allow` решением, поэтому
деградированный пропуск запроса попадает в аудит-поток наравне с блокировкой.
