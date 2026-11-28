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
| Prompt Filter: `fail_closed=false` | Tier-1 fallback; при срабатывании — `block`/`audit` | иначе `allow` с явным reason |
| Rate limit: RPM/семантика превышены | `rate_limit` (`429`) | заголовок `Retry-After` |
| Зависимость (Redis/ML) недоступна на `/ready` | `503`, `protection_mode="unknown"` | готовность защиты не подтверждена |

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

Контракт покрыт тестами: `services/tests/unit/test_pipeline.py`,
`test_guardrails.py`, `test_readiness.py`, `test_auth_unit.py`,
`test_pii_masking.py`, `test_semantic_cache.py` — успешные решения, блокировки,
mask, rate limit, таймауты, исключения модулей и mock/unknown-деградации.
