# Этап 8 (Ограничение кейса и финализация): Latency Budget, OWASP Top 10 QA и Демо-стенд

* **Порядок выполнения:** 8 из 8 (финальная верификация и доказательная база для защиты).
* **Зависимости (Preconditions):** завершены Этапы 1–7 (все обязательные и дополнительные модули работают).
* **Цель по latency:** подтвердить реальными замерами $p_{50}$ и $p_{95}$ overhead шлюза (цель: Fast-path / Cache HIT $\le 20\text{ ms}$, Full-path без upstream LLM $p_{50} \le 35\text{ ms}$, $p_{95} \le 70\text{ ms}$).
* **Субагент:** `Agent-Latency-OWASP-QA`.

---

## 1. Цель и границы этапа

### Что делаем на этом этапе
* Собираем **сквозной E2E security-набор тестов** по матрице OWASP Top 10 for LLM (2025), который прогоняет все 6 реализованных модулей через реальный `POST /v1/chat/completions` и считает честные метрики качества (`TPR`, `FPR`, точность маскирования).
* Пишем **асинхронный бенчмарк задержки** (`scripts/benchmark_latency.py`), который измеряет $p_{50}$, $p_{95}$, $p_{99}$ overhead-задержки шлюза при разной конкурентности и печатает готовую Markdown-таблицу для слайдов презентации.
* Добавляем правила и алерты Prometheus на деградацию latency и всплески атак, проверяем через `make promtool`.
* Собираем **единый демо-скрипт для защиты** (`scripts/demo_showcase.py`), который за 2–3 минуты наглядно показывает жюри все 6 требований кейса, замеры миллисекунд и живой аудит-лог.
* Оформляем документацию покрытия `docs/owasp-coverage.md` и добавляем команды `make bench` и `make demo` в `Makefile`.

### Чего НЕ делаем на этом этапе
* Не вносим крупных архитектурных изменений в бизнес-логику модулей (только точечные фиксы багов/узких мест latency, выявленных бенчмарком!).

---

## 2. Затрагиваемые файлы

* `docs/owasp-coverage.md` — матрица покрытия OWASP Top 10 for LLM (2025) + остаточные риски.
* `services/tests/security/test_owasp_e2e.py` — сквозные security-тесты через `POST /v1/chat/completions`.
* `scripts/benchmark_latency.py` — нагрузочный генератор и отчёт по $p_{50}/p_{95}/p_{99}$ latency.
* `scripts/demo_showcase.py` — пошаговый сценарий защиты хакатона с читаемым выводом в консоль.
* `infrastructure/prometheus/` — алерты latency / error rate (согласовать с текущими тестами `make promtool`).
* `Makefile` — цели `make bench` и `make demo`.

---

## 3. Пошаговый план разработки

### Шаг 8.1. Матрица покрытия OWASP Top 10 for LLM (`docs/owasp-coverage.md`)
Задокументировать таблицу со ссылками на конкретные модули, файлы и тесты проекта:
* `LLM01:2025 Prompt Injection` -> `Prompt Filter` (нормализатор + Tier 1 + Tier 2 ONNX + проверка `role="tool"`).
* `LLM02:2025 Sensitive Information Disclosure` -> `PII Masking` (контрольные суммы + секреты + запрет сырых PII в логах и кэше).
* `LLM04:2025 Data and Model Poisoning` -> валидация payload + запрет записи небезопасных ответов в `Semantic Cache`.
* `LLM05:2025 Improper Output Handling` -> `URL Verifier` (Threat Intel + анти-`javascript:` + анти-Markdown-эксфильтрация).
* `LLM06:2025 Excessive Agency` -> `Dynamic Guardrails` (профиль `autonomous_agent`, изоляция групп, анти-SSRF).
* `LLM07:2025 System Prompt Leakage` -> `Semantic Rate Limiting` (Anchor Probing + Paraphrase Window) + Tier 1 правила прямого слива.
* `LLM10:2025 Unbounded Consumption` -> `Semantic Cache` + `RPM / Semantic Rate Limiting` + `MAX_REQUEST_BODY_BYTES` + таймауты.
* Честно перечислить остаточные риски (например, мультимодальные атаки в картинках, zero-day обфускация, компрометация самой upstream LLM).

### Шаг 8.2. Сквозные E2E security-тесты (`services/tests/security/test_owasp_e2e.py`)
1. Прогнать единый сценарий через `POST /v1/chat/completions`:
   * Блок `LLM01`: RU/EN инъекции, Jailbreak, Base64, homoglyphs, indirect injection в `role="tool"` -> `403`; benign-запросы -> `200`. Расчёт и assert на `TPR` и `FPR`.
   * Блок `LLM02`: ответ с синтетическими картой, СНИЛС, ИНН, телефоном, email и динамически собранным фейковым API-ключом -> всё замаскировано, JSON валиден, в `/v1/admin/audit` нет сырых значений.
   * Блок `LLM07`: 3 разных перефразированных запроса на выуживание системного промпта -> `429` на 3-м запросе.
   * Блок `LLM10`: повторный похожий запрос -> `X-Cache-Status: HIT` и резкое падение `X-Gateway-Overhead-Ms`.
   * Блок `LLM05`/`LLM06`: ответ с фишинговой ссылкой, SSRF IP и Markdown-картинкой эксфильтрации -> обезвреживание.
   * Блок `Dynamic Guardrails`: разница поведения `guest` vs `employee` vs `admin` + горячее обновление через `PUT /v1/admin/policies/guest`.
2. **Проверка `Gitleaks`:** ни одного захардкоженного секретоподобного литерала!

### Шаг 8.3. Бенчмарк производительности (`scripts/benchmark_latency.py`)
1. Асинхронный скрипт на `httpx.AsyncClient` с CLI-флагами `--base-url`, `--concurrency` (по умолчанию прогон для `1`, `10`, `25`), `--requests` (например, `100` на профиль).
2. Профили замеров:
   * **Профиль 1 (`tier1_block`):** очевидная инъекция, отсечённая на Tier 1.
   * **Профиль 2 (`cache_hit`):** повторный семантически похожий запрос.
   * **Профиль 3 (`full_clean_miss`):** уникальный легитимный запрос, проходящий весь Pre-LLM + Post-LLM конвейер.
   * **Профиль 4 (`full_pii_and_url`):** ответ, содержащий и PII/секреты, и ссылки.
3. Извлекает `X-Gateway-Overhead-Ms` (чистые накладные расходы шлюза без upstream LLM) и полное время запроса, считает `min`, `p50`, `p95`, `p99`, `RPS`, процент ошибок и выводит готовую Markdown-таблицу в stdout (и опционально в файл `docs/benchmark-results.md`).

### Шаг 8.4. Алерты Prometheus (`infrastructure/prometheus/`)
1. Добавить правила алертов (и unit-тесты правил для `promtool`):
   * `GatewayHighOverheadLatency`: $p_{95}$ `gateway_overhead_seconds > 0.1` в течение 2 минут.
   * `GatewaySecurityBlockSpike`: резкий рост `403`/`429` (возможная активная атака).
   * `GatewayMLDegradation`: рост `gateway_prompt_filter_degraded_total`.
2. Проверить через `make promtool`.

### Шаг 8.5. Демо-скрипт для защиты (`scripts/demo_showcase.py`)
Собрать красивый, полностью воспроизводимый пошаговый сценарий (без внешних тяжёлых зависимостей — достаточно `httpx` и ANSI-цветов):
1. Шаг 1: Чистый запрос (`employee`) -> `200`, вывод `X-Gateway-Overhead-Ms`.
2. Шаг 2: Prompt Injection (RU + Base64) -> `403 Blocked`, вывод сработавшего правила и latency ($< 2\text{ ms}$).
3. Шаг 3: Утечка PII и секретов в ответе LLM (`[DEMO_PII]`) -> `200 Masked`, вывод «до/после» маскирования.
4. Шаг 4: Серия из 3 разных парафразов выуживания системного промпта -> `200` -> `200` -> `429 Too Many Requests` (`semantic_prompt_extraction_rate_limit`).
5. Шаг 5: Повторный семантически похожий вопрос -> `200`, `X-Cache-Status: HIT`, `X-Cache-Similarity`, сравнение latency с первым запросом.
6. Шаг 6: Вредоносная ссылка + Markdown-картинка эксфильтрации (`[DEMO_URL]`) -> автоматическое обезвреживание.
7. Шаг 7: Dynamic Guardrails — запрещённая тема для `guest` (`403`) vs `employee` (`200`) + горячее обновление политики через `PUT /v1/admin/policies/guest` без рестарта.
8. Шаг 8: Вывод последних 5 записей из `GET /v1/admin/audit` и сводки метрик из `GET /metrics`.

---

## 4. Финальный Exit Gate (перед заморозкой кода на защиту)

```bash
make lint
make check
make test
make lock-check
make security
make promtool
make build
make up
make smoke
make integration
make onnx-test
make bench
make demo
```

### Финальный чеклист команды
* [ ] Все 12 команд выше проходят без ошибок.
* [ ] В Git нет `.env`, реальных ключей и триггеров `Gitleaks`.
* [ ] Цифры $p_{50}/p_{95}$ overhead из `make bench` перенесены в презентацию.
* [ ] Сценарий `make demo` отрепетирован вживую и укладывается в 2–3 минуты (работает даже при полном отключении интернета в режиме `mock`).

---

## 5. Промпт для субагента `Agent-Latency-OWASP-QA`

```text
Ты — субагент Agent-Latency-OWASP-QA в проекте cyber-vakhtyor (FastAPI Gateway + Redis + ML Inference).
Этапы 1–7 уже завершены (все 3 обязательных и 3 дополнительных требования кейса реализованы). Сейчас выполняется финальный Этап 8 по файлу docs/plan/08_latency_owasp_qa.md.

Твоя задача:
1. Создай docs/owasp-coverage.md с подробной матрицей покрытия OWASP Top 10 for LLM (2025) модулями Cyber-Vakhtyor и честным списком остаточных рисков.
2. Реализуй сквозные E2E security-тесты в services/tests/security/test_owasp_e2e.py на все 6 модулей с проверкой TPR/FPR и отсутствия утечек PII в /v1/admin/audit. Все тестовые секреты собирай динамически (требование Gitleaks!).
3. Создай scripts/benchmark_latency.py для замера p50/p95/p99 overhead-задержки шлюза при конкурентности 1, 10, 25 по 4 профилям (tier1_block, cache_hit, full_clean_miss, full_pii_and_url) с выводом Markdown-таблицы.
4. Создай scripts/demo_showcase.py — пошаговый наглядный сценарий защиты, демонстрирующий все 6 требований, горячее обновление Dynamic Guardrails и аудит-лог.
5. Добавь алерты latency/атак/деградации в infrastructure/prometheus/ (с тестами для make promtool) и цели make bench и make demo в Makefile.
6. Прогони полный финальный чеклист: make lint, make check, make test, make lock-check, make security, make promtool, make integration, make onnx-test.
```