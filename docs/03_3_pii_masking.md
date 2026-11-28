# Этап 3 (Обязательное №2): PII Masking — автоматическое маскирование персональных данных и секретов

* **Порядок выполнения:** 3 из 8.
* **Зависимости (Preconditions):** завершены Этап 1 (`SecurityPipeline`, `PIIMaskerProtocol`) и Этап 2 (`Prompt Filter`).
* **Бюджет задержки:** $\le 3\text{ ms}$ на тексте размером $5\text{ KB}$.
* **Покрытие OWASP LLM:** `LLM02:2025 Sensitive Information Disclosure`.
* **Субагент:** `Agent-PII-Masking`.

---

## 1. Цель и границы этапа

### Что делаем на этом этапе
* Реализуем высокоскоростной DLP-движок в `gateway`, который автоматически находит и маскирует в ответах LLM (и опционально во входящих промптах при `ctx.policy.pii_masking.mask_input=True`):
  * **Персональные данные (РФ + международные):** email, телефоны, банковские карты, СНИЛС, ИНН (10 и 12 цифр), паспорт РФ (с контекстным окном), IPv4/IPv6.
  * **Секреты и учётные данные:** API-ключи (OpenAI, AWS, GitHub, Google, Slack, Telegram), JWT/Bearer-токены, приватные PEM-ключи, строки подключения к БД с паролями, высокоэнтропийные присваивания (`password=`, `api_key:`, `secret=`).
* Минимизируем ложные срабатывания с помощью **математических контрольных сумм** (Луна, СНИЛС, ИНН, энтропия Шеннона) и контекстных окон.
* Сохраняем синтаксическую валидность JSON/Markdown/кода в ответе LLM.
* Подключаем `PIIMaskerService` в `SecurityPipeline` вместо `NoOpPIIMasker`.

### Чего НЕ делаем на этом этапе
* Не подключаем тяжёлый Spacy/Presidio (+1 GB к образу и $+100\text{ ms}$ latency) — делаем детерминированный, сверхбыстрый движок (при желании лёгкий контекстный детектор ФИО без тяжёлых весов).
* Не меняем `ml-inference` и Redis.

---

## 2. Затрагиваемые файлы

* `services/gateway/app/modules/pii_masking/__init__.py`
* `services/gateway/app/modules/pii_masking/validators.py` — алгоритм Луна, СНИЛС, ИНН, энтропия Шеннона.
* `services/gateway/app/modules/pii_masking/detectors.py` — предкомпилированные детекторы PII и секретов + контекстный скоринг.
* `services/gateway/app/modules/pii_masking/masker.py` — слияние пересекающихся интервалов (`span merging`) и замена за $O(N)$ в разных режимах (`placeholder`, `partial`, `block_on_secret`).
* `services/gateway/app/modules/pii_masking/service.py` — `PIIMaskerService` (реализация `PIIMaskerProtocol`).
* `services/gateway/app/main.py` — подключение `PIIMaskerService`.
* `services/tests/unit/test_pii_masking.py` — комплексные тесты (с динамической генерацией фейковых секретов под `Gitleaks`).

---

## 3. Пошаговый план разработки

### Шаг 3.1. Математические валидаторы (`validators.py`)
Реализовать чистые, 100% покрытые тестами функции:
1. `is_valid_luhn(digits: str) -> bool`:
   * Отсекает случайные 16–19-значные идентификаторы, которые не являются валидными номерами банковских карт.
2. `is_valid_snils(digits: str) -> bool`:
   * Проверка 11-значного СНИЛС РФ по официальному алгоритму контрольного числа (учесть правило для номеров `<= 001001998` и остаток по модулю `101` / `100`).
3. `is_valid_inn(digits: str) -> bool`:
   * Проверка 10-значного ИНН (веса `[2, 4, 10, 3, 5, 9, 4, 6, 8]`) и 12-значного ИНН (две контрольные цифры с весами `[7, 2, 4, 10, 3, 5, 9, 4, 6, 8]` и `[3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8]`).
4. `shannon_entropy(value: str) -> float`:
   * Расчёт энтропии Шеннона $H = -\sum_i p_i \log_2 p_i$ для отсева несекретных плейсхолдеров вроде `password=changeme` или `token=xxxxxxxxxxxx` от реальных высокоэнтропийных ключей ($H \ge 3.5$ при длине $\ge 16$).

### Шаг 3.2. Детекторы сущностей (`detectors.py`)
1. Ввести структуру `DetectedSpan(start: int, end: int, entity_type: str, priority: int, is_secret: bool)`.
2. Реализовать предкомпилированные, **ReDoS-безопасные** регулярные выражения (никаких вложенных квантификаторов `(a+)+`!):
   * `PRIVATE_KEY`: `-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]+?-----END [A-Z ]+ PRIVATE KEY-----` (`is_secret=True`, `priority=100`).
   * `DB_URI`: `(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/]+:[^@\s]+@[^\s"'<>]+` (`is_secret=True`, `priority=95`).
   * `API_KEY`: сигнатуры известных префиксов (`sk-`, `ghp_`, `gho_`, `AKIA`, `AIza`, `xoxb-`, `eyJ` для 3-сегментных JWT) (`is_secret=True`, `priority=90`).
   * `GENERIC_SECRET`: ключ-значение `(?:password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*["']?([^\s"',;}{]{12,})["']?` + фильтр `shannon_entropy(val) >= 3.3` (`is_secret=True`, `priority=80`; маскировать только значение секрета, сохраняя имя ключа и валидность JSON!).
   * `CREDIT_CARD`: 13–19 цифр с пробелами/дефисами + обязательная проверка `is_valid_luhn`.
   * `SNILS`: `XXX-XXX-XXX XX` или 11 цифр с контекстом + `is_valid_snils`.
   * `INN`: 10 или 12 цифр с контекстными словами (`инн`, `inn`, `налог`) + `is_valid_inn`.
   * `RU_PASSPORT`: `\b\d{2}\s?\d{2}\s+\d{6}\b` **только** при наличии контекстных слов (`паспорт`, `серия`, `выдан`, `уфмс`, `passport`) в окне $\pm 50$ символов.
   * `EMAIL`: стандартный безопасный паттерн email.
   * `PHONE`: российские (`+7`/`8` в разных форматах со скобками/дефисами) и международные номера (10–15 цифр, исключая даты и версии пакетов вроде `2026-11-28`).
   * `IPV4` (опционально, по списку `entities` в политике).

### Шаг 3.3. Разрешение пересечений и быстрое маскирование (`masker.py`)
1. Написать `resolve_overlaps(spans: list[DetectedSpan]) -> list[DetectedSpan]`:
   * Сортировка по `(start, -priority, -(end - start))`.
   * При пересечении двух интервалов побеждает интервал с более высоким `priority` (например, `DB_URI` побеждает `EMAIL` внутри строки подключения), либо более длинный интервал.
2. Поддержать 3 режима маскирования из `ctx.policy.pii_masking.mode`:
   * `placeholder` (дефолт): `[MASKED_CARD]`, `[MASKED_EMAIL]`, `[MASKED_PHONE]`, `[MASKED_SNILS]`, `[MASKED_INN]`, `[MASKED_PASSPORT]`, `[MASKED_SECRET]`.
   * `partial`: сохраняет безопасный хвост для UX (например, `****-****-****-4242`, `i***@example.com`, `+7***-**-89`), но для `is_secret=True` **всегда** используется полное маскирование `[MASKED_SECRET]`!
   * `block_on_secret`: если найден любой `is_secret=True`, возвращается решение `block` (`403` / безопасная заглушка ответа), чтобы критические ключи не покидали периметр.
3. Собирать итоговую строку за один проход `O(N)` через `list[str]` + `"".join(...)`.

### Шаг 3.4. Интеграция, метрики и строгий запрет логирования сырых PII (`service.py`)
1. Реализовать `PIIMaskerService`:
   * Фильтровать детекторы по списку `ctx.policy.pii_masking.entities`.
   * Обновлять Prometheus-счётчик `gateway_pii_masked_total{entity_type=...}`.
   * Формировать `SecurityDecision(module="pii_masking", action="mask"|"block", reason=..., metadata={"counts": {"card": 1, "secret": 1}})`.
   * **Критическое правило безопасности:** в `metadata`, логах и Redis аудите НИКОГДА не должно быть исходного значения PII/секрета.
2. Подключить `PIIMaskerService` в `services/gateway/app/main.py`.
3. В `core/llm_client.py` (режим `mock` при `ENABLE_MOCK_TRIGGERS=true`) убедиться, что есть тестовый триггер (например, фраза `[DEMO_PII]`), возвращающий ответ с синтетическими валидными по контрольным суммам картой/СНИЛС/email/телефоном — удобно для ручной проверки и защиты.

---

## 4. Тестирование этапа (с учётом `Gitleaks`!)

В `services/tests/unit/test_pii_masking.py`:
1. **ОБЯЗАТЕЛЬНО для `Gitleaks`:** все тестовые ключи (AWS, OpenAI, GitHub, PEM, DB URI) конструировать в коде динамически (например, `fake_openai = "sk-" + "proj_" + "aB3dE5fG7hI9jK1lM3nO5pQ7"`, `pem = "-----BEGIN " + "RSA PRIVATE KEY-----\n" + ...`).
2. Проверить положительные кейсы: валидная карта Луна, валидные СНИЛС и ИНН (10 и 12 цифр), паспорт РФ с контекстом, email, телефоны РФ, все типы секретов.
3. Проверить отсутствие ложных срабатываний (Negative / Benign):
   * 16-значный ID заказа, не проходящий алгоритм Луна -> НЕ маскируется.
   * Невалидный СНИЛС / ИНН -> НЕ маскируется.
   * 10-значное число без слова «паспорт» рядом -> НЕ маскируется.
   * `password="example"` с низкой энтропией -> НЕ маскируется.
   * Дата `2026-11-28` и версия `1.2.3.4` -> НЕ маскируются как телефон.
4. Проверить сохранение структуры JSON: `json.loads(masked_json)` остаётся валидным JSON после маскирования email, телефона и `api_key`.
5. Проверить производительность: маскирование текста длиной `5 KB` выполняется быстрее $3\text{ ms}$.
6. Проверить, что в `SecurityDecision.metadata` отсутствуют исходные значения PII.

---

## 5. Exit Gate (критерии перехода к Этапу 4)

```bash
make lint && make check && make test && make lock-check && make security
# Убедиться, что новые тесты не содержат литералов, на которые сработает Gitleaks!
# Проверка через запущенный стенд с mock-триггером PII:
curl -s -X POST http://127.0.0.1:8000/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"[DEMO_PII] покажи данные клиента"}],"model":"mock"}'
# Ожидается: HTTP 200, заголовок X-Security-Action: masked, в теле [MASKED_*] вместо реальных значений
```
После успешного прогона — коммит и переход к `docs/plan/04_semantic_rate_limiting.md`.

---

## 6. Промпт для субагента `Agent-PII-Masking`

```text
Ты — субагент Agent-PII-Masking в проекте cyber-vakhtyor (FastAPI Gateway).
Этапы 1 и 2 уже завершены. Сейчас выполняется строго Этап 3 по файлу docs/plan/03_pii_masking.md.

Твоя задача:
1. В services/gateway/app/modules/pii_masking/ реализуй:
   - validators.py: алгоритм Луна, валидатор контрольного числа СНИЛС РФ, валидатор ИНН РФ (10 и 12 цифр), расчёт энтропии Шеннона.
   - detectors.py: ReDoS-безопасные предкомпилированные детекторы PII (телефоны RU/intl, email, карты, СНИЛС, ИНН с контекстом, паспорт РФ с контекстным окном +-50 символов) и секретов (PEM private keys, DB URIs, API keys, JWT, high-entropy password/secret/token assignments).
   - masker.py: разрешение пересечений спанов по приоритету/длине, замена за O(N) без поломки валидного JSON/Markdown, поддержка режимов placeholder, partial и block_on_secret.
   - service.py: PIIMaskerService (реализация PIIMaskerProtocol), метрика gateway_pii_masked_total{entity_type=...}, строгий запрет попадания сырых значений PII/секретов в логи и SecurityDecision.metadata.
2. Подключи PIIMaskerService в services/gateway/app/main.py вместо NoOpPIIMasker и при необходимости добавь детерминированный mock-триггер [DEMO_PII] в core/llm_client.py.
3. Напиши comprehensive тесты в services/tests/unit/test_pii_masking.py (включая negative-тесты на невалидные контрольные суммы, сохранение валидного JSON и тест скорости <= 3 ms на 5KB текста). ВАЖНО: все тестовые секреты (ключи, PEM, URI) собирай динамически конкатенацией строк, чтобы Gitleaks в CI не сработал на тестовый файл!
4. Проверь make lint, make check, make test, make lock-check, make security.
```