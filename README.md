# AI Security Gateway

Локальный Docker-стенд для подготовки AI Security Gateway. Это заготовка, а не
средство защиты: mock не обнаруживает атаки, не фильтрует запросы и не выполняет
инференс безопасности. В комплект входит только синтетический ONNX-граф для
проверки инфраструктуры, а не обученная модель. Не используйте стенд как
production security control и не передавайте ему чувствительные данные.

## Архитектура

```mermaid
flowchart LR
    User[Клиент на хосте] -->|127.0.0.1:8000 по умолчанию| GW[Gateway :8000]
    Internet[Внешний клиент] -.->|HTTPS, опционально| NG[ngrok / profile tunnel]
    NG -.-> GW
    GW -->|проверка готовности| ML[ML inference mock :8001]
    GW -->|PING| Redis[Redis :6379]
    Redis --- Volume[(redis-data)]
```

Gateway публикуется только на loopback-интерфейсе хоста; порт хоста задаётся
`GATEWAY_PORT`. ML inference на `8001` и Redis на `6379` доступны только в сети
Compose, их порты на хосте не опубликованы. Gateway проверяет доступность Redis
и ML для `/ready`; это не означает, что реализованы обработка чата или защита.

## Структура

```text
services/gateway/          Gateway, Dockerfile и зависимости
services/ml-inference/     ML mock, Dockerfile и зависимости
services/tests/            Тесты сервисов
docker-compose.yml         Сервисы, сеть, volumes и опциональные профили
infrastructure/ngrok/      Конфигурация ngrok
infrastructure/observability/ Конфигурация Prometheus и правила
scripts/                   Вспомогательные локальные команды
.env.example               Шаблон локальных переменных
.github/workflows/         Проверки GitHub Actions
```

## Запуск и окружение

Нужны Docker Engine или Docker Desktop с Compose plugin версии 2.17 или новее,
`make` и `curl` для
smoke-проверки. Сервисы и их зависимости запускаются в контейнерах; локальная
установка Python для обычного запуска не требуется.

```bash
make init       # создать .env из .env.example, если его нет
make build      # собрать образы
make up         # собрать и запустить обычные сервисы
make ps         # состояние и health контейнеров
make smoke      # проверить /health и /ready запущенного gateway
make logs       # логи (Ctrl+C для выхода)
make down       # остановить и удалить контейнеры обычного проекта
```

`make init` только копирует шаблон окружения и не устанавливает зависимости.
Дождитесь готовности сервисов перед `make smoke`. По умолчанию gateway доступен
по адресу `http://127.0.0.1:8000`. `make down` не удаляет именованный volume
Redis; данные сохраняются между перезапусками.

### `.env`

Compose читает `.env` из корня проекта; переменные окружения оболочки могут
переопределять значения файла. Не коммитьте `.env` и реальные токены.

| Переменная | По умолчанию | Назначение |
| --- | --- | --- |
| `GATEWAY_PORT` | `8000` | Порт gateway на `127.0.0.1` хоста; внутри контейнера всегда `8000`. |
| `REDIS_URL` | `redis://redis:6379/0` | Адрес Redis для gateway. |
| `ML_INFERENCE_URL` | `http://ml-inference:8001` | Адрес ML inference для gateway. |
| `INTERNAL_TIMEOUT_SECONDS` | `2` | Таймаут в секундах для проверок зависимостей gateway. |
| `ML_INFERENCE_MODE` | `mock` | `mock` либо `onnx` для проверки синтетической фикстуры. |
| `ONNX_MODEL_PATH` | `/app/synthetic.onnx` | Путь внутри контейнера; по умолчанию файла в образе нет. Для прилагаемого override задайте `/models/synthetic.onnx`. |
| `MODEL_NAME` | `mock` | Зарезервировано для будущей интеграции; текущий mock не читает. |
| `MODEL_PATH` | пусто | Зарезервировано для будущих весов; текущий mock не читает. |
| `LOG_LEVEL` | `info` | Зарезервировано; текущие сервисы не настраивают по нему логирование. |
| `NGROK_AUTHTOKEN` | пусто | Токен ngrok; нужен только для профиля `tunnel`. |
| `NGROK_BASIC_AUTH_USER` | пусто | Имя пользователя обязательной basic-auth политики туннеля. |
| `NGROK_BASIC_AUTH_PASSWORD` | пусто | Пароль обязательной basic-auth политики, 8–128 символов. |

Значения `REDIS_URL` и `ML_INFERENCE_URL` по умолчанию указывают на имена
сервисов внутри сети Compose, а не на адреса хоста. Зарезервированные переменные
не передаются сервисам текущей конфигурацией Compose.

## HTTP-контракт

Примеры для порта по умолчанию; при изменении `GATEWAY_PORT` подставьте свой порт.

| Сервис | Endpoint | Ответ и назначение |
| --- | --- | --- |
| Gateway | `GET /health` | `200 {"status":"ok"}` — процесс отвечает, без проверки зависимостей. |
| Gateway | `GET /ready` | `200 {"status":"ready"}`, если Redis и ML отвечают; иначе `503` с `detail`. |
| Gateway | `POST /v1/chat/completions` | При корректном JSON с массивом `messages` возвращает `501 {"detail":"Chat is not implemented"}`. Каждый элемент содержит строки `role` и `content`; строка `model` необязательна. |
| Gateway | `GET /metrics` | Метрики Prometheus в текстовом формате. |
| ML | `GET /health` | `200 {"status":"ok"}`. |
| ML | `GET /ready` | `200 {"status":"ready","mock":true}` — готовность mock, не модели. |
| ML | `POST /v1/embeddings` | JSON `{"text":"пример"}` → `200 {"embedding":[],"mock":true,"detail":"Embeddings are not implemented"}`. Пустой вектор не является результатом модели. |
| ML | `POST /v1/detect/prompt-injection` | JSON `{"text":"пример"}` → `200 {"detected":null,"mock":true,"detail":"Prompt injection detection is not implemented"}`. `null` не означает, что запрос безопасен. |

```bash
curl -fsS http://127.0.0.1:8000/health
curl -fsS http://127.0.0.1:8000/ready
curl -i -X POST http://127.0.0.1:8000/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"Привет"}],"model":"mock"}'
```

ML endpoints доступны из сети Compose по `http://ml-inference:8001`, но не по
`localhost:8001` хоста. Интерактивная документация FastAPI gateway — `/docs`.

## Модели и Redis Stack

`MODEL_NAME` и `MODEL_PATH` зарезервированы, но не выбирают и не загружают модель.
Настоящего embedding provider нет.
`EmbeddingProvider` — лишь интерфейс для будущей реализации; `POST /v1/embeddings` возвращает фиксированный
mock. Для реальной модели потребуется отдельно реализовать провайдер, задать
модель и её веса, зависимости и необходимые ресурсы; простое изменение `.env`
не включает инференс. `ML_INFERENCE_MODE=onnx` включает отдельную проверку
синтетического арифметического графа на CPU: `/v1/onnx/check` должен вернуть
`[2.0, 4.0, 6.0]`. Это не модель безопасности; embedding и detection остаются
mock. При ошибке модели ONNX readiness возвращает 503 без перехода на mock.
Фикстура не входит в образ. При обычном запуске с `ML_INFERENCE_MODE=onnx`
без runtime mount путь `/app/synthetic.onnx` отсутствует, и ML `/ready` и
`/v1/onnx/check` возвращают 503; gateway `/ready` тоже будет не готов. Docker
healthcheck проверяет только liveness, поэтому `up --wait` этого не выявляет.
`make onnx-test` монтирует файл временно и удаляет свой проект после проверки.
Для длительного локального запуска из корня репозитория используйте отдельный
проект и существующий read-only override:

```bash
ML_INFERENCE_MODE=onnx ONNX_MODEL_PATH=/models/synthetic.onnx \
  docker compose -p onnx-local -f docker-compose.yml \
  -f scripts/integration/onnx-compose.yml up -d --build --wait ml-inference
docker compose -p onnx-local -f docker-compose.yml \
  -f scripts/integration/onnx-compose.yml exec -T ml-inference \
  python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8001/ready').read().decode())"
docker compose -p onnx-local -f docker-compose.yml \
  -f scripts/integration/onnx-compose.yml down
```

Имя `onnx-local` должно быть свободно: иначе команды управляют существующим
проектом с этим именем. Последняя команда останавливает его без удаления volumes.
Подробнее: `services/ml-inference/ONNX.md`.

Compose собирает Redis на основе закреплённого `redis:7.4-alpine` с обновлением
пакетов, AOF и volume `redis-data`,
**не Redis Stack**. Текущий Redis используется проверкой доступности, а vector
search и индексы не реализованы. Для будущего векторного поиска потребуется
Redis Stack или совместимый Redis с необходимыми возможностями Search,
конфигурация индекса и реализация записи и поиска векторов. Сам по себе запуск
Redis Stack не добавит модели или защиту.

## Публичный туннель ngrok

Туннель необязателен и не используется для обычного запуска и CI.

1. Создайте аккаунт ngrok и получите authtoken в личном кабинете.
2. Выполните `make init` и задайте `NGROK_AUTHTOKEN`, `NGROK_BASIC_AUTH_USER` и
   `NGROK_BASIC_AUTH_PASSWORD` в локальном `.env` либо в окружении оболочки.
   Допустимы буквы, цифры и символы `_`, `.`, `@`, `-`; пароль — 8–128
   символов. Не помещайте учётные данные в Git.
3. Запустите `make up`, дождитесь готовности gateway и выполните `make tunnel`.
   Команда включает профиль Compose `tunnel`, направляющий ngrok на `gateway:8000`.
4. Получите HTTPS-адрес командой `make tunnel-url` или `scripts/local.sh url`. Если туннель ещё запускается,
   повторите команду позже. API инспекции ngrok на порту 4040 доступен только в
   сети Compose и на хост не публикуется.
5. Для остановки туннеля и стенда выполните `docker compose --profile tunnel down`.

Политика туннеля требует basic authentication и допускает только POST на
`/v1/chat/completions`. Статические тесты не заменяют live-проверку: фактический
запуск ngrok с учётной записью и проверка политики не проводились.

Для ручной live-проверки нужны доступный Docker, аккаунт ngrok с поддержкой
применяемой Traffic Policy, действующий токен и отдельные временные basic-auth
учётные данные. В доверенном окружении после запуска проверьте HTTPS URL:

1. Без credentials и с неверными credentials POST на разрешённый путь должен
   быть отклонён политикой и не доходить до gateway.
2. С правильными credentials POST на `/v1/chat/completions` с корректным JSON
   должен достичь gateway и вернуть его ожидаемый `501`; это не успешный чат.
3. С правильными credentials GET на тот же путь и запросы к другим путям,
   например `/health`, должны возвращать `404`. Проверяйте статус и источник
   ответа, не выводя пароль в консоль, историю команд или логи.
4. Остановите туннель и убедитесь, что URL больше не обслуживает запросы;
   отзовите временный authtoken в панели ngrok и замените basic-auth credentials.
   Изменение basic-auth требует перезапуска контейнера; проверьте отказ старых
   данных и доступ с новыми после перезапуска. Не публикуйте результаты с секретами.

Ожидаемое поведение зависит от реализации и тарифа ngrok; до успешной live-проверки
нельзя считать политику проверенной. Закрытие туннеля не отзывает автоматически
authtoken или basic-auth credentials.

Публичный URL открывает gateway внешним клиентам; ngrok не добавляет защиту
приложения. Используйте только тестовые данные, не считайте URL секретным и
отключайте туннель после проверки. Доступность, стабильность адреса и ограничения
зависят от аккаунта и тарифа ngrok. Доступ ограничивайте доверенными клиентами
с помощью средств ngrok: в приложении пока нет аутентификации, ограничения
частоты или размера запросов, поэтому публичный стенд подвержен исчерпанию ресурсов.

## Остальные команды

| Команда | Назначение |
| --- | --- |
| `make config` | Проверить конфигурацию Compose. |
| `make rebuild` | Пересобрать и запустить сервисы. |
| `make test` | Запустить тесты из `services/tests`. |
| `make tunnel-test` | Запустить статические тесты entrypoint туннеля без токена. |
| `make integration` | Запустить изолированные Compose-сценарии, включая отказы зависимостей. |
| `make onnx-test` | Проверить синтетическую ONNX-фикстуру в отдельном контейнере на CPU. |
| `make promtool` | Проверить конфигурацию и тесты правил Prometheus. |
| `make lock-check` | Проверить согласованность lock-файлов и тесты проверки. |
| `make resource-test` | Экспериментальный тест лимита памяти; сейчас не входит в CI и содержит незавершённые тесты. |
| `make image-scan` | Проверить локальные Compose-образы Trivy на HIGH и CRITICAL. |
| `make lint` | Проверить код сервисов с Ruff. |
| `make format` | Форматировать код сервисов с Ruff. |
| `make check` | Проверить форматирование без изменения файлов. |
| `make security` | Проверить зависимости обоих сервисов с `pip-audit`. |
| `scripts/local.sh url` | Получить HTTPS-адрес запущенного туннеля. |

### Локальные тесты и проверки

Для команд `test`, `lint`, `format`, `check` и `security` подготовьте отдельное
виртуальное окружение Python 3.12. `pip-audit` устанавливается отдельно от
тестовых зависимостей:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r services/requirements-test.txt
python -m pip install pip-audit==2.10.1
make test
make lint
make check
make security
make tunnel-test
make lock-check
make promtool
make integration
make onnx-test
make build
make image-scan
```

Make использует `python3` по умолчанию; при необходимости явно укажите Python
из окружения, например `make test PYTHON=.venv/bin/python`. `make format`
изменяет файлы, в отличие от `make check`. `make security` запускает только
аудит зависимостей; Gitleaks запускается отдельно в CI. Для image scan нужны
Docker и локально собранные образы сервисов. Проверяются все образы из
`docker compose --profile tunnel --profile observability config --images`, включая Redis, ngrok и Prometheus, даже когда профили выключены;
отсутствующие образы ngrok и Prometheus предварительно загружаются. Trivy скачивает базу
уязвимостей, и его результаты меняются со временем. Наличие HIGH или CRITICAL,
ошибка загрузки или сканирования приводят к ошибке команды; сканирование
остальных образов при этом продолжается. В CI этот шаг информационный: известные
уязвимости остаются видимыми в логах, но не блокируют хакатонную сборку.

При находках HIGH/CRITICAL сохраните отчёт CI, проверьте CVE, затронутую
версию и применимость к соответствующему образу. Обновите зависимость или
базовый образ до исправленной версии, пересоберите образы и повторите
`make image-scan`. Если исправления нет или находка не применима, зафиксируйте
обоснование, владельца, компенсирующие меры и срок пересмотра отдельно;
зелёный CI не означает отсутствие уязвимостей образов.
После обновления пакетов Redis scan пересобранного arm64-образа 27 ноября
2026 года не показал находок; прежняя CVE-2026-124709 для Alpine OpenSSL
исправлена в проверенном образе версией 3.5.9-r2. В тот же день gateway и ML
имели по 54 HIGH-находки, в том числе CVE-2026-124709 в Debian OpenSSL без
доступного исправления по данным Trivy, а закреплённый ngrok — 13 HIGH в
Alpine и Go-зависимостях. Часть исправлений требует обновления upstream ngrok.
Состав находок и доступность исправлений меняются; полные результаты, ограничения
и обнаруженное расхождение по setuptools описаны в `docs/ops-2-container-hardening.md`.
Отсутствие исправления не означает отсутствие эксплуатации. Проверка обновлённых
образов на amd64 не проводилась; повторяйте scan для целевой платформы.

Закреплённые digest базовых образов не обеспечивают воспроизводимость итоговой
сборки: обновления пакетов берутся из живых репозиториев и зависят от build cache.
Для обновления выполните `docker compose build --no-cache`, просканируйте итоговые
образы и зафиксируйте их digest; полностью воспроизводимая сборка пока не решена.

Gateway предоставляет `/metrics`; опциональный профиль `observability` запускает Prometheus с локальным хранением без публикации порта. По умолчанию collector не запущен. Alertmanager, доставка уведомлений и независимый монитор не настроены. Подключение и ограничения описаны в `docs/observability.md`.

`make integration` и `make onnx-test` требуют Docker и Compose v2, доступа к
образам и сборочным зависимостям. Они игнорируют `.env` и Compose-переменные
оболочки, используют случайное имя проекта и удаляют только ресурсы этого
проекта, включая его volumes. При аварии хоста, SIGKILL или отказе Docker
очистка может не выполниться; после проверки оставшегося проекта удалите его
явно через `docker compose -p <имя> down --volumes --remove-orphans`. Собранные
образы сохраняются. Сценарии отказываются работать с внешними или общими
сетями/volumes и неожиданными bind mounts; ONNX-тест разрешает только свой
read-only mount фикстуры. Подробнее об integration:
`scripts/integration/README.md`.

## CI

Workflow предусматривает lint, проверку форматирования, тесты, проверку Compose,
сборку и smoke, изолированные integration и ONNX CPU fixture, статические
тесты туннеля, promtool, проверки lock-файлов и лимита ресурсов, Trivy image scan, `pip-audit` lock-файлов обоих сервисов и
Gitleaks. Изолированные тестовые проекты удаляют собственные volumes; обычный
Compose job выполняет `docker compose down` без удаления volumes. Обязательным
задачам не нужны секреты или ngrok. Зависимости сервисов перечислены в
`services/gateway/requirements.txt` и `services/ml-inference/requirements.txt`.
Успешные проверки не доказывают защищённость шлюза или качество отсутствующих
моделей.
