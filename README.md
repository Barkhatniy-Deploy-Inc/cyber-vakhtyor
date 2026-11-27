# AI Security Gateway

Локальный Docker-стенд для подготовки AI Security Gateway. Это заготовка, а не
средство защиты: mock не обнаруживает атаки, не фильтрует запросы и не выполняет
инференс. Модели не поставляются и не загружаются. Не используйте стенд как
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
docker-compose.yml         Сервисы, сеть, volume и профиль tunnel
infrastructure/ngrok/      Конфигурация ngrok
scripts/                   Вспомогательные локальные команды
.env.example               Шаблон локальных переменных
.github/workflows/         Проверки GitHub Actions
```

## Запуск и окружение

Нужны Docker Engine или Docker Desktop с Compose plugin, `make` и `curl` для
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
| `MODEL_NAME` | `mock` | Зарезервировано для будущей интеграции; текущий mock не читает. |
| `MODEL_PATH` | пусто | Зарезервировано для будущих весов; текущий mock не читает. |
| `LOG_LEVEL` | `info` | Зарезервировано; текущие сервисы не настраивают по нему логирование. |
| `NGROK_AUTHTOKEN` | пусто | Токен ngrok; нужен только для профиля `tunnel`. |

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
Сейчас нет механизма загрузки модели или настоящего embedding provider.
`EmbeddingProvider` — лишь интерфейс для будущей реализации; `POST /v1/embeddings` возвращает фиксированный
mock. Для реальной модели потребуется отдельно реализовать провайдер, задать
модель и её веса, зависимости и необходимые ресурсы; простое изменение `.env`
не включает инференс.

Compose использует обычный `redis:7.4-alpine` с AOF и volume `redis-data`,
**не Redis Stack**. Текущий Redis используется проверкой доступности, а vector
search и индексы не реализованы. Для будущего векторного поиска потребуется
Redis Stack или совместимый Redis с необходимыми возможностями Search,
конфигурация индекса и реализация записи и поиска векторов. Сам по себе запуск
Redis Stack не добавит модели или защиту.

## Публичный туннель ngrok

Туннель необязателен и не используется для обычного запуска и CI.

1. Создайте аккаунт ngrok и получите authtoken в личном кабинете.
2. Выполните `make init` и задайте `NGROK_AUTHTOKEN` в локальном `.env` либо
   в окружении оболочки. Не помещайте токен в Git.
3. Запустите `make up`, дождитесь готовности gateway и выполните `make tunnel`.
   Команда включает профиль Compose `tunnel`, направляющий ngrok на `gateway:8000`.
4. Получите HTTPS-адрес командой `make tunnel-url` или `scripts/local.sh url`. Если туннель ещё запускается,
   повторите команду позже. API инспекции ngrok на порту 4040 доступен только в
   сети Compose и на хост не публикуется.
5. Для остановки туннеля и стенда выполните `docker compose --profile tunnel down`.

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
python -m pip install pip-audit
make test
make lint
make check
make security
```

Make использует `python3` по умолчанию; при необходимости явно укажите Python
из окружения, например `make test PYTHON=.venv/bin/python`. `make format`
изменяет файлы, в отличие от `make check`. `make security` запускает только
аудит зависимостей; Gitleaks запускается отдельно в CI.

## CI

Workflow предусматривает lint, проверку форматирования, тесты, проверку Compose,
сборку и smoke, `pip-audit` зависимостей обоих сервисов и Gitleaks. Обязательным
задачам не нужны секреты или ngrok. Зависимости сервисов перечислены в
`services/gateway/requirements.txt` и `services/ml-inference/requirements.txt`.
Успешные проверки не доказывают защищённость шлюза или качество отсутствующих
моделей.
