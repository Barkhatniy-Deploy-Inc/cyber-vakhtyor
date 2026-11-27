.PHONY: init config build rebuild up down logs ps smoke tunnel tunnel-url test lint format check security

PYTHON ?= python3

init:
	@./scripts/init-env.sh

config:
	docker compose config --quiet

build:
	docker compose build

rebuild:
	docker compose up -d --build

up:
	docker compose up -d --build

down:
	docker compose down

logs:
	docker compose logs -f

ps:
	docker compose ps

smoke:
	@./scripts/smoke.sh

tunnel:
	@./scripts/start-tunnel.sh

tunnel-url:
	@./scripts/tunnel-url.sh

test:
	$(PYTHON) -m pytest services/tests

lint:
	$(PYTHON) -m ruff check services

format:
	$(PYTHON) -m ruff format services

check:
	$(PYTHON) -m ruff format --check services

security:
	$(PYTHON) -m pip_audit -r services/gateway/requirements.txt
	$(PYTHON) -m pip_audit -r services/ml-inference/requirements.txt
