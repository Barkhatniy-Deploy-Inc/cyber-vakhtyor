.PHONY: init config build rebuild up real-up down logs ps smoke demo tunnel tunnel-url test integration tunnel-test onnx-test lint format check security image-scan lock-check resource-test promtool observability-up observability-down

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

real-up:
	docker compose -f docker-compose.yml -f docker-compose.real.yml up -d --build --wait

down:
	docker compose down

logs:
	docker compose logs -f

ps:
	docker compose ps

smoke:
	@./scripts/smoke.sh

demo:
	@if command -v uv >/dev/null 2>&1; then \
		uv run --with httpx==0.28.1 $(PYTHON) scripts/demo_showcase.py; \
	else \
		$(PYTHON) scripts/demo_showcase.py; \
	fi

tunnel:
	@./scripts/start-tunnel.sh

tunnel-url:
	@./scripts/tunnel-url.sh

test:
	$(PYTHON) -m pytest services/tests

integration:
	$(PYTHON) scripts/integration/compose_scenarios.py

tunnel-test:
	$(PYTHON) -m unittest discover -s scripts/tailscale-tests -p 'test_*.py'
	$(PYTHON) -m unittest discover -s infrastructure/tunnel-proxy -p 'test_*.py'

onnx-test:
	$(PYTHON) scripts/integration/onnx_fixture.py

lint:
	$(PYTHON) -m ruff check services

format:
	$(PYTHON) -m ruff format services

check:
	$(PYTHON) -m ruff format --check services

security:
	@status=0; for lock in services/gateway/requirements.lock services/ml-inference/requirements.lock; do \
		$(PYTHON) -m pip_audit -r "$$lock" || status=1; \
	done; exit $$status

lock-check:
	$(PYTHON) scripts/check-locks.py
	$(PYTHON) -m unittest discover -s scripts/lock-tests -p 'test_*.py'

resource-test:
	$(PYTHON) -m unittest discover -s scripts/resource-tests -p 'test_*.py'
	$(PYTHON) scripts/resource-tests/resource_test.py

promtool:
	@set -e; image="$$(docker compose --profile observability config --images prometheus)"; \
	for args in 'check config /work/infrastructure/observability/prometheus.yml' 'check rules /work/infrastructure/observability/alerts.yml' 'test rules /work/scripts/observability-tests/rules.test.yml'; do \
		docker run --rm --network none --entrypoint promtool -v "$$PWD:/work:ro" -v "$$PWD/infrastructure/observability/alerts.yml:/etc/prometheus/alerts.yml:ro" -w /work "$$image" $$args; \
	done

observability-up:
	docker compose --profile observability up -d prometheus

observability-down:
	docker compose --profile observability stop prometheus

image-scan:
	@set -e; images="$$(docker compose --profile tunnel --profile observability config --images)"; test -n "$$images"; \
	status=0; \
	docker compose --profile tunnel --profile observability pull --policy missing --no-deps tailscale prometheus || status=1; \
	for image in $$images; do \
		docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
			aquasec/trivy:0.59.1 image --scanners vuln --severity HIGH,CRITICAL --exit-code 1 "$$image" || status=1; \
	done; exit $$status
