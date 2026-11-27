# Gateway Foundation Implementation Plan

**Goal:** Prepare a locally verifiable infrastructure foundation for the mock AI security gateway.

**Architecture:** Two independent FastAPI services run alongside Redis in Compose; an optional Ngrok profile exposes only the gateway. Readiness checks dependencies, while mock endpoints never claim to provide security.

**Tech Stack:** Python 3.12, FastAPI, Redis, Docker Compose, pytest, Ruff, GitHub Actions.

**Spec:** User requirements in the task description.

## Global Constraints

- No PostgreSQL, production security claims, downloaded models, or committed secrets.
- Preserve existing work; do not remove volumes implicitly.
- Gateway listens on 8000; ML inference listens on 8001.
- Internal settings: `REDIS_URL`, `ML_INFERENCE_URL`, `INTERNAL_TIMEOUT_SECONDS`.

## Review Focus

- Unavailable Redis or inference: gateway readiness returns 503 promptly.
- Missing models: inference remains operational and identifies results as mock.
- Absent tunnel token: ordinary startup works without Ngrok.
- Existing environment and Redis volume: initialization and shutdown preserve data.
- Secret and prompt exposure: configuration and logs do not reveal sensitive values.

## Tasks

- [ ] Implement and test both FastAPI services, dependency readiness, mock contracts, and non-root images.
- [ ] Implement Compose, safe environment setup, health and smoke scripts, Makefile, and optional tunnel.
- [ ] Add CI and documentation reflecting actual commands, limitations, and security boundaries.
- [ ] Integrate independently produced components; run lint, unit tests, Compose configuration, builds, smoke and security checks where available; fix discrepancies and report evidence.
