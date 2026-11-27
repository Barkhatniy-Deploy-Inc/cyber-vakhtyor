# DevOps Issues Implementation Plan

**Goal:** Deliver and verify OPS-1 through OPS-5 without overlapping file ownership or implying mock protection is real.

**Architecture:** Independently implement container integration checks, gateway observability, tunnel access controls, and CPU ONNX fixture support. One integrator owns Compose, CI, Dockerfiles, and main README changes and reconciles component interfaces.

**Tech Stack:** Python 3.12, FastAPI, ONNX Runtime CPU, Docker Compose, GitHub Actions, ngrok, pytest.

**Spec:** Approved design in conversation and GitHub issues #11–#15.

## Global Constraints
- Preserve existing uncommitted work and volumes; no implicit Git commits or issue closure.
- No large model downloads or silent fallback from real inference to mock.
- Only synthetic ONNX model for infrastructure verification; no claims of security detection.
- Do not expose ngrok without configured access controls; live verification requires credentials.

## Tasks and boundaries
- [ ] OPS-1: implement isolated container smoke and dependency-failure checks in new integration scripts; assert mock responses and gateway 503 without touching shared CI or Compose.
- [ ] OPS-3: instrument gateway and its tests with low-cardinality metrics and allowlisted logs; test request content, secret and query string exclusion.
- [ ] OPS-4: implement and test fail-closed tunnel controls in dedicated ngrok files/scripts; report required shared Compose changes and account-dependent verification.
- [ ] OPS-5: implement a separate CPU ONNX synthetic-fixture check with missing/corrupt model tests, explicit modes, and no fallback; own ML files and dedicated tests.
- [ ] OPS-2 and integration: integrate common configuration, hardening, resource limits, pinned images and CI; preserve Redis AOF, test all services, document limitations and rerun scans.
- [ ] Independently review, report actual evidence and leave issues open when acceptance criteria cannot be verified.

## Review focus
- Dependency returns malformed readiness or times out: gateway remains live but unready.
- Public tunnel starts directly via Compose without access configuration: fail closed.
- Sensitive input occurs in URL, header or body: no sensitive labels or logs.
- ONNX model absent, corrupt or wrong provider: explicit failure without mock fallback.
- Redis restarts under hardening: persisted AOF data remains available.
