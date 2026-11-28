# Compose integration scenarios

Run from any directory: `python3 scripts/integration/compose_scenarios.py` (when
invoked from the repository root). Requires Python 3, Docker Engine and Compose
v2 with access to the images/build dependencies. The test builds and starts the
real stack under a random Compose project, with a random gateway host port and a
project-owned Redis volume. It checks health/readiness, the gateway mock chat
contract and headers, ML mock
contracts, then stops and restores Redis and ML in turn. Cleanup removes only
that project's containers, network and volumes,
including after ordinary failures and SIGINT/SIGTERM. SIGKILL, host failure or
Docker daemon failure can prevent cleanup; remove any `ops1-<uuid>` project
left behind explicitly with `docker compose -p <project> -f docker-compose.yml
down --volumes --remove-orphans` after inspecting it. Built images are retained.

The script does not print service logs, HTTP bodies, or Docker command output;
failure messages identify the operation and HTTP status without disclosing credentials or input.
It ignores Compose-related environment overrides and the repository `.env`.
Nonzero exit indicates a scenario or cleanup failure. Do not run against a
modified Compose configuration that uses external resources, bind mounts, or
explicit shared resource names: the script refuses these configurations.

The final phase switches the gateway to a controlled HTTP service in the same
Compose network. It exercises HTTP 500, malformed JSON and an actual delayed
response exceeding the gateway timeout, verifies that the service was contacted,
and checks gateway liveness 200 and readiness 503 for each fault. The gateway
is recreated only within the disposable project; the original ML mock contracts
are checked before switching it.
