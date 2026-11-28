#!/usr/bin/env python3
"""Exercise the actual Compose stack in a disposable project; no service logs are printed."""

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROJECT = "ops1-" + uuid.uuid4().hex
ENV = {key: os.environ[key] for key in (
    "PATH", "HOME", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG",
    "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY", "SSL_CERT_FILE", "SSL_CERT_DIR",
) if key in os.environ}
ENV.update(GATEWAY_PORT="0", REDIS_URL="redis://redis:6379/0",
           ML_INFERENCE_URL="http://ml-inference:8001", INTERNAL_TIMEOUT_SECONDS="2")

# This code runs in the gateway container, so ML needs no published host port.
REQUEST = r'''
import json, sys, urllib.error, urllib.request
url, method, payload = sys.argv[1:]
data = payload.encode() if method == "POST" else None
request = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
try:
    response = urllib.request.urlopen(request, timeout=5)
except urllib.error.HTTPError as error:
    response = error
with response:
    try:
        body = json.loads(response.read())
    except ValueError:
        body = None
    headers = {key.lower(): value for key, value in response.headers.items()}
    print(json.dumps([response.status, body, headers]))
'''


def interrupted(signum, _frame):
    raise SystemExit(128 + signum)


def main():
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, interrupted)
    with tempfile.TemporaryDirectory(prefix="ops1-compose-") as temp:
        env_file = Path(temp) / "empty.env"
        env_file.touch()
        base = ["docker", "compose", "--project-name", PROJECT, "--project-directory",
                str(ROOT), "--env-file", str(env_file), "-f", str(ROOT / "docker-compose.yml"),
                "-f", str(ROOT / "scripts/integration/fault-compose.yml")]

        def compose(*args, timeout=300, fault_gateway=False):
            try:
                override = ["-f", str(ROOT / "scripts/integration/fault-gateway.yml")] if fault_gateway else []
                return subprocess.run(base + override + list(args), env=ENV, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, text=True, timeout=timeout, check=True)
            except (subprocess.SubprocessError, OSError) as exc:
                # Docker output may contain credentials or request data; never print it.
                raise RuntimeError("Compose command failed: " + " ".join(args[:2])) from exc

        def request(service, path, method="GET", payload=""):
            host = {"gateway": "127.0.0.1:8000", "ml": "ml-inference:8001",
                    "fault": "fault-ml:8001"}[service]
            result = compose("exec", "-T", "gateway", "python", "-c", REQUEST,
                             "http://" + host + path, method, payload, timeout=15)
            try:
                return json.loads(result.stdout)
            except ValueError as exc:
                raise RuntimeError("Invalid HTTP response for " + service + path) from exc

        def expect(service, path, status, body, method="GET", payload=""):
            actual = request(service, path, method, payload)
            if actual[:2] != [status, body]:
                raise RuntimeError(f"Unexpected response for {service} {path}: "
                                   f"expected HTTP {status}, got HTTP {actual[0]} (body omitted)")

        def wait_ready(status):
            deadline = time.monotonic() + 60
            last_status = "unavailable"
            while time.monotonic() < deadline:
                try:
                    actual = request("gateway", "/ready")
                    last_status = str(actual[0])
                    ready_body_ok = (
                        status != 200
                        or (
                            actual[1].get("status") in {"ready", "degraded"}
                            and actual[1].get("dependencies_ready") is True
                        )
                    )
                    if actual[0] == status and ready_body_ok:
                        return
                except RuntimeError:
                    pass
                time.sleep(1)
            raise RuntimeError(f"Gateway readiness expected HTTP {status}, last HTTP status: {last_status}")

        started = False
        try:
            config = json.loads(compose("config", "--format", "json").stdout)
            for kind in ("volumes", "networks"):
                for resource in config.get(kind, {}).values():
                    if resource.get("external") or not resource.get("name", "").startswith(PROJECT + "_"):
                        raise RuntimeError("Refusing non-isolated Compose " + kind)
            for service in config["services"].values():
                if service.get("container_name") or any(
                    mount.get("type") == "bind" for mount in service.get("volumes", [])
                ):
                    raise RuntimeError("Refusing shared container name or bind mount")
            started = True  # up can fail after creating only some resources
            compose("up", "-d", "--build", "gateway", timeout=600)
            wait_ready(200)
            expect("gateway", "/health", 200, {"status": "ok"})
            chat = request("gateway", "/v1/chat/completions", "POST",
                           '{"messages":[{"role":"user","content":"integration"}],"model":"mock"}')
            if (chat[0] != 200 or not isinstance(chat[1], dict)
                    or chat[1].get("object") != "chat.completion"
                    or not chat[1].get("choices")):
                raise RuntimeError("Unexpected gateway chat response: HTTP "
                                   + str(chat[0]) + " (body omitted)")
            for header in ("x-request-id", "x-gateway-overhead-ms", "x-security-action"):
                if header not in chat[2]:
                    raise RuntimeError("Missing gateway chat header: " + header)
            if chat[2]["x-security-action"] != "allow":
                raise RuntimeError("Unexpected gateway security action")
            print("PASS: gateway mock chat contract", flush=True)
            expect("ml", "/health", 200, {"status": "ok"})
            ml_ready = request("ml", "/ready")
            if (
                ml_ready[0] != 200
                or ml_ready[1].get("status") != "ready"
                or ml_ready[1].get("mock") is not True
                or ml_ready[1].get("protection_mode") != "mock"
                or ml_ready[1].get("protection_ready") is not False
            ):
                raise RuntimeError("Unexpected ML mock readiness contract")
            embedding = request("ml", "/v1/embeddings", "POST", '{"text":"integration"}')
            if (embedding[0] != 200 or not embedding[1].get("mock")
                    or len(embedding[1].get("embedding", [])) != 312
                    or abs(sum(value * value for value in embedding[1]["embedding"]) - 1.0) > 1e-4):
                raise RuntimeError("Unexpected mock embedding contract")
            detection = request(
                "ml", "/v1/detect/prompt-injection", "POST",
                '{"text":"integration"}')
            if (detection[0] != 200 or detection[1].get("mock") is not True
                    or detection[1].get("detected") is not False):
                raise RuntimeError("Unexpected mock prompt-injection contract")
            print("PASS: healthy stack and mock contracts", flush=True)
            for dependency in ("redis", "ml-inference"):
                compose("stop", dependency)
                wait_ready(503)
                expect("gateway", "/health", 200, {"status": "ok"})
                print("PASS: " + dependency + " unavailable, gateway live and unready", flush=True)
                compose("start", dependency)
                wait_ready(200)
            compose("up", "-d", "fault-ml")
            compose("up", "-d", "--no-deps", "gateway", fault_gateway=True)
            wait_ready(200)
            for mode in ("http", "json", "timeout"):
                expect("fault", "/mode/" + mode, 200, {})
                if mode == "timeout":
                    started_at = time.monotonic()
                    result = request("gateway", "/ready")
                    elapsed = time.monotonic() - started_at
                    if result[0] != 503 or elapsed < 1.5:
                        raise RuntimeError(f"Timeout scenario expected delayed HTTP 503, got HTTP {result[0]} after {elapsed:.1f}s")
                else:
                    wait_ready(503)
                expect("gateway", "/health", 200, {"status": "ok"})
                state = request("fault", "/state")
                if state[0] != 200 or state[1].get("count", 0) < 1:
                    raise RuntimeError("Fault service did not receive gateway readiness request")
                print("PASS: ML " + mode + ", gateway live and unready", flush=True)
                expect("fault", "/mode/ready", 200, {})
                wait_ready(200)
        finally:
            if started:
                # Project-specific resources only; never use global prune or shared volumes.
                active_error = sys.exc_info()[0] is not None
                try:
                    compose("down", "--volumes", "--remove-orphans", timeout=120)
                except Exception:
                    if not active_error:
                        raise
                    print("FAIL: cleanup failed; original failure follows; project: " + PROJECT,
                          file=sys.stderr)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("FAIL: " + str(error), file=sys.stderr)
        raise SystemExit(1)
