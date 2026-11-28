#!/usr/bin/env python3
"""Run the observability smoke test in a disposable Compose project.

Usage: python3 scripts/observability-tests/integration.py
Requires Docker Compose v2 with support for !reset.
"""
import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROJECT = "obs-test-" + uuid.uuid4().hex
# No application or COMPOSE_* variables may leak into Compose interpolation.
ENV = {key: os.environ[key] for key in ("PATH", "HOME", "DOCKER_CONFIG", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH") if key in os.environ}
COMPOSE = ["docker", "compose", "--project-name", PROJECT, "--project-directory", str(ROOT),
           "--env-file", os.devnull, "-f", str(ROOT / "docker-compose.yml"),
           "-f", str(Path(__file__).with_name("isolated-compose.yml")), "--profile", "observability"]


def run(args, **kwargs):
    return subprocess.run(args, cwd=ROOT, env=ENV, check=True, **kwargs)


def validate(config):
    assert config["name"] == PROJECT
    assert set(config["services"]) == {"redis", "ml-inference", "gateway", "prometheus"}
    for service in config["services"].values():
        assert not service.get("ports"), "host ports are forbidden"
        assert not service.get("container_name"), "fixed container names are forbidden"
        assert not service.get("network_mode"), "external network modes are forbidden"
    for kind in ("networks", "volumes"):
        for resource in config.get(kind, {}).values():
            assert not resource.get("external"), f"external {kind} forbidden"
            assert resource["name"].startswith(PROJECT + "_"), f"unscoped {kind} forbidden"


def probe(code):
    return subprocess.run(COMPOSE + ["exec", "-T", "gateway", "python", "-c", code],
                          cwd=ROOT, env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def wait_for(description, code, timeout=120):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if probe(code):
            print(description + ": OK", flush=True)
            return
        time.sleep(2)
    raise RuntimeError(description + " timed out")


def main():
    config = json.loads(run(COMPOSE + ["config", "--format", "json"], capture_output=True, text=True).stdout)
    validate(config)
    # Refuse even an extraordinarily unlikely project-name collision.
    for kind, command in (("containers", ["docker", "ps", "-aq"]),
                          ("networks", ["docker", "network", "ls", "-q"]),
                          ("volumes", ["docker", "volume", "ls", "-q"])):
        existing = run(command + ["--filter", "label=com.docker.compose.project=" + PROJECT], capture_output=True, text=True).stdout
        if existing.strip():
            raise RuntimeError(f"project already owns {kind}; refusing to run")
    try:
        run(COMPOSE + ["up", "-d", "--build", "redis", "ml-inference", "gateway", "prometheus"])
        wait_for("Prometheus ready", "import urllib.request; urllib.request.urlopen('http://prometheus:9090/-/ready', timeout=2).read()")
        wait_for("gateway scraped up=1", "import json,urllib.request; d=json.load(urllib.request.urlopen('http://prometheus:9090/api/v1/query?query=up%7Bjob%3D%22gateway%22%7D', timeout=2)); assert d['status']=='success' and any(x['metric'].get('instance')=='gateway:8000' and float(x['value'][1])==1 for x in d['data']['result'])")
        run(COMPOSE + ["stop", "prometheus"])
        wait_for("gateway healthy after collector stop", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).read()", timeout=30)
    finally:
        run(COMPOSE + ["down", "--volumes", "--remove-orphans"])


if __name__ == "__main__":
    try:
        main()
    except (subprocess.CalledProcessError, RuntimeError, AssertionError) as exc:
        print(f"Integration test failed: {exc}", file=sys.stderr)
        sys.exit(1)
