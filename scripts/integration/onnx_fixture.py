"""Exercise the synthetic ONNX fixture in a disposable Compose project."""

import json
import os
import signal
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROJECT = "onnx-" + uuid.uuid4().hex
ENV = {
    key: os.environ[key]
    for key in (
        "PATH",
        "HOME",
        "DOCKER_HOST",
        "DOCKER_CONTEXT",
        "DOCKER_CONFIG",
        "DOCKER_CERT_PATH",
        "DOCKER_TLS_VERIFY",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    )
    if key in os.environ
}
ENV.update(ML_INFERENCE_MODE="onnx", ONNX_MODEL_PATH="/models/synthetic.onnx")


def validate_mounts(service):
    """Allow exactly the fixed read-only fixture; never arbitrary host mounts."""
    fixture = ROOT / "services/ml-inference/synthetic.onnx"
    if fixture.is_symlink() or not fixture.is_file() or fixture.resolve() != fixture:
        raise RuntimeError("Invalid fixture file")
    mounts = service.get("volumes", [])
    if len(mounts) != 1:
        raise RuntimeError("Refusing unexpected mounts")
    mount = mounts[0]
    if not (
        mount.get("type") == "bind"
        and mount.get("source") == str(fixture)
        and mount.get("target") == "/models/synthetic.onnx"
        and mount.get("read_only") is True
        and mount.get("bind", {}).get("create_host_path") is False
    ):
        raise RuntimeError("Refusing unexpected bind mount")


CHECK = r"""
import json, urllib.request
base = "http://127.0.0.1:8001"
with urllib.request.urlopen(base + "/ready", timeout=30) as response:
    ready = json.load(response)
assert ready["status"] == "ready" and ready["mock"] is False
request = urllib.request.Request(base + "/v1/onnx/check", method="POST")
with urllib.request.urlopen(request, timeout=30) as response:
    result = json.load(response)
assert result["mock"] is False
assert result["provider"] == "CPUExecutionProvider"
assert result["output"] == [2.0, 4.0, 6.0]
"""


def interrupted(signum, _frame):
    raise SystemExit(128 + signum)


def main():
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, interrupted)
    with tempfile.TemporaryDirectory(prefix="onnx-compose-") as temp:
        env_file = Path(temp) / "empty.env"
        env_file.touch()
        base = [
            "docker",
            "compose",
            "--project-name",
            PROJECT,
            "--project-directory",
            str(ROOT),
            "--env-file",
            str(env_file),
            "-f",
            str(ROOT / "docker-compose.yml"),
            "-f",
            str(ROOT / "scripts/integration/onnx-compose.yml"),
        ]

        def compose(*args, timeout=300):
            return subprocess.run(
                base + list(args),
                env=ENV,
                check=True,
                timeout=timeout,
                capture_output=True,
                text=True,
            )

        started = False
        try:
            config = json.loads(compose("config", "--format", "json").stdout)
            for kind in ("networks", "volumes"):
                for resource in config.get(kind, {}).values():
                    if resource.get("external") or not resource.get(
                        "name", ""
                    ).startswith(PROJECT + "_"):
                        raise RuntimeError("Refusing non-isolated Compose " + kind)
            service = config["services"]["ml-inference"]
            if service.get("container_name"):
                raise RuntimeError("Refusing shared container name")
            validate_mounts(service)
            started = True
            compose("up", "-d", "--build", "--wait", "ml-inference", timeout=600)
            compose("exec", "-T", "ml-inference", "python", "-c", CHECK, timeout=90)
            print("PASS: synthetic ONNX fixture on CPU", flush=True)
        finally:
            if started:
                active_error = sys.exc_info()[0] is not None
                try:
                    compose("down", "--volumes", "--remove-orphans", timeout=120)
                except (subprocess.SubprocessError, OSError):
                    print("FAIL: cleanup failed; project: " + PROJECT, file=sys.stderr)
                    if not active_error:
                        raise


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as error:  # noqa: BLE001 - CLI reports failure
        print("FAIL: ONNX fixture test failed: " + str(error), file=sys.stderr)
        raise SystemExit(1)
