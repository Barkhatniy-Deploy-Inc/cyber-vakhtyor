#!/usr/bin/env python3
"""Exercise a disposable container's memory limit, never the application stack."""
import json
import subprocess

IMAGE = "python:3.12.8-slim-bookworm@sha256:2199a62885a12290dc9c5be3ca0681d367576ab7bf037da120e564723292a2f0"
LIMITS = {"Memory": 33554432, "MemorySwap": 33554432,
          "NanoCpus": 250000000, "PidsLimit": 32}


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, timeout=45).strip()


def check_limits(host_config):
    for key, expected in LIMITS.items():
        if host_config.get(key) != expected:
            raise ValueError(f"unsafe {key}: {host_config.get(key)!r}, expected {expected}")


def main():
    container = None
    try:
        # The capped allocation is also bounded in code if cgroup enforcement fails.
        container = docker("create", "--pull=never", "--network=none", "--read-only",
                           "--cap-drop=ALL", "--security-opt=no-new-privileges",
                           "--user=65534:65534", "--memory=32m", "--memory-swap=32m",
                           "--cpus=0.25", "--pids-limit=32", IMAGE, "python", "-c",
                           "import time; x=bytearray(48*1024*1024); time.sleep(1)")
        config = json.loads(docker("inspect", container))[0]["HostConfig"]
        check_limits(config)
        docker("start", container)
        status = docker("wait", container)
        state = json.loads(docker("inspect", container))[0]["State"]
        if status != "137" or not state["OOMKilled"]:
            raise RuntimeError(f"expected cgroup OOM (137); exit={status}, state={state}")
        print("PASS: 32 MiB memory limit caused OOM kill (exit 137); CPU 0.25, PID 32")
    finally:
        if container:
            docker("rm", "-f", container)


if __name__ == "__main__":
    main()
