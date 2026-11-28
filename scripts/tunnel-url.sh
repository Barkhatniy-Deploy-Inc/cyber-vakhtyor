#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
exec python3 -c '
import json, re, subprocess, sys

def read_status(*args):
    result = subprocess.run(["docker", "compose", "--profile", "tunnel", "exec", "-T", "tailscale", "tailscale", *args, "--json"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, text=True)
    return json.loads(result.stdout)

try:
    status = read_status("status")
    funnel = read_status("funnel", "status")
    host = status["Self"]["DNSName"].rstrip(".").lower()
    if status.get("BackendState") != "Running" or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+", host):
        raise ValueError()
    authority = host + ":443"
    handlers = funnel.get("Web", {}).get(authority, {}).get("Handlers")
    if funnel.get("AllowFunnel", {}).get(authority) is not True or handlers != {"/": {"Proxy": "http://tunnel-proxy:8080"}}:
        raise ValueError()
    print("https://" + host)
except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError):
    print("Cannot retrieve an active Funnel URL; check Tailscale and Funnel status and try again.", file=sys.stderr)
    sys.exit(1)
'
