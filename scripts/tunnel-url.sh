#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
docker compose exec -T gateway python -c '
import json, sys, urllib.request
try:
    with urllib.request.urlopen("http://ngrok:4040/api/tunnels", timeout=3) as response:
        tunnels = json.load(response).get("tunnels", [])
    urls = [t["public_url"] for t in tunnels if t.get("public_url", "").startswith("https://")]
    if not urls:
        raise ValueError("no HTTPS tunnel available yet")
    print("\n".join(urls))
except (OSError, ValueError, KeyError) as exc:
    print("Cannot retrieve tunnel URL: " + str(exc), file=sys.stderr)
    sys.exit(1)
'
