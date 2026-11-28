#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
# Compose expands .env itself; avoid sourcing arbitrary shell code from it.
if ! environment=$(docker compose config --environment 2>/dev/null); then
  echo 'Cannot read Compose environment; check your Compose configuration.' >&2
  exit 1
fi
key=$(printf '%s\n' "$environment" | sed -n 's/^TS_AUTHKEY=//p')
if [ -z "$key" ]; then
  echo 'Set TS_AUTHKEY before starting the tunnel.' >&2
  exit 1
fi
unset environment key
docker compose --profile tunnel up -d tailscale
echo 'Tunnel starting; run make tunnel-url to retrieve its public URL.'
