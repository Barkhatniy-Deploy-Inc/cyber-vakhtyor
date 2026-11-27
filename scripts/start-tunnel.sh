#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
# Compose expands .env itself; avoid sourcing arbitrary shell code from it.
token=$(docker compose config --environment | sed -n 's/^NGROK_AUTHTOKEN=//p')
if [ -z "$token" ]; then
  echo 'Set NGROK_AUTHTOKEN in .env or the environment before starting the tunnel.' >&2
  exit 1
fi
docker compose --profile tunnel up -d
echo 'Tunnel starting; run make tunnel-url to retrieve its public URL.'
