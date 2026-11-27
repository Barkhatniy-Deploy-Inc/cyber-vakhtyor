#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
# Compose expands .env itself; avoid sourcing arbitrary shell code from it.
token=$(docker compose config --environment | sed -n 's/^NGROK_AUTHTOKEN=//p')
user=$(docker compose config --environment | sed -n 's/^NGROK_BASIC_AUTH_USER=//p')
password=$(docker compose config --environment | sed -n 's/^NGROK_BASIC_AUTH_PASSWORD=//p')
case "$user" in ''|*[!a-zA-Z0-9_.@-]*) user=;; esac
case "$password" in ''|*[!a-zA-Z0-9_.@-]*) password=;; esac
if [ -z "$token" ] || [ -z "$user" ] || [ "${#password}" -lt 8 ] || [ "${#password}" -gt 128 ]; then
  echo 'Set NGROK_AUTHTOKEN, NGROK_BASIC_AUTH_USER, and an 8-128 character NGROK_BASIC_AUTH_PASSWORD before starting the tunnel.' >&2
  exit 1
fi
docker compose --profile tunnel up -d
echo 'Tunnel starting; run make tunnel-url to retrieve its public URL.'
