#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
port=$(docker compose port gateway 8000 | sed -n 's/.*://p')
if [ -z "$port" ]; then
  echo 'Gateway is not running; start it with make up.' >&2
  exit 1
fi
for endpoint in health ready; do
  echo "Checking /$endpoint"
  curl --fail --silent --show-error --max-time 10 "http://127.0.0.1:$port/$endpoint"
  echo
done
