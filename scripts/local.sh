#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
case "${1:-}" in
  init) exec ./scripts/init-env.sh ;;
  start) exec docker compose up -d --build ;;
  stop) exec docker compose --profile tunnel down ;;
  status) exec docker compose --profile tunnel ps ;;
  logs) shift; exec docker compose --profile tunnel logs -f "$@" ;;
  smoke) exec ./scripts/smoke.sh ;;
  url) exec ./scripts/tunnel-url.sh ;;
  *) echo "Usage: $0 {init|start|stop|status|logs|smoke|url}" >&2; exit 2 ;;
esac
