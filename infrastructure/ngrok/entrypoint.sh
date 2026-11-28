#!/bin/sh
set -eu
umask 077

fail() { echo 'ngrok: NGROK_AUTHTOKEN is required' >&2; exit 1; }
[ -n "${NGROK_AUTHTOKEN:-}" ] || fail

policy=$(mktemp "${TMPDIR:-/tmp}/ngrok-policy.XXXXXXXX") || fail
cat > "$policy" <<EOF
on_http_request:
  - expressions:
      - "req.url.path != '/v1/chat/completions' || req.method != 'POST'"
    actions:
      - type: custom-response
        config:
          status_code: 404
EOF
exec ngrok http gateway:8000 --traffic-policy-file "$policy" --config /etc/ngrok.yml --inspect=false --log false
