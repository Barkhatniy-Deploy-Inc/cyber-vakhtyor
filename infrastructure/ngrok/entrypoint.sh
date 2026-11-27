#!/bin/sh
set -eu
umask 077

fail() { echo 'ngrok: missing or invalid tunnel authentication configuration' >&2; exit 1; }
[ -n "${NGROK_AUTHTOKEN:-}" ] || fail
user=${NGROK_BASIC_AUTH_USER:-}
password=${NGROK_BASIC_AUTH_PASSWORD:-}
# Restrict to a safe alphabet: no YAML/CEL escapes, separators or newlines.
case "$user" in ''|*[!a-zA-Z0-9_.@-]*) fail;; esac
case "$password" in ''|*[!a-zA-Z0-9_.@-]*) fail;; esac
[ "${#password}" -ge 8 ] && [ "${#password}" -le 128 ] || fail

policy=$(mktemp "${TMPDIR:-/tmp}/ngrok-policy.XXXXXXXX") || fail
cat > "$policy" <<EOF
on_http_request:
  - actions:
      - type: basic-auth
        config:
          enforce: true
          credentials:
            - "$user:$password"
  - expressions:
      - "req.url.path != '/v1/chat/completions' || req.method != 'POST'"
    actions:
      - type: custom-response
        config:
          status_code: 404
EOF
unset NGROK_BASIC_AUTH_USER NGROK_BASIC_AUTH_PASSWORD user password
exec ngrok http gateway:8000 --traffic-policy-file "$policy" --config /etc/ngrok.yml --inspect=false --log false
