#!/bin/sh
# Run nginx on the planted configuration. Outside the image (PLANTED_ROOT set)
# or on another port, the same file is used with only the paths and the port
# rewritten.
set -eu
ROOT="${PLANTED_ROOT:-}"
PORT="${PLANTED_PORT:-8443}"
CONF="$ROOT/etc/nginx/nginx.conf"

if [ -n "$ROOT" ] || [ "$PORT" != 8443 ]; then
  run="$(mktemp)"
  sed -e "s#/etc/nginx/tls/#$ROOT/etc/nginx/tls/#" -e "s#listen 8443 ssl;#listen $PORT ssl;#" "$CONF" > "$run"
  CONF="$run"
fi
exec nginx -c "$CONF" -g "daemon off;"
