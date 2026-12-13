#!/bin/sh
set -eu
ROOT="${PLANTED_ROOT:-}"

exec openssl s_server -accept "${PLANTED_PORT:-8443}" \
  -cert "$ROOT/etc/tls/server.crt" \
  -key "$ROOT/etc/tls/server.key" \
  -tls1_3 -groups X25519:P-256 -www
