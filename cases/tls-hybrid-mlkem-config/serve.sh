#!/bin/sh
# The groups are not given here. They come from the configuration file.
set -eu
ROOT="${PLANTED_ROOT:-}"

OPENSSL_CONF="$ROOT/etc/planted/openssl.cnf" exec openssl s_server \
  -accept "${PLANTED_PORT:-8443}" \
  -cert "$ROOT/etc/tls/server.crt" \
  -key "$ROOT/etc/tls/server.key" \
  -www
