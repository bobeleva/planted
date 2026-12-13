#!/bin/sh
# Plant the assets. Runs once, while the image is built.
# The key-exchange setting is the static file /etc/planted/openssl.cnf.
set -eu
ROOT="${PLANTED_ROOT:-}"

mkdir -p "$ROOT/etc/tls"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$ROOT/etc/tls/server.key" 2>/dev/null
openssl req -x509 -key "$ROOT/etc/tls/server.key" -sha256 -days 3650 \
  -subj "/CN=planted-tls-hybrid-mlkem-config" -out "$ROOT/etc/tls/server.crt"
chmod 600 "$ROOT/etc/tls/server.key"
