#!/bin/sh
# Plant the assets. Runs once, while the image is built.
set -eu
ROOT="${PLANTED_ROOT:-}"

mkdir -p "$ROOT/etc/tls"
openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 3650 \
  -subj "/CN=planted-tls-rsa2048" \
  -keyout "$ROOT/etc/tls/server.key" \
  -out "$ROOT/etc/tls/server.crt" 2>/dev/null
chmod 600 "$ROOT/etc/tls/server.key"
