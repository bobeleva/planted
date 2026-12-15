#!/bin/sh
# Plant the assets. Runs once, while the image is built.
# The key-exchange setting is the static file /etc/nginx/nginx.conf.
set -eu
ROOT="${PLANTED_ROOT:-}"
TLS="$ROOT/etc/nginx/tls"

mkdir -p "$TLS"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$TLS/server.key" 2>/dev/null
openssl req -x509 -key "$TLS/server.key" -sha384 -days 3650 \
  -subj "/CN=planted-tls-nginx-hybrid-mlkem" -out "$TLS/server.crt"
chmod 600 "$TLS/server.key"
