#!/bin/sh
# Prove that case.yaml tells the truth about this image.
set -eu
ROOT="${PLANTED_ROOT:-}"
PORT="${PLANTED_PORT:-8443}"
HERE="$(cd "$(dirname "$0")" && pwd)"

fail() { echo "FAIL: $1" >&2; exit 1; }

# server-key, server-cert
openssl rsa -in "$ROOT/etc/tls/server.key" -noout -text 2>/dev/null \
  | grep -q "Private-Key: (2048 bit" || fail "server key is not RSA-2048"
openssl x509 -in "$ROOT/etc/tls/server.crt" -noout -text \
  | grep -q "Public-Key: (2048 bit)" || fail "certificate key is not RSA-2048"

# kex-x25519, kex-p256: a client that offers only one group must get a
# handshake for the two planted groups and be refused for any other.
PLANTED_PORT="$PORT" sh "$HERE/serve.sh" >/dev/null 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT

handshake() {
  openssl s_client -connect "127.0.0.1:$PORT" -tls1_3 -groups "$1" </dev/null 2>&1 \
    | grep -q "New, TLSv1.3, Cipher is TLS_"
}

tries=0
until handshake X25519; do
  tries=$((tries + 1))
  [ "$tries" -lt 20 ] || fail "no TLS 1.3 handshake with X25519"
  sleep 1
done
handshake P-256 || fail "no TLS 1.3 handshake with P-256"
if handshake P-384; then fail "server accepted P-384, which is not planted"; fi

echo "ok tls-rsa2048"
