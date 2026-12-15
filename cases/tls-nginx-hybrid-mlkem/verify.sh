#!/bin/sh
# Prove that case.yaml tells the truth about this image.
set -eu
ROOT="${PLANTED_ROOT:-}"
PORT="${PLANTED_PORT:-8443}"
HERE="$(cd "$(dirname "$0")" && pwd)"
CONF="$ROOT/etc/nginx/nginx.conf"
HYBRID="X25519MLKEM768"

fail() { echo "FAIL: $1" >&2; exit 1; }

# kex-hybrid, kex-x25519-fallback: the setting as written, and written once
grep -q "^ *ssl_ecdh_curve $HYBRID:X25519;\$" "$CONF" \
  || fail "configuration does not set ssl_ecdh_curve $HYBRID:X25519"
[ "$(grep -c "ssl_ecdh_curve" "$CONF")" = 1 ] || fail "ssl_ecdh_curve is set more than once"
grep -q "^ *ssl_protocols TLSv1.3;\$" "$CONF" || fail "configuration does not restrict the server to TLS 1.3"

# server-key, server-cert
openssl pkey -in "$ROOT/etc/nginx/tls/server.key" -noout -text 2>/dev/null \
  | grep -q "ASN1 OID: secp384r1" || fail "server key is not P-384"
cert="$(openssl x509 -in "$ROOT/etc/nginx/tls/server.crt" -noout -text)"
echo "$cert" | grep -q "ASN1 OID: secp384r1" || fail "certificate key is not P-384"
echo "$cert" | grep -q "Signature Algorithm: ecdsa-with-SHA384" || fail "certificate is not signed with ecdsa-with-SHA384"

# The setting as nginx applies it: a client that offers only one group must
# get a handshake for the two configured groups and be refused for any other.
PLANTED_PORT="$PORT" sh "$HERE/serve.sh" >/dev/null 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT

handshake() {
  openssl s_client -connect "127.0.0.1:$PORT" -groups "$1" </dev/null 2>&1 \
    | grep -q "New, TLSv1.3, Cipher is TLS_"
}

tries=0
until handshake X25519; do
  tries=$((tries + 1))
  [ "$tries" -lt 20 ] || fail "no TLS 1.3 handshake with X25519"
  sleep 1
done
handshake "$HYBRID" || fail "no TLS 1.3 handshake with $HYBRID: the hybrid group is configured but not served"
if handshake P-256; then fail "server accepted P-256, which is not configured"; fi

echo "ok tls-nginx-hybrid-mlkem"
