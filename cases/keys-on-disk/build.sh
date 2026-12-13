#!/bin/sh
# Plant the assets. Runs once, while the image is built.
set -eu
ROOT="${PLANTED_ROOT:-}"
KEYS="$ROOT/srv/app/keys"

mkdir -p "$KEYS"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$KEYS/ec-p256.pk8.pem" 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$KEYS/ec-p256.sec1.pem" 2>/dev/null
openssl genpkey -algorithm ED25519 -out "$KEYS/ed25519.pem" 2>/dev/null
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out "$KEYS/rsa-4096.pem" 2>/dev/null
openssl req -x509 -key "$KEYS/ec-p256.pk8.pem" -sha384 -days 3650 \
  -subj "/CN=planted-keys-on-disk" -out "$KEYS/ec-p256.crt"
chmod 600 "$KEYS"/*.pem
