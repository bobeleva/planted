#!/bin/sh
# Prove that case.yaml tells the truth about this image.
set -eu
ROOT="${PLANTED_ROOT:-}"
KEYS="$ROOT/srv/app/keys"

fail() { echo "FAIL: $1" >&2; exit 1; }
key_text() { openssl pkey -in "$1" -noout -text 2>/dev/null; }

# ec-p256-pkcs8
head -n 1 "$KEYS/ec-p256.pk8.pem" | grep -q "BEGIN PRIVATE KEY" || fail "ec-p256.pk8.pem is not PKCS#8"
key_text "$KEYS/ec-p256.pk8.pem" | grep -q "ASN1 OID: prime256v1" || fail "ec-p256.pk8.pem is not P-256"

# ec-p256-sec1
head -n 1 "$KEYS/ec-p256.sec1.pem" | grep -q "BEGIN EC PRIVATE KEY" || fail "ec-p256.sec1.pem is not SEC1"
key_text "$KEYS/ec-p256.sec1.pem" | grep -q "ASN1 OID: prime256v1" || fail "ec-p256.sec1.pem is not P-256"

# ed25519
key_text "$KEYS/ed25519.pem" | grep -q "ED25519 Private-Key" || fail "ed25519.pem is not Ed25519"

# rsa-4096
key_text "$KEYS/rsa-4096.pem" | grep -q "Private-Key: (4096 bit" || fail "rsa-4096.pem is not RSA-4096"

# cert-ec-p256
cert="$(openssl x509 -in "$KEYS/ec-p256.crt" -noout -text)"
echo "$cert" | grep -q "ASN1 OID: prime256v1" || fail "certificate key is not P-256"
echo "$cert" | grep -q "Signature Algorithm: ecdsa-with-SHA384" || fail "certificate is not signed with ecdsa-with-SHA384"

echo "ok keys-on-disk"
