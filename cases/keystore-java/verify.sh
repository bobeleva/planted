#!/bin/sh
# Prove that case.yaml tells the truth about this image.
set -eu
ROOT="${PLANTED_ROOT:-}"
STORE="$ROOT/opt/app/conf/keystore.p12"

fail() { echo "FAIL: $1" >&2; exit 1; }
entry() { keytool -list -v -alias "$1" -storetype PKCS12 -keystore "$STORE" -storepass changeit 2>/dev/null; }

# svc-rsa
entry svc-rsa | grep -q "3072-bit RSA key" || fail "svc-rsa is not RSA-3072"
# svc-ec
entry svc-ec | grep -q "384-bit EC (secp384r1) key" || fail "svc-ec is not P-384"

echo "ok keystore-java"
