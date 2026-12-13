#!/bin/sh
# Plant the assets. Runs once, while the image is built.
set -eu
ROOT="${PLANTED_ROOT:-}"
STORE="$ROOT/opt/app/conf/keystore.p12"

mkdir -p "$(dirname "$STORE")"
keytool -genkeypair -alias svc-rsa -keyalg RSA -keysize 3072 -sigalg SHA256withRSA \
  -dname "CN=planted-keystore-java" -validity 3650 \
  -storetype PKCS12 -keystore "$STORE" -storepass changeit >/dev/null 2>&1
keytool -genkeypair -alias svc-ec -keyalg EC -groupname secp384r1 -sigalg SHA384withECDSA \
  -dname "CN=planted-keystore-java" -validity 3650 \
  -storetype PKCS12 -keystore "$STORE" -storepass changeit >/dev/null 2>&1
