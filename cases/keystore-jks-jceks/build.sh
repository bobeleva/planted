#!/bin/sh
# Plant the assets. Runs once, while the image is built.
set -eu
ROOT="${PLANTED_ROOT:-}"
CONF="$ROOT/opt/app/conf"
PASS=changeit

mkdir -p "$CONF"
keytool -genkeypair -alias svc-rsa -keyalg RSA -keysize 2048 -sigalg SHA256withRSA \
  -dname "CN=planted-keystore-jks-jceks" -validity 3650 \
  -storetype JKS -keystore "$CONF/keystore.jks" -storepass "$PASS" -keypass "$PASS" >/dev/null 2>&1
keytool -genkeypair -alias svc-ec -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA \
  -dname "CN=planted-keystore-jks-jceks" -validity 3650 \
  -storetype JCEKS -keystore "$CONF/keystore.jceks" -storepass "$PASS" -keypass "$PASS" >/dev/null 2>&1

# The trust anchor: a certificate whose private key is not in the image.
tmp="$(mktemp -d)"
keytool -genkeypair -alias ca -keyalg EC -groupname secp384r1 -sigalg SHA384withECDSA \
  -dname "CN=planted-trust-anchor" -validity 3650 -ext bc:c=ca:true \
  -storetype PKCS12 -keystore "$tmp/ca.p12" -storepass "$PASS" >/dev/null 2>&1
keytool -exportcert -alias ca -rfc -file "$tmp/ca.crt" \
  -storetype PKCS12 -keystore "$tmp/ca.p12" -storepass "$PASS" >/dev/null 2>&1
keytool -importcert -noprompt -alias trust-anchor -file "$tmp/ca.crt" \
  -storetype PKCS12 -keystore "$CONF/truststore.p12" -storepass "$PASS" >/dev/null 2>&1
rm -rf "$tmp"
