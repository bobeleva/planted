#!/bin/sh
# Prove that case.yaml tells the truth about this image.
set -eu
ROOT="${PLANTED_ROOT:-}"
CONF="$ROOT/opt/app/conf"

fail() { echo "FAIL: $1" >&2; exit 1; }
entry() { keytool -list -v -alias "$1" -storetype "$2" -keystore "$3" -storepass changeit 2>/dev/null; }
magic() { od -An -tx1 -N4 "$1" | tr -d ' \n'; }

# jks-rsa: the store is in the JKS format, and the key in it is RSA-2048
[ "$(magic "$CONF/keystore.jks")" = "feedfeed" ] || fail "keystore.jks is not in the JKS format"
entry svc-rsa JKS "$CONF/keystore.jks" | grep -q "Entry type: PrivateKeyEntry" || fail "svc-rsa is not a private key entry"
entry svc-rsa JKS "$CONF/keystore.jks" | grep -q "2048-bit RSA key" || fail "svc-rsa is not RSA-2048"

# jceks-ec: the store is in the JCEKS format, and the key in it is P-256
[ "$(magic "$CONF/keystore.jceks")" = "cececece" ] || fail "keystore.jceks is not in the JCEKS format"
entry svc-ec JCEKS "$CONF/keystore.jceks" | grep -q "Entry type: PrivateKeyEntry" || fail "svc-ec is not a private key entry"
entry svc-ec JCEKS "$CONF/keystore.jceks" | grep -q "256-bit EC (secp256r1) key" || fail "svc-ec is not P-256"

# trust-anchor: a certificate only, P-384, signed with SHA384withECDSA
anchor="$(entry trust-anchor PKCS12 "$CONF/truststore.p12")"
echo "$anchor" | grep -q "Entry type: trustedCertEntry" || fail "trust-anchor is not a certificate-only entry"
echo "$anchor" | grep -q "384-bit EC (secp384r1) key" || fail "trust-anchor is not P-384"
echo "$anchor" | grep -q "Signature algorithm name: SHA384withECDSA" || fail "trust-anchor is not signed with SHA384withECDSA"
keytool -list -storetype PKCS12 -keystore "$CONF/truststore.p12" -storepass changeit 2>/dev/null \
  | grep -q "PrivateKeyEntry" && fail "truststore.p12 holds a private key"

echo "ok keystore-jks-jceks"
