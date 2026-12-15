#!/bin/sh
# Prove that case.yaml tells the truth about this image.
set -eu
ROOT="${PLANTED_ROOT:-}"
DEPLOY="$ROOT/srv/deploy"

fail() { echo "FAIL: $1" >&2; exit 1; }
# the value of a `key: value` line, base64-decoded
decoded() { awk -v key="$2:" '$1 == key { print $2 }' "$1" | base64 -d; }
# a PEM block written as an indented block scalar
block() { sed -n '/-----BEGIN/,/-----END/p' "$1" | sed 's/^ *//'; }
key_text() { openssl pkey -noout -text 2>/dev/null; }
cert_text() { openssl x509 -noout -text 2>/dev/null; }

# Nothing here is a plain PEM file: no line starts with a PEM header.
if grep -l "^-----BEGIN" "$DEPLOY"/* 2>/dev/null; then fail "a manifest holds PEM that is not indented"; fi

# secret-tls-key, secret-tls-cert
grep -q "^type: kubernetes.io/tls\$" "$DEPLOY/tls-secret.yaml" || fail "tls-secret.yaml is not a kubernetes.io/tls Secret"
decoded "$DEPLOY/tls-secret.yaml" tls.key | key_text | grep -q "Private-Key: (3072 bit" || fail "tls.key is not RSA-3072"
cert="$(decoded "$DEPLOY/tls-secret.yaml" tls.crt | cert_text)"
echo "$cert" | grep -q "Public-Key: (3072 bit)" || fail "tls.crt key is not RSA-3072"
echo "$cert" | grep -q "Signature Algorithm: sha256WithRSAEncryption" || fail "tls.crt is not signed with sha256WithRSAEncryption"

# kubeconfig-client-key, kubeconfig-client-cert
decoded "$DEPLOY/kubeconfig" client-key-data | key_text | grep -q "ASN1 OID: prime256v1" || fail "client-key-data is not P-256"
cert="$(decoded "$DEPLOY/kubeconfig" client-certificate-data | cert_text)"
echo "$cert" | grep -q "ASN1 OID: prime256v1" || fail "client-certificate-data key is not P-256"
echo "$cert" | grep -q "Signature Algorithm: ecdsa-with-SHA256" || fail "client-certificate-data is not signed with ecdsa-with-SHA256"

# configmap-ca-cert: indented PEM, a certificate only
grep -q "^    -----BEGIN CERTIFICATE-----\$" "$DEPLOY/ca-configmap.yaml" || fail "ca.crt is not indented PEM"
cert="$(block "$DEPLOY/ca-configmap.yaml" | cert_text)"
echo "$cert" | grep -q "ASN1 OID: secp384r1" || fail "ca.crt key is not P-384"
echo "$cert" | grep -q "Signature Algorithm: ecdsa-with-SHA384" || fail "ca.crt is not signed with ecdsa-with-SHA384"
if grep -q "PRIVATE KEY" "$DEPLOY/ca-configmap.yaml"; then fail "ca-configmap.yaml holds a private key"; fi

# stringdata-signing-key: indented PEM
grep -q "^    -----BEGIN PRIVATE KEY" "$DEPLOY/signing-secret.yaml" || fail "signing.key is not indented PEM"
block "$DEPLOY/signing-secret.yaml" | key_text | grep -q "ED25519 Private-Key" || fail "signing.key is not Ed25519"

echo "ok k8s-secret-pem"
