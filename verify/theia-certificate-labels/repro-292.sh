#!/usr/bin/env bash
# The reproduction from cbomkit/cbomkit-theia#292, run with a given cbomkit-theia binary,
# plus a certificate file that holds only a private key and one that holds only a request.
# Usage: repro-292.sh <cbomkit-theia binary> <work dir>
set -euo pipefail
theia="$1"
mkdir -p "$2" && cd "$2"
mkdir -p scan
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key \
  -out ca.crt -subj "/CN=Example Root" -days 30 2>/dev/null
# OpenSSL's trusted certificate form, as in ca-bundle.trust.crt
openssl x509 -in ca.crt -trustout -addtrust serverAuth -out scan/ca-bundle.trust.crt
openssl x509 -in ca.crt -trustout -addtrust serverAuth -out scan/trusted-roots
# The legacy "X509 CERTIFICATE" label
sed 's/ CERTIFICATE-----/ X509 CERTIFICATE-----/' ca.crt > scan/legacy-label.pem
# Certificate extensions on files that hold no certificate
cp ca.key scan/key-only.pem
openssl req -new -key ca.key -subj "/CN=Example Request" -out scan/request-only.crt 2>/dev/null

head -1 scan/ca-bundle.trust.crt scan/legacy-label.pem scan/key-only.pem scan/request-only.crt
"$theia" dir scan > bom.json 2> log.txt || { cat log.txt; exit 1; }
echo "--- warnings"
grep -i 'level=warn' log.txt || echo "(none)"
echo "--- certificates"
jq -c '.components[] | select(.cryptoProperties.assetType == "certificate")
  | {name, location: .evidence.occurrences[0].location}' bom.json | sort
echo "certificates: $(jq '[.components[] | select(.cryptoProperties.assetType == "certificate")] | length' bom.json)"
