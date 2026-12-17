#!/usr/bin/env bash
# The trust store of ubi9/ubi-minimal, scanned with a given cbomkit-theia binary.
# Usage: ubi-292.sh <cbomkit-theia binary> <dir with the bundles of /etc/pki/ca-trust/extracted copied out of the image>
set -euo pipefail
theia="$1"; store="$2"
bundle="$store/openssl/ca-bundle.trust.crt"
echo "TRUSTED CERTIFICATE blocks in ca-bundle.trust.crt: $(grep -c -- '-----BEGIN TRUSTED CERTIFICATE-----' "$bundle")"
work="$(mktemp -d)"; mkdir "$work/scan"; cp "$bundle" "$work/scan/"
"$theia" dir "$work/scan" > "$work/bom.json" 2> "$work/log.txt" || { cat "$work/log.txt"; exit 1; }
echo "certificates from ca-bundle.trust.crt alone: $(jq '[.components[]? | select(.cryptoProperties.assetType == "certificate")] | length' "$work/bom.json")"
echo "warnings: $(grep -ci 'level=warn' "$work/log.txt" || true)"
grep -i 'level=warn' "$work/log.txt" | sed -E 's/time="[^"]*" //' | sort | uniq -c | sort -rn | head -5 || true
"$theia" dir "$store" > "$work/all.json" 2> "$work/all.txt" || { cat "$work/all.txt"; exit 1; }
echo "certificates from the four bundles together: $(jq '[.components[]? | select(.cryptoProperties.assetType == "certificate")] | length' "$work/all.json")"
echo "warnings on the four bundles: $(grep -ci 'level=warn' "$work/all.txt" || true)"
grep -i 'level=warn' "$work/all.txt" | sed -E 's/time="[^"]*" //' | sort | uniq -c | sort -rn | head -5 || true
