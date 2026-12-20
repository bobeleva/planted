#!/bin/sh
# The same RSA and EC keys in DER: PKCS#8, and the older PKCS#1 and SEC1 structures.
# With OpenSSL 3.0 `openssl pkey -outform DER` writes the older ones.
#
#   CBOMKIT=/path/to/cbomkit/bin/cbomkit sh repro/cbomkit-cli/der-private-keys.sh
set -eu
CBOMKIT="${CBOMKIT:-cbomkit}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/scan"; cd "$work/scan"
openssl version
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out ../rsa.pem 2>/dev/null
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ../ec.pem
for key in rsa ec; do
  openssl pkcs8 -topk8 -nocrypt -in "../$key.pem" -outform DER -out "$key-pkcs8.der"
  openssl pkey -in "../$key.pem" -outform DER -out "$key-pkey-default.der"
done
openssl rsa -in ../rsa.pem -traditional -outform DER -out rsa-pkcs1.der 2>/dev/null
openssl rsa -in ../rsa.pem -traditional -out rsa-pkcs1.pem 2>/dev/null
openssl ec -in ../ec.pem -outform DER -out ec-sec1.der 2>/dev/null
openssl ec -in ../ec.pem -out ec-sec1.pem 2>/dev/null
openssl rsa -in ../rsa.pem -pubout -outform DER -out rsa-public-spki.der 2>/dev/null
openssl rsa -in ../rsa.pem -RSAPublicKey_out -outform DER -out rsa-public-pkcs1.der 2>/dev/null
openssl rsa -in ../rsa.pem -RSAPublicKey_out -out rsa-public-pkcs1.pem 2>/dev/null
"$CBOMKIT" scan dir . -o "$work/bom.json"
python3 - "$work" <<'PY'
import json, sys
from pathlib import Path

work = Path(sys.argv[1])
components = json.loads((work / "bom.json").read_text()).get("components", [])
for path in sorted((work / "scan").iterdir()):
    names = sorted(
        (c["cryptoProperties"].get("relatedCryptoMaterialProperties") or {}).get("type") or c["name"]
        for c in components if c.get("cryptoProperties")
        for o in (c.get("evidence") or {}).get("occurrences") or [] if o["location"] == path.name)
    print(f"{path.name:<24} {', '.join(names) or 'nothing'}")
PY
