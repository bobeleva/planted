#!/bin/sh
# cdxgen: a dangling symbolic link in the scanned directory.
#
# Seen on 2026-12-13 with `-r --include-crypto` and the 13.0.0 image that the
# old path ghcr.io/cyclonedx/cdxgen:master still serves: ENOENT, no BOM.
# This runs the same directory through a current release, three ways.
#
#   IMAGE=ghcr.io/cdxgen/cdxgen:v13.9.0 sh repro/cdxgen/dangling-symlink.sh
#
# Needs docker, openssl and jq.
set -u
IMAGE="${IMAGE:-ghcr.io/cdxgen/cdxgen:v13.9.0}"

work="$(mktemp -d)"
mkdir -p "$work/app/keys" "$work/out"
chmod 777 "$work/out"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/app/keys/ec.pem" 2>/dev/null
ln -s /nowhere/ca.crt "$work/app/keys/ca.pem"
chmod -R a+rX "$work/app"

docker pull --quiet "$IMAGE" >/dev/null
echo "image: $(docker image inspect --format '{{index .RepoDigests 0}}' "$IMAGE")"
echo "tree:"; ls -l "$work/app/keys"

run() {
  label="$1"; shift
  rm -f "$work/out/bom.json"
  echo
  echo "== $label"
  docker run --rm -v "$work/app:/app:rw" -v "$work/out:/out:rw" "$@" >"$work/log" 2>&1
  echo "exit: $?"
  tail -n 12 "$work/log"
  if [ -s "$work/out/bom.json" ]; then
    jq -c '.metadata.tools.components[]? | {name, version}' "$work/out/bom.json" | head -n 3
    jq -c '.components[]? | select(.type == "cryptographic-asset") | {name, t: .cryptoProperties.assetType, m: .cryptoProperties.relatedCryptoMaterialProperties}' "$work/out/bom.json"
  else
    echo "no BOM written"
  fi
}

run "cbom" --entrypoint cbom "$IMAGE" -o /out/bom.json /app
run "cbom -t rootfs" --entrypoint cbom "$IMAGE" -t rootfs -o /out/bom.json /app
run "cdxgen -r --include-crypto" "$IMAGE" -r /app -o /out/bom.json --include-crypto
