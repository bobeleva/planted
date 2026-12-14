#!/bin/sh
# cdxgen: `cbom -t rootfs` and a key and a certificate that an application
# keeps outside the system trust directories.
#
# docs/PQC_MIGRATION.md gives `cbom -t rootfs` for "unpacked rootfs / image
# contents". This lays out a small root file system with a TLS key and
# certificate under /etc/tls and /srv/app/keys, and runs both documented
# commands on it.
#
#   IMAGE=ghcr.io/cdxgen/cdxgen:13.9.0 sh repro/cdxgen/rootfs-application-keys.sh
#
# Needs docker, openssl and jq.
set -u
IMAGE="${IMAGE:-ghcr.io/cdxgen/cdxgen:13.9.0}"

work="$(mktemp -d)"
root="$work/root"
mkdir -p "$root/etc/tls" "$root/srv/app/keys" "$root/usr/bin" "$work/out"
chmod 777 "$work/out"
printf 'ID=alpine\nVERSION_ID=3.22.0\n' > "$root/etc/os-release"
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=planted -days 30 \
  -keyout "$root/etc/tls/server.key" -out "$root/etc/tls/server.crt" 2>/dev/null
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$root/srv/app/keys/ec.pem" 2>/dev/null
openssl req -x509 -new -key "$root/srv/app/keys/ec.pem" -subj /CN=planted-ec -days 30 \
  -out "$root/srv/app/keys/ec.crt" 2>/dev/null
chmod -R a+rX "$root"

docker pull --quiet "$IMAGE" >/dev/null
echo "image: $(docker image inspect --format '{{index .RepoDigests 0}}' "$IMAGE")"
echo "tree:"; (cd "$root" && find . -type f | sort)

run() {
  label="$1"; shift
  rm -f "$work/out/bom.json"
  echo
  echo "== $label"
  docker run --rm --entrypoint cbom -v "$root:/app:rw" -v "$work/out:/out:rw" "$IMAGE" "$@" -o /out/bom.json /app >"$work/log" 2>&1
  echo "exit: $?"
  if [ -s "$work/out/bom.json" ]; then
    jq -c '.metadata.tools.components[]? | select(.name == "cdxgen") | {name, version}' "$work/out/bom.json"
    echo "cryptographic-asset components: $(jq '[.components[]? | select(.type == "cryptographic-asset")] | length' "$work/out/bom.json")"
    jq -c '.components[]? | select(.type == "cryptographic-asset") | {name, t: .cryptoProperties.assetType, m: .cryptoProperties.relatedCryptoMaterialProperties, at: [.evidence.occurrences[]?.location]}' "$work/out/bom.json"
  else
    tail -n 12 "$work/log"
    echo "no BOM written"
  fi
}

run "cbom" 
run "cbom -t rootfs" -t rootfs
