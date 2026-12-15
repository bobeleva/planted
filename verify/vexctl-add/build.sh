#!/usr/bin/env bash
# Build vexctl at a given ref with `go install`, then build the go-vex helper
# (govex-effective) against the exact go-vex version embedded in that binary.
#
# Usage: build.sh <ref> <tooldir>     e.g. build.sh v0.4.4 /tmp/tools/v0.4.4
set -euo pipefail
export GOTOOLCHAIN=auto

ref="$1"
out="$2"
here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$out"

echo "### go install github.com/openvex/vexctl@$ref"
GOBIN="$out" go install "github.com/openvex/vexctl@$ref"

echo "### module version that @$ref resolved to"
(cd "$(mktemp -d)" && go list -m -json "github.com/openvex/vexctl@$ref") || true

echo "### build info of the installed binary (go version -m, openvex modules only)"
go version -m "$out/vexctl" | grep -E '^[^[:space:]]|[[:space:]](path|mod)[[:space:]]|openvex'

echo "### vexctl version --json"
"$out/vexctl" version --json || true

govex="$(go version -m "$out/vexctl" | awk '$1=="dep" && $2=="github.com/openvex/go-vex" {print $3}')"
echo "### go-vex version embedded in vexctl@$ref: ${govex:?not found}"

tmp="$(mktemp -d)"
cp "$here/govex-effective/main.go" "$tmp/"
(
  cd "$tmp"
  go mod init verify/govex-effective >/dev/null 2>&1
  go get "github.com/openvex/go-vex/pkg/vex@$govex"
  go build -o "$out/govex-effective" .
)
echo "### govex-effective built against: $(go version -m "$out/govex-effective" | awk '$1=="dep" && $2=="github.com/openvex/go-vex" {print $2" "$3}')"
