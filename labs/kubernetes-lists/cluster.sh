#!/bin/sh
# Not part of the lab's one command: it needs docker, kind, kubectl, openssl and python3, and it starts a cluster.
#
#   ./cluster.sh ghcr.io/cdxgen/cdxgen:13.11.0
#
# It shows that the lists in the lab are what a cluster really hands out. Two TLS Secrets are created in a new kind
# cluster and saved in three ways; then cdxgen scans the three files and the script prints what it names in each.
set -eu
image="$1"
work="$(mktemp -d)"
name="lab-$$"
trap 'kind delete cluster --name "$name" >/dev/null 2>&1; rm -rf "$work"' EXIT
mkdir -m 777 "$work/tree" "$work/bom"

kind create cluster --name "$name" --kubeconfig "$work/kubeconfig" --wait 120s
export KUBECONFIG="$work/kubeconfig"
for secret in first second; do
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=$secret" \
    -keyout "$work/$secret.key" -out "$work/$secret.crt" 2>/dev/null
  kubectl create secret tls "$secret" --cert="$work/$secret.crt" --key="$work/$secret.key"
done
{ kubectl get secret first -o yaml; echo ---; kubectl get secret second -o yaml; } > "$work/tree/one-by-one.yaml"
kubectl get secrets -o yaml > "$work/tree/get-secrets.yaml"
kubectl get --raw /api/v1/namespaces/default/secrets > "$work/tree/api.yaml"
chmod -R a+rX "$work/tree"

echo "== what the files are"
kubectl version
grep -n '^kind:' "$work/tree/one-by-one.yaml" "$work/tree/get-secrets.yaml" | sed "s|$work/tree/||"
python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); print("api.yaml:", d["kind"], "with", len(d["items"]), "items, kind of the first:", d["items"][0].get("kind"))' "$work/tree/api.yaml"

docker run --rm --network none --entrypoint cdxgen -v "$work/tree:/lab" -v "$work/bom:/bom" "$image" \
  --include-crypto -o /bom/bom.json /lab >/dev/null 2>&1
echo "== certificates cdxgen names"
python3 - "$work/bom/bom.json" <<'PY'
import json
import sys

found = {"one-by-one.yaml": [], "get-secrets.yaml": [], "api.yaml": []}
for component in json.load(open(sys.argv[1]))["components"]:
    if component.get("cryptoProperties", {}).get("assetType") == "certificate":
        for place in component["evidence"]["occurrences"]:
            found[place["location"].split("#")[0]].append(component["name"])
for file, names in found.items():
    print(f"{file}: {len(names)} of 2 {sorted(names)}")
PY
