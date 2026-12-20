#!/bin/sh
# The same Secret, ConfigMap and kubeconfig values in every wrapper kubectl writes them in.
# `kubectl get secrets -o yaml` prints one object of kind List with the Secrets under `items`.
#
#   CBOMKIT=/path/to/cbomkit/bin/cbomkit sh repro/cbomkit-cli/kubernetes-list.sh
#
# Needs openssl and python3. The keys are made here and thrown away.
set -eu
CBOMKIT="${CBOMKIT:-cbomkit}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/scan"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$work/tls.key" -out "$work/tls.crt" -subj "/CN=app.example.test" -days 30 2>/dev/null
python3 - "$work" <<'PY'
import base64, json, sys
from pathlib import Path

work = Path(sys.argv[1])
b64 = lambda name: base64.b64encode((work / name).read_bytes()).decode()
secret = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "app-tls"},
          "type": "kubernetes.io/tls", "data": {"tls.crt": b64("tls.crt"), "tls.key": b64("tls.key")}}
config_map = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "app-ca"},
              "binaryData": {"ca.crt": b64("tls.crt")}}


def block(node, indent=0):
    """YAML, as kubectl lays it out."""
    pad = "  " * indent
    lines = []
    for key, value in node.items():
        if isinstance(value, dict):
            lines += [f"{pad}{key}:", *block(value, indent + 1)]
        elif isinstance(value, list):
            lines.append(f"{pad}{key}:")
            for item in value:
                inner = block(item, indent + 1)
                lines += [f"{pad}- {inner[0].strip()}", *inner[1:]]
        else:
            lines.append(f"{pad}{key}: {value}")
    return lines


def write(name, node):
    (work / "scan" / f"{name}.yaml").write_text("\n".join(block(node)) + "\n")
    (work / "scan" / f"{name}.json").write_text(json.dumps(node, indent=4) + "\n")


write("secret", secret)
write("configmap", config_map)
write("list-of-one-secret", {"apiVersion": "v1", "items": [secret], "kind": "List", "metadata": {"resourceVersion": ""}})
write("list-of-both", {"apiVersion": "v1", "items": [secret, config_map], "kind": "List", "metadata": {"resourceVersion": ""}})
write("secretlist", {"apiVersion": "v1", "items": [{k: v for k, v in secret.items() if k not in ("apiVersion", "kind")}],
                     "kind": "SecretList", "metadata": {"resourceVersion": "1"}})
PY
"$CBOMKIT" scan dir "$work/scan" -o "$work/bom.json"
python3 - "$work" <<'PY'
import json, sys
from collections import Counter
from pathlib import Path

work = Path(sys.argv[1])
seen = {path.name: Counter() for path in sorted((work / "scan").iterdir())}
for component in json.loads((work / "bom.json").read_text()).get("components", []):
    crypto = component.get("cryptoProperties") or {}
    kind = crypto.get("assetType")
    if kind == "related-crypto-material":
        kind = (crypto.get("relatedCryptoMaterialProperties") or {}).get("type")
    for occurrence in (component.get("evidence") or {}).get("occurrences") or []:
        seen.setdefault(occurrence["location"].rsplit("/", 1)[-1], Counter())[kind] += 1
print(f"{'file':<26} certificate  private-key  other")
for name, counts in seen.items():
    other = {k: v for k, v in counts.items() if k not in ("certificate", "private-key")}
    print(f"{name:<26} {counts['certificate']:>11}  {counts['private-key']:>11}  {other or ''}")
PY
