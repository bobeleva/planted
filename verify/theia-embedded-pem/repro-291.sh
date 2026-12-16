#!/usr/bin/env bash
# The reproduction from cbomkit/cbomkit-theia#291, run with a given cbomkit-theia binary.
# Usage: repro-291.sh <cbomkit-theia binary> <work dir>
set -euo pipefail
theia="$1"
mkdir -p "$2" && cd "$2"
mkdir -p scan
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout tls.key \
  -out tls.crt -subj "/CN=app.example.test" -days 30 2>/dev/null
cat > scan/tls-secret.yaml <<YAML
apiVersion: v1
kind: Secret
metadata:
  name: app-tls
type: kubernetes.io/tls
data:
  tls.crt: $(base64 < tls.crt | tr -d '\n')
  tls.key: $(base64 < tls.key | tr -d '\n')
YAML
cat > scan/kubeconfig <<YAML
apiVersion: v1
kind: Config
clusters:
- name: example
  cluster:
    server: https://k8s.example.test:6443
    certificate-authority-data: $(base64 < tls.crt | tr -d '\n')
users:
- name: admin
  user:
    client-certificate-data: $(base64 < tls.crt | tr -d '\n')
    client-key-data: $(base64 < tls.key | tr -d '\n')
YAML
{ echo "apiVersion: v1"; echo "kind: Secret"; echo "metadata: {name: app-tls-string}"
  echo "type: kubernetes.io/tls"; echo "stringData:"; echo "  tls.crt: |"
  sed 's/^/    /' tls.crt; } > scan/string-data.yaml
jq -n --rawfile pem tls.crt '{certificate: $pem}' > scan/cert.json

"$theia" dir scan 2>/dev/null | jq -c '.components[] | {name, location: .evidence.occurrences[0].location,
  type: .cryptoProperties.relatedCryptoMaterialProperties.type}'
