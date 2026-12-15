#!/bin/sh
# Plant the assets. Runs once, while the image is built.
# Keys and certificates are generated here and written only inside
# Kubernetes manifests: base64 in `data`, indented PEM in block scalars.
set -eu
ROOT="${PLANTED_ROOT:-}"
DEPLOY="$ROOT/srv/deploy"

mkdir -p "$DEPLOY"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

b64() { base64 < "$1" | tr -d '\n'; }
indent() { sed 's/^/    /' "$1"; }

# Secret of type kubernetes.io/tls: RSA-3072 key and its certificate, base64
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$tmp/tls.key" 2>/dev/null
openssl req -x509 -key "$tmp/tls.key" -sha256 -days 3650 \
  -subj "/CN=planted-k8s-secret-pem" -out "$tmp/tls.crt"
cat > "$DEPLOY/tls-secret.yaml" <<YAML
apiVersion: v1
kind: Secret
metadata:
  name: web-tls
  namespace: planted
type: kubernetes.io/tls
data:
  tls.crt: $(b64 "$tmp/tls.crt")
  tls.key: $(b64 "$tmp/tls.key")
YAML

# kubeconfig: P-256 client key and certificate, base64
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tmp/client.key" 2>/dev/null
openssl req -x509 -key "$tmp/client.key" -sha256 -days 3650 \
  -subj "/O=planted/CN=deployer" -out "$tmp/client.crt"
cat > "$DEPLOY/kubeconfig" <<YAML
apiVersion: v1
kind: Config
current-context: planted
clusters:
  - name: planted
    cluster:
      server: https://kubernetes.invalid:6443
contexts:
  - name: planted
    context:
      cluster: planted
      user: deployer
users:
  - name: deployer
    user:
      client-certificate-data: $(b64 "$tmp/client.crt")
      client-key-data: $(b64 "$tmp/client.key")
YAML

# ConfigMap: a P-384 CA certificate as indented PEM. Its key is not in the image.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$tmp/ca.key" 2>/dev/null
openssl req -x509 -key "$tmp/ca.key" -sha384 -days 3650 \
  -subj "/CN=planted-internal-ca" -out "$tmp/ca.crt"
{
  cat <<YAML
apiVersion: v1
kind: ConfigMap
metadata:
  name: internal-ca
  namespace: planted
data:
  ca.crt: |
YAML
  indent "$tmp/ca.crt"
} > "$DEPLOY/ca-configmap.yaml"

# Secret with stringData: an Ed25519 signing key as indented PEM
openssl genpkey -algorithm ED25519 -out "$tmp/signing.key" 2>/dev/null
{
  cat <<YAML
apiVersion: v1
kind: Secret
metadata:
  name: token-signing
  namespace: planted
type: Opaque
stringData:
  signing.key: |
YAML
  indent "$tmp/signing.key"
} > "$DEPLOY/signing-secret.yaml"
chmod 600 "$DEPLOY/tls-secret.yaml" "$DEPLOY/kubeconfig" "$DEPLOY/signing-secret.yaml"
