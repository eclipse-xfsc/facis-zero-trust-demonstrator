# shellcheck shell=bash
# Our patched TSPA (deployment/docker/tspa) and Keycloak with upstream's test realm in the namespace
# tspa of the train-writer's kind cluster (cluster.sh), as scripts/verify-tspa-vc/run.sh runs them on
# Docker: a fresh Ed25519 signing key in a Secret (generated here, never printed), the VC validity
# TSPA_VC_VALIDITY (default P30D), no zone manager. Sourced by the proofs after cluster_up.
#
#   TSPA_IMAGE   the patched image, built from deployment/docker/tspa (default ztd-tspa:patched)
# Needs OpenSSL 3 for Ed25519 (OPENSSL, default the first openssl on PATH).

tspa_up() {
  local image=${TSPA_IMAGE:-ztd-tspa:patched} openssl=${OPENSSL:-openssl} tmp
  local here_k; here_k="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  local realm_url=https://raw.githubusercontent.com/eclipse-xfsc/train-trust-framework-manager/ecd5fdc1b01d4aac2e0cbcb1d44dff1ac0202c17/keycloak/realm-export.json
  tmp="$(mktemp -d)"
  load_image "$image"
  load_image quay.io/keycloak/keycloak@sha256:09a381c715ab0b111835b70f2905955274843a219c6f27efb348e4d9f4086858
  kubectl create namespace tspa --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  curl -fsSL "$realm_url" -o "$tmp/realm-export.json"
  kubectl -n tspa create configmap keycloak-realm --from-file=realm-export.json="$tmp/realm-export.json" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  if ! kubectl -n tspa get secret keycloak-admin >/dev/null 2>&1; then
    head -c 18 /dev/urandom | base64 | tr -d '/+=\n' > "$tmp/pw"
    kubectl -n tspa create secret generic keycloak-admin --from-file=password="$tmp/pw" >/dev/null
  fi
  if ! kubectl -n tspa get secret tspa-signing-key >/dev/null 2>&1; then
    "$openssl" genpkey -algorithm ed25519 -out "$tmp/key.pem" 2>/dev/null
    jq -n --arg d "$("$openssl" pkey -in "$tmp/key.pem" -outform DER | tail -c 32 | base64 | tr -d '\n=' | tr '+/' '-_')" \
      --arg x "$("$openssl" pkey -in "$tmp/key.pem" -pubout -outform DER | tail -c 32 | base64 | tr -d '\n=' | tr '+/' '-_')" \
      '{kty: "OKP", crv: "Ed25519", d: $d, x: $x, kid: "trust-list-1", use: "sig"}' > "$tmp/signing-key.jwk"
    kubectl -n tspa create secret generic tspa-signing-key --from-file=signing-key.jwk="$tmp/signing-key.jwk" >/dev/null
  fi
  jq -nc --arg validity "${TSPA_VC_VALIDITY:-P30D}" '{
    spring: {cloud: {kubernetes: {config: {enabled: false}, reload: {enabled: false}}},
             security: {oauth2: {resourceserver: {jwt: {"issuer-uri": "http://keycloak:8080/realms/gxfs-dev-test"}}}}},
    zonemanager: {query: {status: false}},
    tspa: {"signing-key-file": "/var/run/tspa/signing-key.jwk"},
    trustlist: {vc: {issuer: "did:web:tspa.local.test", validity: $validity, signer: {type: "INTERNAL", key: "trust-list-1"}}},
    "well-known": {signer: {type: "INTERNAL", key: "trust-list-1"}},
    storage: {type: {trustlist: "INTERNAL"}},
    request: {get: {mapping: "http://tspa:16003/tspa-service/tspa/v1/"}}}' > "$tmp/properties.json"
  kubectl -n tspa create configmap tspa-properties --from-file=properties.json="$tmp/properties.json" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  sed "s|TSPA_IMAGE|$image|" "$here_k/tspa.yaml" | kubectl -n tspa apply -f - >/dev/null
  rm -rf "$tmp"
  kubectl -n tspa rollout status deploy/keycloak --timeout=5m >/dev/null
  kubectl -n tspa rollout status deploy/tspa --timeout=10m >/dev/null
}

# tspa_client_secret: the test realm's xfsctest secret (upstream's published test value), on stdout.
tspa_client_secret() {
  kubectl -n tspa get configmap keycloak-realm -o jsonpath='{.data.realm-export\.json}' \
    | jq -r '.clients[] | select(.clientId == "xfsctest") | .secret'
}
