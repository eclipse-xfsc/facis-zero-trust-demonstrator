#!/usr/bin/env bash
# ZT-71, the secure-execution gate on the images the release published to the client's registry: a
# throwaway kind cluster with Gatekeeper, the constraints of deployment/admission and the
# image-verification provider - its image taken from the registry, by the digest the release signed -
# trusting the registry's project with the committed interim public key. Every image of the release is
# admitted; images lacking the signature or an attestation are refused, each with its own code.
#
#   BIN=<dir with kind kubectl cosign syft and the Gatekeeper chart> \
#     docs/evidences/zt-71-2026-12-18/harbor-gate-kind.sh <images.txt> <unsigned registry image> <out-dir>
#
# The controls without an attestation cannot be made in the client's registry without its signing key,
# so they live in a local registry, signed by an ephemeral key the provider also trusts; the control
# without a signature is an unsigned image in the client's registry itself. Server-side dry runs only.
set -euo pipefail
[ $# -eq 3 ] || { echo "usage: $0 <images.txt> <unsigned registry image> <out-dir>" >&2; exit 2; }
images_file="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")" unsigned_harbor="$2"
mkdir -p "$3"; out="$(cd "$3" && pwd)"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env
bin="$(cd "${BIN:-.tools/bin}" && pwd)"
export PATH="$bin:$PATH"
cluster=ztd-harbor-gate reg_name=kind-registry reg=kind-registry:5000 host_reg=127.0.0.1:5001
toolbox=golang:1.27@sha256:f24164268fc1e741bbdc0066dbadcf1c8426c5a8489f0729c02c3905a53032fd
ns=ztd-adm-001 work="$(mktemp -d)"
export KUBECONFIG="$work/kubeconfig"
mapfile -t images < "$images_file"
provider=$(printf '%s\n' "${images[@]}" | grep -m1 '/admission-provider@')
harbor_prefix="${provider%/admission-provider@*}"

log() { echo "$*" | tee -a "$out/gate.txt"; }
failures=0
# The defined set: one image per deployment/docker/<name>/Dockerfile, each exactly once, nothing else.
expected=$(for d in deployment/docker/*/Dockerfile; do basename "$(dirname "$d")"; done | LC_ALL=C sort)
listed=$(for i in "${images[@]}"; do n="${i%@*}"; echo "${n##*/}"; done | LC_ALL=C sort)
[ "$expected" = "$listed" ] || { echo "the image list is not the defined set:"; diff <(echo "$expected") <(echo "$listed"); exit 1; }
log "defined set: $(wc -w <<<"$expected") images, all listed"
pass() { log "PASS  $*"; }
fail() { log "FAIL  $*"; failures=$((failures + 1)); }

kind create cluster --name "$cluster" --image "$KIND_NODE_IMAGE" --wait 180s --config - <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
  - |-
    [plugins."io.containerd.grpc.v1.cri".registry]
      config_path = "/etc/containerd/certs.d"
EOF
docker run -d --name "$reg_name" --network kind -p "$host_reg:5000" "$REGISTRY_IMAGE" >/dev/null
for node in $(kind get nodes --name "$cluster"); do
  docker exec "$node" mkdir -p "/etc/containerd/certs.d/$reg"
  printf '[host."http://%s"]\n' "$reg" | docker exec -i "$node" cp /dev/stdin "/etc/containerd/certs.d/$reg/hosts.toml"
done

# The controls: the project's test images, signed by an ephemeral key with the release script.
# shellcheck source=scripts/admission/fixtures-lib.sh disable=SC1091
. scripts/admission/fixtures-lib.sh
fixtures_build ztd
cp docs/contracts/samples/sw.mock.json "$work/mock.json"
# shellcheck disable=SC2016 # the signing container's preamble, expanded there
{
  echo 'set -euo pipefail; cd /w'
  echo 'export COSIGN_PASSWORD= COSIGN_ALLOW_HTTP_REGISTRY=true COSIGN=/tools/cosign SYFT_REGISTRY_INSECURE_USE_HTTP=true'
  echo 'export TRUSTED_KEY=cosign.key OTHER_KEY=other/cosign.key'
  echo 'flags=(--allow-http-registry)'
  echo '/tools/cosign generate-key-pair >/dev/null; mkdir -p other; (cd other && /tools/cosign generate-key-pair >/dev/null)'
  echo 'sign_attest() { bash /src/scripts/supplychain/sign-attest.sh "$@"; }'
  echo 'app_sbom() { /tools/syft "registry:$1" -q -o "cyclonedx-json=$2"; }'
  fixtures_sign_script
} > "$work/sign.sh"
docker run --rm --network kind -v "$work:/w" -v "$bin:/tools:ro" -v "$root:/src:ro" "$toolbox" bash /w/sign.sh
# Trusted keys: the committed interim key (the release's) and the ephemeral key of the controls.
cat docs/contracts/keys/interim-cosign.pub "$work/cosign.pub" > "$work/trust.pem"

# Admission as on a zone, then the trust widened to the client's project as well.
BIN="$bin" PROVIDER_IMAGE="$provider" TRUST_REPOSITORY="$reg/ztd" TRUST_KEY="$work/trust.pem" \
  GATEKEEPER_REPLICAS=2 PROVIDER_REPLICAS=1 PLAIN_HTTP_REGISTRY="$reg" scripts/admission/install.sh
helm upgrade admission deployment/helm/admission -n gatekeeper-system --reuse-values \
  --set-json "trust.repositories=[\"$reg/ztd\",\"$harbor_prefix\"]" --wait --timeout 5m >/dev/null
kubectl patch k8sztdallowedrepositories ztd-allowed-repositories --type merge \
  -p "{\"spec\":{\"parameters\":{\"repositories\":[\"$reg/ztd\",\"$harbor_prefix\"]}}}" >/dev/null
log "provider image: $provider"
log "trusted repositories: $reg/ztd $harbor_prefix"
log "trusted keys: docs/contracts/keys/interim-cosign.pub, and the controls' ephemeral key"

pod() { # name image
  printf 'apiVersion: v1\nkind: Pod\nmetadata:\n  name: %s\n  namespace: %s\nspec:\n  securityContext:\n    runAsNonRoot: true\n    runAsUser: 65534\n    seccompProfile: {type: RuntimeDefault}\n  containers:\n    - name: app\n      image: "%s"\n      securityContext:\n        allowPrivilegeEscalation: false\n        capabilities: {drop: [ALL]}\n' "$1" "$ns" "$2"
}
# Server-side dry runs. The provider refuses while it has no answer yet, so an admission is retried.
admitted() { # case image [tries]
  local o
  for _ in $(seq "${3:-30}"); do
    if o=$(kubectl create --dry-run=server -f - <<<"$(pod "$1" "$2")" 2>&1); then pass "$1 admitted: $2"; return; fi
    sleep 2
  done
  fail "$1 still denied: $o"
}
denied() { # case code image
  local o
  if o=$(kubectl create --dry-run=server -f - <<<"$(pod "$1" "$3")" 2>&1); then fail "$1 admitted, expected $2: $3"; return; fi
  if grep -q -- "$2" <<<"$o"; then pass "$1 denied $2: $3"; else fail "$1 denied, but not with $2: $o"; fi
  echo "$o" >> "$out/denials.txt"
}

# The provider takes up its widened trust on its own schedule: wait until it admits an image of the release.
admitted ztd-warmup "${images[0]}" 90
log "== Every image of the release, from the client's registry"
for image in "${images[@]}"; do
  name="${image%@*}"; admitted "ztd-${name##*/}" "$image"
done
log "== Controls"
denied ztd-harbor-unsigned ADM-UNSIGNED "$unsigned_harbor"
denied ztd-unsigned ADM-UNSIGNED "$img_unsigned"
denied ztd-wrongkey ADM-UNSIGNED "$img_wrongkey"
denied ztd-nosbom ADM-SBOM-MISSING "$img_nosbom"
denied ztd-nomock ADM-NO-ATTESTATION "$img_nomock"
admitted ztd-control-complete "$img_app"

kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
docker rm -f "$reg_name" >/dev/null 2>&1 || true
log "failures: $failures"
[ "$failures" -eq 0 ]
