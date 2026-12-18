#!/usr/bin/env bash
# The OCM W-Stack wallet lane under a zone's mesh, on a throwaway kind cluster: Cilium as the CNI and
# the zone installed by scripts/install-zone/install.sh from the kind zone file (SPIRE, Istio in
# sidecar mode, mutual TLS STRICT, the mesh default deny, ztd-openbao), then the wallet's service
# token added to that already bootstrapped zone, ocm-backbone and one ocm-wallet, both with
# mesh.enabled. Six case groups, each with its negative half where there is one; a FAIL fails the
# script:
#
#   1 zone         the installer's eight releases are in and OpenBao is bootstrapped: configured, no
#                  root token, no token for the wallet
#   2 recovery     the service token of docs/secrets.md added to a bootstrapped zone: root generation
#                  with the unseal key is refused as shipped (405); with the listener option, a
#                  restart and an unseal it yields a root token, which goes to the bootstrap Secret
#                  on standard input; an install with the hand-edited ConfigMap still in place is
#                  refused (field-manager conflict, the rollback too) and leaves the release failed;
#                  with the ConfigMap put back and the unfinished bootstrap Job deleted, the install's
#                  Job issues the wallet's token and removes the root token; the running server still
#                  accepts root generation until one more restart, after which it is refused again
#   3 lane         ocm-backbone and ocm-wallet install with mesh.enabled, the wallet's edge Service
#                  first and alone: the keyspace, key and publisher Jobs complete, and every pod of
#                  the lane in the management plane carries the proxy as a native sidecar
#   4 identity     the did:web document and the JWKS, published by the meshed publisher Job, are
#                  served over TLS to the node, with the wallet's one key; the edge that serves them
#                  is outside the mesh: its namespace has no plane or injection label, its pod no
#                  sidecar, and no mesh rule names it
#   5 calls        the renewal Job renews the token; a credential published on the storage subject
#                  by the retrieval service's identity is in Cassandra; the key Job's identity,
#                  behind the same network rule, is refused by NATS's sidecar
#   6 LIST         a mesh sidecar answers the HTTP method LIST with 400 and passes GET ?list=true to
#                  OpenBao: why the signer reaches OpenBao through its translator
#
# Records go to --out (default .dev/ocm-wallet-mesh-evidence, git-ignored): the case lines
# (cases.md), verdict.txt, the document, the JWKS, the test CA, objects.txt (pods, allow rules,
# releases) and environment.json. Never run by CI: the meshed zone needs more memory than a hosted
# runner gives a kind cluster beside Cassandra.
#
#   scripts/verify-ocm-wallet/mesh.sh [--out DIR]
#   BIN=<dir with kind and kubectl>   default .tools/bin (scripts/tools/install.sh kind kubectl)
#   KEEP=1                            leave the cluster behind for inspection
#
# Needs docker, helm, kind, kubectl, openssl 3, python3 with PyYAML (the installer's), jq; pulls
# the pinned images. No token reaches a command line: the unseal key and the root token travel on
# standard input and through files of a private directory; those files are removed when the run
# ends, however it ends, and the directory with them unless KEEP is set.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env
export PATH="${BIN:-$root/.tools/bin}:$PATH"
out=.dev/ocm-wallet-mesh-evidence
while [ $# -gt 0 ]; do
  case "$1" in
    --out) [ $# -ge 2 ] || { echo "usage: $0 [--out DIR]" >&2; exit 2; }; out=$2; shift 2 ;;
    *) echo "usage: $0 [--out DIR]" >&2; exit 2 ;;
  esac
done
for tool in docker helm kind kubectl openssl python3 jq; do
  command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 2; }
done
case "$(openssl version 2>/dev/null)" in OpenSSL\ [3-9]*) ;; *) echo "needs OpenSSL 3 or newer (x509 -copy_extensions): $(openssl version)" >&2; exit 2 ;; esac
umask 077
mkdir -p "$out"; out="$(cd "$out" && pwd)"
rm -f "$out/verdict.txt" "$out/did.json" "$out/jwks.json" "$out/objects.txt" "$out/environment.json" "$out/test-ca.crt"; : > "$out/cases.md"

cluster=ztd-ocm-wallet-mesh
mgmt=ztd-mgmt
edge_ns=ztd-wallet   # the edge's namespace: outside the planes, created here as the zone's owner would
host=wallet.kind.facis-ztd.local
CILIUM_VERSION=${CILIUM_VERSION:-1.20.2}
work="$(mktemp -d)"
export KUBECONFIG="$work/kubeconfig"
failed=0; passed=0

say()  { printf '%s\n' "$*" | tee -a "$out/cases.md"; }
pass() { say "PASS  $*"; passed=$((passed + 1)); }
fail() { say "FAIL  $*"; failed=1; }
note() { say "      $*"; }
step() { say "== $*"; }
k() { kubectl "$@"; }

finish() {
  rc=$?
  rm -f "$work/root" "$work/init.json" "$work/done.json"   # the root token and its two halves, also when the cluster is kept
  if [ "$rc" != 0 ] && [ "$failed" = 0 ]; then say "FAIL  the proof stopped early (exit $rc) during: $(grep '^== ' "$out/cases.md" | tail -1 | sed 's/^== //')"; failed=1; fi
  { echo "ocm-wallet mesh proof: $([ "$failed" = 0 ] && echo PASS || echo FAIL) ($passed case(s) passed) at $(date -u +%FT%TZ)"; grep -E '^(PASS|FAIL) ' "$out/cases.md"; } > "$out/verdict.txt"
  if [ -n "${KEEP:-}" ]; then echo "kept: cluster $cluster, KUBECONFIG=$KUBECONFIG"; else kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; rm -rf "$work"; fi
  [ "$rc" != 0 ] || [ "$failed" = 0 ] || rc=1
  exit "$rc"
}
trap finish EXIT

image_repo() { printf '%s' "${1%%@*}" | sed 's/:[^:/]*$//'; }
image_digest() { printf '%s' "${1##*@}"; }
# b ARGS...: the OpenBao CLI inside the server's container; standard input is passed on.
b() { k -n "$mgmt" exec -i ztd-openbao-0 -c openbao -- "$@"; }
# install_zone LOG: the zone installer with the proof's zone file. On kind it stops after its eight
# releases, before the telemetry releases, whose client certificate this cluster does not hold; the
# lane needs none of them. Succeeds when ztd-openbao, the eighth release, deployed.
install_zone() {
  ZONE_VALUES="$work/zone.yaml" KUBE_CONTEXT="kind-$cluster" scripts/install-zone/install.sh install >"$1" 2>&1 || true
  grep -q '^step 8/[0-9]*: ztd-openbao deployed' "$1"
}
# restart_openbao: delete the server's pod, wait for the new one's container, unseal it.
restart_openbao() {
  k -n "$mgmt" delete pod ztd-openbao-0 --wait=true >/dev/null
  for _ in $(seq 1 60); do
    [ -n "$(k -n "$mgmt" get pod ztd-openbao-0 -o jsonpath='{.status.containerStatuses[?(@.name=="openbao")].state.running.startedAt}' 2>/dev/null || true)" ] && break; sleep 3
  done
  for _ in $(seq 1 20); do scripts/secrets/unseal.sh "$mgmt" ztd-openbao-0 >/dev/null 2>&1 && return 0; sleep 3; done
  return 1
}
# listener_option on|off: the hand edit of docs/secrets.md, and its removal, on the ConfigMap the
# ztd-openbao release owns. Fails when the ConfigMap does not end up as asked.
listener_option() {
  local filter want
  if [ "$1" = on ]; then filter='sub("tls_disable = 1\n"; "tls_disable = 1\n  disable_unauthed_generate_root_endpoints = false\n")'; want=1
  else filter='sub("  disable_unauthed_generate_root_endpoints = false\n"; "")'; want=0; fi
  local config
  k -n "$mgmt" get configmap ztd-openbao-config -o json | jq ".data[\"extraconfig-from-values.hcl\"] |= $filter" | k apply -f - >/dev/null 2>&1 || return 1
  config=$(k -n "$mgmt" get configmap ztd-openbao-config -o jsonpath='{.data.extraconfig-from-values\.hcl}') && [ -n "$config" ] || return 1
  [ "$(printf '%s\n' "$config" | grep -c '^  disable_unauthed_generate_root_endpoints = false$' || true)" = "$want" ]
}
# The CLI exits non-zero on the refusal, so its output is read, not its status.
generate_root_refused() { local answer; answer=$(b bao operator generate-root -init 2>&1 || true); case "$answer" in *"Code: 405"*) return 0 ;; *) return 1 ;; esac; }
# generate_root_accepted: the server starts an attempt, which is cancelled at once; its one-time
# password is read by nobody.
generate_root_accepted() {
  local started; started=$(b bao operator generate-root -init -format=json 2>/dev/null | jq -r .started 2>/dev/null || true)
  b bao operator generate-root -cancel >/dev/null 2>&1 || true
  [ "$started" = true ]
}
# cluster_now: the node's clock, the one the pods' logs and the objects' timestamps are written with.
cluster_now() { docker exec "$cluster-control-plane" date -u +%FT%TZ; }
# denials WORKLOAD SINCE: how many refusals that workload's sidecar logged since SINCE, a time taken
# with cluster_now just before the probe (the zone's denial log records authorization refusals only).
denials() { sleep 4; k -n "$mgmt" logs "$1" -c istio-proxy --since-time="$2" 2>/dev/null | grep -c 'rbac_access_denied' || true; }
# as_identity NAME ACCOUNT COMPONENT IMAGE COMMAND...: a one-shot pod of the lane with that service
# account and component label, meshed like the lane's own pods. Prints its container's log; a pod
# that never reaches an end is reported as "pod-not-run".
as_identity() {
  local name=$1 account=$2 component=$3 image=$4 phase=""; shift 4
  k -n "$mgmt" delete pod "$name" --now >/dev/null 2>&1 || true
  k -n "$mgmt" run "$name" --image="$image" --image-pull-policy=IfNotPresent --restart=Never \
    --labels="app.kubernetes.io/name=ocm-wallet,app.kubernetes.io/instance=ocm-wallet,app.kubernetes.io/component=$component,app.kubernetes.io/part-of=ocm,spiffe.io/spire-managed-identity=true" \
    --annotations='sidecar.istio.io/nativeSidecar=true' \
    --overrides='{"spec":{"serviceAccountName":"'"$account"'","automountServiceAccountToken":false}}' --command -- "$@" >/dev/null 2>&1 || true
  for _ in $(seq 1 60); do phase=$(k -n "$mgmt" get pod "$name" -o jsonpath='{.status.phase}' 2>/dev/null || true); case "$phase" in Succeeded|Failed) break ;; esac; sleep 3; done
  case "$phase" in Succeeded|Failed) k -n "$mgmt" logs "$name" -c "$name" 2>/dev/null || true ;; *) echo pod-not-run ;; esac
  k -n "$mgmt" delete pod "$name" --now >/dev/null 2>&1 || true
}
# from_node PATH OUT: the document from outside the mesh, over TLS with the test CA and the tenant's
# host name: the cluster's node has no sidecar and no mesh identity. Prints the HTTP code.
from_node() {
  docker exec "$cluster-control-plane" curl -sS --max-time 20 --cacert /root/ocm-test-ca.crt --resolve "$host:443:$edge_ip" \
    -o /root/ocm-out -w '%{http_code}' "https://$host$1" 2>/dev/null || true
  docker exec "$cluster-control-plane" cat /root/ocm-out > "$2" 2>/dev/null || true
}

say "# OCM wallet lane under the mesh: $(date -u +%FT%TZ)"

# ---------------------------------------------------------------- 1 zone
step "1 zone: kind with Cilium, installed by the zone installer"
kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
kind create cluster --name "$cluster" --image "$KIND_NODE_IMAGE" --config - >/dev/null <<KIND
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
nodes:
  - role: control-plane
KIND
helm repo add cilium https://helm.cilium.io/ >/dev/null 2>&1 || true
helm repo update cilium >/dev/null
helm upgrade --install cilium cilium/cilium --version "$CILIUM_VERSION" -n kube-system \
  --set cni.exclusive=false --set ipam.mode=kubernetes --set image.pullPolicy=IfNotPresent --set operator.replicas=1 \
  --wait --timeout 10m >/dev/null
k -n kube-system rollout status ds/cilium --timeout=5m >/dev/null
k wait --for=condition=Ready nodes --all --timeout=5m >/dev/null
sed -n 's/^ *repository: *"\{0,1\}\(https:[^"]*\)"\{0,1\}$/\1/p' deployment/helm/ztd/Chart.yaml | sort -u | while read -r url; do
  helm repo add "dep-$(printf '%s' "$url" | openssl dgst -sha256 -r | cut -c1-8)" "$url" >/dev/null 2>&1 || true
done
helm dependency build deployment/helm/ztd >/dev/null
cp deployment/helm/ztd/ci/values.yaml "$work/zone.yaml"
td=$(sed -n 's/^  trustDomain: *//p' "$work/zone.yaml" | head -1)
if install_zone "$work/install-1.log" && [ "$(k -n istio-system get peerauthentication default -o jsonpath='{.spec.mtls.mode}' 2>/dev/null)" = STRICT ] \
   && [ "$(k -n istio-system get authorizationpolicy default-deny -o json 2>/dev/null | jq -r '[(.spec.action // "ALLOW"), ((.spec.rules // []) | length)] | join(" ")')" = "ALLOW 0" ]; then
  pass "1a the installer's eight releases are in (trust domain $td), with the mesh-wide PeerAuthentication STRICT and the AuthorizationPolicy default-deny, an ALLOW without a rule"
else
  fail "1a the zone did not install, or its mesh-wide STRICT mode or default deny is missing:"; tail -6 "$work/install-1.log" | sed 's/^/      /' || true
  exit 1
fi
keys=$(k -n "$mgmt" get secret ztd-openbao-bootstrap -o json | jq -r '.data | keys | join(",")')
state=$(k -n "$mgmt" get secret ztd-openbao-bootstrap -o jsonpath='{.data.state}' | base64 -d)
if [ "$state" = configured ] && [ "$keys" = "state,unseal-key,verify-token" ] && ! k -n "$mgmt" get secret ztd-openbao-ocm-wallet >/dev/null 2>&1; then
  pass "1b OpenBao is bootstrapped: state configured, no root token in the bootstrap Secret, no token for the wallet"
else
  fail "1b bootstrap Secret: state '$state', keys '$keys'"
fi

# ---------------------------------------------------------------- 2 recovery
step "2 recovery: the wallet's service token added to the bootstrapped zone"
if generate_root_refused; then pass "2a as shipped, root generation with the unseal key is refused (405, unsupported operation)"; else fail "2a root generation was not refused with 405"; fi
if ! listener_option on; then fail "2b the listener option did not reach the ConfigMap ztd-openbao-config (tool failure)"
elif ! restart_openbao; then fail "2b OpenBao did not restart and unseal with the listener option (tool failure)"
elif b bao operator generate-root -init -format=json >"$work/init.json" 2>"$work/init.err"; then
  nonce=$(jq -r .nonce "$work/init.json")
  k -n "$mgmt" get secret ztd-openbao-bootstrap -o jsonpath='{.data.unseal-key}' | base64 -d \
    | b bao operator generate-root -nonce="$nonce" -format=json - >"$work/done.json" 2>"$work/done.err" || true
  # The root token is the encoded token XOR the one-time password; decoded here, from the two files.
  python3 -I - "$work/done.json" "$work/init.json" >"$work/root" 2>"$work/decode.err" <<'PY' || true
import base64, json, sys
enc = json.load(open(sys.argv[1]))["encoded_token"]; otp = json.load(open(sys.argv[2]))["otp"].encode()
raw = base64.b64decode(enc + "=" * (-len(enc) % 4))
sys.stdout.write(bytes(a ^ b for a, b in zip(raw, otp)).decode())
PY
  if [ "$(jq -r .complete "$work/done.json" 2>/dev/null)" = true ] && grep -qE '^[A-Za-z0-9._-]{20,}$' "$work/root" \
     && jq -n --rawfile t "$work/root" '{data: {"root-token": ($t | @base64)}}' | k -n "$mgmt" patch secret ztd-openbao-bootstrap --type merge --patch-file /dev/stdin >/dev/null \
     && [ -n "$(k -n "$mgmt" get secret ztd-openbao-bootstrap -o jsonpath='{.data.root-token}')" ]; then
    pass "2b with the listener option, a restart and an unseal, the unseal key yields a root token ($(wc -c <"$work/root" | tr -d ' ') bytes), written to the bootstrap Secret on standard input; the Secret lists root-token"
  else
    fail "2b no root token in the bootstrap Secret: $(tail -1 "$work/done.err" 2>/dev/null) $(tail -1 "$work/decode.err" 2>/dev/null)"
  fi
else
  fail "2b root generation did not start although the listener option is set: $(tail -1 "$work/init.err" 2>/dev/null)"
fi
rm -f "$work/root" "$work/init.json" "$work/done.json"
cat >> "$work/zone.yaml" <<'YAML'
openbaoServiceTokens:
  - name: ocm-wallet
    transitMount: ocm/zone-b
YAML
# The negative half: the hand edit still in the ConfigMap when the install runs.
if install_zone "$work/install-2.log"; then
  fail "2c the install went through with the hand-edited ConfigMap in place (a field-manager conflict was expected)"
elif grep -qE 'rolling back the release.*conflict occurred while applying object [^ ]*ztd-openbao-config.*conflict occurred while applying object [^ ]*ztd-openbao-config' "$work/install-2.log" \
     && [ "$(helm status ztd-openbao -n "$mgmt" -o json 2>/dev/null | jq -r .info.status)" = failed ]; then
  pass "2c with the hand edit still in the ConfigMap the install is refused: field-manager conflict on ztd-openbao-config for the upgrade and again for its rollback, and the release is left failed"
else
  fail "2c the install failed, but not as a field-manager conflict with a failed rollback:"; grep -E 'FAILED|Error' "$work/install-2.log" | head -3 | sed 's/^/      /' || true
fi
listener_option off || fail "2d the ConfigMap ztd-openbao-config was not put back (tool failure)"
left=$(k -n "$mgmt" get jobs -o json | jq -r '.items[] | select(.metadata.name | startswith("ztd-openbao-bootstrap-")) | select((.status.succeeded // 0) == 0) | .metadata.name')
for job in $left; do k -n "$mgmt" delete job "$job" >/dev/null; note "deleted the bootstrap Job the refused install left behind, not succeeded: $job"; done
[ -n "$left" ] || note "the refused install left no unfinished bootstrap Job behind"
issued=""; t3=$(cluster_now)
if install_zone "$work/install-3.log"; then
  # The bootstrap Job this install created, not one an earlier install left.
  job=$(k -n "$mgmt" get jobs -o json | jq -r --arg t "$t3" '[.items[] | select(.metadata.name | startswith("ztd-openbao-bootstrap-")) | select(.metadata.creationTimestamp >= $t)] | sort_by(.metadata.creationTimestamp) | last | .metadata.name // empty')
  [ -z "$job" ] || issued=$(k -n "$mgmt" logs "job/$job" -c bootstrap 2>/dev/null | grep -E 'service token ocm-wallet issued|root token revoked and removed' | tr '\n' ';' || true)
fi
case "$issued" in
  *"service token ocm-wallet issued"*"root token revoked and removed"*)
    if [ "$(k -n "$mgmt" get secret ztd-openbao-ocm-wallet -o json 2>/dev/null | jq -r '.data | keys | join(",")')" = "openbao-token,policy-sha256" ] \
       && [ "$(k -n "$mgmt" get secret ztd-openbao-bootstrap -o json 2>/dev/null | jq -r '.data | keys | join(",")')" = "state,unseal-key,verify-token" ]; then
      pass "2d with the ConfigMap put back, the install's bootstrap Job logs the wallet's token issued and the root token revoked and removed; the Secret ztd-openbao-ocm-wallet exists and the bootstrap Secret no longer lists root-token"
    else
      fail "2d the bootstrap Job logged the token issued, but the Secrets do not show it"
    fi ;;
  *) fail "2d the wallet's token was not issued by a bootstrap Job of this install:"; tail -5 "$work/install-3.log" | sed 's/^/      /' || true ;;
esac
# Until the server restarts it still runs with the listener option it started with.
if ! generate_root_accepted; then
  if generate_root_refused; then fail "2e root generation is already refused before the restart: the running server was expected to keep the option it started with"
  else fail "2e the server neither started nor refused a root generation before the restart (tool failure)"; fi
elif ! restart_openbao; then fail "2e OpenBao did not restart and unseal (tool failure)"
elif generate_root_refused; then pass "2e the running server still starts a root generation (cancelled at once) until it restarts; after one more restart and unseal it is refused again (405)"
else fail "2e root generation is still accepted after the restart"; fi

# ---------------------------------------------------------------- 3 lane
step "3 lane: ocm-backbone and ocm-wallet with mesh.enabled"
if helm upgrade --install ocm-backbone deployment/helm/ocm-backbone -n "$mgmt" \
     --set images.cassandra.repository="$(image_repo "$OCM_CASSANDRA_IMAGE")" --set images.cassandra.digest="$(image_digest "$OCM_CASSANDRA_IMAGE")" \
     --set images.nats.repository="$(image_repo "$OCM_NATS_IMAGE")" --set images.nats.digest="$(image_digest "$OCM_NATS_IMAGE")" \
     --set cassandra.storage.className=standard --set mesh.enabled=true --set trustDomain="$td" \
     --wait --wait-for-jobs --timeout 10m >"$work/backbone.log" 2>&1; then
  pass "3a ocm-backbone installed under the mesh: Cassandra and NATS ready, the keyspace Job completed"
else
  fail "3a ocm-backbone install failed:"; tail -6 "$work/backbone.log" | sed 's/^/      /' || true; k -n "$mgmt" get pods | sed 's/^/      /' || true
fi
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=ztd-ocm-wallet test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout "$work/ca.key" -out "$work/ca.crt" >/dev/null 2>&1
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$host" -addext "subjectAltName=DNS:$host" -keyout "$work/t.key" -out "$work/t.csr" >/dev/null 2>&1
openssl x509 -req -in "$work/t.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -days 2 -copy_extensions copy -out "$work/t.crt" >/dev/null 2>&1
k create namespace "$edge_ns" >/dev/null
k -n "$mgmt" create configmap ocm-test-ca --from-file=ca.crt="$work/ca.crt" >/dev/null
cp "$work/ca.crt" "$out/test-ca.crt"; chmod 644 "$out/test-ca.crt"
docker exec -i "$cluster-control-plane" sh -c 'cat > /root/ocm-test-ca.crt' < "$work/ca.crt"
install_wallet() {
  helm upgrade --install ocm-wallet deployment/helm/ocm-wallet -n "$mgmt" \
     --set images.signer.repository="$(image_repo "$OCM_SIGNER_IMAGE")" --set images.signer.digest="$(image_digest "$OCM_SIGNER_IMAGE")" \
     --set images.vaultPlugin.repository="$(image_repo "$OCM_VAULT_PLUGIN_IMAGE")" --set images.vaultPlugin.digest="$(image_digest "$OCM_VAULT_PLUGIN_IMAGE")" \
     --set images.storage.repository="$(image_repo "$OCM_STORAGE_IMAGE")" --set images.storage.digest="$(image_digest "$OCM_STORAGE_IMAGE")" \
     --set images.retrieval.repository="$(image_repo "$OCM_RETRIEVAL_IMAGE")" --set images.retrieval.digest="$(image_digest "$OCM_RETRIEVAL_IMAGE")" \
     --set images.sdjwt.repository="$(image_repo "$OCM_SDJWT_IMAGE")" --set images.sdjwt.digest="$(image_digest "$OCM_SDJWT_IMAGE")" \
     --set images.edge.repository="$(image_repo "$OCM_EDGE_IMAGE")" --set images.edge.digest="$(image_digest "$OCM_EDGE_IMAGE")" \
     --set images.hook.repository="$(image_repo "$OCM_HOOK_IMAGE")" --set images.hook.digest="$(image_digest "$OCM_HOOK_IMAGE")" \
     --set images.publisher.repository="$(image_repo "$PYTHON_IMAGE")" --set images.publisher.digest="$(image_digest "$PYTHON_IMAGE")" \
     --set retrieval.trustedCAConfigMap=ocm-test-ca --set networkPolicy.cilium=true \
     --set tenant.id=zone-b --set tenant.host="$host" --set openbao.existingSecret=ztd-openbao-ocm-wallet --set edge.tls.existingSecret=ocm-wallet-tls \
     --set mesh.enabled=true --set trustDomain="$td" --wait --wait-for-jobs --timeout 10m "$@"
}
# The order on a zone: the edge's Service alone (its address is what the DNS record and the
# certificate are made for), then the certificate in the edge's namespace, then the wallet.
if install_wallet --set edge.serviceOnly=true >"$work/wallet-service.log" 2>&1 \
   && [ -n "$(k -n "$edge_ns" get svc ocm-wallet-edge -o jsonpath='{.spec.clusterIP}' 2>/dev/null)" ] \
   && [ "$(k -n "$mgmt" get pods,jobs -l app.kubernetes.io/instance=ocm-wallet -o name | wc -l | tr -d ' ' || echo failed)" = 0 ]; then
  pass "3d with edge.serviceOnly the release holds the edge's Service in $edge_ns and runs nothing in $mgmt: no certificate is needed yet"
else
  fail "3d the edge's Service did not install alone:"; tail -5 "$work/wallet-service.log" | sed 's/^/      /' || true
fi
k -n "$edge_ns" create secret tls ocm-wallet-tls --cert="$work/t.crt" --key="$work/t.key" >/dev/null
if install_wallet >"$work/wallet.log" 2>&1; then
  pass "3b ocm-wallet installed under the mesh; $(k -n "$mgmt" logs job/ocm-wallet-key -c key 2>/dev/null | tail -1 || true); $(k -n "$mgmt" logs job/ocm-wallet-publisher -c publisher 2>/dev/null | tail -1 || true)"
else
  fail "3b ocm-wallet install failed:"; tail -6 "$work/wallet.log" | sed 's/^/      /' || true; k -n "$mgmt" get pods | sed 's/^/      /' || true
  k -n "$mgmt" logs job/ocm-wallet-publisher -c publisher --tail=5 2>/dev/null | sed 's/^/      publisher: /' || true
fi
# Every pod of the lane in the management plane, the key and publisher Jobs' completed ones included,
# carries the proxy as a native sidecar (an init container that restarts); the keyspace Job's pod is
# gone with its hook.
pods=$(k -n "$mgmt" get pods -l app.kubernetes.io/part-of=ocm -o json)
unmeshed=$(jq -r '[.items[] | select([.spec.initContainers[]? | select(.name == "istio-proxy" and .restartPolicy == "Always")] | length == 0) | .metadata.name] | join(" ")' <<<"$pods")
running=$(jq -r '[.items[] | select(.status.phase == "Running")] | length' <<<"$pods")
keydone=$(jq -r '[.items[] | select(.metadata.labels["app.kubernetes.io/component"] == "key" and .status.phase == "Succeeded")] | length' <<<"$pods")
pubdone=$(jq -r '[.items[] | select(.metadata.labels["app.kubernetes.io/component"] == "publisher" and .status.phase == "Succeeded")] | length' <<<"$pods")
if [ "$running" = 5 ] && [ "$keydone" = 1 ] && [ "$pubdone" = 1 ] && [ -z "$unmeshed" ]; then
  pass "3c the lane's five running pods in $mgmt and the completed pods of the key and publisher Jobs each carry the mesh proxy as a native sidecar"
else
  fail "3c $running running pods of the lane in $mgmt, $keydone completed key Job pod, $pubdone completed publisher pod; without a native-sidecar proxy: '$unmeshed'"
fi

# ---------------------------------------------------------------- 4 identity
step "4 identity: the document from outside the mesh"
edge_ip=$(k -n "$edge_ns" get svc ocm-wallet-edge -o jsonpath='{.spec.clusterIP}')
# The publisher has written the pair; the kubelet brings it to the edge within its sync period.
code=000; for _ in $(seq 1 40); do code=$(from_node /.well-known/did.json "$out/did.json"); [ "$code" = 200 ] && [ "$(jq '.verificationMethod | length' "$out/did.json" 2>/dev/null)" = 1 ] && break; sleep 3; done
if [ "$code" = 200 ] && [ "$(jq -r .id "$out/did.json" 2>/dev/null)" = "did:web:$host" ] && [ "$(jq '.verificationMethod | length' "$out/did.json")" = 1 ]; then
  pass "4a https://$host/.well-known/did.json answers 200 over TLS to a caller without a mesh identity, id did:web:$host, one key ($(jq -r '.verificationMethod[0].publicKeyJwk.kid' "$out/did.json"))"
else
  fail "4a did.json from the node: HTTP $code, $(head -c 200 "$out/did.json" 2>/dev/null)"
  k -n "$mgmt" logs deploy/ocm-wallet-signer -c engine --tail=3 2>/dev/null | cut -c1-240 | sed 's/^/      /' || true
fi
code=$(from_node /.well-known/jwks.json "$out/jwks.json")
if [ "$code" = 200 ] && [ "$(jq '.keys | length' "$out/jwks.json" 2>/dev/null)" = 1 ] \
   && [ "$(jq -cS '.keys[0] | {crv, kty, x, y}' "$out/jwks.json")" = "$(jq -cS '.verificationMethod[0].publicKeyJwk | {crv, kty, x, y}' "$out/did.json")" ]; then
  pass "4b the JWKS answers 200 with one key, the same public key as the document's"
else
  fail "4b jwks.json: HTTP $code, or its key is not the document's"
fi
code=$(from_node /v1/sign "$work/null")
[ "$code" = 404 ] && pass "4c the edge answers 404 for anything but the two documents (/v1/sign)" || fail "4c /v1/sign through the edge: HTTP $code"
# The edge is outside the mesh: its namespace carries no plane or injection label, its pod is the
# one nginx container without a proxy, an identity label or an account token, and no mesh rule
# exists in its namespace or names it.
ns_labels=$(k get namespace "$edge_ns" -o json | jq -r '.metadata.labels | keys | join(" ")')
edge_pod=$(k -n "$edge_ns" get pod -l app.kubernetes.io/instance=ocm-wallet,app.kubernetes.io/component=edge -o json | jq -c '.items[0] | {containers: [.spec.containers[].name], init: [(.spec.initContainers // [])[].name], automount: .spec.automountServiceAccountToken, identity: (.metadata.labels["spiffe.io/spire-managed-identity"] // "none")}')
edge_rules=$(k -n "$edge_ns" get authorizationpolicy,peerauthentication -o name | wc -l | tr -d ' ') || edge_rules=failed
named=$(k get authorizationpolicy -A -o json | jq -r '[.items[] | select((.spec | tostring) | test("ocm-wallet-edge|ztd-wallet")) | .metadata.name] | join(" ")')
case "$ns_labels" in *istio*|*ztd.facis.io*|*facis.ztd*) ns_ok=no ;; *) ns_ok=yes ;; esac
if [ "$ns_ok" = yes ] && [ "$edge_pod" = '{"containers":["edge"],"init":[],"automount":false,"identity":"none"}' ] && [ "$edge_rules" = 0 ] && [ -z "$named" ]; then
  pass "4d the edge is outside the mesh: namespace $edge_ns has the labels [$ns_labels] only, the pod is the one nginx container without a proxy, an identity label or an account token, and no AuthorizationPolicy or PeerAuthentication is in its namespace or names it"
else
  fail "4d edge outside the mesh: namespace labels [$ns_labels]; pod $edge_pod; $edge_rules mesh rule(s) in $edge_ns; rules naming it: '$named'"
fi

# ---------------------------------------------------------------- 5 calls
step "5 calls between the lane's identities"
if k -n "$mgmt" create job --from=cronjob/ocm-wallet-renew renew-now >/dev/null 2>&1 && k -n "$mgmt" wait --for=condition=Complete job/renew-now --timeout=180s >/dev/null 2>&1; then
  pass "5a the renewal Job completes under the mesh and renews the token ($(k -n "$mgmt" logs job/renew-now -c renew 2>/dev/null | tail -1 || true))"
else
  fail "5a the renewal Job did not complete: $(k -n "$mgmt" logs job/renew-now -c renew 2>/dev/null | tail -2 | tr '\n' ' ' || true)"
fi
k -n "$mgmt" delete job renew-now --now >/dev/null 2>&1 || true
cred_id="urn:uuid:$(python3 -I -c 'import uuid; print(uuid.uuid4())')"
payload=$(jq -c --arg id "$cred_id" '.output.credential | .id = $id' features/fixtures/xfsc/issue/allow.json)
event=$(python3 -I - "$payload" "$cred_id" <<'PY'
import json, sys, base64, uuid
payload, cid = sys.argv[1], sys.argv[2]
data = {"tenant_id": "zone-b", "request_id": str(uuid.uuid4()), "group_id": "group-a", "accountId": "participant-reader",
        "type": "storage.service.credential", "payload": base64.b64encode(payload.encode()).decode(),
        "contentType": "application/json", "region": "EU", "country": "DE", "id": cid}
print(json.dumps({"specversion": "1.0", "id": str(uuid.uuid4()), "source": "urn:ztd:ocm-wallet-proof", "type": "storage.service.credential",
                  "datacontenttype": "application/json", "data": data}))
PY
)
pub_log=$(as_identity nats-pub ocm-wallet-retrieval retrieval "$NATS_BOX_IMAGE" nats --server nats://ocm-nats:4222 --timeout 8s pub zone-b.storage "$event" | tail -1)
stored=no
for _ in $(seq 1 20); do
  rows=$(k -n "$mgmt" exec ocm-cassandra-0 -c cassandra -- cqlsh 127.0.0.1 9042 -e "SELECT JSON tenant, account, credentials FROM ocm.credentials;" 2>/dev/null || true)
  case "$rows" in *"$cred_id"*) stored=yes; break ;; esac; sleep 3
done
if [ "$stored" = yes ]; then
  pass "5b the credential $cred_id, published on zone-b.storage by the retrieval service's identity, is in ocm.credentials (NATS, the storage service, its engine, OpenBao and Cassandra, each call through the mesh)"
else
  fail "5b credential not found in Cassandra ($pub_log)"; k -n "$mgmt" logs deploy/ocm-wallet-storage -c storage --tail=8 2>/dev/null | cut -c1-240 | sed 's/^/      /' || true
fi
t0=$(cluster_now)
deny_log=$(as_identity nats-deny ocm-wallet-key retrieval "$NATS_BOX_IMAGE" nats --server nats://ocm-nats:4222 --timeout 8s pub zone-b.storage refused | tail -1)
denial=$(denials deploy/ocm-nats "$t0")
case "$deny_log" in
  pod-not-run) fail "5c the pod with the key Job's identity never ran (tool failure)" ;;
  *Published*) fail "5c the key Job's identity published on NATS: '$deny_log'" ;;
  *) if [ "${denial:-0}" -ge 1 ]; then pass "5c the key Job's identity, which is not a caller of NATS, behind the same network rule, is refused by NATS's sidecar, which logs the denial during the call (the client reports: ${deny_log:-nothing})"
     else fail "5c the key Job's identity did not publish ('$deny_log'), but NATS's sidecar logged no denial: not shown to be the mesh"; fi ;;
esac

# ---------------------------------------------------------------- 6 LIST
step "6 the HTTP method LIST through the mesh"
codes=$(as_identity list-probe ocm-wallet-key key "$OCM_HOOK_IMAGE" sh -c \
  "for r in 'LIST keys' 'GET keys?list=true'; do set -- \$r; curl -sS --max-time 8 -X \$1 -o /tmp/b -w \"\$1 %{http_code} \" http://ztd-openbao.$mgmt.svc:8200/v1/ocm/zone-b/\$2; head -c 60 /tmp/b | tr -d '\n'; echo; done" | tr '\n' ';')
case "$codes" in
  "LIST 400 Bad Request;GET 403 "*"permission denied"*) pass "6a with the key Job's identity and no token: LIST is answered 400 Bad Request by a sidecar and never reaches OpenBao; GET ?list=true reaches OpenBao, which answers 403 permission denied for the missing token" ;;
  *) fail "6a LIST and GET through the mesh: '$codes'" ;;
esac

{ k -n "$mgmt" get pods; echo; k -n "$edge_ns" get pods,service,configmap,networkpolicy,ciliumnetworkpolicy,role,rolebinding; echo; k -n "$mgmt" get authorizationpolicy,peerauthentication; echo; k -n istio-system get authorizationpolicy,peerauthentication; echo; TZ=UTC helm list -A | cut -c1-140; } > "$out/objects.txt" 2>&1 || true
cat > "$out/environment.json" <<JSON
{
  "kubernetes": "$(k version -o json | jq -r .serverVersion.gitVersion)",
  "kind_node_image": "$KIND_NODE_IMAGE",
  "cilium": "$CILIUM_VERSION",
  "trustDomain": "$td",
  "istio": "$(helm list -n istio-system -o json | jq -r '.[] | select(.name == "istiod") | .app_version')",
  "openbao": "$(b bao version 2>/dev/null | head -1)",
  "did": "did:web:$host",
  "credential": "$cred_id",
  "images": {
    "signer": "$OCM_SIGNER_IMAGE", "vaultPlugin": "$OCM_VAULT_PLUGIN_IMAGE", "storage": "$OCM_STORAGE_IMAGE", "retrieval": "$OCM_RETRIEVAL_IMAGE",
    "cassandra": "$OCM_CASSANDRA_IMAGE", "nats": "$OCM_NATS_IMAGE", "edge": "$OCM_EDGE_IMAGE", "hook": "$OCM_HOOK_IMAGE", "publisher": "$PYTHON_IMAGE", "natsBox": "$NATS_BOX_IMAGE"
  }
}
JSON
say "# result: $([ $failed = 0 ] && echo 'all cases passed' || echo 'at least one case FAILED')"
