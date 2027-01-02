#!/usr/bin/env bash
# Live revocation and reset on a throwaway kind cluster laid out like zone A (README.md next to this
# file): the scenario-hook runner drives the real status list, verification service, token store,
# Participant and Protected Resource, every one built from the working tree, in the mesh (istiod with
# its own CA, trust domain cluster.local, the zone's XFCC sanitization), in two namespaces: ztd-data
# (token store, connector, Participant, resource, runner, their PostgreSQL) and ztd-mgmt (OpenBao in
# dev mode, the status list, the verification service and its own PostgreSQL, the seed Job). The four
# new releases are installed from the values `scripts/install-zone/install.sh render` writes for a kind
# copy of zone A's file, with this run's images, Secrets and trust domain over them.
#
#   scripts/verify-scenario-hooks/verify.sh [--out DIR]   default .dev/scenario-hooks (git-ignored)
#
# Five groups, each line PASS or FAIL in verdict.txt; a FAIL fails the script:
#   1 revoke   read-status 0, publish-status 1, read-status 1, the real cache wait, retire, the probe
#              answers "revoked", the explicit acquisition is refused CRED-OUTCOME-NOT-VERIFIED with
#              cause CRED-REVOKED, and nothing reached the resource
#   2 reset    publish-status 0, read-status 0, the wait, both service resets, the Participant ready,
#              the explicit acquisition activated
#   3 refusals no or wrong bearer 401; TLS 1.2 refused; a ztd-data pod calling the runner's port
#              gets no connection or none that completes TLS; an ordinary caller's POST /reset 403 on both services; another
#              identity's status-list PUT and token-store retire and acquire 403; a replayed request id
#              answered from the ledger; an older generation 409
#   4 closed   the status list gone: the acquisition is refused, the resource not reached
#   5 verifier the verification service gone, its PostgreSQL gone, its OpenBao cut off: each time the
#              acquisition fails ACQ-OUTCOME-UNAVAILABLE, the connector issues nothing, the resource is
#              not reached; restored, one acquisition activates again
#
# Needs docker, go, helm, kind, kubectl, curl, jq, openssl, python3 with PyYAML, bash 4+.
# KEEP=1 leaves the cluster running.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env

out=.dev/scenario-hooks
while [ $# -gt 0 ]; do
  case "$1" in
    --out) out="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
for tool in docker go helm kind kubectl curl jq openssl python3; do
  command -v "$tool" >/dev/null || { echo "$tool is required" >&2; exit 2; }
done
[ "${BASH_VERSINFO[0]}" -ge 4 ] || { echo "bash 4 or later is required" >&2; exit 2; }
mkdir -p "$out"
out="$(cd "$out" && pwd)"
rm -rf "${out:?}"/*
# The tree the images are built from, without this run's own output folder (it may sit in the repository).
own_out=()
case "$out" in "$root"/*) own_out=(":(exclude)$out") ;; esac
dirty=$(git status --porcelain -- . ${own_out[@]+"${own_out[@]}"} | wc -l | tr -d ' ')

cluster=${SCENARIO_HOOKS_KIND_CLUSTER:-ztd-scenario-hooks}
reg_name=${SCENARIO_HOOKS_REGISTRY_NAME:-kind-registry-scenario-hooks}
reg="$reg_name:5000"
host_reg=${SCENARIO_HOOKS_HOST_REGISTRY:-127.0.0.1:5011}
istio_version=1.31.5   # as scripts/verify-guard-catalogue
istio_sha256=043cd2de1613a7e17a9bc8337b9b382c7901ed8d4d83dc88325b816bedd8f17f
td=cluster.local
data=ztd-data
mgmt=ztd-mgmt
issuer=https://issuer.zone-a.test          # the demonstrator issuer
vs_issuer=https://verification.zone-a.test # the verification service's outcomes
connector_issuer=https://connector.zone-b.test
upstream=https://resource.zone-b.test
inbound=https://guard.zone-b.test
connector_url=http://ztd-connector.$data.svc:8080
register_url=$connector_url/oauth2/register
token_url=$connector_url/oauth2/token
route=participant-reader
jti=urn:uuid:3c1e7f00-0000-4000-8000-000000000001
status_uri=http://status-list.$mgmt.svc.cluster.local:8080/lists/participant.jwt
# kind has no load balancer: the positive calls reach the runner by port-forward, on the pod's
# loopback, which its sidecar does not intercept. The documentation range below is the one source the
# chart admits on the public port, so no in-cluster caller of that port is in it.
source_range=203.0.113.10/32
images=(connector token-store participant protected-resource verification-service status-list seed-credential scenario-hooks)
work="$(mktemp -d)"
export KUBECONFIG="$work/kubeconfig"
cluster_owned=false
registry_owned=false
pf_pid=""
undo=""   # the function that ends the outage in force, if any; the EXIT trap runs it too

failures=0
pass() { echo "PASS  $*" | tee -a "$out/verdict.txt"; }
fail() { echo "FAIL  $*" | tee -a "$out/verdict.txt"; failures=$((failures + 1)); }
# note: a behaviour found and recorded, not judged; it counts as neither a pass nor a failure.
note() { echo "NOTE  $*" | tee -a "$out/verdict.txt"; }
step() { echo; echo "== $*"; }
# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
  [ -z "$pf_pid" ] || kill "$pf_pid" 2>/dev/null || true
  # The outage in force is ended on a cluster that stays: kept, or not this run's own.
  if [ -n "$undo" ] && { [ -n "${KEEP:-}" ] || [ "$cluster_owned" != true ]; }; then "$undo" >/dev/null 2>&1 || true; fi
  if [ -n "${KEEP:-}" ]; then echo "kept: cluster $cluster, KUBECONFIG=$KUBECONFIG"; return; fi
  if [ "$cluster_owned" = true ]; then kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; fi
  if [ "$registry_owned" = true ]; then docker rm -f "$reg_name" >/dev/null 2>&1 || true; fi
  rm -rf "$work"
}
trap cleanup EXIT

hex() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
b64url() { base64 | tr -d '\n=' | tr '+/' '-_'; }
ec_key() { openssl ecparam -name prime256v1 -genkey -noout -out "$1" 2>/dev/null; }
ec_xy() { # ec_xy PEM (private or public): "x y", base64url
  { openssl pkey -in "$1" -pubout -outform DER 2>/dev/null || openssl pkey -pubin -in "$1" -outform DER 2>/dev/null; } | tail -c 64 > "$work/point"
  printf '%s %s\n' "$(head -c 32 "$work/point" | b64url)" "$(tail -c 32 "$work/point" | b64url)"
}
es256() {
  local ints r s
  openssl dgst -sha256 -sign "$1" -out "$work/sig.der"
  ints=$(openssl asn1parse -inform DER -in "$work/sig.der" | sed -n 's/.*INTEGER *:\([0-9A-F]*\).*/\1/p')
  r=$(printf '%064s' "$(sed -n 1p <<<"$ints" | sed 's/^00//')" | tr ' ' 0)
  s=$(printf '%064s' "$(sed -n 2p <<<"$ints" | sed 's/^00//')" | tr ' ' 0)
  printf '%b' "$(sed 's/../\\x&/g' <<<"$r$s")" | b64url
}
jws() {
  local input
  input="$(printf '%s' "$2" | b64url).$(printf '%s' "$3" | b64url)"
  printf '%s.%s' "$input" "$(printf '%s' "$input" | es256 "$1")"
}
dpop_proof() {
  local xy
  xy=$(ec_xy "$1")
  jws "$1" "$(jq -nc --arg x "${xy% *}" --arg y "${xy#* }" '{alg: "ES256", typ: "dpop+jwt", jwk: {kty: "EC", crv: "P-256", x: $x, y: $y}}')" \
    "$(jq -nc --arg j "$(hex 16)" --arg m "$2" --arg u "$3" --argjson i "$(date +%s)" --arg a "$4" --arg n "$5" \
      '{jti: $j, htm: $m, htu: $u, iat: $i} + (if $a != "" then {ath: $a} else {} end) + (if $n != "" then {nonce: $n} else {} end)')"
}
ath_of() { printf '%s' "$1" | openssl dgst -sha256 -binary | b64url; }
# ccurl NS POD OUT ARGS...: curl from POD's curl container, headers and body to OUT; prints the status.
ccurl() {
  local ns=$1 pod=$2 out_file=$3
  shift 3
  for _ in 1 2 3; do
    kubectl -n "$ns" exec "$pod" -c curl -- curl -sS -m 20 -i "$@" > "$out_file" 2>/dev/null || true
    [ -s "$out_file" ] && break
    sleep 3
  done
  sed -n '1s/^HTTP\/[0-9.]* \([0-9]*\).*/\1/p' "$out_file" | tr -d '\r'
}
body_of() { sed -e '1,/^\r\{0,1\}$/d' "$1"; }
header_of() { grep -i "^$2:" "$1" | head -1 | sed 's/^[^:]*: *//' | tr -d '\r'; }
dpop_call() {
  local pem=$1 method=$2 url=$3 ath=$4 out_file=$5 nonce="" code try
  shift 5
  for try in 1 2; do
    code=$(ccurl "$data" operator "$out_file" -X "$method" -H "DPoP: $(dpop_proof "$pem" "$method" "$url" "$ath" "$nonce")" "$@" "$url")
    nonce=$(header_of "$out_file" DPoP-Nonce)
    if [ "$code" -lt 300 ] 2>/dev/null || [ -z "$nonce" ] || [ "$try" = 2 ]; then break; fi
  done
  echo "$code"
}
bao() { # bao ARGS...: the OpenBao CLI in its pod with the root token
  { printf '%s\n' "$bao_root"; cat; } | kubectl -n "$mgmt" exec -i deploy/openbao -c openbao -- \
    sh -c 'IFS= read -r BAO_TOKEN; export BAO_TOKEN BAO_ADDR=http://127.0.0.1:8200; exec bao "$@"' sh "$@"
}
# scoped_token NAME: writes policy ztd-NAME from deployment/zone-a/openbao-NAME.hcl and prints a periodic
# orphan token holding only that policy, as the OpenBao owner issues it on zone A.
scoped_token() {
  bao policy write "ztd-$1" - < "deployment/zone-a/openbao-$1.hcl" >/dev/null || return 1
  bao token create -orphan -no-default-policy -policy="ztd-$1" -period=768h -format=json </dev/null | jq -r .auth.client_token
}
# caps TOKEN PATH: the token's capabilities on PATH, sorted, comma-separated ("deny" when none).
caps() { bao token capabilities "$1" "$2" </dev/null | tr -d '[] ' | tr ',' '\n' | sort | paste -sd, -; }
pg_data() { kubectl -n "$data" exec deploy/ztd-postgres -c postgres -- psql -U postgres -d "${2:-postgres}" -Atc "$1"; }
pg_mgmt() { kubectl -n "$mgmt" exec deploy/verification-postgres -c postgres -- psql -U postgres -d verification -Atc "$1"; }
wait_until() {
  local deadline=$(( $(date +%s) + $1 ))
  shift
  until "$@"; do
    if [ "$(date +%s)" -ge "$deadline" ]; then return 1; fi
    sleep 2
  done
}
# jwk_of_transit KEY: the public JWK of a transit key's version 1, from OpenBao.
pem_of_transit() { bao read -format=json "transit/keys/$1" </dev/null | jq -r '.data.keys["1"].public_key'; }

step "Images from the working tree"
for image in "${images[@]}"; do
  docker build -q -f "deployment/docker/$image/Dockerfile" -t "$host_reg/$image:verify" . >/dev/null
done

step "Cluster, registry and the mesh"
if kind get clusters | grep -Fxq "$cluster" || docker inspect "$reg_name" >/dev/null 2>&1; then
  echo "refusing to replace an existing local cluster or registry" >&2; exit 1
fi
cluster_owned=true
kind create cluster --name "$cluster" --image "$KIND_NODE_IMAGE" --wait 120s --config - <<'EOF' >/dev/null
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
  - |-
    [plugins."io.containerd.grpc.v1.cri".registry]
      config_path = "/etc/containerd/certs.d"
EOF
registry_owned=true
docker run -d --name "$reg_name" --network kind -p "$host_reg:5000" "$REGISTRY_IMAGE" >/dev/null
for node in $(kind get nodes --name "$cluster"); do
  docker exec "$node" mkdir -p "/etc/containerd/certs.d/$reg"
  printf '[host."http://%s"]\n' "$reg" | docker exec -i "$node" cp /dev/stdin "/etc/containerd/certs.d/$reg/hosts.toml"
done
wait_until 20 curl -sf -o /dev/null "http://$host_reg/v2/"
declare -A digest
for image in "${images[@]}"; do
  docker push -q "$host_reg/$image:verify" >/dev/null
  digest[$image]=$(docker image inspect --format '{{index .RepoDigests 0}}' "$host_reg/$image:verify" | sed 's/.*@//')
done
cache=${XDG_CACHE_HOME:-$HOME/.cache}/ztd-install-zone
archive="$cache/istio-$istio_version-linux-amd64.tar.gz"
mkdir -p "$cache"
if [ ! -f "$archive" ] || [ "$(openssl dgst -sha256 -r "$archive" | cut -d' ' -f1)" != "$istio_sha256" ]; then
  curl -fsSL -o "$archive" "https://github.com/istio/istio/releases/download/$istio_version/istio-$istio_version-linux-amd64.tar.gz"
fi
[ "$(openssl dgst -sha256 -r "$archive" | cut -d' ' -f1)" = "$istio_sha256" ] || { echo "Istio archive digest mismatch" >&2; exit 1; }
tar -xzf "$archive" -C "$work" "istio-$istio_version/manifests/charts"
charts="$work/istio-$istio_version/manifests/charts"
helm install istio-base "$charts/base" -n istio-system --create-namespace --wait >/dev/null
helm install istiod "$charts/istio-control/istio-discovery" -n istio-system --set meshConfig.accessLogFile=/dev/stdout \
  --set meshConfig.accessLogEncoding=JSON --wait --timeout 5m >/dev/null
helm template zone-policy deployment/helm/zone-policy -n istio-system --set trustDomain=$td \
  --show-only templates/envoyfilter-xfcc-sanitize.yaml | kubectl apply -n istio-system -f - >/dev/null
for ns in "$data" "$mgmt"; do
  kubectl create namespace "$ns" >/dev/null
  kubectl label namespace "$ns" istio-injection=enabled "ztd.facis.io/plane=$([ "$ns" = "$data" ] && echo data || echo management)" >/dev/null
  # No namespace default deny here (a zone's umbrella renders one): the charts' own NetworkPolicies
  # restrict their pods; the mesh is STRICT in both namespaces.
  kubectl -n "$ns" apply -f - <<'YAML' >/dev/null
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: {name: strict}
spec: {mtls: {mode: STRICT}}
YAML
done
pass "kind with Istio $istio_version (istiod CA, trust domain $td), XFCC sanitized mesh-wide, $data and $mgmt STRICT"

step "PostgreSQL, OpenBao and the probe pods"
curl_image=$(sed -n 's/^ *image: *\(docker\.io\/curlimages\/curl:[^ ]*\).*/\1/p' deployment/helm/ztd/values.yaml | head -1)
bao_root=$(hex 16)
pod_spec() { # pod_spec NAME SA LABEL
  cat <<EOF
apiVersion: v1
kind: ServiceAccount
metadata: {name: $2}
---
apiVersion: v1
kind: Pod
metadata:
  name: $1
  labels: {app.kubernetes.io/name: $3}
spec:
  serviceAccountName: $2
  containers:
    - name: curl
      image: "$curl_image"
      command: [sh, -c, 'while true; do sleep 3600; done']
---
EOF
}
# postgres NAME LABEL [CLAIM]: with CLAIM the data lives on that PersistentVolumeClaim, so the
# database is stopped and brought back, not wiped, when the Deployment is scaled to zero and back.
postgres() {
  local pgdata="" mounts="" volumes=""
  if [ -n "${3-}" ]; then
    cat <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: $3}
spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 1Gi}}}
---
EOF
    pgdata=", {name: PGDATA, value: /var/lib/postgresql/data/pgdata}"
    mounts="          volumeMounts: [{name: data, mountPath: /var/lib/postgresql/data}]"
    volumes="      volumes: [{name: data, persistentVolumeClaim: {claimName: $3}}]"
  fi
  cat <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: $1}
spec:
  selector: {matchLabels: {app.kubernetes.io/name: $2}}
  template:
    metadata:
      labels: {app.kubernetes.io/name: $2}
      annotations: {sidecar.istio.io/inject: "false"}
    spec:
      containers:
        - name: postgres
          image: "$POSTGRES_IMAGE"
          env: [{name: POSTGRES_PASSWORD, value: verify}$pgdata]
          readinessProbe: {exec: {command: [pg_isready, -h, 127.0.0.1, -U, postgres]}, periodSeconds: 2}
$mounts
$volumes
---
apiVersion: v1
kind: Service
metadata: {name: $1}
spec: {selector: {app.kubernetes.io/name: $2}, ports: [{name: tcp-postgres, port: 5432}]}
---
EOF
}
{
  pod_spec operator operator operator
  pod_spec intruder intruder intruder
  postgres ztd-postgres ztd-postgres
} > "$work/data.yaml"
{
  # The verifier's PostgreSQL is stopped in group 5 and must come back with its database and table.
  postgres verification-postgres verification-postgres verification-postgres-data
  cat <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: openbao}
spec:
  selector: {matchLabels: {app.kubernetes.io/name: openbao}}
  template:
    metadata:
      labels: {app.kubernetes.io/name: openbao}
      annotations: {sidecar.istio.io/inject: "false"}
    spec:
      containers:
        - name: openbao
          image: "$OPENBAO_IMAGE"
          args: [server, -dev]
          env:
            - {name: BAO_DEV_LISTEN_ADDRESS, value: "0.0.0.0:8200"}
            - {name: BAO_DEV_ROOT_TOKEN_ID, value: "$bao_root"}
            - {name: SKIP_SETCAP, value: "true"}
          readinessProbe: {httpGet: {path: /v1/sys/health, port: 8200}, periodSeconds: 2}
---
apiVersion: v1
kind: Service
metadata: {name: ztd-openbao}
spec: {selector: {app.kubernetes.io/name: openbao}, ports: [{name: http, port: 8200}]}
---
# The verification service's own name for the same OpenBao: group 5 cuts the verifier off by this
# Service alone, while the token store, the connector and the status list keep reaching ztd-openbao.
apiVersion: v1
kind: Service
metadata: {name: verification-openbao}
spec: {selector: {app.kubernetes.io/name: openbao}, ports: [{name: http, port: 8200}]}
EOF
} > "$work/mgmt.yaml"
kubectl -n istio-system rollout status deploy/istiod --timeout=300s >/dev/null
for try in 1 2 3 4 5; do
  if kubectl -n "$data" apply -f "$work/data.yaml" >/dev/null 2>"$work/apply.err" && kubectl -n "$mgmt" apply -f "$work/mgmt.yaml" >/dev/null 2>>"$work/apply.err"; then break; fi
  [ "$try" = 5 ] && { cat "$work/apply.err" >&2; exit 1; }
  sleep 15
done
kubectl -n "$data" rollout status deploy/ztd-postgres --timeout=300s >/dev/null
kubectl -n "$mgmt" rollout status deploy/verification-postgres deploy/openbao --timeout=300s >/dev/null
kubectl -n "$data" wait --for=condition=Ready pod/operator pod/intruder --timeout=300s >/dev/null
for db in connector tokenstore hooks; do pg_data "CREATE DATABASE $db" >/dev/null; done
kubectl -n "$mgmt" exec deploy/verification-postgres -c postgres -- psql -U postgres -Atc "CREATE DATABASE verification" >/dev/null
bao secrets enable transit </dev/null >/dev/null
bao write -f transit/keys/connector type=ecdsa-p256 </dev/null >/dev/null
bao write -f transit/keys/demonstrator-issuer type=ecdsa-p256 </dev/null >/dev/null   # as the zone's signingKeys do
pass "PostgreSQL in $data and in $mgmt, OpenBao (dev) in $mgmt with transit"

step "The four releases' values, as the zone installer renders them for a kind copy of zone A"
python3 - deployment/helm/ztd/zones/zone-a.yaml "$work/zone.yaml" "$td" "$issuer" "$source_range" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
d["zone"]["trustDomain"] = sys.argv[3]
d["demonstrator"]["issuer"] = sys.argv[4]
for b in ("statusList", "verificationService", "seedCredential", "scenarioHooks"):
    d[b]["install"] = True
    d[b]["values"]["image"]["digest"] = "sha256:" + "0" * 64
d["scenarioHooks"]["values"]["service"]["sourceRanges"] = [sys.argv[5]]
# The kind OpenBao is a dev server without Kubernetes auth: the three services take scoped tokens of
# zone A's policies (deployment/zone-a/openbao-*.hcl) in place of its roles.
for b, name in (("statusList", "status-list"), ("verificationService", "verification-service"), ("seedCredential", "seed-credential")):
    d[b]["values"]["openbao"] = {"existingSecret": name + "-openbao"}
yaml.safe_dump(d, open(sys.argv[2], "w"), sort_keys=False)
PY
if ZONE_VALUES="$work/zone.yaml" RENDER_DIR="$work/render" KUBE_CONTEXT=none scripts/install-zone/install.sh render \
  ztd-status-list ztd-verification-service ztd-seed-credential ztd-scenario-hooks > "$out/render.txt" 2>&1; then
  pass "install.sh render wrote the four releases' values from the kind zone file"
else
  fail "install.sh render: $(tail -3 "$out/render.txt")"; exit 1
fi
cp "$work/zone.yaml" "$out/zone-kind.yaml"
img() { printf -- '--set image.repository=%s/%s --set image.digest=%s' "$reg" "$1" "${digest[$1]}"; }
id() { printf 'spiffe://%s/ns/%s/sa/%s' "$td" "$1" "$2"; }

step "The status list (its init Job creates the list)"
status_list_token=$(scoped_token status-list) && [ -n "$status_list_token" ] || { fail "OpenBao policy or token for status-list could not be issued"; exit 1; }
kubectl -n "$mgmt" create secret generic status-list-openbao --from-literal=openbao-token="$status_list_token" >/dev/null
# shellcheck disable=SC2046 # img splits into flags
if helm install ztd-status-list deployment/helm/status-list -n "$mgmt" -f "$work/render/ztd-status-list.values.yaml" $(img status-list) \
  --set-json "writers=[\"$(id "$data" scenario-hooks)\"]" \
  --set-json "readers=[\"$(id "$mgmt" verification-service)\",\"$(id "$data" scenario-hooks)\"]" \
  --wait --wait-for-jobs --timeout 6m > "$out/status-list-install.txt" 2>&1; then
  pass "the status list is ready; the issuer key and the list exist"
else
  fail "status list install: $(tail -3 "$out/status-list-install.txt")"
fi
pem_of_transit demonstrator-issuer > "$work/issuer.pem"
xy=$(ec_xy "$work/issuer.pem")
[ -n "${xy% *}" ] && [ -n "${xy#* }" ] || { fail "the demonstrator issuer's public key could not be read from transit"; exit 1; }
jq -n --arg iss "$issuer" --arg x "${xy% *}" --arg y "${xy#* }" \
  '{($iss): {keys: [{kty: "EC", crv: "P-256", x: $x, y: $y, kid: "demonstrator-issuer-v1"}]}}' > "$work/issuer-keys.json"

step "The verification service, its own database in $mgmt and the pinned FIXTURE trust list"
jq -n --arg iss "$issuer" '{TrustServiceStatusList: {FrameworkInformation: {FrameworkName: {Name: "FIXTURE pinned trust list"}},
  TrustServiceProviderList: {TrustServiceProvider: [{TSPServices: {TSPService: [{ServiceTypeIdentifier: $iss, ServiceCurrentStatus: "active"}]}}]}}}' \
  > "$work/trust-list.json"
kubectl -n "$mgmt" create configmap verification-service-trust --from-file=issuer-keys.json="$work/issuer-keys.json" \
  --from-file=trust-list.json="$work/trust-list.json" >/dev/null
kubectl -n "$mgmt" create secret generic verification-service-database \
  --from-literal=url="postgres://postgres:verify@verification-postgres:5432/verification?sslmode=disable" >/dev/null
verifier_token=$(scoped_token verification-service) && [ -n "$verifier_token" ] || { fail "OpenBao policy or token for verification-service could not be issued"; exit 1; }
kubectl -n "$mgmt" create secret generic verification-service-openbao --from-literal=openbao-token="$verifier_token" >/dev/null
# shellcheck disable=SC2046
if helm install ztd-verification-service deployment/helm/verification-service -n "$mgmt" -f "$work/render/ztd-verification-service.values.yaml" \
  $(img verification-service) --set issuer="$vs_issuer" --set openbao.address="http://verification-openbao.$mgmt.svc:8200" \
  --set-json "callers=[\"$(id "$data" ztd-token-store)\",\"$(id "$data" scenario-hooks)\"]" \
  --wait --timeout 5m > "$out/verification-service-install.txt" 2>&1; then
  pass "the verification service is ready (its outcome key in transit, the FIXTURE trust list loaded)"
else
  fail "verification service install: $(tail -3 "$out/verification-service-install.txt")"
fi
pem_of_transit verification-service-outcome > "$work/outcome.pem"
xy=$(ec_xy "$work/outcome.pem")
jq -n --arg iss "$vs_issuer" --arg x "${xy% *}" --arg y "${xy#* }" \
  '{($iss): {keys: [{kty: "EC", crv: "P-256", x: $x, y: $y, kid: "verification-service-outcome-v1"}]}}' > "$work/outcome-keys.json"

step "The connector, its clients, and the token store's route through the presentation hook"
ec_key "$work/participant-issuer.pem"
xy=$(ec_xy "$work/participant-issuer.pem")
jq -n --slurpfile vs "$work/outcome-keys.json" --arg x "${xy% *}" --arg y "${xy#* }" \
  '$vs[0] + {"https://participant-fixture.zone-a.test": {keys: [{kty: "EC", crv: "P-256", x: $x, y: $y, kid: "participant-fixture"}]}}' \
  > "$work/connector-issuers.json"
# The verification service's outcomes carry the credential's role and entitlement; the connector
# matches both exactly. The Participant's own fixture outcomes carry a role only.
jq -n '[{role: "participant", entitlement: "read", scopes: ["report:summary"]}, {role: "viewer", scopes: ["report:summary"]}]' > "$work/scopes.json"
kubectl -n "$data" create configmap connector-vp --from-file=issuers.json="$work/connector-issuers.json" --from-file="$work/scopes.json" >/dev/null
connector_token=$(bao token create -policy=root -ttl=3h -format=json </dev/null | jq -r .auth.client_token)
registrar_secret=$(hex 24)
kubectl -n "$data" create secret generic connector-credentials --from-literal=openbao-token="$connector_token" \
  --from-literal=token-secret="$(hex 32)" --from-literal=registration-secret="$(hex 32)" --from-literal=registrar-secret="$registrar_secret" \
  --from-literal=database-url="postgres://postgres:verify@ztd-postgres:5432/connector?sslmode=disable" \
  --from-literal=store-database-url="postgres://postgres:verify@ztd-postgres:5432/tokenstore?sslmode=disable" >/dev/null
one_off() { # one_off NAME SECRET-KEY ARGS...: the store's image as a one-off meshed pod
  local name=$1 key=$2 phase=""
  shift 2
  kubectl -n "$data" apply -f - <<EOF >/dev/null
apiVersion: v1
kind: Pod
metadata:
  name: $name
  annotations: {sidecar.istio.io/nativeSidecar: "true"}
spec:
  restartPolicy: Never
  containers:
    - name: tool
      image: "$reg/token-store@${digest[token-store]}"
      args: $(printf '%s\n' "$@" | jq -R . | jq -sc .)
      env:
        - {name: TOKEN_STORE_DATABASE_URL, valueFrom: {secretKeyRef: {name: connector-credentials, key: $key}}}
        - {name: TOKEN_STORE_OPENBAO_URL, value: "http://ztd-openbao.$mgmt.svc:8200"}
        - {name: TOKEN_STORE_OPENBAO_TOKEN_FILE, value: /var/run/token-store/credentials/openbao-token}
        - {name: TOKEN_STORE_ACQUIRE_CONFIG, value: /etc/token-store/acquisition.json}
      volumeMounts:
        - {name: acquisition, mountPath: /etc/token-store}
        - {name: credentials, mountPath: /var/run/token-store/credentials}
  volumes:
    - {name: acquisition, configMap: {name: ztd-token-store-acquisition, optional: true}}
    - {name: credentials, secret: {secretName: ztd-token-store-credentials, optional: true}}
EOF
  for _ in $(seq 1 90); do
    phase=$(kubectl -n "$data" get pod "$name" -o jsonpath='{.status.phase}' 2>/dev/null || true)
    case "$phase" in Succeeded|Failed) break ;; esac
    sleep 2
  done
  kubectl -n "$data" logs "$name" -c tool > "$out/$name.txt" 2>&1 || true
  kubectl -n "$data" delete pod "$name" --wait=false >/dev/null 2>&1 || true
  echo "$phase"
}
if [ "$(one_off migrate-connector database-url migrate up)" = Succeeded ] && [ "$(one_off migrate-store store-database-url migrate up)" = Succeeded ]; then
  pass "the schema is applied to the connector's and the store's databases"
else
  fail "migrations: $(tail -3 "$out/migrate-connector.txt" "$out/migrate-store.txt" 2>/dev/null | tr '\n' ' ')"
fi
kubectl -n "$data" apply -f - <<EOF >/dev/null
apiVersion: v1
kind: ServiceAccount
metadata: {name: ztd-connector}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: ztd-connector}
spec:
  selector: {matchLabels: {app.kubernetes.io/name: ztd-connector}}
  template:
    metadata:
      labels: {app.kubernetes.io/name: ztd-connector}
      annotations: {sidecar.istio.io/nativeSidecar: "true"}
    spec:
      serviceAccountName: ztd-connector
      containers:
        - name: connector
          image: "$reg/connector@${digest[connector]}"
          args: [serve, --issuer=$connector_issuer, --signing-key=connector, --signing-key-version=1, --registration-endpoint=$register_url,
            --openbao-token-file=/run/c/openbao-token, --token-secret-file=/run/c/token-secret, --registration-secret-file=/run/c/registration-secret,
            --registrar-id=registrar, --registrar-secret-file=/run/c/registrar-secret, --registrar-scopes=connector:client_registration,
            "--registrar-audiences=$register_url,$inbound,$upstream", "--registrar-delegable-scopes=report:summary",
            --vp-trusted-issuers-file=/etc/connector/issuers.json, --vp-scope-map-file=/etc/connector/scopes.json,
            --access-token-lifespan=300s, --drain-delay=0s, --zone=b]
          env:
            - {name: CONNECTOR_DATABASE_URL, valueFrom: {secretKeyRef: {name: connector-credentials, key: database-url}}}
            - {name: CONNECTOR_OPENBAO_URL, value: "http://ztd-openbao.$mgmt.svc:8200"}
          readinessProbe: {httpGet: {path: /readyz, port: 9090}, periodSeconds: 2}
          volumeMounts: [{name: vp, mountPath: /etc/connector}, {name: c, mountPath: /run/c}]
      volumes:
        - {name: vp, configMap: {name: connector-vp}}
        - {name: c, secret: {secretName: connector-credentials}}
---
apiVersion: v1
kind: Service
metadata: {name: ztd-connector}
spec: {selector: {app.kubernetes.io/name: ztd-connector}, ports: [{name: http, port: 8080}]}
EOF
if kubectl -n "$data" rollout status deploy/ztd-connector --timeout=180s >/dev/null 2>&1; then pass "the connector is ready"; else fail "connector: $(kubectl -n "$data" logs deploy/ztd-connector -c connector --tail=5 2>&1 | tr '\n' ';')"; fi
ec_key "$work/registrar.pem"
code=$(dpop_call "$work/registrar.pem" POST "$token_url" "" "$work/registrar.http" -u "registrar:$registrar_secret" \
  --data-urlencode grant_type=client_credentials --data-urlencode scope=connector:client_registration \
  --data-urlencode "audience=$register_url $inbound $upstream")
registration_token=$(body_of "$work/registrar.http" | jq -r '.access_token // empty')
[ "$code" = 200 ] && [ -n "$registration_token" ] || { fail "registrar token: $code"; exit 1; }
register() {
  local code
  code=$(dpop_call "$work/registrar.pem" POST "$register_url" "$(ath_of "$registration_token")" "$work/register-$1.http" \
    -H "Authorization: DPoP $registration_token" -H 'Content-Type: application/json' --data-binary \
    "$(jq -nc --arg n "$1" --arg a "$2" '{client_name: $n, grant_types: ["urn:facis:params:oauth:grant-type:verified-presentation"],
      token_endpoint_auth_method: "client_secret_basic", scope: "report:summary", dpop_bound_access_tokens: true, audience: [$a]}')")
  [ "$code" = 201 ] || { fail "registration $1: $code"; exit 1; }
  body_of "$work/register-$1.http" | jq -r '.client_id + " " + .client_secret'
}
read -r route_id route_secret < <(register store-route "$upstream")
read -r participant_id participant_secret < <(register participant "$inbound")
pass "two clients registered: the store's route (upstream audience) and the Participant (inbound audience)"

store_token=$(bao token create -policy=root -ttl=3h -format=json </dev/null | jq -r .auth.client_token)
kubectl -n "$data" create secret generic ztd-token-store-credentials --from-literal=openbao-token="$store_token" \
  --from-literal=client-secret="$route_secret" >/dev/null
kubectl -n "$data" create secret generic token-store-database \
  --from-literal=url="postgres://postgres:verify@ztd-postgres:5432/tokenstore?sslmode=disable" >/dev/null
jq -n --arg iss "$vs_issuer" --arg aud "$upstream" --arg url "$connector_url" --arg cid "$route_id" --arg route "$route" \
  --arg vs "http://verification-service.$mgmt.svc.cluster.local:8080" '{signing_key: "ztd-token-store", kv_prefix: "ztd/token-store/upstream",
  trusted_issuers: [{issuer: $iss, kid: "verification-service-outcome-v1", public_key_file: "/etc/token-store/outcome.pem"}],
  routes: [{name: $route, peer_zone: "zone-b", audience: $aud, tenant: $route, connector_url: $url, client_id: $cid,
    client_secret_file: "/var/run/token-store/credentials/client-secret",
    verification_outcomes: {url: $vs, timeout_seconds: 8, holder: {kind: "file",
      credential_file: "/var/run/token-store/credentials/credential.sdjwt", key_file: "/var/run/token-store/credentials/holder-key.pem"}}}]}' \
  > "$work/acquisition.json"
kubectl -n "$data" create configmap ztd-token-store-acquisition --from-file="$work/acquisition.json" --from-file=outcome.pem="$work/outcome.pem" >/dev/null
if [ "$(one_off keys-ensure store-database-url keys ensure)" = Succeeded ]; then pass "keys ensure created the store's signing key"; else fail "keys ensure: $(tail -3 "$out/keys-ensure.txt")"; fi
step "The seeded credential, issued through transit into the store's holder Secret"
seed_token=$(scoped_token seed-credential) && [ -n "$seed_token" ] || { fail "OpenBao policy or token for seed-credential could not be issued"; exit 1; }
kubectl -n "$mgmt" create secret generic seed-credential-openbao --from-literal=openbao-token="$seed_token" >/dev/null
# The three tokens hold their own paths only (deployment/zone-a/openbao-*.hcl), the policies of zone A's
# three roles (openbaoKubernetesAuth).
least=ok
while read -r who tok path want; do
  got=$(caps "$tok" "$path") || { least=no; fail "least privilege: the capability query for $who on $path failed"; continue; }
  [ "$got" = "$want" ] || { least=no; fail "least privilege: $who on $path is $got, want $want"; }
done <<EOF
status-list $status_list_token transit/keys/demonstrator-issuer read
status-list $status_list_token transit/keys/demonstrator-issuer/rotate deny
status-list $status_list_token transit/sign/verification-service-outcome deny
status-list $status_list_token secret/data/status-list/participant create,read,update
status-list $status_list_token secret/data/status-list/other deny
verifier $verifier_token transit/sign/verification-service-outcome update
verifier $verifier_token transit/sign/demonstrator-issuer deny
verifier $verifier_token secret/data/status-list/participant deny
seed $seed_token transit/keys/demonstrator-issuer read
seed $seed_token transit/sign/demonstrator-issuer update
seed $seed_token secret/data/status-list/participant deny
EOF
[ "$least" = no ] || pass "least privilege: the status list, verifier and seed tokens hold only their own transit keys and KV paths"
# shellcheck disable=SC2046
if helm install ztd-seed-credential deployment/helm/seed-credential -n "$mgmt" -f "$work/render/ztd-seed-credential.values.yaml" \
  $(img seed-credential) --set credential.jti="$jti" --set secret.create=false --set secret.name=ztd-token-store-credentials \
  --wait --wait-for-jobs --timeout 5m > "$out/seed-credential-install.txt" 2>&1; then
  pass "the seed Job issued the participant-reader credential into $data/ztd-token-store-credentials"
else
  fail "seed credential: $(tail -3 "$out/seed-credential-install.txt")"
fi
if [ "$(kubectl -n "$data" get secret ztd-token-store-credentials -o json | jq -r '(.data["credential.sdjwt"] // "" | length > 0) and (.data["holder-key.pem"] // "" | length > 0)')" = true ]; then
  pass "the holder Secret carries the credential and its holder key (contents not printed)"
else
  fail "the holder Secret has no credential"
fi

runner_caller="[{\"namespace\":\"$data\",\"name\":\"scenario-hooks\"}]"
if helm install ztd-token-store deployment/helm/token-store -n "$data" --set runtime.enabled=true --set trustDomain=$td \
  --set runtime.existingConfigMap=ztd-token-store-acquisition --set runtime.credentialsSecret=ztd-token-store-credentials \
  --set-json "runtime.retireCallers=$runner_caller" --set-json "runtime.acquireCallers=$runner_caller" --set networkPolicy.enabled=true \
  --set-json 'networkPolicy.ingressFrom=[{"podSelector":{}}]' --set-json 'networkPolicy.egress=[{}]' \
  --set-json 'networkPolicy.schemaEgress=[{"to":[{"podSelector":{"matchLabels":{"app.kubernetes.io/name":"ztd-postgres"}}}],"ports":[{"port":5432,"protocol":"TCP"}]},{}]' \
  --set "image.repository=$reg/token-store" --set "image.digest=${digest[token-store]}" --set database.existingSecret=token-store-database \
  --set "openbao.address=http://ztd-openbao.$mgmt.svc:8200" --wait --wait-for-jobs --timeout 5m > "$out/token-store-install.txt" 2>&1; then
  pass "the token store is ready; the runner is its only retire and acquire caller"
else
  fail "token store install: $(tail -3 "$out/token-store-install.txt")"
fi

# The store reads its holder files at every presentation, but a running pod sees a Secret's new keys
# only after the kubelet's next sync (up to a minute or more): a store started before the seed Job
# wrote the credential refuses at the holder until then (ACQ-OUTCOME-UNAVAILABLE). So the seed comes
# first, and the store's pod must have started after the seed Job completed.
seeded=$(kubectl -n "$mgmt" get job ztd-seed-credential-seed -o jsonpath='{.status.completionTime}')
started=$(kubectl -n "$data" get pods -l app.kubernetes.io/name=ztd-token-store -o jsonpath='{.items[0].status.startTime}')
if [ -n "$seeded" ] && [ -n "$started" ] && [[ "$started" > "$seeded" ]]; then
  pass "the token store started after the seed Job wrote its holder Secret ($started > $seeded)"
else
  fail "the token store started ($started) before the seed Job completed ($seeded): its holder files may lag the Secret"
fi

step "The Participant and the Protected Resource, POST /reset admitted to the runner only"
jq -n --arg id "$participant_id" --arg secret "$participant_secret" '{client_id: $id, client_secret: $secret}' > "$work/credentials.json"
kubectl -n "$data" create secret generic participant-mock --from-file=credentials.json="$work/credentials.json" \
  --from-file=outcome-key.pem="$work/participant-issuer.pem" >/dev/null
app_values() { # app_values NAME PORT: the application-service values both share
  cat <<EOF
name: $1
port: 8080
serviceAccount: {create: true, name: $1}
trustDomain: $td
callers: [{namespace: $data, name: operator}]
resetCallers: [{namespace: $data, name: scenario-hooks}]
podAnnotations: {sidecar.istio.io/nativeSidecar: "true"}
networkPolicy:
  ingressFrom: [{podSelector: {matchLabels: {app.kubernetes.io/name: operator}}}, {podSelector: {matchLabels: {app.kubernetes.io/name: intruder}}}]
  egress: [{}]
EOF
}
{ app_values ztd-participant; cat <<EOF
image: {repository: $reg/participant, digest: "${digest[participant]}"}
env:
  PARTICIPANT_ADDRESS: ":8080"
  PARTICIPANT_ADAPTER_MODE: token
  PARTICIPANT_CONNECTOR_URL: $connector_url
  PARTICIPANT_RESOURCE_URL: http://ztd-protected-resource:8080
  PARTICIPANT_AUDIENCE: $inbound
  PARTICIPANT_CREDENTIALS_FILE: /var/run/participant/credentials.json
  PARTICIPANT_OUTCOME_ISSUER: https://participant-fixture.zone-a.test
  PARTICIPANT_OUTCOME_KID: participant-fixture
  PARTICIPANT_OUTCOME_KEY_FILE: /var/run/participant/outcome-key.pem
  PARTICIPANT_OUTCOME_ROLE: viewer
secretMounts: [{name: participant, secretName: participant-mock, mountPath: /var/run/participant}]
EOF
} > "$work/participant-values.yaml"
{ app_values ztd-protected-resource; cat <<EOF
image: {repository: $reg/protected-resource, digest: "${digest[protected-resource]}"}
ingress: {enabled: false}
env:
  PROTECTED_RESOURCE_MODE: token
  PROTECTED_RESOURCE_ADDRESS: ":8080"
  PROTECTED_RESOURCE_TOKEN_ISSUER: $connector_issuer
  PROTECTED_RESOURCE_JWKS_URL: $connector_url/.well-known/jwks.json
  PROTECTED_RESOURCE_AUDIENCE: $upstream
  PROTECTED_RESOURCE_PUBLIC_BASE_URL: http://ztd-protected-resource:8080
EOF
} > "$work/resource-values.yaml"
for app in participant resource; do
  if helm install "ztd-$app" deployment/helm/application-service -n "$data" -f "$work/$app-values.yaml" --wait --timeout 5m > "$out/$app-install.txt" 2>&1; then
    pass "the $app is running in token mode from the application-service chart"
  else
    fail "$app install: $(tail -3 "$out/$app-install.txt")"
  fi
done

step "The scenario-hook runner, behind TLS 1.3 and a bearer, its revocation steps configured"
ec_key "$work/tls.key"
openssl req -x509 -new -key "$work/tls.key" -nodes -days 1 -subj /CN=localhost \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" -out "$work/tls.crt" 2>/dev/null
kubectl -n "$data" create secret tls scenario-hooks-tls --cert="$work/tls.crt" --key="$work/tls.key" >/dev/null
bearer=$(hex 24)
kubectl -n "$data" create secret generic scenario-hooks-bearer --from-literal=token="$bearer" >/dev/null
kubectl -n "$data" create secret generic scenario-hooks-database \
  --from-literal=database-url="postgres://postgres:verify@ztd-postgres:5432/hooks?sslmode=disable" >/dev/null
kubectl -n "$data" create configmap scenario-hooks-trust --from-file=issuer-keys.json="$work/issuer-keys.json" \
  --from-file=outcome-keys.json="$work/outcome-keys.json" >/dev/null
# kind has no load balancer, so helm does not wait on the Service; the Deployment's rollout is the gate.
# shellcheck disable=SC2046
if helm install ztd-scenario-hooks deployment/helm/scenario-hooks -n "$data" -f "$work/render/ztd-scenario-hooks.values.yaml" \
  $(img scenario-hooks) --set revocation.holderSecret=ztd-token-store-credentials --set-json 'networkPolicy.egress=[{}]' \
  --set revocation.verificationURL="http://verification-service.$mgmt.svc.cluster.local:8080" \
  --set revocation.tokenStoreURL="http://ztd-token-store.$data.svc:8080" \
  --set participantURL="http://ztd-participant.$data.svc:8080" --set resourceURL="http://ztd-protected-resource.$data.svc:8080" \
  > "$out/scenario-hooks-install.txt" 2>&1 && kubectl -n "$data" rollout status deploy/scenario-hooks --timeout=180s >> "$out/scenario-hooks-install.txt" 2>&1; then
  pass "the runner is ready with its revocation configuration"
else
  fail "runner install: $(tail -3 "$out/scenario-hooks-install.txt")"
fi
kubectl -n "$data" port-forward deploy/scenario-hooks 18443:8443 > "$work/pf.log" 2>&1 &
pf_pid=$!
wait_until 30 curl -sk -o /dev/null https://127.0.0.1:18443/ || true

gen=0
# hook STEP ID GENERATION [VALUE] [BEARER]: one call; the answer in $work/answer.json, the status printed.
hook() {
  local body bear=${5-$bearer}
  body=$(jq -nc --arg id "$2" --argjson g "$3" --arg v "${4-}" \
    '{requestId: $id, scenarioId: "kind-proof", generation: $g, operator: {preferredUsername: "kind-operator", subject: "kind-operator-sub"}}
     + (if $v == "" then {} else {value: ($v | fromjson)} end)')
  local code
  code=$(curl -sS -m 290 --cacert "$work/tls.crt" -o "$work/answer.json" -w '%{http_code}' -X POST \
    ${bear:+-H "Authorization: Bearer $bear"} -H 'Content-Type: application/json' --data "$body" "https://localhost:18443/steps/$1" 2>/dev/null || echo 000)
  printf '%s %s gen=%s value=%s -> %s %s\n' "$1" "$2" "$3" "${4-}" "$code" "$(tr -d '\n' < "$work/answer.json" 2>/dev/null)" >> "$out/calls.txt"
  echo "$code"
}
value() { jq -c .value "$work/answer.json" 2>/dev/null; }
expect() { # expect LABEL WANT-STATUS WANT-VALUE STEP ID GEN [VALUE]
  local label=$1 ws=$2 wv=$3 code
  shift 3
  code=$(hook "$@")
  if [ "$code" = "$ws" ] && [ "$(value)" = "$wv" ]; then pass "$label: $code $(value)"; else fail "$label: $code $(tr -d '\n' < "$work/answer.json" 2>/dev/null | head -c 300)"; fi
}
# resource_requests: the protected resource's request records (served or refused); ERR when its log
# cannot be read or does not hold the resource's own start line, so a failed or foreign read never passes
# as "no request".
resource_requests() {
  local log
  log=$(kubectl -n "$data" logs deploy/ztd-protected-resource -c ztd-protected-resource 2>/dev/null) || { echo ERR; return; }
  printf '%s\n' "$log" | grep -F 'protected resource starting' >/dev/null || { echo ERR; return; }
  printf '%s\n' "$log" | grep -c -E 'protected resource request (completed|refused)' || true
}
unchanged() { [ "$1" != ERR ] && [ "$(resource_requests)" = "$1" ]; }

step "1 Revoke"
before=$(resource_requests)
expect "read-status before the revoke" 200 0 read-status r1 1
expect "publish-status 1" 200 1 publish-status r2 1 1
expect "read-status after the revoke" 200 1 read-status r3 1
start=$(date +%s)
expect "cache-expiry waits out the status-list cache" 200 true cache-expiry r4 1 '{"statusListSeconds":60}'
waited=$(( $(date +%s) - start ))
if [ "$waited" -ge 60 ]; then pass "the wait was real: ${waited}s"; else fail "the wait took ${waited}s, under 60"; fi
expect "retire-fixture-token" 200 true retire-fixture-token r5 1 '"participant-reader"'
expect "verify-revocation" 200 '"revoked"' verify-revocation r6 1
expect "acquire-route refused" 200 '{"cause":"CRED-REVOKED","code":"CRED-OUTCOME-NOT-VERIFIED","message":"The credential is revoked in the status list.","outcome":"refused"}' acquire-route r7 1
if unchanged "$before"; then pass "no request reached the protected resource during the revoke ($before records before and after)"; else fail "the resource saw requests during the revoke, or its log could not be read ($before -> $(resource_requests))"; fi

step "2 Reset"
expect "publish-status 0" 200 0 publish-status s1 2 0
expect "read-status after the restore" 200 0 read-status s2 2
expect "cache-expiry" 200 true cache-expiry s3 2 '{"statusListSeconds":60}'
expect "reset-resource" 200 '{"seedVersion":"v1","status":"reset"}' reset-resource s4 2
code=$(hook reset-participant s5 2)
if [ "$code" = 200 ] && [ "$(jq -r '.value.state + " " + (.value.history | length | tostring)' "$work/answer.json")" = "idle 1" ]; then pass "reset-participant: idle with one reset entry"; else fail "reset-participant: $code $(head -c 300 "$work/answer.json")"; fi
expect "observe-bootstrap" 200 '"ready"' observe-bootstrap s6 2
code=$(hook acquire-route s7 2)
if [ "$code" = 200 ] && [ "$(jq -r .value.outcome "$work/answer.json")" = activated ]; then pass "acquire-route activated after the reset"; else fail "acquire-route after reset: $code $(head -c 300 "$work/answer.json")"; fi
# The rotation: the runner asks the seed release's endpoint, and answers once its own mounted copy is the
# new credential (the kubelet's next sync, up to a minute or more).
credential_sha() { kubectl -n "$data" get secret ztd-token-store-credentials -o jsonpath='{.data.credential\.sdjwt}' | base64 -d | openssl dgst -sha256 -r | cut -c1-64; }
old=$(credential_sha)
code=$(hook rotate-credential s8 2)
new=$(credential_sha)
if [ "$code" = 200 ] && jq -e '.value | keys == ["issuedAt", "rotated"] and .rotated == true and (.issuedAt | fromdate) > (now - 600)' "$work/answer.json" >/dev/null && [ -n "$old" ] && [ "$old" != "$new" ]; then
  pass "rotate-credential: a new credential in the holder Secret, and the runner says that its own mount has it: $(value)"
else
  fail "rotate-credential: $code $(head -c 300 "$work/answer.json"), the Secret changed: $([ "$old" != "$new" ] && echo yes || echo no)"
fi
# The log is read and checked in private; only a receipt that passed is kept.
if kubectl -n "$mgmt" logs deploy/seed-credential -c rotation > "$work/rotation.log" 2>/dev/null \
    && jq -cR 'fromjson? | select(.msg == "credential rotated" and .request_id == "s8") | {time, request_id, caller, credential_digest}' "$work/rotation.log" > "$work/receipt.json" \
    && [ "$(jq -r .credential_digest "$work/receipt.json")" = "sha256:$new" ] && ! grep -qE 'eyJ|PRIVATE KEY|"d":' "$work/rotation.log"; then
  cp "$work/receipt.json" "$out/rotation.json"
  pass "the endpoint's record names the request s8 and the new credential's digest, and its log holds no credential"
else
  fail "the endpoint's log could not be read, has no receipt of s8 with the new digest, or holds key or credential text"
fi
expect "retire before the acquisition with the rotated credential" 200 true retire-fixture-token s9 2 '"participant-reader"'
code=$(hook acquire-route s10 2)
if [ "$code" = 200 ] && [ "$(jq -r .value.outcome "$work/answer.json")" = activated ]; then pass "acquire-route activated after the rotation"; else fail "acquire-route after the rotation: $code $(head -c 300 "$work/answer.json")"; fi
# The positive control of the resource's request counter the refusals rely on: an admitted caller's
# request without a token is refused by the resource (401) and recorded. A protected request through the
# Participant needs the guard's token substitution, which this composition does not install; the journey
# after the reset is shown by observe-bootstrap and acquire-route above.
before=$(resource_requests)
code=$(ccurl "$data" operator "$work/demo.http" -X POST -H 'Content-Type: application/json' \
  --data '{"resource":"sample-report","action":"read","requestId":"counter-control"}' "http://ztd-protected-resource:8080/demo")
after=$(resource_requests)
if [ "$code" = 401 ] && [ "$before" != ERR ] && [ "$after" != ERR ] && [ "$after" -gt "$before" ]; then
  pass "the resource's request counter moves: a tokenless request from an admitted caller is refused (401) and recorded ($before -> $after)"
else
  fail "counter control: $code, resource records $before -> $after"
fi

step "3 Refusals"
code=$(hook read-status x1 3 "" "") ; [ "$code" = 401 ] && pass "no bearer: 401" || fail "no bearer: $code"
code=$(hook read-status x2 3 "" "wrong-$(hex 24)") ; [ "$code" = 401 ] && pass "wrong bearer: 401" || fail "wrong bearer: $code"
for s in rotate-credential read-report; do
  code=$(hook "$s" "x-$s" 3 "" "") ; [ "$code" = 401 ] && pass "$s without the bearer: 401" || fail "$s without the bearer: $code"
done
# The rotation endpoint, past the runner: a pod without the runner's labels is stopped by the network
# policy, one with them under another account by the mesh, and neither changes the credential.
rotate_url="http://seed-credential.$mgmt.svc.cluster.local:8080/rotate"
pod_spec impostor impostor scenario-hooks | kubectl -n "$data" apply -f - >/dev/null
kubectl -n "$data" wait --for=condition=Ready pod/impostor --timeout=120s >/dev/null
old=$(credential_sha)
# No answer at all, and curl's own error says so: a 403 would be the mesh's, after the policy let it through.
code=$(kubectl -n "$data" exec intruder -c curl -- curl -sS -m 5 -o /dev/null -w '%{http_code}' -X POST "$rotate_url" 2> "$out/rotate-intruder.err") || true
if [ "$code" = 000 ] && grep -qE '^curl: \((7|28|52|56)\)' "$out/rotate-intruder.err"; then pass "POST /rotate from a pod without the runner's labels: no answer ($(head -1 "$out/rotate-intruder.err"))"; else fail "POST /rotate from a pod without the runner's labels: ${code:-curl did not run} $(head -c 200 "$out/rotate-intruder.err")"; fi
# After it, so this answer shows that the endpoint was not down.
code=$(ccurl "$data" impostor "$out/rotate-impostor.http" -X POST "$rotate_url")
if [ "$code" = 403 ] && grep -q 'RBAC: access denied' "$out/rotate-impostor.http"; then pass "POST /rotate from a pod with the runner's labels under another identity: 403 from the mesh"; else fail "POST /rotate from another identity: ${code:-no answer} $(head -c 200 "$out/rotate-impostor.http")"; fi
if [ -n "$old" ] && [ "$(credential_sha)" = "$old" ]; then pass "the refused rotations left the credential as it was"; else fail "a refused rotation changed the credential"; fi
kubectl -n "$data" delete pod impostor --wait --timeout=60s >/dev/null   # gone before the runner's pod is looked up by the same label
if openssl s_client -connect 127.0.0.1:18443 -tls1_2 -servername localhost </dev/null > "$out/tls12.txt" 2>&1; then
  fail "a TLS 1.2 handshake succeeded"
elif grep -q -i 'protocol version' "$out/tls12.txt"; then
  pass "TLS 1.2 refused with a protocol-version alert"
else
  fail "TLS 1.2 failed, but not with a protocol-version alert: $(grep -i -m1 error "$out/tls12.txt")"
fi
runner_ip=$(kubectl -n "$data" get pod -l app.kubernetes.io/name=scenario-hooks -o jsonpath='{.items[0].status.podIP}')
# The intruder is outside the runner's source ranges. Either no TCP connection is made (a timeout: here,
# with no plane lane selecting the runner, the expected case), or the connection is accepted and then
# closed before the TLS handshake completes (curl exits 35, 52 or 56 with its own error line and reports
# no TLS completion, time_appconnect 0). Either is a
# refusal; an HTTP status or a completed handshake is not. Which control refused it (NetworkPolicy or the
# runner's sidecar) is not shown by this check: the admitted range is a documentation address no pod has,
# so there is no same-path positive control.
rc=0
kubectl -n "$data" exec intruder -c curl -- curl -sSk -m 10 -o /dev/null -w '%{http_code} %{time_connect} %{time_appconnect}' -X POST \
  "https://$runner_ip:8443/steps/read-status" > "$work/intruder.txt" 2> "$work/intruder.err" || rc=$?
read -r icode iconnect iappconnect < "$work/intruder.txt" || true
if [ "${icode:-}" = 000 ] && [ "$rc" = 28 ] && awk -v t="${iconnect:-0}" 'BEGIN{exit !(t == 0)}'; then
  pass "a $data pod outside the source range: no TCP connection within 10 s (curl timeout)"
elif [ "${icode:-}" = 000 ] && { [ "$rc" = 35 ] || [ "$rc" = 52 ] || [ "$rc" = 56 ]; } && awk -v t="${iconnect:-0}" 'BEGIN{exit !(t > 0)}' \
    && awk -v t="${iappconnect:-x}" 'BEGIN{exit !(t == "0" || t == "0.000000")}' && grep -q -E "^curl: \($rc\)" "$work/intruder.err"; then
  pass "a $data pod outside the source range: TCP accepted, then closed before the TLS handshake completed (curl exit $rc, connect ${iconnect}s)"
else
  fail "intruder at the runner: rc=$rc code=${icode:-} connect=${iconnect:-} $(head -c 200 "$work/intruder.err")"
fi
for svc in ztd-participant ztd-protected-resource; do
  code=$(ccurl "$data" operator "$work/reset.http" -X POST "http://$svc:8080/reset")
  [ "$code" = 403 ] && pass "an ordinary caller's POST /reset on $svc: 403" || fail "ordinary caller POST /reset on $svc: $code"
done
code=$(ccurl "$data" operator "$work/state.http" "http://ztd-participant:8080/state")
[ "$code" = 200 ] && pass "the same caller's GET /state on the Participant: 200 (its other paths kept)" || fail "operator GET /state: $code"
code=$(ccurl "$data" operator "$work/put.http" -X PUT --data 1 "http://status-list.$mgmt.svc.cluster.local:8080/lists/participant/entries/0")
[ "$code" = 403 ] && pass "another identity's status-list PUT: 403" || fail "status-list PUT by another identity: $code"
for path in retire acquire; do
  code=$(ccurl "$data" operator "$work/$path.http" -X POST -H 'Content-Type: application/json' \
    --data "{\"route\":\"$route\",\"actor\":\"x\",\"scenarioId\":\"x\",\"requestId\":\"x\"}" "http://ztd-token-store:8080/internal/$path")
  [ "$code" = 403 ] && pass "another identity's token-store /internal/$path: 403" || fail "token-store /internal/$path by another identity: $code"
done
resets_before=$(kubectl -n "$data" logs deploy/ztd-protected-resource -c ztd-protected-resource 2>/dev/null | grep -c 'protected resource reset' || true)
first=$(hook reset-resource x3 3); cp "$work/answer.json" "$work/first.json"
again=$(hook reset-resource x3 3)
resets_after=$(kubectl -n "$data" logs deploy/ztd-protected-resource -c ztd-protected-resource 2>/dev/null | grep -c 'protected resource reset' || true)
# The ledger keeps the answer as jsonb, so the replay is the same JSON, not the same bytes.
if [ "$first" = 200 ] && [ "$again" = 200 ] && [ "$(jq -cS . "$work/first.json")" = "$(jq -cS . "$work/answer.json")" ] && [ $((resets_after - resets_before)) = 1 ]; then
  pass "a replayed request id returns the first answer; the resource was reset once"
else
  fail "replay: $first/$again, resets $resets_before -> $resets_after"
fi
code=$(hook read-status x4 1)
[ "$code" = 409 ] && [ "$(jq -r .error.code "$work/answer.json")" = HOOK-STALE-GENERATION ] && pass "an older generation: 409 HOOK-STALE-GENERATION" || fail "older generation: $code"

step "4 Fail closed without the status list, and with an invalid one"
# The route's live token is retired first, so only a new acquisition can answer.
expect "retire before the status-list checks" 200 true retire-fixture-token z0 4 '"participant-reader"'
kubectl -n "$mgmt" scale deploy/status-list --replicas=0 >/dev/null
if kubectl -n "$mgmt" wait --for=delete pod -l app.kubernetes.io/name=status-list --timeout=120s >/dev/null 2>&1; then
  pass "the status list is scaled to zero"
else
  fail "the status list's pods did not go away"
fi
sleep 65
before=$(resource_requests)
expect "status list gone: acquisition refused, status unavailable" 200 \
  '{"cause":"CRED-STATUS-UNAVAILABLE","code":"CRED-OUTCOME-NOT-VERIFIED","message":"The status list could not be read, so the credential is refused.","outcome":"refused"}' acquire-route z1 4
if unchanged "$before"; then pass "status list gone: the resource was not reached"; else fail "status list gone: resource records $before -> $(resource_requests)"; fi
kubectl -n "$mgmt" scale deploy/status-list --replicas=1 >/dev/null
kubectl -n "$mgmt" rollout status deploy/status-list --timeout=180s >/dev/null 2>&1 || fail "the status list did not come back"
# An invalid list: the issuer key rotated and the service pinned to the new version, whose kid the
# verifiers' issuer keys do not hold. Every reader refuses it; then version 1 is pinned again.
bao write -f transit/keys/demonstrator-issuer/rotate </dev/null >/dev/null
if helm upgrade ztd-status-list deployment/helm/status-list -n "$mgmt" --reuse-values --set openbao.keyVersion=2 \
  --wait --wait-for-jobs --timeout 6m > "$work/upgrade-v2.txt" 2>&1; then
  pass "the status list upgraded to sign with key version 2 (its init hook and accounts went through an upgrade)"
else
  fail "status-list upgrade to key version 2: $(tail -3 "$work/upgrade-v2.txt")"
fi
code=$(hook read-status z2 4)
if [ "$code" = 502 ] && [ "$(jq -r .error.code "$work/answer.json")" = HOOK-STEP-FAILED ] && grep -q 'does not verify' "$work/answer.json"; then
  pass "invalid list: the runner's read-back refuses it (does not verify)"
else
  fail "invalid list read-status: $code $(head -c 300 "$work/answer.json")"
fi
expect "retire before the invalid-list acquisition" 200 true retire-fixture-token z3 4 '"participant-reader"'
sleep 65
before=$(resource_requests)
expect "invalid list: acquisition refused, status unavailable" 200 \
  '{"cause":"CRED-STATUS-UNAVAILABLE","code":"CRED-OUTCOME-NOT-VERIFIED","message":"The status list could not be read, so the credential is refused.","outcome":"refused"}' acquire-route z4 4
if unchanged "$before"; then pass "invalid list: the resource was not reached"; else fail "invalid list: resource records $before -> $(resource_requests)"; fi
if helm upgrade ztd-status-list deployment/helm/status-list -n "$mgmt" --reuse-values --set openbao.keyVersion=1 \
  --wait --wait-for-jobs --timeout 6m > "$work/upgrade-v1.txt" 2>&1; then
  expect "key version 1 pinned again: the list verifies" 200 0 read-status z5 4
else
  fail "status-list upgrade back to key version 1: $(tail -3 "$work/upgrade-v1.txt")"
fi

step "5 Fail closed without the verification service, its PostgreSQL or its OpenBao"
# An acquisition that gets no signed outcome is not a refusal: the store fails it
# ACQ-OUTCOME-UNAVAILABLE ("outcome source failed", services/token-store/internal/acquire/acquire.go),
# audits it upstream.failed and answers /internal/acquire 503 "failed"
# (services/token-store/internal/server/acquire.go). The runner's acquire-route takes an activation
# or a refusal only, so the step fails 502 HOOK-STEP-FAILED naming that 503. The mesh may retry the
# store's 503, so the store may audit the attempt more than once: every such row must carry that code.
# Each outage begins with the route's live token retired, so only a new acquisition can answer, and
# is ended before the next row, by the EXIT trap too should the run stop inside it.
#
# db_now: the data plane PostgreSQL's clock, from which the connector's rows are counted; ERR when
# it cannot be read.
db_now() { pg_data "SELECT now()" connector 2>/dev/null | grep -E '^[0-9]{4}-' || echo ERR; }
# connector_issued SINCE: the access tokens the connector issued to the store's route and the
# outcomes it consumed for it since SINCE, "tokens outcomes". Both tables keep the client id
# (services/token-store/internal/schema/migrations, which the connector's database runs). ERR when
# the read fails, so a failed read never passes as "nothing issued".
connector_issued() {
  [ "$1" != ERR ] && [[ "$route_id" =~ ^[A-Za-z0-9._:-]+$ ]] || { echo ERR; return; }
  pg_data "SELECT (SELECT count(*) FROM oauth2_token WHERE client_id = '$route_id' AND requested_at >= '$1') || ' ' ||
    (SELECT count(*) FROM verified_outcome WHERE client_id = '$route_id' AND received_at >= '$1')" connector 2>/dev/null \
    | grep -E '^[0-9]+ [0-9]+$' || echo ERR
}
store_audit_mark() { pg_data "SELECT coalesce(max(event_id), 0) FROM audit_event" tokenstore 2>/dev/null | grep -E '^[0-9]+$' || echo ERR; }
# store_acquisitions MARK: the store's acquisition audit rows after MARK (an acquisition's outcome,
# not the sweep's or a successful renewal's rows) as distinct "kind reason"
# pairs, comma-separated; empty when there is none, ERR when they cannot be read.
store_acquisitions() {
  local rows
  [ "$1" != ERR ] || { echo ERR; return; }
  rows=$(pg_data "SELECT kind || ' ' || coalesce(reason_code, '-') FROM audit_event WHERE event_id > $1 AND kind IN ('upstream.acquired', 'upstream.failed', 'upstream.refused')" tokenstore 2>/dev/null) \
    || { echo ERR; return; }
  printf '%s\n' "$rows" | grep . | sort -u | paste -sd, - || true
}
signer_failures() { pg_mgmt "SELECT count(*) FROM verification_request WHERE detail = 'signer-failed'" 2>/dev/null | grep -E '^[0-9]+$' || echo ERR; }
# endpoints_of SERVICE: the pods behind a Service of $mgmt, from its EndpointSlices.
endpoints_of() {
  kubectl -n "$mgmt" get endpointslices -l "kubernetes.io/service-name=$1" -o jsonpath='{range .items[*].endpoints[*]}{.targetRef.name}{" "}{end}'
}
# shellcheck disable=SC2329 # invoked through wait_until
no_endpoints() { local e; e=$(endpoints_of "$1") && [ -z "${e// /}" ]; }
has_endpoints() { local e; e=$(endpoints_of "$1") && [ -n "${e// /}" ]; }
# shellcheck disable=SC2329 # invoked through wait_until
# ready_endpoints SERVICE: a pod behind SERVICE is ready in its EndpointSlices (a slice also lists
# the pods that are not).
ready_endpoints() {
  local e
  e=$(kubectl -n "$mgmt" get endpointslices -l "kubernetes.io/service-name=$1" \
    -o jsonpath='{range .items[*].endpoints[?(@.conditions.ready==true)]}{.targetRef.name}{" "}{end}') && [ -n "${e// /}" ]
}
# closed LABEL ID MARK SINCE BEFORE: the acquisition attempted during an outage fails closed.
closed() {
  local label=$1 code got issued
  code=$(hook acquire-route "$2" 5)
  if [ "$code" = 502 ] && [ "$(jq -r .error.code "$work/answer.json")" = HOOK-STEP-FAILED ] && grep -q 'answered 503' "$work/answer.json"; then
    pass "$label: the acquisition is not activated: the runner's step fails 502 HOOK-STEP-FAILED on the store's 503"
  else
    fail "$label: acquire-route $code $(tr -d '\n' < "$work/answer.json" 2>/dev/null | head -c 300)"
  fi
  got=$(store_acquisitions "$3")
  if [ "$got" = "upstream.failed ACQ-OUTCOME-UNAVAILABLE" ]; then
    pass "$label: the store audited the attempt upstream.failed ACQ-OUTCOME-UNAVAILABLE and nothing else"
  else
    fail "$label: the store's acquisition audit rows are '$got', want upstream.failed ACQ-OUTCOME-UNAVAILABLE only"
  fi
  issued=$(connector_issued "$4")
  if [ "$issued" = "0 0" ]; then
    pass "$label: the connector issued no token to the route and consumed no outcome for it"
  else
    fail "$label: the connector's tokens and outcomes for the route since the outage began: $issued, want 0 0"
  fi
  if unchanged "$5"; then pass "$label: the resource was not reached ($5 records before and after)"; else fail "$label: resource records $5 -> $(resource_requests)"; fi
}
# recovered LABEL ID SINCE: restored, one acquisition activates, and the connector's rows for the
# route move by exactly that token and its outcome: the count the outage left at 0 0 is live.
recovered() {
  local issued
  expect "$1: acquire-route activated again" 200 '{"outcome":"activated"}' acquire-route "$2" 5
  issued=$(connector_issued "$3")
  if [ "$issued" = "1 1" ]; then
    pass "$1: the connector issued that one token and consumed its outcome (0 0 -> 1 1)"
  else
    fail "$1: the connector's tokens and outcomes for the route after the restore: $issued, want 1 1"
  fi
}

# The verification service scaled to zero.
verifier_back() {
  kubectl -n "$mgmt" scale deploy/verification-service --replicas=1 >/dev/null &&
    kubectl -n "$mgmt" rollout status deploy/verification-service --timeout=180s >/dev/null 2>&1
}
expect "retire before the verification-service checks" 200 true retire-fixture-token v0 5 '"participant-reader"'
mark=$(store_audit_mark); since=$(db_now); before=$(resource_requests)
undo=verifier_back
kubectl -n "$mgmt" scale deploy/verification-service --replicas=0 >/dev/null
if kubectl -n "$mgmt" wait --for=delete pod -l app.kubernetes.io/name=verification-service --timeout=120s >/dev/null 2>&1; then
  pass "the verification service is scaled to zero"
else
  fail "the verification service's pods did not go away"
fi
closed "verification service gone" v1 "$mark" "$since" "$before"
if verifier_back; then pass "the verification service is back and ready"; else fail "the verification service did not come back ready"; fi
undo=""
# The store's sidecar learns the new pod from the mesh a moment after it is Ready.
wait_until 60 ready_endpoints verification-service || true
sleep 5
recovered "verification service back" v2 "$since"

# Its PostgreSQL scaled to zero. The service then leaves Ready, so the mesh holds no endpoint for it
# and the store's call fails as in the row above; the service's own 503 without its database is
# shown by scripts/verify-verification-service.
verifier_postgres_back() {
  kubectl -n "$mgmt" scale deploy/verification-postgres --replicas=1 >/dev/null &&
    kubectl -n "$mgmt" rollout status deploy/verification-postgres --timeout=180s >/dev/null 2>&1 &&
    kubectl -n "$mgmt" wait --for=condition=Ready pod -l app.kubernetes.io/name=verification-service --timeout=180s >/dev/null 2>&1
}
# verifier_pods: each verification-service pod with its server container's restart count.
verifier_pods() {
  kubectl -n "$mgmt" get pod -l app.kubernetes.io/name=verification-service \
    -o jsonpath='{range .items[*]}{.metadata.name}={.status.containerStatuses[?(@.name=="server")].restartCount} {end}'
}
expect "retire before the verifier's PostgreSQL checks" 200 true retire-fixture-token v3 5 '"participant-reader"'
mark=$(store_audit_mark); since=$(db_now); before=$(resource_requests); pods_before=$(verifier_pods) || true
undo=verifier_postgres_back
kubectl -n "$mgmt" scale deploy/verification-postgres --replicas=0 >/dev/null
if kubectl -n "$mgmt" wait --for=delete pod -l app.kubernetes.io/name=verification-postgres --timeout=120s >/dev/null 2>&1 &&
  kubectl -n "$mgmt" wait --for=condition=Ready=false pod -l app.kubernetes.io/name=verification-service --timeout=120s >/dev/null 2>&1; then
  pass "the verifier's PostgreSQL is scaled to zero and the verification service has left Ready"
else
  fail "the verifier's PostgreSQL did not go away, or the verification service stayed Ready without it"
fi
closed "verifier's PostgreSQL gone" v4 "$mark" "$since" "$before"
if verifier_postgres_back && [ -n "$pods_before" ] && [ "$(verifier_pods)" = "$pods_before" ]; then
  pass "the verifier's PostgreSQL is back on its volume and the same verification-service pod is ready again, not restarted ($pods_before)"
else
  fail "the verifier's PostgreSQL or the verification service did not come back ready, or the pod changed ($pods_before -> $(verifier_pods 2>&1))"
fi
undo=""
wait_until 60 ready_endpoints verification-service || true
sleep 5   # the mesh's push of the endpoint back, as above
recovered "verifier's PostgreSQL back" v5 "$since"

# Its OpenBao cut off: the verifier's own Service selects no pod, then its own selector again. A
# partition, not a stop, as scripts/verify-token-store-failures does it: the dev-mode server keeps
# the outcome key. The service opens the request and judges the presentation; signing the outcome
# fails, which the service answers 500 and records signer-failed (services/verification-service/server.go).
vs_bao_selector=$(kubectl -n "$mgmt" get service verification-openbao -o json | jq -cS .spec.selector)
[ "$(jq -r type <<<"$vs_bao_selector")" = object ] || { fail "the verifier's OpenBao Service has no selector to restore"; exit 1; }
verifier_openbao_back() {
  kubectl -n "$mgmt" patch service verification-openbao --type=json \
    -p "[{\"op\":\"replace\",\"path\":\"/spec/selector\",\"value\":$vs_bao_selector}]" >/dev/null
}
expect "retire before the verifier's OpenBao checks" 200 true retire-fixture-token v6 5 '"participant-reader"'
mark=$(store_audit_mark); since=$(db_now); before=$(resource_requests); unsigned=$(signer_failures)
undo=verifier_openbao_back
kubectl -n "$mgmt" patch service verification-openbao --type=json \
  -p '[{"op":"replace","path":"/spec/selector","value":{"app.kubernetes.io/name":"nobody"}}]' >/dev/null
if wait_until 60 no_endpoints verification-openbao && has_endpoints ztd-openbao; then
  pass "the verifier's OpenBao Service selects no pod; ztd-openbao, the other workloads' Service, still has its endpoint"
else
  fail "the verifier's OpenBao Service still has endpoints: $(endpoints_of verification-openbao 2>&1)"
fi
sleep 5   # the mesh's push of the empty endpoint set to the verifier's sidecar
closed "verifier's OpenBao cut off" v7 "$mark" "$since" "$before"
after=$(signer_failures)
if [ "$unsigned" != ERR ] && [ "$after" != ERR ] && [ "$after" -gt "$unsigned" ]; then
  pass "verifier's OpenBao cut off: the verification service recorded the presentation it could not sign, signer-failed ($unsigned -> $after)"
else
  fail "verifier's OpenBao cut off: signer-failed records $unsigned -> $after"
fi
sleep 10   # two more of the readiness probe's 5 s periods with OpenBao cut off
if ready=$(kubectl -n "$mgmt" get pod -l app.kubernetes.io/name=verification-service \
  -o jsonpath='{.items[*].status.conditions[?(@.type=="Ready")].status}' 2>/dev/null) && [ -n "$ready" ]; then
  # Recorded, not judged: /readyz asks the trust set and PostgreSQL only
  # (services/verification-service/main.go), and docs/verification-service.md says the pod stays Ready.
  note "found behaviour, recorded: with its OpenBao cut off the verification service's Ready condition is $ready (its readiness does not ask OpenBao)"
else
  fail "verifier's OpenBao cut off: the verification service's Ready condition could not be read"
fi
verifier_openbao_back
undo=""
if [ "$(kubectl -n "$mgmt" get service verification-openbao -o json | jq -cS .spec.selector)" = "$vs_bao_selector" ] &&
  wait_until 60 has_endpoints verification-openbao; then
  pass "the verifier's OpenBao Service has exactly its own selector again ($vs_bao_selector) and an endpoint"
else
  fail "the verifier's OpenBao Service was not restored: selector $(kubectl -n "$mgmt" get service verification-openbao -o jsonpath='{.spec.selector}' 2>&1)"
fi
sleep 5   # the mesh's push of the endpoint back
recovered "verifier's OpenBao back" v8 "$since"

step "Records"
pg_data "SELECT request_id, step, generation, operator, state, status FROM hook_request ORDER BY created_at" hooks > "$out/hook_request.txt" 2>&1 || true
pg_data "SELECT event_id, at, kind, reason_code FROM audit_event WHERE kind LIKE 'upstream.%' ORDER BY event_id" tokenstore > "$out/store_acquisitions.txt" 2>&1 || true
pg_mgmt "SELECT request_id, created_at, consumed_at IS NOT NULL, status, reason_code, detail FROM verification_request ORDER BY created_at" > "$out/verification_request.txt" 2>&1 || true
for i in "${images[@]}"; do printf '%s %s\n' "$i" "${digest[$i]}"; done > "$out/images.txt"
jq -Rn --arg commit "$(git rev-parse HEAD)" --argjson dirty "$dirty" \
  --arg kind "$KIND_NODE_IMAGE" --arg istio "$istio_version" --arg pg "$POSTGRES_IMAGE" --arg bao "$OPENBAO_IMAGE" \
  '{commit: $commit, dirty_paths: $dirty, kind_node: $kind, istio: $istio, postgres: $pg, openbao: $bao,
    images: ([inputs | split(" ") | {(.[0]): .[1]}] | add)}' < "$out/images.txt" > "$out/environment.json"

echo
if [ "$failures" -eq 0 ]; then echo "verdict: all checks passed" | tee -a "$out/verdict.txt"; else echo "verdict: $failures check(s) failed" | tee -a "$out/verdict.txt"; fi
exit "$failures"
