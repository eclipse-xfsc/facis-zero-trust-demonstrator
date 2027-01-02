#!/usr/bin/env bash
# The tampered-measurement scenario (docs/scenarios.md, "Tamper") through the hook the ORCE image
# ships, on the two kind zones a `KEEP=1 scripts/verify-atls-gateway/verify.sh --kind --out DIR`
# leaves behind. train-tamper.sh, beside this script, writes the trust list itself; here every change
# of the list during the scenario is made by POST /scenario/tamper and its restore, called over HTTP
# as the UI backend would, and the script only watches what the zones do.
#
#   resolver   the TSPA and TCR stand-ins as one pod, ztd-mgmt/tcr in zone A, as train-tamper.sh sets
#              them up, with the TSPA's port now a mesh port of that pod: only the ORCE pod's identity
#              is authorised on it (an AuthorizationPolicy of this proof; the zone's admission pack
#              refuses a pod that takes a port out of the sidecar's capture, so none is)
#   baseline   zone B's gateway measurement record, published by scripts/train-publish/publish.sh
#   train on   zone A's ztd-atls-gateway upgraded with train {tcr, ttlSeconds: TTL}
#   realm      a signing key made for the run stands for the viewer realm: its public half is the JWKS
#              the hook verifies against, and the script signs one operator and one observer token
#   writer     the trust-list writer's Lease and checkpoint in ztd-train-writer, as its chart creates
#              them, and the real scripts/train-writer/writer.py run from here, one pass at a time
#   ORCE       ORCE_IMAGE (the first-party image built from this tree) as the pod ztd-mgmt/orce in
#              zone A: a management-plane workload with its own mesh identity, under an account that
#              may exec into the caller, read the gateway's log (the hook's probe) and get and update
#              the one Lease
#   checks     bad input 400; no token 401; an observer 403; no value, two values and a value that is
#              not the record's 409, each with the list, the write count and the lock unchanged; an
#              operator's tamper accepted, the Lease taken from the live writer, the list read back; a
#              second tamper 409; the writer passing with not-leader; the next A -> B call refused
#              CHAN-MEASUREMENT-MISMATCH with nothing reaching zone B's echo; the restore; the Lease
#              released and taken by the writer again; the next A -> B call answered
#
#   ORCE_IMAGE=<image> scripts/verify-atls-gateway/train-tamper-hook.sh --out DIR
#       DIR is the kept run's directory; the records go to DIR/train-tamper-hook/. TTL (default 10) is
#       the gateway's cache window in seconds, and the hook waits TTL + 2. QUIET (default 90) is the
#       hook's wait after taking the Lease from a live writer: the writer's own figure, not shortened.
#
# Only for the kept kind clusters, and only for a kept run train-tamper.sh has not used. The guard is
# train-tamper.sh's: before anything is written or changed the script refuses (125) unless DIR is a
# verify-atls-gateway run's and, for each zone, kubeconfig-<zone> has the context kind-ztd-atls-<zone>
# and every node the API server lists is that kind cluster's.
#
# Needs kubectl, helm 4, jq, go, curl, openssl, htpasswd, docker, python3 with PyYAML, sha256sum.
# Leaves the ORCE pod, the stand-ins and zone A's train block in place; the clusters are the caller's
# to remove. Exit status: the number of failed checks; 125 refused or the set-up failed.
# Each check passes the status of the condition just before it (SC2319).
# shellcheck disable=SC2319
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env

die() { echo "train-tamper-hook: $*" >&2; exit 125; }
dir=""
while [ $# -gt 0 ]; do
  case "$1" in
    --out) dir=${2:-}; shift 2 ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ -n "$dir" ] && [ -f "$dir/kubeconfig-a" ] && [ -f "$dir/kubeconfig-b" ] && [ -f "$dir/zone-a.yaml" ] && [ -f "$dir/environment.json" ] \
  || die "--out must be a kept verify-atls-gateway run directory (kubeconfig-a, kubeconfig-b, zone-a.yaml, environment.json)"
dir=$(cd "$dir" && pwd)
out=$dir/train-tamper-hook
[ ! -e "$out" ] || die "$out exists"
[ -n "${ORCE_IMAGE:-}" ] || die "set ORCE_IMAGE to the first-party ORCE image, built from deployment/docker/orce/Dockerfile"
for tool in kubectl helm jq go curl openssl htpasswd docker python3 sha256sum; do command -v "$tool" >/dev/null || die "$tool is required"; done
k() { local z=$1; shift; kubectl --kubeconfig "$dir/kubeconfig-$z" "$@"; }

# --- 0. refuse to touch what is not a kept run ------------------------------------------------------------
# Nothing is written and nothing is changed before this holds, and what cannot be read is refused.
[ "$(jq -r '.proof // empty' "$dir/environment.json" 2>/dev/null)" = verify-atls-gateway ] \
  || die "refused: $dir/environment.json is not a verify-atls-gateway run's"
for z in a b; do
  cluster=ztd-atls-$z
  context=$(k "$z" config current-context 2>/dev/null) || context=""
  [ "$context" = "kind-$cluster" ] || die "refused: kubeconfig-$z has the context '${context:-none}', not kind-$cluster"
  nodes=$(k "$z" get nodes -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.spec.providerID}{"\n"}{end}' 2>/dev/null) \
    && [ -n "$nodes" ] || die "refused: zone $z's nodes could not be read through kubeconfig-$z"
  while read -r node id; do
    [[ "$id" =~ ^kind://[a-z]+/$cluster/ ]] \
      || die "refused: kubeconfig-$z reaches the node $node (provider ID '${id:-none}'), not one of kind cluster $cluster"
  done <<<"$nodes"
  # The kept run's own resolver is applied by kubectl; one that Helm manages is a zone's (deployment/helm/tcr).
  owner=$(k "$z" -n ztd-mgmt get deployment ztd-tcr --ignore-not-found \
    -o jsonpath='{.metadata.labels.app\.kubernetes\.io/managed-by}{.metadata.annotations.meta\.helm\.sh/release-name}' 2>/dev/null) \
    || die "refused: zone $z's resolver could not be read"
  [ -z "$owner" ] || die "refused: zone $z's ztd-mgmt/ztd-tcr is managed by Helm ($owner)"
  releases=$(k "$z" get secrets --all-namespaces -l owner=helm,name=ztd-tcr -o name 2>/dev/null) \
    || die "refused: zone $z has Helm releases that could not be read"
  [ -z "$releases" ] || die "refused: zone $z has a Helm release named ztd-tcr"
done
[ ! -e "$dir/train-tamper" ] || die "refused: train-tamper.sh already ran on this kept run; this script needs one it has not changed"
k a -n ztd-mgmt get deployment orce >/dev/null 2>&1 && die "refused: zone A already has a deployment ztd-mgmt/orce"
docker image inspect "$ORCE_IMAGE" >/dev/null 2>&1 || die "ORCE_IMAGE $ORCE_IMAGE is not a local image"

ttl=${TTL:-10}
hook_ttl=$((ttl + 2))
quiet=${QUIET:-90}
host_reg=${ATLS_HOST_REGISTRY:-127.0.0.1:5007}
mkdir -p "$out"
work=$(mktemp -d)
pids=()
# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() { for p in "${pids[@]:-}"; do [ -z "$p" ] || kill "$p" 2>/dev/null || true; done; rm -rf "$work"; }
trap cleanup EXIT

step() { echo; echo "== $*"; }
failures=0
check() { # STATUS NAME DETAIL
  if [ "$1" -eq 0 ]; then echo "PASS  $2" | tee -a "$out/verdict.txt"
  else echo "FAIL  $2: $3" | tee -a "$out/verdict.txt"; failures=$((failures + 1)); fi
}
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
nonce() { openssl rand -hex 6; }
started=$(now)
fw=train-tamper.kind.local
tcr=http://tcr.ztd-mgmt.svc.cluster.local:8087
tspa_in_cluster=http://tspa.ztd-mgmt.svc.cluster.local:16003
trust_domain=$(k a -n istio-system get configmap istio -o jsonpath='{.data.mesh}' | sed -n 's/^trustDomain: *//p')
[ -n "$trust_domain" ] || die "zone A: the mesh's trust domain could not be read"
lease=train-writer-$fw

# --- 1. the records -----------------------------------------------------------------------------------
step "Zone B's gateway measurement record, from deployment/attestation/zone-b.json, and the values of the run"
scripts/attestation-provision/sign.sh --build-tools "$work/bin" >/dev/null
gateway_ref="kind-registry-atls:5000/atls-gateway@$(jq -r '.images["atls-gateway"]' "$dir/environment.json")"
commit=$(git rev-parse HEAD)
"$work/bin/attestation-provision" record --zone deployment/attestation/zone-b.json --component atls-gateway \
  --image "$gateway_ref" --identity spiffe://zone-b/gateway --commit "$commit" >"$out/record-b-baseline.json" \
  || die "attestation-provision record failed"
# Zone A's own, which the upgrade of its gateway below publishes: an attested endpoint is not deployed without.
"$work/bin/attestation-provision" record --zone deployment/attestation/zone-a.json --component atls-gateway \
  --image "$gateway_ref" --identity spiffe://zone-a/gateway --commit "$commit" >"$work/record-a.json" \
  || die "attestation-provision record failed"
baseline_b=$(jq -r .measurement.value "$out/record-b-baseline.json")
tampered=$(printf 'facis-ztd train-tamper-hook %s' "$(openssl rand -hex 8)" | sha256sum | cut -c1-64)
other=$(printf 'facis-ztd train-tamper-hook other %s' "$(openssl rand -hex 8)" | sha256sum | cut -c1-64)
jq --arg v "$other" '.measurement.value = $v' "$out/record-b-baseline.json" >"$work/record-b-other.json"
echo "zone b baseline ${baseline_b:0:16}…, tampered ${tampered:0:16}…"

# --- 2. the resolver in zone A, its TSPA open to the ORCE pod alone --------------------------------------
step "The TSPA and TCR stand-ins in zone A (ztd-mgmt/tcr), the TSPA's port authorised for ORCE's identity only"
if k a -n ztd-mgmt get deployment ztd-tcr >/dev/null 2>&1; then
  k a -n ztd-mgmt delete deployment ztd-tcr --cascade=foreground --wait --timeout=120s >/dev/null \
    || die "zone A: the kept run's resolver was not removed"
fi
secret=$(openssl rand -hex 16)
k a -n ztd-mgmt create secret generic train-standins --from-literal=secret="$secret" >/dev/null
k a -n ztd-mgmt create configmap train-standins --from-file=scripts/train-publish/fake_tspa.py \
  --from-file=scripts/train-publish/tsp-schema.json --from-file=scripts/train-resolve/fake_tcr.py >/dev/null
k a -n ztd-mgmt apply -f - >/dev/null <<EOF
apiVersion: v1
kind: ServiceAccount
metadata: {name: tcr}
automountServiceAccountToken: false
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: tcr}
spec:
  selector: {matchLabels: {app.kubernetes.io/name: tcr}}
  template:
    metadata:
      labels: {app.kubernetes.io/name: tcr, spiffe.io/spire-managed-identity: "true"}
      annotations: {sidecar.istio.io/nativeSidecar: "true"}
    spec:
      serviceAccountName: tcr
      automountServiceAccountToken: false
      securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: tspa
          image: $PYTHON_IMAGE
          command: [python3, /app/fake_tspa.py, --bind, 0.0.0.0, --port, "16003", --log, /logs/tspa.jsonl]
          env:
            - {name: PYTHONDONTWRITEBYTECODE, value: "1"}
            - {name: FAKE_TSPA_SECRET, valueFrom: {secretKeyRef: {name: train-standins, key: secret}}}
          ports: [{name: tspa, containerPort: 16003}]
          volumeMounts: [{name: app, mountPath: /app, readOnly: true}, {name: logs, mountPath: /logs}]
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
        - name: tcr
          image: $PYTHON_IMAGE
          command: [python3, /app/fake_tcr.py, --bind, 0.0.0.0, --port, "8087", --tspa, "http://127.0.0.1:16003/tspa-service",
                    --pointer, "zone-b=$fw", --pointer, "zone-a=$fw", --log, /logs/tcr.jsonl]
          env: [{name: PYTHONDONTWRITEBYTECODE, value: "1"}]
          ports: [{name: http, containerPort: 8087}]
          readinessProbe: {httpGet: {path: /actuator/health, port: 8087}}
          volumeMounts: [{name: app, mountPath: /app, readOnly: true}, {name: logs, mountPath: /logs}]
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumes:
        - {name: app, configMap: {name: train-standins}}
        - {name: logs, emptyDir: {}}
---
apiVersion: v1
kind: Service
metadata: {name: tcr}
spec: {selector: {app.kubernetes.io/name: tcr}, ports: [{name: http, port: 8087, targetPort: 8087}]}
---
apiVersion: v1
kind: Service
metadata: {name: tspa}
spec: {selector: {app.kubernetes.io/name: tcr}, ports: [{name: http-tspa, port: 16003, targetPort: 16003}]}
---
# The lane of this proof: ORCE's identity, and no other, on the stand-in TSPA's port. The network
# side is the plane's own allow-intra-plane policy; the mesh denies what no policy allows.
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: {name: train-tamper-hook-orce-to-tspa}
spec:
  selector: {matchLabels: {app.kubernetes.io/name: tcr}}
  action: ALLOW
  rules:
    - from: [{source: {principals: ["$trust_domain/ns/ztd-mgmt/sa/orce"]}}]
      to: [{operation: {ports: ["16003"]}}]
EOF
k a -n ztd-mgmt rollout status deploy/tcr --timeout=300s >/dev/null || die "zone A: the stand-in pod is not ready"

port=$(free_port)
k a -n ztd-mgmt port-forward deploy/tcr "$port:16003" >"$work/port-forward.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 30); do curl -sf -m 2 -o /dev/null "http://127.0.0.1:$port/tspa-service/actuator/health" && break; sleep 1; done
export TSPA_URL="http://127.0.0.1:$port/tspa-service" TSPA_FRAMEWORK=$fw
export OIDC_TOKEN_URL="http://127.0.0.1:$port/realms/test/protocol/openid-connect/token" OIDC_CLIENT_ID=publisher OIDC_CLIENT_SECRET=$secret
# The list's creation, as the operator's step before any publication (the stand-in's fixed test token).
code=$(curl -sS -o /dev/null -w '%{http_code}' -X PUT -H 'Authorization: Bearer enrolltf-token' -H 'Content-Type: application/json' \
  --data-binary '{"TrustServiceStatusList":{"FrameworkInformation":{"FrameworkName":{"Name":"'"$fw"'"}}}}' "$TSPA_URL/tspa/v1/init/json/$fw/trust-list")
[ "$code" = 200 ] || [ "$code" = 201 ] || die "the trust list was not created ($code)"
# publish ACTION RECORD: the pipeline's publisher, from outside ORCE; rc set.
rc=0
publish() {
  rc=0
  scripts/train-publish/publish.sh "$1" --record "$2" --out "$work/publish" >>"$out/publish-outside-the-hook.txt" 2>&1 || rc=$?
}
# published: the TEEM-sha256 values the public list holds for zone B's gateway.
published() {
  curl -sS -m 10 "$TSPA_URL/tspa/v1/$fw/trust-list" | jq -c '[.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider[]?
    | select(any(.TSPServices.TSPService[]?; .ServiceTypeIdentifier == "spiffe://zone-b/gateway"))
    | .TSPInformation.TSPCertificationList.TSPCertification[]? | select(.Type == "TEEM-sha256") | .Value] | sort'
}
# tspa_log: the stand-in's request log; writes: how many of its requests changed the list's entries.
tspa_log() { k a -n ztd-mgmt exec deploy/tcr -c tspa -- cat /logs/tspa.jsonl 2>/dev/null || true; }
writes() { tspa_log | jq -r 'select((.method == "PUT" or .method == "PATCH" or .method == "DELETE") and (.path | test("/trust-list/tsp"))) | .method' | wc -l | tr -d ' '; }

step "The baseline: zone B's gateway measurement published"
publish publish "$out/record-b-baseline.json"
[ "$rc" = 0 ] || die "the baseline was not published (publish.sh exit $rc)"
[ "$(published)" = "[\"$baseline_b\"]" ] || die "zone B's published set is not the baseline: $(published)"

# --- 3. zone A's TRAIN check on -------------------------------------------------------------------------
step "Zone A's attested gateway with the TRAIN check on (tcr $tcr, ttlSeconds $ttl)"
python3 - "$dir/zone-a.yaml" "$out/zone-a.yaml" "$tcr" "$ttl" <<'PY'
import sys, yaml
zone = yaml.safe_load(open(sys.argv[1]))
zone["atlsGateway"]["values"]["train"] = {"enabled": True, "tcr": sys.argv[3], "ttlSeconds": int(sys.argv[4])}
yaml.safe_dump(zone, open(sys.argv[2], "w"), sort_keys=False)
PY
# verify.sh's startup tamper patched this ConfigMap with kubectl, which then owns its data: Helm's
# server-side apply would conflict on it. Removed, the release recreates it.
k a -n ztd-data delete configmap ztd-atls-gateway-attestation --ignore-not-found >/dev/null
# A kept run from before the used publications had a namespace of their own (scripts/lifecycle.sh).
k a get namespace ztd-publications >/dev/null 2>&1 || k a create namespace ztd-publications >/dev/null
LIFECYCLE_PUBLISH_RECORD="$work/record-a.json" \
ZONE_VALUES="$out/zone-a.yaml" KUBE_CONTEXT=kind-ztd-atls-a KUBECONFIG="$dir/kubeconfig-a" \
  scripts/install-zone/install.sh install ztd-atls-gateway >"$out/install-a.txt" 2>&1 || { tail -5 "$out/install-a.txt" >&2; die "zone A: the upgrade failed"; }
for role in ingress egress; do
  k a -n ztd-data rollout status "deploy/ztd-atls-gateway-$role" --timeout=300s >/dev/null || die "zone A: the $role did not roll out"
done
cfg=$(k a -n ztd-data get configmap ztd-atls-gateway-egress -o jsonpath='{.data.gateway\.json}')
[ "$(jq -cS .train <<<"$cfg")" = "{\"resolveTimeoutSeconds\":5,\"tcr\":\"$tcr\",\"ttlSeconds\":$ttl}" ] || die "zone A's egress has no train block: $(jq -c .train <<<"$cfg")"

# --- 4. the viewer realm's stand-in ---------------------------------------------------------------------
step "A signing key for the run in place of the viewer realm; one operator and one observer token"
issuer=https://idp.kind.local/realms/facis-ztd
kid=train-tamper-hook-$(nonce)
openssl genrsa -out "$work/viewer.key" 2048 2>/dev/null
python3 - "$(openssl rsa -in "$work/viewer.key" -noout -modulus 2>/dev/null | cut -d= -f2)" "$kid" >"$work/jwks.json" <<'PY'
import base64, json, sys
n = base64.urlsafe_b64encode(bytes.fromhex(sys.argv[1])).rstrip(b"=").decode()
print(json.dumps({"keys": [{"kty": "RSA", "kid": sys.argv[2], "alg": "RS256", "use": "sig", "n": n, "e": "AQAB"}]}))
PY
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
viewer_token() { # USERNAME ROLE: an access token as the realm would issue it, valid for an hour
  local h p
  h=$(jq -cn --arg kid "$kid" '{alg: "RS256", typ: "JWT", kid: $kid}' | b64url)
  p=$(jq -cn --arg iss "$issuer" --arg u "$1" --arg r "$2" --argjson t "$(date +%s)" \
    '{iss: $iss, aud: "ztd-ui", azp: "ztd-ui", sub: ("sub-" + $u), preferred_username: $u, iat: $t, exp: ($t + 3600), realm_access: {roles: [$r]}}' | b64url)
  printf '%s.%s.%s' "$h" "$p" "$(printf '%s.%s' "$h" "$p" | openssl dgst -sha256 -sign "$work/viewer.key" -binary | b64url)"
}
operator=$(viewer_token demo-operator ztd-operator)
observer=$(viewer_token demo-observer ztd-observer)

# --- 5. the trust-list writer's Lease and the writer itself ---------------------------------------------
step "The writer's Lease and checkpoint in ztd-train-writer, as its chart creates them; writer.py from here"
k a -n ztd-train-writer apply -f - >/dev/null <<EOF
apiVersion: coordination.k8s.io/v1
kind: Lease
metadata: {name: $lease}
spec: {}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: $lease}
EOF
api_port=$(free_port)
k a proxy --port "$api_port" >"$work/proxy.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 30); do curl -sf -m 2 -o /dev/null "http://127.0.0.1:$api_port/version" && break; sleep 1; done
# writer NAME: one pass of the real writer against this cluster's Lease. Nothing stands for GitHub in
# this proof, so a pass that holds the Lease ends at its first read of the repository; a pass that
# does not hold it ends before, with not-leader. Its log is the record.
writer() {
  KUBERNETES_API="http://127.0.0.1:$api_port" TRAIN_WRITER_NAMESPACE=ztd-train-writer TRAIN_FRAMEWORK=$fw \
    TRAIN_WRITER_HOLDER=train-writer-kind TRAIN_WRITER_STATE_DIR="$work/writer-state" \
    UPSTREAM_REPO=example/upstream MIRROR_REPO=example/mirror GITHUB_API=http://127.0.0.1:9 TRAIN_WRITER_RETRY_ATTEMPTS=1 \
    python3 scripts/train-writer/writer.py once >"$out/writer-$1.jsonl" 2>"$work/writer-$1.err"
}
lease_holder() { k a -n ztd-train-writer get lease "$lease" -o jsonpath='{.spec.holderIdentity}'; }

# --- 6. ORCE, from the image, in zone A -----------------------------------------------------------------
step "ORCE from $ORCE_IMAGE as ztd-mgmt/orce in zone A"
docker tag "$ORCE_IMAGE" "$host_reg/orce:tamper-hook" || die "the ORCE image could not be tagged for the kept run's registry"
docker push -q "$host_reg/orce:tamper-hook" >/dev/null || die "the ORCE image was not pushed to the kept run's registry"
# The digest the registry holds for the pushed image.
orce_digest=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$host_reg/orce:tamper-hook" | sed -n "s|^$host_reg/orce@||p" | head -1)
[[ "$orce_digest" =~ ^sha256:[0-9a-f]{64}$ ]] || die "the pushed ORCE image has no digest"
pass=$(openssl rand -hex 16); read_token=$(openssl rand -hex 16)
hash=$(htpasswd -bnBC 8 "" "$pass" | tr -d ':\n')   # the image takes bcrypt hashes, never the passwords
k a -n ztd-mgmt create secret generic orce --from-literal=hash="$hash" --from-literal=read-token="$read_token" --from-literal=publisher-secret="$secret" >/dev/null
jq -n '{"gateway-b": {record: "/etc/ztd/scenario/record-gateway-b.json"}}' >"$work/gateways.json"
k a -n ztd-mgmt create configmap scenario-tamper --from-file=gateways.json="$work/gateways.json" \
  --from-file=record-gateway-b.json="$out/record-b-baseline.json" --from-file=jwks.json="$work/jwks.json" >/dev/null
k a apply -f - >/dev/null <<EOF
apiVersion: v1
kind: ServiceAccount
metadata: {name: orce, namespace: ztd-mgmt}
---
# The probe: one request from the caller, and the verifying gateway's record of it.
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: scenario-tamper-probe, namespace: ztd-data}
rules:
  - {apiGroups: [apps], resources: [deployments], resourceNames: [ztd-caller], verbs: [get]}
  - {apiGroups: [""], resources: [pods], verbs: [get, list]}
  - {apiGroups: [""], resources: [pods/exec], verbs: [create]}
  - {apiGroups: [""], resources: [pods/log], verbs: [get]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: scenario-tamper-probe, namespace: ztd-data}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: scenario-tamper-probe}
subjects: [{kind: ServiceAccount, name: orce, namespace: ztd-mgmt}]
---
# The writer's Lease, and nothing else of the writer's: not its checkpoint.
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: scenario-tamper-lease, namespace: ztd-train-writer}
rules:
  - {apiGroups: [coordination.k8s.io], resources: [leases], resourceNames: [$lease], verbs: [get, update]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: scenario-tamper-lease, namespace: ztd-train-writer}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: scenario-tamper-lease}
subjects: [{kind: ServiceAccount, name: orce, namespace: ztd-mgmt}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: orce, namespace: ztd-mgmt}
spec:
  strategy: {type: Recreate}
  selector: {matchLabels: {app.kubernetes.io/name: orce}}
  template:
    metadata:
      labels: {app.kubernetes.io/name: orce, spiffe.io/spire-managed-identity: "true"}
      annotations: {sidecar.istio.io/nativeSidecar: "true"}
    spec:
      serviceAccountName: orce
      securityContext: {runAsNonRoot: true, runAsUser: 1000, runAsGroup: 1000, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: orce
          image: kind-registry-atls:5000/orce@$orce_digest
          ports: [{name: http, containerPort: 1880}]
          env:
            - {name: ORCE_ADMIN_USER, value: admin}
            - {name: ORCE_HTTP_USER, value: ui-backend}
            - {name: ORCE_ADMIN_PASSWORD_HASH, valueFrom: {secretKeyRef: {name: orce, key: hash}}}
            - {name: ORCE_HTTP_PASSWORD_HASH, valueFrom: {secretKeyRef: {name: orce, key: hash}}}
            - {name: ORCE_READ_TOKEN, valueFrom: {secretKeyRef: {name: orce, key: read-token}}}
            - {name: ZTD_VIEWER_ISSUER, value: "$issuer"}
            - {name: ZTD_VIEWER_JWKS_URL, value: "file:///etc/ztd/scenario/jwks.json"}
            - {name: TSPA_URL, value: "$tspa_in_cluster/tspa-service"}
            - {name: TSPA_FRAMEWORK, value: "$fw"}
            - {name: OIDC_TOKEN_URL, value: "$tspa_in_cluster/realms/test/protocol/openid-connect/token"}
            - {name: OIDC_CLIENT_ID, value: publisher}
            - {name: OIDC_CLIENT_SECRET, valueFrom: {secretKeyRef: {name: orce, key: publisher-secret}}}
            - {name: TAMPER_GATEWAYS, value: /etc/ztd/scenario/gateways.json}
            - {name: TAMPER_STATE_DIR, value: /data/scenario-tamper}
            - {name: TAMPER_TTL_SECONDS, value: "$hook_ttl"}
            - {name: TAMPER_PROBE_CMD, value: /opt/ztd/scripts/scenario-tamper/probe-kubectl.sh}
            - {name: TAMPER_LEASE, value: "ztd-train-writer/$lease"}
            - {name: TAMPER_LEASE_QUIET_SECONDS, value: "$quiet"}
          volumeMounts: [{name: scenario, mountPath: /etc/ztd/scenario, readOnly: true}]
          securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
      volumes:
        - {name: scenario, configMap: {name: scenario-tamper}}
EOF
k a -n ztd-mgmt rollout status deploy/orce --timeout=600s >/dev/null || { k a -n ztd-mgmt describe pod -l app.kubernetes.io/name=orce | tail -20 >&2; die "zone A: ORCE did not start"; }
# ORCE listens some seconds after its container starts; the forward is made once it does, and again
# should it end.
for _ in $(seq 1 90); do
  k a -n ztd-mgmt exec deploy/orce -c orce -- curl -s -m 3 -o /dev/null http://127.0.0.1:1880/ 2>/dev/null && break
  sleep 2
done
orce_port=$(free_port); orce_pf=""
orce=http://127.0.0.1:$orce_port
orce_forward() {
  k a -n ztd-mgmt port-forward deploy/orce "$orce_port:1880" >>"$work/orce-forward.log" 2>&1 &
  orce_pf=$!; pids+=("$orce_pf")
  for _ in $(seq 1 20); do curl -s -m 2 -o /dev/null "$orce/" && break; sleep 1; done
}
orce_forward
# hook METHOD PATH TOKEN [BODY]: one call as the UI backend makes it; prints "<status> <body>".
hook() {
  local args=(-s -m 60 -o "$work/answer" -w '%{http_code}' -u "ui-backend:$pass" -X "$1" -H 'content-type: application/json')
  kill -0 "$orce_pf" 2>/dev/null || orce_forward
  : >"$work/answer"
  [ -z "$3" ] || args+=(-H "X-Forwarded-Access-Token: $3")
  [ $# -lt 4 ] || args+=(--data-binary "$4")
  printf '%s %s' "$(curl "${args[@]}" "$orce$2" || echo 000)" "$(tr -d '\n' <"$work/answer" 2>/dev/null)"
}
for _ in $(seq 1 90); do
  [[ "$(hook GET /scenario/tamper "$observer")" == 200\ * ]] && break
  sleep 2
done
[[ "$(hook GET /scenario/tamper "$observer")" == 200\ * ]] || die "ORCE's scenario endpoint did not answer: $(hook GET /scenario/tamper "$observer" | cut -c1-200)"
locked() { hook GET /scenario/tamper "$observer" | cut -d' ' -f2- | jq -r '.data.locked'; }
# job ID: waits for the final result of an accepted call (the hook's own steps and waits), prints it.
job() {
  local answer
  for _ in $(seq 1 $(( (quiet + 2 * hook_ttl + 120) / 2 ))); do
    answer=$(hook GET "/scenario/tamper?requestId=$1" "$operator" | cut -d' ' -f2-)
    if jq -e '.data.job.result != null' <<<"$answer" >/dev/null 2>&1; then jq -c '.data.job' <<<"$answer"; return 0; fi
    sleep 2
  done
  echo null
}
body() { jq -cn --arg id "$1" --arg m "$2" '{requestId: $id, gateway: "gateway-b", measurement: $m}'; }

# --- 7. the calls -----------------------------------------------------------------------------------------
# From here a check that does not hold is counted, not fatal.
set +e
# call ZONE MSG: the zone's caller through its egress; prints "<status> <body>".
call() {
  k "$1" -n ztd-data exec deploy/ztd-caller -c caller -- \
    curl -s -m 20 -o /dev/stderr -w '%{http_code}' "http://ztd-atls-gateway-egress:8080/echo?msg=$2" 2>"$work/body" || true
  printf ' %s' "$(tr -d '\n' <"$work/body" | head -c 200)"
}
# decisions ZONE ROLE SINCE: the role's decisions since a time, from every pod of it.
decisions() {
  k "$1" -n ztd-data logs -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=$2" -c atls-gateway \
    --since-time="$3" --tail=-1 2>/dev/null | grep '^{' || true
}
echo_has() { k b -n ztd-data logs deploy/ztd-echo -c echo --since-time="$started" 2>/dev/null | grep -c -- "$1" || true; }
# unchanged NAME STATUS CODE ANSWER: that answer, with the list, the write count and the lock as before.
unchanged() {
  [[ "$4" == "$2 "* ]] && [ "$(cut -d' ' -f2- <<<"$4" | jq -r '.errors.action')" = "$3" ] \
    && [ "$(published)" = "$set_before" ] && [ "$(writes)" = "$writes_before" ] && [ "$(locked)" = false ]
}

sleep 5
step "Accepted: the published baseline, before the hook is called"
t=$(now); sleep 1; n=accepted-$(nonce)
result=$(call a "$n"); echo "zone a -> zone b, baseline published: $result" | tee -a "$out/calls.txt"
sleep 3
est=$(decisions a egress "$t" | jq -c 'select(.decision == "established")' | tail -1)
echo "$est" >"$out/established-accepted.json"
[[ "$result" == 200\ * ]] && [[ "$result" == *"$n"* ]] && [ "$(echo_has "$n")" -ge 1 ] \
  && jq -e '.peer == "spiffe://zone-b/gateway" and .train.expectedCount == 1 and (.train.entryUUID | length > 0)' <<<"$est" >/dev/null
check $? "accepted: with zone B's baseline published, the A -> B call was answered 200 by zone B's echo, and zone A's egress recorded established with the TRAIN entry (expectedCount 1)" \
  "result $result, echo lines $(echo_has "$n"), egress $est"

step "Refused before anything changes: bad input, no token, an observer"
set_before=$(published); writes_before=$(writes)
answer=$(hook POST /scenario/tamper "$operator" "$(body bad-upper "${tampered^^}")"); echo "tamper, uppercase measurement: $answer" >>"$out/hook-calls.txt"
unchanged bad-upper 400 HOOK-REQUEST-INVALID "$answer"
check $? "bad input: a measurement that is not 64 lowercase hexadecimal characters is answered 400 HOOK-REQUEST-INVALID; the list, its write count and the lock are as before" "$answer"
answer=$(hook POST /scenario/tamper "$operator" "$(jq -cn --arg m "$tampered" '{requestId: "bad-gateway", gateway: "gateway-a", measurement: $m}')"); echo "tamper, gateway-a: $answer" >>"$out/hook-calls.txt"
unchanged bad-gateway 400 HOOK-REQUEST-INVALID "$answer"
check $? "bad input: a gateway outside the allowed list (gateway-a) is answered 400" "$answer"
answer=$(hook POST /scenario/tamper "$operator" '{not json'); echo "tamper, body not JSON: $answer" >>"$out/hook-calls.txt"
unchanged bad-json 400 HOOK-REQUEST-INVALID "$answer"
check $? "bad input: a body that is not JSON is answered 400 with a JSON result, by the flow and not by the admin API's parser" "$answer"
answer=$(hook POST /scenario/tamper "$operator" "$(body in-set "$baseline_b")"); echo "tamper, measurement in the published set: $answer" >>"$out/hook-calls.txt"
unchanged in-set 400 HOOK-REQUEST-INVALID "$answer"
check $? "bad input: a measurement already in the gateway's published set is answered 400" "$answer"
answer=$(hook POST /scenario/tamper "" "$(body no-token "$tampered")"); echo "tamper, no viewer token: $answer" >>"$out/hook-calls.txt"
unchanged no-token 401 HOOK-UNAUTHENTICATED "$answer"
check $? "no token: a call without the viewer's access token is answered 401 HOOK-UNAUTHENTICATED and nothing runs" "$answer"
forged="${operator%.*}.$(openssl rand 256 | b64url)"
answer=$(hook POST /scenario/tamper "$forged" "$(body forged "$tampered")"); echo "tamper, operator claims under a signature the realm did not make: $answer" >>"$out/hook-calls.txt"
unchanged forged 401 HOOK-UNAUTHENTICATED "$answer"
check $? "forged token: an operator's claims under a signature the realm's key did not make are answered 401" "$answer"
kill -0 "$orce_pf" 2>/dev/null || orce_forward
code=$(curl -s -m 20 -o /dev/null -w '%{http_code}' -X POST -H 'content-type: application/json' -H "X-Forwarded-Access-Token: $operator" --data-binary "$(body no-basic "$tampered")" "$orce/scenario/tamper")
[ "$code" = 401 ] && [ "$(published)" = "$set_before" ] && [ "$(writes)" = "$writes_before" ]
check $? "no service credential: an operator's token without the endpoint's own credential is answered 401 before the flow" "status $code"
answer=$(hook POST /scenario/tamper "$observer" "$(body observer-tamper "$tampered")"); echo "tamper, observer: $answer" >>"$out/hook-calls.txt"
unchanged observer-tamper 403 UI-NOT-AUTHORISED "$answer"
check $? "observer: a viewer with ztd-observer is answered 403 UI-NOT-AUTHORISED; the list, its write count and the lock are as before: ORCE forwarded nothing" "$answer"

step "Refused 409 before anything changes: the baseline is not one value that is the gateway's"
publish publish "$work/record-b-other.json"   # a second value beside the baseline: a rollout
set_before=$(published); writes_before=$(writes)
answer=$(hook POST /scenario/tamper "$operator" "$(body two-values "$tampered")"); echo "tamper, two published values: $answer" >>"$out/hook-calls.txt"
[ "$rc" = 0 ] && [ "$(jq length <<<"$set_before")" = 2 ] && unchanged two-values 409 TAMPER-BASELINE-NOT-SINGLE "$answer"
check $? "409: with two published values (a rollout in progress) the tamper is answered 409 TAMPER-BASELINE-NOT-SINGLE and the two values stay" "set $set_before, $answer"
publish prune "$work/record-b-other.json"     # one value, but not the one of the gateway's record
set_before=$(published); writes_before=$(writes)
answer=$(hook POST /scenario/tamper "$operator" "$(body not-the-record "$tampered")"); echo "tamper, one value that is not the record's: $answer" >>"$out/hook-calls.txt"
[ "$rc" = 0 ] && [ "$set_before" = "[\"$other\"]" ] && unchanged not-the-record 409 TAMPER-BASELINE-MISMATCH "$answer"
check $? "409: with one published value that is not the gateway's measurement record the tamper is answered 409 TAMPER-BASELINE-MISMATCH and the value stays" "set $set_before, $answer"
publish remove "$work/record-b-other.json"    # no value at all
set_before=$(published); writes_before=$(writes)
answer=$(hook POST /scenario/tamper "$operator" "$(body no-value "$tampered")"); echo "tamper, no published value: $answer" >>"$out/hook-calls.txt"
[ "$rc" = 0 ] && [ "$set_before" = "[]" ] && unchanged no-value 409 TAMPER-BASELINE-NOT-SINGLE "$answer"
check $? "409: with no published value the tamper is answered 409 TAMPER-BASELINE-NOT-SINGLE and nothing is published" "set $set_before, $answer"
publish publish "$out/record-b-baseline.json"
[ "$rc" = 0 ] && [ "$(published)" = "[\"$baseline_b\"]" ]
check $? "the baseline is published again, by the pipeline's publisher, before the scenario" "publish.sh exit $rc, set $(published)"
sleep "$hook_ttl"   # the gateway's cache window, so the hook's probe meets the baseline

step "The live writer holds the Lease"
writer before
grep -q '"event":"lease"' "$out/writer-before.jsonl" && [ "$(lease_holder)" = train-writer-kind ]
check $? "writer: scripts/train-writer/writer.py took the Lease $lease (its own lease record, 120 s); it is the live holder the hook finds" \
  "holder $(lease_holder), log $(tr '\n' ' ' <"$out/writer-before.jsonl" | cut -c1-300)"

step "Tamper, by the operator, through POST /scenario/tamper"
set_before=$(published); writes_before=$(writes); t_tamper=$(now)
answer=$(hook POST /scenario/tamper "$operator" "$(body tamper-1 "$tampered")"); echo "tamper, operator: $answer" >>"$out/hook-calls.txt"
[[ "$answer" == 202\ * ]] && [ "$(cut -d' ' -f2- <<<"$answer" | jq -r '[.ok, .data.accepted, (.data.baseline.values | join(","))] | join(" ")')" = "true true $baseline_b" ]
check $? "tamper: the operator's call is answered 202 once the baseline holds: exactly one published value, the record's, and the verifier's own record of a new channel says established through that entry" "$answer"
answer=$(hook POST /scenario/tamper "$operator" "$(body tamper-2 "$other")"); echo "second tamper while the first runs: $answer" >>"$out/hook-calls.txt"
[[ "$answer" == 409\ * ]] && [ "$(cut -d' ' -f2- <<<"$answer" | jq -r '[.errors.action, .errors.data.lock.requestId] | join(" ")')" = "TAMPER-SCENARIO-LOCKED tamper-1" ]
check $? "second tamper: a tamper before the restore is answered 409 TAMPER-SCENARIO-LOCKED, naming the first as the holder" "$answer"
tamper_job=$(job tamper-1); echo "$tamper_job" >"$out/job-tamper.json"
jq -e --arg v "$tampered" --arg b "$baseline_b" --argjson q "$quiet" '.result.ok and .result.data.readBack.values == [$v] and .result.data.baseline.values == [$b]
  and .result.data.lease.held and .result.data.lease.replaced == "train-writer-kind" and .result.data.lease.replacedWasLive and .result.data.lease.quietSeconds == $q
  and ([.events[].step] | index("lease") < index("publish")) and ([.events[] | select(.step == "cache-expiry" and .status == "succeeded")] | length == 1)' <<<"$tamper_job" >/dev/null
check $? "tamper: the hook took the Lease from the live writer by compare-and-swap, waited $quiet s, replaced the whole set through the publisher, read the tampered value back alone, waited the cache window ($hook_ttl s here; 300 s on the zones) and read it again" \
  "$(jq -c '{result: .result | {ok, code, detail, lease: .data.lease}, steps: [.events[] | .step + ":" + .status]}' <<<"$tamper_job" 2>/dev/null | cut -c1-900)"
[ "$(published)" = "[\"$tampered\"]" ] && [ "$(( $(writes) - writes_before ))" = 1 ] && [ "$(lease_holder)" = scenario-tamper:tamper-1 ] && [ "$(locked)" = true ]
check $? "tamper: the public trust list holds the tampered value alone for zone B's gateway, after exactly one write; the Lease names the scenario and the scenario lock is held" \
  "set $(published), writes $(( $(writes) - writes_before )), lease $(lease_holder), locked $(locked)"
writes_before=$(writes)
writer during; writer_rc=$?
[ "$writer_rc" = 0 ] && [ "$(jq -r 'select(.event == "not-leader") | .event' "$out/writer-during.jsonl" | head -1)" = not-leader ] \
  && grep -q 'scenario-tamper:tamper-1' "$out/writer-during.jsonl" && [ "$(writes)" = "$writes_before" ] && [ "$(lease_holder)" = scenario-tamper:tamper-1 ]
check $? "writer: during the scenario a pass of writer.py ends with not-leader, naming the scenario as the holder; it wrote nothing and the Lease is still the scenario's" \
  "exit $writer_rc, log $(tr '\n' ' ' <"$out/writer-during.jsonl" | cut -c1-300), lease $(lease_holder)"

step "The run: a new channel from zone A to zone B"
t=$(now); sleep 1; n=tampered-$(nonce)
result=$(call a "$n"); echo "zone a -> zone b, tampered value published: $result" | tee -a "$out/calls.txt"
sleep 3
ref=$(decisions a egress "$t" | jq -c 'select(.decision == "refused")' | tail -1)
est=$(decisions a egress "$t" | jq -c 'select(.decision == "established")' | tail -1)
echo "$ref" >"$out/refused-tampered.json"
[[ "$result" != 200\ * ]] && [ -z "$est" ] \
  && jq -e '.reason == "atls: peer rejected by verifier" and .code == "CHAN-MEASUREMENT-MISMATCH" and .peer == "spiffe://zone-b/gateway"' <<<"$ref" >/dev/null
check $? "refused: the next A -> B call got no answer, and zone A's egress recorded refused CHAN-MEASUREMENT-MISMATCH (atls: peer rejected by verifier) for spiffe://zone-b/gateway and no channel" \
  "result $result, refused $ref, established $est"
told=$(decisions b ingress "$t" | jq -c 'select(.decision == "refused")' | tail -1)
est=$(decisions b ingress "$t" | jq -c 'select(.decision == "established")' | tail -1)
echo "$told" >"$out/refused-tampered-b-ingress.json"
[ "$(echo_has "$n")" = 0 ] && [ -z "$est" ] && jq -e '.reason == "atls: peer not attested"' <<<"$told" >/dev/null
check $? "no application traffic: zone B's echo logged nothing of the call, and zone B's ingress recorded refused (atls: peer not attested) and no channel" \
  "echo lines $(echo_has "$n"), refused $told, established $est"

step "Restore, through POST /scenario/tamper/restore"
set_before=$(published); writes_before=$(writes)
answer=$(hook POST /scenario/tamper/restore "$observer" '{"requestId":"observer-restore"}'); echo "restore, observer: $answer" >>"$out/hook-calls.txt"
[[ "$answer" == 403\ * ]] && [ "$(published)" = "$set_before" ] && [ "$(writes)" = "$writes_before" ] && [ "$(locked)" = true ]
check $? "observer: the restore is an operator action too: 403, the tampered value and the lock stay" "$answer"
answer=$(hook POST /scenario/tamper/restore "$operator" '{"requestId":"restore-1"}'); echo "restore, operator: $answer" >>"$out/hook-calls.txt"
[[ "$answer" == 202\ * ]]
check $? "restore: the operator's call is answered 202" "$answer"
restore_job=$(job restore-1); echo "$restore_job" >"$out/job-restore.json"
jq -e --arg b "$baseline_b" '.result.ok and .result.data.restored and .result.data.readBack.values == [$b]
  and .result.data.probe.decision == "established" and .result.data.probe.train.expectedCount == 1' <<<"$restore_job" >/dev/null
check $? "restore: the baseline went back through the same publisher and was read back alone from the public list; after the cache window the hook's probe opened a channel and zone A's egress recorded established under it: the restore check passes" \
  "$(jq -c '{result: .result | {ok, code, detail, probe: .data.probe}, steps: [.events[] | .step + ":" + .status]}' <<<"$restore_job" 2>/dev/null | cut -c1-900)"
[ "$(published)" = "[\"$baseline_b\"]" ] && [ "$(( $(writes) - writes_before ))" = 1 ] && [ -z "$(lease_holder)" ] && [ "$(locked)" = false ]
check $? "restore: the public list holds the baseline alone after exactly one write; the Lease has no holder and the scenario lock is free" \
  "set $(published), writes $(( $(writes) - writes_before )), lease '$(lease_holder)', locked $(locked)"
t=$(now); sleep 1; n=restored-$(nonce)
result=$(call a "$n"); echo "zone a -> zone b, baseline restored: $result" | tee -a "$out/calls.txt"
sleep 3
est=$(decisions a egress "$t" | jq -c 'select(.decision == "established")' | tail -1)
echo "$est" >"$out/established-restored.json"
[[ "$result" == 200\ * ]] && [[ "$result" == *"$n"* ]] && [ "$(echo_has "$n")" -ge 1 ] && jq -e '.train.expectedCount == 1' <<<"$est" >/dev/null
check $? "channel working again: the next A -> B call was answered 200 by zone B's echo over a channel TRAIN accepted" "result $result, egress $est"
writer after
grep -q '"event":"lease"' "$out/writer-after.jsonl" && [ "$(lease_holder)" = train-writer-kind ]
check $? "writer: after the restore the next pass of writer.py takes the Lease again" "holder $(lease_holder), log $(tr '\n' ' ' <"$out/writer-after.jsonl" | cut -c1-300)"

# --- records ----------------------------------------------------------------------------------------------
for z in a b; do for role in egress ingress; do decisions "$z" "$role" "$started" >"$out/decisions-$z-$role.jsonl"; done; done
k b -n ztd-data logs deploy/ztd-echo -c echo --since-time="$started" 2>/dev/null | grep -E 'accepted-|tampered-|restored-' >"$out/echo-b.log" || true
k a -n ztd-mgmt exec deploy/orce -- cat /data/scenario-tamper/calls.jsonl >"$out/hook-calls.jsonl" 2>/dev/null || true
k a -n ztd-mgmt exec deploy/orce -- cat /data/scenario-tamper/runs/tamper-1.json >"$out/hook-run-tamper-1.json" 2>/dev/null || true
curl -s -m 20 -H "authorization: Bearer $read_token" "$orce/context/flow/ztd-scenario-tab/scenarioTamper" | jq -c '.msg | fromjson | .refused' >"$out/hook-refused-before-the-script.json" 2>/dev/null || true
k a -n ztd-mgmt logs deploy/orce --since-time="$started" 2>/dev/null | jq -Rc 'fromjson? | select(.msg | type == "string" and contains("ztd-scenario-tamper")) | {time, level, msg: (.msg | fromjson? // .)}' >"$out/orce-node.jsonl" || true
tspa_log | jq -c 'select(.method != "GET") | {ts: (.ts // .time // null), method, path, status}' >"$out/tspa-writes.jsonl" 2>/dev/null || true
k a -n ztd-train-writer get lease "$lease" -o json | jq '{spec, resourceVersion: .metadata.resourceVersion}' >"$out/lease-after.json" 2>/dev/null || true
# Nothing of the run's secrets or tokens may be in the record.
leaked=0
for value in "$secret" "$pass" "$read_token" "$hash" "${operator##*.}" "${observer##*.}"; do
  if grep -rqF -- "$value" "$out"; then leaked=1; fi
done
[ "$leaked" = 0 ]
check $? "the record holds no secret, password, hash or token of the run" "a secret value was found under $out"
jq -n --arg started "$started" --arg ended "$(now)" --arg commit "$commit" --argjson dirty "$([ -z "$(git status --porcelain)" ] && echo false || echo true)" \
  --arg orce "$orce_digest" --argjson ttl "$ttl" --argjson hook_ttl "$hook_ttl" --argjson quiet "$quiet" --arg fw "$fw" --arg t_tamper "$t_tamper" \
  --argjson run "$(jq '{kubernetes, kind_node_image, platform, images, commit}' "$dir/environment.json")" --argjson failures "$failures" '
  {proof: "train-tamper-hook", started: $started, ended: $ended, commit: $commit, dirty: $dirty,
   orce_image: $orce, framework: $fw, gateway_cache_seconds: $ttl, hook_cache_wait_seconds: $hook_ttl, zones_cache_seconds: 300,
   lease_quiet_seconds: $quiet, tamper_called: $t_tamper, kept_run: $run, failures: $failures}' >"$out/environment.json"
echo
if [ "$failures" = 0 ]; then echo "verdict: all checks passed" | tee -a "$out/verdict.txt"
else echo "verdict: $failures check(s) failed" | tee -a "$out/verdict.txt"; fi
exit "$failures"
