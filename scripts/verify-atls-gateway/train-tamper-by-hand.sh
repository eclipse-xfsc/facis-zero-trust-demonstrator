#!/usr/bin/env bash
# The tampered-measurement scenario (docs/scenarios.md, "Tamper") with the hook's worker run by hand
# from this machine, through scripts/scenario-tamper/by-hand.sh, on the two kind zones a
# `KEEP=1 scripts/verify-atls-gateway/verify.sh --kind --out DIR` leaves behind. train-tamper-hook.sh,
# beside this script, runs the worker inside ORCE; here nothing of ORCE is installed, the worker
# reaches the list's write API through a port-forward, the writer's Lease through zone B's kubeconfig
# and the verifying gateway through zone A's, and another operator restores.
#
#   resolver   the TSPA and TCR stand-ins as one pod, ztd-mgmt/tcr in zone A, as train-tamper.sh sets
#              them up, the TSPA's port a mesh port of that pod on which only the writer's identity
#              is authorised: no workload of the run has it, and a mesh workload's request is refused
#   baseline   zone B's gateway measurement record, published by scripts/train-publish/publish.sh
#   train on   zone A's ztd-atls-gateway upgraded with train {tcr, ttlSeconds: TTL}
#   writer     in zone B, as on the zones: the writer's Deployment as its chart names it, scaled to no
#              pod, which says which list is written and through which addresses; its Lease and
#              checkpoint; and the real scripts/train-writer/writer.py run from here, one pass at a time
#   caller     zone A's caller is made again from scripts/scenario-tamper/probe-caller.yaml, the file
#              kept for a cluster whose attested egress admits a caller of its own, as this one's
#              does: every call and every probe below goes out from that pod
#   store      in zone B, as on the zones: an OpenBao as the pod ztd-mgmt/ztd-openbao-0 (here in dev
#              mode, in memory, listening inside its pod only), holding the writer's client at
#              secret/train/tspa-client, and an operator's token that may read that path and nothing
#              else. Its audit log is the store's own record of every read
#   by hand    by-hand.sh with zone A's and zone B's kubeconfigs and the operator's token; the client
#              is read by scripts/scenario-tamper/client-openbao.sh, which by-hand.sh picks by itself.
#              The stand-in TSPA runs in zone A's cluster, so the forwards are pointed there
#              (TAMPER_TSPA_KUBECONFIG); on the zones the TSPA is in zone B and that setting is left out
#   checks     the preflight says a tamper could start and changes nothing; with the two kubeconfigs
#              exchanged, with the wrong word typed, without a source for the client and with the client
#              given as a file nothing is written; with a token the store refuses the tamper takes the
#              Lease, reads no client, writes nothing and releases the Lease;
#              the tamper takes the Lease from the live writer in zone B and the list is read back; a
#              second tamper is refused; the writer passes with not-leader; the next A -> B call is
#              refused CHAN-MEASUREMENT-MISMATCH with nothing reaching zone B's echo; another operator
#              restores, and the record names both; the next A -> B call is answered; the Lease is
#              released and taken by the writer again; no forward is left behind
#   interrupts a tamper stopped by an interrupt (Ctrl-C) while it waits out the live writer, before its
#              write, leaves nothing; one stopped inside the cache window, after its write, leaves the
#              tamper recorded, and a restore puts the baseline back
#   the client every read of the client went into the store while the Lease named the scenario that
#              read it (a witness on by-hand.sh's PATH reads the Lease's holder before each call into
#              the store's pod); the store's audit log counts the same reads; and neither the client's
#              secret nor a token of the store is in the record or in a file on this machine
#
#   scripts/verify-atls-gateway/train-tamper-by-hand.sh --out DIR [--prepare]
#       DIR is the kept run's directory; the records go to DIR/train-tamper-by-hand/. TTL (default 10)
#       is the gateway's cache window in seconds, and the worker waits TTL + 2. QUIET (default 90) is
#       the worker's wait after taking the Lease from a live writer: the writer's own figure.
#       --prepare sets the two zones up as above, runs the preflight and stops there, for a journey an
#       operator runs by hand: the settings by-hand.sh needs are written to
#       DIR/train-tamper-by-hand/by-hand.env (paths and one command that fetches the operator's token
#       from the cluster; no token and no secret), no writer runs and the Lease has no holder.
#
# Only for the kept kind clusters, and only for a kept run that train-tamper.sh and
# train-tamper-hook.sh have not used. It may be run again on a kept run it used itself: the earlier
# run's records are moved to DIR/train-tamper-by-hand.before-<time> and its stand-ins are made again. The guard is theirs: before anything is written or changed the
# script refuses (125) unless DIR is a verify-atls-gateway run's and, for each zone, kubeconfig-<zone>
# has the context kind-ztd-atls-<zone> and every node the API server lists is that kind cluster's.
#
# Needs kubectl, helm 4, jq, go, curl, openssl, python3 with PyYAML, sha256sum, bash 4 or later. The
# kind nodes pull PYTHON_IMAGE and OPENBAO_IMAGE (scripts/tools/pins.env).
# Leaves the stand-ins, the writer's objects and zone A's train block in place; the clusters are the
# caller's to remove. Exit status: the number of failed checks; 125 refused or the set-up failed.
# Each check passes the status of the condition just before it (SC2319).
# shellcheck disable=SC2319
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env

die() { echo "train-tamper-by-hand: $*" >&2; exit 125; }
dir=""; prepare=0
while [ $# -gt 0 ]; do
  case "$1" in
    --out) dir=${2:-}; shift 2 ;;
    --prepare) prepare=1; shift ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ -n "$dir" ] && [ -f "$dir/kubeconfig-a" ] && [ -f "$dir/kubeconfig-b" ] && [ -f "$dir/zone-a.yaml" ] && [ -f "$dir/environment.json" ] \
  || die "--out must be a kept verify-atls-gateway run directory (kubeconfig-a, kubeconfig-b, zone-a.yaml, environment.json)"
dir=$(cd "$dir" && pwd)
out=$dir/train-tamper-by-hand
for tool in kubectl helm jq go curl openssl python3 sha256sum; do command -v "$tool" >/dev/null || die "$tool is required"; done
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
[ ! -e "$dir/train-tamper-hook" ] || die "refused: train-tamper-hook.sh already ran on this kept run; this script needs one it has not changed"

ttl=${TTL:-10}
hook_ttl=$((ttl + 2))
quiet=${QUIET:-90}
# A run of this script on the same kept run before this one (a rehearsal, or a --prepare that stopped
# half way): its records are set aside and its stand-ins removed, so that this run starts as a first one.
if [ -e "$out" ]; then
  aside="$out.before-$(date -u +%Y%m%dT%H%M%SZ)"
  mv "$out" "$aside"
  echo "an earlier run's records were moved to $aside"
fi
k a -n ztd-mgmt delete deployment/tcr service/tcr service/tspa serviceaccount/tcr secret/train-standins configmap/train-standins \
  authorizationpolicy/train-tamper-by-hand-writer-to-tspa --ignore-not-found --wait --timeout=120s >/dev/null \
  || die "zone A: an earlier run's stand-ins were not removed"
k b -n ztd-mgmt delete statefulset/ztd-openbao serviceaccount/ztd-openbao secret/ztd-openbao-dev-root configmap/ztd-openbao-config \
  secret/tamper-operator-token --ignore-not-found --wait --timeout=120s >/dev/null \
  || die "zone B: an earlier run's secret store was not removed"
k b -n ztd-mgmt wait --for=delete pod/ztd-openbao-0 --timeout=120s >/dev/null 2>&1 \
  || die "zone B: an earlier run's secret store pod did not end"
k b delete namespace ztd-train-writer --ignore-not-found --wait --timeout=180s >/dev/null \
  || die "zone B: an earlier run's writer namespace was not removed"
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
tampered=$(printf 'facis-ztd train-tamper-by-hand %s' "$(openssl rand -hex 8)" | sha256sum | cut -c1-64)
echo "zone b baseline ${baseline_b:0:16}…, tampered ${tampered:0:16}…"

# --- 2. the resolver in zone A, its TSPA closed to the mesh --------------------------------------------
step "The TSPA and TCR stand-ins in zone A (ztd-mgmt/tcr), the TSPA's port authorised for the writer's identity only"
if k a -n ztd-mgmt get deployment ztd-tcr >/dev/null 2>&1; then
  k a -n ztd-mgmt delete deployment ztd-tcr --cascade=foreground --wait --timeout=120s >/dev/null \
    || die "zone A: the kept run's resolver was not removed"
fi
# The client's secret is made here and given to the two places that hold it in this run: the stand-in
# token issuer and, below, the secret store. It is written to no file of this machine.
secret=$(openssl rand -hex 16)
printf '%s' "$secret" | k a -n ztd-mgmt create secret generic train-standins --from-file=secret=/dev/stdin >/dev/null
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
# The lane a zone gives the list's write API: the writer's identity, and no other, on the TSPA's
# port. No workload of this run has that identity, so the mesh admits nobody to the port.
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: {name: train-tamper-by-hand-writer-to-tspa}
spec:
  selector: {matchLabels: {app.kubernetes.io/name: tcr}}
  action: ALLOW
  rules:
    - from: [{source: {principals: ["$trust_domain/ns/ztd-train-writer/sa/train-writer"]}}]
      to: [{operation: {ports: ["16003"]}}]
EOF
k a -n ztd-mgmt rollout status deploy/tcr --timeout=300s >/dev/null || die "zone A: the stand-in pod is not ready"

port=$(free_port)
k a -n ztd-mgmt port-forward deploy/tcr "$port:16003" >"$work/port-forward.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 30); do curl -sf -m 2 -o /dev/null "http://127.0.0.1:$port/tspa-service/actuator/health" && break; sleep 1; done
# The script's own way to the stand-in, for the baseline and for looking at the list. by-hand.sh is
# given none of it (it is run without these variables) and makes its own.
own_tspa="http://127.0.0.1:$port/tspa-service"
code=$(curl -sS -o /dev/null -w '%{http_code}' -X PUT -H 'Authorization: Bearer enrolltf-token' -H 'Content-Type: application/json' \
  --data-binary '{"TrustServiceStatusList":{"FrameworkInformation":{"FrameworkName":{"Name":"'"$fw"'"}}}}' "$own_tspa/tspa/v1/init/json/$fw/trust-list")
[ "$code" = 200 ] || [ "$code" = 201 ] || die "the trust list was not created ($code)"
# publish ACTION RECORD: the pipeline's publisher, from outside the hook; rc set.
rc=0
publish() {
  rc=0
  TSPA_URL=$own_tspa TSPA_FRAMEWORK=$fw OIDC_TOKEN_URL="http://127.0.0.1:$port/realms/test/protocol/openid-connect/token" \
    OIDC_CLIENT_ID=publisher OIDC_CLIENT_SECRET=$secret \
    scripts/train-publish/publish.sh "$1" --record "$2" --out "$work/publish" >>"$out/publish-outside-the-hook.txt" 2>&1 || rc=$?
}
# published: the TEEM-sha256 values the public list holds for zone B's gateway.
published() {
  curl -sS -m 10 "$own_tspa/tspa/v1/$fw/trust-list" | jq -c '[.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider[]?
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
LIFECYCLE_PUBLISH_RECORD="$work/record-a.json" TSPA_URL=$own_tspa TSPA_FRAMEWORK=$fw OIDC_CLIENT_ID=publisher OIDC_CLIENT_SECRET=$secret \
OIDC_TOKEN_URL="http://127.0.0.1:$port/realms/test/protocol/openid-connect/token" \
ZONE_VALUES="$out/zone-a.yaml" KUBE_CONTEXT=kind-ztd-atls-a KUBECONFIG="$dir/kubeconfig-a" \
  scripts/install-zone/install.sh install ztd-atls-gateway >"$out/install-a.txt" 2>&1 || { tail -5 "$out/install-a.txt" >&2; die "zone A: the upgrade failed"; }
for role in ingress egress; do
  k a -n ztd-data rollout status "deploy/ztd-atls-gateway-$role" --timeout=300s >/dev/null || die "zone A: the $role did not roll out"
done
cfg=$(k a -n ztd-data get configmap ztd-atls-gateway-egress -o jsonpath='{.data.gateway\.json}')
[ "$(jq -cS .train <<<"$cfg")" = "{\"resolveTimeoutSeconds\":5,\"tcr\":\"$tcr\",\"ttlSeconds\":$ttl}" ] || die "zone A's egress has no train block: $(jq -c .train <<<"$cfg")"

# --- 3b. zone A's caller, from the file a zone applies ------------------------------------------------
step "Zone A's caller made again from scripts/scenario-tamper/probe-caller.yaml"
caller_file=scripts/scenario-tamper/probe-caller.yaml
grep -qF "image: $CURL_IMAGE" "$caller_file" || die "$caller_file does not name CURL_IMAGE of scripts/tools/pins.env ($CURL_IMAGE)"
k a -n ztd-data delete deployment ztd-caller --cascade=foreground --wait --timeout=120s >/dev/null || die "zone A: the kept run's caller was not removed"
k a -n ztd-data apply -f "$caller_file" >/dev/null || die "zone A: $caller_file was not accepted"
k a -n ztd-data rollout status deploy/ztd-caller --timeout=240s >/dev/null || die "zone A: the caller of $caller_file is not ready"

# --- 4. the writer, in zone B ---------------------------------------------------------------------------
step "The writer in zone B: its Deployment scaled to no pod, its Lease and checkpoint; writer.py from here"
k b get namespace ztd-train-writer >/dev/null 2>&1 || k b create namespace ztd-train-writer >/dev/null \
  || die "zone B: the namespace ztd-train-writer could not be made"
k b -n ztd-train-writer apply -f - >/dev/null <<EOF || die "zone B: the writer's objects were not accepted"
apiVersion: coordination.k8s.io/v1
kind: Lease
metadata: {name: $lease}
spec: {}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: $lease}
---
# What by-hand.sh reads: which list the writer writes, and through which addresses.
apiVersion: apps/v1
kind: Deployment
metadata: {name: train-writer}
spec:
  replicas: 0
  selector: {matchLabels: {app.kubernetes.io/name: train-writer}}
  template:
    metadata:
      labels: {app.kubernetes.io/name: train-writer}
    spec:
      automountServiceAccountToken: false
      securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: writer
          image: $PYTHON_IMAGE
          command: [python3, -c, "import time; time.sleep(3600)"]
          env:
            - {name: TRAIN_FRAMEWORK, value: "$fw"}
            - {name: TSPA_URL, value: "$tspa_in_cluster/tspa-service"}
            - {name: OIDC_TOKEN_URL, value: "$tspa_in_cluster/realms/test/protocol/openid-connect/token"}
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
EOF
api_port=$(free_port)
k b proxy --port "$api_port" >"$work/proxy.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 30); do curl -sf -m 2 -o /dev/null "http://127.0.0.1:$api_port/version" && break; sleep 1; done
# writer NAME: one pass of the real writer against zone B's Lease. Nothing stands for GitHub in this
# proof, so a pass that holds the Lease ends at its first read of the repository; a pass that does
# not hold it ends before, with not-leader. Its log is the record.
writer() {
  KUBERNETES_API="http://127.0.0.1:$api_port" TRAIN_WRITER_NAMESPACE=ztd-train-writer TRAIN_FRAMEWORK=$fw \
    TRAIN_WRITER_HOLDER=train-writer-kind TRAIN_WRITER_STATE_DIR="$work/writer-state" \
    UPSTREAM_REPO=example/upstream MIRROR_REPO=example/mirror GITHUB_API=http://127.0.0.1:9 TRAIN_WRITER_RETRY_ATTEMPTS=1 \
    python3 scripts/train-writer/writer.py once >"$out/writer-$1.jsonl" 2>"$work/writer-$1.err"
}
lease_holder() { k b -n ztd-train-writer get lease "$lease" -o jsonpath='{.spec.holderIdentity}'; }

# --- 4b. the secret store, in zone B ----------------------------------------------------------------------
step "The secret store in zone B: OpenBao as ztd-mgmt/ztd-openbao-0, holding the writer's client; an operator's token"
k b get namespace ztd-mgmt >/dev/null 2>&1 || k b create namespace ztd-mgmt >/dev/null || die "zone B: the namespace ztd-mgmt could not be made"
bao_root=$(openssl rand -hex 16)
printf '%s' "$bao_root" | k b -n ztd-mgmt create secret generic ztd-openbao-dev-root --from-file=token=/dev/stdin >/dev/null \
  || die "zone B: the store's root token was not accepted"
# The pod's name, its container and the address its own bao uses are the zone's (deployment/helm/ztd,
# OpenBao's chart). Dev mode: in memory, unsealed, and here listening inside the pod only, so the one
# way in is kubectl exec, which is the way client-openbao.sh takes. ztd-mgmt is a plane namespace: the
# pod is a member of the mesh with its own account, as the plane's admission rules ask of every pod.
# The audit log is declared in the server's configuration (this OpenBao accepts no audit device
# through its API) and goes to the container's standard output; it keeps a keyed hash of each value,
# never the value.
k b -n ztd-mgmt apply -f - >/dev/null <<EOF || die "zone B: the secret store was not accepted"
apiVersion: v1
kind: ServiceAccount
metadata: {name: ztd-openbao}
automountServiceAccountToken: false
---
apiVersion: v1
kind: ConfigMap
metadata: {name: ztd-openbao-config}
data:
  audit.hcl: |
    audit "file" "stdout" {
      description = "every request, to the container's standard output"
      options {
        file_path = "stdout"
      }
    }
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: ztd-openbao}
spec:
  serviceName: ztd-openbao
  replicas: 1
  selector: {matchLabels: {app.kubernetes.io/name: openbao}}
  template:
    metadata:
      labels: {app.kubernetes.io/name: openbao, spiffe.io/spire-managed-identity: "true"}
      annotations: {sidecar.istio.io/nativeSidecar: "true"}
    spec:
      serviceAccountName: ztd-openbao
      automountServiceAccountToken: false
      securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: openbao
          image: $OPENBAO_IMAGE
          args: [server, -dev, -dev-listen-address=127.0.0.1:8200, -config=/etc/store/audit.hcl]
          env:
            - {name: BAO_ADDR, value: "http://127.0.0.1:8200"}
            - {name: HOME, value: /home/store}
            - name: BAO_DEV_ROOT_TOKEN_ID
              valueFrom: {secretKeyRef: {name: ztd-openbao-dev-root, key: token}}
          readinessProbe: {exec: {command: [bao, status]}, periodSeconds: 2}
          volumeMounts: [{name: home, mountPath: /home/store}, {name: config, mountPath: /etc/store, readOnly: true}]
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumes:
        - {name: home, emptyDir: {medium: Memory}}
        - {name: config, configMap: {name: ztd-openbao-config}}
EOF
k b -n ztd-mgmt rollout status statefulset/ztd-openbao --timeout=300s >/dev/null || die "zone B: the secret store is not ready"
# bao_admin SCRIPT [TEXT]: a shell in the store's pod with the root token in its environment; the
# token is the first line of standard input, TEXT the rest. Neither is an argument of any process.
bao_admin() {
  { printf '%s\n' "$bao_root"; [ $# -lt 2 ] || printf '%s' "$2"; } \
    | k b -n ztd-mgmt exec -i ztd-openbao-0 -c openbao -- sh -c 'read -r BAO_TOKEN; export BAO_TOKEN; '"$1"
}
grep -q '^stdout/' <<<"$(bao_admin 'bao audit list' 2>/dev/null)" || die "zone B: the store's audit log is not on"
bao_admin 'bao kv put -mount=secret train/tspa-client client_id=publisher client_secret=- >/dev/null' "$secret" \
  || die "zone B: the client was not written to the store"
bao_admin 'bao policy write tamper-operator - >/dev/null' 'path "secret/data/train/tspa-client" { capabilities = ["read"] }' \
  || die "zone B: the operator's policy was not written"
operator_token=$(bao_admin 'bao token create -policy=tamper-operator -ttl=8h -field=token') && [ -n "$operator_token" ] \
  || die "zone B: the operator's token was not made"
# audit: the store's own record of what was asked of the client's path, one object per answer.
audit() {
  k b -n ztd-mgmt logs ztd-openbao-0 -c openbao --tail=-1 2>/dev/null | grep '^{' \
    | jq -c 'select(.type == "response" and (.request.path // "") == "secret/data/train/tspa-client")
        | {time, operation: .request.operation, policies: (.auth.policies // null), error: (.error // null)}' 2>/dev/null || true
}

# --- 5. the worker by hand ------------------------------------------------------------------------------
# byhand NAME TYPED ARGS…: by-hand.sh as the operator runs it, with only the settings an operator gives
# it: the two kubeconfigs, the record, the client and the state directory. TYPED is what is typed at
# its question. Its output is kept as by-hand-NAME.txt, local paths replaced; rc is its exit status.
state=$work/state
[ "$prepare" = 0 ] || state=$out/state
kube_a=$dir/kubeconfig-a; kube_b=$dir/kubeconfig-b
token=$operator_token   # the store's token the operator gives; a case below gives another
extra_env=()            # a case's own settings
# The witness: a kubectl on by-hand.sh's PATH that, before a call into the store's pod, reads the
# holder of the writer's Lease and notes it. Every other call, and that one after the note, goes to
# the real kubectl unchanged.
mkdir -p "$work/witness"
cat >"$work/witness/kubectl" <<'EOF'
#!/usr/bin/env bash
case " $* " in
  *" exec "*" ztd-openbao-0 "*)
    holder=$("$WITNESS_KUBECTL" --kubeconfig "$WITNESS_KUBECONFIG" --request-timeout=15s -n ztd-train-writer get lease "$WITNESS_LEASE" \
      -o jsonpath='{.spec.holderIdentity}' 2>/dev/null) || holder="not read"
    printf '{"at":"%s","holder":"%s"}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$holder" >>"$WITNESS_LOG" ;;
esac
exec "$WITNESS_KUBECTL" "$@"
EOF
chmod +x "$work/witness/kubectl"
real_kubectl=$(command -v kubectl)
byhand_env() {  # the operator's settings, and none of this script's own, as the command line cmd
  cmd=(env -u TSPA_URL -u TSPA_FRAMEWORK -u OIDC_TOKEN_URL -u OIDC_CLIENT_ID -u OIDC_CLIENT_SECRET -u OIDC_CLIENT_SECRET_FILE
    -u TSPA_TOKEN_FILE -u TAMPER_CLIENT_CMD -u TRAIN_FRAMEWORK -u TAMPER_LEASE -u BAO_POD -u BAO_KUBECONFIG
    ZONE_A_KUBECONFIG="$kube_a" ZONE_B_KUBECONFIG="$kube_b" TAMPER_TSPA_KUBECONFIG="$dir/kubeconfig-a"
    TAMPER_RECORD="$out/record-b-baseline.json" BAO_TOKEN="$token"
    TAMPER_STATE_DIR="$state" TAMPER_TTL_SECONDS="$hook_ttl" TAMPER_LEASE_QUIET_SECONDS="$quiet"
    PATH="$work/witness:$PATH" WITNESS_KUBECTL="$real_kubectl" WITNESS_KUBECONFIG="$dir/kubeconfig-b" WITNESS_LEASE="$lease"
    WITNESS_LOG="$out/client-reads.jsonl" "${extra_env[@]}")
}
keep() { sed -e "s#$dir#<kept run>#g" -e "s#$work#<work>#g" -e "s#$root#<repository>#g" "$work/byhand.out" >"$out/by-hand-$1.txt"; }
byhand() {
  local name=$1 typed=$2
  shift 2
  rc=0
  byhand_env
  printf '%s\n' "$typed" | "${cmd[@]}" scripts/scenario-tamper/by-hand.sh "$@" >"$work/byhand.out" 2>&1 || rc=$?
  keep "$name"
}
# byhand_interrupted NAME MARKER ARGS…: the same call in a process group of its own with the interrupt
# signal at its default, as a terminal starts it, and that signal sent to the whole group, as Ctrl-C
# does, two seconds after a line with MARKER is printed.
byhand_interrupted() {
  local name=$1 marker=$2 pid
  shift 2
  rc=0
  byhand_env
  "${cmd[@]}" python3 -c 'import os, signal, sys
os.setpgrp()
signal.signal(signal.SIGINT, signal.SIG_DFL)
os.execvp(sys.argv[1], sys.argv[1:])' scripts/scenario-tamper/by-hand.sh "$@" >"$work/byhand.out" 2>&1 </dev/null &
  pid=$!
  for _ in $(seq 1 240); do
    grep -q -- "$marker" "$work/byhand.out" && break
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.5
  done
  sleep 2
  kill -INT -- "-$pid" 2>/dev/null || true
  wait "$pid" || rc=$?
  keep "$name"
}
result() { sed -n 's/^RESULT_JSON=//p' "$work/byhand.out" | tail -1; }
events() { sed -n 's/^EVENT_JSON=//p' "$work/byhand.out" | jq -cs .; }
# job: the worker's events and result of the last by-hand call, as one object.
job() {
  local r
  r=$(result); [ -n "$r" ] || r=null
  jq -cn --argjson events "$(events)" --argjson result "$r" '{events: $events, result: $result}'
}
locked() { TAMPER_STATE_DIR="$state" scripts/scenario-tamper/by-hand.sh status | sed -n 's/^RESULT_JSON=//p' | jq -r '.data.locked'; }
# held: the status of the tamper this machine holds, or nothing.
held() { TAMPER_STATE_DIR="$state" scripts/scenario-tamper/by-hand.sh status | sed -n 's/^RESULT_JSON=//p' | jq -r '.data.tamper.status // empty'; }
# forwards: the port-forwards open towards the two zones; the script's own is one.
forwards() { pgrep -f "kubectl --kubeconfig $dir/kubeconfig-[ab] .*port-forward" | wc -l | tr -d ' '; }

# --- 5b. --prepare: the two zones are left ready for an operator -------------------------------------------
if [ "$prepare" = 1 ]; then
  step "Prepared: the settings for by-hand.sh, and its preflight"
  # The operator's token stays in the cluster; the settings name the command that fetches it.
  printf '%s' "$operator_token" | k b -n ztd-mgmt create secret generic tamper-operator-token --from-file=token=/dev/stdin >/dev/null \
    || die "zone B: the operator's token was not kept in the cluster"
  {
    echo "# Settings for scripts/scenario-tamper/by-hand.sh on the kept kind run of $(basename "$dir"), made by"
    echo "# scripts/verify-atls-gateway/train-tamper-by-hand.sh --prepare on $(now). Source this file in the"
    echo "# terminal the worker is run from. It holds paths and one command; no token and no secret."
    printf 'export ZONE_A_KUBECONFIG=%q\n' "$dir/kubeconfig-a"
    printf 'export ZONE_B_KUBECONFIG=%q\n' "$dir/kubeconfig-b"
    echo "# The stand-in TSPA of this run is in zone A's cluster; on the zones this line does not exist."
    printf 'export TAMPER_TSPA_KUBECONFIG=%q\n' "$dir/kubeconfig-a"
    printf 'export TAMPER_RECORD=%q\n' "$out/record-b-baseline.json"
    printf 'export TAMPER_STATE_DIR=%q\n' "$state"
    echo "# The gateway of this run keeps a resolved list for $ttl s (300 s on the zones)."
    echo "export TAMPER_TTL_SECONDS=$hook_ttl"
    echo "# The operator's token for the run's secret store, fetched from the cluster into this shell."
    # shellcheck disable=SC2016 # the command is written out for the operator's shell to run
    printf 'BAO_TOKEN=$(kubectl --kubeconfig %q -n ztd-mgmt get secret tamper-operator-token -o jsonpath={.data.token} | base64 -d)\n' "$dir/kubeconfig-b"
    echo "export BAO_TOKEN"
    echo "# For a look at the channel by hand: bash scripts/scenario-tamper/probe-kubectl.sh"
    printf 'export TAMPER_PROBE_KUBECONFIG=%q TAMPER_PROBE_PEER=spiffe://zone-b/gateway\n' "$dir/kubeconfig-a"
    echo "# A value outside the gateway's set, for by-hand.sh tamper --measurement."
    echo "export TAMPER_MEASUREMENT=$tampered"
  } >"$out/by-hand.env"
  byhand preflight "" preflight
  cat "$out/by-hand-preflight.txt"
  [ "$rc" = 0 ] || die "the preflight does not say a tamper could start (exit $rc)"
  ! grep -rqF -e "$secret" -e "$operator_token" -e "$bao_root" "$out" || die "a secret or a token is under $out"
  jq -n --arg at "$(now)" --arg commit "$commit" --arg fw "$fw" --argjson ttl "$ttl" --argjson hook_ttl "$hook_ttl" \
    --argjson run "$(jq '{kubernetes, kind_node_image, platform, images, commit}' "$dir/environment.json")" \
    '{proof: "train-tamper-by-hand", mode: "prepare", prepared: $at, commit: $commit, framework: $fw,
      gateway_cache_seconds: $ttl, hook_cache_wait_seconds: $hook_ttl, kept_run: $run}' >"$out/environment.json"
  echo
  echo "prepared: the two zones are ready for a tamper by hand. In the terminal of the journey:"
  echo "  . $out/by-hand.env"
  echo "  bash scripts/scenario-tamper/by-hand.sh preflight"
  echo "  bash scripts/scenario-tamper/by-hand.sh tamper --measurement \"\$TAMPER_MEASUREMENT\" --operator <name>   (type $fw)"
  echo "  bash scripts/scenario-tamper/probe-kubectl.sh                 (the channel: refused, CHAN-MEASUREMENT-MISMATCH)"
  echo "  bash scripts/scenario-tamper/by-hand.sh restore --operator <name>                          (type $fw)"
  exit 0
fi

# --- 6. the calls -----------------------------------------------------------------------------------------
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
# untouched: the list, its write count, the Lease's holder and the scenario lock as they were.
untouched() { [ "$(published)" = "$set_before" ] && [ "$(writes)" = "$writes_before" ] && [ "$(lease_holder)" = "$holder_before" ] && [ "$(locked)" = false ]; }

sleep 5
step "Accepted: the published baseline, before anything is run by hand"
t=$(now); sleep 1; n=accepted-$(nonce)
result_call=$(call a "$n"); echo "zone a -> zone b, baseline published: $result_call" | tee -a "$out/calls.txt"
sleep 3
est=$(decisions a egress "$t" | jq -c 'select(.decision == "established")' | tail -1)
echo "$est" >"$out/established-accepted.json"
[[ "$result_call" == 200\ * ]] && [[ "$result_call" == *"$n"* ]] && [ "$(echo_has "$n")" -ge 1 ] \
  && jq -e '.peer == "spiffe://zone-b/gateway" and .train.expectedCount == 1 and (.train.entryUUID | length > 0)' <<<"$est" >/dev/null
check $? "accepted: with zone B's baseline published, the A -> B call was answered 200 by zone B's echo, and zone A's egress recorded established with the TRAIN entry (expectedCount 1)" \
  "result $result_call, echo lines $(echo_has "$n"), egress $est"

step "The list's write API is closed to the mesh"
code=$(k a -n ztd-data exec deploy/ztd-caller -c caller -- curl -s -m 8 -o /dev/null -w '%{http_code}' "$tspa_in_cluster/tspa-service/tspa/v1/$fw/trust-list" 2>/dev/null)
[ -n "$code" ] && [ "$code" != 200 ]
check $? "closed to the mesh: a mesh workload's request to the TSPA's port is not answered ($code); the worker reaches the port through a port-forward, as on a zone whose lane admits the writer only" "status '$code'"

step "The preflight: what it reads, and that it changes nothing"
set_before=$(published); writes_before=$(writes); holder_before=$(lease_holder)
byhand preflight "" preflight
[ "$rc" = 0 ] && [ "$(tail -1 "$work/byhand.out")" = "preflight: a tamper could start" ] && ! grep -q '^no  ' "$work/byhand.out" \
  && grep -q "^ok  the list: framework $fw, TSPA $tspa_in_cluster/tspa-service, .*(the writer ztd-train-writer/train-writer in zone B)" "$work/byhand.out" \
  && grep -q "^ok  the writer's Lease ztd-train-writer/$lease in zone B: no holder" "$work/byhand.out" \
  && grep -q "^ok  the TSPA answers from here: 200" "$work/byhand.out" \
  && grep -q "^ok  the public list .* holds one entry for gateway-b with one value, the record's" "$work/byhand.out" \
  && grep -q "^ok  zone A's verifying gateway: [1-9]" "$work/byhand.out" && untouched && [ "$(forwards)" = 1 ]
check $? "preflight: by-hand.sh read the list's framework and addresses from the writer's Deployment in zone B, its Lease, the record, the list through its own forwards, and zone A's gateway and caller, said a tamper could start, changed nothing and left no forward open" \
  "exit $rc: $(tr '\n' '|' <"$out/by-hand-preflight.txt" | cut -c1-900)"
kube_a=$dir/kubeconfig-b; kube_b=$dir/kubeconfig-a
byhand preflight-exchanged "" preflight
kube_a=$dir/kubeconfig-a; kube_b=$dir/kubeconfig-b
[ "$rc" = 1 ] && grep -q '^no  the writer ztd-train-writer/train-writer cannot be read in zone B' "$work/byhand.out" \
  && grep -q "would not start$" "$work/byhand.out" && untouched && [ "$(forwards)" = 1 ]
check $? "exchanged kubeconfigs: with zone A's file given as zone B's, the preflight finds no writer there and says a tamper would not start; nothing changed" \
  "exit $rc: $(grep -E '^no  |^preflight' "$out/by-hand-preflight-exchanged.txt" | tr '\n' '|' | cut -c1-600)"

step "Refused by by-hand.sh before the worker runs"
byhand not-confirmed "yes" tamper --measurement "$tampered" --operator demo-operator --subject sub-demo-operator --request-id not-confirmed
[ "$rc" = 2 ] && grep -q 'not confirmed: nothing was written' "$work/byhand.out" && [ -z "$(result)" ] && untouched && [ "$(forwards)" = 1 ]
check $? "not confirmed: a tamper whose question is answered with another word than the framework's name ends before the worker runs; the list, its write count, the Lease and the lock are as before" "exit $rc: $(tail -2 "$out/by-hand-not-confirmed.txt" | tr '\n' '|')"
token=""
byhand no-client "$fw" tamper --measurement "$tampered" --operator demo-operator --request-id no-client
token=$operator_token
[ "$rc" = 2 ] && grep -q "^no  the publisher's client has no source" "$work/byhand.out" && [ -z "$(result)" ] && untouched
check $? "no client: without a source for the publisher's client (no token of the store, no command) a tamper ends before the worker runs, and nothing is written" "exit $rc: $(grep -E '^no  |^by-hand' "$out/by-hand-no-client.txt" | tr '\n' '|' | cut -c1-400)"
extra_env=(OIDC_CLIENT_ID=publisher OIDC_CLIENT_SECRET_FILE="$work/no-such-file")
byhand client-as-a-file "$fw" tamper --measurement "$tampered" --operator demo-operator --request-id client-as-a-file
extra_env=()
[ "$rc" = 2 ] && grep -q "^no  the publisher's client is given as a value or a file" "$work/byhand.out" && [ -z "$(result)" ] && untouched
check $? "client as a file: a client's secret given as a file (or a value) is refused before the worker runs, even beside the store's token; nothing is written" \
  "exit $rc: $(grep -E '^no  |^by-hand' "$out/by-hand-client-as-a-file.txt" | tr '\n' '|' | cut -c1-400)"

step "A token the store refuses: the Lease is taken, no client is read, nothing is written"
token=$(openssl rand -hex 12)
byhand refused-by-the-store "$fw" tamper --measurement "$tampered" --operator demo-operator --request-id bad-token
token=$operator_token
sleep 2
[ "$rc" = 1 ] && [ "$(result | jq -r '[.status, .code] | join(" ")')" = "503 HOOK-STEP-UNAVAILABLE" ] \
  && result | jq -e '.detail | test("TAMPER_CLIENT_CMD ended with status")' >/dev/null \
  && grep -q '"holder":"scenario-tamper:bad-token"' "$work/byhand.out" && untouched && [ "$(forwards)" = 1 ]
check $? "refused by the store: with a token the store does not know, the worker took the Lease first, could not read the client, called no publisher and answered 503; the list, its write count and the lock are as before and the Lease is released" \
  "exit $rc, $(result | jq -c '{status, code, detail}' 2>/dev/null | cut -c1-400), set $(published), lease '$(lease_holder)', locked $(locked)"

step "The live writer holds the Lease, in zone B"
writer before
grep -q '"event":"lease"' "$out/writer-before.jsonl" && [ "$(lease_holder)" = train-writer-kind ]
check $? "writer: scripts/train-writer/writer.py took the Lease $lease in zone B (its own lease record, 120 s); it is the live holder the worker finds" \
  "holder $(lease_holder), log $(tr '\n' ' ' <"$out/writer-before.jsonl" | cut -c1-300)"

step "An interrupt before the write: by-hand.sh tamper, stopped while it waits out the live writer"
set_before=$(published); writes_before=$(writes)
byhand_interrupted interrupted-before-the-write '"step":"lease","status":"succeeded"' \
  tamper --measurement "$tampered" --operator demo-operator --request-id tamper-0 --yes
sleep 2
grep -q '"holder":"scenario-tamper:tamper-0"' "$work/byhand.out" && [ "$rc" != 0 ] && [ "$(published)" = "$set_before" ] && [ "$(writes)" = "$writes_before" ] \
  && [ -z "$(lease_holder)" ] && [ "$(locked)" = false ] && [ "$(forwards)" = 1 ]
check $? "interrupted before the write: a tamper stopped by an interrupt after it took the Lease from the live writer and before its write leaves the list as it was, with no write, the Lease without a holder, no lock on this machine and no forward" \
  "exit $rc, set $(published), writes $(( $(writes) - writes_before )), lease '$(lease_holder)', locked $(locked), forwards $(forwards)"
writer retaken   # the writer's next pass takes the free Lease, and is the live holder again

step "Tamper, by hand: by-hand.sh tamper"
set_before=$(published); writes_before=$(writes); t_tamper=$(now)
byhand tamper "$fw" tamper --measurement "$tampered" --operator demo-operator --subject sub-demo-operator --request-id tamper-1
tamper_job=$(job)
echo "$tamper_job" >"$out/job-tamper.json"
[ "$rc" = 0 ] && jq -e --arg v "$tampered" --arg b "$baseline_b" --argjson q "$quiet" '.result.ok and .result.data.readBack.values == [$v] and .result.data.baseline.values == [$b]
  and .result.data.lease.held and .result.data.lease.replaced == "train-writer-kind" and .result.data.lease.replacedWasLive and .result.data.lease.quietSeconds == $q
  and ([.events[].step] | index("lease") < index("baseline") and index("baseline") < index("publish")) and ([.events[] | select(.step == "cache-expiry" and .status == "succeeded")] | length == 1)' <<<"$tamper_job" >/dev/null
check $? "tamper: run from this machine, the worker held the baseline to the record and to the verifier's own record of a new channel, took the Lease from the live writer in zone B by compare-and-swap, waited $quiet s, replaced the whole set through the publisher over the forward, read the tampered value back alone, waited the cache window ($hook_ttl s here; 300 s on the zones) and read it again" \
  "exit $rc, $(jq -c '{result: .result | {ok, code, detail, lease: .data.lease}, steps: [.events[] | .step + ":" + .status]}' <<<"$tamper_job" 2>/dev/null | cut -c1-900)"
[ "$(published)" = "[\"$tampered\"]" ] && [ "$(( $(writes) - writes_before ))" = 1 ] && [ "$(lease_holder)" = scenario-tamper:tamper-1 ] && [ "$(locked)" = true ] && [ "$(forwards)" = 1 ]
check $? "tamper: the public trust list holds the tampered value alone for zone B's gateway, after exactly one write; the Lease in zone B names the scenario, the scenario lock is held on this machine and no forward of by-hand.sh is left" \
  "set $(published), writes $(( $(writes) - writes_before )), lease $(lease_holder), locked $(locked), forwards $(forwards)"
set_before=$(published); writes_before=$(writes); holder_before=$(lease_holder)
byhand second-tamper "$fw" tamper --measurement "$baseline_b" --operator demo-operator --request-id tamper-2
[ "$rc" = 2 ] && grep -q '^no  this machine already holds a tamper: restore it first' "$work/byhand.out" && [ -z "$(result)" ] \
  && [ "$(published)" = "$set_before" ] && [ "$(writes)" = "$writes_before" ] && [ "$(lease_holder)" = "$holder_before" ] && [ "$(locked)" = true ]
check $? "second tamper: a tamper before the restore ends before the worker runs, naming the tamper this machine holds; the tampered value, the Lease and the lock stay" \
  "exit $rc: $(grep -E '^no  |^by-hand' "$out/by-hand-second-tamper.txt" | tr '\n' '|' | cut -c1-500)"
writes_before=$(writes)
writer during; writer_rc=$?
[ "$writer_rc" = 0 ] && [ "$(jq -r 'select(.event == "not-leader") | .event' "$out/writer-during.jsonl" | head -1)" = not-leader ] \
  && grep -q 'scenario-tamper:tamper-1' "$out/writer-during.jsonl" && [ "$(writes)" = "$writes_before" ] && [ "$(lease_holder)" = scenario-tamper:tamper-1 ]
check $? "writer: during the scenario a pass of writer.py ends with not-leader, naming the scenario as the holder; it wrote nothing and the Lease is still the scenario's" \
  "exit $writer_rc, log $(tr '\n' ' ' <"$out/writer-during.jsonl" | cut -c1-300), lease $(lease_holder)"

step "The run: a new channel from zone A to zone B"
t=$(now); sleep 1; n=tampered-$(nonce)
result_call=$(call a "$n"); echo "zone a -> zone b, tampered value published: $result_call" | tee -a "$out/calls.txt"
sleep 3
ref=$(decisions a egress "$t" | jq -c 'select(.decision == "refused")' | tail -1)
est=$(decisions a egress "$t" | jq -c 'select(.decision == "established")' | tail -1)
echo "$ref" >"$out/refused-tampered.json"
[[ "$result_call" != 200\ * ]] && [ -z "$est" ] \
  && jq -e '.reason == "atls: peer rejected by verifier" and .code == "CHAN-MEASUREMENT-MISMATCH" and .peer == "spiffe://zone-b/gateway"' <<<"$ref" >/dev/null
check $? "refused: the next A -> B call got no answer, and zone A's egress recorded refused CHAN-MEASUREMENT-MISMATCH (atls: peer rejected by verifier) for spiffe://zone-b/gateway and no channel" \
  "result $result_call, refused $ref, established $est"
told=$(decisions b ingress "$t" | jq -c 'select(.decision == "refused")' | tail -1)
est=$(decisions b ingress "$t" | jq -c 'select(.decision == "established")' | tail -1)
echo "$told" >"$out/refused-tampered-b-ingress.json"
[ "$(echo_has "$n")" = 0 ] && [ -z "$est" ] && jq -e '.reason == "atls: peer not attested"' <<<"$told" >/dev/null
check $? "no application traffic: zone B's echo logged nothing of the call, and zone B's ingress recorded refused (atls: peer not attested) and no channel" \
  "echo lines $(echo_has "$n"), refused $told, established $est"

step "Restore, by hand, by another operator: by-hand.sh restore"
set_before=$(published); writes_before=$(writes)
byhand restore "$fw" restore --operator other-operator --subject sub-other-operator --request-id restore-1
restore_job=$(job)
echo "$restore_job" >"$out/job-restore.json"
[ "$rc" = 0 ] && jq -e --arg b "$baseline_b" '.result.ok and .result.data.restored and .result.data.readBack.values == [$b]
  and .result.data.probe.decision == "established" and .result.data.probe.train.expectedCount == 1
  and .result.data.restoredBy == "other-operator" and .result.data.takenOver == true' <<<"$restore_job" >/dev/null \
  && [ "$(jq -c '[.holder.preferredUsername, .restore.restoredBy, .restore.takenOver]' "$state/runs/tamper-1.json" 2>/dev/null)" = '["demo-operator","other-operator",true]' ]
check $? "restore: another operator's restore put the baseline back through the same publisher and read it back alone; after the cache window the worker's probe opened a channel through zone A's kubeconfig and zone A's egress recorded established under it; the run's record names both operators and says the lock was taken over" \
  "exit $rc, $(jq -c '{result: .result | {ok, code, detail, restoredBy: .data.restoredBy, takenOver: .data.takenOver, probe: .data.probe}, steps: [.events[] | .step + ":" + .status]}' <<<"$restore_job" 2>/dev/null | cut -c1-900)"
[ "$(published)" = "[\"$baseline_b\"]" ] && [ "$(( $(writes) - writes_before ))" = 1 ] && [ -z "$(lease_holder)" ] && [ "$(locked)" = false ] && [ "$(forwards)" = 1 ]
check $? "restore: the public list holds the baseline alone after exactly one write; the Lease in zone B has no holder, the scenario lock is free and no forward of by-hand.sh is left" \
  "set $(published), writes $(( $(writes) - writes_before )), lease '$(lease_holder)', locked $(locked), forwards $(forwards)"
t=$(now); sleep 1; n=restored-$(nonce)
result_call=$(call a "$n"); echo "zone a -> zone b, baseline restored: $result_call" | tee -a "$out/calls.txt"
sleep 3
est=$(decisions a egress "$t" | jq -c 'select(.decision == "established")' | tail -1)
echo "$est" >"$out/established-restored.json"
[[ "$result_call" == 200\ * ]] && [[ "$result_call" == *"$n"* ]] && [ "$(echo_has "$n")" -ge 1 ] && jq -e '.train.expectedCount == 1' <<<"$est" >/dev/null
check $? "channel working again: the next A -> B call was answered 200 by zone B's echo over a channel TRAIN accepted" "result $result_call, egress $est"

step "An interrupt after the write, and the restore that follows"
writes_before=$(writes)
byhand_interrupted interrupted-after-the-write '"step":"cache-expiry","status":"running"' \
  tamper --measurement "$tampered" --operator demo-operator --request-id tamper-3 --yes
sleep 2
[ "$rc" != 0 ] && [ "$(published)" = "[\"$tampered\"]" ] && [ "$(( $(writes) - writes_before ))" = 1 ] && [ "$(lease_holder)" = scenario-tamper:tamper-3 ] \
  && [ "$(held)" = tampered ] && [ "$(forwards)" = 1 ]
check $? "interrupted after the write: a tamper stopped by an interrupt inside the cache window leaves the tampered value published, the Lease naming the scenario and the tamper recorded on this machine, and no forward" \
  "exit $rc, set $(published), writes $(( $(writes) - writes_before )), lease '$(lease_holder)', held '$(held)', forwards $(forwards)"
writes_before=$(writes)
byhand restore-after-the-interrupt "$fw" restore --operator demo-operator --request-id restore-3
restore3_job=$(job)
[ "$rc" = 0 ] && jq -e --arg b "$baseline_b" '.result.ok and .result.data.restored and .result.data.readBack.values == [$b] and .result.data.probe.decision == "established"' <<<"$restore3_job" >/dev/null \
  && [ "$(published)" = "[\"$baseline_b\"]" ] && [ "$(( $(writes) - writes_before ))" = 1 ] && [ -z "$(lease_holder)" ] && [ "$(locked)" = false ] && [ "$(forwards)" = 1 ]
check $? "restore after the interrupt: the restore put the baseline back with one write and read it back alone, its probe opened a channel that zone A's egress recorded established, the Lease has no holder and the lock is free" \
  "exit $rc, $(jq -c '{result: .result | {ok, code, detail, probe: .data.probe.decision}}' <<<"$restore3_job" 2>/dev/null | cut -c1-500), set $(published), lease '$(lease_holder)', locked $(locked)"

writer after
grep -q '"event":"lease"' "$out/writer-after.jsonl" && [ "$(lease_holder)" = train-writer-kind ]
check $? "writer: after the restore the next pass of writer.py takes the Lease again" "holder $(lease_holder), log $(tr '\n' ' ' <"$out/writer-after.jsonl" | cut -c1-300)"

step "The client: when it was read, by whom, and what is left of it on this machine"
reads=$(jq -cs 'group_by(.holder) | map({(.[0].holder): length}) | add // {}' "$out/client-reads.jsonl" 2>/dev/null)
[ "$reads" = '{"scenario-tamper:bad-token":1,"scenario-tamper:tamper-1":3,"scenario-tamper:tamper-3":3}' ]
check $? "under the Lease: each of the 7 calls into the secret store was made while the writer's Lease named the scenario that made it (the baseline's check and the write of each tamper, the write of each restore, and the one the store refused); none before a Lease was taken, none after it was released" \
  "the Lease's holder at each call: $reads"
audit >"$out/store-audit.jsonl"
served=$(jq -cs '[.[] | select(.error == null and .operation == "read")] | {reads: length, policies: (map(.policies) | unique)}' "$out/store-audit.jsonl" 2>/dev/null)
[ "$served" = '{"reads":6,"policies":[["default","tamper-operator"]]}' ]
check $? "the store's own record: its audit log holds 6 answered reads of secret/train/tspa-client, all with the operator's policy, and no other; the refused token read nothing" \
  "audit: $served, refused $(jq -cs '[.[] | select(.error != null)] | length' "$out/store-audit.jsonl" 2>/dev/null)"
left=0
if grep -rqF -e "$secret" -e "$operator_token" -e "$bao_root" "$state" "$work" 2>/dev/null; then left=1; fi
[ "$left" = 0 ]
check $? "nothing kept: neither the client's secret nor a token of the store is in a file of the worker's state directory or of this script's working directory" \
  "found under $state or $work"

# --- records ----------------------------------------------------------------------------------------------
for z in a b; do for role in egress ingress; do decisions "$z" "$role" "$started" >"$out/decisions-$z-$role.jsonl"; done; done
k b -n ztd-data logs deploy/ztd-echo -c echo --since-time="$started" 2>/dev/null | grep -E 'accepted-|tampered-|restored-' >"$out/echo-b.log" || true
cp "$state/calls.jsonl" "$out/hook-calls.jsonl" 2>/dev/null || true
for run in tamper-1 tamper-3; do cp "$state/runs/$run.json" "$out/hook-run-$run.json" 2>/dev/null || true; done
tspa_log | jq -c 'select(.method != "GET") | {ts: (.ts // .time // null), method, path, status}' >"$out/tspa-writes.jsonl" 2>/dev/null || true
k b -n ztd-train-writer get lease "$lease" -o json | jq '{spec, resourceVersion: .metadata.resourceVersion}' >"$out/lease-after.json" 2>/dev/null || true
# Nothing of the run's secret may be in the record.
# The records name no path of the machine that ran the proof.
python3 - "$out" "$dir=<kept run>" "$work=<work>" "$root=<repository>" "$HOME=<home>" <<'PY'
import pathlib, sys
pairs = [a.split("=", 1) for a in sys.argv[2:]]
for f in pathlib.Path(sys.argv[1]).rglob("*"):
    if not f.is_file():
        continue
    try:
        text = f.read_text()
    except UnicodeDecodeError:
        continue
    new = text
    for old, to in pairs:
        new = new.replace(old, to)
    if new != text:
        f.write_text(new)
PY
leaked=0
if grep -rqF -e "$secret" -e "$operator_token" -e "$bao_root" "$out"; then leaked=1; fi
[ "$leaked" = 0 ]
check $? "the record holds neither the client's secret nor a token of the store" "one of them was found under $out"
jq -n --arg started "$started" --arg ended "$(now)" --arg commit "$commit" --argjson dirty "$([ -z "$(git status --porcelain)" ] && echo false || echo true)" \
  --argjson ttl "$ttl" --argjson hook_ttl "$hook_ttl" --argjson quiet "$quiet" --arg fw "$fw" --arg t_tamper "$t_tamper" --arg store "$OPENBAO_IMAGE" \
  --argjson run "$(jq '{kubernetes, kind_node_image, platform, images, commit}' "$dir/environment.json")" --argjson failures "$failures" '
  {proof: "train-tamper-by-hand", started: $started, ended: $ended, commit: $commit, dirty: $dirty,
   framework: $fw, gateway_cache_seconds: $ttl, hook_cache_wait_seconds: $hook_ttl, zones_cache_seconds: 300,
   lease_quiet_seconds: $quiet, tamper_called: $t_tamper, kept_run: $run, secret_store_image: $store, failures: $failures}' >"$out/environment.json"
echo
if [ "$failures" = 0 ]; then echo "verdict: all checks passed" | tee -a "$out/verdict.txt"
else echo "verdict: $failures check(s) failed" | tee -a "$out/verdict.txt"; fi
exit "$failures"
