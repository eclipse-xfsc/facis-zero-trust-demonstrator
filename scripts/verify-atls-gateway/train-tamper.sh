#!/usr/bin/env bash
# The tampered-measurement scenario (docs/scenarios.md) on the two kind zones a
# `KEEP=1 scripts/verify-atls-gateway/verify.sh --kind --out DIR` leaves behind: zone A's attested
# gateway checks every peer against TRAIN at the handshake (the `train` block, docs/train-resolve.md),
# and the published measurement of zone B's gateway is replaced under it.
#
#   resolver   the TSPA and TCR stand-ins (scripts/train-publish/fake_tspa.py,
#              scripts/train-resolve/fake_tcr.py) as one pod, ztd-mgmt/tcr in zone A, under the
#              umbrella lane atls-gateway-to-tcr's labels and account; nothing of the zones' own TRAIN.
#              A kept run that already carries the `train` block has its own resolver in each zone
#              (deploy/ztd-tcr): zone A's is removed first, zone B's stays and holds zone A's gateway
#   baseline   zone B's gateway measurement, `attestation-provision record` over
#              deployment/attestation/zone-b.json (the TemplateHash), published by
#              scripts/train-publish/publish.sh through a port-forward
#   train on   zone A's ztd-atls-gateway upgraded through scripts/install-zone with
#              train {tcr: http://tcr.ztd-mgmt.svc.cluster.local:8087, ttlSeconds: TTL}
#   accepted   an A -> B call is answered 200, the echo in zone B logs it, and zone A's egress records
#              `established` with the TRAIN entry (expectedCount 1); a B -> A call is answered too, and
#              zone A's ingress, which checks the same peer, records the same entry
#   tamper     zone B's set replaced by a digest outside it (publish.sh prune), read back; after the
#              TTL the next A -> B call gets no 200, zone A's egress records `refused`
#              CHAN-MEASUREMENT-MISMATCH for spiffe://zone-b/gateway, and zone B's echo has no line of
#              that call; a B -> A call is refused the same way at zone A's ingress, and zone A's echo
#              has no line of it; zone B's ingress and egress, the ends zone A refused, record `refused`
#              (atls: peer not attested) and no channel: zone A's handshake-complete message said failure
#   restore    the baseline set back (prune), after the TTL the next A -> B call is answered 200
#
#   scripts/verify-atls-gateway/train-tamper.sh --out DIR
#       DIR is the kept run's directory (its kubeconfig-a/b, zone-a.yaml, environment.json); the records
#       go to DIR/train-tamper/. TTL (default 10) is the gateway's cache window in seconds.
#
# Only for the kept kind clusters. Before anything is written or changed the script refuses (125) unless
# DIR is a verify-atls-gateway run's and, for each zone, kubeconfig-<zone> has the context
# kind-ztd-atls-<zone> and every node the API server lists is that kind cluster's (its provider ID). It
# refuses too when a resolver named ztd-tcr is managed by Helm: that one is a zone's own
# (deployment/helm/tcr), under the label this scenario's pod carries, and not this script's to remove.
#
# Needs kubectl, helm 4, jq, go, curl, openssl, python3 with PyYAML, sha256sum. Leaves zone A's gateway
# with the train block on and the stand-in pod running; the clusters are the caller's to remove.
# Exit status: the number of failed checks; 125 refused or the set-up failed.
# Each check passes the status of the condition just before it (SC2319).
# shellcheck disable=SC2319
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env

die() { echo "train-tamper: $*" >&2; exit 125; }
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
out=$dir/train-tamper
[ ! -e "$out" ] || die "$out exists"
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
    || die "refused: zone $z's Helm releases could not be read"
  [ -z "$releases" ] || die "refused: zone $z has a Helm release named ztd-tcr"
done

ttl=${TTL:-10}
mkdir -p "$out"
work=$(mktemp -d)
pf=""
# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() { [ -z "$pf" ] || kill "$pf" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT

step() { echo; echo "== $*"; }
failures=0
check() { # STATUS NAME DETAIL
  if [ "$1" -eq 0 ]; then echo "PASS  $2" | tee -a "$out/verdict.txt"
  else echo "FAIL  $2: $3" | tee -a "$out/verdict.txt"; failures=$((failures + 1)); fi
}
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
fw=train-tamper.kind.local
tcr=http://tcr.ztd-mgmt.svc.cluster.local:8087

# --- 1. the records -----------------------------------------------------------------------------------
step "Zone B's gateway measurement record, from deployment/attestation/zone-b.json, and a tampered value"
scripts/attestation-provision/sign.sh --build-tools "$work/bin" >/dev/null
gateway_ref="kind-registry-atls:5000/atls-gateway@$(jq -r '.images["atls-gateway"]' "$dir/environment.json")"
commit=$(git rev-parse HEAD)
# Only zone A's resolver is this scenario's, so only zone B's gateway is published to it; both of zone
# A's roles have it as peer.
"$work/bin/attestation-provision" record --zone deployment/attestation/zone-b.json --component atls-gateway \
  --image "$gateway_ref" --identity spiffe://zone-b/gateway --commit "$commit" >"$out/record-b-baseline.json" \
  || die "attestation-provision record failed"
# Zone A's own, which the upgrade of its gateway below publishes: an attested endpoint is not deployed without.
"$work/bin/attestation-provision" record --zone deployment/attestation/zone-a.json --component atls-gateway \
  --image "$gateway_ref" --identity spiffe://zone-a/gateway --commit "$commit" >"$work/record-a.json" \
  || die "attestation-provision record failed"
tampered=$(printf 'facis-ztd train-tamper %s' "$(openssl rand -hex 8)" | sha256sum | cut -c1-64)
jq --arg v "$tampered" '.measurement.value = $v' "$out/record-b-baseline.json" >"$out/record-b-tampered.json"
baseline_b=$(jq -r .measurement.value "$out/record-b-baseline.json")
echo "zone b baseline ${baseline_b:0:16}…, tampered ${tampered:0:16}…"

# --- 2. the resolver in zone A ------------------------------------------------------------------------
step "The TSPA and TCR stand-ins in zone A (ztd-mgmt/tcr, the lane atls-gateway-to-tcr's labels and account)"
# The kept run's own resolver, when it has one, carries the label this scenario's pod carries: with
# both, the Service and a port-forward by Deployment reach either pod. It goes before this one comes.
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
          command: [python3, /app/fake_tspa.py, --bind, 127.0.0.1, --port, "16003", --log, /logs/tspa.jsonl]
          env:
            - {name: PYTHONDONTWRITEBYTECODE, value: "1"}
            - {name: FAKE_TSPA_SECRET, valueFrom: {secretKeyRef: {name: train-standins, key: secret}}}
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
EOF
k a -n ztd-mgmt rollout status deploy/tcr --timeout=300s >/dev/null || die "zone A: the stand-in pod is not ready"

port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
k a -n ztd-mgmt port-forward deploy/tcr "$port:16003" >"$work/port-forward.log" 2>&1 &
pf=$!
for _ in $(seq 1 30); do curl -sf -m 2 -o /dev/null "http://127.0.0.1:$port/tspa-service/actuator/health" && break; sleep 1; done
export TSPA_URL="http://127.0.0.1:$port/tspa-service" TSPA_FRAMEWORK=$fw
export OIDC_TOKEN_URL="http://127.0.0.1:$port/realms/test/protocol/openid-connect/token" OIDC_CLIENT_ID=publisher OIDC_CLIENT_SECRET=$secret
# The list's creation, as the operator's step before any publication (the stand-in's fixed test token).
code=$(curl -sS -o /dev/null -w '%{http_code}' -X PUT -H 'Authorization: Bearer enrolltf-token' -H 'Content-Type: application/json' \
  --data-binary '{"TrustServiceStatusList":{"FrameworkInformation":{"FrameworkName":{"Name":"'"$fw"'"}}}}' "$TSPA_URL/tspa/v1/init/json/$fw/trust-list")
[ "$code" = 200 ] || [ "$code" = 201 ] || die "the trust list was not created ($code)"
# publish ACTION RECORD: publish.sh, its event line kept; rc set.
rc=0
publish() {
  rc=0
  scripts/train-publish/publish.sh "$1" --record "$2" --out "$out/publish" >>"$out/publish.txt" 2>&1 || rc=$?
}
# published: the TEEM-sha256 values the public list holds for zone B's gateway.
published() {
  curl -sS -m 10 "$TSPA_URL/tspa/v1/$fw/trust-list" | jq -c '[.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider[]?
    | select(any(.TSPServices.TSPService[]?; .ServiceTypeIdentifier == "spiffe://zone-b/gateway"))
    | .TSPInformation.TSPCertificationList.TSPCertification[]? | select(.Type == "TEEM-sha256") | .Value]'
}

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
sleep 5

# --- 4. the calls -----------------------------------------------------------------------------------------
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
echo_has() { echo_in b "$1"; }
echo_in() { k "$1" -n ztd-data logs deploy/ztd-echo -c echo --since-time="$started" 2>/dev/null | grep -c -- "$2" || true; }
nonce() { openssl rand -hex 6; }
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

step "Accepted: the published baseline"
t=$(now); sleep 1; n=accepted-$(nonce)
result=$(call a "$n"); echo "zone a -> zone b, baseline published: $result" | tee -a "$out/calls.txt"
sleep 3
est=$(decisions a egress "$t" | jq -c 'select(.decision == "established")' | tail -1)
echo "$est" >"$out/established-accepted.json"
[[ "$result" == 200\ * ]] && [[ "$result" == *"$n"* ]] && [ "$(echo_has "$n")" -ge 1 ] \
  && jq -e '.peer == "spiffe://zone-b/gateway" and .reason == "mutual_attestation" and .train.expectedCount == 1 and (.train.entryUUID | length > 0)' <<<"$est" >/dev/null
check $? "accepted: with zone B's baseline published, the A -> B call was answered 200 by zone B's echo (which logged it), and zone A's egress recorded established with the TRAIN entry (expectedCount 1): the published TemplateHash equals the measurement the gateway extracted from zone B's evidence" \
  "result $result, echo lines $(echo_has "$n"), egress $est"
t=$(now); sleep 1; n=control-$(nonce)
result=$(call b "$n"); echo "zone b -> zone a, baseline published: $result" | tee -a "$out/calls.txt"
sleep 3
est=$(decisions a ingress "$t" | jq -c 'select(.decision == "established")' | tail -1)
[[ "$result" == 200\ * ]] && [[ "$result" == *"$n"* ]] && jq -e '.peer == "spiffe://zone-b/gateway" and .train.expectedCount == 1' <<<"$est" >/dev/null
check $? "accepted: the B -> A call was answered 200, and zone A's ingress recorded established with the TRAIN entry of its peer, zone B's gateway" "result $result, ingress $est"

step "Tamper: zone B's published set replaced by a digest outside it"
publish prune "$out/record-b-tampered.json"
set_after=$(published)
echo "zone b published set after the tamper: $set_after" | tee -a "$out/calls.txt"
[ "$rc" = 0 ] && [ "$set_after" = "[\"$tampered\"]" ]
check $? "tamper: the set of zone B's gateway was replaced by the tampered value alone, read back from the public list" "publish.sh exit $rc, set $set_after"
sleep $((ttl + 2))   # the gateway's cache window
t=$(now); sleep 1; n=tampered-$(nonce)
result=$(call a "$n"); echo "zone a -> zone b, tampered value published: $result" | tee -a "$out/calls.txt"
sleep 3
ref=$(decisions a egress "$t" | jq -c 'select(.decision == "refused")' | tail -1)
est=$(decisions a egress "$t" | jq -c 'select(.decision == "established")' | tail -1)
echo "$ref" >"$out/refused-tampered.json"
[[ "$result" != 200\ * ]] && [ "$(echo_has "$n")" = 0 ] && [ -z "$est" ] \
  && jq -e '.reason == "atls: peer rejected by verifier" and .code == "CHAN-MEASUREMENT-MISMATCH" and .peer == "spiffe://zone-b/gateway"' <<<"$ref" >/dev/null
check $? "tamper: the next A -> B call got no answer, zone A's egress recorded refused CHAN-MEASUREMENT-MISMATCH (atls: peer rejected by verifier) for spiffe://zone-b/gateway and no channel, and zone B's echo logged nothing of the call" \
  "result $result, echo lines $(echo_has "$n"), refused $ref, established $est"
# Zone B's ingress verified zone A's genuine gateway; it refuses only because zone A's
# handshake-complete message said the attestation failed (docs/attested-channel.md, ZT-32).
told=$(decisions b ingress "$t" | jq -c 'select(.decision == "refused")' | tail -1)
est=$(decisions b ingress "$t" | jq -c 'select(.decision == "established")' | tail -1)
echo "$told" >"$out/refused-tampered-b-ingress.json"
[ -z "$est" ] && jq -e '.reason == "atls: peer not attested"' <<<"$told" >/dev/null
check $? "tamper: zone B's ingress, the peer zone A refused, was told so on the wire: it recorded refused (atls: peer not attested, from zone A's failed handshake-complete message) and no channel" \
  "refused $told, established $est"
t=$(now); sleep 1; n=reverse-tampered-$(nonce)
result=$(call b "$n"); echo "zone b -> zone a, zone B's value tampered: $result" | tee -a "$out/calls.txt"
sleep 3
ref=$(decisions a ingress "$t" | jq -c 'select(.decision == "refused")' | tail -1)
echo "$ref" >"$out/refused-tampered-ingress.json"
[[ "$result" != 200\ * ]] && [ "$(echo_in a "$n")" = 0 ] \
  && jq -e '.code == "CHAN-MEASUREMENT-MISMATCH" and .peer == "spiffe://zone-b/gateway"' <<<"$ref" >/dev/null
check $? "tamper: a B -> A call got no answer either: zone A's ingress, checking the same peer, recorded refused CHAN-MEASUREMENT-MISMATCH for spiffe://zone-b/gateway, and zone A's echo logged nothing of it" \
  "result $result, echo lines $(echo_in a "$n"), refused $ref"
told=$(decisions b egress "$t" | jq -c 'select(.decision == "refused")' | tail -1)
est=$(decisions b egress "$t" | jq -c 'select(.decision == "established")' | tail -1)
echo "$told" >"$out/refused-tampered-b-egress.json"
[ -z "$est" ] && jq -e '.reason == "atls: peer not attested"' <<<"$told" >/dev/null
check $? "tamper: zone B's egress was told the same on the wire: it recorded refused (atls: peer not attested) and no channel" \
  "refused $told, established $est"

step "Restore: the baseline set back"
publish prune "$out/record-b-baseline.json"
set_after=$(published)
echo "zone b published set after the restore: $set_after" | tee -a "$out/calls.txt"
sleep $((ttl + 2))
t=$(now); sleep 1; n=restored-$(nonce)
result=$(call a "$n"); echo "zone a -> zone b, baseline restored: $result" | tee -a "$out/calls.txt"
sleep 3
est=$(decisions a egress "$t" | jq -c 'select(.decision == "established")' | tail -1)
echo "$est" >"$out/established-restored.json"
[ "$rc" = 0 ] && [ "$set_after" = "[\"$baseline_b\"]" ] && [[ "$result" == 200\ * ]] && [[ "$result" == *"$n"* ]] \
  && [ "$(echo_has "$n")" -ge 1 ] && jq -e '.train.expectedCount == 1' <<<"$est" >/dev/null
check $? "restore: with the baseline back in the list, the next A -> B call was answered 200 by zone B's echo over a channel TRAIN accepted" \
  "publish.sh exit $rc, set $set_after, result $result, egress $est"

# --- records ----------------------------------------------------------------------------------------------
for z in a b; do for role in egress ingress; do decisions "$z" "$role" "$started" >"$out/decisions-$z-$role.jsonl"; done; done
k b -n ztd-data logs deploy/ztd-echo -c echo --since-time="$started" 2>/dev/null | grep -E 'accepted-|control-|tampered-|restored-' >"$out/echo-b.log" || true
k a -n ztd-data logs deploy/ztd-echo -c echo --since-time="$started" 2>/dev/null | grep -E 'control-|tampered-' >"$out/echo-a.log" || true
k a -n ztd-mgmt exec deploy/tcr -c tcr -- cat /logs/tcr.jsonl >"$out/tcr.jsonl" 2>/dev/null || true
cp "$out/publish/publications.jsonl" "$out/publications.jsonl" 2>/dev/null || true
rm -rf "$out/publish"
jq -n --arg started "$started" --arg ended "$(now)" --arg commit "$commit" \
  --argjson dirty "$([ -z "$(git status --porcelain)" ] && echo false || echo true)" --arg python "$PYTHON_IMAGE" \
  --arg gateway "$gateway_ref" --argjson ttl "$ttl" --argjson failures "$failures" \
  '{proof: "verify-atls-gateway/train-tamper", started: $started, ended: $ended, commit: $commit, dirty: $dirty,
    python_image: $python, gateway_image: $gateway, ttl_seconds: $ttl, failures: $failures}' >"$out/environment.json"
if [ "$failures" -eq 0 ]; then echo "verdict: all checks passed" | tee -a "$out/verdict.txt"
else echo "verdict: $failures check(s) failed" | tee -a "$out/verdict.txt"; fi
exit "$failures"
