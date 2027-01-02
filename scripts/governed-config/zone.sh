#!/usr/bin/env bash
# The trust-zone consumer of the local IF-06 proof: zone A's attested gateway, whose TRAIN check
# resolves every peer under the trust-scheme pointers of its `train` block (train.pointers,
# docs/train-resolve.md "WithPointers"). On the two kind zones a
# `KEEP=1 scripts/verify-atls-gateway/verify.sh --kind --out DIR` leaves behind:
#
#   setup        the TSPA and TCR stand-ins in zone A (as scripts/verify-atls-gateway/train-tamper.sh
#                runs them), with two trust frameworks behind the pointers zone-a and zone-b. Each
#                zone's list holds its own gateway's measurement record (attestation-provision record,
#                published by scripts/train-publish/publish.sh).
#   apply ZONE   zone A's gateway upgraded through scripts/install-zone with train.pointers [ZONE];
#                waits for both roles to roll out.
#   probe        one A -> B call through zone A's egress; prints one JSON line: the pointers the
#                running egress has, the pointers of the TCR lookup the call caused, the egress
#                decision record and the HTTP status.
#
#   ATLS_DIR=<kept run dir> scripts/governed-config/zone.sh setup|apply ZONE|probe
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env
dir=${ATLS_DIR:?set ATLS_DIR to the kept verify-atls-gateway run}
k() { local z=$1; shift; kubectl --kubeconfig "$dir/kubeconfig-$z" "$@"; }
tcr=http://tcr.ztd-mgmt.svc.cluster.local:8087
ttl=${TTL:-1}   # the gateway's cache window: short, so each probe causes its own lookup
# Refuse unless both kubeconfigs reach the kept kind zones, and the resolver is not a zone's own
# (Helm-managed): as scripts/verify-atls-gateway/train-tamper.sh checks before any change.
guard() {
  local z context nodes node id owner
  for z in a b; do
    context=$(k "$z" config current-context 2>/dev/null) || context=""
    [ "$context" = "kind-ztd-atls-$z" ] || { echo "zone.sh: refused: kubeconfig-$z has the context '${context:-none}'" >&2; exit 125; }
    nodes=$(k "$z" get nodes -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.spec.providerID}{"\n"}{end}') \
      && [ -n "$nodes" ] || { echo "zone.sh: refused: zone $z's nodes unreadable" >&2; exit 125; }
    while read -r node id; do
      [[ "$id" =~ ^kind://[a-z]+/ztd-atls-$z/ ]] || { echo "zone.sh: refused: $node is not of kind cluster ztd-atls-$z" >&2; exit 125; }
    done <<<"$nodes"
  done
  owner=$(k a -n ztd-mgmt get deployment ztd-tcr tcr --ignore-not-found \
    -o jsonpath='{range .items[*]}{.metadata.labels.app\.kubernetes\.io/managed-by}{.metadata.annotations.meta\.helm\.sh/release-name}{end}') \
    || { echo "zone.sh: refused: zone A's resolver could not be read" >&2; exit 125; }
  [ -z "$owner" ] || { echo "zone.sh: refused: zone A's resolver is managed by $owner" >&2; exit 125; }
  local releases
  releases=$(k a get secrets --all-namespaces -l owner=helm,name=ztd-tcr -o name) \
    || { echo "zone.sh: refused: zone A's Helm releases could not be read" >&2; exit 125; }
  [ -z "$releases" ] || { echo "zone.sh: refused: zone A has a Helm release named ztd-tcr" >&2; exit 125; }
}
framework() { echo "$1.train.kind.local"; }   # pointer zone-x -> framework zone-x.train.kind.local
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

setup() {
  local out=$dir/zone-select work secret port pf code z
  mkdir -p "$out"; work=$(mktemp -d)
  scripts/attestation-provision/sign.sh --build-tools "$work/bin" >/dev/null
  local gateway_ref commit
  gateway_ref="kind-registry-atls:5000/atls-gateway@$(jq -r '.images["atls-gateway"]' "$dir/environment.json")"
  commit=$(git rev-parse HEAD)
  for z in a b; do
    "$work/bin/attestation-provision" record --zone "deployment/attestation/zone-$z.json" --component atls-gateway \
      --image "$gateway_ref" --identity "spiffe://zone-$z/gateway" --commit "$commit" >"$out/record-$z.json"
  done
  if k a -n ztd-mgmt get deployment ztd-tcr >/dev/null 2>&1; then
    k a -n ztd-mgmt delete deployment ztd-tcr --cascade=foreground --wait --timeout=120s >/dev/null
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
                    --pointer, "zone-a=$(framework zone-a)", --pointer, "zone-b=$(framework zone-b)", --log, /logs/tcr.jsonl]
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
  k a -n ztd-mgmt rollout status deploy/tcr --timeout=300s >/dev/null
  port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
  k a -n ztd-mgmt port-forward deploy/tcr "$port:16003" >"$work/pf.log" 2>&1 &
  pf=$!
  trap 'kill $pf 2>/dev/null || true; rm -rf "$work"' RETURN
  for _ in $(seq 1 30); do curl -sf -m 2 -o /dev/null "http://127.0.0.1:$port/tspa-service/actuator/health" && break; sleep 1; done
  export TSPA_URL="http://127.0.0.1:$port/tspa-service"
  export OIDC_TOKEN_URL="http://127.0.0.1:$port/realms/test/protocol/openid-connect/token" OIDC_CLIENT_ID=publisher OIDC_CLIENT_SECRET=$secret
  for z in a b; do
    export TSPA_FRAMEWORK; TSPA_FRAMEWORK=$(framework "zone-$z")
    code=$(curl -sS -o /dev/null -w '%{http_code}' -X PUT -H 'Authorization: Bearer enrolltf-token' -H 'Content-Type: application/json' \
      --data-binary '{"TrustServiceStatusList":{"FrameworkInformation":{"FrameworkName":{"Name":"'"$TSPA_FRAMEWORK"'"}}}}' \
      "$TSPA_URL/tspa/v1/init/json/$TSPA_FRAMEWORK/trust-list")
    [ "$code" = 200 ] || [ "$code" = 201 ] || { echo "zone.sh: list $TSPA_FRAMEWORK not created ($code)" >&2; exit 1; }
    scripts/train-publish/publish.sh publish --record "$out/record-$z.json" --out "$out/publish-$z" >>"$out/publish.txt" 2>&1
    curl -sS -m 10 "$TSPA_URL/tspa/v1/$TSPA_FRAMEWORK/trust-list" >"$out/trust-list-zone-$z.json"
  done
  echo "setup done: frameworks $(framework zone-a), $(framework zone-b)"
}

apply() {
  local zone=$1 out=$dir/zone-select
  case $zone in zone-a|zone-b) ;; *) echo "zone.sh: unknown zone $zone" >&2; exit 64 ;; esac
  mkdir -p "$out"
  python3 - "$dir/zone-a.yaml" "$out/zone-a.yaml" "$tcr" "$ttl" "$zone" <<'PY'
import sys, yaml
zone = yaml.safe_load(open(sys.argv[1]))
zone["atlsGateway"]["values"]["train"] = {"enabled": True, "tcr": sys.argv[3], "ttlSeconds": int(sys.argv[4]), "pointers": [sys.argv[5]]}
yaml.safe_dump(zone, open(sys.argv[2], "w"), sort_keys=False)
PY
  # verify.sh's startup tamper left this ConfigMap owned by kubectl; the release recreates it.
  k a -n ztd-data delete configmap ztd-atls-gateway-attestation --ignore-not-found >/dev/null
  ZONE_VALUES="$out/zone-a.yaml" KUBE_CONTEXT=kind-ztd-atls-a KUBECONFIG="$dir/kubeconfig-a" \
    scripts/install-zone/install.sh install ztd-atls-gateway >>"$out/install-a.txt" 2>&1
  for role in ingress egress; do k a -n ztd-data rollout status "deploy/ztd-atls-gateway-$role" --timeout=300s >/dev/null; done
}

# One A -> B call, and what it caused: the call is the only traffic of the kept zones, its window is
# [start, end], and the observation counts only when that window holds exactly one resolver lookup
# for the peer and exactly one egress decision (a cache hit or a second caller makes it ambiguous:
# null, never a guess). The gateway's cache window (TTL, 1 s) is waited out first.
probe() {
  local start end n status cfg decisions lookups exec_ok=true
  sleep $((ttl + 1))
  start=$(date -u +%s); sleep 1; n=probe-$(openssl rand -hex 6)
  # The probe ran only if curl reached the egress (one connection made); a refused channel then
  # shows as no HTTP answer (000). An exec that did not run, or no connection, is not a refusal.
  local w
  w=$(k a -n ztd-data exec deploy/ztd-caller -c caller -- curl -s -m 20 -o /dev/null -w '%{http_code} %{num_connects}' \
    "http://ztd-atls-gateway-egress:8080/echo?msg=$n") || true
  status=${w%% *}
  [[ "$w" =~ ^[0-9]{3}\ [1-9][0-9]*$ ]] || exec_ok=false
  sleep 3; end=$(date -u +%s)
  cfg=$(k a -n ztd-data get configmap ztd-atls-gateway-egress -o jsonpath='{.data.gateway\.json}' | jq -c '.train.pointers // []')
  # Decisions in the same window, by the log's own timestamp (the records carry none).
  decisions=$(k a -n ztd-data logs -l app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=egress -c atls-gateway \
    --timestamps --since-time="$(jq -nr --argjson s "$start" '$s | todate')" --tail=-1 2>/dev/null \
    | jq -Rsc --argjson s "$start" --argjson e "$end" '[split("\n")[] | select(test("^\\S+ \\{"))
      | (index(" ")) as $i | {t: (.[:$i] | sub("\\.[0-9]+Z$"; "Z") | fromdate), r: (.[$i+1:] | fromjson? // {})}
      | select(.t >= $s and .t <= $e) | .r | select(.decision == "established" or .decision == "refused") | {decision, code, reason, peer, train}]')
  # The resolver's own record of the lookup: the pointers the gateway asked under, for the peer.
  lookups=$(k a -n ztd-mgmt exec deploy/tcr -c tcr -- cat /logs/tcr.jsonl | jq -sc --argjson s "$start" --argjson e "$end" \
    '[.[] | select(.path == "/tcr/v1/resolve" and .body.issuer == "spiffe://zone-b/gateway" and (.ts | floor) >= $s and (.ts | floor) <= $e) | .body.trustSchemePointers]')
  jq -nc --arg msg "$n" --arg status "$status" --argjson ok "$exec_ok" --argjson s "$start" --argjson e "$end" --argjson cfg "$cfg" \
    --argjson d "$decisions" --argjson l "$lookups" \
    '{at:($s|todate), until:($e|todate), msg:$msg, probe_ran:$ok, http:$status, configured_pointers:$cfg, lookups:($l|length), decisions:($d|length),
      lookup_pointers:(if ($l|length) == 1 then $l[0] else null end), decision:(if ($d|length) == 1 then $d[0] else null end)}'
}

case ${1:-} in
  setup) guard; setup ;;
  apply) guard; apply "${2:-}" ;;
  probe) guard; probe ;;
  *) echo "usage: zone.sh setup|apply ZONE|probe" >&2; exit 64 ;;
esac
