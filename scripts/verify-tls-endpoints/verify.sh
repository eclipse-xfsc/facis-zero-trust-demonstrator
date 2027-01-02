#!/usr/bin/env bash
# verify-tls-endpoints: attempts TLS 1.3, 1.2, 1.1 and 1.0 against the TLS endpoints of an installed zone,
# or of the demonstrator cluster on IONOS, that endpoints.yaml beside this script names, and records which
# versions each accepts. Behind TDR-BDD-07. It creates, changes and deletes nothing in the cluster, and
# sends no request and no credential.
#
#   KUBE_CONTEXT=zerotrust-b ZTD_CONFIRM_CLUSTER=zerotrust-b scripts/verify-tls-endpoints/verify.sh
#   KUBE_CONTEXT=<IONOS context> ZTD_CONFIRM_CLUSTER=<IONOS context> scripts/verify-tls-endpoints/verify.sh
#
# The target is the zone file's zone.name: zone-a or zone-b on a participant cluster, ionos on the
# demonstrator cluster (any context name, confirmed; ZONE_VALUES defaults to zones/ionos.yaml), kind on a
# kind cluster, where every entry of zone-a or zone-b counts and the entries of the demonstrator cluster
# alone do not.
#
# The probe (cmd/tls-probe) runs on this machine:
#   pod            through kubectl port-forward, to every ready pod behind the Service. The connection
#                  starts inside the pod's network namespace: it shows what the listener accepts, and
#                  passes no Service, network policy or sidecar
#   load-balancer  directly, to the Service's public address
#   api-server     directly, to the address of the kubectl context
# An endpoint passes when TLS 1.3 is accepted and every older version is refused with the
# protocol_version alert. One marked with a deviation (docs/specifications.md) may accept TLS 1.2 too, and nothing older. The
# run also fails on a LoadBalancer Service or a webhook's Service outside kube-system that the list does not
# name, and when the installed mesh minimum is not TLS 1.3. It looks for no other listener: not a NodePort or
# ClusterIP Service, not the kubelet. That the proxies enforce the mesh minimum is proven by
# scripts/verify-mesh-identity, not here.
#
# TLS_PROBE      a built cmd/tls-probe (default: built with go). The record keeps its sha256, which a second
#                build repeats: the record's commit, the Go version that commit pins for the images
#                (deployment/docker), the same platform and
#                CGO_ENABLED=0 go build -trimpath -buildvcs=false -o tls-probe ./cmd/tls-probe
# NOT_INSTALLED  kind only: comma-separated names of listed endpoints this cluster does without. Any other
#                endpoint whose Service is missing fails the run; one named here that exists is probed
# ZONE_VALUES    the cluster's zone file (default: zones/zone-a.yaml or zone-b.yaml by the context on a
#                participant cluster, zones/ionos.yaml on the demonstrator cluster, where the local copy
#                with the API addresses reads the same)
# The run directory (ZTD_EVIDENCE_DIR, or a new one outside the repository) gets evidence.md, verdict.txt,
# environment.json and endpoints.json; every address is masked, and the host names of the API server and of
# the load balancers.
# Exit: 0 all checks passed; 1-124 failed checks; 125 refused.
# Every check is "<test>; check $? <title>": the status of the test is what the check records.
# shellcheck disable=SC2319
set -uo pipefail
PROOF_NAME=verify-tls-endpoints
case ${1:-} in -h|--help) sed -n '2,/^# Exit/p' "$0" | sed 's/^# \{0,1\}//'; exit 0;; '') ;; *) echo "$PROOF_NAME: unknown argument: $1" >&2; exit 125;; esac
[ -n "${ZTD_EVIDENCE_DIR:-}" ] && ZTD_EVIDENCE_DIR=$(realpath -m "$ZTD_EVIDENCE_DIR")
[ -n "${TLS_PROBE:-}" ] && TLS_PROBE=$(realpath -m "$TLS_PROBE")
# A relative zone file is the caller's, read before the run moves to the repository.
case ${ZONE_VALUES:-} in ''|/*) ;; *) ZONE_VALUES=$PWD/$ZONE_VALUES;; esac
cd "$(dirname "$0")" || exit 125
REPO=$(git rev-parse --show-toplevel); cd "$REPO" || exit 125
# shellcheck disable=SC2034 # read by proof_guard_context
CHART=$REPO/deployment/helm/ztd
# shellcheck source=scripts/lib/proof.sh
. scripts/lib/proof.sh
proof_refuse_ci
CONTEXT=${KUBE_CONTEXT:-$(kubectl config current-context)}
# shellcheck disable=SC2034 # read by proof_guard_context
PROOF_OTHER_CONTEXT="the list is a zone's or the demonstrator cluster's (ZTD_CONFIRM_CLUSTER=<context>)"
proof_guard_context demonstrator
for tool in jq python3; do command -v "$tool" >/dev/null || { echo "$PROOF_NAME: missing tool: $tool" >&2; exit 125; }; done
TARGET=kind; [ "$CLUSTER_KIND" = kind ] || TARGET=$zone_name

work=$(mktemp -d); forward=
cleanup() { [ -z "$forward" ] || kill "$forward" 2>/dev/null; rm -rf "$work"; }
trap cleanup EXIT
prebuilt=true
if [ -z "${TLS_PROBE:-}" ]; then
  prebuilt=false
  TLS_PROBE=$work/tls-probe
  CGO_ENABLED=0 go build -trimpath -buildvcs=false -o "$TLS_PROBE" ./cmd/tls-probe || { echo "$PROOF_NAME: cmd/tls-probe does not build" >&2; exit 125; }
fi
[ -x "$TLS_PROBE" ] || { echo "$PROOF_NAME: no executable $TLS_PROBE" >&2; exit 125; }
python3 -c 'import json, sys, yaml; json.dump(yaml.safe_load(open(sys.argv[1]))["endpoints"], sys.stdout)' \
  scripts/verify-tls-endpoints/endpoints.yaml >"$work/list.json" || exit 125
absent=$(jq -nc --arg names "${NOT_INSTALLED:-}" '$names | split(",") | map(gsub("\\s"; "") | select(. != ""))')
if [ "$TARGET" != kind ] && [ "$absent" != '[]' ]; then echo "$PROOF_NAME: NOT_INSTALLED is for kind: $TARGET must have every endpoint listed for it" >&2; exit 125; fi
unknown=$(jq -r --argjson absent "$absent" '$absent - [.[] | select(.service) | .name] | join(" ")' "$work/list.json")
[ -z "$unknown" ] || { echo "$PROOF_NAME: NOT_INSTALLED names no listed Service endpoint: $unknown" >&2; exit 125; }

started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
proof_run_dir "$PROOF_NAME"; proof_run_dir_new
mkdir -p "$EVID" || exit 125
OUT=$EVID/evidence.md; : >"$OUT"; failures=0
dirty=false; [ -z "$(git status --porcelain)" ] || dirty=true
say "# TLS versions of the endpoints of $TARGET" '' "- Context \`$CONTEXT\`, started $started" \
  "- Commit \`$(git rev-parse HEAD)\`, modified tree: $dirty"

# masked <file>: the file without the host names in $work/hosts and without any address
masked() {
  python3 -c 'import re, sys
text = open(sys.argv[1]).read()
for host in open(sys.argv[2]).read().split():
    if re.search("[a-z]", host, re.I) and ":" not in host and host != "localhost": text = re.sub(re.escape(host), "<host>", text, flags=re.I)
open(sys.argv[3], "w").write(text)' "$1" "$work/hosts" "$work/named" && proof_mask "$work/named"
}
# excerpt <file>: the start of an error text, masked before it is cut: the mask misses half a name or address
excerpt() {
  if masked "$1" >"$work/excerpt"; then python3 -c 'import sys; print(open(sys.argv[1]).read()[:300])' "$work/excerpt"; else echo "(the error text could not be masked)"; fi
}
# record <entry> <instance> <path> <probe result or null> <state>: one line of endpoints.json
record() {
  jq -nc --argjson e "$1" --arg instance "$2" --arg path "$3" --argjson result "$4" --arg state "$5" --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    '$e | {name, group, service, port, deviation, notRelevant} + {instance: $instance, path: $path, state: $state, probedAt: $at, result: $result}' >>"$work/records"
}
# probe <entry> <instance> <path> <host:port> <server name>
probe() {
  local result seen state=failed args=()
  [ -z "$5" ] || args=(-server-name "$5")
  result=$("$TLS_PROBE" ${args[@]+"${args[@]}"} "$4"); local only=$?
  jq -e .attempts <<<"$result" >/dev/null 2>&1 || result='{"attempts":[]}'
  seen=$(jq -r '[.attempts[] | .version + " " + .outcome + (if .outcome == "failed" then " (" + .error + ")" else "" end)] | join(", ")' <<<"$result")
  if [ "$only" = 0 ]; then state=tls13-only
  elif [ -n "$(jq -r '.deviation // empty' <<<"$1")" ] \
    && jq -e '.attempts | map(.version + " " + .outcome) == ["TLS 1.3 accepted", "TLS 1.2 accepted", "TLS 1.1 refused", "TLS 1.0 refused"]' <<<"$result" >/dev/null; then state=declared
  fi
  record "$1" "$2" "$3" "$result" "$state"
  [ "$state" != failed ]
  check $? "$(jq -r .name <<<"$1") ($2, $3): $state" "$seen$([ "$state" != declared ] || echo "; declared in docs/specifications.md#$(jq -r .deviation <<<"$1")")"
}
# probe_pod <entry> <namespace> <pod> <container port> <server name>
probe_pod() {
  local port='' log=$work/forward
  : >"$log"
  kubectl --context "$CONTEXT" -n "$2" port-forward --address 127.0.0.1 "pod/$3" ":$4" >"$log" 2>&1 &
  forward=$!
  for _ in $(seq 50); do
    port=$(sed -nE 's/^Forwarding from 127\.0\.0\.1:([0-9]+) .*/\1/p' "$log" | head -1)
    if [ -n "$port" ] || ! kill -0 "$forward" 2>/dev/null; then break; fi
    sleep 0.2
  done
  if [ -n "$port" ]; then probe "$1" "$3" "port-forward to the pod" "127.0.0.1:$port" "$5"
  else
    record "$1" "$3" "port-forward to the pod" null failed
    check 1 "$(jq -r .name <<<"$1") ($3): no port-forward" "$(excerpt "$log")"
  fi
  kill "$forward" 2>/dev/null; wait "$forward" 2>/dev/null; forward=
}

server=$(kubectl config view --minify --context "$CONTEXT" -o jsonpath='{.clusters[0].cluster.server}')
server=${server#https://}; server=${server%%/*}; host=${server%:*}
case $server in *:*) ;; *) server=$server:443;; esac
echo "$host" >"$work/hosts"   # masked in the record

section "Endpoints"
: >"$work/records"
mapfile -t entries < <(jq -c --arg t "$TARGET" '.[] | select(.zones | if $t == "kind" then index("zone-a") or index("zone-b") else index($t) end)' "$work/list.json")
for e in "${entries[@]}"; do
  name=$(jq -r .name <<<"$e") path=$(jq -r '.path // ""' <<<"$e") sni=$(jq -r '.serverName // ""' <<<"$e")
  if [ "$path" = api-server ]; then
    case $host in *[a-z]*) sni=$host;; esac
    probe "$e" "the context's address" direct "$server" "$sni"
    continue
  fi
  ns=$(jq -r '.service | split("/")[0]' <<<"$e") svc=$(jq -r '.service | split("/")[1]' <<<"$e") port=$(jq -r .port <<<"$e")
  if ! object=$(k -n "$ns" get service "$svc" --ignore-not-found -o json 2>"$work/err"); then
    record "$e" "" "$path" null failed; check 1 "$name: Service $ns/$svc could not be read" "$(excerpt "$work/err")"; continue
  fi
  if [ -z "$object" ]; then
    if jq -e --arg name "$name" 'index($name)' <<<"$absent" >/dev/null; then record "$e" "" "$path" null not-installed; say "- $name: Service $ns/$svc is not installed on this kind cluster (NOT_INSTALLED)"
    else record "$e" "" "$path" null failed; check 1 "$name: Service $ns/$svc exists"; fi
    continue
  fi
  reason=$(jq -r '.notRelevant // ""' <<<"$e")
  if [ -n "$reason" ]; then record "$e" "" none null not-relevant; say "- $name: not relevant: $reason"; continue; fi
  if [ "$path" = load-balancer ]; then
    address=$(jq -r '.status.loadBalancer.ingress[0] | .ip // .hostname // empty' <<<"$object")
    if [ -z "$address" ]; then record "$e" "" direct null failed; check 1 "$name: Service $ns/$svc has a public address"; continue; fi
    echo "$address" >>"$work/hosts"
    case $address in *:*) address="[$address]";; esac
    probe "$e" "the Service's public address" direct "$address:$port" "$sni"
    continue
  fi
  # The Service port's name leads to the container port in the EndpointSlices.
  pods=$(k -n "$ns" get endpointslices -l "kubernetes.io/service-name=$svc" -o json | jq -r --argjson svc "$object" --argjson port "$port" '
    ([$svc.spec.ports[] | select(.port == $port) | .name // ""] | first) as $name
    | [.items[] | ([.ports[]? | select((.name // "") == $name) | .port] | first) as $p | .endpoints[]?
       | select($name != null and $p != null and .conditions.ready != false and .targetRef.kind == "Pod") | "\(.targetRef.name) \($p)"] | unique | .[]')
  if [ -z "$pods" ]; then record "$e" "" pod null failed; check 1 "$name: Service $ns/$svc has a ready pod on port $port"; continue; fi
  while read -r pod container <&3; do probe_pod "$e" "$ns" "$pod" "$container" "$sni"; done 3<<<"$pods"
done

section "Load balancers and webhooks missing from the list"
if k get services -A -o json >"$work/services.json" \
  && k get validatingwebhookconfigurations,mutatingwebhookconfigurations,customresourcedefinitions -o json >"$work/hooks.json"; then
  jq -r '.items[] | select(.spec.type == "LoadBalancer") | "\(.metadata.namespace)/\(.metadata.name)"' "$work/services.json" >"$work/found"
  jq -r '.items[] | (.webhooks[]?.clientConfig.service, .spec.conversion?.webhook?.clientConfig?.service) | select(. != null) | "\(.namespace)/\(.name)"' "$work/hooks.json" >>"$work/found"
  printf '%s\n' "${entries[@]}" | jq -r '.service // empty' | sort -u >"$work/listed"
  missing=$(grep -v '^kube-system/' "$work/found" | sort -u | comm -23 - "$work/listed" | paste -sd' ')
  [ -z "$missing" ]
  check $? "every LoadBalancer Service and webhook Service outside kube-system is in the list" "${missing:+not in the list: $missing}"
else
  check 1 "the Services and webhooks of the cluster could be read"
fi

section "The mesh"
minimum=$(k -n istio-system get configmap istio -o jsonpath='{.data.mesh}' | python3 -c 'import sys, yaml; print(((yaml.safe_load(sys.stdin) or {}).get("meshMTLS") or {}).get("minProtocolVersion"))')
[ "$minimum" = TLSV1_3 ]
check $? "the installed minimum of mesh mutual TLS is TLS 1.3" "meshMTLS.minProtocolVersion: $minimum (read, not probed)"

jq -s . "$work/records" >"$EVID/endpoints.json"
jq -n --arg target "$TARGET" --arg context "$CONTEXT" --arg started "$started" --arg finished "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg commit "$(git rev-parse HEAD)" --argjson dirty "$dirty" --argjson failures "$failures" --arg mesh "$minimum" \
  --argjson prebuilt "$prebuilt" --arg sha256 "$(sha256sum "$TLS_PROBE" | cut -d' ' -f1)" \
  --arg kubernetes "$(k version -o json 2>/dev/null | jq -r .serverVersion.gitVersion)" \
  '{proof: "verify-tls-endpoints", $target, $context, $started, $finished, $commit, $dirty, $failures, $kubernetes, meshMinimum: $mesh, probe: {$prebuilt, $sha256}}' >"$EVID/environment.json"
grep -E '^- (PASS|\*\*FAIL\*\*)' "$OUT" | sed 's/\*\*//g' >"$EVID/verdict.txt"
if [ "$failures" -eq 0 ]; then echo "verdict: all checks passed" >>"$EVID/verdict.txt"; else echo "verdict: $failures failed" >>"$EVID/verdict.txt"; fi
for f in "$OUT" "$EVID"/{verdict.txt,environment.json,endpoints.json}; do
  if ! { masked "$f" >"$f.masked" && mv "$f.masked" "$f"; }; then
    rm -f "$f" "$f.masked"; echo "$PROOF_NAME: $f could not be masked and was removed" >&2; failures=$((failures + 1))
  fi
done
cat "$EVID/verdict.txt"
echo "$EVID"
proof_exit
