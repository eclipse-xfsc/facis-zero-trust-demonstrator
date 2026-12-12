#!/usr/bin/env bash
# The read side of TRAIN on a live zone: the zone's own Trust Content Resolver (release ztd-tcr, the one
# the attested gateway's train check asks) is asked for the PEER zone's gateway through the gateway's
# own verifier (cmd/train-resolve-probe, internal/trainresolve), with the resolver's DID configuration
# check required as the zone files set it. The expected measurement is the committed record of the
# peer's gateway (deployment/train/measurements/<framework>/zone-<peer>/atls-gateway.json), so the run
# also shows that what the zone reads from TRAIN is what the repository says was published.
#
# Cases, each one verification (a fresh verifier per case, so no case answers from another's cache):
#   accepted      the peer's gateway identity with the recorded measurement: accepted, then a second
#                 verification from the cache
#   mismatch      the same identity with a value that is not the peer's published one (the sha256 of a
#                 fixed label, checked to differ from the peer's record): CHAN-MEASUREMENT-MISMATCH
#   no-digest     the same identity without a measurement: CHAN-MEASUREMENT-MISMATCH
#   unpublished   an identity in the peer's zone that TRAIN has no entry for: CHAN-MEASUREMENT-UNPUBLISHED
#   unknown-zone  a gateway identity in a zone TRAIN has no pointer for: a name under the framework's
#                 own domain that the framework does not declare: CHAN-ZONE-UNKNOWN
#   outside-framework  a gateway identity in a zone of another domain, outside the framework (a name
#                 under the reserved top-level domain .example, which no one can register):
#                 CHAN-ZONE-UNKNOWN
#
# The trust relationship is the one the framework's trust-list file declares
# (deployment/train/trust-lists/<framework>.json, `zones`): the run refuses to start when the peer's
# gateway identity is not in the domain declared for the peer zone or when a name of the two outside
# cases is a declared zone, and it checks that the cluster it reads is this zone: the trust domain of
# the cluster's own mesh configuration is the domain declared for it. The record names the cluster
# (the kubectl context, the UID of its kube-system namespace, its Kubernetes version), so that two
# records can be shown to come from two clusters.
#
# The resolver is reached through a kubectl port-forward to its Deployment: the run proves what the
# resolver in the zone answers (its own DNS, DNSSEC, DID and credential checks, from the zone's
# network), not the lane atls-gateway-to-tcr through the mesh, which the gateway uses. Reads only:
# nothing in the zone is changed.
#
#   KUBE_CONTEXT=<context> ZONE=a|b scripts/train-resolve/zone-read.sh --out <dir>
#
# Environment: KUBE_CONTEXT (required; KUBECONFIG as usual), ZONE (this zone, a or b; the peer is the
# other), FRAMEWORK (default trust.facis.cloud), TCR_NAMESPACE (default ztd-mgmt), TCR_DEPLOYMENT
# (default ztd-tcr), TCR_PORT (default 8087), OUTSIDE_DOMAIN (default trust.example, the domain of the
# outside-framework case), RUN_ID (default: the start time; trust-zone-read.sh gives both zones one).
# Writes into --out: probe.jsonl (every record), verdict.txt (one PASS or FAIL line per check),
# environment.json; the three files of an earlier run in --out are removed first, so that a run that
# stops early leaves no other run's record behind. Needs kubectl, go, jq, curl, openssl, and a context
# that may read the kube-system namespace and the mesh configuration.
# Exit status: the number of failed checks; 1 when the run could not start, 64 for a wrong call.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
out=""
while [ $# -gt 0 ]; do
  case $1 in
    --out) out=$2; shift 2 ;;
    *) echo "zone-read: unknown argument $1" >&2; exit 64 ;;
  esac
done
[ -n "$out" ] || { echo 'zone-read: --out <dir> is required' >&2; exit 64; }
[ -n "${KUBE_CONTEXT:-}" ] || { echo 'zone-read: KUBE_CONTEXT names the kubectl context of the zone' >&2; exit 64; }
case ${ZONE:-} in
  a) peer=b ;;
  b) peer=a ;;
  *) echo 'zone-read: ZONE is a or b' >&2; exit 64 ;;
esac
# From here on --out holds this run's record or none: not an earlier run's.
rm -f "$out/probe.jsonl" "$out/verdict.txt" "$out/environment.json"
framework=${FRAMEWORK:-trust.facis.cloud}
ns=${TCR_NAMESPACE:-ztd-mgmt}
deploy=${TCR_DEPLOYMENT:-ztd-tcr}
port=${TCR_PORT:-8087}
records=$root/deployment/train/measurements/$framework
peer_record=$records/zone-$peer/atls-gateway.json
[ -f "$peer_record" ] || { echo "zone-read: no measurement record $peer_record" >&2; exit 1; }
peer_id=$(jq -er .serviceTypeIdentifier "$peer_record")
peer_digest=$(jq -er .measurement.value "$peer_record")
# The mismatch case's value: not this zone's record, which equals the peer's (both zones pin one image),
# but the sha256 of a fixed label, checked to differ from the peer's.
other_digest=$(printf 'another gateway' | openssl dgst -sha256 -r | cut -d' ' -f1)
[[ $other_digest =~ ^[0-9a-f]{64}$ ]] && [ "$other_digest" != "$peer_digest" ] \
  || { echo "zone-read: the mismatch value ($other_digest) is not a digest other than the peer's ($peer_digest)" >&2; exit 1; }
peer_domain=${peer_id#spiffe://}; peer_domain=${peer_domain%%/*}

# The relationship as the framework declares it: the zone domains of its trust-list file. The peer's
# gateway must be in the domain declared for the peer, and the two outside names in none of them.
relationship=$root/deployment/train/trust-lists/$framework.json
[ -f "$relationship" ] || { echo "zone-read: no trust-list file $relationship" >&2; exit 1; }
declared=$(jq -ce '[.zones[] | {name, domain}]' "$relationship")
zone_domain=$(jq -er --arg z "$ZONE" '.zones[] | select(.name == $z) | .domain' "$relationship") \
  || { echo "zone-read: $relationship declares no zone $ZONE" >&2; exit 1; }
[ "$(jq -er --arg z "$peer" '.zones[] | select(.name == $z) | .domain' "$relationship")" = "$peer_domain" ] \
  || { echo "zone-read: $relationship does not declare $peer_domain as zone $peer's domain" >&2; exit 1; }
outside_domain=${OUTSIDE_DOMAIN:-trust.example}
unknown_zone=zone-unknown.$framework
outside_zone=zone-c.$outside_domain
case .$outside_domain in *".$framework") echo "zone-read: OUTSIDE_DOMAIN ($outside_domain) is inside the framework" >&2; exit 64 ;; esac
for name in "$unknown_zone" "$outside_zone"; do
  jq -e --arg d "$name" 'all(.zones[]; .domain != $d)' "$relationship" >/dev/null \
    || { echo "zone-read: $name is a declared zone of $framework, so it is not outside the relationship" >&2; exit 1; }
done
run=${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)

mkdir -p "$out"
work=$(mktemp -d)
pf=""
# shellcheck disable=SC2329 # run by the EXIT trap
cleanup() { [ -z "$pf" ] || kill "$pf" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT
kc() { kubectl --context "$KUBE_CONTEXT" "$@"; }

# The resolver as it runs in the zone: its image and the release revision Helm recorded.
image=$(kc -n "$ns" get deployment "$deploy" -o jsonpath='{.spec.template.spec.containers[?(@.name=="tcr")].image}')
ready=$(kc -n "$ns" get deployment "$deploy" -o jsonpath='{.status.readyReplicas}/{.spec.replicas}')
release=$(kc -n "$ns" get deployment "$deploy" -o jsonpath='{.metadata.annotations.meta\.helm\.sh/release-name}')
# The cluster itself: which one it is (the UID of its kube-system namespace, which no two clusters
# share) and which zone it says it is (the trust domain of its mesh configuration).
cluster_uid=$(kc get namespace kube-system -o jsonpath='{.metadata.uid}') && [ -n "$cluster_uid" ] \
  || { echo "zone-read: context $KUBE_CONTEXT did not give the UID of its kube-system namespace, which names the cluster in the record" >&2; exit 1; }
# A label of the record only: a server that does not state its version does not stop the read.
cluster_version=$(kc version -o json 2>/dev/null | jq -r '.serverVersion.gitVersion // empty' 2>/dev/null || true)
cluster_domain=$(kc -n istio-system get configmap istio -o jsonpath='{.data.mesh}' 2>/dev/null | sed -n 's/^trustDomain:[[:space:]]*//p' | head -n 1 | tr -d "\"'" || true)

(cd "$root" && go build -o "$work/probe" ./cmd/train-resolve-probe)

# A free local port, then the port-forward, waited for until the resolver's health answers.
local_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
kc -n "$ns" port-forward "deployment/$deploy" "$local_port:$port" >"$work/pf.log" 2>&1 &
pf=$!
for _ in $(seq 1 30); do
  curl -fsS -m 2 "http://127.0.0.1:$local_port/actuator/health" >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS -m 2 "http://127.0.0.1:$local_port/actuator/health" >/dev/null \
  || { echo "zone-read: the resolver did not answer through the port-forward" >&2; cat "$work/pf.log" >&2; exit 1; }

: >"$out/probe.jsonl"; : >"$out/verdict.txt"
failures=0
# probe <case> <identity> <digest> [extra flags]: one verifier, its records appended under the case
probe() {
  local name=$1 identity=$2 digest=$3
  shift 3
  "$work/probe" -tcr "http://127.0.0.1:$local_port" -identity "$identity" -digest "$digest" \
    -require-did-verified "$@" >"$work/$name.jsonl" 2>"$work/$name.err" || true
  jq -c --arg c "$name" '{case: $c} + .' "$work/$name.jsonl" >>"$out/probe.jsonl"
}
# verdict <description> <case> <jq test on the case's records, as an array>
verdict() {
  if jq -se "$3" "$work/$2.jsonl" >/dev/null 2>&1; then echo "PASS  $1" | tee -a "$out/verdict.txt"
  else echo "FAIL  $1: $(cat "$work/$2.jsonl" "$work/$2.err" 2>/dev/null | tr '\n' ' ' | cut -c1-300)" | tee -a "$out/verdict.txt"; failures=$((failures + 1)); fi
}

# check <description> <command...>: a fact of the run that is not a probe record
check() {
  local what=$1
  shift
  if "$@"; then echo "PASS  $what" | tee -a "$out/verdict.txt"
  else echo "FAIL  $what" | tee -a "$out/verdict.txt"; failures=$((failures + 1)); fi
}

check "the cluster of context $KUBE_CONTEXT is zone $ZONE: its mesh trust domain is $zone_domain, the domain $framework declares for zone $ZONE (found: ${cluster_domain:-none})" \
  [ "$cluster_domain" = "$zone_domain" ]
probe accepted "$peer_id" "$peer_digest" -repeat 2
verdict "zone $ZONE reads zone $peer's gateway ($peer_id) with the recorded measurement: accepted" accepted \
  '.[0].outcome == "accepted" and .[0].fromCache == false and .[0].expectedCount >= 1 and (.[0].entryUUID | length) > 0'
verdict "  the second verification is served from the verifier's cache" accepted '.[1].outcome == "accepted" and .[1].fromCache == true'
probe mismatch "$peer_id" "$other_digest"
verdict "a value other than zone $peer's recorded measurement presented as zone $peer's: CHAN-MEASUREMENT-MISMATCH" mismatch '.[0].outcome == "refused" and .[0].code == "CHAN-MEASUREMENT-MISMATCH"'
probe no-digest "$peer_id" ""
verdict "zone $peer's gateway without a measurement: CHAN-MEASUREMENT-MISMATCH" no-digest '.[0].outcome == "refused" and .[0].code == "CHAN-MEASUREMENT-MISMATCH"'
probe unpublished "spiffe://$peer_domain/not-published" "$peer_digest"
verdict "an identity in zone $peer's domain without an entry: CHAN-MEASUREMENT-UNPUBLISHED" unpublished '.[0].outcome == "refused" and .[0].code == "CHAN-MEASUREMENT-UNPUBLISHED"'
probe unknown-zone "spiffe://$unknown_zone/gateway" "$peer_digest"
verdict "a gateway in a zone $framework does not declare ($unknown_zone), TRAIN has no pointer for it: CHAN-ZONE-UNKNOWN" unknown-zone '.[0].outcome == "refused" and .[0].code == "CHAN-ZONE-UNKNOWN"'
probe outside-framework "spiffe://$outside_zone/gateway" "$peer_digest"
verdict "a gateway in a zone outside $framework ($outside_zone): CHAN-ZONE-UNKNOWN" outside-framework '.[0].outcome == "refused" and .[0].code == "CHAN-ZONE-UNKNOWN"'

jq -n --arg zone "$ZONE" --arg peer "$peer" --arg framework "$framework" --arg image "$image" --arg ready "$ready" \
  --arg release "$release" --arg ns "$ns" --arg commit "$(git -C "$root" rev-parse HEAD)" \
  --arg dirty "$(git -C "$root" status --porcelain | wc -l | tr -d ' ')" --arg go "$(go version)" \
  --arg started "$started" --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg peerRecord "${peer_record#"$root"/}" \
  --arg run "$run" --arg context "$KUBE_CONTEXT" --arg uid "$cluster_uid" --arg version "$cluster_version" \
  --arg domain "$cluster_domain" --arg relationship "${relationship#"$root"/}" --argjson declared "$declared" \
  --arg unknown "$unknown_zone" --arg outside "$outside_zone" \
  '{run: $run, zone: $zone, peer: $peer, framework: $framework,
    cluster: {context: $context, uid: $uid, kubernetes: $version, trustDomain: $domain},
    relationship: {file: $relationship, zones: $declared, outside: [$unknown, $outside]},
    resolver: {release: $release, namespace: $ns, image: $image, ready: $ready},
    peerRecord: $peerRecord, commit: $commit, uncommittedFiles: ($dirty | tonumber), go: $go, startedAt: $started, finishedAt: $at,
    reached: "kubectl port-forward to the resolver Deployment; the verifier runs on the operator workstation"}' >"$out/environment.json"
echo "$failures check(s) failed" | tee -a "$out/verdict.txt"
exit "$failures"
