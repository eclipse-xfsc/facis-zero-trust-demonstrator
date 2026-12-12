#!/usr/bin/env bash
# The record of the attested channel on the zones: the decision lines of zone A's attested egress and
# zone B's attested ingress, read from the gateways' logs, and the image each zone's attested gateway
# runs, with the verdict on one condition: one channel recorded at both ends as established after
# mutual attestation, TLS 1.3, with the same channel binding, each end naming the other zone's gateway
# and the TRAIN entry that vouched for it. That is the rollout's pass condition
# (docs/environments/osc.md) and the one internal/bdd decides the attestation report's row from.
#
# Reads only: `kubectl get` and `kubectl logs`, nothing in a zone is changed. The gateways'
# namespaces and identities come from the zone files (deployment/helm/ztd/zones/zone-a.yaml and
# zone-b.yaml: atlsGateway.namespace, zone.trustDomain), never from the zones.
#
#   ZONE_A_CONTEXT=<context> ZONE_B_CONTEXT=<context> scripts/verify-atls-gateway/zone-record.sh --out DIR
#
# Environment: ZONE_A_CONTEXT and ZONE_B_CONTEXT (required, no default: the kubectl contexts of the
# two zones; KUBECONFIG as usual). Writes into --out: decisions-a-egress.jsonl and
# decisions-b-ingress.jsonl (the decision lines, one JSON object per line: an established decision
# with the fields of connectorgateway.Event only, its train block with those of TrainRecord only, each
# only when its value has the type the event gives it, any other field left out; any other decision
# with its role, decision and reason only, each only as a string, so a refusal's
# peer and detail, which can name an address, are left out), environment.json (the proof's name,
# start and end, the CMC version of go.mod, each zone's attested gateway image digest, the count of
# failures) and verdict.txt (one PASS or FAIL line per check, then the verdict). A kept line that
# holds an IP address (dotted, also zero-padded or followed by a dot, or a whole address as one
# decimal or 0x hex number) or a URL with credentials or a query, or a tlsVersion or
# train.expectedCount that jq gives with a sign, a point or an exponent (772.0, 1E2, -0, a number with
# more significant digits than a float holds) or above this script's bound for it (65535; 9999999,
# below any address written as one 8 to 10 digit number), is not written: it is a FAIL naming the
# line's number and the field, never the value. That line number counts the role's JSON lines (the
# lines of the logs that start with "{" and parse as a JSON object, in the order kubectl prints
# them), not every line of the logs. A spelling jq reads as a plain integer within the bound (7.72e2,
# +772, 0772, 1e0) is written as that integer: the text checked is the text written. Not caught: the
# shortened IPv4 forms of two or three parts (a.b, a.b.c, also before a port), a hex address without
# 0x, a token in a URL's path or fragment, and an address spelled with non-ASCII digits or with
# characters between its parts. Needs kubectl, a jq that keeps a long number's text as the log wrote
# it (jq 1.7 and later do; the script refuses a jq that rounds it, as jq 1.6 does), python3 with
# PyYAML. Only jq itself is supported: another implementation that keeps a long number's text
# (gojq, for one) is not refused, writes the record's keys in another order and is stricter on some
# number spellings. The check for a rounding jq tests jq's output of one long number, not every
# operation.
# Exit status: the number of failed checks; 64 on a usage error, before any request.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
out=""
while [ $# -gt 0 ]; do
  case $1 in
    --out) out=${2:-}; shift 2 || shift ;;
    *) echo "zone-record: unknown argument $1" >&2; exit 64 ;;
  esac
done
[ -n "$out" ] || { echo 'zone-record: --out <dir> is required' >&2; exit 64; }
for v in ZONE_A_CONTEXT ZONE_B_CONTEXT; do
  [ -n "${!v:-}" ] || { echo "zone-record: $v names the kubectl context of zone ${v:5:1}; it is required and has no default" >&2; exit 64; }
done
for tool in kubectl jq python3; do
  command -v "$tool" >/dev/null || { echo "zone-record: $tool is required" >&2; exit 64; }
done
long=772.00000000000000000003405803782
if [ "$(printf '%s' "$long" | jq -c . 2>/dev/null)" != "$long" ]; then
  echo "zone-record: this jq ($(jq --version 2>&1)) rounds a long number instead of keeping its text, so the record's number rule cannot read it; use jq 1.7 or later" >&2
  exit 64
fi

# The gateway's namespace and identity of each zone, from its zone file.
zone_facts() {
  python3 - "$root/deployment/helm/ztd/zones/zone-$1.yaml" <<'PY'
import sys, yaml
z = yaml.safe_load(open(sys.argv[1]))
print(z["atlsGateway"]["namespace"], "spiffe://%s/gateway" % z["zone"]["trustDomain"])
PY
}
read -r ns_a id_a < <(zone_facts a)
read -r ns_b id_b < <(zone_facts b)
cmc_version=$(awk '$1 == "github.com/Fraunhofer-AISEC/cmc" {print $2}' "$root/go.mod")

mkdir -p "$out"
: >"$out/verdict.txt"
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
failures=0
pass() { echo "PASS  $*" | tee -a "$out/verdict.txt"; }
fail() { echo "FAIL  $*" | tee -a "$out/verdict.txt"; failures=$((failures + 1)); }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Field values only. An IPv4 address: four dot-separated decimal numbers of any length (so a
# zero-padded form and one followed by a dot, as in a host under nip.io, are found too), a whole
# address written as one decimal number of 8 to 10 digits or as a 0x hex number, not part of a word
# or of a hyphenated group (a UUID's); or two colons with only hex digits between (an IPv6 address).
ip_re='(^|[^0-9])[0-9]+([.][0-9]+){3}($|[^0-9])|(^|[^0-9A-Za-z-])[0-9]{8,10}($|[^0-9A-Za-z-])|(^|[^0-9A-Za-z])0[xX][0-9A-Fa-f]+|(^|[^0-9A-Za-z])[0-9A-Fa-f]{0,4}:[0-9A-Fa-f]{0,4}:'
# A URL with credentials (user:password@ or user@ before the host) or with a query.
cred_re='[A-Za-z][A-Za-z0-9+.-]*://([^/?#]*@|[^?#]*[?])'

# image ZONE CONTEXT NAMESPACE: the one image digest the zone's attested gateway pods run.
image() {
  local digests
  digests=$(kubectl --context "$2" -n "$3" get pods -l app.kubernetes.io/name=atls-gateway -o json |
    jq -r '[.items[].status.containerStatuses[]? | select(.name == "atls-gateway") | .imageID | capture("(?<d>sha256:[0-9a-f]{64})").d] | unique | .[]')
  if [ "$(printf '%s\n' "$digests" | grep -c .)" -eq 1 ]; then
    pass "zone $1: the attested gateway's pods run one image, $digests"
    echo "$digests" >"$work/image-$1"
  else
    fail "zone $1: the attested gateway's pods run $(printf '%s\n' "$digests" | grep -c .) images, expected one"
    : >"$work/image-$1"
  fi
}

# decisions ZONE CONTEXT NAMESPACE ROLE: the role's decision lines, as verify.sh reads them, kept as
# the header says; a kept line holding an address is a FAIL and is not written.
decisions() {
  local z=$1 ctx=$2 ns=$3 role=$4 file="$out/decisions-$1-$4.jsonl"
  kubectl --context "$ctx" -n "$ns" logs -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=$role" \
    -c atls-gateway --tail=-1 --max-log-requests=20 | grep '^{' >"$work/raw-$z-$role" || true
  # The kept fields are those of connectorgateway.Event and TrainRecord, each with the JSON type its Go
  # field has, so every key of a kept line is a known name, no kept value but train holds a key, and a
  # FAIL can name the field without echoing what the log wrote.
  jq -cR --arg re "$ip_re" --arg cred "$cred_re" '
    def typed($t): with_entries(select(.value != null and (.value | type) == $t[.key]));
    fromjson? | select(type == "object")
    | (if .decision == "established" then
        {role, decision, reason, peer, binding, tlsVersion, code, detail,
         train: (.train | if type == "object" then {entryUUID, trustList, expectedCount, fromCache}
           | typed({entryUUID: "string", trustList: "string", expectedCount: "number", fromCache: "boolean"}) else null end)}
        | typed({role: "string", decision: "string", reason: "string", peer: "string", binding: "string",
            tlsVersion: "number", code: "string", detail: "string", train: "object"})
      else {role, decision, reason} | typed({role: "string", decision: "string", reason: "string"}) end)
    | {line: .,
       ip: [paths(strings) as $p | select(getpath($p) | test($re)) | $p | map(tostring) | join(".")],
       cred: [paths(strings) as $p | select(getpath($p) | test($cred)) | $p | map(tostring) | join(".")],
       num: [(.tlsVersion | select(type == "number" and ((tojson | test("^(0|[1-9][0-9]*)$") | not) or . > 65535)) | "tlsVersion"),
         (.train.expectedCount? | select(type == "number" and ((tojson | test("^(0|[1-9][0-9]*)$") | not) or . > 9999999)) | "train.expectedCount")]}' \
    "$work/raw-$z-$role" >"$work/kept-$z-$role"
  jq -c 'select(.ip == [] and .cred == [] and .num == []) | .line' "$work/kept-$z-$role" >"$file"
  while IFS= read -r hit; do
    fail "zone ${z^^} $role: kept decision line $hit; the line is not written"
  done < <(jq -rs 'to_entries[] | select(.value.ip != [] or .value.cred != [] or .value.num != [])
    | "\(.key + 1) holds \([if .value.ip != [] then "an IP address in \(.value.ip | join(", "))" else empty end,
        if .value.cred != [] then "a URL with credentials or a query in \(.value.cred | join(", "))" else empty end,
        if .value.num != [] then "a number jq gives with a sign, a point or an exponent, or above its bound, in \(.value.num | join(", "))" else empty end] | join(" and "))"' \
    "$work/kept-$z-$role")
  local n
  n=$(grep -c . "$file" || true)
  if [ "$n" -gt 0 ]; then
    pass "zone ${z^^} $role: $n decision line(s) recorded, $(jq -c 'select(.decision == "established")' "$file" | grep -c . || true) established"
  else
    fail "zone ${z^^} $role: no decision line in the gateway's log"
  fi
}

image A "$ZONE_A_CONTEXT" "$ns_a"
image B "$ZONE_B_CONTEXT" "$ns_b"
decisions a "$ZONE_A_CONTEXT" "$ns_a" egress
decisions b "$ZONE_B_CONTEXT" "$ns_b" ingress

# The pass condition: a binding established at both ends with everything the row rests on.
binding=$(jq -rn --slurpfile a "$out/decisions-a-egress.jsonl" --slurpfile b "$out/decisions-b-ingress.jsonl" \
  --arg peer_a "$id_b" --arg peer_b "$id_a" '
  def channel($peer): select(.decision == "established" and .reason == "mutual_attestation" and .tlsVersion == 772
    and .peer == $peer and (.binding | type == "string" and test("^[0-9a-f]{64}$"))
    and (.train | type == "object" and ((.entryUUID // "") != ""))) | .binding;
  [$a[] | channel($peer_a)] as $at | [$b[] | channel($peer_b)] as $bt
  | [$at[] | select(. as $x | $bt | index($x))] | first // empty')
if [ -n "$binding" ]; then
  pass "one channel from zone A's egress to zone B's ingress: established after mutual attestation, TLS 1.3, binding $binding at both ends, each end naming the other zone's gateway and the TRAIN entry that vouched for it"
else
  fail "no channel with the same binding at zone A's egress and zone B's ingress, established after mutual attestation over TLS 1.3 with the other zone's gateway and a TRAIN entry"
fi

jq -n --arg started "$started" --arg ended "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg cmc "$cmc_version" \
  --arg a "$(cat "$work/image-A")" --arg b "$(cat "$work/image-B")" --argjson failures "$failures" \
  '{proof: "attested-channel-zones", started: $started, ended: $ended, cmc_version: $cmc,
    images: {"zone-a": $a, "zone-b": $b}, failures: $failures}' >"$out/environment.json"
echo
if [ "$failures" -eq 0 ]; then
  echo "verdict: all checks passed" | tee -a "$out/verdict.txt"
else
  echo "verdict: $failures check(s) failed" | tee -a "$out/verdict.txt"
fi
exit "$failures"
