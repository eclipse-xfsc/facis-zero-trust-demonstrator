#!/usr/bin/env bash
# A second Participant on the token path, rehearsed on one meshed kind zone with the scripts a zone's
# owner runs: scripts/install-token-path/install.sh (install, prove, uninstall) on kind values with
# slice.json's second_participant block. The first Participant (ztd-participant) keeps kind's role
# viewer and the scope report:summary; the second (ztd-participant-b, its own ServiceAccount and its
# own client, registered by the install) has the role report-reader and the scope report:read, and
# the store a route for each scope. What is kind's own: the zone (scripts/verify-token-path-zone/
# verify.sh with TOKEN_PATH_STOP_AFTER_ZONE, plus this directory's zone-extra.yaml: the guard admits
# ztd-participant-b), the images, built from the working tree, and the fixture outcome signer.
#
# Groups; a FAIL fails the script:
#   1 zone        the zone laid out (or reused with ZONE_OUT)
#   2 values      the kind values with the second Participant: the connector's callers and network
#                 policy, the delegable scope report:read, the store's route report-read and its
#                 secret key, the scope map's role report-reader, ztd-participant-b.yaml
#   3 install     install-token-path install: the six releases
#   4 prove       install-token-path prove: every case, among them S1-S7 (the second Participant
#                 ready with its own token; its call answered with the full report where the first's
#                 has the summary; the resource's record names the store's client of the route
#                 report-read; the guard's allowed event names the second identity and its own client; a client the
#                 connector never registered refused at the challenge, invalid_client; the first
#                 Participant's client used from the second's identity: TOK-JKT-MISMATCH with another
#                 key's proof, TOK-CALLER-MISMATCH with its own). The slice sets caller_binding and the
#                 zone's guard requireCallerBinding (zone-extra.yaml), checked in group 2
#   5 uninstall   install-token-path uninstall --yes: first with values whose second Participant
#                 mounts another Secret, refused with nothing removed; then with the slice's values:
#                 the second release and its client's objects are gone with the rest
#   6 records     no record under --out holds a private key or an OpenBao token
#
#   scripts/verify-second-participant/verify.sh [--out DIR]   default .dev/second-participant
#   ZONE_OUT=<dir>   a zone already laid out by verify-token-path-zone with this directory's
#                    zone-extra.yaml (its --out), the cluster and registry kept: reused, not removed
#   KEEP=1           leave the cluster and the registry behind
#   SECOND_PARTICIPANT_KIND_CLUSTER (default ztd-second-participant), SECOND_PARTICIPANT_REGISTRY_NAME
#   (default kind-registry-second-participant), SECOND_PARTICIPANT_HOST_REGISTRY (default 127.0.0.1:5012)
# Needs what verify-token-path-zone needs. Never run by CI.
# shellcheck disable=SC2015 # pass and fail never fail: "A && pass || fail" is if-then-else here
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
out=.dev/second-participant
while [ $# -gt 0 ]; do
  case "$1" in --out) [ $# -ge 2 ] || { echo "usage: $0 [--out DIR]" >&2; exit 2; }; out=$2; shift 2 ;; *) echo "usage: $0 [--out DIR]" >&2; exit 2 ;; esac
done
for tool in docker helm kind kubectl python3 jq; do command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 2; }; done
cluster=${SECOND_PARTICIPANT_KIND_CLUSTER:-ztd-second-participant}
reg_name=${SECOND_PARTICIPANT_REGISTRY_NAME:-kind-registry-second-participant}
host_reg=${SECOND_PARTICIPANT_HOST_REGISTRY:-127.0.0.1:5012}
keep=false; case "${KEEP:-}" in '' | 0 | false | no) ;; *) keep=true ;; esac
if [ -e "$out" ] && [ ! -d "$out" ]; then echo "--out $out is not a directory" >&2; exit 1; fi
if [ -d "$out" ] && [ -n "$(ls -A "$out")" ]; then echo "--out $out is not empty: give a new or empty directory" >&2; exit 1; fi
if [ -z "${ZONE_OUT:-}" ] && { kind get clusters 2>/dev/null | grep -Fxq "$cluster" || docker inspect "$reg_name" >/dev/null 2>&1; }; then
  echo "refusing to replace an existing local cluster ($cluster) or registry ($reg_name)" >&2; exit 1
fi
umask 077
mkdir -p "$out"; out="$(cd "$out" && pwd)"
mkdir -p "$out/values"; : > "$out/cases.md"
ns=ztd-data
second=ztd-participant-b
work=$(mktemp -d)
export KUBECONFIG="$work/kubeconfig"
failed=0 passed=0 completed=false owned=false
say()  { printf '%s\n' "$*" | tee -a "$out/cases.md"; }
pass() { say "PASS  $*"; passed=$((passed + 1)); }
fail() { say "FAIL  $*"; failed=1; }
step() { say "== $*"; }
k() { kubectl --context "kind-$cluster" "$@"; }
h() { helm --kube-context "kind-$cluster" "$@"; }
finish() {
  rc=$?
  trap '' HUP INT TERM
  if [ "$rc" != 0 ] || [ "$completed" != true ]; then say "FAIL  stopped before its end (exit $rc) during: $(grep '^== ' "$out/cases.md" | tail -1 | sed 's/^== //')"; failed=1; fi
  if grep -rlE 'BEGIN (EC )?PRIVATE KEY|(hvs|s)\.[A-Za-z0-9]{24,}' "$out" >/dev/null 2>&1; then
    say "FAIL  6 a record holds a private key or an OpenBao token: $(grep -rlE 'BEGIN (EC )?PRIVATE KEY|(hvs|s)\.[A-Za-z0-9]{24,}' "$out" | sed "s|$out/||" | tr '\n' ' ')"; failed=1
  else say "PASS  6 no record under --out holds a private key or an OpenBao token"; passed=$((passed + 1)); fi
  { echo "second Participant on a zone: $([ "$failed" = 0 ] && echo PASS || echo FAIL) ($passed case(s) passed) at $(date -u +%FT%TZ)"; grep -E '^(PASS|FAIL) ' "$out/cases.md"; } > "$out/verdict.txt"
  if [ "$keep" = false ] && [ "$owned" = true ]; then kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; docker rm -f "$reg_name" >/dev/null 2>&1 || true; fi
  [ "$keep" = true ] || rm -rf "$work"
  [ "$rc" != 0 ] || [ "$failed" = 0 ] || rc=1
  exit "$rc"
}
trap finish EXIT
trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM

# ---------------------------------------------------------------- 1 zone
step "1 zone"
if [ -n "${ZONE_OUT:-}" ]; then
  zone=$(cd "$ZONE_OUT" && pwd)
  [ -s "$zone/cluster-uid.txt" ] || { fail "1 ZONE_OUT $zone holds no cluster-uid.txt"; exit 1; }
  kind export kubeconfig --name "$cluster" --kubeconfig "$KUBECONFIG" >/dev/null
  pass "1 the zone laid out by verify-token-path-zone is reused ($zone)"
else
  zone="$out/zone"
  owned=true   # refused above when either name existed: what is there after this is the run's
  TOKEN_PATH_STOP_AFTER_ZONE=1 TOKEN_PATH_ZONE_EXTRA="$root/scripts/verify-second-participant/zone-extra.yaml" TOKEN_PATH_KIND_CLUSTER="$cluster" \
    TOKEN_PATH_REGISTRY_NAME="$reg_name" TOKEN_PATH_HOST_REGISTRY="$host_reg" scripts/verify-token-path-zone/verify.sh --out "$zone" > "$out/zone.log" 2>&1 \
    || { fail "1 the zone was not laid out: $(tail -3 "$out/zone.log" | tr '\n' ' ')"; exit 1; }
  kind export kubeconfig --name "$cluster" --kubeconfig "$KUBECONFIG" >/dev/null
  pass "1 the zone is laid out by scripts/verify-token-path-zone/verify.sh (TOKEN_PATH_STOP_AFTER_ZONE, this directory's zone-extra.yaml)"
fi
uid=$(cat "$zone/cluster-uid.txt")
export EXPECTED_CLUSTER_UID="$uid" KUBE_CONTEXT="kind-$cluster"

# ---------------------------------------------------------------- 2 values
step "2 values: the kind slice with a second Participant"
mkdir -p "$work/kind-slice"; cp -R "$zone/values/." "$work/kind-slice/"
python3 - "$work/kind-slice" "$second" <<'PY'
import json, sys, yaml
d, second = sys.argv[1:3]
def load(n): return yaml.safe_load(open(f"{d}/{n}.yaml"))
def dump(n, v): yaml.safe_dump(v, open(f"{d}/{n}.yaml", "w"), sort_keys=False)
s = json.load(open(f"{d}/slice.json"))
s["scope_map"].append({"role": "report-reader", "scopes": ["report:read"]})
s["routes"].append({"name": "report-read", "tenant": "report-read", "role": "report-reader", "scope": "report:read",
                    "client_name": "store-route-read", "client_secret_key": "client-secret-read"})
s["second_participant"] = {"release": second, "client_name": "participant-b", "scope": "report:read"}
s["caller_binding"] = True
json.dump(s, open(f"{d}/slice.json", "w"), indent=1)
co = load("ztd-connector")
ns = next(c["namespace"] for c in co["callers"]["oauth"] if c["name"] == "ztd-participant")
co["oauth"]["registrarDelegableScopes"] = sorted(set(co["oauth"]["registrarDelegableScopes"]) | {"report:read"})
co["callers"]["oauth"].append({"namespace": ns, "name": second})
co["networkPolicy"]["ingressFrom"].append({"podSelector": {"matchLabels": {"app.kubernetes.io/name": second}}})
dump("ztd-connector", co)
ts = load("ztd-token-store")
ts["runtime"]["credentialKeys"] = ts["runtime"]["credentialKeys"] + ["client-secret-read"]
dump("ztd-token-store", ts)
pa = load("ztd-participant")
pb = json.loads(json.dumps(pa))
pb["name"] = second
pb["serviceAccount"] = {"create": True, "name": second}
pb["env"]["PARTICIPANT_OUTCOME_ROLE"] = "report-reader"
pb["secretMounts"] = [{"name": "client", "secretName": f"{second}-client", "mountPath": "/var/run/client"}]
dump(second, pb)
PY
cp "$work/kind-slice/"*.yaml "$work/kind-slice/slice.json" "$out/values/"
pass "2 the kind values name the second Participant $second (role report-reader, scope report:read) beside ztd-participant (role viewer, scope report:summary), with the store's route of each scope, and bind each Participant's client to its workload (slice.json caller_binding; values/)"
# The guard the zone runs requires the binding (zone-extra.yaml): read from its configuration.
got=$(k -n "$ns" get configmap ztd-guard-config -o go-template='{{index .data "config.json"}}' 2>/dev/null | jq -r '.require_caller_binding // false' 2>/dev/null) || got=""
[ "$got" = true ] && pass "2 the zone's guard requires the caller binding: require_caller_binding is true in ConfigMap $ns/ztd-guard-config" \
  || fail "2 the zone's guard does not require the caller binding: require_caller_binding is '${got:-not read}' in ConfigMap $ns/ztd-guard-config"

# ---------------------------------------------------------------- 3 install
step "3 install"
if scripts/install-token-path/install.sh install --values "$work/kind-slice" --out "$out/install" > "$out/install.log" 2>&1; then
  got=$(h list -n "$ns" -o json | jq -r --arg b "$second" '[.[] | select(.name == "ztd-participant" or .name == $b) | .name + "=" + .status] | sort | join(" ")') || got=""
  [ "$got" = "$(printf '%s\n' "ztd-participant=deployed" "$second=deployed" | LC_ALL=C sort | tr '\n' ' ' | sed 's/ $//')" ] && pass "3 install-token-path install exits 0 on the kind values, and both Participants' releases are deployed ($got)" \
    || fail "3 install exits 0, but the Participants' releases are: '$got'"
else fail "3 install: $(tail -3 "$out/install.log" | tr '\n' ' ')"; exit 1; fi

# ---------------------------------------------------------------- 4 prove
step "4 prove"
if scripts/install-token-path/install.sh prove --values "$work/kind-slice" --out "$out/prove" > "$out/prove.log" 2>&1; then
  got=$(grep -cE '^PASS  S[1-7] ' "$out/prove/verdict.txt" || true)
  [ "$got" = 7 ] && pass "4 prove: $(head -1 "$out/prove/verdict.txt"); the second Participant's cases S1-S7 among them" \
    || fail "4 prove passes, but $got of the seven cases S1-S7 are in its verdict"
else fail "4 prove: $(head -1 "$out/prove/verdict.txt" 2>/dev/null); $(grep -E '^FAIL ' "$out/prove/verdict.txt" 2>/dev/null | cut -c1-300 | tr '\n' ' ')"; fi

# ---------------------------------------------------------------- 5 uninstall
step "5 uninstall"
# First with values that name the same release but another client Secret: the release is then not
# this install's, and uninstall must stop before it removes anything.
mkdir -p "$work/other-slice"; cp -R "$work/kind-slice/." "$work/other-slice/"
python3 - "$work/other-slice/$second.yaml" <<'PY'
import sys, yaml
v = yaml.safe_load(open(sys.argv[1]))
v["secretMounts"][0]["secretName"] = "ztd-participant-other-client"
yaml.safe_dump(v, open(sys.argv[1], "w"), sort_keys=False)
PY
before=$(h list -n "$ns" -o json | jq -r '[.[].name] | sort | join(" ")') || before=""
if scripts/install-token-path/install.sh uninstall --yes --values "$work/other-slice" --out "$out/uninstall-other" > "$out/uninstall-other.log" 2>&1; then
  fail "5a uninstall with values whose second Participant mounts another Secret exits 0: it should have refused"
else
  after=$(h list -n "$ns" -o json | jq -r '[.[].name] | sort | join(" ")') || after=""
  grep -q "is not this install's second Participant" "$out/uninstall-other.log" && [ -n "$before" ] && [ "$before" = "$after" ] \
    && pass "5a uninstall with values whose second Participant mounts another Secret refuses: '$(grep -o "release $second is not this install's second Participant[^.]*" "$out/uninstall-other.log" | head -1)', and every release is still there ($after)" \
    || fail "5a uninstall with the other values: releases before '$before', after '$after'; its log: $(tail -2 "$out/uninstall-other.log" | tr '\n' ' ')"
fi
if scripts/install-token-path/install.sh uninstall --yes --values "$work/kind-slice" --out "$out/uninstall" > "$out/uninstall.log" 2>&1; then
  left=$(h list -n "$ns" -o json | jq -r '[.[] | select(.name != "ztd-guard") | .name] | join(" ")')
  if listed=$(k -n "$ns" get secret,configmap -o name); then objects=$(grep -E "/$second-client\$" <<<"$listed" | tr '\n' ' ' || true); else objects="(the Secrets and ConfigMaps of $ns could not be read)"; fi
  [ -z "$left" ] && [ -z "$objects" ] && pass "5 uninstall --yes exits 0; no release of the slice is left in $ns (ztd-guard aside), and neither is the second Participant's Secret or ConfigMap $second-client" \
    || fail "5 after uninstall: releases '$left', objects '$objects'"
else fail "5 uninstall: $(tail -3 "$out/uninstall.log" | tr '\n' ' ')"; fi

# ---------------------------------------------------------------- records
jq -n --arg commit "$(git rev-parse HEAD)" --arg tree "$([ -z "$(git status --porcelain)" ] && echo clean || echo dirty)" --arg uid "$uid" \
  --arg kubernetes "$(k version -o json | jq -r .serverVersion.gitVersion)" \
  '{commit: $commit, tree: $tree, cluster_uid: $uid, kubernetes: $kubernetes}' > "$out/environment.json"
completed=true
