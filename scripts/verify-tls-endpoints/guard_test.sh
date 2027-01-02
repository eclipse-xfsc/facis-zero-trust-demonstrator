#!/usr/bin/env bash
# The context guard of verify.sh on the demonstrator cluster (scripts/lib/proof.sh, proof_guard_context
# demonstrator), with kubectl stubbed: nothing reaches a cluster. verify.sh takes a context of neither a
# kind nor a participant cluster only once it is confirmed, with a zone file of the demonstrator role
# (a relative path read from the caller's directory) and nodes of neither a kind nor a participant
# cluster, and then targets the zone file's zone.name; a call without the argument keeps refusing that
# context, whatever the environment holds. A run that passes the guard stops right after it, on a probe
# that does not exist (TLS_PROBE), before it reads anything else.
#
#   scripts/verify-tls-endpoints/guard_test.sh
#
# Needs bash 4+, jq and python3 with PyYAML. Exit status: the number of failed cases.
set -uo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

mkdir -p "$work/bin"
cat >"$work/bin/kubectl" <<'SH'
#!/usr/bin/env bash
# The nodes' provider IDs, one per line, from STUB_PROVIDERS (space-separated); nothing else is answered.
case " $* " in
  *" get nodes "*) for p in ${STUB_PROVIDERS:-}; do echo "$p"; done;;
  *) exit 1;;
esac
SH
chmod +x "$work/bin/kubectl"

python3 - "$root/deployment/helm/ztd/zones/ionos.yaml" "$work" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
yaml.safe_dump(d, open(f"{sys.argv[2]}/ionos.yaml", "w"))
d["zone"]["role"] = "participant"
yaml.safe_dump(d, open(f"{sys.argv[2]}/participant-role.yaml", "w"))
d["zone"]["role"], d["zone"]["name"] = "demonstrator", "zone-b"
yaml.safe_dump(d, open(f"{sys.argv[2]}/zone-name.yaml", "w"))
d["zone"]["name"] = "kind"
yaml.safe_dump(d, open(f"{sys.argv[2]}/kind-name.yaml", "w"))
PY

ctx=cluster-admin@hosted-test
# run <case> <want: refused text, or "passed"> <env...>: verify.sh under the env, outside CI, from $work
run() {
  local name=$1 want=$2 out rc; shift 2
  out=$(cd "$work" && env -u CI -u ZONE_VALUES -u ZTD_CONFIRM_CLUSTER PATH="$work/bin:$PATH" KUBE_CONTEXT=$ctx \
    TLS_PROBE="$work/no-probe" ZTD_EVIDENCE_DIR="$work/run-$RANDOM" "$@" "$root/scripts/verify-tls-endpoints/verify.sh" 2>&1); rc=$?
  if [ "$want" = passed ]; then
    if [ $rc -eq 125 ] && grep -q "no executable $work/no-probe" <<<"$out"; then echo "ok    $name"
    else echo "FAIL  $name: exit $rc: $out"; failures=$((failures + 1)); fi
  elif [ $rc -eq 125 ] && grep -qF -- "$want" <<<"$out"; then echo "ok    $name"
  else echo "FAIL  $name: exit $rc, expected a refusal with '$want': $out"; failures=$((failures + 1)); fi
}

run "the demonstrator cluster, confirmed, with its zone file and nodes of another provider: the guard passes" passed \
  ZTD_CONFIRM_CLUSTER=$ctx STUB_PROVIDERS="other://node-1 other://node-2"
run "a local copy of the zone file by an absolute ZONE_VALUES" passed \
  ZTD_CONFIRM_CLUSTER=$ctx ZONE_VALUES="$work/ionos.yaml" STUB_PROVIDERS="other://node-1"
run "a relative ZONE_VALUES is read from the caller's directory: its role refused" "zone.role is demonstrator, found 'participant'" \
  ZTD_CONFIRM_CLUSTER=$ctx ZONE_VALUES=participant-role.yaml STUB_PROVIDERS="other://node-1"
run "not confirmed: refused" "expected ZTD_CONFIRM_CLUSTER=$ctx, found it unset" \
  STUB_PROVIDERS="other://node-1"
run "confirmed for another context: refused" "expected ZTD_CONFIRM_CLUSTER=$ctx, found ZTD_CONFIRM_CLUSTER=zerotrust-b" \
  ZTD_CONFIRM_CLUSTER=zerotrust-b STUB_PROVIDERS="other://node-1"
run "a zone file of another role: refused" "zone.role is demonstrator, found 'participant'" \
  ZTD_CONFIRM_CLUSTER=$ctx ZONE_VALUES="$work/participant-role.yaml" STUB_PROVIDERS="other://node-1"
run "a demonstrator zone file naming a participant zone: refused" "found 'zone-b'" \
  ZTD_CONFIRM_CLUSTER=$ctx ZONE_VALUES="$work/zone-name.yaml" STUB_PROVIDERS="other://node-1"
run "a demonstrator zone file named kind: refused" "found 'kind'" \
  ZTD_CONFIRM_CLUSTER=$ctx ZONE_VALUES="$work/kind-name.yaml" STUB_PROVIDERS="other://node-1"
run "a node of a participant cluster under another context name: refused" "provider ID kind:// or onmetal://" \
  ZTD_CONFIRM_CLUSTER=$ctx STUB_PROVIDERS="other://node-1 onmetal://zone/node-2"
run "a node of a kind cluster under another context name: refused" "provider ID kind:// or onmetal://" \
  ZTD_CONFIRM_CLUSTER=$ctx STUB_PROVIDERS="kind://docker/x/node-1"
run "no node listed: refused" "unreachable, or no node listed" \
  ZTD_CONFIRM_CLUSTER=$ctx STUB_PROVIDERS=""

# Without the argument, as every other proof calls the guard, the same confirmed context is refused,
# with variables of any name that might read as an opt-in exported.
out=$(PATH="$work/bin:$PATH" ZTD_CONFIRM_CLUSTER=$ctx STUB_PROVIDERS="other://node-1" PROOF_DEMONSTRATOR_OPT_IN=1 \
  PROOF_DEMONSTRATOR=1 DEMONSTRATOR=1 bash -c '
  PROOF_NAME=guard-test CONTEXT=$1 CHART=$2/deployment/helm/ztd
  . "$2/scripts/lib/proof.sh"; proof_guard_context; echo "passed: $CLUSTER_KIND"' _ "$ctx" "$root" 2>&1); rc=$?
if [ $rc -eq 125 ] && grep -q "neither a kind cluster" <<<"$out"; then echo "ok    without the argument the demonstrator cluster is refused, an exported opt-in variable or not"
else echo "FAIL  without the argument: exit $rc: $out"; failures=$((failures + 1)); fi
# With it, the guard sets the target's zone name from the zone file.
out=$(PATH="$work/bin:$PATH" ZTD_CONFIRM_CLUSTER=$ctx STUB_PROVIDERS="other://node-1" bash -c '
  PROOF_NAME=guard-test CONTEXT=$1 CHART=$2/deployment/helm/ztd
  . "$2/scripts/lib/proof.sh"; proof_guard_context demonstrator; echo "$CLUSTER_KIND $zone_name"' _ "$ctx" "$root" 2>&1); rc=$?
if [ $rc -eq 0 ] && [ "$out" = "provider ionos" ]; then echo "ok    with the argument the target is the zone file's zone.name (ionos)"
else echo "FAIL  with the argument: exit $rc: $out"; failures=$((failures + 1)); fi
# Every other caller of the guard calls it without the argument.
others=$(grep -rln 'proof_guard_context' "$root/scripts" --include='*.sh' | grep -v -e '/scripts/lib/proof.sh$' -e '/verify-tls-endpoints/' \
  | xargs grep -l 'proof_guard_context [^#]*demonstrator' 2>/dev/null)
if [ -z "$others" ]; then echo "ok    no other proof calls the guard with the demonstrator argument"
else echo "FAIL  other proofs take the demonstrator cluster: $others"; failures=$((failures + 1)); fi

# The entries a run selects, by target: kind takes those of the two zones and none of the demonstrator
# cluster's alone; ionos takes its own.
python3 -c 'import json, sys, yaml; json.dump(yaml.safe_load(open(sys.argv[1]))["endpoints"], sys.stdout)' \
  "$root/scripts/verify-tls-endpoints/endpoints.yaml" >"$work/list.json"
select=$(sed -n "s/^mapfile -t entries < <(jq -c --arg t \"\$TARGET\" '\(.*\)' \"\$work\/list.json\")$/\1/p" "$root/scripts/verify-tls-endpoints/verify.sh")
if [ -z "$select" ]; then
  echo "FAIL  the entry selection of verify.sh was not found"; failures=$((failures + 1))
else
  names() { jq -r --arg t "$1" "$select | .name" "$work/list.json" | sort | paste -sd' ' -; }
  want_kind=$(jq -r '.[] | select(.zones | index("zone-a") or index("zone-b")) | .name' "$work/list.json" | sort | paste -sd' ' -)
  want_ionos=$(jq -r '.[] | select(.zones | index("ionos")) | .name' "$work/list.json" | sort | paste -sd' ' -)
  if [ "$(names kind)" = "$want_kind" ] && ! grep -qw telemetry-entry-zone-a <<<"$(names kind)"; then echo "ok    kind selects the zones' entries and none of the demonstrator cluster's alone"
  else echo "FAIL  kind selects: $(names kind)"; failures=$((failures + 1)); fi
  if [ "$(names ionos)" = "$want_ionos" ] && ! grep -qw spire-server <<<"$(names ionos)"; then echo "ok    ionos selects its own entries"
  else echo "FAIL  ionos selects: $(names ionos)"; failures=$((failures + 1)); fi
fi
exit "$failures"
