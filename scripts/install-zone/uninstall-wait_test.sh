#!/usr/bin/env bash
# The installer's wait before it removes release spire (install.sh, uninstall and
# spiffe_volumes_released). The SPIFFE CSI driver leaves the nodes with that release, and the kubelet
# unmounts a volume of the driver through it, so a pod that is still ending with such a volume
# mounted has to be gone first: otherwise it is never removed and holds its namespace in Terminating.
# The cases, over the kind zone's ten releases, all installed:
#   - no pod mounts the volume: the ten releases go in reverse order, the pods are read once and
#     nothing is waited for;
#   - ztd-openbao-0 is ending with the volume mounted: the pods are read again until it is gone, all
#     of it after istio-base and before spire, the run names it once, and the ten releases go; every
#     one of those reads carries a request timeout;
#   - two such pods in two namespaces: spire goes only when both are gone;
#   - a pod that starts ending while the first one is waited for: waited for too, still before spire;
#   - a pod that ends and comes back under the same name, not being deleted: the run goes on;
#   - the pod does not end within STEP_TIMEOUT: the run stops and names it, spire, spire-crds and the
#     umbrella stay, and a second run, the pod gone, removes them;
#   - the pods cannot be listed (the cluster does not answer, or answers with nothing): the run stops
#     the same way, with spire in place;
#   - a pod that mounts the volume and is not being deleted, one that is ending without the volume
#     and one that is ending with another driver's volume: none is waited for;
#   - spire not installed: the pods are not read;
#   - a STEP_TIMEOUT the wait cannot count: refused before anything is removed.
#
# No cluster: stub kubectl, helm and sleep on PATH. The stub helm keeps one file per installed
# release: `status` answers from it and `uninstall` removes it. The stub kubectl answers version,
# config view, get namespace and get crd, and serves get pods from a file, counting the reads: a pod
# of that file is listed from read `from`, is being deleted from read `ending` and is gone from read
# `gone` (STUB_PODS_BROKEN: the read fails, or answers with nothing). After 50 reads it fails, so a
# wait that never ends is a failed case and not a hung job. The stub sleep returns at once, except
# in the case that runs into the timeout. Every call is logged, and any other call fails.
#
#   scripts/install-zone/uninstall-wait_test.sh
#
# Needs jq, curl and python3 with PyYAML. Exit status: the number of failed cases.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
install=$root/scripts/install-zone/install.sh
zone=$root/deployment/helm/ztd/ci/values.yaml
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0
python3 -c 'import yaml' 2>/dev/null || { echo 'python3 needs PyYAML - the cases need it' >&2; exit 1; }

mkdir -p "$work/bin"
cat >"$work/bin/kubectl" <<'SH'
#!/usr/bin/env bash
echo "kubectl $*" >>"$STUB_LOG"
args=()
while [ $# -gt 0 ]; do
  case $1 in
    --context|-o|--output|-n|--namespace) shift 2 ;;
    -*) shift ;;
    *) args+=("$1"); shift ;;
  esac
done
case "${args[0]:-} ${args[1]:-}" in
  "version "*) exit 0 ;;
  "config view") echo "apiVersion: v1"; exit 0 ;;
  "get namespace") echo "namespace/${args[2]:-}"; exit 0 ;;
  "get crd") echo '{"items":[]}'; exit 0 ;;
  "get pods")
    [ "${STUB_PODS_BROKEN:-}" != unreachable ] || { echo "Unable to connect to the server: net/http: TLS handshake timeout" >&2; exit 1; }
    [ "${STUB_PODS_BROKEN:-}" != empty ] || exit 0
    read=$(( $(cat "$STUB_STATE/reads") + 1 ))
    echo "$read" >"$STUB_STATE/reads"
    [ "$read" -le 50 ] || { echo "kubectl stub: more than 50 reads of the pods" >>"$STUB_LOG"; exit 1; }
    jq --argjson read "$read" '{items: [.items[]
      | select((.stub.from // 0) <= $read and (.stub.gone // 1000) > $read)
      | (if (.stub.ending // 1000) <= $read then .metadata.deletionTimestamp = "2026-01-01T00:00:00Z" else . end)
      | del(.stub)]}' "$STUB_STATE/pods.json"
    exit ;;
esac
echo "kubectl stub: refused" >>"$STUB_LOG"
exit 1
SH
cat >"$work/bin/helm" <<'SH'
#!/usr/bin/env bash
echo "helm $*" >>"$STUB_LOG"
[ "${1:-}" != --kube-context ] || shift 2
case "${1:-}" in
  status) [ -e "$STUB_STATE/release-${2:-}" ]; exit ;;
  uninstall) [ -e "$STUB_STATE/release-${2:-}" ] || exit 1; rm "$STUB_STATE/release-$2"; echo "release \"$2\" uninstalled"; exit 0 ;;
esac
exit 1
SH
cat >"$work/bin/sleep" <<'SH'
#!/usr/bin/env bash
echo "sleep $*" >>"$STUB_LOG"
[ -z "${STUB_SLEEP:-}" ] || exec /bin/sleep "$STUB_SLEEP"
SH
chmod +x "$work/bin/kubectl" "$work/bin/helm" "$work/bin/sleep"

# pod <namespace> <name> <driver of its CSI volume, or none> [from=N] [ending=N] [gone=N]: one pod of
# the stub's list, with the reads at which it appears, starts being deleted and is gone
pod() {
  local ns=$1 name=$2 driver=$3 stub='{}' kv; shift 3
  for kv in "$@"; do stub=$(jq -c --arg k "${kv%%=*}" --argjson v "${kv#*=}" '.[$k] = $v' <<<"$stub"); done
  jq -cn --arg ns "$ns" --arg n "$name" --arg driver "$driver" --argjson stub "$stub" '{
    metadata: {namespace: $ns, name: $n}, stub: $stub,
    spec: {volumes: ([{name: "config", configMap: {name: "config"}}]
      + (if $driver == "none" then [] else [{name: "workload-socket", csi: {driver: $driver, readOnly: true}}] end))}}'
}
releases="ztd spire-crds spire istio-base istiod istio-cni zone-policy ztd-openbao otel-node otel-gateway"
# state <case> <pod...>: the ten releases installed and the given pods in the cluster
state() {
  local name=$1 r; shift
  mkdir -p "$work/$name"
  for r in $releases; do : >"$work/$name/release-$r"; done
  printf '%s\n' "$@" | jq -s '{items: .}' >"$work/$name/pods.json"
  : >"$work/$name.calls"
}
# run <case>: the uninstall over that state, its output in $work/<case>.out, its status in $work/<case>.rc
run() {
  local rc=0
  echo 0 >"$work/$1/reads"
  PATH="$work/bin:$PATH" STUB_LOG="$work/$1.calls" STUB_STATE="$work/$1" STUB_SLEEP="${SLEEP:-}" \
    STUB_PODS_BROKEN="${BROKEN:-}" ZONE_VALUES="$zone" KUBE_CONTEXT=stub STEP_TIMEOUT="${TIMEOUT:-7s}" INSTALL_ZONE_CACHE="$work/cache" \
    "$install" uninstall >"$work/$1.out" 2>&1 || rc=$?
  echo "$rc" >"$work/$1.rc"
}
pass() { echo "PASS  $1"; }
miss() { echo "FAIL  $1 ($2)"; sed 's/^/        /' "$work/$3.out" | tail -6; failures=$((failures + 1)); }
# removed <case>: the releases helm uninstalled, in order, on one line
removed() { sed -n 's/^helm uninstall \([a-z-]*\) .*/\1/p' "$work/$1.calls" | tr '\n' ' ' | sed 's/ $//'; }
# reads <case>: how many times the pods were read
reads() { grep -c '^kubectl .* get pods ' "$work/$1.calls" || true; }
# between <case>: every read of the pods comes after istio-base went and before spire does
between() {
  local first last base spire
  first=$(grep -n '^kubectl .* get pods ' "$work/$1.calls" | head -1 | cut -d: -f1)
  last=$(grep -n '^kubectl .* get pods ' "$work/$1.calls" | tail -1 | cut -d: -f1)
  base=$(grep -n '^helm uninstall istio-base ' "$work/$1.calls" | head -1 | cut -d: -f1)
  spire=$(grep -n '^helm uninstall spire ' "$work/$1.calls" | head -1 | cut -d: -f1)
  [ -n "$first" ] && [ -n "$base" ] && [ "$first" -gt "$base" ] && { [ -z "$spire" ] || [ "$last" -lt "$spire" ]; }
}
# named <case>: the pods the run said it waits for, one line of the run per line
named() { sed -n 's/^uninstall spire: waiting for the pods that are ending with a SPIFFE CSI volume mounted: //p' "$work/$1.out"; }
all="otel-gateway otel-node ztd-openbao zone-policy istio-cni istiod istio-base spire spire-crds ztd"
early="otel-gateway otel-node ztd-openbao zone-policy istio-cni istiod istio-base"

what="no pod mounts the volume: the ten releases go in reverse order, the pods are read once and nothing is waited for"
state none "$(pod ztd-mgmt plain none)"
run none
if [ "$(cat "$work/none.rc")" != 0 ]; then miss "$what" "the uninstall failed" none
elif [ "$(removed none)" != "$all" ]; then miss "$what" "removed: $(removed none)" none
elif [ "$(reads none)" != 1 ] || ! between none; then miss "$what" "$(reads none) reads of the pods, or not between istio-base and spire" none
elif [ -n "$(named none)" ] || grep -q '^sleep ' "$work/none.calls"; then miss "$what" "the run waited" none
else pass "$what"; fi

what="ztd-openbao-0 ending with the volume mounted: spire goes only once it is gone, and the run names it once"
state ending "$(pod ztd-mgmt ztd-openbao-0 csi.spiffe.io ending=1 gone=3)"
run ending
if [ "$(cat "$work/ending.rc")" != 0 ]; then miss "$what" "the uninstall failed" ending
elif [ "$(reads ending)" != 3 ] || ! between ending; then miss "$what" "$(reads ending) reads of the pods, or not between istio-base and spire" ending
elif [ "$(named ending)" != "ztd-mgmt/ztd-openbao-0" ]; then miss "$what" "named: $(named ending | tr '\n' '|')" ending
elif [ "$(grep -c '^sleep 2$' "$work/ending.calls")" != 2 ]; then miss "$what" "not two waits of two seconds" ending
elif [ "$(removed ending)" != "$all" ]; then miss "$what" "removed: $(removed ending)" ending
else pass "$what"; fi

what="every read of the pods carries a request timeout, so a cluster that does not answer cannot outlast the wait"
if [ "$(grep -c '^kubectl .* get pods .* --request-timeout=10s ' "$work/ending.calls")" != 3 ]; then miss "$what" "a read without --request-timeout=10s" ending
else pass "$what"; fi

what="two ending pods with the volume, in two namespaces: spire goes only when both are gone"
state two "$(pod ztd-mgmt ztd-openbao-0 csi.spiffe.io ending=1 gone=2)" "$(pod ztd-data caller csi.spiffe.io ending=1 gone=4)"
run two
if [ "$(cat "$work/two.rc")" != 0 ]; then miss "$what" "the uninstall failed" two
elif [ "$(reads two)" != 4 ] || ! between two; then miss "$what" "$(reads two) reads of the pods, or not between istio-base and spire" two
elif [ "$(named two | tr '\n' '|')" != "ztd-mgmt/ztd-openbao-0 ztd-data/caller|ztd-data/caller|" ]; then miss "$what" "named: $(named two | tr '\n' '|')" two
elif [ "$(removed two)" != "$all" ]; then miss "$what" "removed: $(removed two)" two
else pass "$what"; fi

what="a pod that starts ending while another is waited for is waited for too, before spire"
state next "$(pod ztd-mgmt ztd-openbao-0 csi.spiffe.io ending=1 gone=2)" "$(pod ztd-data late csi.spiffe.io ending=2 gone=4)"
run next
if [ "$(cat "$work/next.rc")" != 0 ]; then miss "$what" "the uninstall failed" next
elif [ "$(reads next)" != 4 ] || ! between next; then miss "$what" "$(reads next) reads of the pods, or not between istio-base and spire" next
elif [ "$(named next | tr '\n' '|')" != "ztd-mgmt/ztd-openbao-0|ztd-data/late|" ]; then miss "$what" "named: $(named next | tr '\n' '|')" next
elif [ "$(removed next)" != "$all" ]; then miss "$what" "removed: $(removed next)" next
else pass "$what"; fi

what="a pod that ends and comes back under the same name, not being deleted, does not hold the run"
state again "$(pod ztd-data caller-0 csi.spiffe.io ending=1 gone=2)" "$(pod ztd-data caller-0 csi.spiffe.io from=2)"
run again
if [ "$(cat "$work/again.rc")" != 0 ]; then miss "$what" "the uninstall failed" again
elif [ "$(reads again)" != 2 ] || ! between again; then miss "$what" "$(reads again) reads of the pods, or not between istio-base and spire" again
elif [ "$(removed again)" != "$all" ]; then miss "$what" "removed: $(removed again)" again
else pass "$what"; fi

what="a pod that does not end within STEP_TIMEOUT stops the run: named, spire and the releases after it stay"
state stuck "$(pod ztd-mgmt ztd-openbao-0 csi.spiffe.io ending=1)"
SLEEP=0.3 TIMEOUT=4s run stuck
want="install-zone: uninstall of spire refused: after 4s these pods are still ending with a SPIFFE CSI volume mounted: ztd-mgmt/ztd-openbao-0; spire and the releases after it were not removed, run uninstall again once they are gone"
if [ "$(cat "$work/stuck.rc")" = 0 ]; then miss "$what" "the uninstall reported success" stuck
elif ! grep -qxF -- "$want" "$work/stuck.out"; then miss "$what" "no refusal naming the pod" stuck
elif [ "$(reads stuck)" -lt 2 ]; then miss "$what" "the pods were read once only" stuck
elif [ "$(removed stuck)" != "$early" ]; then miss "$what" "removed: $(removed stuck)" stuck
elif [ ! -e "$work/stuck/release-spire" ] || [ ! -e "$work/stuck/release-spire-crds" ] || [ ! -e "$work/stuck/release-ztd" ]; then miss "$what" "a later release is gone" stuck
else pass "$what"; fi

what="the same zone, the pod gone: a second run removes spire, spire-crds and the umbrella"
: >"$work/stuck.calls"
echo '{"items": []}' >"$work/stuck/pods.json"
run stuck
if [ "$(cat "$work/stuck.rc")" != 0 ]; then miss "$what" "the second uninstall failed" stuck
elif [ "$(removed stuck)" != "spire spire-crds ztd" ]; then miss "$what" "removed: $(removed stuck)" stuck
else pass "$what"; fi

want="install-zone: uninstall of spire: the pods of stub could not be listed; spire and the releases after it were not removed"
for how in unreachable empty; do
  what="pods that cannot be listed (the cluster unreachable) stop the run with spire in place"
  [ "$how" = unreachable ] || what="pods that cannot be listed (an empty answer) stop the run with spire in place"
  state "broken-$how" "$(pod ztd-mgmt ztd-openbao-0 csi.spiffe.io ending=1)"
  BROKEN=$how run "broken-$how"
  if [ "$(cat "$work/broken-$how.rc")" = 0 ]; then miss "$what" "the uninstall reported success" "broken-$how"
  elif ! grep -qxF -- "$want" "$work/broken-$how.out"; then miss "$what" "no refusal naming the listing" "broken-$how"
  elif [ "$(removed "broken-$how")" != "$early" ]; then miss "$what" "removed: $(removed "broken-$how")" "broken-$how"
  else pass "$what"; fi
done

what="a pod with the volume that is not being deleted, and ending pods without it or with another driver's, are not waited for"
state others "$(pod ztd-data workload csi.spiffe.io)" "$(pod ztd-data plain none ending=1)" "$(pod ztd-data other-driver csi.example.test ending=1)"
run others
if [ "$(cat "$work/others.rc")" != 0 ]; then miss "$what" "the uninstall failed" others
elif [ "$(reads others)" != 1 ] || [ -n "$(named others)" ]; then miss "$what" "$(reads others) reads of the pods; named: $(named others | tr '\n' '|')" others
elif [ "$(removed others)" != "$all" ]; then miss "$what" "removed: $(removed others)" others
else pass "$what"; fi

what="spire not installed: the pods are not read"
state nospire "$(pod ztd-mgmt ztd-openbao-0 csi.spiffe.io ending=1)"
mv "$work/nospire/release-spire" "$work/nospire/not-installed-spire"
run nospire
if [ "$(cat "$work/nospire.rc")" != 0 ]; then miss "$what" "the uninstall failed" nospire
elif [ "$(reads nospire)" != 0 ]; then miss "$what" "the pods were read" nospire
elif ! grep -qxF "uninstall spire: not installed" "$work/nospire.out"; then miss "$what" "the run does not say spire is not installed" nospire
else pass "$what"; fi

what="a STEP_TIMEOUT the wait cannot count is refused before anything is removed"
state timeout "$(pod ztd-mgmt plain none)"
TIMEOUT=1.5m run timeout
want="install-zone: STEP_TIMEOUT=1.5m is not whole hours, minutes and seconds (10m, 90s, 1h30m), which the wait before spire counts; nothing was removed"
if [ "$(cat "$work/timeout.rc")" = 0 ]; then miss "$what" "the uninstall reported success" timeout
elif ! grep -qxF -- "$want" "$work/timeout.out"; then miss "$what" "no refusal naming the value" timeout
elif [ -n "$(removed timeout)" ]; then miss "$what" "removed: $(removed timeout)" timeout
else pass "$what"; fi

exit "$failures"
