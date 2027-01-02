#!/usr/bin/env bash
# Tests measure.sh against a simulated kubectl and curl: no cluster is contacted.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd); work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
mkdir "$work/bin"; export STATE="$work/state" KUBECONFIG="$work/none"
# Two replicas, p1 on port 1001 and p2 on 1002. $STATE holds the number of creates sent. All go to p1, but with
# CASE=both the first goes to p2.
cat > "$work/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
down='Error from server (Forbidden): error when creating "STDIN": admission webhook "validation.gatekeeper.sh" denied the request: [ztd-verified-images] ADM-PROVIDER-DOWN: verification did not finish within 6s'
case "$*" in
  *current-context*) echo stub ;;
  *port-forward*pod/p1*) echo "Forwarding from 127.0.0.1:1001 -> 9090"; echo $$ >> "$STATE.pids"; exec sleep 97531 ;;
  *port-forward*pod/p2*) echo "Forwarding from 127.0.0.1:1002 -> 9090"; echo $$ >> "$STATE.pids"; exec sleep 97531 ;;
  *"get pods"*) jq -n '{items: [("p1", "p2") | {metadata: {name: ., uid: .}, status: {conditions: [{type: "Ready", status: "True"}], containerStatuses: [{restartCount: 0}]}}]}' ;;
  *create*) cat > /dev/null; echo x >> "$STATE"; n=$(grep -c . "$STATE")
    case "$CASE-$n" in late-1|both-1|both-2) echo "$down" >&2; exit 1 ;; mixed-1) printf '%s\nother\n' "$down" >&2; exit 1 ;; esac
    echo pod/x ;;
esac
STUB
cat > "$work/bin/curl" <<'STUB'
#!/usr/bin/env bash
n=$(grep -c . "$STATE"); other=0; [ "$CASE" != both ] || [ "$n" -eq 0 ] || { other=1; n=$((n - 1)); }
case "$*" in *:1002/*) n=$other ;; esac
misses=$n; [ "$CASE" != cached ] || misses=0
sum=${SUM:-$n.5}
[ "$CASE" != hostile ] || n='ports[$(touch${IFS}$STATE.run)]'
printf 'ztd_admission_cache_misses_total %s\nztd_admission_request_duration_seconds_count %s\nztd_admission_request_duration_seconds_sum %s\n' "$misses" "$n" "$sum"
STUB
chmod +x "$work/bin/kubectl" "$work/bin/curl"
printf 'kind: Pod\nmetadata:\n  name: x-RUN\n' > "$work/pod.yaml"
bad=0; n=0
check() { # <name> <wanted exit> <wanted text> <command...>
  local name=$1 want=$2 text=$3 got out; shift 3; n=$((n + 1)); : > "$STATE"
  out=$(PATH="$work/bin:$PATH" "$@" 2>&1); got=$?
  if [ "$got" -eq "$want" ] && grep -qF -- "$text" <<<"$out"; then echo "ok   $name"; else echo "BAD  $name: exit $got"; echo "$out"; bad=$((bad + 1)); fi
}
m="$here/measure.sh"; export CASE
cold() { CASE=$1; check "cold $1" "$2" "$3" "$m" cold "$work/out-$1" "$work/pod.yaml" signed; }
cold first 0 'time-outs: replica 1 0, replica 2 0, in the provider: 1000 ms'
# The sums as Go prints them: the shortest exact value, here up to 17 decimals.
for SUM in 0.30000000000000004 3.4028234567890123 1.2345678901234567e-05 1.234567e+06; do export SUM; rm -rf "$work/out-first"; cold first 0 'in the provider: 0 ms'; done; unset SUM
cold late 0 'time-outs: replica 1 1, replica 2 0, in the provider: not measured'
cold both 0 'time-outs: replica 1 1, replica 2 1, in the provider: not measured'
cold cached 1 'answered from its cache: not cold'
cold mixed 1 'not the expected answer for the signed pod'
cold hostile 1 'a metric is not a plain number'
CASE=hostile check "samples hostile" 1 'a metric is not a plain number' "$m" samples "$work/out-samples" 0
[ ! -e "$STATE.run" ] || { echo "BAD  a metric ran a command"; bad=$((bad + 1)); }
# running: whether a port-forward of this test is still alive, or the pause of the script it ran
running() { local p; while read -r p; do ! kill -0 "$p" 2>/dev/null || return 0; done < "$STATE.pids"; pgrep -f "sleep $pause\$" > /dev/null; }
pause=$((100000 + $$))    # only this run's
CASE=first; : > "$STATE"; : > "$STATE.pids"; PATH="$work/bin:$PATH" "$m" samples "$work/out-term" "$pause" > "$work/term.log" 2>&1 & pid=$!
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do ! grep -q 'sample 1 read' "$work/term.log" || break; sleep 0.5; done
start=$SECONDS; : "${pid:?}"; kill -TERM "$pid"; wait "$pid"; n=$((n + 1))
if [ $((SECONDS - start)) -le 5 ] && grep -q 'port-forwards closed' "$work/term.log" && ! running; then echo "ok   an interruption closes everything at once"; else echo "BAD  interruption"; bad=$((bad + 1)); fi

jq -n '{webhooks: [{name: "a", failurePolicy: "Fail", timeoutSeconds: 3}], gatekeeperMutatingWebhooks: [], provider: {url: "u", timeout: 2}, trust: {k: "v"},
  deployments: ({"a": 1, "b": 2, "ztd-admission-provider": 2} | map_values({replicas: ., template: {spec: {containers: [{args: ["--request-timeout=1s", "--x"]}]}}})),
  constraints: {c: {}}, templates: {t: {rego: "r"}}, gatekeeperConfig: {g: {match: []}}, otherPolicy: {}, selectedNamespaces: {n: {}}, readyEndpoints: {s: 2}}' > "$work/before"
compare() { # <name> <wanted exit> <text> <change of the second state> [limits]
  local name=$1 want=$2 text=$3; jq "$4" "$work/before" > "$work/after"; shift 4; check "compare $name" "$want" "$text" "$m" compare "$work/before" "$work/after" "$@"
}
compare limits 0 'nothing but the time limits differs' '.webhooks[0].timeoutSeconds = 10 | .provider.timeout = 8 | .deployments["ztd-admission-provider"].template.spec.containers[0].args[0] = "--request-timeout=6s"' 10 8 6
compare "wrong limits" 1 'the limits are not the expected' . 10 8 6
for change in '.webhooks[0].failurePolicy = "Ignore"' '.trust.k = "w"' '.templates.t.rego = ""' '.gatekeeperConfig.g.match = ["n"]' '.otherPolicy.a = {}' '.constraints.d = {}' \
  '.selectedNamespaces.o = {}' '.readyEndpoints.s = 1' '.deployments.a.replicas = 0' '.deployments["ztd-admission-provider"].template.spec.containers[0].args[1] = "--y"'; do
  compare "$change" 1 'more than the time limits differs' "$change"
done
for part in webhooks provider deployments trust constraints templates gatekeeperConfig selectedNamespaces readyEndpoints; do compare "without $part" 1 'is not a whole state' "del(.$part)"; done
echo "$n cases, $bad bad"
[ "$bad" -eq 0 ]
