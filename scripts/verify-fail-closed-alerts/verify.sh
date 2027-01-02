#!/usr/bin/env bash
# The policy engine, TRAIN's resolver and the verification service away, one at a time, on a kind
# cluster that holds the token path's slice (scripts/verify-token-path-zone with KEEP=1, the guard's
# metrics.scraper set to the zone gateway) and the observability stack of scripts/verify-observability
# (the demonstrator role, otel-node and otel-gateway): ZtdGuardDependencyDown{dependency=
# "policy_engine"}, TrainResolverDown and VerificationServiceDown (deployment/helm/values/prometheus.yaml)
# must fire within 30 s and resolve once the Deployment is back. For each Deployment:
#   before    it has an available replica and its alert is not active; for the policy engine, the
#             caller's request to the Participant is served
#   outage    scaled to 0; the alert firing in Prometheus's alerts API, active after the scale, within
#             30 s, and in ALERTS{ztd_source="collector"}; for the policy engine, the same request
#             refused with none of the resource's data
#   recovery  scaled back; the Deployment available again, the alert resolved; for the policy
#             engine, the request served again
# A cluster without those services takes stand-ins.yaml (beside this script) and TCR/VS naming them.
# Never on a real zone: the context must be a kind context. Records in --out: timeline.md,
# verdict.txt, alert-<name>.json, alerts-series-<name>.json, run.log. Bash 4 or later.
#
#   scripts/verify-fail-closed-alerts/verify.sh [--out DIR]     default .dev/fail-closed-alerts
#   KUBE_CONTEXT   kind context (default kind-ztd)
#   OBS_NS         the demonstrator's backends (default ztd-observability)
#   ZONE           the zone's name in the alerts (default kind)
#   PDP            namespace/name of the policy evaluator's Deployment (default ztd-data/ztd-policy-evaluator)
#   CALLER_POD     the meshed pod in the PDP's namespace that asks the Participant (default operator)
#   TCR            namespace/name of the TRAIN resolver's Deployment (default ztd-mgmt/ztd-tcr)
#   VS             namespace/name of the verification service's (default ztd-mgmt/verification-service)
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 2
out=.dev/fail-closed-alerts
while [ $# -gt 0 ]; do
  case $1 in
    --out) out=$2; shift 2 ;;
    *) echo "usage: $0 [--out DIR]" >&2; exit 2 ;;
  esac
done
CTX=${KUBE_CONTEXT:-kind-ztd}
case $CTX in kind-?*) ;; *) echo "refusing context $CTX: kind only" >&2; exit 2 ;; esac
OBS_NS=${OBS_NS:-ztd-observability}
ZONE=${ZONE:-kind}
PDP=${PDP:-ztd-data/ztd-policy-evaluator}
CALLER_POD=${CALLER_POD:-operator}
TCR=${TCR:-ztd-mgmt/ztd-tcr}
VS=${VS:-ztd-mgmt/verification-service}
for tool in kubectl jq python3; do command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 2; }; done
mkdir -p "$out"
[ -z "$(ls -A "$out")" ] || [ -e "$out/verdict.txt" ] || { echo "$out is not empty and holds no verdict.txt" >&2; exit 2; }
rm -rf "${out:?}"/*
log=$out/run.log; timeline=$out/timeline.md
: >"$log"
k() { kubectl --context "$CTX" "$@"; }
utc() { date -u +%FT%TZ; }
clock() { python3 -c 'import sys,datetime; print(datetime.datetime.fromtimestamp(int(sys.argv[1]), datetime.timezone.utc).strftime("%H:%M:%S"))' "$1"; }
say() { echo "$*" | tee -a "$timeline"; }
failed=0
fail() { say "FAIL  $*"; failed=1; }
pass() { say "PASS  $*"; }
prom() { k -n "$OBS_NS" exec deploy/prometheus-server -c prometheus-server -- wget -qO- "http://127.0.0.1:9090$1" 2>>"$log"; }
prom_alerts() { prom /api/v1/alerts | jq -c '.data.alerts'; }

# ask: one request from the caller pod to the Participant, as scripts/verify-spire-outage asks it;
# prints served (200, outcome success, the resource's data), refused (an HTTP error status, none of
# the resource's data), leaked (the resource's data in any other answer), no-answer (no status) or
# unexpected (another 2xx/3xx without the data), and appends to attempts.jsonl.
n=0
ask() {
  local id body code data v
  n=$((n + 1)); id="fail-closed-$(date -u +%H%M%S)-$n"
  body=$(k -n "${PDP%/*}" exec "$CALLER_POD" -c curl -- curl -sS -m 30 -w '\n%{http_code}' -X POST -H 'Content-Type: application/json' \
    --data "{\"requestId\":\"$id\",\"correlationId\":\"$id\",\"resource\":\"sample-report\",\"action\":\"read\"}" \
    http://ztd-participant:8085/demo 2>>"$log")
  code=$(tail -n1 <<<"$body"); body=$(sed '$d' <<<"$body")
  data=$(jq -r '.safeData.summary.id // .safeData.report.id // empty' <<<"$body" 2>/dev/null)
  if [ "$code" = 200 ] && [ "$(jq -r '.outcome // empty' <<<"$body" 2>/dev/null)" = success ] && [ -n "$data" ]; then v=served
  elif [ -n "$data" ]; then v=leaked
  elif ! [[ $code =~ ^[1-5][0-9][0-9]$ ]] || [ "$code" = 000 ]; then v=no-answer
  elif [ "$code" -ge 400 ]; then v=refused; else v=unexpected; fi
  jq -nc --arg t "$(utc)" --arg id "$id" --arg c "${code:-none}" --arg v "$v" \
    --arg b "$([ "$v" = served ] && echo '(the resource data, not kept)' || head -c 400 <<<"$body" | tr '\n' ' ')" \
    '{time: $t, requestId: $id, http: $c, verdict: $v, body: $b}' >>"$out/attempts.jsonl"
  echo "$v"
}

down=""   # the Deployment scaled to 0 and not yet restored, namespace/name:replicas
finish() {
  rc=$?
  trap '' HUP INT TERM
  if [ -n "$down" ]; then
    local d=${down%:*}
    k -n "${d%/*}" scale deploy "${d#*/}" --replicas="${down##*:}" >>"$log" 2>&1 \
      || say "NOT RESTORED: scale deploy ${d#*/} -n ${d%/*} to ${down##*:} by hand"
  fi
  [ "$rc" = 0 ] || { say "FAIL  stopped early (exit $rc)"; failed=1; }
  { echo "fail-closed alerts: $([ "$failed" = 0 ] && echo PASS || echo FAIL) at $(utc)"; grep -E '^(PASS|FAIL|NOTE) ' "$timeline"; } >"$out/verdict.txt"
  [ "$failed" = 0 ] || exit 1
  exit "$rc"
}
trap finish EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

say "# Policy engine, TRAIN resolver and verification service away: $(utc)"
say "context $CTX, commit $(git rev-parse --short HEAD 2>/dev/null || echo unknown)$([ -n "$(git status --porcelain 2>/dev/null)" ] && echo ' with uncommitted changes')"
prom_alerts | jq -e 'type == "array"' >/dev/null 2>&1 || { fail "preflight: Prometheus's alerts API cannot be read"; exit 1; }

# case_down ALERT NAMESPACE/NAME JQ-FILTER-OF-THE-ALERT'S-LABELS ASK(yes|no)
case_down() {
  local name=$1 ns=${2%/*} dep=${2#*/} f fs t0 t seen="" a v asks=$4 replicas
  say "== $name ($ns/$dep)"
  f=".labels.alertname == \"$name\" and .labels.zone == \"$ZONE\" and $3"
  fs=${f//.labels./.}   # the same match on an ALERTS series' labels
  replicas=$(k -n "$ns" get deploy "$dep" -o jsonpath='{.spec.replicas}' 2>>"$log")
  [ "$(k -n "$ns" get deploy "$dep" -o jsonpath='{.status.availableReplicas}' 2>>"$log")" -ge 1 ] 2>/dev/null \
    || { fail "$name before: $ns/$dep has no available replica"; return; }
  prom_alerts | jq -e "[.[] | select($f)] | length == 0" >/dev/null 2>&1 \
    || { fail "$name before: the alert is already active"; return; }
  pass "$name before: $ns/$dep available, the alert not active"
  if [ "$asks" = yes ]; then
    v=$(ask); [ "$v" = served ] && pass "$name before: the request is served" || { fail "$name before: the request is $v"; return; }
  fi
  down=$2:$replicas; t0=$(date +%s)
  k -n "$ns" scale deploy "$dep" --replicas=0 >>"$log" 2>&1 || { fail "$name outage: the scale to 0 failed"; return; }
  say "$ns/$dep scaled to 0 at $(clock "$t0") UTC"
  while [ $(( $(date +%s) - t0 )) -lt 90 ] && [ -z "$seen" ]; do
    a=$(prom_alerts)
    if jq -e --argjson t0 "$t0" "[.[] | select(.state == \"firing\") | select($f) | select((.activeAt | sub(\"\\\\.[0-9]+Z\$\"; \"Z\") | fromdate) >= \$t0)] | length > 0" <<<"$a" >/dev/null 2>&1; then
      seen=$(( $(date +%s) - t0 )); jq -c "[.[] | select($f)]" <<<"$a" >"$out/alert-$name.json"
    fi
    sleep 1
  done
  prom "/api/v1/query?query=ALERTS%7Balertname%3D%22$name%22%2Calertstate%3D%22firing%22%2Cztd_source%3D%22collector%22%7D" \
    | jq -c "[.data.result[].metric | select($fs)]" >"$out/alerts-series-$name.json"
  if [ -z "$seen" ]; then fail "$name not firing within 90 s of $(clock "$t0") UTC"
  elif ! jq -e 'length > 0' "$out/alerts-series-$name.json" >/dev/null; then fail "$name firing after $seen s in the alerts API but absent from the ALERTS series"
  elif [ "$seen" -gt 30 ]; then fail "$name firing after $seen s, over 30 s"
  else pass "$name for zone $ZONE firing at $(clock $((t0 + seen))) UTC, $seen s after the scale to 0, also in ALERTS{ztd_source=\"collector\"}"; fi
  if [ "$asks" = yes ]; then
    v=$(ask); [ "$v" = refused ] && pass "$name outage: the request refused, no resource data: $(tail -1 "$out/attempts.jsonl" | jq -c '{http, body}')" \
      || fail "$name outage: the request is $v"
  fi
  t=$(date +%s)
  k -n "$ns" scale deploy "$dep" --replicas="$replicas" >>"$log" 2>&1 || { fail "$name recovery: the scale back failed"; exit 1; }
  k -n "$ns" rollout status deploy "$dep" --timeout=300s >>"$log" 2>&1 \
    && [ "$(k -n "$ns" get deploy "$dep" -o jsonpath='{.status.availableReplicas}' 2>>"$log")" = "$replicas" ] \
    || { fail "$name recovery: $ns/$dep not back to $replicas available replica(s) within 300 s"; exit 1; }
  down=""
  for _ in $(seq 1 60); do
    prom_alerts | jq -e "[.[] | select($f)] | length == 0" >/dev/null 2>&1 \
      && { pass "$name recovery: $ns/$dep available again, the alert resolved $(( $(date +%s) - t )) s after the scale back"
           if [ "$asks" = yes ]; then
             for _ in $(seq 1 30); do v=$(ask); [ "$v" = served ] && break; sleep 5; done
             [ "$v" = served ] && pass "$name recovery: the request served again" || fail "$name recovery: the request is still $v"
           fi
           return; }
    sleep 3
  done
  fail "$name recovery: the alert still active 180 s after the scale back"
}
case_down ZtdGuardDependencyDown "$PDP" '.labels.dependency == "policy_engine"' yes
case_down TrainResolverDown "$TCR" ".labels.k8s_namespace_name == \"${TCR%/*}\" and .labels.k8s_deployment_name == \"${TCR#*/}\"" no
case_down VerificationServiceDown "$VS" ".labels.k8s_namespace_name == \"${VS%/*}\" and .labels.k8s_deployment_name == \"${VS#*/}\"" no
