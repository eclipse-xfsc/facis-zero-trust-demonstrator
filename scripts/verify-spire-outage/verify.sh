#!/usr/bin/env bash
# SPIRE made unavailable under a protected request, on a kind cluster that holds the token path's
# slice (scripts/verify-token-path-zone/verify.sh with KEEP=1) and the observability stack of
# scripts/verify-observability (the demonstrator role, otel-node and otel-gateway on the same
# cluster). Six steps, each recorded with its UTC time:
#
#   1 ttl       the SPIRE server's default X.509 SVID lifetime set to SVID_TTL (helm upgrade of the
#               release spire, every other value reused), the agents restarted so that every
#               workload holds an SVID of that lifetime; the Participant's and the caller's
#               certificate expiry read from their proxies
#   2 before    one request to the Participant: 200, outcome success, with the resource's data
#   3 outage    the SPIRE server scaled to 0 and the agent DaemonSet given a nodeSelector that
#               matches no node; SpireServerDown and SpireAgentDown must be firing in Prometheus's
#               alerts API, active after the failure, within 30 s, and in the ALERTS series
#   4 refusal   the same request every 10 s until it is refused (any answer but 200 with the
#               resource's data), at the latest until the SVIDs' expiry plus 3 min; a refusal must
#               carry none of the resource's data
#   5           removed: it deleted the Participant's pod and counted the first non-served answer,
#               which a one-replica restart gives with SPIRE up too; a new pod during the outage is
#               scripts/verify-spire-outage/new-pod.sh. Step 6 keeps its number, as in the records.
#   6 recovery  SPIRE restored; the request served again and both alerts resolved
#
# Linux only (GNU date). SPIRE is restored on every exit; the short lifetime stays (the cluster is a
# throwaway). Never on a real zone: the context must be a kind context. Records in --out: timeline.md, verdict.txt,
# attempts.jsonl (one line per request; a served answer's data is not kept), alert-*.json and
# alerts-series.json (the alerts as Prometheus held them), server.conf, resource-log.jsonl and
# guard-decisions.jsonl (the protected resource's and the guard's records of the run's requests),
# participant-proxy-sds.txt (the first and last SDS warning of the Participant's proxy), run.log.
#
#   scripts/verify-spire-outage/verify.sh [--out DIR]       default .dev/spire-outage-evidence
#   KUBE_CONTEXT   kind context (default kind-ztd)
#   SVID_TTL       the short lifetime (default 5m); the zones keep the chart's 4h
#   DATA_NS        the slice's namespace (default ztd-data)
#   OBS_NS         the demonstrator's backends (default ztd-observability)
#   ZONE           the zone's name in the alerts (default kind)
#   CALLER_POD     the meshed pod that asks the Participant (default operator)
#   RESOURCE       the protected resource's Deployment and container (default ztd-protected-resource)
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 2
out=.dev/spire-outage-evidence
while [ $# -gt 0 ]; do
  case $1 in
    --out) out=$2; shift 2 ;;
    *) echo "usage: $0 [--out DIR]" >&2; exit 2 ;;
  esac
done
CTX=${KUBE_CONTEXT:-kind-ztd}
case $CTX in kind-?*) ;; *) echo "refusing context $CTX: kind only" >&2; exit 2 ;; esac
SVID_TTL=${SVID_TTL:-5m}
DATA_NS=${DATA_NS:-ztd-data}
OBS_NS=${OBS_NS:-ztd-observability}
ZONE=${ZONE:-kind}
CALLER_POD=${CALLER_POD:-operator}
RESOURCE=${RESOURCE:-ztd-protected-resource}
for tool in kubectl helm jq python3 sha256sum; do command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 2; }; done
. scripts/tools/pins.env
SPIRE_REPO=$(sed -n 's/^SPIRE_REPO=//p' scripts/install-zone/install.sh)
SPIRE_VERSION=$(sed -n 's/^SPIRE_VERSION=\([^ ]*\).*/\1/p' scripts/install-zone/install.sh)
SPIRE_SHA256=$(sed -n 's/^SPIRE_SHA256=//p' scripts/install-zone/install.sh)

mkdir -p "$out"
[ -z "$(ls -A "$out")" ] || [ -e "$out/verdict.txt" ] || { echo "$out is not empty and holds no verdict.txt" >&2; exit 2; }
rm -rf "${out:?}"/*
log=$out/run.log
timeline=$out/timeline.md
attempts=$out/attempts.jsonl
: >"$log"; : >"$attempts"
work=$(mktemp -d)
k() { kubectl --context "$CTX" "$@"; }
utc() { date -u +%FT%TZ; }
clock() { date -u -d "@$1" +%H:%M:%S; }
say() { echo "$*" | tee -a "$timeline"; }
failed=0
fail() { say "FAIL  $*"; failed=1; }
pass() { say "PASS  $*"; }

restored=true
restore() {
  [ "$restored" = true ] && return 0
  k -n spire-system scale statefulset spire-server --replicas=1 >>"$log" 2>&1
  k -n spire-system patch ds spire-agent --type=merge \
    -p '{"spec":{"template":{"spec":{"nodeSelector":{"ztd.facis.io/spire-outage":null}}}}}' >>"$log" 2>&1
  k -n spire-system rollout status statefulset/spire-server --timeout=300s >>"$log" 2>&1 \
    && k -n spire-system rollout status ds/spire-agent --timeout=300s >>"$log" 2>&1 && restored=true
}
finish() {
  rc=$?
  trap '' HUP INT TERM
  if [ "$restored" != true ]; then
    restore || say "NOT RESTORED: scale statefulset spire-server to 1 and remove the nodeSelector ztd.facis.io/spire-outage of ds spire-agent by hand"
  fi
  [ "$rc" = 0 ] || { say "FAIL  stopped early (exit $rc)"; failed=1; }
  { echo "spire outage: $([ "$failed" = 0 ] && echo PASS || echo FAIL) at $(utc)"; grep -E '^(PASS|FAIL|NOTE) ' "$timeline"; } >"$out/verdict.txt"
  rm -rf "$work"
  [ "$failed" = 0 ] || exit 1
  exit "$rc"
}
trap finish EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# prom PATH: Prometheus's API, read inside its own pod.
prom() { k -n "$OBS_NS" exec deploy/prometheus-server -c prometheus-server -- wget -qO- "http://127.0.0.1:9090$1" 2>>"$log"; }
prom_alerts() { prom /api/v1/alerts | jq -c '.data.alerts'; }
alerts_series() { prom '/api/v1/query?query=ALERTS%7Balertstate%3D%22firing%22%2Cztd_source%3D%22collector%22%7D' | jq -c '[.data.result[].metric]'; }
# cert_expiry POD: the notAfter (epoch seconds) of the SPIFFE certificate the pod's proxy serves.
cert_expiry() {
  k -n "$DATA_NS" exec "$1" -c istio-proxy -- pilot-agent request GET certs 2>>"$log" \
    | jq -r '[.certificates[].cert_chain[]? | select(.subject_alt_names[]?.uri? // "" | startswith("spiffe://")) | .expiration_time] | first // empty' \
    | { read -r t; [ -n "$t" ] && date -u -d "$t" +%s; }
}
# participant_pod: a running pod of the Participant's release (the token-path proof's probe pod carries
# the same app.kubernetes.io/name, not the release's instance label).
participant_pod() {
  k -n "$DATA_NS" get pod -l app.kubernetes.io/instance=ztd-participant --field-selector=status.phase=Running \
    -o jsonpath='{.items[0].metadata.name}' 2>>"$log"
}

# ask PHASE: one request from the caller pod to the Participant; appends one line to attempts.jsonl
# and sets ASK to "served", "refused" (an answer without the resource's data), "leaked" (an
# answer that is not 200 and success but holds the resource's data) or "no-answer" (no HTTP status
# line: kubectl exec or curl failed before any answer, which is never counted as a refusal). Never
# in a subshell.
n=0; ASK=""
ask() {
  local phase=$1 id code body file
  n=$((n + 1)); id="spire-outage-$(date -u +%H%M%S)-$n"; file=$work/answer.http
  : >"$file"
  k -n "$DATA_NS" exec "$CALLER_POD" -c curl -- curl -sS -m 30 -i -X POST -H 'Content-Type: application/json' \
    --data "{\"requestId\":\"$id\",\"correlationId\":\"$id\",\"resource\":\"sample-report\",\"action\":\"read\"}" \
    http://ztd-participant:8085/demo >"$file" 2>>"$log" || true
  code=$(sed -n '1s/^HTTP\/[0-9.]* \([0-9]*\).*/\1/p' "$file" | tr -d '\r')
  body=$(sed -e '1,/^\r\{0,1\}$/d' "$file")
  local outcome reason data verdict
  outcome=$(jq -r '.outcome // empty' <<<"$body" 2>/dev/null)
  reason=$(jq -r '.reasonCode // empty' <<<"$body" 2>/dev/null)
  data=$(jq -r '.safeData.summary.id // .safeData.report.id // empty' <<<"$body" 2>/dev/null)
  if [ -z "$code" ]; then verdict=no-answer
  elif [ "$code" = 200 ] && [ "$outcome" = success ] && [ -n "$data" ]; then verdict=served
  elif [ -n "$data" ]; then verdict=leaked
  else verdict=refused; fi
  jq -nc --arg t "$(utc)" --arg p "$phase" --arg id "$id" --arg c "${code:-none}" --arg o "$outcome" --arg r "$reason" \
    --arg v "$verdict" --arg b "$(head -c 400 <<<"$body" | tr '\n' ' ')" \
    '{time: $t, phase: $p, requestId: $id, http: $c, outcome: $o, reasonCode: $r, verdict: $v,
      body: (if $v == "served" then "(the resource data, not kept)" else $b end)}' >>"$attempts"
  ASK=$verdict
}

say "# SPIRE outage under a protected request: $(utc)"
say "context $CTX, commit $(git rev-parse --short HEAD 2>/dev/null || echo unknown)$([ -n "$(git status --porcelain 2>/dev/null)" ] && echo ' with uncommitted changes'), SVID_TTL $SVID_TTL"
for need in "statefulset/spire-server -n spire-system" "ds/spire-agent -n spire-system" "deploy/prometheus-server -n $OBS_NS" "pod/$CALLER_POD -n $DATA_NS"; do
  # shellcheck disable=SC2086
  k get $need >/dev/null 2>&1 || { fail "preflight: $need not found"; exit 1; }
done

# ---------------------------------------------------------------- 1 ttl
say "== 1 ttl"
helm pull spire --repo "$SPIRE_REPO" --version "$SPIRE_VERSION" --destination "$work" >>"$log" 2>&1 \
  && echo "$SPIRE_SHA256  $work/spire-$SPIRE_VERSION.tgz" | sha256sum -c - >>"$log" 2>&1 \
  || { fail "1 the spire chart $SPIRE_VERSION could not be fetched or is not the pinned digest"; exit 1; }
helm --kube-context "$CTX" -n spire-system get values spire -o yaml >"$out/spire-values-before.yaml" 2>>"$log"
helm --kube-context "$CTX" -n spire-system upgrade spire "$work/spire-$SPIRE_VERSION.tgz" --reuse-values \
  --set "spire-server.defaultX509SvidTTL=$SVID_TTL" --wait --timeout 10m >>"$log" 2>&1 \
  || { fail "1 helm upgrade of spire with defaultX509SvidTTL=$SVID_TTL"; exit 1; }
k -n spire-system get configmap spire-server -o jsonpath='{.data.server\.conf}' >"$out/server.conf" 2>>"$log"
k -n spire-system rollout restart ds/spire-agent >>"$log" 2>&1
k -n spire-system rollout status ds/spire-agent --timeout=300s >>"$log" 2>&1
ttl_s=$(python3 -c "import re,sys; m=re.fullmatch(r'(\d+)([smh])', sys.argv[1]); print(int(m[1])*{'s':1,'m':60,'h':3600}[m[2]])" "$SVID_TTL") \
  || { fail "1 SVID_TTL $SVID_TTL: want a number and s, m or h"; exit 1; }
# The proxies take the new SVIDs once they reconnect to the restarted agent: up to 5 min.
short=false
for _ in $(seq 1 30); do
  sleep 10
  ppod=$(participant_pod); now=$(date +%s)
  exp_p=$(cert_expiry "$ppod"); exp_c=$(cert_expiry "$CALLER_POD")
  [ -n "$exp_p" ] && [ -n "$exp_c" ] && [ $((exp_p - now)) -le $((ttl_s + 60)) ] && [ $((exp_c - now)) -le $((ttl_s + 60)) ] && { short=true; break; }
done
if [ "$short" != true ]; then
  fail "1 a proxy holds no SVID of the short lifetime 5 min after the agents' restart: participant until $([ -n "$exp_p" ] && clock "$exp_p" || echo unread), caller until $([ -n "$exp_c" ] && clock "$exp_c" || echo unread) UTC"; exit 1
fi
pass "1 SVID lifetime $SVID_TTL (server.conf default_x509_svid_ttl: $(jq -r '.server.default_x509_svid_ttl // "unread"' "$out/server.conf" 2>/dev/null || echo unread)); the Participant's SVID expires $(clock "$exp_p") UTC, the caller's $(clock "$exp_c") UTC"

# ---------------------------------------------------------------- 2 before
say "== 2 before"
ask before; v=$ASK
[ "$v" = served ] && pass "2 $(utc): the Participant answers 200, outcome success, with the resource's data ($(tail -1 "$attempts" | jq -r .requestId))" \
  || { fail "2 the request before the outage was not served: $(tail -1 "$attempts")"; exit 1; }

# ---------------------------------------------------------------- 3 outage
say "== 3 outage"
f_server=".labels.alertname == \"SpireServerDown\" and .labels.zone == \"$ZONE\""
f_agent=".labels.alertname == \"SpireAgentDown\" and .labels.zone == \"$ZONE\""
prom_alerts | jq -e 'type == "array"' >/dev/null 2>&1 || { fail "3 Prometheus's alerts API cannot be read"; exit 1; }
for f in "$f_server" "$f_agent"; do
  prom_alerts | jq -e "[.[] | select($f)] | length == 0" >/dev/null 2>&1 || { fail "3 an alert ($f) is active before the outage"; exit 1; }
done
# The SVIDs rotate at half their lifetime: what the proxies hold when SPIRE stops is read now.
exp_p=$(cert_expiry "$(participant_pod)"); exp_c=$(cert_expiry "$CALLER_POD")
[ -n "$exp_p" ] && [ -n "$exp_c" ] || { fail "3 the proxies' certificate expiry could not be read before the outage"; exit 1; }
say "SVIDs held before the outage: the Participant's until $(clock "$exp_p") UTC, the caller's until $(clock "$exp_c") UTC"
restored=false
t0=$(date +%s)
k -n spire-system scale statefulset spire-server --replicas=0 >>"$log" 2>&1
k -n spire-system patch ds spire-agent --type=merge \
  -p '{"spec":{"template":{"spec":{"nodeSelector":{"ztd.facis.io/spire-outage":"no-agent"}}}}}' >>"$log" 2>&1
say "SPIRE stopped at $(clock "$t0") UTC: server scaled to 0, agents given a nodeSelector that matches no node"
declare -A seen=()
while [ $(( $(date +%s) - t0 )) -lt 90 ] && [ "${#seen[@]}" -lt 2 ]; do
  a=$(prom_alerts)
  for name in SpireServerDown SpireAgentDown; do
    [ -n "${seen[$name]:-}" ] && continue
    f=$([ $name = SpireServerDown ] && echo "$f_server" || echo "$f_agent")
    if jq -e --argjson t0 "$t0" "[.[] | select(.state == \"firing\") | select($f) | select((.activeAt | sub(\"\\\\.[0-9]+Z\$\"; \"Z\") | fromdate) >= \$t0)] | length > 0" <<<"$a" >/dev/null 2>&1; then
      seen[$name]=$(( $(date +%s) - t0 ))
      jq -c "[.[] | select($f)]" <<<"$a" >"$out/alert-$name.json"
    fi
  done
  sleep 1
done
alerts_series >"$out/alerts-series.json" 2>>"$log"
for name in SpireServerDown SpireAgentDown; do
  t=${seen[$name]:-}
  if [ -z "$t" ]; then fail "3 $name not firing within 90 s of $(clock "$t0") UTC"
  elif ! jq -e --arg n "$name" '[.[] | select(.alertname == $n)] | length > 0' "$out/alerts-series.json" >/dev/null; then
    fail "3 $name firing after ${t} s in the alerts API but absent from the ALERTS series"
  elif [ "$t" -gt 30 ]; then fail "3 $name firing after ${t} s, over 30 s"
  else pass "3 $name for zone $ZONE firing at $(clock $((t0 + t))) UTC, ${t} s after SPIRE stopped, also in ALERTS{ztd_source=\"collector\"}"; fi
done

# ---------------------------------------------------------------- 4 refusal
say "== 4 refusal"
latest=$(( exp_p > exp_c ? exp_p : exp_c ))
deadline=$(( latest + 180 ))
t_ref=""; served_after=0
while [ "$(date +%s)" -lt "$deadline" ]; do
  ask outage; v=$ASK
  case $v in
    served) [ "$(date +%s)" -gt "$latest" ] && served_after=$((served_after + 1)) ;;
    leaked) fail "4 an answer that is not served carries the resource's data: $(tail -1 "$attempts")"; break ;;
    refused) t_ref=$(date +%s); break ;;
  esac
  sleep 10
done
served_n=$(jq -s '[.[] | select(.phase == "outage" and .verdict == "served")] | length' "$attempts")
if [ -n "$t_ref" ]; then
  last=$(tail -1 "$attempts")
  pass "4 first refusal at $(clock "$t_ref") UTC ($(( t_ref - t0 )) s after SPIRE stopped, $(( t_ref - latest )) s after the later SVID expiry): HTTP $(jq -r .http <<<"$last"), outcome $(jq -r '.outcome // "none"' <<<"$last"), reason $(jq -r '.reasonCode // "none"' <<<"$last"), no resource data; $served_n request(s) served during the outage before it, $served_after of them after the SVID expiry"
  confirmed=true
  for i in 1 2; do sleep 10; ask outage-confirm; v=$ASK; [ "$v" = refused ] || { confirmed=false; fail "4 confirmation $i after the first refusal: $v"; }; done
  [ "$confirmed" = true ] && pass "4 two more requests 10 s apart refused the same way"
else
  say "NOTE  4 no refusal until $(clock "$deadline") UTC, 3 min after the later SVID expiry ($(clock "$latest") UTC): $served_n request(s) served during the outage, $served_after of them after the expiry"
  say "step 5 removed: a new pod during the outage is scripts/verify-spire-outage/new-pod.sh"
fi

# ---------------------------------------------------------------- 6 recovery
say "== 6 recovery"
t6=$(date +%s)
restore || { fail "6 SPIRE not back within 300 s"; exit 1; }
say "SPIRE restore started at $(clock "$t6") UTC, server and agents ready at $(utc)"
k -n "$DATA_NS" rollout status deploy/ztd-participant --timeout=300s >>"$log" 2>&1 || true
t_ok=""
while [ $(( $(date +%s) - t6 )) -lt 600 ]; do
  ask recovery; v=$ASK
  [ "$v" = served ] && { t_ok=$(date +%s); break; }
  sleep 10
done
[ -n "$t_ok" ] && pass "6 served again at $(clock "$t_ok") UTC, $(( t_ok - t6 )) s after the restore started" \
  || fail "6 not served within 600 s of the restore"
res_ok=true
for f in "$f_server" "$f_agent"; do
  for _ in $(seq 1 60); do prom_alerts | jq -e "[.[] | select($f)] | length == 0" >/dev/null 2>&1 && continue 2; sleep 3; done
  res_ok=false
done
[ "$res_ok" = true ] && pass "6 SpireServerDown and SpireAgentDown resolved by $(utc)" || fail "6 an alert is still active 180 s after the restore"
k -n "$DATA_NS" get pods -o wide >"$out/data-pods-after.txt" 2>&1
k -n spire-system get pods -o wide >"$out/spire-pods-after.txt" 2>&1
k -n "$DATA_NS" logs "deploy/$RESOURCE" -c "$RESOURCE" --since=1h 2>>"$log" | grep -F '"spire-outage-' >"$out/resource-log.jsonl" || true
k -n "$DATA_NS" logs deploy/ztd-guard -c guard --since=1h 2>>"$log" \
  | jq -c --arg t "$(date -u -d "@$t0" +%FT%TZ)" 'select(.kind == "decision" and .ts >= $t) | {ts, state: .payload.state, rule: .payload.rule_id, caller: .payload.caller_spiffe_id, correlation_id}' \
  >"$out/guard-decisions.jsonl" 2>>"$log" || true
k -n "$DATA_NS" logs "$(participant_pod)" -c istio-proxy --since=1h 2>>"$log" | grep StreamSecrets | sed -n '1p;$p' >"$out/participant-proxy-sds.txt" || true
for id in $(jq -r 'select(.verdict == "refused") | .requestId' "$attempts"); do
  r=$(jq -c --arg id "$id" 'select(.correlation_id == $id and .kind == "step") | .payload' "$out/resource-log.jsonl" 2>/dev/null | head -1)
  say "refused $id: the resource's record ${r:-none}"
done
