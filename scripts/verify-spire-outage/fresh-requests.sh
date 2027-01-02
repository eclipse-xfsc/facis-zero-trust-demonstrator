#!/usr/bin/env bash
# Fresh protected requests on an established session while SPIRE is away (ZT-52), on the cluster of
# verify.sh (the token path's slice with KEEP=1 and the observability stack). Steps, each with its UTC
# time in timeline.md:
#   1 ttl       SPIRE's default X.509 SVID lifetime set to SVID_TTL (helm upgrade of the release spire,
#               every other value reused), the agents restarted, until the Participant's and the
#               guard's proxies hold an SVID of that lifetime
#   2 healthy   HEALTHY_S seconds of one request a second from the same caller, across an SVID
#               rotation when HEALTHY_S exceeds half the lifetime: every one served (no spurious 503)
#   3 outage    SPIRE stopped (server 0, agents given a nodeSelector that matches no node);
#               SpireServerDown and SpireAgentDown firing within 30 s
#   4 expiry    the same caller asks every 2 s, over the connections its proxy already holds, until
#               60 s past the latest SVID either proxy holds; each request is identified and recorded
#               with its answer. The first expiry is the earlier of the caller's certificate (as the
#               guard's sidecar forwarded it) and the guard's own, both named by the guard's first
#               MESH-SVID-EXPIRED refusal. Pass: every request before it served, every one from it on
#               refused with none of the resource's data, the first refusal within 30 s of it
#   5 reconnect inside step 4, 8 s after the earlier SVID the proxies hold expires: the Participant's
#               connections to the guard reset (a TCP-reset rule in the guard pod's network namespace,
#               set from the kind node, for one request), so its proxy sets up a new connection, a full
#               handshake or a resumed TLS session; the next five requests refused, none with the
#               resource's data
#   6 recovery  SPIRE restored; the same caller served again; the alerts resolved
# The resource's record of every request (delivered or not) and the guard's decisions are kept.
# Kind only; Bash 4 or later; SPIRE restored on every exit.
#
#   scripts/verify-spire-outage/fresh-requests.sh [--out DIR]   default .dev/spire-fresh-requests
#   CALLER_FIRST=1  restart the guard's pod just before the outage, so that its SVID outlives the
#                 Participant's and the caller's credential lapses first
#   GUARD_FIRST=1   restart the Participant's pod just before the outage instead, so that the guard's
#                 own SVID lapses first
#   KUBE_CONTEXT  kind context (default kind-ztd)    KIND_CLUSTER  the kind cluster's name (default: the
#   context without kind-)    SVID_TTL (default 5m)    HEALTHY_S (default 180)
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 2
out=.dev/spire-fresh-requests
while [ $# -gt 0 ]; do case $1 in --out) out=$2; shift 2 ;; *) echo "usage: $0 [--out DIR]" >&2; exit 2 ;; esac; done
CTX=${KUBE_CONTEXT:-kind-ztd}
case $CTX in kind-?*) ;; *) echo "refusing context $CTX: kind only" >&2; exit 2 ;; esac
NODE=${KIND_CLUSTER:-${CTX#kind-}}-control-plane
SVID_TTL=${SVID_TTL:-5m}; HEALTHY_S=${HEALTHY_S:-180}
NS=ztd-data; OBS=ztd-observability; ZONE=${ZONE:-kind}
for tool in kubectl helm jq python3 docker shasum; do command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 2; }; done
. scripts/tools/pins.env
SPIRE_REPO=$(sed -n 's/^SPIRE_REPO=//p' scripts/install-zone/install.sh)
SPIRE_VERSION=$(sed -n 's/^SPIRE_VERSION=\([^ ]*\).*/\1/p' scripts/install-zone/install.sh)
SPIRE_SHA256=$(sed -n 's/^SPIRE_SHA256=//p' scripts/install-zone/install.sh)
mkdir -p "$out"
[ -z "$(ls -A "$out")" ] || [ -e "$out/verdict.txt" ] || { echo "$out is not empty and holds no verdict.txt" >&2; exit 2; }
rm -rf "${out:?}"/*
log=$out/run.log; timeline=$out/timeline.md; attempts=$out/attempts.jsonl
: >"$log"; : >"$attempts"
work=$(mktemp -d)
k() { kubectl --context "$CTX" "$@"; }
utc() { date -u +%FT%TZ; }
clock() { python3 -c 'import sys,datetime; print(datetime.datetime.fromtimestamp(int(sys.argv[1]), datetime.timezone.utc).strftime("%H:%M:%S"))' "$1"; }
iso() { python3 -c 'import sys,datetime; print(datetime.datetime.fromtimestamp(int(sys.argv[1]), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))' "$1"; }
epoch() { python3 -c 'import sys,datetime; print(int(datetime.datetime.fromisoformat(sys.argv[1].replace("Z", "+00:00")).timestamp()))' "$1"; }
say() { echo "$*" | tee -a "$timeline"; }
failed=0
fail() { say "FAIL  $*"; failed=1; }
pass() { say "PASS  $*"; }

restored=true
restore() {
  [ "$restored" = true ] && return 0
  k -n spire-system scale statefulset spire-server --replicas=1 >>"$log" 2>&1
  k -n spire-system patch ds spire-agent --type=merge -p '{"spec":{"template":{"spec":{"nodeSelector":{"ztd.facis.io/spire-outage":null}}}}}' >>"$log" 2>&1
  k -n spire-system rollout status statefulset/spire-server --timeout=300s >>"$log" 2>&1 \
    && k -n spire-system rollout status ds/spire-agent --timeout=300s >>"$log" 2>&1 && restored=true
}
finish() {
  rc=$?
  trap '' HUP INT TERM
  [ "$restored" = true ] || restore || say "NOT RESTORED: scale statefulset spire-server to 1 and remove the agents' nodeSelector ztd.facis.io/spire-outage by hand"
  [ "$rc" = 0 ] || { say "FAIL  stopped early (exit $rc)"; failed=1; }
  { echo "spire fresh requests: $([ "$failed" = 0 ] && echo PASS || echo FAIL) at $(utc)"; grep -E '^(PASS|FAIL|NOTE) ' "$timeline"; } >"$out/verdict.txt"
  rm -rf "$work"
  [ "$failed" = 0 ] || exit 1
  exit "$rc"
}
trap finish EXIT; trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM

prom() { k -n "$OBS" exec deploy/prometheus-server -c prometheus-server -- wget -qO- "http://127.0.0.1:9090$1" 2>>"$log"; }
# pod_of NAME: the running pod of the Participant's release (instance label; the slice's probe pod shares
# its name label) or of the guard (name label; the chart sets no instance label).
pod_of() {
  local sel="app.kubernetes.io/instance=$1"; [ "$1" = ztd-guard ] && sel="app.kubernetes.io/name=ztd-guard"
  k -n "$NS" get pod -l "$sel" --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}' 2>>"$log"
}
cert_expiry() {
  k -n "$NS" exec "$1" -c istio-proxy -- pilot-agent request GET certs 2>>"$log" \
    | jq -r --arg w "${2:-min}" '[.certificates[].cert_chain[]? | select(.subject_alt_names[]?.uri? // "" | startswith("spiffe://")) | .expiration_time] | if length == 0 then empty elif $w == "max" then max else min end' \
    | { read -r t; [ -n "$t" ] && epoch "$t"; }
}
# ask PHASE: one identified request from the caller pod to the Participant; one line in attempts.jsonl;
# ASK is served, refused (an HTTP status, none of the resource's data), leaked or no-answer.
n=0; ASK=""
ask() {
  local phase=$1 id file code body data verdict
  n=$((n + 1)); id="fresh-$(date -u +%H%M%S)-$n"; file=$work/answer.http; : >"$file"
  local t0; t0=$(python3 -c 'import time; print(f"{time.time():.3f}")')
  k -n "$NS" exec operator -c curl -- curl -sS -m 20 -i -X POST -H 'Content-Type: application/json' \
    --data "{\"requestId\":\"$id\",\"correlationId\":\"$id\",\"resource\":\"sample-report\",\"action\":\"read\"}" \
    http://ztd-participant:8085/demo >"$file" 2>>"$log" || true
  code=$(sed -n '1s/^HTTP\/[0-9.]* \([0-9]*\).*/\1/p' "$file" | tr -d '\r')
  body=$(sed -e '1,/^\r\{0,1\}$/d' "$file")
  data=$(jq -r '.safeData.summary.id // .safeData.report.id // empty' <<<"$body" 2>/dev/null)
  if [ -z "$code" ]; then verdict=no-answer
  elif [ "$code" = 200 ] && [ "$(jq -r '.outcome // empty' <<<"$body" 2>/dev/null)" = success ] && [ -n "$data" ]; then verdict=served
  elif [ -n "$data" ]; then verdict=leaked
  else verdict=refused; fi
  jq -nc --arg t "$t0" --arg p "$phase" --arg id "$id" --arg c "${code:-none}" --arg v "$verdict" \
    --arg o "$(jq -r '.outcome // empty' <<<"$body" 2>/dev/null)" --arg r "$(jq -r '.reasonCode // empty' <<<"$body" 2>/dev/null)" \
    '{epoch: ($t | tonumber), phase: $p, requestId: $id, http: $c, outcome: $o, reasonCode: $r, verdict: $v}' >>"$attempts"
  ASK=$verdict
}

say "# Fresh protected requests on an established session, SPIRE away: $(utc)"
say "context $CTX, commit $(git rev-parse --short HEAD 2>/dev/null)$([ -n "$(git status --porcelain 2>/dev/null)" ] && echo ' with uncommitted changes'), SVID_TTL $SVID_TTL"

k -n "$NS" get configmap ztd-guard-config -o jsonpath='{.data.config\.json}' 2>>"$log" | jq -e '.svid_freshness.own_certs_url' >/dev/null 2>&1 \
  || { fail "preflight: the guard runs without svid_freshness (the chart's svidFreshness)"; exit 1; }
say "== 1 ttl"
helm pull spire --repo "$SPIRE_REPO" --version "$SPIRE_VERSION" --destination "$work" >>"$log" 2>&1 \
  && echo "$SPIRE_SHA256  $work/spire-$SPIRE_VERSION.tgz" | shasum -a 256 -c - >>"$log" 2>&1 \
  || { fail "1 the spire chart could not be fetched or is not the pinned digest"; exit 1; }
helm --kube-context "$CTX" -n spire-system upgrade spire "$work/spire-$SPIRE_VERSION.tgz" --reuse-values \
  --set "spire-server.defaultX509SvidTTL=$SVID_TTL" --wait --timeout 10m >>"$log" 2>&1 || { fail "1 helm upgrade of spire"; exit 1; }
k -n spire-system rollout restart ds/spire-agent >>"$log" 2>&1
k -n spire-system rollout status ds/spire-agent --timeout=300s >>"$log" 2>&1
ttl_s=$(python3 -c "import re,sys; m=re.fullmatch(r'(\d+)([smh])', sys.argv[1]); print(int(m[1])*{'s':1,'m':60,'h':3600}[m[2]])" "$SVID_TTL")
short=false
for _ in $(seq 1 40); do
  sleep 10; now=$(date +%s)
  e_p=$(cert_expiry "$(pod_of ztd-participant)"); e_g=$(cert_expiry "$(pod_of ztd-guard)")
  [ -n "$e_p" ] && [ -n "$e_g" ] && [ $((e_p - now)) -le $((ttl_s + 60)) ] && [ $((e_g - now)) -le $((ttl_s + 60)) ] && { short=true; break; }
done
[ "$short" = true ] || { fail "1 the proxies hold no SVID of the short lifetime"; exit 1; }
pass "1 SVID lifetime $SVID_TTL: the Participant's SVID expires $(clock "$e_p") UTC, the guard's $(clock "$e_g") UTC"

say "== 2 healthy"
t_end=$(( $(date +%s) + HEALTHY_S )); bad=0; total=0
while [ "$(date +%s)" -lt "$t_end" ]; do
  ask healthy; total=$((total + 1)); [ "$ASK" = served ] || bad=$((bad + 1)); sleep 1
done
e_p2=$(cert_expiry "$(pod_of ztd-participant)"); e_g2=$(cert_expiry "$(pod_of ztd-guard)")
rot=$([ "$e_p2" != "$e_p" ] || [ "$e_g2" != "$e_g" ] && echo "an SVID rotated during it" || echo "no SVID rotated during it")
[ "$bad" = 0 ] && pass "2 $total requests over ${HEALTHY_S} s, all served ($rot)" || fail "2 $bad of $total requests not served ($rot)"

say "== 3 outage"
if [ "${CALLER_FIRST:-0}" = 1 ]; then
  k -n "$NS" rollout restart deploy/ztd-guard >>"$log" 2>&1 && k -n "$NS" rollout status deploy/ztd-guard --timeout=300s >>"$log" 2>&1
  for _ in $(seq 1 30); do ask warm; [ "$ASK" = served ] && break; sleep 2; done
  say "CALLER_FIRST: the guard's pod replaced before the outage ($(pod_of ztd-guard)); the request served again: $ASK"
elif [ "${GUARD_FIRST:-0}" = 1 ]; then
  k -n "$NS" rollout restart deploy/ztd-participant >>"$log" 2>&1 && k -n "$NS" rollout status deploy/ztd-participant --timeout=300s >>"$log" 2>&1
  for _ in $(seq 1 30); do ask warm; [ "$ASK" = served ] && break; sleep 2; done
  say "GUARD_FIRST: the Participant's pod replaced before the outage ($(pod_of ztd-participant)); the request served again: $ASK"
fi
e_p=$(cert_expiry "$(pod_of ztd-participant)"); e_g=$(cert_expiry "$(pod_of ztd-guard)"); e_pmax=$(cert_expiry "$(pod_of ztd-participant)" max)
[ -n "$e_p" ] && [ -n "$e_g" ] || { fail "3 the SVID expiries could not be read before the outage"; exit 1; }
say "SVIDs held before the outage: the Participant's proxy $(clock "$e_p") to $(clock "$e_pmax") UTC (oldest and newest it holds), the guard's until $(clock "$e_g") UTC"
restored=false; t0=$(date +%s)
k -n spire-system scale statefulset spire-server --replicas=0 >>"$log" 2>&1
k -n spire-system patch ds spire-agent --type=merge -p '{"spec":{"template":{"spec":{"nodeSelector":{"ztd.facis.io/spire-outage":"no-agent"}}}}}' >>"$log" 2>&1
say "SPIRE stopped at $(clock "$t0") UTC"
declare -A seen=()
while [ $(( $(date +%s) - t0 )) -lt 90 ] && [ "${#seen[@]}" -lt 2 ]; do
  a=$(prom /api/v1/alerts | jq -c '.data.alerts')
  for name in SpireServerDown SpireAgentDown; do
    [ -n "${seen[$name]:-}" ] && continue
    jq -e --arg n "$name" --arg z "$ZONE" --argjson t0 "$t0" '[.[] | select(.state == "firing" and .labels.alertname == $n and .labels.zone == $z) | select((.activeAt | sub("\\.[0-9]+Z$"; "Z") | fromdate) >= $t0)] | length > 0' <<<"$a" >/dev/null 2>&1 \
      && { seen[$name]=$(( $(date +%s) - t0 )); jq -c --arg n "$name" '[.[] | select(.labels.alertname == $n)]' <<<"$a" >"$out/alert-$name.json"; }
  done
  ask outage-early; sleep 1
done
for name in SpireServerDown SpireAgentDown; do
  t=${seen[$name]:-}
  if [ -z "$t" ]; then fail "3 $name not firing within 90 s"; elif [ "$t" -gt 30 ]; then fail "3 $name after $t s"
  else pass "3 $name firing $t s after SPIRE stopped"; fi
done

say "== 4 expiry (5 reconnect inside it)"
# The deadline is a minute past the latest SVID either proxy holds; which credential lapses first, and
# when, is read afterwards from the guard's first refusal, whose event names the caller's certificate's
# NotAfter as the sidecar forwarded it and the guard's own.
latest=$(( e_pmax > e_g ? e_pmax : e_g )); deadline=$(( latest + 60 ))
est=$(( e_p < e_g ? e_p : e_g )); reset_done=0
gpod=$(pod_of ztd-guard); ppod_ip=$(k -n "$NS" get pod "$(pod_of ztd-participant)" -o jsonpath='{.status.podIP}')
pid=$(docker exec "$NODE" sh -c "crictl inspectp --output go-template --template '{{.info.pid}}' \$(crictl pods --name $gpod -q --state ready | head -1)" 2>>"$log")
conns() { docker exec "$NODE" nsenter -t "$pid" -n ss -tnH state established 2>>"$log" | awk -v ip="$ppod_ip" '$3 ~ /:15006$/ && index($4, ip ":") == 1 {print $4}' | sort | tr '\n' ' '; }
rule=(INPUT -s "$ppod_ip" -p tcp --dport 15006 -j REJECT --reject-with tcp-reset)
while [ "$(date +%s)" -lt "$deadline" ]; do
  ask expiry; sleep 2
  if [ "$reset_done" = 0 ] && [ "$(date +%s)" -ge $(( est + 8 )) ]; then
    # 5 reconnect: the Participant's connections to the guard's sidecar reset (a TCP-reset rule in the
    # guard pod's network namespace for one request), so its proxy must set up a new connection, a
    # full handshake with its expired certificate or a resumed TLS session; five requests follow.
    reset_done=1; c_before=$(conns)
    docker exec "$NODE" nsenter -t "$pid" -n iptables -I "${rule[@]}" >>"$log" 2>&1 || fail "5 the reset rule could not be set"
    ask reset
    docker exec "$NODE" nsenter -t "$pid" -n iptables -D "${rule[@]}" >>"$log" 2>&1 || fail "5 the reset rule could not be removed"
    say "5 at $(utc), 8 s after the earlier SVID the proxies hold expired: the Participant's connections to the guard's sidecar ${c_before:-none}; one request met the reset ($ASK)"
    r5=0
    for _ in 1 2 3 4 5; do ask reconnect; [ "$ASK" = refused ] || r5=$((r5 + 1)); sleep 1; done
    say "5 established after the reset: $(conns)(a port not listed before is a new connection)"
    if [ "$r5" = 0 ]; then pass "5 after the reset, 5 requests refused, none with the resource's data"; else fail "5 $r5 of 5 requests after the reset not refused"; fi
  fi
done
k -n "$NS" logs deploy/ztd-guard -c guard --since=30m 2>>"$log" \
  | jq -c --arg t "$(iso "$t0")" 'select(.kind == "decision" and .ts >= $t) | {ts, state: .payload.state, reason_code: .payload.reason_code, detail: .payload.detail}' >"$work/decisions.jsonl" 2>>"$log"
python3 - "$attempts" "$work/decisions.jsonl" >"$work/expiry.txt" <<'EXPIRY'
import json, sys, re, datetime
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
decs = [json.loads(l) for l in open(sys.argv[2]) if l.strip()]
svid = [d for d in decs if d.get("reason_code") == "MESH-SVID-EXPIRED"]
if not svid:
    print("none"); sys.exit()
d = svid[0]
ts = lambda v: datetime.datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp()
caller = ts(re.search(r"caller_not_after=(\S+)", d["detail"]).group(1))
own = ts(re.search(r"own_not_after=(\S+)", d["detail"]).group(1))
which = d["detail"].split()[0]
expiry = min(caller, own)
phase = [r for r in rows if r["phase"] in ("outage-early", "expiry")]
after = [r for r in phase if r["epoch"] >= expiry]
before = [r for r in phase if r["epoch"] < expiry]
refused_after = [r for r in after if r["verdict"] == "refused"]
refused_before = [r for r in before if r["verdict"] != "served"]
print(which, int(caller), int(own), int(expiry), len(before), len(refused_before), len(after),
      sum(r["verdict"] == "served" for r in after), sum(r["verdict"] == "leaked" for r in phase),
      sum(r["verdict"] == "no-answer" for r in after),
      f'{refused_after[0]["epoch"] - expiry:.1f}' if refused_after else "none",
      refused_after[0]["requestId"] if refused_after else "none",
      f'{max([r["epoch"] for r in before if r["verdict"] == "served"], default=expiry) - expiry:.1f}')
EXPIRY
read -r which c_na o_na expiry nb rb na sa leaked noans lat firstid lastserved <"$work/expiry.txt"
if [ "$which" = none ]; then fail "4 the guard recorded no MESH-SVID-EXPIRED refusal"
else
  [ "$reset_done" = 1 ] || fail "5 the session was never reset: the expiry window closed first"
  # The request that met the reset, once it falls after the first expiry, must be refused like every other.
  reset_row=$(jq -c --argjson e "${expiry:-0}" 'select(.phase == "reset") | {after: (.epoch >= $e), verdict}' "$attempts" | head -1)
  if [ -z "$reset_row" ]; then fail "5 the request that met the reset is not recorded"
  elif [ "$(jq -r .after <<<"$reset_row")" = true ] && [ "$(jq -r .verdict <<<"$reset_row")" != refused ]; then fail "5 the request that met the reset, after the expiry, was $(jq -r .verdict <<<"$reset_row")"
  else pass "5 the request that met the reset: $(jq -r .verdict <<<"$reset_row")$([ "$(jq -r .after <<<"$reset_row")" = true ] && echo ', after the first expiry' || echo ', before the first expiry')"; fi
  say "the guard's first MESH-SVID-EXPIRED: $which; the caller's certificate (as forwarded) expires $(clock "$c_na") UTC, the guard's own $(clock "$o_na") UTC"
  say "during the outage before the first expiry ($(clock "$expiry") UTC): $nb requests, $rb not served (the last served $lastserved s from it); from it: $na requests, $sa served, $noans without an answer"
  [ "$rb" = 0 ] || fail "4 $rb request(s) not served before any SVID expired"
  [ "$leaked" = 0 ] || fail "4 $leaked refused answer(s) carried the resource's data"
  [ "$noans" = 0 ] || fail "4 $noans request(s) after the expiry got no answer at all"
  if [ "$sa" = 0 ] && [ "$na" -gt 0 ]; then pass "4 every one of the $na requests from the first SVID expiry on refused, none with the resource's data"
  else fail "4 $sa of $na requests from the first SVID expiry on served"; fi
  if [ "$lat" != none ] && python3 -c "import sys; sys.exit(0 if 0 <= float(sys.argv[1]) <= 30 else 1)" "$lat"; then pass "4 first refusal $lat s after the first SVID expiry ($firstid, $which)"
  else fail "4 first refusal after the expiry: $lat s"; fi
fi

say "== 6 recovery"
t6=$(date +%s); restore || { fail "6 SPIRE not back"; exit 1; }
say "SPIRE restore started $(clock "$t6") UTC, ready $(utc)"
t_ok=""
while [ $(( $(date +%s) - t6 )) -lt 600 ]; do ask recovery; [ "$ASK" = served ] && { t_ok=$(date +%s); break; }; sleep 5; done
[ -n "$t_ok" ] && pass "6 served again $(( t_ok - t6 )) s after the restore started" || fail "6 not served within 600 s"
resolved=false
for _ in $(seq 1 60); do
  prom /api/v1/alerts | jq -e --arg z "$ZONE" '.data.alerts | type == "array" and ([.[] | select(.labels.zone == $z and (.labels.alertname == "SpireServerDown" or .labels.alertname == "SpireAgentDown"))] | length == 0)' >/dev/null 2>&1 && { resolved=true; break; }
  sleep 3
done
if [ "$resolved" = true ]; then pass "6 SpireServerDown and SpireAgentDown resolved by $(utc)"; else fail "6 the SPIRE alerts still active, or unreadable, 180 s after the restore"; fi

# Records: the guard's decisions and the resource's record of every request of the run.
k -n "$NS" logs deploy/ztd-guard -c guard --since=2h 2>>"$log" \
  | jq -c --arg t "$(iso "$((t0 - HEALTHY_S - 60))")" 'select(.kind == "decision" and .ts >= $t) | {ts, state: .payload.state, reason_code: .payload.reason_code, detail: .payload.detail, rule: .payload.rule_id, caller: .payload.caller_spiffe_id, correlation_id}' \
  >"$out/guard-decisions.jsonl" 2>>"$log" || true
k -n "$NS" logs deploy/ztd-protected-resource -c ztd-protected-resource --since=2h 2>>"$log" | grep -F '"fresh-' >"$out/resource-log.jsonl" || true
python3 - "$attempts" "$out/resource-log.jsonl" "$out/guard-decisions.jsonl" "${expiry:-0}" >"$out/requests.tsv" <<'PY'
import json, sys, datetime
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
res = {}
for l in open(sys.argv[2]):
    try: j = json.loads(l)
    except ValueError: continue
    rid = j.get("correlation_id") or j.get("correlationId") or j.get("requestId")
    if rid: res[rid] = res.get(rid, 0) + 1
dec = []
for l in open(sys.argv[3]):
    try: d = json.loads(l)
    except ValueError: continue
    sec, _, frac = d["ts"].rstrip("Z").partition(".")
    dec.append((datetime.datetime.fromisoformat(sec + "+00:00").timestamp() + float("0." + (frac or "0")), d))
first = float(sys.argv[4])
print("utc\tseconds_from_first_expiry\tphase\trequest_id\thttp\tverdict\treason\tresource_records\tguard_decision")
for r in rows:
    near = sorted([(t, d) for t, d in dec if r["epoch"] - 0.2 <= t <= r["epoch"] + 1.5], key=lambda x: x[0])
    near = [d for _, d in near]
    g = near[0] if near else None
    gtxt = f'{g["state"]} {g.get("reason_code") or ""} {g.get("detail") or ""}'.strip() if g else "none"
    print("\t".join([datetime.datetime.fromtimestamp(r["epoch"], datetime.timezone.utc).strftime("%H:%M:%S.%f")[:-3],
        f'{r["epoch"] - first:.1f}', r["phase"], r["requestId"], r["http"], r["verdict"], r["reasonCode"], str(res.get(r["requestId"], 0)), gtxt]))
PY
python3 - "$out/requests.tsv" <<'PY' && pass "every served request is in the protected resource's record and no refused one is" || fail "a refused request reached the protected resource, or the resource's record is incomplete"
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1]), delimiter="\t"))
# The record is complete only if every served request is in it: then a refused one missing from it was not delivered.
served = [r for r in rows if r["verdict"] == "served"]
sys.exit(1 if not served or any(r["resource_records"] == "0" for r in served)
         or any(r["verdict"] == "refused" and r["resource_records"] != "0" for r in rows) else 0)
PY
python3 - "$out/requests.tsv" <<'PY' | tee -a "$timeline"
import csv, sys
rows = [r for r in csv.DictReader(open(sys.argv[1]), delimiter="\t") if r["phase"] in ("expiry", "reset", "reconnect") and r["verdict"] == "refused"]
by = {}
for r in rows: by[r["guard_decision"]] = by.get(r["guard_decision"], 0) + 1
print("NOTE  refusals after the expiry, by the guard's decision (none: the request did not reach the guard): " + "; ".join(f"{k.split(' caller_not_after')[0]}: {v}" for k, v in sorted(by.items())))
rc = [r for r in csv.DictReader(open(sys.argv[1]), delimiter="\t") if r["phase"] == "reconnect"]
print("NOTE  the five requests after the reset, by the guard's decision: " + ", ".join(r["guard_decision"].split(" caller_not_after")[0] for r in rc))
PY
