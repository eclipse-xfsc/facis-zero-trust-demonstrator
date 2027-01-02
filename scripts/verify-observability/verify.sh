#!/usr/bin/env bash
# Evidence that the observability stack collects, carries, stores and alerts as specified, on the
# local kind cluster (both roles in one cluster: the kind zone of deployment/helm/ztd/ci/values.yaml
# and the demonstrator role of ci/demonstrator-values.yaml) or on a participant zone together with the
# demonstrator cluster. Expects both roles installed with scripts/install-zone/install.sh (see
# README.md next to this file); installs only its own fixtures (fixtures/), and removes them at the end.
# It stops and restores components of the zone to inject failures (the SPIRE server, one agent, one
# node collector, the zone gateway's egress, the entry) and its own status list, status-list-probe;
# every change is undone on exit, interrupted or not (a further INT or TERM during the cleanup is
# ignored), and a refused start changes nothing. A restore that fails is tried again, and one still
# failing is named in the final result and counted as a failed check.
#
# The status list it stops is never the zone's: the revocation checks stop and restore the proof's own
# static list (Deployment and Service status-list-probe in the management namespace, with a label of
# their own). Where the zone gateway probes another URL (a zone whose status list is installed), the
# proof points the probe at http://status-list-probe.<management namespace>.svc.cluster.local:8080/status/1
# for the run (the key relay of the ConfigMap otel-gateway, then new gateway pods) and puts the
# configuration back, byte for byte, on exit; the configuration it found is also kept in the run
# directory (otel-gateway-relay.before.yaml). Both changes are JSON patches that first test that the
# key still holds what the proof expects, so a concurrent edit is never overwritten: a third
# configuration found at the end is left as it is, kept (otel-gateway-relay.found-at-restore.yaml)
# and reported; a refused switch with the proof's URL already in force (another writer's), or an
# interruption while the switch's patch is in flight, leaves the configuration in force too (exit
# 125). The recovery commands printed change only the probe's target of the configuration in
# force. While the URL is not confirmed back, the proof's status list and its pair stay installed
# and are reported. On kind the zone file already names that URL. A start is refused when
# objects of an earlier version of the proof (status-list with the proof's label, the pair
# proof-gateway-to-status-list) are in the management namespace; the proof never deletes them.
#
# Checks, each named by what it proves:
#   pod-logs-collected          a pod's log lines, JSON and plain text, reach the zone's exported file
#                               with zone, namespace, pod and container; a node collector runs on every
#                               node the SPIRE agents run on
#   if01-fields-kept            an IF-01 event keeps correlation_id, run_id and seq as fields
#   spire-agents-scraped        every SPIRE agent is scraped, labelled with its node and zone
#   agents-stay-on-loopback     the agents answer their metrics only on 127.0.0.1:9988
#   spire-server-scraped        the SPIRE server and the controller-manager are scraped
#   spire-lane-is-narrow        from the gateway's pods, 9988 and 8082 answer, the registration port not
#   workload-otlp-accepted      a data-plane workload's OTLP is accepted on 4317/4318, another port not
#   correlated-trace            one trace holds the proxy's span and the echo's child span
#   silent-component-is-a-gap   a caller that hands on a span and emits no telemetry is the one
#                               missing parent of the stored trace; with its span exported, none
#   revocation-probe-reports    the probe reports the proof's status list up, and down when it stops
#   export-buffered-while-down  telemetry of a 60 s outage of the entry arrives afterwards; a full
#                               queue counts what it refuses and no workload restarts
#   unknown-client-refused      the entry refuses no certificate, a foreign CA, another zone's
#                               certificate and TLS 1.2
#   zone-taken-from-listener    data that claims another zone is stored under the listener's zone
#   other-egress-refused        the gateway's pods reach the entry and no other external address
#   no-route-into-zone          the demonstrator side cannot open a connection to a zone gateway or a
#                               node collector
#   query-surfaces-not-public   only the entry's listeners can be published; the query surfaces are
#                               ClusterIP Services; Prometheus sends its alerts to no receiver
#   prometheus-scrapes-no-zone  the central Prometheus has no scrape target in a zone
#   gateway-holds-svid          the zone gateway is registered with SPIRE and its proxy holds an SVID
#   metrics-survive-restart     samples stored before a Prometheus restart are still there after it
#   missing-target-alerts       the SPIRE server, then one agent, stop: an alert within 30 s, resolved
#   vanished-agent-alerts       a node collector stops with its agent's series: an alert within 30 s
#   silent-zone-alerts          the gateway's egress is cut: a silent-zone alert within 30 s, resolved
#   revocation-endpoint-alerts  the proof's status list stops: an alert for its URL within 30 s, resolved
#   no-private-key-in-records   no private-key material in the rendered manifests or the record
#   logs-exported               the records of one request are found by correlation_id in the exported
#                               file of their zone, with zone, pod and timestamp, and in no other
#                               zone's file; a record claiming another zone lands in the listener's
#                               zone's file; the files survive a restart of the receiving collector
#
# Writes evidence.md and record.json to a new run directory outside the repository and prints it
# last, after the final result (the failure count), which comes only once the cleanup has finished.
# The record names the clusters, the transport in use (telemetryExport.entry.transport) and the
# measured detection time of each alert; a detection over 30 s fails its check. An alert is a
# Prometheus rule in the firing state, read from the alerts API (/api/v1/alerts) and confirmed in the
# ALERTS series.
#
# Usage:
#   scripts/verify-observability/verify.sh           run the proof
#   scripts/verify-observability/verify.sh --help    this text
#
# Exit status: 0 every check passed (pending checks are listed, not counted); 1-124 the number of
# failed checks and restores not done; 125 refused or not run, or the gateway's probe URL not
# confirmed back (an interrupted run otherwise keeps 130 or 143).
#
# Environment:
#   KUBE_CONTEXT          kind mode: the kind context holding both roles (default kind-ztd)
#   ZONE_CONTEXT, DEMONSTRATOR_CONTEXT
#                         zone mode: a participant zone and the demonstrator cluster; needs
#                         ZTD_CONFIRM_CLUSTER=<zone context>,<demonstrator context>, typed for the run
#   ZONE_VALUES           the zone's file (default: ci/values.yaml on kind)
#   DEMONSTRATOR_VALUES   the demonstrator's file (default: ci/demonstrator-values.yaml on kind,
#                         zones/ionos.yaml otherwise)
#   ECHO_IMAGE            the trace-echo image the fixtures run (default ztd-proof/trace-echo:dev,
#                         built from deployment/docker/trace-echo and loaded into kind)
#   VERIFY_INJECT_FAULT   spire-lane-is-narrow | other-egress-refused: open the path that check must
#                         find closed, so that it fails (proof that the check can fail)
#   ZTD_EVIDENCE_DIR      the run directory, refused when it holds a run.log, which a run reserves by an
#                         exclusive create (default: a new directory
#                         ~/.local/state/ztd/verify-observability/<context>/<UTC>)
# shellcheck disable=SC2016,SC2317,SC2015,SC2129
set -uo pipefail
usage() { sed -n '2,/^# shellcheck disable=SC2016,SC2317,SC2015,SC2129$/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }
case $# in
  0) ;;
  1) case $1 in -h|--help) usage; exit 0;; esac; usage >&2; exit 125;;
  *) usage >&2; exit 125;;
esac
[ -n "${ZONE_VALUES:-}" ] && ZONE_VALUES=$(realpath -m -- "$ZONE_VALUES")
[ -n "${DEMONSTRATOR_VALUES:-}" ] && DEMONSTRATOR_VALUES=$(realpath -m -- "$DEMONSTRATOR_VALUES")
[ -n "${ZTD_EVIDENCE_DIR:-}" ] && ZTD_EVIDENCE_DIR=$(realpath -m -- "$ZTD_EVIDENCE_DIR")
cd "$(dirname "$0")" || exit 125
HERE=$(pwd)
REPO=$(git rev-parse --show-toplevel)
CHART=$REPO/deployment/helm/ztd
refuse() { echo "verify-observability: refusing: $*" >&2; exit 125; }

if [ -n "${ZONE_CONTEXT:-}${DEMONSTRATOR_CONTEXT:-}" ]; then
  MODE=zone
  [ -n "${ZONE_CONTEXT:-}" ] && [ -n "${DEMONSTRATOR_CONTEXT:-}" ] || refuse "zone mode needs ZONE_CONTEXT and DEMONSTRATOR_CONTEXT"
  [ "${ZTD_CONFIRM_CLUSTER:-}" = "$ZONE_CONTEXT,$DEMONSTRATOR_CONTEXT" ] \
    || refuse "zone mode stops and restores components of $ZONE_CONTEXT: set ZTD_CONFIRM_CLUSTER=$ZONE_CONTEXT,$DEMONSTRATOR_CONTEXT"
  ZCTX=$ZONE_CONTEXT; DCTX=$DEMONSTRATOR_CONTEXT
  [ -n "${ZONE_VALUES:-}" ] || refuse "zone mode needs ZONE_VALUES"
  DEMONSTRATOR_VALUES=${DEMONSTRATOR_VALUES:-$CHART/zones/ionos.yaml}
else
  MODE=kind
  ZCTX=${KUBE_CONTEXT:-kind-ztd}; DCTX=$ZCTX
  case $ZCTX in kind-?*) ;; *) refuse "context $ZCTX is not a kind cluster (zone mode: ZONE_CONTEXT and DEMONSTRATOR_CONTEXT)";; esac
  ZONE_VALUES=${ZONE_VALUES:-$CHART/ci/values.yaml}
  DEMONSTRATOR_VALUES=${DEMONSTRATOR_VALUES:-$CHART/ci/demonstrator-values.yaml}
fi
case ${VERIFY_INJECT_FAULT:-} in ''|spire-lane-is-narrow|other-egress-refused) ;; *) refuse "VERIFY_INJECT_FAULT=$VERIFY_INJECT_FAULT is not a fault this proof can inject";; esac
for tool in kubectl jq python3 curl openssl; do command -v "$tool" >/dev/null || refuse "missing tool: $tool"; done

kz() { kubectl --context "$ZCTX" "$@"; }
kd() { kubectl --context "$DCTX" "$@"; }
kz version --request-timeout=10s >/dev/null 2>&1 || refuse "the zone's cluster ($ZCTX) cannot be reached"
kd version --request-timeout=10s >/dev/null 2>&1 || refuse "the demonstrator cluster ($DCTX) cannot be reached"

# fact <file> <key>: one fact of a zone file over the umbrella's defaults.
fact() {
  python3 - "$CHART/values.yaml" "$1" "$2" <<'PY'
import sys, yaml, json
def merge(b, t):
    if isinstance(b, dict) and isinstance(t, dict):
        o = dict(b)
        for k, v in t.items():
            o[k] = merge(b[k], v) if k in b else v
        return o
    return t
d = merge(yaml.safe_load(open(sys.argv[1])) or {}, yaml.safe_load(open(sys.argv[2])) or {})
for k in sys.argv[3].split("."):
    d = d.get(k) if isinstance(d, dict) else None
print("" if d is None else (json.dumps(d) if isinstance(d, (dict, list)) else d))
PY
}
ZONE=$(fact "$ZONE_VALUES" zone.name)
NSM=$(fact "$ZONE_VALUES" planes.management.namespace)
NSD=$(fact "$ZONE_VALUES" planes.data.namespace)
NSB=$(fact "$DEMONSTRATOR_VALUES" observabilityBackends.namespace)
TRANSPORT=$(fact "$ZONE_VALUES" telemetryExport.entry.transport)
ZPORT=$(fact "$ZONE_VALUES" telemetryExport.entry.port)
SERVER_NAME=$(fact "$ZONE_VALUES" telemetryExport.entry.serverName)
ENTRY_HOST=$(fact "$ZONE_VALUES" telemetryExport.entry.inCluster.host)
[ -n "$ENTRY_HOST" ] || ENTRY_HOST=$(fact "$ZONE_VALUES" telemetryExport.entry.address | cut -d/ -f1)
OTHER_ZONE=$(python3 - "$(fact "$DEMONSTRATOR_VALUES" observabilityBackends.entry.zones)" "$ZONE" <<'PY'
import json, sys
others = [z for z in json.loads(sys.argv[1]) if z["name"] != sys.argv[2]]
print(f"{others[0]['name']}:{others[0]['port']}" if others else "")
PY
)
# The zone gateway's pods (the chart's selector labels; the proof's stand-in lacks `component`).
GW_PODS=app.kubernetes.io/instance=otel-gateway,component=standalone-collector
# shellcheck source=../tools/pins.env disable=SC1091
. "$REPO/scripts/tools/pins.env"
CLIENT_IMAGE=$(fact "$CHART/values.yaml" verification.image)
ECHO_IMAGE=${ECHO_IMAGE:-ztd-proof/trace-echo:dev}
RUN_ID=obs-$(date -u +%Y%m%dT%H%M%SZ)-$RANDOM
NS_SCRATCH=ztd-obs-scratch
# The proof's own status list (fixtures/status-list-probe.yaml) and the URL the zone gateway probes
# during the proof. The zone's status list (Deployment and Service status-list) is never named here.
PROBE_LIST=status-list-probe
PROBE_URL=http://$PROBE_LIST.$NSM.svc.cluster.local:8080/status/1
ZONE_URL=$(fact "$ZONE_VALUES" telemetryExport.revocationStatusListUrl)

STARTED=$(date -u +%Y%m%dT%H%M%SZ)
# Each run writes its records to a directory of its own: a new one under the state directory, or
# ZTD_EVIDENCE_DIR, which may exist (CI keeps its install logs there) but must hold no run's records.
EVIDENCE=${ZTD_EVIDENCE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/ztd/verify-observability/$ZCTX/$STARTED}
case $EVIDENCE/ in "$REPO"/*) refuse "the run directory $EVIDENCE is inside the repository";; esac
if [ -n "${ZTD_EVIDENCE_DIR:-}" ]; then
  mkdir -p "$EVIDENCE" || refuse "cannot create $EVIDENCE"
  # run.log is written only once the start was not refused, so a refused start can be retried.
  [ ! -e "$EVIDENCE/run.log" ] || refuse "$EVIDENCE holds the records of an earlier run (run.log): give each run a new directory"
else
  mkdir -p "$(dirname "$EVIDENCE")" && mkdir "$EVIDENCE" || refuse "cannot create a new run directory $EVIDENCE"
fi
work=$(umask 077; mktemp -d)
# Until the proof changes anything (refuse_old_proof_objects and probe_url_plan below may still
# refuse), exiting only removes the work directory; the full cleanup is armed once the plan is made.
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# Until the start is past its refusals the log is in the work directory: a refused start leaves no
# run.log, and the same run directory can be used again.
LOG=$work/start.log
: >"$LOG"
# say writes to the log and to the run's own stdout (fd 3): a trap that runs while a command's
# output goes to the log (the cleanup after a TERM during a patch) still reaches the operator.
exec 3>&1
say() { printf '%s\n' "$*" | tee -a "$LOG" >&3; }

# ---- results
declare -a NAMES STATUS DETAIL
FAILED=0
record() { # record <name> <passed|failed|pending> <detail>
  NAMES+=("$1"); STATUS+=("$2"); DETAIL+=("$3")
  [ "$2" = failed ] && FAILED=$((FAILED + 1))
  say "$(printf '%-28s %-8s %s' "$1" "$2" "$3")"
}
declare -A DETECT

# The undoing of every change, the revocation probe's URL, the refusals and the cleanup (restore.sh).
# shellcheck source-path=SCRIPTDIR source=restore.sh
. "$HERE/restore.sh"

# The plan, and any refusal, come before the cleanup is armed: a refused start deletes nothing.
say "verify-observability $RUN_ID: mode $MODE, zone $ZONE on $ZCTX, demonstrator on $DCTX, transport $TRANSPORT"
refuse_old_proof_objects
probe_url_plan
# run.log is reserved by an exclusive create (noclobber, O_EXCL), so of two runs given the same
# directory only one writes its records there; the other refuses before it changes anything.
( set -o noclobber; cat "$LOG" >"$EVIDENCE/run.log" ) 2>/dev/null \
  || refuse "$EVIDENCE/run.log exists (another run uses $EVIDENCE) or cannot be written: give each run a new directory"
LOG=$EVIDENCE/run.log
trap cleanup EXIT

# ---- fixtures
TRUST_DOMAIN=$(fact "$ZONE_VALUES" zone.trustDomain)
fixture() { # fixture <file>: the fixture with its placeholders filled
  sed -e "s|\${NS_MGMT}|$NSM|g; s|\${NS_DATA}|$NSD|g; s|\${NS_BACKENDS}|$NSB|g; s|\${NS_SCRATCH}|$NS_SCRATCH|g" \
      -e "s|\${TRUST_DOMAIN}|$TRUST_DOMAIN|g" \
      -e "s|\${ECHO_IMAGE}|$ECHO_IMAGE|g; s|\${CLIENT_IMAGE}|$CLIENT_IMAGE|g; s|\${RUN_ID}|$RUN_ID|g" \
      "$HERE/fixtures/$1"
}
jq -r '.output.statusListCredential' "$REPO/features/fixtures/xfsc/status/allow.json" >"$work/status-list.json"
kz -n "$NSM" create configmap status-list-fixture --from-file=status-list.json="$work/status-list.json" \
  --dry-run=client -o yaml | kz apply -f - >>"$LOG"
kz create namespace "$NS_SCRATCH" --dry-run=client -o yaml | kz apply -f - >>"$LOG"
# The proof's own pairs first (fixtures/mesh-pairs.yaml): under the mesh default deny they let the
# client call the echo and the zone gateway probe the proof's status list.
for f in mesh-pairs.yaml status-list-probe.yaml trace-echo.yaml client.yaml gateway-standin.yaml node-address-probe.yaml; do
  fixture "$f" | kz apply -f - >>"$LOG" || { say "fixture $f could not be applied"; exit 125; }
done
fixture demonstrator-probe.yaml | kd apply -f - >>"$LOG"
fixture log-export-reader.yaml | kd apply -f - >>"$LOG"
kz -n "$NSM" rollout status "deploy/$PROBE_LIST" --timeout=180s >>"$LOG" 2>&1 || { say "the proof's status list ($PROBE_LIST) is not available"; exit 125; }
# Only now, with the proof's list serving, does the gateway's probe move to it.
switch_probe_url || { say "the revocation probe could not be pointed at $PROBE_URL"; exit 125; }
kz -n "$NSD" rollout status deploy/trace-echo --timeout=180s >>"$LOG" 2>&1
for p in "$NSD/obs-client" "$NSM/obs-gateway-standin" "$NS_SCRATCH/obs-node-address-probe"; do
  kz -n "${p%/*}" wait --for=condition=Ready "pod/${p#*/}" --timeout=180s >>"$LOG" 2>&1 || { say "fixture $p not Ready"; exit 125; }
done
kd -n "$NSB" wait --for=condition=Ready pod/obs-demonstrator-probe --timeout=180s >>"$LOG" 2>&1 || { say "the demonstrator probe is not Ready"; exit 125; }
kd -n "$NSB" wait --for=condition=Ready pod/log-export-reader --timeout=180s >>"$LOG" 2>&1 || { say "the log export reader is not Ready"; exit 125; }

# ---- helpers: queries from the demonstrator side, requests from the zone side
probe() { kd -n "$NSB" exec obs-demonstrator-probe -- "$@"; }
client() { kz -n "$NSD" exec -i obs-client -c client -- "$@"; }
standin() { kz -n "$NSM" exec -i obs-gateway-standin -c client -- "$@"; }
pq() { probe curl -s --max-time 10 --get --data-urlencode "query=$1" http://prometheus-server/api/v1/query; }
pqv() { pq "$1" | jq -r '.data.result[0].value[1] // empty'; }
jaeger_trace() { probe curl -s --max-time 10 "http://jaeger:16686/api/traces/$1"; }
# The alerts are Prometheus's rules. prom_alerts: every pending or firing
# alert from the alerts API, as [{labels, state, activeAt}]; alerts_series: the firing alerts of the
# ALERTS series, in the same shape.
prom_alerts() { probe curl -s --max-time 10 http://prometheus-server/api/v1/alerts | jq -c '.data.alerts'; }
alerts_series() { pq 'ALERTS{alertstate="firing",ztd_source="collector"}' | jq -c '[.data.result[] | {labels: (.metric | del(.alertstate)), state: "firing"}]'; }
hex() { openssl rand -hex "$1"; }
now_ns() { date +%s%N; }
until_true() { # until_true <timeout-s> <command...>
  local deadline=$(( $(date +%s) + $1 )); shift
  while :; do "$@" >/dev/null 2>&1 && return 0; [ "$(date +%s)" -ge "$deadline" ] && return 1; sleep 2; done
}
span_json() { # span_json <trace id> <span id> <service> [zone claim]
  local t; t=$(now_ns)
  jq -nc --arg t "$1" --arg s "$2" --arg svc "$3" --arg z "${4:-}" --arg st "$t" --arg en "$((t + 1000000))" '
    {resourceSpans: [{resource: {attributes: ([{key: "service.name", value: {stringValue: $svc}}]
       + (if $z == "" then [] else [{key: "zone", value: {stringValue: $z}}] end))},
      scopeSpans: [{spans: [{traceId: $t, spanId: $s, name: "verify-observability", kind: 1,
        startTimeUnixNano: $st, endTimeUnixNano: $en,
        attributes: (if $z == "" then [] else [{key: "zone", value: {stringValue: $z}}] end)}]}]}]}'
}
post_otlp() { # post_otlp <signal> : body on stdin, from the data-plane client to the gateway; prints the HTTP code
  client curl -s -o /dev/null -w '%{http_code}' --max-time 10 -H 'Content-Type: application/json' \
    --data-binary @- "http://otel-gateway.$NSM.svc.cluster.local:4318/v1/$1"
}
trace_has_zone() { # trace_has_zone <trace id> <zone>
  jaeger_trace "$1" | jq -e --arg z "$2" '[.data[0].processes[]?.tags[]? | select(.key == "zone") | .value] | length > 0 and all(. == $z)' >/dev/null
}

# wait_alert <timeout> <jq filter on one alert> <t0>: seconds from t0 until a matching alert is in the
# firing state in Prometheus's alerts API, having become active at or after t0 (an alert left over
# from an earlier failure never counts); exit 2 when it is not in the ALERTS series as firing too
wait_alert() {
  local t0=$3 deadline t; deadline=$((t0 + $1))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    if prom_alerts | jq -e --argjson t0 "$t0" "[.[] | select(.state == \"firing\") | select($2) | select((.activeAt | sub(\"\\\\.[0-9]+Z\$\"; \"Z\") | fromdate) >= \$t0)] | length > 0" >/dev/null 2>&1; then
      t=$(( $(date +%s) - t0 ))
      echo "$t"
      until_true 15 eval "alerts_series | jq -e '[.[] | select($2)] | length > 0'" || return 2
      return 0
    fi
    sleep 1
  done
  return 1
}
wait_resolved() { # wait_resolved <timeout> <jq filter>: no matching alert, pending or firing
  local deadline=$(( $(date +%s) + $1 ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    prom_alerts | jq -e "[.[] | select($2)] | length == 0" >/dev/null 2>&1 && return 0
    sleep 2
  done
  return 1
}
# alert_check <check> <label> <alert filter> <inject command> <restore command>: sets ALERT_T to the
# detection time and returns 0, or records the check as failed and returns 1. Never in a subshell.
ALERT_T=""
clock() { date -u -d "@$1" +%H:%M:%S; }   # clock <epoch seconds>: the UTC time of day
alert_check() {
  local name=$1 label=$2 filter=$3 inject=$4 restore=$5 t rc
  ALERT_T=""
  if ! wait_resolved 120 "$filter"; then record "$name" failed "$label: the alert was already active before the failure"; return 1; fi
  RESTORE+=("$restore")
  local at t0; t0=$(date +%s); at=$(clock "$t0")
  eval "$inject" >>"$LOG" 2>&1
  rc=0; t=$(wait_alert 60 "$filter" "$t0") || rc=$?
  if [ "$rc" = 2 ]; then
    DETECT["$name/$label"]="failure at $at UTC, alert firing at $(clock $((t0 + t))) UTC in the alerts API (absent from ALERTS), difference ${t} s"
    undo_last
    record "$name" failed "$label: firing after ${t}s in the alerts API but not in the ALERTS series"; return 1
  fi
  if [ "$rc" = 0 ]; then
    DETECT["$name/$label"]="failure at $at UTC, alert firing at $(clock $((t0 + t))) UTC, difference ${t} s"
    undo_last
    if [ "$t" -gt 30 ]; then record "$name" failed "$label: alert after ${t}s, over 30 s"; return 1; fi
    if ! wait_resolved 180 "$filter"; then record "$name" failed "$label: alert after ${t}s, not resolved on recovery"; return 1; fi
    ALERT_T=$t; return 0
  fi
  DETECT["$name/$label"]="failure at $at UTC, no alert within 60 s"
  undo_last
  record "$name" failed "$label: no alert within 60 s"; return 1
}

# Let the fixtures' first telemetry arrive.
sleep 20

# ---------------------------------------------------------------- collection
# The exported log files, read on the demonstrator cluster through the reader fixture, which mounts
# the entry's volume read-only: /var/lib/ztd-logs/<zone>.jsonl and its rotated backups
# (<zone>-<UTC time>.jsonl), one OTLP JSON object per line.
LOG_EXPORT=/var/lib/ztd-logs
# The files of zone $z, in the reader's shell (the backup pattern keeps zone kind apart from kind-other).
ZONE_FILES='"$z.jsonl" "$z"-[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*.jsonl'
reader() { kd -n "$NSB" exec -i log-export-reader -c reader -- "$@"; }
# zone_records <zone> <marker>: the log records of that zone's files that hold the marker in their
# body or attributes, one JSON object per line: {resource: {..}, attributes: {..}, body, time}.
# A zone without a file yet has no records.
zone_records() {
  reader sh -c 'cd "$1" || exit 0; z=$2; for f in '"$ZONE_FILES"'; do [ -f "$f" ] && grep -hF -- "$3" "$f"; done; exit 0' \
    sh "$LOG_EXPORT" "$1" "$2" </dev/null 2>/dev/null | python3 -c '
import json, sys
marker = sys.argv[1]
def val(v):
    if "stringValue" in v: return v["stringValue"]
    if "boolValue" in v: return v["boolValue"]
    if "intValue" in v: return int(v["intValue"])
    if "doubleValue" in v: return float(v["doubleValue"])
    if "kvlistValue" in v: return {a["key"]: val(a.get("value", {})) for a in v["kvlistValue"].get("values", [])}
    if "arrayValue" in v: return [val(x) for x in v["arrayValue"].get("values", [])]
    return None
attrs = lambda xs: {a["key"]: val(a.get("value", {})) for a in xs or []}
for line in sys.stdin:
    try: doc = json.loads(line)
    except ValueError: continue
    for rl in doc.get("resourceLogs", []):
        res = attrs(rl.get("resource", {}).get("attributes"))
        for sl in rl.get("scopeLogs", []):
            for lr in sl.get("logRecords", []):
                if marker not in json.dumps(lr): continue
                print(json.dumps({"resource": res, "attributes": attrs(lr.get("attributes")),
                    "body": val(lr.get("body", {})), "time": lr.get("timeUnixNano") or lr.get("observedTimeUnixNano") or "0"}))
' "$2"
}
log_record() { # log_record <marker>: the first record of the zone's files that holds the marker
  local r; r=$(zone_records "$ZONE" "$1" | head -1); [ -n "$r" ] && printf '%s\n' "$r"
}
if until_true 90 log_record "plain text line $RUN_ID"; then
  plain=$(log_record "plain text line $RUN_ID")
  ok=true
  jq -e --arg z "$ZONE" --arg ns "$NSD" '.resource.zone == $z and .resource["k8s.namespace.name"] == $ns
    and .resource["k8s.pod.name"] == "obs-client" and .resource["k8s.container.name"] == "client"' <<<"$plain" >/dev/null || ok=false
  ds_desired=$(kz -n ztd-otel-node get ds otel-node-agent -o jsonpath='{.status.desiredNumberScheduled}')
  ds_ready=$(kz -n ztd-otel-node get ds otel-node-agent -o jsonpath='{.status.numberReady}')
  agents=$(kz -n spire-system get ds spire-agent -o jsonpath='{.status.desiredNumberScheduled}')
  [ "$ds_desired" = "$agents" ] && [ "$ds_ready" = "$ds_desired" ] || ok=false
  if $ok; then record pod-logs-collected passed "plain-text line of $NSD/obs-client in the exported file of $ZONE with zone, namespace, pod and container; node collectors $ds_ready/$ds_desired, on every node of the $agents SPIRE agents"
  else record pod-logs-collected failed "record or node coverage incomplete (resource $(jq -c .resource <<<"$plain"); collectors $ds_ready/$ds_desired, agents $agents)"; fi
else record pod-logs-collected failed "the client pod's plain-text line did not reach the exported file of $ZONE within 90 s"; fi

if if01=$(zone_records "$ZONE" "corr-$RUN_ID" | jq -c 'select(.attributes.seq == 1)' | head -1) && [ -n "$if01" ]; then
  if jq -e --arg c "corr-$RUN_ID" --arg r "$RUN_ID" '.attributes.correlation_id == $c and .attributes.run_id == $r
       and .attributes.seq == 1 and .attributes["ztd.if01"] == true and .resource["k8s.pod.name"] == "obs-client"' <<<"$if01" >/dev/null; then
    record if01-fields-kept passed "IF-01 event of obs-client kept correlation_id, run_id and seq as fields in the exported file of $ZONE"
  else record if01-fields-kept failed "fields kept: $(jq -c '.attributes' <<<"$if01")"; fi
else record if01-fields-kept failed "the IF-01 event did not reach the exported file of $ZONE"; fi

agents_up=$(pq "up{job=\"spire-agent\",zone=\"$ZONE\",ztd_source=\"collector\"} == 1" | jq -r '[.data.result[].metric.node] | sort | join(",")')
agent_nodes=$(kz -n spire-system get pods -l app.kubernetes.io/name=agent -o jsonpath='{range .items[*]}{.spec.nodeName}{"\n"}{end}' | sort | paste -sd, -)
if [ -n "$agent_nodes" ] && [ "$agents_up" = "$agent_nodes" ]; then record spire-agents-scraped passed "up == 1 for the agent of every node ($agent_nodes), zone $ZONE"
else record spire-agents-scraped failed "agents scraped: '$agents_up', agents running on: '$agent_nodes'"; fi

node_ip=$(kz get node "${agent_nodes%%,*}" -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')
bind_ok=true; bind_detail=""
if [ "$MODE" = kind ]; then
  binds=$(docker exec "${agent_nodes%%,*}" sh -c 'cat /proc/net/tcp /proc/net/tcp6' 2>/dev/null \
    | awk 'NR>1 && $4=="0A" {print $2}' | grep -i ':2704$' | sort -u | paste -sd' ' -)
  # 0x2704 = 9988; 0100007F:2704 is 127.0.0.1:9988
  [ "$binds" = "0100007F:2704" ] || bind_ok=false
  bind_detail="listening sockets on 9988: $binds; "
fi
[ -n "$node_ip" ] || bind_ok=false
code=$(kz -n "$NS_SCRATCH" exec obs-node-address-probe -- curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://$node_ip:9988/metrics" 2>/dev/null)
[ "$code" = 000 ] || bind_ok=false
if $bind_ok; then record agents-stay-on-loopback passed "${bind_detail}a pod asking $node_ip:9988 is refused"
else record agents-stay-on-loopback failed "${bind_detail}$node_ip:9988 answered HTTP $code"; fi

srv=$(pqv "max(last_over_time(up{job=\"spire-server\",zone=\"$ZONE\",ztd_source=\"collector\"}[30s]))")
cm=$(pqv "max(last_over_time(up{job=\"spire-controller-manager\",zone=\"$ZONE\",ztd_source=\"collector\"}[30s]))")
ns_srv=$(pqv "count(count by (__name__) ({__name__=~\"spire_server_.+\",zone=\"$ZONE\",ztd_source=\"collector\"}))")
ns_cr=$(pqv "count(count by (__name__) ({__name__=~\"controller_runtime_.+\",zone=\"$ZONE\",ztd_source=\"collector\"}))")
if [ "$srv" = 1 ] && [ "$cm" = 1 ] && [ "${ns_srv:-0}" -gt 0 ] && [ "${ns_cr:-0}" -gt 0 ]; then
  record spire-server-scraped passed "up == 1 for the server and the controller-manager; ${ns_srv} spire_server_ and ${ns_cr} controller_runtime_ series of $ZONE"
else record spire-server-scraped failed "server up=$srv controller-manager up=$cm spire_server_ series=$ns_srv controller_runtime_ series=$ns_cr"; fi

gw_id="spiffe://$TRUST_DOMAIN/ns/$NSM/sa/otel-gateway"
entry=$(kz -n spire-system exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server entry show -spiffeID "$gw_id" 2>/dev/null | sed -n 's/^Found \([0-9]*\) entr.*/\1/p')
gw_ready=$(kz -n "$NSM" get pod -l "$GW_PODS" -o json | jq -r '[.items[0].status.containerStatuses[]?, .items[0].status.initContainerStatuses[]? | select(.name == "istio-proxy" or .name == "opentelemetry-collector") | select(.ready)] | length')
if [ "${entry:-0}" -ge 1 ] && [ "$gw_ready" = 2 ]; then
  record gateway-holds-svid passed "the SPIRE server holds the entry $gw_id; the gateway's proxy and collector are ready (the proxy is ready only with its SVID)"
else record gateway-holds-svid failed "entries for $gw_id: ${entry:-0}; ready containers (proxy, collector): $gw_ready"; fi

# ---------------------------------------------------------------- declared lanes
server_ip=$(kz -n spire-system get pod spire-server-0 -o jsonpath='{.status.podIP}')
if [ "${VERIFY_INJECT_FAULT:-}" = spire-lane-is-narrow ]; then
  # The removal is registered before the apply, so the cleanup removes the policies whatever happens.
  RESTORE+=("kz -n $NSM delete networkpolicy obs-injected-fault-egress --ignore-not-found && kz -n spire-system delete networkpolicy obs-injected-fault-ingress --ignore-not-found")
  kz apply -f - >>"$LOG" <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: obs-injected-fault-egress, namespace: $NSM }
spec:
  podSelector: { matchLabels: { app.kubernetes.io/instance: otel-gateway } }
  policyTypes: [Egress]
  egress: [{ to: [{ namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: spire-system } } }], ports: [{ port: 8081 }] }]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: obs-injected-fault-ingress, namespace: spire-system }
spec:
  podSelector: { matchLabels: { app.kubernetes.io/name: server } }
  policyTypes: [Ingress]
  ingress: [{ from: [{ namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: $NSM } } }], ports: [{ port: 8081 }] }]
EOF
  sleep 5
fi
c9988=$(standin curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://$server_ip:9988/metrics")
c8082=$(standin curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://$server_ip:8082/metrics")
# The registration port speaks TLS: reachable, the handshake completes (an HTTP answer and a TLS
# connect time); refused, neither. A bare TCP probe cannot tell an idle open connection from a dropped
# one, so the handshake is the test.
r8081=$(standin curl -sk -o /dev/null --max-time 8 -w '%{http_code} %{time_appconnect}' "https://$server_ip:8081/" </dev/null)
if [ "$c9988" = 200 ] && [ "$c8082" = 200 ] && [ "${r8081%% *}" = 000 ] && [ "${r8081#* }" = 0.000000 ]; then
  record spire-lane-is-narrow passed "from the gateway's pods: 9988 HTTP $c9988, 8082 HTTP $c8082, registration port 8081 refused (no TLS handshake)"
else record spire-lane-is-narrow failed "9988 HTTP $c9988, 8082 HTTP $c8082, 8081 answered (HTTP code and TLS connect time: $r8081)"; fi
[ "${VERIFY_INJECT_FAULT:-}" = spire-lane-is-narrow ] && restore_all

tid=$(hex 16)
c4318=$(span_json "$tid" "$(hex 8)" verify-observability | post_otlp traces)
# An empty OTLP/gRPC Export call (a gRPC frame of length 0) on 4317: the gateway answers grpc-status 0.
g4317=$(printf '\0\0\0\0\0' | client curl -s -o /dev/null -D - --max-time 10 --http2-prior-knowledge \
  -H 'content-type: application/grpc' -H 'te: trailers' --data-binary @- \
  "http://otel-gateway.$NSM.svc.cluster.local:4317/opentelemetry.proto.collector.trace.v1.TraceService/Export" \
  | tr -d '\r' | awk -F': ' 'tolower($1) == "grpc-status" {print $2}' | head -1)
gw_ip=$(kz -n "$NSM" get pod -l $GW_PODS -o jsonpath='{.items[0].status.podIP}')
if [ -n "$gw_ip" ]; then c13133=$(client curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://$gw_ip:13133/"); else c13133=no-gateway-pod; fi
if [ "$c4318" = 200 ] && [ "$g4317" = 0 ] && until_true 60 trace_has_zone "$tid" "$ZONE" && [ "$c13133" = 000 ]; then
  record workload-otlp-accepted passed "from $NSD: OTLP/HTTP span on 4318 accepted (HTTP 200) and stored as trace $tid with zone $ZONE; OTLP/gRPC Export on 4317 answered grpc-status 0; the gateway's port 13133 refused"
else record workload-otlp-accepted failed "4318 HTTP $c4318, 4317 grpc-status '$g4317', trace $tid stored: $(trace_has_zone "$tid" "$ZONE" && echo yes || echo no), 13133 HTTP $c13133"; fi

# ---------------------------------------------------------------- traces through the mesh
tid=$(hex 16); psid=$(hex 8)
ecode=$(client curl -s -o /dev/null -w '%{http_code}' --max-time 10 -H "traceparent: 00-$tid-$psid-01" "http://trace-echo.$NSD.svc.cluster.local:8080/correlated")
correlated() {
  jaeger_trace "$tid" | jq -e '
    .data[0] as $t
    | ($t.spans | map({key: .spanID, value: .}) | from_entries) as $byId
    | [ $t.spans[] | select($t.processes[.processID].serviceName == "trace-echo")
        | (.references[]? | select(.refType == "CHILD_OF") | .spanID) as $p
        | $byId[$p] | select(. != null) | select($t.processes[.processID].serviceName != "trace-echo") ]
    | length > 0' >/dev/null
}
if [ "$ecode" = 200 ] && until_true 90 correlated; then
  services=$(jaeger_trace "$tid" | jq -r '[.data[0].processes[].serviceName] | unique | join(", ")')
  record correlated-trace passed "trace $tid holds the echo's span as the child of a proxy span (services: $services)"
else record correlated-trace failed "echo HTTP $ecode; trace $tid: $(jaeger_trace "$tid" | jq -c '[.data[0].processes[]?.serviceName]')"; fi

# A component that emits no telemetry. The client application of the request above handed on the span
# $psid in traceparent and exports nothing, so the trace's spans name $psid as a parent the trace does
# not hold: that missing parent is the gap, and it is the only one. The control is the same request with
# the caller's span exported (through the gateway, as a workload's): that trace has no missing parent.
missing_parents() { # missing_parents <trace id>: the parents the trace's spans name and the trace does not hold
  jaeger_trace "$1" | jq -r '.data[0] as $t | [$t.spans[].spanID] as $ids
    | [$t.spans[].references[]? | select(.refType == "CHILD_OF") | .spanID | select(. as $p | $ids | index($p) | not)] | unique | join(",")'
}
gap_is() { [ "$(missing_parents "$1")" = "$2" ]; }
whole() { correlated && gap_is "$tid" ""; }
gap_tid=$tid; gap_psid=$psid
tid=$(hex 16); psid=$(hex 8)
ccode=$(span_json "$tid" "$psid" obs-client | post_otlp traces)
ecode2=$(client curl -s -o /dev/null -w '%{http_code}' --max-time 10 -H "traceparent: 00-$tid-$psid-01" "http://trace-echo.$NSD.svc.cluster.local:8080/correlated")
if [ "$ecode" = 200 ] && until_true 60 gap_is "$gap_tid" "$gap_psid" && [ "$ccode" = 200 ] && [ "$ecode2" = 200 ] && until_true 90 whole; then
  record silent-component-is-a-gap passed "trace $gap_tid: the client application handed on span $gap_psid and emits no telemetry; no span of the trace has that ID, and it is the only parent the trace's spans name that the trace does not hold. Trace $tid, the same request with the caller's span exported: no missing parent"
else record silent-component-is-a-gap failed "trace $gap_tid (silent caller, span $gap_psid): missing parents '$(missing_parents "$gap_tid")'; trace $tid (caller's span exported, HTTP $ccode, echo HTTP $ecode2): missing parents '$(missing_parents "$tid")'"; fi

# ---------------------------------------------------------------- revocation probe
# Only the series of the proof's URL (http_url): another target the probe may still report never counts.
REV_SEL="zone=\"$ZONE\",http_url=\"$PROBE_URL\",ztd_source=\"collector\""
probe_up() { [ "$(pqv "max(last_over_time(httpcheck_status{$REV_SEL,http_status_class=\"2xx\"}[10s]))")" = 1 ] && [ -z "$(pqv "max(last_over_time(httpcheck_error{$REV_SEL}[10s])) > 0")" ]; }
probe_down() { [ -n "$(pqv "max(last_over_time(httpcheck_error{$REV_SEL}[10s])) > 0")" ] || [ "$(pqv "max(last_over_time(httpcheck_status{$REV_SEL,http_status_class=\"2xx\"}[10s]))")" = 0 ]; }
if until_true 60 probe_up; then
  RESTORE+=("kz -n $NSM scale deploy/$PROBE_LIST --replicas=1")
  kz -n "$NSM" scale "deploy/$PROBE_LIST" --replicas=0 >>"$LOG"; t0=$(date +%s)
  if until_true 40 probe_down; then t=$(( $(date +%s) - t0 ))
    undo_last
    kz -n "$NSM" rollout status "deploy/$PROBE_LIST" --timeout=120s >>"$LOG" 2>&1
    if until_true 60 probe_up; then record revocation-probe-reports passed "the proof's status list ($PROBE_URL) up, then down ${t}s after it stopped (probe every 5 s, seen at the backends), up again"
    else record revocation-probe-reports failed "down after ${t}s, not up again"; fi
  else record revocation-probe-reports failed "the stopped status list ($PROBE_LIST) is not reported down within 40 s"; restore_all; fi
else record revocation-probe-reports failed "the proof's status list ($PROBE_URL) is not reported up"; fi

# ---------------------------------------------------------------- buffering
entry_scale() { kd -n "$NSB" scale deploy/otel-entry --replicas="$1" >>"$LOG"; }
if [ "$MODE" = kind ] || [ "$DCTX" != "$ZCTX" ]; then
  RESTORE+=("kd -n $NSB scale deploy/otel-entry --replicas=1")
  entry_scale 0; kd -n "$NSB" wait --for=delete pod -l app.kubernetes.io/instance=otel-entry --timeout=60s >>"$LOG" 2>&1
  down_start=$(date +%s)
  tid=$(hex 16)
  bcode=$(span_json "$tid" "$(hex 8)" verify-observability-buffered | post_otlp traces)
  sleep $(( 60 - ($(date +%s) - down_start) ))
  down_end=$(date +%s)
  undo_last
  kd -n "$NSB" rollout status deploy/otel-entry --timeout=120s >>"$LOG" 2>&1
  if until_true 120 trace_has_zone "$tid" "$ZONE"; then span_ok=yes; else span_ok=no; fi
  # The gateway's metrics of the outage, scraped every 5 s. Each signal has its own gRPC connection
  # to the entry, which reconnects on gRPC's backoff (it grows through the outage), so the metrics
  # can arrive well after the span: wait for them up to 3 min.
  outage_samples() { pqv "count_over_time(up{job=\"spire-server\",zone=\"$ZONE\",ztd_source=\"collector\"}[50s] @ $((down_end - 5)))"; }
  outage_complete() { [ "$(outage_samples)" -ge 6 ] 2>/dev/null; }
  until_true 180 outage_complete || true
  samples=$(outage_samples)
  # Then a full queue: with the entry down again, more spans than the gateway's queue holds.
  restarts_before=$( (kz -n "$NSM" get pods -o json; kz -n "$NSD" get pods -o json; kz -n ztd-otel-node get pods -o json) | jq -s '[.[].items[].status.containerStatuses[]?.restartCount] | add')
  RESTORE+=("kd -n $NSB scale deploy/otel-entry --replicas=1")
  entry_scale 0; kd -n "$NSB" wait --for=delete pod -l app.kubernetes.io/instance=otel-entry --timeout=60s >>"$LOG" 2>&1
  gw_pod=$(kz -n "$NSM" get pod -l $GW_PODS -o jsonpath='{.items[0].metadata.name}')
  # The gateway's own metrics on its loopback, through a port-forward on a free local port.
  # kubectl itself in the background (not the kz function, whose subshell would outlive a kill).
  kubectl --context "$ZCTX" -n "$NSM" port-forward "pod/$gw_pod" :8888 >"$work/pf.log" 2>&1 3>&- & pf=$!
  RESTORE+=("kill $pf 2>/dev/null; wait $pf 2>/dev/null; true")
  pf_port=""
  for _ in $(seq 1 20); do
    pf_port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) .*/\1/p' "$work/pf.log" | head -1)
    [ -n "$pf_port" ] && break; sleep 1
  done
  cat "$work/pf.log" >>"$LOG"
  refused() { curl -sf --max-time 5 "http://127.0.0.1:$pf_port/metrics" | awk '/^otelcol_exporter_enqueue_failed_spans/ {s += $2} END {print s + 0}'; }
  metrics_read=no
  [ -n "$pf_port" ] && curl -sf --max-time 5 "http://127.0.0.1:$pf_port/metrics" >/dev/null && metrics_read=yes
  before=$(refused)
  python3 - "$work/flood.json" <<'PY'
import json, os, sys, time
t = time.time_ns()
spans = [{"traceId": os.urandom(16).hex(), "spanId": os.urandom(8).hex(), "name": "flood", "kind": 1,
          "startTimeUnixNano": str(t), "endTimeUnixNano": str(t + 1000)} for _ in range(5000)]
json.dump({"resourceSpans": [{"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "verify-observability-flood"}}]},
           "scopeSpans": [{"spans": spans}]}]}, open(sys.argv[1], "w"))
PY
  codes=""
  for _ in $(seq 1 14); do codes="$codes $(post_otlp traces <"$work/flood.json")"; done
  sleep 3
  after=$(refused)
  after_read=no
  curl -sf --max-time 5 "http://127.0.0.1:$pf_port/metrics" >/dev/null && after_read=yes
  undo_last
  undo_last
  kd -n "$NSB" rollout status deploy/otel-entry --timeout=120s >>"$LOG" 2>&1
  restarts_after=$( (kz -n "$NSM" get pods -o json; kz -n "$NSD" get pods -o json; kz -n ztd-otel-node get pods -o json) | jq -s '[.[].items[].status.containerStatuses[]?.restartCount] | add')
  detail="span sent at the start of a 60 s outage (HTTP $bcode) stored afterwards: $span_ok; spire-server samples of the outage stored: ${samples:-0}; full queue: refused spans $before -> $after, the gateway's metrics read before/after: $metrics_read/$after_read (OTLP answers:$codes); container restarts $restarts_before -> $restarts_after"
  if [ "$bcode" = 200 ] && [ "$span_ok" = yes ] && [ "${samples:-0}" -ge 6 ] && [ "$metrics_read" = yes ] && [ "$after_read" = yes ] && [ "${after%.*}" -gt "${before%.*}" ] && [ "$restarts_before" = "$restarts_after" ]; then
    record export-buffered-while-down passed "$detail"
  else record export-buffered-while-down failed "$detail"; fi
fi

# ---------------------------------------------------------------- the entry: authentication and zone
tls_try() { # tls_try <extra curl args...>: curl's exit status of a TLS handshake with the entry
  standin curl -s -o /dev/null --max-time 10 --http2 --cacert /etc/ztd-telemetry/ca.crt \
    --connect-to "$SERVER_NAME:$ZPORT:$ENTRY_HOST:$ZPORT" "https://$SERVER_NAME:$ZPORT/" "$@" </dev/null
  echo $?
}
# The entry may still be coming back from export-buffered-while-down (or any earlier stop): the
# refusals below mean something only once it accepts the zone's own certificate, so wait for that
# first (up to 120 s), whatever ran before.
own_cert_accepted() { [ "$(tls_try --cert /etc/ztd-telemetry/tls.crt --key /etc/ztd-telemetry/tls.key)" = 0 ]; }
entry_back=yes
until_true 120 own_cert_accepted || entry_back=no
ok_cert=$(tls_try --cert /etc/ztd-telemetry/tls.crt --key /etc/ztd-telemetry/tls.key)
no_cert=$(tls_try)
tls12=$(tls_try --cert /etc/ztd-telemetry/tls.crt --key /etc/ztd-telemetry/tls.key --tls-max 1.2)
# A certificate of a CA the telemetry CA did not issue: throwaway test material, made here and removed.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj "/CN=$ZONE" \
  -keyout "$work/foreign.key" -out "$work/foreign.crt" >/dev/null 2>&1
standin sh -c 'umask 077; cat > /tmp/foreign.pem' < <(cat "$work/foreign.crt" "$work/foreign.key")
rm -f "$work/foreign.key"
foreign=$(tls_try --cert /tmp/foreign.pem)
standin rm -f /tmp/foreign.pem
other=skipped
if [ -n "$OTHER_ZONE" ] && [ "$MODE" = kind ]; then
  oz=${OTHER_ZONE%%:*}
  # The other zone's certificate, from its Secret on the demonstrator side, straight into the stand-in.
  standin sh -c 'umask 077; cat > /tmp/other.pem' < <(kd -n "$NSB" get secret "ztd-telemetry-client-$oz" -o json | jq -r '.data["tls.crt"], .data["tls.key"]' | base64 -d)
  other=$(tls_try --cert /tmp/other.pem)
  standin rm -f /tmp/other.pem
fi
# 0: handshake done (any HTTP answer); 35/56: refused in the handshake.
refused_code() { [ "$1" != 0 ] && [ "$1" != 28 ] && [ "$1" != 7 ]; }
if [ "$entry_back" = no ]; then
  record unknown-client-refused failed "the entry did not accept the zone's own certificate within 120 s (curl exit $ok_cert), so its refusals prove nothing: no certificate $no_cert, foreign CA $foreign, other zone $other, TLS 1.2 $tls12"
elif [ "$ok_cert" = 0 ] && refused_code "$no_cert" && refused_code "$foreign" && refused_code "$tls12" && { [ "$other" = skipped ] || refused_code "$other"; }; then
  record unknown-client-refused passed "listener $ZPORT: own certificate accepted; refused (curl exit): no certificate $no_cert, foreign CA $foreign, ${OTHER_ZONE:+certificate of ${OTHER_ZONE%%:*} $other, }TLS 1.2 $tls12"
else record unknown-client-refused failed "own certificate $ok_cert, no certificate $no_cert, foreign CA $foreign, other zone $other, TLS 1.2 $tls12"; fi

claim=$( [ "$ZONE" = zone-b ] && echo zone-a || echo zone-b )
tid=$(hex 16)
tcode=$(span_json "$tid" "$(hex 8)" verify-observability-claim "$claim" | post_otlp traces)
# The gateway may still be draining the flood of export-buffered-while-down: a full queue answers
# 200 and refuses the span. Until the trace is stored (90 s), the claim is sent again every 10 s, as
# a new span of the same trace, so the check waits for the queue and not for one lucky send.
claim_stored() { # claim_stored: the trace is in Jaeger, else one more claim span is sent
  local i
  for i in 1 2 3 4 5; do jaeger_trace "$tid" | jq -e '.data[0].spans | length > 0' >/dev/null 2>&1 && return 0; sleep 2; done
  span_json "$tid" "$(hex 8)" verify-observability-claim "$claim" | post_otlp traces >/dev/null
  return 1
}
until_true 90 claim_stored || true
mcode=$(jq -nc --arg z "$claim" --arg r "$RUN_ID" --arg t "$(now_ns)" '{resourceMetrics: [{resource: {attributes: [{key: "service.name", value: {stringValue: "verify-observability-claim"}}, {key: "zone", value: {stringValue: $z}}]}, scopeMetrics: [{metrics: [{name: "ztd_proof_zone_claim", gauge: {dataPoints: [{asDouble: 1, timeUnixNano: $t, attributes: [{key: "zone", value: {stringValue: $z}}, {key: "run_id", value: {stringValue: $r}}]}]}}]}]}]}' | post_otlp metrics)
stored_zone() { pq "ztd_proof_zone_claim{run_id=\"$RUN_ID\"}" | jq -r '[.data.result[].metric.zone] | unique | join(",")'; }
for _ in $(seq 1 30); do [ -n "$(stored_zone)" ] && break; sleep 2; done
szone=$(stored_zone)
if [ "$tcode" = 200 ] && [ "$mcode" = 200 ] && [ "$szone" = "$ZONE" ] && until_true 60 trace_has_zone "$tid" "$ZONE"; then
  record zone-taken-from-listener passed "a metric and a span claiming zone=$claim were stored with zone=$ZONE only"
else record zone-taken-from-listener failed "metric stored with zone '$szone', span zone $(jaeger_trace "$tid" | jq -c '[.data[0].processes[]?.tags[]? | select(.key=="zone") | .value]')"; fi

# ---------------------------------------------------------------- egress, reverse direction, exposure
if [ "${VERIFY_INJECT_FAULT:-}" = other-egress-refused ]; then
  # The removal is registered before the apply, so the cleanup removes the policy whatever happens.
  RESTORE+=("kz -n $NSM delete networkpolicy obs-injected-fault-world --ignore-not-found")
  kz apply -f - >>"$LOG" <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: obs-injected-fault-world, namespace: $NSM }
spec:
  podSelector: { matchLabels: { app.kubernetes.io/instance: otel-gateway } }
  policyTypes: [Egress]
  egress: [{ to: [{ ipBlock: { cidr: 0.0.0.0/0 } }] }]
EOF
  sleep 5
fi
world=$(standin curl -sk -o /dev/null -w '%{http_code}' --max-time 8 https://1.1.1.1/)
[ "${VERIFY_INJECT_FAULT:-}" = other-egress-refused ] && restore_all
if [ "$ok_cert" = 0 ] && [ "$world" = 000 ]; then
  record other-egress-refused passed "from the gateway's pods: the entry reached (handshake completed), https://1.1.1.1 refused"
else record other-egress-refused failed "entry handshake exit $ok_cert, https://1.1.1.1 HTTP $world"; fi

gw_ip=$(kz -n "$NSM" get pod -l "$GW_PODS" -o jsonpath='{.items[0].status.podIP}')
[ -n "$gw_ip" ] && [ -n "$node_ip" ] || { gw_ip=missing; node_ip=missing; }
rev_gw=$(probe curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://$gw_ip:4318/v1/traces")
rev_node=$(probe curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://$node_ip:13133/")
ctrl=$(probe curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://prometheus-server/-/ready)
if [ "$rev_gw" = 000 ] && [ "$rev_node" = 000 ] && [ "$ctrl" = 200 ]; then
  record no-route-into-zone passed "from $NSB: the zone gateway ($gw_ip:4318) and a node collector ($node_ip:13133) refused; Prometheus reached (control)"
else record no-route-into-zone failed "gateway HTTP $rev_gw, node collector HTTP $rev_node, control HTTP $ctrl"; fi

# Prometheus sends its alerts to no receiver, and the namespace exposes no Service beyond these.
am_targets=$(probe curl -s --max-time 10 http://prometheus-server/api/v1/alertmanagers | jq -c '[.data.activeAlertmanagers[]?.url]')
svc=$(kd -n "$NSB" get svc -o json | jq -c '[.items[] | {name: .metadata.name, type: .spec.type, ports: [.spec.ports[].port]}]')
entry_ports=$(python3 -c 'import json,sys; print(",".join(str(z["port"]) for z in json.loads(sys.argv[1])))' "$(fact "$DEMONSTRATOR_VALUES" observabilityBackends.entry.zones)")
if jq -e --arg ports "$entry_ports" '
     (map(select(.type != "ClusterIP" and .name != "otel-entry")) | length == 0)
     and (map(select(.name == "otel-entry"))[0].ports | map(tostring) | sort == ($ports | split(",") | sort))
     and (map(select(.name | test("^(prometheus-server|jaeger)$"))) | length == 2 and all(.type == "ClusterIP"))
     and (map(select(.name | test("alertmanager"))) | length == 0)' <<<"$svc" >/dev/null && [ "$am_targets" = "[]" ]; then
  record query-surfaces-not-public passed "only otel-entry may be published, on its listeners ($entry_ports); Prometheus and Jaeger are ClusterIP; Prometheus sends its alerts to no receiver"
else record query-surfaces-not-public failed "services $svc; Prometheus's alert receivers ${am_targets:-unknown}"; fi

# ---------------------------------------------------------------- alerts
f_server=".labels.alertname == \"SpireServerDown\" and .labels.zone == \"$ZONE\""
if alert_check missing-target-alerts spire-server "$f_server" \
      "kz -n spire-system scale statefulset spire-server --replicas=0" \
      "kz -n spire-system scale statefulset spire-server --replicas=1 && kz -n spire-system rollout status statefulset/spire-server --timeout=180s"; then
  t1=$ALERT_T
  agent_node=${agent_nodes%%,*}
  f_agent=".labels.alertname == \"SpireAgentDown\" and .labels.zone == \"$ZONE\" and .labels.node == \"$agent_node\""
  if alert_check missing-target-alerts "spire-agent on $agent_node" "$f_agent" \
        "kz -n spire-system patch ds spire-agent --type=merge -p '{\"spec\":{\"template\":{\"spec\":{\"nodeSelector\":{\"ztd.facis.io/verify-observability\":\"no-agent\"}}}}}'" \
        "kz -n spire-system patch ds spire-agent --type=merge -p '{\"spec\":{\"template\":{\"spec\":{\"nodeSelector\":{\"ztd.facis.io/verify-observability\":null}}}}}' && kz -n spire-system rollout status ds/spire-agent --timeout=180s"; then
    t2=$ALERT_T
    record missing-target-alerts passed "SpireServerDown for $ZONE after ${t1}s, SpireAgentDown for $ZONE node $agent_node after ${t2}s; both resolved on recovery"
  fi
fi

f_vanish=".labels.alertname == \"SpireAgentsMissing\" and .labels.zone == \"$ZONE\""
if alert_check vanished-agent-alerts "node collector on ${agent_nodes%%,*}" "$f_vanish" \
      "kz -n ztd-otel-node patch ds otel-node-agent --type=merge -p '{\"spec\":{\"template\":{\"spec\":{\"nodeSelector\":{\"ztd.facis.io/verify-observability\":\"no-collector\"}}}}}'" \
      "kz -n ztd-otel-node patch ds otel-node-agent --type=merge -p '{\"spec\":{\"template\":{\"spec\":{\"nodeSelector\":{\"ztd.facis.io/verify-observability\":null}}}}}' && kz -n ztd-otel-node rollout status ds/otel-node-agent --timeout=180s"; then
  t=$ALERT_T
  record vanished-agent-alerts passed "SpireAgentsMissing for $ZONE after ${t}s; resolved on recovery"
fi

# The policy is deleted only once its snapshot, kept in the run directory (so that a restore left to
# be done by hand still finds it), was read, written and verified (kind, namespace and name).
egress_q=$(printf %q "$EVIDENCE/allow-telemetry-export-egress.json")
f_silent=".labels.alertname == \"ZoneSilent\" and .labels.zone == \"$ZONE\""
if ! snapshot_object NetworkPolicy "$NSM" allow-telemetry-export-egress "$EVIDENCE/allow-telemetry-export-egress.json"; then
  record silent-zone-alerts failed "the snapshot of networkpolicy $NSM/allow-telemetry-export-egress could not be taken and verified; the egress was not cut"
elif alert_check silent-zone-alerts "egress of $ZONE's gateway cut" "$f_silent" \
      "kz -n $NSM delete networkpolicy allow-telemetry-export-egress; kz -n $NSM delete pod -l $GW_PODS" \
      "{ kz get -f $egress_q >/dev/null 2>&1 || kz create -f $egress_q; } && kz -n $NSM delete pod -l $GW_PODS && kz -n $NSM rollout status deploy/otel-gateway --timeout=180s"; then
  t=$ALERT_T
  record silent-zone-alerts passed "ZoneSilent for $ZONE after ${t}s; resolved when the egress returned"
fi

f_rev=".labels.alertname == \"RevocationEndpointDown\" and .labels.zone == \"$ZONE\" and .labels.http_url == \"$PROBE_URL\""
if alert_check revocation-endpoint-alerts "status list stopped" "$f_rev" \
      "kz -n $NSM scale deploy/$PROBE_LIST --replicas=0" \
      "kz -n $NSM scale deploy/$PROBE_LIST --replicas=1 && kz -n $NSM rollout status deploy/$PROBE_LIST --timeout=120s"; then
  t=$ALERT_T
  record revocation-endpoint-alerts passed "RevocationEndpointDown for $ZONE and the probed URL ($PROBE_URL, the proof's status list) after ${t}s; resolved when it answered again"
fi

# ---------------------------------------------------------------- no scrape into a zone
targets=$(probe curl -s --max-time 10 http://prometheus-server/api/v1/targets | jq -c '[.data.activeTargets[] | .scrapeUrl]')
if jq -e 'length > 0 and all(test("^https?://(localhost|127\\.0\\.0\\.1)(:|/)"))' <<<"$targets" >/dev/null; then
  record prometheus-scrapes-no-zone passed "Prometheus's only targets are its own ($targets); the zones' metrics arrive by remote write"
else record prometheus-scrapes-no-zone failed "targets: $targets"; fi

# ---------------------------------------------------------------- retention
mark=$(date +%s)
before=$(pqv "count_over_time(up{job=\"spire-server\",zone=\"$ZONE\",ztd_source=\"collector\"}[1m] @ $mark)")
kd -n "$NSB" delete pod -l app.kubernetes.io/name=prometheus,app.kubernetes.io/component=server --wait=true >>"$LOG" 2>&1
kd -n "$NSB" rollout status deploy/prometheus-server --timeout=180s >>"$LOG" 2>&1
prom_ready() { probe curl -sf http://prometheus-server/-/ready; }
until_true 120 prom_ready || true
after=$(pqv "count_over_time(up{job=\"spire-server\",zone=\"$ZONE\",ztd_source=\"collector\"}[1m] @ $mark)")
# Remote write can still deliver a sample of that minute after the first count, so the count may grow;
# a lost sample makes it shrink.
if [ -n "$before" ] && [ "${before:-0}" -gt 0 ] && [ "${after:-0}" -ge "$before" ]; then
  record metrics-survive-restart passed "$before samples of the minute before the restart, $after after it (none lost)"
else record metrics-survive-restart failed "before $before, after $after"; fi

# ---------------------------------------------------------------- key material
mkdir -p "$EVIDENCE/render"
RENDER_DIR="$EVIDENCE/render/zone" ZONE_VALUES="$ZONE_VALUES" "$REPO/scripts/install-zone/install.sh" render >>"$LOG" 2>&1
RENDER_DIR="$EVIDENCE/render/demonstrator" ZONE_VALUES="$DEMONSTRATOR_VALUES" "$REPO/scripts/install-zone/install.sh" render >>"$LOG" 2>&1
# The run log holds no exported log record (the checks keep parsed fields only), never a key; the
# scan covers everything written to the run directory so far.
if hits=$(grep -rlE -- '-----BEGIN ([A-Z]+ )?PRIVATE KEY-----' "$EVIDENCE" 2>/dev/null) && [ -n "$hits" ]; then
  record no-private-key-in-records failed "private-key material in: $hits"
elif [ -z "$(ls -A "$EVIDENCE/render/zone" 2>/dev/null)" ] || [ -z "$(ls -A "$EVIDENCE/render/demonstrator" 2>/dev/null)" ]; then
  record no-private-key-in-records failed "the manifests of both roles could not be rendered into the record"
else
  record no-private-key-in-records passed "no private-key material in the rendered manifests of both roles ($(find "$EVIDENCE/render" -name '*.yaml' | wc -l) files) or the record"
fi

# ---------------------------------------------------------------- log export
# The records of one request (the client's two IF-01 events, one correlation_id) in the file of the
# zone that produced them, and in no other zone's; a record that claims another zone, sent through the
# zone's own listener, in the listener's zone's file only; then the files across a restart of the entry.
other_zones=$(python3 -c 'import json,sys; print(" ".join(z["name"] for z in json.loads(sys.argv[1]) if z["name"] != sys.argv[2]))' \
  "$(fact "$DEMONSTRATOR_VALUES" observabilityBackends.entry.zones)" "$ZONE")
claim_zone=${OTHER_ZONE%%:*}; claim_zone=${claim_zone:-$( [ "$ZONE" = zone-b ] && echo zone-a || echo zone-b )}
log_claim() { # log_claim <correlation id>: an OTLP log record claiming claim_zone, through the zone gateway
  jq -nc --arg z "$claim_zone" --arg c "$1" --arg t "$(now_ns)" '{resourceLogs: [{resource: {attributes: [
    {key: "service.name", value: {stringValue: "verify-observability-claim"}}, {key: "zone", value: {stringValue: $z}}]},
    scopeLogs: [{logRecords: [{timeUnixNano: $t, severityText: "INFO", body: {stringValue: ("log export claim " + $c)},
      attributes: [{key: "correlation_id", value: {stringValue: $c}}, {key: "zone", value: {stringValue: $z}}]}]}]}]}' | post_otlp logs
}
request_records() { zone_records "$ZONE" "corr-$RUN_ID" | jq -sc --arg c "corr-$RUN_ID" 'map(select(.attributes.correlation_id == $c))'; }
request_complete() { request_records | jq -e --arg z "$ZONE" 'map(.attributes.seq) | sort == [1, 2]' >/dev/null; }
claim_in_zone() { zone_records "$ZONE" "claim-$1" | jq -se --arg z "$ZONE" 'length > 0 and all(.resource.zone == $z)' >/dev/null; }
lx_ok=true; lx_why=""
ccode=$(log_claim "claim-$RUN_ID")
if until_true 90 request_complete; then
  recs=$(request_records)
  jq -e --arg z "$ZONE" 'length == 2 and all(.resource.zone == $z and .resource["k8s.pod.name"] == "obs-client"
      and .resource["k8s.namespace.name"] != null and (.time | tonumber) > 0)' <<<"$recs" >/dev/null \
    || { lx_ok=false; lx_why="records without zone, pod or timestamp: $(jq -c 'map({zone: .resource.zone, pod: .resource["k8s.pod.name"], time})' <<<"$recs"); "; }
else lx_ok=false; lx_why="the two records of corr-$RUN_ID are not both in the file of $ZONE within 90 s; "; fi
if [ "$ccode" = 200 ] && until_true 60 claim_in_zone "$RUN_ID"; then :
else lx_ok=false; lx_why="${lx_why}the record claiming $claim_zone (HTTP $ccode) is not in the file of $ZONE with zone $ZONE; "; fi
elsewhere=""
for oz in $other_zones; do
  n=$( { zone_records "$oz" "corr-$RUN_ID"; zone_records "$oz" "claim-$RUN_ID"; } | wc -l)
  [ "$n" = 0 ] || elsewhere="$elsewhere $oz:$n"
done
[ -z "$elsewhere" ] || { lx_ok=false; lx_why="${lx_why}records of the run in other zones' files:$elsewhere; "; }
# Every file before the restart: its name, size and the sha256 of that many bytes. After the restart,
# the same bytes must start that file, or (rotated meanwhile) another file of the same zone.
snapshot=$(reader sh -c 'cd "$1" || exit 1; for f in *.jsonl; do [ -f "$f" ] || continue; n=$(wc -c <"$f"); printf "%s %s %s\n" "$f" "$n" "$(head -c "$n" "$f" | sha256sum | cut -d" " -f1)"; done' sh "$LOG_EXPORT" </dev/null 2>>"$LOG")
files_before=$(grep -c . <<<"$snapshot"); bytes_before=$(awk '{s += $2} END {print s + 0}' <<<"$snapshot")
old_pod=$(kd -n "$NSB" get pod -l app.kubernetes.io/instance=otel-entry -o jsonpath='{.items[0].metadata.name}')
kd -n "$NSB" delete pod "$old_pod" --wait=true >>"$LOG" 2>&1
kd -n "$NSB" rollout status deploy/otel-entry --timeout=180s >>"$LOG" 2>&1
new_pod=$(kd -n "$NSB" get pod -l app.kubernetes.io/instance=otel-entry -o jsonpath='{.items[0].metadata.name}')
lost=$(reader sh -c 'cd "$1" || exit 1
  while read -r f n h; do
    [ -n "$f" ] || continue
    z=${f%.jsonl}; z=${z%-[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*}
    for g in "$f" '"$ZONE_FILES"'; do
      [ -f "$g" ] && [ "$(head -c "$n" "$g" | sha256sum | cut -d" " -f1)" = "$h" ] && continue 2
    done
    echo "$f"
  done' sh "$LOG_EXPORT" <<<"$snapshot" 2>>"$LOG")
if [ "$files_before" -gt 0 ] && [ -z "$lost" ] && [ "$new_pod" != "$old_pod" ] && request_complete; then :
else lx_ok=false; lx_why="${lx_why}after the restart ($old_pod -> $new_pod): files before $files_before, not intact:${lost:+ $lost}; "; fi
# The export goes on into the same file after the restart.
acode=$(log_claim "claim-after-$RUN_ID")
if [ "$acode" = 200 ] && until_true 90 claim_in_zone "after-$RUN_ID"; then :
else lx_ok=false; lx_why="${lx_why}a record sent after the restart (HTTP $acode) is not in the file of $ZONE; "; fi
if $lx_ok; then
  record logs-exported passed "the 2 records of corr-$RUN_ID in $LOG_EXPORT/$ZONE.jsonl (and its backups) with zone $ZONE, pod $NSD/obs-client and a timestamp, none in ${other_zones:-another zone}'s file; a record claiming $claim_zone stored in $ZONE's file; $files_before files ($bytes_before bytes) intact across the restart of the entry ($old_pod -> $new_pod), and the export resumed"
else record logs-exported failed "${lx_why%; }"; fi

# ---------------------------------------------------------------- record
{
  echo "# Observability proof, $RUN_ID"
  echo
  echo "- Mode: $MODE"
  echo "- Zone: $ZONE on context \`$ZCTX\` ($(kz version -o json 2>/dev/null | jq -r .serverVersion.gitVersion))"
  echo "- Demonstrator: context \`$DCTX\` ($(kd version -o json 2>/dev/null | jq -r .serverVersion.gitVersion)), backends in \`$NSB\`"
  echo "- Transport in use: **$TRANSPORT** (telemetryExport.entry.transport), entry $ENTRY_HOST:$ZPORT"
  if [ "$ORIG_URL" = "$PROBE_URL" ]; then echo "- Revocation probe: \`$PROBE_URL\`, the proof's own status list (the URL the zone file names)"
  else echo "- Revocation probe: \`$PROBE_URL\`, the proof's own status list, for the run only; before it: \`$ORIG_URL\` (whether it was put back is appended at the end by the cleanup)"; fi
  echo "- Started: $STARTED, finished: $(date -u +%Y%m%dT%H%M%SZ)"
  echo
  echo "| Check | Result | Detail |"
  echo "|---|---|---|"
  for i in "${!NAMES[@]}"; do echo "| \`${NAMES[$i]}\` | ${STATUS[$i]} | ${DETAIL[$i]//|/\\|} |"; done
  echo
  echo "## Detection times"
  echo
  echo "An alert is a Prometheus rule in the firing state. Each entry states the time"
  echo "of the injected failure, the time the alerts API first showed the rule firing (confirmed in the"
  echo "ALERTS series) and the difference between them; a difference over 30 s fails the proof."
  echo
  echo "| Alert | Failure, firing, difference |"
  echo "|---|---|"
  for k in "${!DETECT[@]}"; do echo "| $k | ${DETECT[$k]} |"; done | sort
} >"$EVIDENCE/evidence.md"
{
  for i in "${!NAMES[@]}"; do jq -nc --arg n "${NAMES[$i]}" --arg s "${STATUS[$i]}" --arg d "${DETAIL[$i]}" '{check: $n, result: $s, detail: $d}'; done
} | jq -s --arg run "$RUN_ID" --arg mode "$MODE" --arg zone "$ZONE" --arg zctx "$ZCTX" --arg dctx "$DCTX" --arg transport "$TRANSPORT" \
    --argjson detect "$(for k in "${!DETECT[@]}"; do jq -nc --arg k "$k" --arg v "${DETECT[$k]}" '{($k): $v}'; done | jq -s 'add // {}')" \
    '{run: $run, mode: $mode, zone: $zone, zoneContext: $zctx, demonstratorContext: $dctx, transport: $transport, detection: $detect, checks: .}' \
    >"$EVIDENCE/record.json"
# The final result (the failed checks and any restore not done) is published by the cleanup, after it
# has undone everything; the run directory is the last line.
RUN_COMPLETE=yes
exit 0
