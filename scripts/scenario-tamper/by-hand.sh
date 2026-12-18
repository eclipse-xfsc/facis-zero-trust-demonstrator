#!/usr/bin/env bash
# The tamper hook's worker run by hand from a workstation (docs/scenarios.md, "Tamper"), for a zone
# where ORCE does not run the hook itself. The worker is tamper.sh, beside this script, as ORCE runs
# it: this script only brings within its reach what a workstation does not have, through the
# kubeconfigs of the two zones, and asks before a write.
#
#   by-hand.sh preflight
#   by-hand.sh tamper  --measurement HEX --operator NAME [--subject SUB] [--request-id ID] [--yes]
#   by-hand.sh restore --operator NAME [--subject SUB] [--request-id ID] [--yes]
#   by-hand.sh status
#
# Where each thing is taken from:
#   the writer   the trust-list writer's Deployment in zone B (TAMPER_WRITER) says which list is
#                written and how: its TRAIN_FRAMEWORK, TSPA_URL and OIDC_TOKEN_URL are used as they
#                are, so the hook writes where the writer whose Lease it holds would have written.
#                The Lease is that writer's: train-writer-<framework>, in the same namespace.
#   the TSPA     TSPA_URL and OIDC_TOKEN_URL are addresses inside zone B. For each Service they name,
#                a kubectl port-forward is kept open for the length of the call and curl is told to
#                connect to it (a curlrc with connect-to, through CURL_HOME). The URLs stay the
#                in-cluster ones, and so does the Host header the token issuer and the TSPA see.
#   the probe    probe-kubectl.sh through zone A's kubeconfig: one new channel from a caller there,
#                and the verifying gateway's own record of it (TAMPER_PROBE_* as that script reads them).
#   the client   the publisher's client at the token issuer is the writer's own, kept in the zone's
#                secret store. It is never given here as a value or a file: the worker reads it
#                through a command (TAMPER_CLIENT_CMD of tamper.sh) each time it calls the publisher,
#                only while the Lease names this scenario, and keeps it nowhere. So the Lease is
#                taken before the baseline is checked, and a wrong client is found only then: the
#                tamper ends having written nothing and releases the Lease. With BAO_TOKEN set and
#                no command given, the command is client-openbao.sh, beside this script: the
#                zone's OpenBao, where the writer reads the same client.
#   the state    TAMPER_STATE_DIR on this machine: the scenario lock and the baseline. The restore
#                runs on the machine that tampered, with the same directory.
#
# preflight changes nothing in either zone and sends no credential. It reads the writer, the Lease,
# the record, the public list and zone A's gateway and caller, opens the forwards and reads through
# them, and says for each point whether a tamper could start. tamper and restore run it first and
# stop when a point they need does not hold. Then they show what will be written and where, and ask
# for the framework's name on standard input; --yes skips the question, for a rehearsal.
#
# Environment:
#   ZONE_A_KUBECONFIG       the zone whose gateway verifies (the probe)
#   ZONE_B_KUBECONFIG       the zone of the TSPA, its token issuer and the writer
#   TAMPER_RECORD           the measurement record of gateway-b (default: this repository's
#                           deployment/train/measurements/<framework>/zone-b/atls-gateway.json)
#   TAMPER_LIST_URL         the public trust list, where the verifier's resolver reads it (default: the
#                           TSPA's own read endpoint)
#   TAMPER_CLIENT_CMD       for tamper and restore: a command that prints the publisher's client as
#                           {"client_id": ..., "client_secret": ...} (above). Or BAO_TOKEN, an OpenBao
#                           token that may read the writer's client, for client-openbao.sh (which
#                           reads BAO_POD, BAO_CLIENT_MOUNT and BAO_CLIENT_PATH too). A client given
#                           as OIDC_CLIENT_SECRET, OIDC_CLIENT_SECRET_FILE or TSPA_TOKEN_FILE is refused
#   TAMPER_WRITER           <namespace>/<deployment> of the writer (default ztd-train-writer/train-writer)
#   TRAIN_FRAMEWORK, TSPA_URL, OIDC_TOKEN_URL
#                           all three, instead of what the writer's Deployment says
#   TAMPER_LEASE            <namespace>/<name>, instead of the writer's
#   TAMPER_TSPA_KUBECONFIG  the cluster the forwards go to, when it is not zone B (a rehearsal)
#   TAMPER_STATE_DIR        default ~/.local/state/ztd-scenario-tamper
#   TAMPER_TTL_SECONDS, TAMPER_LEASE_SECONDS, TAMPER_LEASE_QUIET_SECONDS, TAMPER_PROBE_*
#                           as tamper.sh and probe-kubectl.sh read them
#
# Output: preflight prints one line per point, "ok" or "no", and its last line says whether a tamper
# could start; exit 0 only when every point is ok. tamper, restore and status print the worker's own
# lines (EVENT_JSON=, RESULT_JSON=) and end with its exit status; the lines of a tamper or restore are
# also kept in <state>/by-hand/<request id>.log. Exit 2: refused by this script before the worker ran.
# Needs bash 4 or later (also as the bash on PATH), kubectl, curl, jq, python3, sha256sum.
# The jq programs below are single-quoted and name jq's own variables.
# shellcheck disable=SC2016
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
die() { echo "by-hand: $*" >&2; exit 2; }
usage() { sed -n '2,/^# Needs bash/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

action=${1:-}
[ $# -gt 0 ] && shift
measurement=""; operator=""; subject=""; request_id=""; yes=0
while [ $# -gt 0 ]; do
  case "$1" in
    --measurement|--operator|--subject|--request-id) [ $# -ge 2 ] || die "$1 needs a value" ;;
  esac
  case "$1" in
    --measurement) measurement=$2; shift 2 ;;
    --operator) operator=$2; shift 2 ;;
    --subject) subject=$2; shift 2 ;;
    --request-id) request_id=$2; shift 2 ;;
    --yes) yes=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done
case "$action" in
  preflight|tamper|restore|status) ;;
  -h|--help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac
[ "${BASH_VERSINFO[0]}" -ge 4 ] || die "bash 4 or later is needed; this is $BASH_VERSION"

state=${TAMPER_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/ztd-scenario-tamper}
export TAMPER_STATE_DIR=$state

if [ "$action" = status ]; then
  exec bash "$here/tamper.sh" status
fi

ka=${ZONE_A_KUBECONFIG:-}; kb=${ZONE_B_KUBECONFIG:-}
[ -n "$ka" ] && [ -r "$ka" ] || die "ZONE_A_KUBECONFIG is not a readable file: the zone whose gateway verifies"
[ -n "$kb" ] && [ -r "$kb" ] || die "ZONE_B_KUBECONFIG is not a readable file: the zone of the TSPA and the writer"
kt=${TAMPER_TSPA_KUBECONFIG:-$kb}
[ -r "$kt" ] || die "TAMPER_TSPA_KUBECONFIG is not a readable file"
absolute() { printf '%s/%s' "$(cd "$(dirname "$1")" && pwd)" "$(basename "$1")"; }
ka=$(absolute "$ka"); kb=$(absolute "$kb"); kt=$(absolute "$kt")
if [ "$action" != preflight ]; then
  [ -n "$operator" ] || die "--operator is required: the name the scenario's record keeps"
  [ "$action" != tamper ] || [[ "$measurement" =~ ^[0-9a-f]{64}$ ]] || die "--measurement must be 64 lowercase hexadecimal characters"
  [ -n "$request_id" ] || request_id="by-hand-$action-$(date -u +%Y%m%dT%H%M%SZ)"
  [[ "$request_id" =~ ^[A-Za-z0-9._:-]{1,128}$ ]] || die "--request-id is 1 to 128 characters of A-Z a-z 0-9 . _ : -"
fi

work=$(mktemp -d)
supervisors=()
# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
  local rc=$? p
  for p in "${supervisors[@]:-}"; do [ -z "$p" ] || kill "$p" 2>/dev/null || true; done
  for p in "${supervisors[@]:-}"; do [ -z "$p" ] || wait "$p" 2>/dev/null || true; done
  rm -rf "$work"
  exit "$rc"
}
trap cleanup EXIT

failures=0
ok() { printf 'ok  %s\n' "$*"; }
no() { printf 'no  %s\n' "$*"; failures=$((failures + 1)); }
kube() { local c=$1; shift; kubectl --kubeconfig "$c" --request-timeout=20s "$@"; }
said() { tr -s '[:space:]' ' ' <"$work/err" 2>/dev/null | cut -c1-200; }
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

# ---- the tools ----------------------------------------------------------------------------------------
missing=""
for tool in kubectl curl jq python3 sha256sum; do command -v "$tool" >/dev/null || missing="$missing $tool"; done
[ -z "$missing" ] || die "not installed:$missing"
path_bash=$(bash -c 'echo "${BASH_VERSINFO[0]}"' 2>/dev/null) || path_bash=0
if [ "$path_bash" -ge 4 ]; then ok "tools: kubectl, curl, jq, python3, sha256sum, and bash $path_bash on PATH"
else no "tools: the bash on PATH is older than 4, and the worker runs the publisher and the probe with it"; fi

# ---- the two zones ------------------------------------------------------------------------------------
api() {  # api <kubeconfig>: "<server> <version>" when the API server answers
  local server version
  server=$(kubectl --kubeconfig "$1" config view --minify -o jsonpath='{.clusters[0].cluster.server}' 2>"$work/err") || return 1
  version=$(kube "$1" version -o json 2>"$work/err" | jq -r '.serverVersion.gitVersion // empty') || return 1
  [ -n "$server" ] && [ -n "$version" ] || return 1
  printf '%s %s' "$server" "$version"
}
api_a=""; api_b=""
if api_a=$(api "$ka"); then ok "zone A (the verifying gateway): ${api_a% *}, Kubernetes ${api_a#* }"
else no "zone A: its API server does not answer through ZONE_A_KUBECONFIG: $(said)"; fi
if api_b=$(api "$kb"); then ok "zone B (the TSPA and the writer): ${api_b% *}, Kubernetes ${api_b#* }"
else no "zone B: its API server does not answer through ZONE_B_KUBECONFIG: $(said)"; fi
if [ -n "$api_a" ] && [ "${api_a% *}" = "${api_b% *}" ]; then
  no "the two kubeconfigs name the same API server: zone A and zone B are two clusters"
fi

# ---- the writer: which list, through which TSPA, under which Lease ---------------------------------------
writer=${TAMPER_WRITER:-ztd-train-writer/train-writer}
writer_ns=${writer%%/*}; writer_name=${writer#*/}
fw=${TRAIN_FRAMEWORK:-}; tspa_url=${TSPA_URL:-}; token_url=${OIDC_TOKEN_URL:-}
if [ -n "$fw" ] && [ -n "$tspa_url" ] && [ -n "$token_url" ]; then
  ok "the list: framework $fw, TSPA $tspa_url, token issuer $token_url (from the environment)"
elif [ -n "$fw$tspa_url$token_url" ]; then
  die "TRAIN_FRAMEWORK, TSPA_URL and OIDC_TOKEN_URL are set together, or not at all"
else
  spec=$(kube "$kb" -n "$writer_ns" get deployment "$writer_name" -o json 2>"$work/err") || spec=""
  value() { jq -r --arg n "$1" '[.spec.template.spec.containers[].env[]? | select(.name == $n) | .value // empty] | first // empty' <<<"$spec"; }
  if [ -n "$spec" ]; then fw=$(value TRAIN_FRAMEWORK); tspa_url=$(value TSPA_URL); token_url=$(value OIDC_TOKEN_URL); fi
  if [ -n "$fw" ] && [ -n "$tspa_url" ] && [ -n "$token_url" ]; then
    ok "the list: framework $fw, TSPA $tspa_url, token issuer $token_url (the writer $writer in zone B)"
  elif [ -z "$spec" ]; then
    no "the writer $writer cannot be read in zone B: $(said)"
  else
    no "the writer $writer in zone B does not name TRAIN_FRAMEWORK, TSPA_URL and OIDC_TOKEN_URL"
  fi
fi
lease=${TAMPER_LEASE:-}
[ -n "$lease" ] || [ -z "$fw" ] || lease="$writer_ns/train-writer-$fw"
lease_ns=${lease%%/*}; lease_name=${lease#*/}
if [ -z "$lease" ]; then
  no "the writer's Lease: not known without the framework"
elif lease_json=$(kube "$kb" -n "$lease_ns" get lease "$lease_name" -o json 2>"$work/err"); then
  holder=$(jq -r 'def t: sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601;
    (.spec.holderIdentity // "") as $h
    | if $h == "" then "no holder"
      elif (.spec.renewTime // null) == null or (.spec.leaseDurationSeconds // null) == null then "held by " + $h
      elif ((.spec.renewTime | t) + .spec.leaseDurationSeconds) > now then "held by " + $h + ", live"
      else "held by " + $h + ", expired" end' <<<"$lease_json" 2>/dev/null) || holder="read"
  ok "the writer's Lease $lease in zone B: $holder"
else
  no "the writer's Lease $lease cannot be read in zone B: $(said)"
fi

# ---- the gateway's measurement record -----------------------------------------------------------------
record=${TAMPER_RECORD:-}
[ -n "$record" ] || [ -z "$fw" ] || record="$root/deployment/train/measurements/$fw/zone-b/atls-gateway.json"
value_b=""; sti=""
if [ -n "$record" ] && [ -r "$record" ] \
  && jq -e '.measurement.type == "TEEM-sha256" and (.measurement.value | type == "string" and test("^[0-9a-f]{64}$")) and (.serviceTypeIdentifier | type == "string" and length > 0)' "$record" >/dev/null 2>&1; then
  record=$(cd "$(dirname "$record")" && pwd)/$(basename "$record")
  value_b=$(jq -r .measurement.value "$record"); sti=$(jq -r .serviceTypeIdentifier "$record")
  ok "the record of gateway-b: $record, $sti, TEEM-sha256 $value_b"
else
  no "the measurement record of gateway-b is not readable as one (TAMPER_RECORD): ${record:-not set}"
fi

# ---- the forwards: zone B's Services within curl's reach --------------------------------------------------
: >"$work/.curlrc"
declare -A forwarded=()
forward() {  # forward <url>: a port-forward to the Service the URL names, and curl told to connect to it
  local url=$1 rest host port svc ns local_port sup
  [[ "$url" =~ ^http://([a-z0-9-]+)\.([a-z0-9-]+)\.svc(\.cluster\.local)?(:([0-9]+))?(/|$) ]] || return 0   # not a Service of the cluster: as it is
  svc=${BASH_REMATCH[1]}; ns=${BASH_REMATCH[2]}; port=${BASH_REMATCH[5]:-80}
  rest=${url#http://}; host=${rest%%/*}; host=${host%%:*}
  [ -z "${forwarded[$host:$port]:-}" ] || return 0
  local_port=$(free_port)
  # kubectl ends a forward when its pod's connection is lost; it is started again on the same port.
  (
    child=""
    trap '[ -z "$child" ] || kill "$child" 2>/dev/null; exit 0' TERM INT
    while :; do
      kubectl --kubeconfig "$kt" -n "$ns" port-forward "svc/$svc" "$local_port:$port" >>"$work/forward-$svc.log" 2>&1 &
      child=$!
      wait "$child" || true
      sleep 1
    done
  ) &
  sup=$!
  supervisors+=("$sup")
  for _ in $(seq 1 40); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$local_port") 2>/dev/null; then
      printf 'connect-to = "%s:%s:127.0.0.1:%s"\n' "$host" "$port" "$local_port" >>"$work/.curlrc"
      forwarded[$host:$port]=$local_port
      return 0
    fi
    sleep 0.5
  done
  tr -s '[:space:]' ' ' <"$work/forward-$svc.log" | cut -c1-200 >"$work/err"
  return 1
}
export CURL_HOME=$work
reach_ok=1
for url in "$tspa_url" "$token_url"; do
  [ -n "$url" ] || continue
  forward "$url" || { reach_ok=0; no "no port-forward to the Service of $url: $(said)"; }
done
if [ -n "$tspa_url" ] && [ -n "$fw" ] && [ "$reach_ok" = 1 ]; then
  code=$(curl -sS -m 20 -o "$work/tspa-list.json" -w '%{http_code}' "${tspa_url%/}/tspa/v1/$fw/trust-list" 2>"$work/err") || code=000
  if [ "$code" = 200 ]; then ok "the TSPA answers from here: 200 to a read of the list of $fw"
  else no "the TSPA does not answer from here (HTTP $code to a read of the list of $fw): $(said)"; fi
  # A token endpoint answers a GET with an error of its own; any HTTP answer shows it is within reach.
  code=$(curl -sS -m 20 -o /dev/null -w '%{http_code}' "$token_url" 2>"$work/err") || code=000
  if [ "$code" != 000 ]; then ok "the token issuer answers from here (HTTP $code to a request without a credential)"
  else no "the token issuer does not answer from here: $(said)"; fi
fi

# ---- the public list: what the verifier's resolver reads for gateway-b ----------------------------------
list_url=${TAMPER_LIST_URL:-}
[ -n "$list_url" ] || [ -z "$tspa_url" ] || [ -z "$fw" ] || list_url="${tspa_url%/}/tspa/v1/$fw/trust-list"
baseline_ok=0
if [ -n "$list_url" ] && [ -n "$sti" ]; then
  code=$(curl -sS -m 30 -o "$work/list.json" -w '%{http_code}' "$list_url" 2>"$work/err") || code=000
  held=""
  [ "$code" != 200 ] || held=$(jq -c --arg s "$sti" '[.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider // [] | .[]
      | select(any(.TSPServices.TSPService[]?; .ServiceTypeIdentifier == $s))] as $e
    | {entries: ($e | length), values: ([$e[].TSPInformation.TSPCertificationList.TSPCertification[]? | select(.Type == "TEEM-sha256") | .Value] | unique)}' \
    "$work/list.json" 2>/dev/null) || held=""
  if [ -z "$held" ]; then
    no "the public list cannot be read at $list_url (HTTP $code): $(said)"
  elif [ "$held" = "{\"entries\":1,\"values\":[\"$value_b\"]}" ]; then
    baseline_ok=1
    ok "the public list ($list_url) holds one entry for gateway-b with one value, the record's"
  else
    # Not counted here: a restore meets the tampered value. A tamper is stopped on it below.
    printf 'no  %s\n' "the public list ($list_url) does not hold the record's value alone for gateway-b: $held"
  fi
elif [ -n "$sti" ]; then
  no "the public list: no address to read it at"
fi

# ---- zone A: what the probe needs -----------------------------------------------------------------------
if [ -n "${TAMPER_PROBE_CMD:-}" ]; then
  ok "the probe: TAMPER_PROBE_CMD is set; what it needs is not looked at here"
else
  probe_ns=${TAMPER_PROBE_NAMESPACE:-ztd-data}
  probe_caller=${TAMPER_PROBE_CALLER:-deploy/ztd-caller}
  probe_selector=${TAMPER_PROBE_GATEWAY_SELECTOR:-app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=egress}
  if ready=$(kube "$ka" -n "$probe_ns" get pods -l "$probe_selector" -o json 2>"$work/err" \
      | jq '[.items[] | select(.status.phase == "Running" and all(.status.containerStatuses[]?; .ready))] | length') && [ "${ready:-0}" -ge 1 ]; then
    ok "zone A's verifying gateway: $ready pod(s) ready in $probe_ns ($probe_selector)"
  else
    no "zone A has no ready pod of the verifying gateway in $probe_ns ($probe_selector): the probe could not read a decision. $(said)"
  fi
  if kube "$ka" -n "$probe_ns" get "$probe_caller" -o name >/dev/null 2>"$work/err"; then
    ok "zone A's caller for the probe: $probe_ns/$probe_caller"
  else
    no "zone A has no caller $probe_ns/$probe_caller for the probe's request: $(said)"
  fi
  # The worker runs the probe as a shell command.
  printf -v probe_cmd 'bash %q' "$here/probe-kubectl.sh"
  export TAMPER_PROBE_CMD=$probe_cmd TAMPER_PROBE_KUBECONFIG=${TAMPER_PROBE_KUBECONFIG:-$ka}
fi

# ---- this machine: the scenario lock ----------------------------------------------------------------------
locked=""
if lock=$(bash "$here/tamper.sh" status 2>"$work/err" | sed -n 's/^RESULT_JSON=//p') && [ -n "$lock" ]; then
  locked=$(jq -r '.data.locked' <<<"$lock")
  if [ "$locked" = true ]; then
    ok "the state directory $state holds a tamper: $(jq -c '.data.tamper | {requestId, gateway, measurement, holder: .holder.preferredUsername}' <<<"$lock")"
  else
    ok "the state directory $state holds no tamper"
  fi
else
  no "the state directory $state cannot be used: $(said)"
fi

if [ "$action" = preflight ]; then
  if [ "$failures" = 0 ] && [ "$baseline_ok" = 1 ] && [ "$locked" = false ]; then echo "preflight: a tamper could start"; exit 0; fi
  if [ "$failures" = 0 ] && [ "$locked" = true ]; then echo "preflight: a tamper is held here; a restore could start"; exit 1; fi
  [ "$baseline_ok" = 1 ] || failures=$((failures + 1))
  echo "preflight: $failures point(s) do not hold; a tamper would not start"
  exit 1
fi

# ---- tamper and restore: what they need beyond the reads ---------------------------------------------------
if [ -z "${TAMPER_CLIENT_CMD:-}" ] && [ -n "${BAO_TOKEN:-}" ]; then
  printf -v TAMPER_CLIENT_CMD 'bash %q' "$here/client-openbao.sh"
  bao_pod=${BAO_POD:-ztd-mgmt/ztd-openbao-0/openbao}
  IFS=/ read -r bao_ns bao_name _ <<<"$bao_pod"
  if kube "${BAO_KUBECONFIG:-$kb}" -n "$bao_ns" get pod "$bao_name" -o json 2>"$work/err" \
      | jq -e '.status.phase == "Running" and all(.status.containerStatuses[]?; .ready)' >/dev/null; then
    ok "the secret store that keeps the writer's client: the pod $bao_ns/$bao_name is ready"
  else
    no "the secret store that keeps the writer's client: no ready pod $bao_ns/$bao_name. $(said)"
  fi
  export BAO_KUBECONFIG=${BAO_KUBECONFIG:-$kb}
fi
if [ -n "${OIDC_CLIENT_SECRET:-}" ] || [ -n "${OIDC_CLIENT_SECRET_FILE:-}" ] || [ -n "${TSPA_TOKEN_FILE:-}" ]; then
  no "the publisher's client is given as a value or a file (OIDC_CLIENT_SECRET, OIDC_CLIENT_SECRET_FILE or TSPA_TOKEN_FILE): here it is read by a command under the Lease and kept nowhere"
elif [ -n "${TAMPER_CLIENT_CMD:-}" ]; then
  ok "the publisher's client: read by TAMPER_CLIENT_CMD each time the publisher is called, under the Lease; not read here"
else
  no "the publisher's client has no source: set BAO_TOKEN (for client-openbao.sh) or TAMPER_CLIENT_CMD"
fi
if [ "$action" = tamper ]; then
  [ "$baseline_ok" = 1 ] || failures=$((failures + 1))
  [ "$locked" != true ] || no "this machine already holds a tamper: restore it first"
elif [ "$locked" != true ] && [ "$baseline_ok" != 1 ] && [ -n "$sti" ]; then
  # The worker does not read the entries when no tamper is recorded and the client is under the Lease.
  no "this machine records no tamper, yet the public list does not hold the record's value alone for gateway-b: the tamper was made from another machine or its record was lost, and nothing is restored from here"
fi
[ "$failures" = 0 ] || die "$failures point(s) above do not hold: nothing was written"

echo
if [ "$action" = tamper ]; then
  echo "tamper, as $operator (request $request_id):"
  echo "  the list of $fw, written through $tspa_url under the Lease $lease"
  echo "  gateway-b ($sti): $value_b is replaced by $measurement"
  echo "  from that write until the restore, zone A's gateway refuses every new channel to gateway-b"
else
  echo "restore, as $operator (request $request_id):"
  echo "  the list of $fw, written through $tspa_url under the Lease $lease"
  echo "  gateway-b ($sti): the value this machine recorded as the baseline goes back"
fi
echo "  the publisher's client is read by TAMPER_CLIENT_CMD, only while the Lease names this scenario"
if [ "$yes" = 0 ]; then
  printf "Type the framework's name to go on: "
  typed=""
  read -r typed || true
  [ "$typed" = "$fw" ] || die "not confirmed: nothing was written"
fi

jq -n --arg r "$record" '{"gateway-b": {record: $r}}' >"$state/by-hand-gateways.json"
export TAMPER_GATEWAYS="$state/by-hand-gateways.json"
unset OIDC_CLIENT_ID OIDC_CLIENT_SECRET TSPA_TOKEN_FILE
export TSPA_URL=$tspa_url TSPA_FRAMEWORK=$fw OIDC_TOKEN_URL=$token_url TAMPER_CLIENT_CMD
export TAMPER_LIST_URL=$list_url TAMPER_LEASE=$lease TAMPER_LEASE_KUBECONFIG=$kb
mkdir -p "$state/by-hand"
args=(--request-id "$request_id" --operator "$operator")
[ -z "$subject" ] || args+=(--subject "$subject")
[ "$action" != tamper ] || args+=(--gateway gateway-b --measurement "$measurement")
echo
rc=0
bash "$here/tamper.sh" "$action" "${args[@]}" 2>&1 | tee "$state/by-hand/$request_id.log" || rc=${PIPESTATUS[0]}
exit "$rc"
