#!/usr/bin/env bash
# The tamper hook's worker (docs/scenarios.md, "Tamper"): replaces the published measurement of one
# gateway by a value outside its set, for the tampered-measurement journey, and puts the baseline
# back afterwards. ORCE's ztd-scenario-tamper node runs it once the viewer's operator role is checked;
# the script itself never sees a viewer's token.
#
#   tamper.sh tamper  --gateway NAME --measurement HEX --request-id ID --operator NAME [--subject SUB]
#   tamper.sh restore --request-id ID --operator NAME [--subject SUB]
#   tamper.sh status
#
# tamper, in the contract's order; nothing is changed before step 2:
#   1. baseline   the gateway's entry is read from the public trust list. It must hold exactly one
#                 TEEM-sha256 value, the one of the gateway's measurement record (with the record's
#                 image digest and lookup key), and the verifier must accept the running gateway
#                 under it: the probe opens a new channel and the verifier's own record must say
#                 established, through this entry, against one expected value. Anything else is
#                 refused with 409. A measurement that is malformed, or already in the set, is 400.
#                 Accepted, the baseline is recorded with the caller: that record is the scenario
#                 lock, and a second tamper while it exists is refused with 409.
#   2. replace    with TAMPER_LEASE set, the trust-list writer's Lease is taken first and held to the
#                 restore (below). The whole set is then replaced by the given value through the
#                 measurement publisher (scripts/train-publish/publish.sh prune), and the entry is
#                 read back from the public trust list.
#   3. wait       the verifier's cache window (TAMPER_TTL_SECONDS) is waited out and the entry is read
#                 again. The run that follows opens the new channel; the hook opens none.
# restore: the Lease is taken again if it was lost; the entry must hold the tampered value alone
# (then the baseline is published back, read back) or the baseline already (then nothing is written);
# any other content was written by someone else and is left alone, refused with 409. After the cache
# window the entry is read again and the probe must show the verifier accepting the gateway under
# the baseline. Then the Lease is released and the record archived. Any operator may restore; the
# record says who did and whether that was the lock's holder (takenOver). A restore is refused (409)
# while the tamper it would undo is still running, or another restore is.
# Without a recorded tamper there is nothing to restore, which is not an error, but only once the two
# places a tamper leaves its mark say so too: each gateway's entry is read from the public list and
# compared with its measurement record, and the Lease's holder is read. An entry holding one value
# that is not its record's, or a Lease that names a scenario, means the record was lost (the state
# directory did not outlive a restart): 409 TAMPER-STATE-LOST, nothing is written, and the answer
# names the recovery.
#
# The Lease (TAMPER_LEASE=<namespace>/<name>, the train-writer's; scripts/train-writer, "One writer"):
# every TSPA write rewrites the whole list with no precondition, so the hook must not write while the
# writer may, and the writer must not apply a record under the scenario. The hook swaps the Lease to
# itself by compare-and-swap (kubectl replace on the resourceVersion it read). When the holder it
# replaced was live, it waits TAMPER_LEASE_QUIET_SECONDS before its first write: the writer's lease
# duration minus its clock-skew margin (120 - 30 = 90 s), after which every request of a writer pass
# in flight has been executed or discarded. The writer finds the Lease held and ends each pass with
# not-leader until the restore releases it. A scenario left without a restore keeps the writer out
# for TAMPER_LEASE_SECONDS at most. Without TAMPER_LEASE nothing excludes another writer, and the
# result says so.
#
# Environment:
#   TAMPER_GATEWAYS        JSON file naming each gateway the hook may act on and its measurement
#                          record (docs/contracts/measurement-record.v1.schema.json):
#                          {"gateway-b": {"record": "/path/to/record.json"}}
#   TAMPER_PROBE_CMD       command that opens one new channel to the gateway through the verifying
#                          gateway and prints the verifier's decision record for it as one JSON line
#                          ({decision, reason, code, peer, train}); TAMPER_PROBE_PEER is the gateway's
#                          lookup key. Required: without it the baseline cannot be held to what the
#                          running gateway reports. probe-kubectl.sh, beside this script, is one
#   TAMPER_STATE_DIR       the record of the scenario lock, the baseline and every call (default
#                          /data/scenario-tamper); it must outlive a restart of ORCE
#   TAMPER_TTL_SECONDS     the verifier's trust-list cache window (default 300)
#   TAMPER_LIST_URL        the public trust list, where the verifier's resolver reads it (default
#                          $TSPA_URL/tspa/v1/$TSPA_FRAMEWORK/trust-list)
#   TAMPER_LEASE           <namespace>/<name> of the trust-list writer's Lease; TAMPER_LEASE_KUBECONFIG
#                          for kubectl when it is not the pod's own account; TAMPER_LEASE_SECONDS the
#                          duration the hook writes into it (default 3600: the longest scenario);
#                          TAMPER_LEASE_QUIET_SECONDS as above (default 90)
#   TAMPER_TIMEOUT         seconds per HTTP read of the public list (default 30)
#   TSPA_URL, TSPA_FRAMEWORK, OIDC_TOKEN_URL with OIDC_CLIENT_ID and OIDC_CLIENT_SECRET, or
#   TSPA_TOKEN_FILE        the publisher's own (scripts/train-publish/README.md)
#   TAMPER_CLIENT_CMD      instead of OIDC_CLIENT_ID and OIDC_CLIENT_SECRET in the environment, for a
#                          client that belongs to the trust-list writer and is kept in a secret store:
#                          a command that prints it as one JSON object ({"client_id": ...,
#                          "client_secret": ...}). The hook runs it once for each call of the
#                          publisher, only while the Lease names this scenario, and hands the two
#                          values to that one publisher process: the client is used under the Lease
#                          alone and is kept nowhere by the hook. What the command writes to standard
#                          error is dropped. It needs TAMPER_LEASE and OIDC_TOKEN_URL. Two things
#                          follow, since the publisher cannot be asked before the Lease is held: a
#                          tamper takes the Lease before step 1, not at step 2 (a refusal at step 1
#                          releases it again), and a restore with no recorded tamper reads the
#                          Lease's holder but not the gateways' entries
#
# Output: progress as EVENT_JSON=<json> lines ({step, status, ts, ...}; the event "accepted" means the
# baseline holds and the change starts) and one RESULT_JSON=<json> line: {ok, action, requestId,
# status, code, detail, data}, status being the HTTP status the hook answers with. Every tamper and
# restore, refused or not, is appended to <state>/calls.jsonl with the operator, the input, the
# baseline, the time, the outcome and the value read back; a status read is not a call and is not
# recorded. No token or secret reaches any output.
# Exit 0 done, 1 refused or failed. Needs bash, curl, jq, python3, sha256sum; kubectl with TAMPER_LEASE.
# The jq programs below are single-quoted and name jq's own variables.
# shellcheck disable=SC2016
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
publisher=${TAMPER_PUBLISHER:-$here/../train-publish/publish.sh}
state=${TAMPER_STATE_DIR:-/data/scenario-tamper}
ttl=${TAMPER_TTL_SECONDS:-300}
timeout_s=${TAMPER_TIMEOUT:-30}
lease=${TAMPER_LEASE:-}
lease_seconds=${TAMPER_LEASE_SECONDS:-3600}
lease_quiet=${TAMPER_LEASE_QUIET_SECONDS:-90}
client_cmd=${TAMPER_CLIENT_CMD:-}
allowed_gateways="gateway-b"   # the contract's list; gateway-a follows mutual attestation of the channel

action=${1:-}
[ $# -gt 0 ] && shift
gateway=""; measurement=""; request_id=""; operator=""; subject=""
bad_args=""
while [ $# -gt 0 ]; do
  case "$1" in
    --gateway|--measurement|--request-id|--operator|--subject)
      if [ $# -lt 2 ]; then bad_args="$1 needs a value"; break; fi ;;
  esac
  case "$1" in
    --gateway) gateway=$2; shift 2 ;;
    --measurement) measurement=$2; shift 2 ;;
    --request-id) request_id=$2; shift 2 ;;
    --operator) operator=$2; shift 2 ;;
    --subject) subject=$2; shift 2 ;;
    *) bad_args="unknown argument"; break ;;
  esac
done

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
say() { echo "scenario-tamper: $*" >&2; }
event() {  # event <step> <status> [json object]
  printf 'EVENT_JSON=%s\n' "$(jq -cn --arg step "$1" --arg status "$2" --arg ts "$(now)" --argjson extra "${3:-{\}}" \
    '{step: $step, status: $status, ts: $ts} + $extra')"
}

# What the call's record keeps; filled in as the call learns it.
baseline=null; read_back=null; lease_record=null; uuid=""; sti=""; started=$(now)
record_call() {  # record_call <result json>: one line of <state>/calls.jsonl
  [ -d "$state" ] || return 0
  [ "$action" != status ] || return 0   # a read of the lock is not a call of the hook
  jq -cn --arg ts "$started" --arg ended "$(now)" --arg action "$action" --arg rid "$request_id" --arg op "$operator" \
    --arg sub "$subject" --arg gw "$gateway" --arg m "$measurement" --argjson baseline "$baseline" \
    --argjson readBack "$read_back" --argjson lease "$lease_record" --argjson result "$1" '
    {ts: $ts, ended: $ended, action: $action, requestId: $rid,
     operator: {preferredUsername: $op, subject: (if $sub == "" then null else $sub end)},
     input: (if $action == "tamper" then {gateway: $gw, measurement: $m} else null end),
     baseline: $baseline, readBack: $readBack, lease: $lease,
     outcome: {ok: $result.ok, status: $result.status, code: $result.code, detail: $result.detail}}' >> "$state/calls.jsonl"
}
finished=0
finish() {  # finish <true|false> <http status> <code> <detail> [data json]: the result line, then exit
  local line
  finished=1
  line=$(jq -cn --argjson ok "$1" --argjson status "$2" --arg code "$3" --arg detail "$4" --argjson data "${5:-null}" \
    --arg action "$action" --arg rid "$request_id" '
    {ok: $ok, action: $action, requestId: $rid, status: $status,
     code: (if $code == "" then null else $code end), detail: (if $detail == "" then null else $detail end), data: $data}')
  record_call "$line" || true
  printf 'RESULT_JSON=%s\n' "$line"
  if [ "$1" = true ]; then exit 0; fi
  say "$3: $4"
  exit 1
}

# ---- what is refused before anything is read ---------------------------------------------------
case "$action" in
  tamper|restore|status) ;;
  *) action=${action:-none}; finish false 400 HOOK-REQUEST-INVALID "the action is tamper, restore or status" ;;
esac
for tool in curl jq python3 sha256sum; do
  command -v "$tool" >/dev/null || finish false 503 HOOK-STEP-UNAVAILABLE "$tool is not installed beside the hook"
done
[ -z "$bad_args" ] || finish false 400 HOOK-REQUEST-INVALID "$bad_args"
case "$ttl$lease_seconds$lease_quiet$timeout_s" in
  *[!0-9]*) finish false 503 HOOK-STEP-UNAVAILABLE "TAMPER_TTL_SECONDS, TAMPER_LEASE_SECONDS, TAMPER_LEASE_QUIET_SECONDS and TAMPER_TIMEOUT are whole seconds" ;;
esac
umask 077
if ! mkdir -p "$state" 2>/dev/null || [ ! -w "$state" ]; then
  finish false 503 HOOK-STEP-UNAVAILABLE "the state directory cannot be written"
fi

if [ "$action" = status ]; then
  if [ -f "$state/state.json" ]; then finish true 200 "" "" "$(jq -c '{locked: true, tamper: (. | del(.pid))}' "$state/state.json")"; fi
  finish true 200 "" "" '{"locked": false, "tamper": null}'
fi

# ---- cleanup: a call that changed nothing leaves nothing ----------------------------------------------
work="$(mktemp -d)"
lease_holder=""; locked=0; changed=0; restoring=0
# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
  local rc=$? line
  if [ "$action" = tamper ] && [ "$locked" = 1 ] && [ "$changed" = 0 ]; then
    lease_release || true
    rm -f "$state/state.json" "$state/baseline-record.json" "$state/tampered-record.json"
  fi
  [ "$restoring" = 0 ] || rm -rf "$state/restoring"
  if [ "$finished" = 0 ]; then   # ended by an error no step answered for: still one result line and one record
    finished=1
    line=$(jq -cn --arg action "$action" --arg rid "$request_id" \
      '{ok: false, action: $action, requestId: $rid, status: 500, code: "HOOK-STEP-FAILED", detail: "the hook ended without a result", data: null}')
    record_call "$line" || true
    printf 'RESULT_JSON=%s\n' "$line"
    rc=1
  fi
  rm -rf "$work"
  exit "$rc"
}
trap cleanup EXIT

[[ "$request_id" =~ ^[A-Za-z0-9._:-]{1,128}$ ]] || finish false 400 HOOK-REQUEST-INVALID "requestId is 1 to 128 characters of A-Z a-z 0-9 . _ : -"
if [ -z "$operator" ] || [ "${#operator}" -gt 256 ] || [ "${#subject}" -gt 256 ]; then
  finish false 400 HOOK-REQUEST-INVALID "the operator's preferred_username is required"
fi
if [ "$action" = tamper ]; then
  case " $allowed_gateways " in
    *" $gateway "*) ;;
    *) finish false 400 HOOK-REQUEST-INVALID "gateway must be one of: $allowed_gateways" ;;
  esac
  [[ "$measurement" =~ ^[0-9a-f]{64}$ ]] || finish false 400 HOOK-REQUEST-INVALID "measurement must be 64 lowercase hexadecimal characters"
fi

# ---- the hook's own configuration ----------------------------------------------------------------
for v in TSPA_URL TSPA_FRAMEWORK; do
  [ -n "${!v:-}" ] || finish false 503 HOOK-STEP-UNAVAILABLE "$v is not set"
done
[ -f "$publisher" ] || finish false 503 HOOK-STEP-UNAVAILABLE "the measurement publisher is not installed beside the hook"
[ -n "${TAMPER_PROBE_CMD:-}" ] || finish false 503 HOOK-STEP-UNAVAILABLE "TAMPER_PROBE_CMD is not set: nothing shows what the running gateway reports"
list_url=${TAMPER_LIST_URL:-${TSPA_URL%/}/tspa/v1/$TSPA_FRAMEWORK/trust-list}
lease_ns=""; lease_name=""
if [ -n "$lease" ]; then
  lease_ns=${lease%%/*}; lease_name=${lease#*/}
  if [ "$lease_ns" = "$lease" ] || [ -z "$lease_ns" ] || [ -z "$lease_name" ]; then
    finish false 503 HOOK-STEP-UNAVAILABLE "TAMPER_LEASE is <namespace>/<name>"
  fi
  command -v kubectl >/dev/null || finish false 503 HOOK-STEP-UNAVAILABLE "kubectl is needed for TAMPER_LEASE"
fi
if [ -n "$client_cmd" ]; then
  [ -n "$lease" ] || finish false 503 HOOK-STEP-UNAVAILABLE "TAMPER_CLIENT_CMD needs TAMPER_LEASE: the client it prints is used under the Lease alone"
  [ -n "${OIDC_TOKEN_URL:-}" ] || finish false 503 HOOK-STEP-UNAVAILABLE "TAMPER_CLIENT_CMD needs OIDC_TOKEN_URL"
  if [ -n "${OIDC_CLIENT_SECRET:-}" ] || [ -n "${TSPA_TOKEN_FILE:-}" ]; then
    finish false 503 HOOK-STEP-UNAVAILABLE "TAMPER_CLIENT_CMD is set beside OIDC_CLIENT_SECRET or TSPA_TOKEN_FILE: the publisher's client comes from one place"
  fi
fi

# ---- reads: the public list, the publisher, the probe ----------------------------------------------
entry=null
read_entry() {  # the gateway's entry as the public list holds it: {count, values, digests, sti, listSha256, at}
  local f=$work/list.json code
  entry=null   # a read that fails must not leave the entry of an earlier read to be reported
  code=$(curl -sS --max-time "$timeout_s" -o "$f" -w '%{http_code}' "$list_url" 2>"$work/curl.err") || return 1
  [ "$code" = 200 ] || return 1
  entry=$(jq -c --arg u "$uuid" --arg sha "$(sha256sum "$f" | cut -c1-64)" --arg at "$(now)" '
    [.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider // [] | .[] | select(.UUID == $u)] as $e
    | ($e[0].TSPInformation.TSPCertificationList.TSPCertification // []) as $c
    | {count: ($e | length),
       values: ([$c[] | select(.Type == "TEEM-sha256") | .Value] | unique),
       digests: ([$c[] | select(.Type == "image-digest") | .Value] | unique),
       sti: ($e[0].TSPServices.TSPService[0].ServiceTypeIdentifier // null),
       listSha256: $sha, at: $at}' "$f" 2>/dev/null) || return 1
}
not_held() {  # not_held <what>: why a read-back failed, in words: the list was not read, or it holds something else
  if [ "$entry" = null ]; then echo "the public trust list could not be read back"; else echo "the public trust list does not hold $1"; fi
}
holds() {  # holds <value> <digest>: the entry is exactly one entry with that value, that digest and the lookup key
  jq -e --arg v "$1" --arg d "$2" --arg s "$sti" \
    '.count == 1 and .values == [$v] and .digests == [$d] and .sti == $s' <<<"$entry" >/dev/null
}
pub_rc=0; pub_event=null
# for_the_list <record>: the record without the publication it names. That id is of one deployment, the last one or
# an earlier one, and the hook is none: it compares what is published, and its writes leave the entry's id as it
# is. A file that is no JSON object goes to the publisher as it is, which refuses it.
for_the_list() { jq 'del(.publication)' "$1" 2>/dev/null || cat "$1"; }
publish() {  # publish <action> <record>: the measurement publisher; pub_rc and its evidence line
  local out client="" id="" secret="" why="" rc=0
  pub_rc=0
  if [ -n "$client_cmd" ]; then
    # The client is read for this one call, and only while the Lease names this scenario. Its values
    # go through pipes and the publisher's environment: never an argument, a file or an output.
    if ! lease_mine; then
      why="the Lease does not name this scenario"
    else
      client=$(bash -c "$client_cmd" 2>/dev/null) || rc=$?
      if [ "$rc" != 0 ]; then
        why="TAMPER_CLIENT_CMD ended with status $rc"
      else
        id=$(printf '%s' "$client" | jq -r 'if type == "object" then .client_id // "" else "" end' 2>/dev/null) || id=""
        secret=$(printf '%s' "$client" | jq -r 'if type == "object" then .client_secret // "" else "" end' 2>/dev/null) || secret=""
        [ -n "$id" ] && [ -n "$secret" ] || why="TAMPER_CLIENT_CMD did not print one JSON object with client_id and client_secret"
      fi
    fi
    client=""
    if [ -n "$why" ]; then
      id=""; secret=""
      # After the scenario's record says "publishing" the Lease stays the scenario's: only a restore hands it back.
      [ "$changed" = 0 ] || why="$why; run the restore"
      finish false 503 HOOK-STEP-UNAVAILABLE "the publisher's client was not read under the Lease, so the publisher was not called and nothing was written: $why"
    fi
    out=$(OIDC_CLIENT_ID=$id OIDC_CLIENT_SECRET=$secret bash "$publisher" "$1" --record "$2" --out "$state/publish" 2>"$work/publisher.err") || pub_rc=$?
    id=""; secret=""
  else
    out=$(bash "$publisher" "$1" --record "$2" --out "$state/publish" 2>"$work/publisher.err") || pub_rc=$?
  fi
  pub_event=$(printf '%s\n' "$out" | sed -n 's/^EVENT_JSON=//p' | tail -1)
  [ -n "$pub_event" ] || pub_event=null
}
probe_record=null; probe_rc=0
probe() {  # true when the verifier's record of a new channel says established through this entry, one value expected
  local out
  probe_rc=0
  out=$(TAMPER_PROBE_PEER=$sti TAMPER_PROBE_ENTRY=$uuid bash -c "$TAMPER_PROBE_CMD" 2>"$work/probe.err") || probe_rc=$?
  out=$(tail -1 <<<"$out")
  probe_record=$(jq -c 'if type == "object" then {decision, reason, code, peer, train} else empty end' <<<"$out" 2>/dev/null) || probe_record=""
  [ -n "$probe_record" ] || { probe_record=null; return 1; }
  jq -e --arg p "$sti" --arg u "$uuid" \
    '.decision == "established" and .peer == $p and .train.entryUUID == $u and .train.expectedCount == 1' <<<"$probe_record" >/dev/null
}

probe_error() {  # what a probe that could not run said, short enough for an answer
  tr -s '[:space:]' ' ' <"$work/probe.err" 2>/dev/null | cut -c1-240
}

# ---- the trust-list writer's Lease -------------------------------------------------------------------
# kubectl stops using the pod's own account as soon as --request-timeout is given: it takes the flag
# for a configuration of its own and calls localhost:8080. So that every call stays bounded, the
# account is written out as a kubeconfig naming the same files kubectl would have read (the token by
# its path, never its content). An explicit kubeconfig, the hook's or the environment's, is used as is.
pod_account() {  # pod_account <file>: false when this is not a pod with a mounted account
  local sa=/var/run/secrets/kubernetes.io/serviceaccount host=${KUBERNETES_SERVICE_HOST:-}
  [ -n "$host" ] && [ -r "$sa/token" ] && [ -r "$sa/ca.crt" ] || return 1
  case $host in *:*) host="[$host]" ;; esac
  jq -n --arg server "https://$host:${KUBERNETES_SERVICE_PORT:-443}" --arg sa "$sa" '
    {apiVersion: "v1", kind: "Config", "current-context": "pod",
     clusters: [{name: "pod", cluster: {server: $server, "certificate-authority": ($sa + "/ca.crt")}}],
     users: [{name: "pod", user: {tokenFile: ($sa + "/token")}}],
     contexts: [{name: "pod", context: {cluster: "pod", user: "pod"}}]}' >"$1"
}
lease_kubeconfig=${TAMPER_LEASE_KUBECONFIG:-}
if [ -n "$lease" ] && [ -z "$lease_kubeconfig" ] && [ -z "${KUBECONFIG:-}" ] && pod_account "$work/kubeconfig"; then
  lease_kubeconfig=$work/kubeconfig
fi
kc() { kubectl ${lease_kubeconfig:+--kubeconfig "$lease_kubeconfig"} --request-timeout=15s -n "$lease_ns" "$@"; }
lease_take() {  # hold the Lease as $lease_holder; waits out the quiet period when a live holder was replaced
  local j live new stamp previous
  [ -n "$lease" ] || { lease_record='{"held": false, "reason": "TAMPER_LEASE is not set: no other writer is excluded"}'; return 0; }
  for _ in 1 2 3 4 5; do
    j=$(kc get lease "$lease_name" -o json 2>"$work/kubectl.err") || return 1
    previous=$(jq -r '.spec.holderIdentity // ""' <<<"$j")
    live=$(jq -r --arg me "$lease_holder" '
      (.spec.holderIdentity // "") as $h
      | if $h == "" or $h == $me or (.spec.renewTime // "") == "" then false
        else ((.spec.renewTime | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601) + (.spec.leaseDurationSeconds // 0)) > now end' <<<"$j")
    stamp=$(date -u +%Y-%m-%dT%H:%M:%S.000000Z)
    new=$(jq -c --arg me "$lease_holder" --arg t "$stamp" --argjson d "$lease_seconds" '
      (.spec.holderIdentity // "") as $h
      | .spec.holderIdentity = $me | .spec.renewTime = $t | .spec.leaseDurationSeconds = $d
      | if $h == $me then . else .spec.acquireTime = $t
          | .spec.leaseTransitions = ((.spec.leaseTransitions // 0) + (if $h == "" then 0 else 1 end)) end
      | del(.status)' <<<"$j")
    # The resourceVersion read above travels in the object: a Lease changed since is a conflict, not an overwrite.
    if kc replace -f - <<<"$new" >/dev/null 2>"$work/kubectl.err"; then
      lease_record=$(jq -cn --arg lease "$lease" --arg me "$lease_holder" --arg prev "$previous" --argjson live "$live" \
        --arg t "$stamp" --argjson quiet "$lease_quiet" --argjson d "$lease_seconds" '
        {held: true, lease: $lease, holder: $me, takenAt: $t, durationSeconds: $d,
         replaced: (if $prev == "" or $prev == $me then null else $prev end), replacedWasLive: $live,
         quietSeconds: (if $live then $quiet else 0 end)}')
      event lease succeeded "$lease_record"
      if [ "$live" = true ]; then sleep "$lease_quiet"; fi
      return 0
    fi
    grep -qiE 'conflict|has been modified' "$work/kubectl.err" || return 1
    sleep 1
  done
  return 1
}
lease_mine() {  # true while the Lease still names the hook: checked immediately before every write
  [ -n "$lease" ] || return 0
  [ "$(kc get lease "$lease_name" -o jsonpath='{.spec.holderIdentity}' 2>"$work/kubectl.err")" = "$lease_holder" ]
}
lease_release() {  # hand the Lease back without a holder, as the writer's chart creates it; only when it is still the hook's
  local j
  [ -n "$lease" ] && [ -n "$lease_holder" ] || return 0
  j=$(kc get lease "$lease_name" -o json 2>"$work/kubectl.err") || return 1
  [ "$(jq -r '.spec.holderIdentity // ""' <<<"$j")" = "$lease_holder" ] || return 0
  jq -c 'del(.spec.holderIdentity) | del(.status)' <<<"$j" | kc replace -f - >/dev/null 2>"$work/kubectl.err" || return 1
  event lease succeeded "$(jq -cn --arg lease "$lease" '{released: true, lease: $lease}')"
}

worker_alive() {  # worker_alive <pid>: that process exists, is not this one and, where /proc or ps shows it, is this script
  local pid=$1 cmd
  [[ "$pid" =~ ^[0-9]+$ ]] && [ "$pid" != "$$" ] && kill -0 "$pid" 2>/dev/null || return 1
  if [ -r "/proc/$pid/cmdline" ]; then
    grep -q 'tamper\.sh' < <(tr '\0' ' ' <"/proc/$pid/cmdline")
    return
  fi
  # No /proc (a workstation): ps names the process. Where ps cannot, a live process counts as the worker.
  if ! cmd=$(ps -o command= -p "$pid" 2>/dev/null); then
    kill -0 "$pid" 2>/dev/null
    return
  fi
  [ -z "$cmd" ] || grep -q 'tamper\.sh' <<<"$cmd"
}
save_state() {  # save_state <jq filter> [jq args...]: rewrite the record of the tamper in place
  local filter=$1; shift
  # The next state is written beside the lock, so that the move is a rename and never a copy
  # between two filesystems: a reader, or a worker that dies here, finds the old state or the new.
  jq -c "$@" "$filter" "$state/state.json" > "$state/.state.next" && mv "$state/.state.next" "$state/state.json"
}

# ====================================================================================================
if [ "$action" = tamper ]; then
  gateways=${TAMPER_GATEWAYS:-$state/gateways.json}
  record=$(jq -r --arg g "$gateway" '.[$g].record // empty' "$gateways" 2>/dev/null) || record=""
  if [ -z "$record" ] || [ ! -f "$record" ]; then
    finish false 503 HOOK-STEP-UNAVAILABLE "TAMPER_GATEWAYS names no measurement record for $gateway"
  fi

  # The scenario lock: the record of the tamper, created only if none exists.
  if ! (set -o noclobber; jq -cn --arg rid "$request_id" --arg op "$operator" --arg sub "$subject" --arg gw "$gateway" \
        --arg m "$measurement" --arg ts "$started" \
        --argjson pid "$$" '{requestId: $rid, status: "checking", pid: $pid, gateway: $gw, measurement: $m, startedAt: $ts,
          holder: {preferredUsername: $op, subject: (if $sub == "" then null else $sub end)}}' > "$state/state.json") 2>/dev/null; then
    held=$(jq -c '{requestId, status, gateway, holder, startedAt}' "$state/state.json" 2>/dev/null) || held=null
    finish false 409 TAMPER-SCENARIO-LOCKED "a tamper is recorded and not restored" "$(jq -cn --argjson h "$held" '{lock: $h}')"
  fi
  locked=1

  if [ -n "$client_cmd" ]; then
    # The baseline's check asks the publisher, and the publisher's client is used under the Lease
    # alone: the Lease comes first. A refusal below ends in the cleanup, which releases it.
    lease_holder="scenario-tamper:$request_id"
    event lease running
    lease_take || finish false 502 TAMPER-LEASE-FAILED "the trust-list writer's Lease could not be taken; nothing was changed"
    save_state '.lease = $l' --argjson l "$lease_record"
  fi

  # ---- 1. the baseline ---------------------------------------------------------------------------------
  event baseline running
  for_the_list "$record" > "$state/baseline-record.json"
  publish verify "$state/baseline-record.json"
  uuid=$(jq -r '.uuid // empty' <<<"$pub_event")
  sti=$(jq -r '.serviceTypeIdentifier // empty' "$state/baseline-record.json" 2>/dev/null || true)
  base_value=$(jq -r '.measurement.value // empty' "$state/baseline-record.json" 2>/dev/null || true)
  base_digest=$(jq -r '.image // "" | sub("^[^@]*@"; "")' "$state/baseline-record.json" 2>/dev/null || true)
  outcome=$(jq -r '.outcome // empty' <<<"$pub_event")
  if [ "$pub_rc" = 2 ] || [ -z "$uuid" ]; then
    finish false 503 HOOK-STEP-UNAVAILABLE "the publisher refused the gateway's record or its own configuration"
  fi
  read_entry || finish false 502 TAMPER-LIST-UNREADABLE "the public trust list could not be read"
  baseline=$(jq -c --arg u "$uuid" '{uuid: $u, values, digests, serviceTypeIdentifier: .sti, listSha256, at}' <<<"$entry")
  if jq -e --arg m "$measurement" '.values | index($m) != null' <<<"$entry" >/dev/null; then
    finish false 400 HOOK-REQUEST-INVALID "the measurement is in the gateway's published set"
  fi
  n=$(jq -r '.values | length' <<<"$entry")
  if [ "$n" != 1 ]; then
    if [ "$n" = 0 ]; then why="the gateway has no published measurement"; else why="the gateway's set holds $n values: a rollout is in progress"; fi
    finish false 409 TAMPER-BASELINE-NOT-SINGLE "$why" "$(jq -cn --argjson b "$baseline" '{baseline: $b}')"
  fi
  if [ "$pub_rc" != 0 ] && [ "$outcome" != not-published ]; then
    finish false 502 TAMPER-PUBLISHER-FAILED "the publisher could not read the list with the hook's credential (${outcome:-no outcome})"
  fi
  if [ "$pub_rc" != 0 ] || ! holds "$base_value" "$base_digest"; then
    finish false 409 TAMPER-BASELINE-MISMATCH "the published entry is not the gateway's measurement record" "$(jq -cn --argjson b "$baseline" '{baseline: $b}')"
  fi
  if ! probe; then
    # A probe that could not run says nothing about the gateway: that is the hook's fault, not a
    # baseline that differs.
    [ "$probe_rc" = 0 ] || finish false 503 HOOK-STEP-UNAVAILABLE "the probe could not run (exit $probe_rc): $(probe_error)" \
      "$(jq -cn --argjson b "$baseline" '{baseline: $b}')"
    finish false 409 TAMPER-BASELINE-NOT-REPORTED "the verifier did not accept the running gateway under the published value" \
      "$(jq -cn --argjson b "$baseline" --argjson p "$probe_record" '{baseline: $b, probe: $p}')"
  fi
  jq --arg v "$measurement" '.measurement.value = $v' "$state/baseline-record.json" > "$state/tampered-record.json"
  save_state '.status = "accepted" | .uuid = $u | .serviceTypeIdentifier = $s | .baseline = $b | .probe = $p' \
    --arg u "$uuid" --arg s "$sti" --argjson b "$baseline" --argjson p "$probe_record"
  event baseline succeeded "$(jq -cn --argjson b "$baseline" --argjson p "$probe_record" '{baseline: $b, probe: $p}')"
  event accepted succeeded "$(jq -cn --arg g "$gateway" --argjson b "$baseline" --argjson ttl "$ttl" '{gateway: $g, baseline: $b, ttlSeconds: $ttl}')"

  # ---- 2. the whole set replaced, through the publisher, under the writer's Lease ------------------------
  if [ -z "$client_cmd" ]; then
    lease_holder="scenario-tamper:$request_id"
    event lease running
    lease_take || finish false 502 TAMPER-LEASE-FAILED "the trust-list writer's Lease could not be taken; nothing was changed"
    save_state '.lease = $l' --argjson l "$lease_record"
  fi
  # Under the Lease the entry is read once more: a writer pass that ended meanwhile may have changed it.
  if ! read_entry || ! holds "$base_value" "$base_digest"; then
    [ "$entry" != null ] || finish false 502 TAMPER-LIST-UNREADABLE "the public trust list could not be read under the Lease; nothing was changed"
    finish false 409 TAMPER-BASELINE-MISMATCH "the entry changed while the Lease was taken; nothing was changed"
  fi
  lease_mine || finish false 502 TAMPER-LEASE-FAILED "the Lease was taken over before the write; nothing was changed"
  event publish running
  changed=1
  save_state '.status = "publishing"'
  publish prune "$state/tampered-record.json"
  if [ "$pub_rc" != 0 ]; then
    save_state '.status = "failed" | .publication = $e' --argjson e "$pub_event"
    finish false 502 TAMPER-NOT-PROVEN "the publisher did not prove the replacement ($(jq -r '.outcome // "no outcome"' <<<"$pub_event")); run the restore" \
      "$(jq -cn --argjson e "$pub_event" '{publication: $e}')"
  fi
  if ! read_entry || ! holds "$measurement" "$base_digest"; then
    read_back=$entry
    save_state '.status = "failed" | .publication = $e | .readBack = $r' --argjson e "$pub_event" --argjson r "$entry"
    finish false 502 TAMPER-NOT-PROVEN "$(not_held "the given measurement alone"); run the restore" \
      "$(jq -cn --argjson r "$entry" '{readBack: $r}')"
  fi
  read_back=$entry
  save_state '.status = "tampered" | .publication = $e | .readBack = $r' --argjson e "$pub_event" --argjson r "$entry"
  event publish succeeded "$(jq -cn --argjson r "$entry" --argjson e "$pub_event" '{readBack: $r, publication: $e}')"

  # ---- 3. the verifier's cache window ---------------------------------------------------------------------
  event cache-expiry running "$(jq -cn --argjson ttl "$ttl" '{ttlSeconds: $ttl}')"
  sleep "$ttl"
  if ! read_entry || ! holds "$measurement" "$base_digest"; then
    read_back=$entry
    save_state '.status = "failed" | .readBack = $r' --argjson r "$entry"
    finish false 502 TAMPER-NOT-PROVEN "after the cache window $(not_held "the given measurement alone"); run the restore" \
      "$(jq -cn --argjson r "$entry" '{readBack: $r}')"
  fi
  read_back=$entry
  save_state '.status = "ready" | .readBack = $r | .readyAt = $t' --argjson r "$entry" --arg t "$(now)"
  event cache-expiry succeeded "$(jq -cn --argjson r "$entry" '{readBack: $r}')"
  finish true 200 "" "" "$(jq -c '{gateway, measurement, baseline, readBack, publication, lease, ttlSeconds: $ttl, readyAt}' --argjson ttl "$ttl" "$state/state.json")"
fi

# ====================================================================================================
# restore
if [ ! -f "$state/state.json" ]; then
  # No record of a tamper is "nothing to restore" only when the trust list and the Lease say so too.
  # A state directory that did not outlive a restart of ORCE leaves the tampered value published and
  # the writer's Lease in a scenario's name, with nothing here that remembers either: answering that
  # nothing is recorded would hide both. So the two places a tamper leaves its mark are read first.
  found='{}'
  # With the client read under the Lease alone the publisher is not asked here, so the entries are
  # not read: the Lease's holder is, below.
  read_gateways=$allowed_gateways
  [ -z "$client_cmd" ] || read_gateways=""
  for gateway in $read_gateways; do
    record=$(jq -r --arg g "$gateway" '.[$g].record // empty' "${TAMPER_GATEWAYS:-$state/gateways.json}" 2>/dev/null) || record=""
    if [ -z "$record" ] || [ ! -f "$record" ]; then
      finish false 503 HOOK-STEP-UNAVAILABLE "TAMPER_GATEWAYS names no measurement record for $gateway"
    fi
    for_the_list "$record" > "$work/lost-record.json"; record=$work/lost-record.json
    publish verify "$record"
    uuid=$(jq -r '.uuid // empty' <<<"$pub_event" 2>/dev/null) || uuid=""
    if [ "$pub_rc" = 2 ] || [ -z "$uuid" ]; then
      finish false 503 HOOK-STEP-UNAVAILABLE "the publisher refused the gateway's record or its own configuration"
    fi
    sti=$(jq -r '.serviceTypeIdentifier // empty' "$record")
    base_value=$(jq -r '.measurement.value // empty' "$record")
    base_digest=$(jq -r '.image // "" | sub("^[^@]*@"; "")' "$record")
    read_entry || finish false 502 TAMPER-LIST-UNREADABLE "no tamper is recorded, and the public trust list could not be read to confirm that nothing is left of one"
    # What a tamper leaves: the gateway's own entry, with its image and lookup key, holding one value that is not its record's.
    left=$(jq --arg v "$base_value" --arg d "$base_digest" --arg s "$sti" \
      '.count == 1 and (.values | length) == 1 and .values != [$v] and .digests == [$d] and .sti == $s' <<<"$entry")
    found=$(jq -c --arg g "$gateway" --arg v "$base_value" --argjson e "$entry" --argjson left "$left" \
      '.[$g] = {record: $v, published: $e.values, tamperedShape: $left}' <<<"$found")
  done
  gateway=""; uuid=""; sti=""
  holder=""
  if [ -n "$lease" ]; then
    holder=$(kc get lease "$lease_name" -o jsonpath='{.spec.holderIdentity}' 2>"$work/kubectl.err") \
      || finish false 502 TAMPER-LEASE-FAILED "no tamper is recorded, and the writer's Lease could not be read to confirm that no scenario holds it"
  fi
  data=$(jq -cn --argjson f "$found" --arg h "$holder" '{restored: false, gateways: $f, leaseHolder: (if $h == "" then null else $h end)}')
  if [[ "$holder" == scenario-tamper:* ]] || jq -e 'any(.[]; .tamperedShape)' <<<"$found" >/dev/null; then
    finish false 409 TAMPER-STATE-LOST "no tamper is recorded here, but one is still in place (a gateway's entry holds one value that is not its record's, or the writer's Lease names a scenario): the record was lost. Publish the gateway's measurement record with the publisher and clear the Lease's holder; no journey starts before" "$data"
  fi
  if [ -n "$client_cmd" ]; then
    finish true 200 "" "" "$(jq -c '. + {reason: "no tamper is recorded here; the entries of the gateways were not read, since the client of the publisher is used under the Lease alone"}' <<<"$data")"
  fi
  finish true 200 "" "" "$(jq -c '. + {reason: "no tamper is recorded"}' <<<"$data")"
fi
# Not beside the tamper while it is still at work, and not beside another restore. A process that is
# gone left its record behind: that is the lost holder, and this restore takes over.
tamper_pid=$(jq -r 'select(.status == "checking" or .status == "accepted" or .status == "publishing" or .status == "tampered") | .pid // empty' "$state/state.json" 2>/dev/null) || tamper_pid=""
if worker_alive "$tamper_pid"; then
  finish false 409 TAMPER-SCENARIO-LOCKED "the tamper is still running; restore once it has ended"
fi
if ! mkdir "$state/restoring" 2>/dev/null; then
  other=$(cat "$state/restoring/pid" 2>/dev/null) || other=""
  if worker_alive "$other"; then
    finish false 409 TAMPER-SCENARIO-LOCKED "a restore is already running"
  fi
fi
restoring=1
echo "$$" > "$state/restoring/pid"
tamper_id=$(jq -r '.requestId' "$state/state.json")
gateway=$(jq -r '.gateway' "$state/state.json")
measurement=$(jq -r '.measurement' "$state/state.json")
uuid=$(jq -r '.uuid // empty' "$state/state.json")
sti=$(jq -r '.serviceTypeIdentifier // empty' "$state/state.json")
baseline=$(jq -c '.baseline // null' "$state/state.json")
base_value=$(jq -r '.measurement.value // empty' "$state/baseline-record.json" 2>/dev/null || true)
base_digest=$(jq -r '.image // "" | sub("^[^@]*@"; "")' "$state/baseline-record.json" 2>/dev/null || true)
if [ -z "$uuid" ] || [ -z "$base_value" ]; then
  # A tamper that ended before its baseline was accepted changed nothing: its record is dropped.
  rm -f "$state/state.json" "$state/baseline-record.json" "$state/tampered-record.json"
  finish true 200 "" "" '{"restored": false, "reason": "the recorded tamper had not changed anything"}'
fi
event accepted succeeded "$(jq -cn --arg g "$gateway" --arg t "$tamper_id" --argjson b "$baseline" --argjson ttl "$ttl" \
  '{gateway: $g, tamper: $t, baseline: $b, ttlSeconds: $ttl}')"

lease_holder="scenario-tamper:$tamper_id"
event lease running
lease_take || finish false 502 TAMPER-LEASE-FAILED "the trust-list writer's Lease could not be taken; nothing was changed"
read_entry || finish false 502 TAMPER-LIST-UNREADABLE "the public trust list could not be read; nothing was changed"
event restore running "$(jq -cn --argjson r "$entry" '{found: $r}')"
if holds "$base_value" "$base_digest"; then
  pub_event=null   # the baseline is already there: nothing is written
elif holds "$measurement" "$base_digest"; then
  lease_mine || finish false 502 TAMPER-LEASE-FAILED "the Lease was taken over before the write; nothing was changed"
  publish prune "$state/baseline-record.json"
  if [ "$pub_rc" != 0 ]; then
    save_state '.status = "restore-failed"'
    finish false 502 TAMPER-RESTORE-NOT-PROVEN "the publisher did not prove the baseline ($(jq -r '.outcome // "no outcome"' <<<"$pub_event")); no journey starts until a restore succeeds" \
      "$(jq -cn --argjson e "$pub_event" '{publication: $e}')"
  fi
else
  read_back=$entry
  save_state '.status = "restore-failed"'
  lease_release || true
  finish false 409 TAMPER-ENTRY-CHANGED "the entry holds neither the tampered value nor the baseline: someone else wrote it, and it is left as it is" \
    "$(jq -cn --argjson r "$entry" --argjson b "$baseline" '{found: $r, baseline: $b}')"
fi
if ! read_entry || ! holds "$base_value" "$base_digest"; then
  read_back=$entry
  save_state '.status = "restore-failed"'
  finish false 502 TAMPER-RESTORE-NOT-PROVEN "$(not_held "the baseline"); no journey starts until a restore succeeds" \
    "$(jq -cn --argjson r "$entry" '{readBack: $r}')"
fi
read_back=$entry
save_state '.status = "restored-waiting"'
event restore succeeded "$(jq -cn --argjson r "$entry" --argjson e "$pub_event" '{readBack: $r, publication: $e}')"

event cache-expiry running "$(jq -cn --argjson ttl "$ttl" '{ttlSeconds: $ttl}')"
sleep "$ttl"
if ! read_entry || ! holds "$base_value" "$base_digest"; then
  read_back=$entry
  save_state '.status = "restore-failed"'
  finish false 502 TAMPER-RESTORE-NOT-PROVEN "after the cache window $(not_held "the baseline")" \
    "$(jq -cn --argjson r "$entry" '{readBack: $r}')"
fi
read_back=$entry
event cache-expiry succeeded "$(jq -cn --argjson r "$entry" '{readBack: $r}')"
event probe running
if ! probe; then
  save_state '.status = "restore-failed"'
  [ "$probe_rc" = 0 ] || finish false 502 TAMPER-RESTORE-NOT-PROVEN "the baseline is published, but the probe could not run (exit $probe_rc): $(probe_error)" \
    "$(jq -cn --argjson r "$entry" '{readBack: $r, probe: null}')"
  finish false 502 TAMPER-RESTORE-NOT-PROVEN "the baseline is published, but the verifier did not accept the running gateway under it" \
    "$(jq -cn --argjson r "$entry" --argjson p "$probe_record" '{readBack: $r, probe: $p}')"
fi
event probe succeeded "$(jq -cn --argjson p "$probe_record" '{probe: $p}')"
lease_release || finish false 502 TAMPER-LEASE-FAILED "the baseline is restored and accepted, but the Lease could not be released"

mkdir -p "$state/runs"
# takenOver: the operator who restores is not the one the lock names (the contract's recovery reset).
data=$(jq -c --argjson r "$entry" --argjson e "$pub_event" --argjson p "$probe_record" --arg t "$(now)" --arg op "$operator" --arg sub "$subject" \
  '{restored: true, gateway, tamper: .requestId, measurement, baseline, readBack: $r, publication: $e, probe: $p, restoredAt: $t, restoredBy: $op,
    takenOver: (if (.holder.subject // "") != "" and $sub != "" then .holder.subject != $sub else .holder.preferredUsername != $op end)}' "$state/state.json")
jq -c --argjson d "$data" 'del(.pid) + {status: "restored", restore: $d}' "$state/state.json" > "$state/runs/$tamper_id.json"
rm -f "$state/state.json" "$state/baseline-record.json" "$state/tampered-record.json"
finish true 200 "" "" "$data"
