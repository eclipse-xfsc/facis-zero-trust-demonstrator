#!/usr/bin/env bash
# Offline tests of restore.sh, the part of verify.sh that changes the zone gateway's revocation probe
# URL and puts it back, refuses an unsafe start and publishes the final result after the cleanup. No
# cluster: kubectl is a stub that keeps the ConfigMap otel-gateway in a file, applies JSON patches with
# their test operation, can fail the gateway's restart, edit the ConfigMap concurrently or hold
# objects of an earlier proof, and logs every call. Each case runs the sequence of verify.sh (refusals,
# plan, trap cleanup EXIT, switch, the run, exit) in a subshell and checks the exit status, the
# ConfigMap afterwards, the run directory and the calls made. Needs bash, jq and python3 with PyYAML.
# Each case sets the variables of verify.sh in its own subshell, on purpose (SC2030, SC2031).
# shellcheck disable=SC2016,SC2015,SC2317,SC2030,SC2031
set -uo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
mkdir -p "$t/bin"
cat >"$t/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
# A kubectl for the tests: state in $STUB_DIR.
printf '%s\n' "$*" >>"$STUB_DIR/calls.log"
a=()
while [ $# -gt 0 ]; do case $1 in --context|-n) shift 2;; *) a+=("$1"); shift;; esac; done
set -- "${a[@]}"
cm=$STUB_DIR/configmap.json
case "$1 $2 ${3:-}" in
  "get configmap otel-gateway")
    [ ! -e "$STUB_DIR/get-fails" ] || exit 1
    if [ -e "$STUB_DIR/run-log-at-read" ]; then # another run takes the run directory meanwhile
      echo "another run" >"$(cat "$STUB_DIR/run-log-at-read")"; rm -f "$STUB_DIR/run-log-at-read"
    fi
    cat "$cm";;
  "get NetworkPolicy allow-telemetry-export-egress")
    [ -e "$STUB_DIR/networkpolicy.json" ] || exit 1
    cat "$STUB_DIR/networkpolicy.json";;
  "patch configmap otel-gateway")
    if [ -e "$STUB_DIR/edit-before-patch" ]; then # someone else's edit, just before this patch
      jq --rawfile r "$STUB_DIR/edit-before-patch" '.data.relay = $r' "$cm" >"$cm.new" && mv "$cm.new" "$cm"
      rm -f "$STUB_DIR/edit-before-patch"
    fi
    for x in "$@"; do case $x in --patch-file=*) f=${x#*=};; esac; done
    for ((i = 1; i < $#; i++)); do [ "${!i}" = --patch-file ] && { j=$((i + 1)); f=${!j}; }; done
    # A patch on stdin (the printed recovery commands): kept before the heredoc below takes stdin.
    if [ "$f" = /dev/stdin ] || [ "$f" = - ]; then cat >"$STUB_DIR/stdin-patch.json"; f=$STUB_DIR/stdin-patch.json; fi
    rc=0
    python3 -I - "$cm" "$f" <<'PY' || rc=$?
import json, sys
cm = json.load(open(sys.argv[1]))
for op in json.load(open(sys.argv[2])):
    assert op["path"] == "/data/relay", op
    if op["op"] == "test" and cm["data"]["relay"] != op["value"]:
        sys.exit("error: testing value /data/relay failed: test failed")
    if op["op"] == "replace":
        cm["data"]["relay"] = op["value"]
json.dump(cm, open(sys.argv[1], "w"))
PY
    # After the patch, applied or refused: the ConfigMap can no longer be read, or the caller gets a
    # TERM before it learns the outcome (both once).
    if [ -e "$STUB_DIR/get-fails-after-patch" ]; then rm -f "$STUB_DIR/get-fails-after-patch"; touch "$STUB_DIR/get-fails"; fi
    if [ -e "$STUB_DIR/term-after-patch" ]; then rm -f "$STUB_DIR/term-after-patch"; kill -TERM "$PPID"; fi
    exit "$rc";;
  "rollout status deploy/otel-gateway")
    [ ! -e "$STUB_DIR/restart-fails" ] || exit 1;;
  "get authorizationpolicy.security.istio.io proof-gateway-to-status-list")
    [ ! -e "$STUB_DIR/old-policy" ] || echo authorizationpolicy.security.istio.io/proof-gateway-to-status-list;;
  "get deployment.apps status-list"|"get service status-list")
    [ ! -e "$STUB_DIR/old-status-list" ] \
      || echo '{"metadata": {"name": "status-list", "labels": {"app.kubernetes.io/part-of": "verify-observability"}}}';;
  *) ;;
esac
STUB
chmod +x "$t/bin/kubectl"
export PATH="$t/bin:$PATH"

NSM=ztd-mgmt
PROBE_URL=http://status-list-probe.$NSM.svc.cluster.local:8080/status/1
ZONE_URL=http://status-list.$NSM.svc.cluster.local:8080/status/1
relay_with() { # relay_with <endpoint line> [comment]: a gateway configuration
  printf '%sreceivers:\n  http_check/revocation:\n    targets:\n      - endpoint: %s\n        method: GET\n    collection_interval: 5s\nexporters:\n  otlp: {}\n' "${2:-}" "$1"
}
relay_with "$ZONE_URL" >"$t/zone.yaml"
relay_with "$PROBE_URL" >"$t/probe.yaml"
printf '%s# edited during the run\n' "$(cat "$t/zone.yaml")" >"$t/third.yaml"
# The endpoint in an escaped form and the literal URL once, in a comment: a text replacement changes
# the comment, not the target.
relay_with "\"http:\\x2F\\x2Fstatus-list.$NSM.svc.cluster.local:8080/status/1\"" "# probes $ZONE_URL
" >"$t/comment.yaml"
# Two receivers share the targets through an anchor and an alias.
printf 'receivers:\n  http_check/revocation:\n    targets: &t\n      - endpoint: %s\n        method: GET\n  http_check/other:\n    targets: *t\nexporters:\n  otlp: {}\n' "$ZONE_URL" >"$t/anchor.yaml"

FAILS=0
CASES=0
fail() { echo "  FAIL: $*"; FAILS=$((FAILS + 1)); }
relay_now() { jq -j '.data.relay' "$STUB_DIR/configmap.json"; }
set_relay() { jq --rawfile r "$1" '.data.relay = $r' "$STUB_DIR/configmap.json" >"$STUB_DIR/c.new" && mv "$STUB_DIR/c.new" "$STUB_DIR/configmap.json"; }
# run_case <name> <initial relay file> [zone url]: runs the sequence of verify.sh with restore.sh.
# Environment of the case: PRE (commands run on the fresh stub state, before the run), DURING (commands run after the switch), COMPLETE (yes: the run reaches its
# end), CHECKS_FAILED, EXTRA_RESTORE (restore commands added during the run).
run_case() {
  CASES=$((CASES + 1))
  echo "case: $1"
  export STUB_DIR=$t/$1
  rm -rf "$STUB_DIR"; mkdir -p "$STUB_DIR/evidence" "$STUB_DIR/work"
  jq -n --rawfile r "$2" '{apiVersion: "v1", kind: "ConfigMap", metadata: {name: "otel-gateway"}, data: {relay: $r}}' >"$STUB_DIR/configmap.json"
  eval "${PRE:-:}"
  (
    ZCTX=${CTX:-kind-test} DCTX=${CTX:-kind-test} NSD=ztd-data NSB=ztd-obs NS_SCRATCH=ztd-obs-scratch
    GW_PODS=app.kubernetes.io/instance=otel-gateway,component=standalone-collector
    PROBE_LIST=status-list-probe ZONE_URL=${3:-$ZONE_URL}
    EVIDENCE=$STUB_DIR/evidence LOG=$STUB_DIR/evidence/run.log work=$STUB_DIR/work FAILED=${CHECKS_FAILED:-0}
    exec 3>&1
    say() {
      printf '%s\n' "$*" | tee -a "$LOG" >&3
      if [ -e "$STUB_DIR/term-at-not-determined" ] && [[ $1 == "NOT DETERMINED"* ]]; then
        rm -f "$STUB_DIR/term-at-not-determined"; kill -TERM "$BASHPID"
      fi
    }
    refuse() { echo "verify-observability: refusing: $*" >&2; exit 125; }
    kz() { kubectl --context "$ZCTX" "$@"; }
    kd() { kubectl --context "$DCTX" "$@"; }
    trap 'exit 130' INT
    trap 'exit 143' TERM
    # shellcheck source-path=SCRIPTDIR source=restore.sh
    . "$here/restore.sh"
    RESTORE_RETRY_DELAY=0
    refuse_old_proof_objects
    probe_url_plan
    trap cleanup EXIT
    switch_probe_url || exit 125
    if [ -n "${EXTRA_RESTORE:-}" ]; then eval "RESTORE+=($EXTRA_RESTORE)"; fi
    echo '{"checks": []}' >"$EVIDENCE/record.json"; echo "# record" >"$EVIDENCE/evidence.md"
    eval "${DURING:-:}"
    [ "${COMPLETE:-yes}" = yes ] && RUN_COMPLETE=yes
    exit 0
  ) >"$STUB_DIR/out" 2>&1
  RC=$?
  # Never, in any case, a delete of the zone's status list.
  if grep -E '(^| )delete( |$)' "$STUB_DIR/calls.log" | grep -Eq '(deploy(ment)?(\.apps)?|svc|service)[/ ]status-list( |$)'; then
    fail "a delete names the zone's status list"
  fi
}
expect_rc() { [ "$RC" = "$1" ] || fail "exit $RC, expected $1 ($(tail -3 "$STUB_DIR/out" | tr '\n' ' '))"; }
expect_relay() { relay_now | cmp -s - "$1" || fail "configmap relay is not $(basename "$1")"; }
probe_objects_deleted() { grep -q "delete deployment.apps/status-list-probe service/status-list-probe" "$STUB_DIR/calls.log"; }
patches() { grep -c '^.* patch configmap otel-gateway' "$STUB_DIR/calls.log"; }
last_line_is_run_dir() { [ "$(tail -1 "$STUB_DIR/out")" = "$STUB_DIR/evidence" ] || fail "the last line is not the run directory"; }

run_case switched-and-restored "$t/zone.yaml"
expect_rc 0; expect_relay "$t/zone.yaml"; last_line_is_run_dir
probe_objects_deleted || fail "the proof's objects were not deleted"
[ "$(patches)" = 2 ] || fail "$(patches) patches, expected 2"
grep -q '"op":"test"' "$STUB_DIR/work/relay-patch.json" 2>/dev/null && fail "the work directory was left"
n_restored=$(grep -n 'revocation probe: .* again' "$STUB_DIR/out" | cut -d: -f1); n_failed=$(grep -n '^failed: ' "$STUB_DIR/out" | cut -d: -f1)
[ -n "$n_restored" ] && [ -n "$n_failed" ] && [ "$n_failed" -gt "$n_restored" ] || fail "the final count is not published after the restore"
[ "$(jq .failed "$STUB_DIR/evidence/record.json")" = 0 ] || fail "record.json has no final count"
grep -q '^## Revocation probe after the run' "$STUB_DIR/evidence/evidence.md" || fail "evidence.md lacks the restore outcome"
cmp -s "$STUB_DIR/evidence/otel-gateway-relay.before.yaml" "$t/zone.yaml" || fail "the configuration as found is not kept"

DURING='set_relay "$t/third.yaml"' run_case third-value-kept "$t/zone.yaml"
expect_rc 125; expect_relay "$t/third.yaml"
cmp -s "$STUB_DIR/evidence/otel-gateway-relay.found-at-restore.yaml" "$t/third.yaml" || fail "the third configuration is not kept in the run directory"
probe_objects_deleted && fail "the proof's objects were deleted while the URL is not confirmed back"
grep -q 'Objects of the proof kept in' "$STUB_DIR/out" || fail "the kept objects are not reported"
grep -q '^## Objects of the proof kept' "$STUB_DIR/evidence/evidence.md" || fail "evidence.md lacks the kept objects"
grep -q 'third configuration' "$STUB_DIR/evidence/evidence.md" || fail "evidence.md lacks the third configuration"

DURING='set_relay "$t/zone.yaml"' run_case already-original "$t/zone.yaml"
expect_rc 0; expect_relay "$t/zone.yaml"
[ "$(patches)" = 1 ] || fail "$(patches) patches, expected 1 (the switch only)"
[ "$(grep -c 'rollout status deploy/otel-gateway' "$STUB_DIR/calls.log")" = 2 ] || fail "the gateway was not restarted after the run"
probe_objects_deleted || fail "the proof's objects were not deleted"

DURING='touch "$STUB_DIR/restart-fails"' run_case restart-fails "$t/zone.yaml"
expect_rc 125; expect_relay "$t/zone.yaml"; last_line_is_run_dir
probe_objects_deleted && fail "the proof's objects were deleted while the restart is not confirmed"
grep -q 'NOT RESTARTED' "$STUB_DIR/out" || fail "NOT RESTARTED not reported"
grep -q 'delete deployment.apps/status-list-probe' "$STUB_DIR/out" || fail "no command to remove the kept objects"

DURING='cp "$t/third.yaml" "$STUB_DIR/edit-before-patch"' run_case edited-during-restore "$t/zone.yaml"
expect_rc 125; expect_relay "$t/third.yaml"
probe_objects_deleted && fail "the proof's objects were deleted"

# The edit lands between the plan and the switch: the switch's test fails, the proof wrote nothing,
# so there is nothing to put back and nothing to keep.
PRE='cp "$t/third.yaml" "$STUB_DIR/edit-before-patch"' run_case edited-before-switch "$t/zone.yaml"
expect_rc 125; expect_relay "$t/third.yaml"
[ "$(patches)" = 1 ] || fail "$(patches) patches, expected 1 (the refused switch)"
grep -q 'edited after the proof read it' "$STUB_DIR/out" || fail "the concurrent edit is not reported"
grep -q 'NOT RESTORED' "$STUB_DIR/out" && fail "a refused switch is reported as a failed restore"
probe_objects_deleted || fail "the proof's objects were kept although it changed nothing"

COMPLETE=no DURING='exit 130' run_case interrupted "$t/zone.yaml"
expect_rc 130; expect_relay "$t/zone.yaml"
grep -q '^failed: ' "$STUB_DIR/out" && fail "an interrupted run published a final count"

CHECKS_FAILED=2 EXTRA_RESTORE='"false" "{ kz get nothing >/dev/null && false; } && kd get nothing" "true"' run_case restore-kept-and-counted "$t/zone.yaml"
expect_rc 4; expect_relay "$t/zone.yaml"; last_line_is_run_dir
grep -q '^NOT RESTORED (run it by hand): false$' "$STUB_DIR/out" || fail "the failed restore is not named"
grep -qF 'NOT RESTORED (run it by hand): { kubectl --context kind-test get nothing >/dev/null && false; } && kubectl --context kind-test get nothing' "$STUB_DIR/out" \
  || fail "a restore is not printed as typed: $(grep 'run it by hand: {' "$STUB_DIR/out")"
[ "$(grep -c 'restore failed, kept to be tried again: false' "$STUB_DIR/out")" = 2 ] || fail "the failed restore was not tried twice"
[ "$(jq -c '[.failed, .failedChecks, (.restoresNotDone | length)]' "$STUB_DIR/evidence/record.json")" = '[4,2,2]' ] || fail "record.json: $(jq -c . "$STUB_DIR/evidence/record.json")"
grep -q '^failed: 4 (2 checks, 2 restores not done)$' "$STUB_DIR/out" || fail "the final count does not include the restores"

# A context with '/' and '&' (an EKS ARN, say): the commands printed to be run by hand keep it whole,
# quoted, in the output and in evidence.md; restores, kept objects and the probe URL's commands alike.
ctx='arn:aws:eks:eu-central-1:1:cluster/a&b'; qctx=$(printf %q "$ctx")
CTX=$ctx EXTRA_RESTORE='"{ kz get nothing >/dev/null && false; } && kd get nothing"' DURING='touch "$STUB_DIR/restart-fails"' \
  run_case context-with-slash-and-ampersand "$t/zone.yaml"
expect_rc 125
want="{ kubectl --context $qctx get nothing >/dev/null && false; } && kubectl --context $qctx get nothing"
grep -qF "NOT RESTORED (run it by hand): $want" "$STUB_DIR/out" || fail "restore not printed as typed: $(grep 'run it by hand' "$STUB_DIR/out")"
grep -qF -- "- \`$want\`" "$STUB_DIR/evidence/evidence.md" || fail "evidence.md lists the restore otherwise: $(grep -A2 'Restores not done' "$STUB_DIR/evidence/evidence.md")"
grep -qF "kubectl --context $qctx -n ztd-mgmt delete pod -l" "$STUB_DIR/out" || fail "the restart command lacks the quoted context"
grep -qF "kubectl --context $qctx -n ztd-mgmt delete deployment.apps/status-list-probe" "$STUB_DIR/out" || fail "the removal of the kept objects lacks the quoted context"
# The printed command runs as printed: through a shell, with the stub, it names the whole context.
printf '%s\n' "$want" | sed 's/ && false//' >"$t/typed.sh"; : >"$STUB_DIR/calls.log"
bash "$t/typed.sh"; grep -qxF -- "--context $ctx get nothing" "$STUB_DIR/calls.log" || fail "the printed command does not run with the context: $(cat "$STUB_DIR/calls.log")"

# Another writer made the same switch first (the same bytes): the proof's patch is refused, and it
# cannot tell who switched. The configuration stays in force, so do the proof's objects; exit 125.
PRE='cp "$t/probe.yaml" "$STUB_DIR/edit-before-patch"' run_case switched-by-another-writer "$t/zone.yaml"
expect_rc 125; expect_relay "$t/probe.yaml"
[ "$(patches)" = 1 ] || fail "$(patches) patches, expected 1 (the refused switch; nothing undone)"
probe_objects_deleted && fail "the proof's objects were deleted while another switch probes them"
grep -q 'NOT DETERMINED' "$STUB_DIR/out" || fail "NOT DETERMINED not reported"
grep -q 'found-at-switch.yaml.*--rawfile to' "$STUB_DIR/out" || fail "no command to restore the service"
cmp -s "$STUB_DIR/evidence/otel-gateway-relay.found-at-switch.yaml" "$t/probe.yaml" || fail "the configuration in force is not kept"

# Another writer's third configuration that also points at the proof's URL: the same.
printf '%s# another writer\n' "$(cat "$t/probe.yaml")" >"$t/probe-other.yaml"
PRE='cp "$t/probe-other.yaml" "$STUB_DIR/edit-before-patch"' run_case third-value-on-the-probe "$t/zone.yaml"
expect_rc 125; expect_relay "$t/probe-other.yaml"
probe_objects_deleted && fail "the proof's objects were deleted while a third configuration probes them"
grep -q 'NOT DETERMINED' "$STUB_DIR/out" || fail "NOT DETERMINED not reported"

# A TERM arrives after the switch's patch, before the run learns its outcome: the switch is in doubt,
# so the cleanup reverts nothing, keeps the proof's objects and exits 125, printing how to put the
# zone's URL back over what is in force.
PRE='touch "$STUB_DIR/term-after-patch"' run_case term-before-the-outcome "$t/zone.yaml"
expect_rc 125; expect_relay "$t/probe.yaml"
[ "$(patches)" = 1 ] || fail "$(patches) patches, expected 1 (nothing reverted)"
probe_objects_deleted && fail "the proof's objects were deleted while the switch is in doubt"
grep -q 'NOT DETERMINED: the run was interrupted' "$STUB_DIR/out" || fail "NOT DETERMINED not reported: $(cat "$STUB_DIR/out")"
cmp -s "$STUB_DIR/evidence/otel-gateway-relay.found-at-cleanup.fixed.yaml" "$t/zone.yaml" || fail "the recovery file is not the zone's configuration"

# A TERM lands inside not_determined (at its first message, the stub's say sends it): the cleanup
# keeps the proof's objects and exits 125, never 143 with the objects deleted.
PRE='cp "$t/probe.yaml" "$STUB_DIR/edit-before-patch"; touch "$STUB_DIR/term-at-not-determined"' \
  run_case term-inside-not-determined "$t/zone.yaml"
expect_rc 125; expect_relay "$t/probe.yaml"
[ ! -e "$STUB_DIR/term-at-not-determined" ] || fail "the TERM was not sent"
probe_objects_deleted && fail "the proof's objects were deleted after a TERM inside not_determined"
# No command can be hooked between two assignments, so the order itself is checked: in every
# function of restore.sh, the switch is marked as not the proof's (URL_SWITCHED=no) only after the
# objects are marked kept (PROBE_URL_LEFT=yes) where both are set, and in not_determined as its last
# command.
CASES=$((CASES + 1)); echo "case: keep flag set before the switch is cleared"
awk '/^[a-z_]+\(\) \{/ {fn = $1; left = 0; cleared = 0; last = ""}
     /PROBE_URL_LEFT=yes/ {left = NR; if (cleared && cleared < NR && fn != "restore_probe_url()") bad = bad " " fn}
     /URL_SWITCHED=no/ {cleared = NR}
     fn == "not_determined()" && /^}/ {if (last !~ /^  URL_SWITCHED=no$/ || !left) bad = bad " not_determined"}
     fn == "restore_probe_url()" && /URL_SWITCHED=no/ && /;;$/ {ok_restore = 1}
     !/^}/ && NF {last = $0}
     END {if (!ok_restore) bad = bad " restore_probe_url"; if (bad) {print bad; exit 1}}' "$here/restore.sh" \
  || fail "a switch is cleared before its objects are marked kept"

# The patch is refused and the configuration in force cannot be parsed: it may point at the probe.
printf 'receivers: [unclosed\n' >"$t/unparsable.yaml"
PRE='cp "$t/unparsable.yaml" "$STUB_DIR/edit-before-patch"' run_case unparsable-after-refusal "$t/zone.yaml"
expect_rc 125; expect_relay "$t/unparsable.yaml"
probe_objects_deleted && fail "the proof's objects were deleted while the configuration may probe them"
grep -q 'could not be parsed' "$STUB_DIR/out" || fail "the parse failure is not reported"
grep -q 'cannot be changed back exactly' "$STUB_DIR/out" || fail "no hand-edit instructions"
[ ! -e "$STUB_DIR/evidence/otel-gateway-relay.found-at-switch.fixed.yaml" ] || fail "a recovery file was written for an unparsable configuration"

# Another writer switched to the probe and changed something else too: the printed recovery puts the
# zone's URL back and keeps the other change.
sed 's/  otlp: {}/  otlp: {timeout: 5s}/' "$t/probe.yaml" >"$t/probe-plus.yaml"
sed 's/  otlp: {}/  otlp: {timeout: 5s}/' "$t/zone.yaml" >"$t/zone-plus.yaml"
PRE='cp "$t/probe-plus.yaml" "$STUB_DIR/edit-before-patch"' run_case recovery-keeps-another-change "$t/zone.yaml"
expect_rc 125; expect_relay "$t/probe-plus.yaml"
grep '^  jq -n --rawfile from' "$STUB_DIR/out" | head -1 | sed 's/^  //' >"$STUB_DIR/recover.sh"
[ -s "$STUB_DIR/recover.sh" ] || fail "no recovery command printed"
bash "$STUB_DIR/recover.sh" >/dev/null 2>&1 || fail "the printed recovery command failed"
expect_relay "$t/zone-plus.yaml"

# The patch is refused and the ConfigMap can no longer be read: the run says to fetch and save it
# first, and names no file it did not write.
PRE='cp "$t/third.yaml" "$STUB_DIR/edit-before-patch"; touch "$STUB_DIR/get-fails-after-patch"' run_case unreadable-after-refusal "$t/zone.yaml"
expect_rc 125
grep -q 'First fetch and save the configuration in force' "$STUB_DIR/out" || fail "no instruction to fetch the configuration first"
grep -q 'found-at-switch' "$STUB_DIR/out" && fail "a file that was not written is named"
compgen -G "$STUB_DIR/evidence/*found-at-switch*" >/dev/null && fail "a found-at-switch file was written"
probe_objects_deleted && fail "the proof's objects were deleted while the configuration may probe them"

# Two receivers share the targets through an anchor: replacing the URL changes both, so the plan
# refuses (resetting the one target in the shared map would have hidden the other change).
run_case shared-through-an-anchor "$t/anchor.yaml"
expect_rc 125; expect_relay "$t/anchor.yaml"
[ "$(patches)" = 0 ] || fail "patched"
grep -q 'would change more than the probe' "$STUB_DIR/out" || fail "refused for another reason: $(tail -1 "$STUB_DIR/out")"

# The egress policy is cut only after a snapshot read, written and verified (kind, namespace, name).
snapshot_case() { # snapshot_case <name> <expected status> <setup>
  CASES=$((CASES + 1)); echo "case: snapshot $1"
  export STUB_DIR=$t/snapshot-$1; rm -rf "$STUB_DIR"; mkdir -p "$STUB_DIR/evidence"
  eval "$3"
  ( ZCTX=kind-test LOG=$STUB_DIR/log NSM=ztd-mgmt
    kz() { kubectl --context "$ZCTX" "$@"; }
    # shellcheck source-path=SCRIPTDIR source=restore.sh
    . "$here/restore.sh"
    snapshot_object NetworkPolicy ztd-mgmt allow-telemetry-export-egress "$STUB_DIR/evidence/egress.json" ) >/dev/null 2>&1
  RC=$?
  expect_rc "$2"
  if [ "$2" = 0 ]; then
    jq -e '.metadata.name == "allow-telemetry-export-egress" and (.metadata | has("resourceVersion") | not) and (has("status") | not)' "$STUB_DIR/evidence/egress.json" >/dev/null || fail "the snapshot is not the policy without its server fields"
  else
    [ ! -e "$STUB_DIR/evidence/egress.json" ] || fail "a failed snapshot left a file"
  fi
}
np() { jq -n --arg k "$1" --arg ns "$2" --arg n "$3" '{apiVersion: "networking.k8s.io/v1", kind: $k, metadata: {name: $n, namespace: $ns, resourceVersion: "1", uid: "u"}, spec: {}, status: {}}' >"$STUB_DIR/networkpolicy.json"; }
snapshot_case verified 0 'np NetworkPolicy ztd-mgmt allow-telemetry-export-egress'
snapshot_case read-fails 1 ':'
snapshot_case other-namespace 1 'np NetworkPolicy other allow-telemetry-export-egress'
snapshot_case other-name 1 'np NetworkPolicy ztd-mgmt something-else'
snapshot_case other-kind 1 'np ConfigMap ztd-mgmt allow-telemetry-export-egress'
snapshot_case not-written 1 'np NetworkPolicy ztd-mgmt allow-telemetry-export-egress; chmod a-w "$STUB_DIR/evidence"'
chmod u+w "$t/snapshot-not-written/evidence"

# The removal of an injected policy is registered before the policy is applied.
CASES=$((CASES + 1)); echo "case: injected policies registered before the apply"
awk '/VERIFY_INJECT_FAULT:-}" = (spire-lane-is-narrow|other-egress-refused) \]; then$/ {inblock = 1; reg = 0; next}
     inblock && /RESTORE\+=/ {reg = 1}
     inblock && /kz apply -f -/ {if (!reg) bad = 1; n++; inblock = 0}
     END {exit !(n == 2 && !bad)}' "$here/verify.sh" || fail "an injected policy is applied before its removal is registered"

run_case comment-holds-the-url "$t/comment.yaml"
expect_rc 125; expect_relay "$t/comment.yaml"
[ "$(patches)" = 0 ] || fail "patched"
grep -q 'does not make the probe' "$STUB_DIR/out" || fail "refused for another reason: $(tail -1 "$STUB_DIR/out")"
grep -q ' delete ' "$STUB_DIR/calls.log" && fail "a refused start deleted something"

PRE='touch "$STUB_DIR/old-status-list"' run_case old-proof "$t/zone.yaml"
expect_rc 125; expect_relay "$t/zone.yaml"
grep -q 'earlier version of the proof' "$STUB_DIR/out" || fail "refused for another reason: $(tail -1 "$STUB_DIR/out")"
grep -Eq ' (delete|patch) ' "$STUB_DIR/calls.log" && fail "a refused start changed something"

PRE='touch "$STUB_DIR/old-policy"' run_case old-pair "$t/zone.yaml"
expect_rc 125
grep -Eq ' (delete|patch) ' "$STUB_DIR/calls.log" && fail "a refused start changed something"

run_case kind-names-the-probe "$t/probe.yaml" "$PROBE_URL"
expect_rc 0; expect_relay "$t/probe.yaml"
[ "$(patches)" = 0 ] || fail "patched on kind"

run_case left-by-an-earlier-run "$t/probe.yaml"
expect_rc 125; expect_relay "$t/probe.yaml"
grep -q 'already probes the proof' "$STUB_DIR/out" || fail "refused for another reason"

# verify.sh itself, up to its refusals (the stub answers every other call): each refuses with 125
# before it applies, patches or deletes anything.
verify_refuses() { # verify_refuses <name> <expected message> : runs verify.sh on the prepared STUB_DIR
  CASES=$((CASES + 1))
  echo "case: verify.sh $1"
  ZTD_EVIDENCE_DIR=$STUB_DIR/evidence KUBE_CONTEXT=kind-test "$here/verify.sh" >"$STUB_DIR/out" 2>&1
  RC=$?
  expect_rc 125
  grep -q -- "$2" "$STUB_DIR/out" || fail "refused for another reason: $(tail -1 "$STUB_DIR/out")"
  grep -Eq ' (apply|create|patch|delete|scale) ' "$STUB_DIR/calls.log" && fail "a refused start changed something: $(grep -E ' (apply|create|patch|delete|scale) ' "$STUB_DIR/calls.log" | head -1)"
}
prepare() { # prepare <name>: a fresh stub state with the zone's configuration
  export STUB_DIR=$t/verify-$1
  rm -rf "$STUB_DIR"; mkdir -p "$STUB_DIR/evidence"; : >"$STUB_DIR/calls.log"
  jq -n --rawfile r "$t/zone.yaml" '{data: {relay: $r}}' >"$STUB_DIR/configmap.json"
}
prepare earlier-run; echo 'an earlier run' >"$STUB_DIR/evidence/run.log"
verify_refuses "with an earlier run's records" 'holds the records of an earlier run (run.log)'
prepare old-status-list; touch "$STUB_DIR/old-status-list"
verify_refuses "with the earlier proof's status-list" 'earlier version of the proof'
prepare old-pair; touch "$STUB_DIR/old-policy"
verify_refuses "with the earlier proof's pair" 'earlier version of the proof'
# A refused start writes no run.log, so the same run directory is accepted again: the retry is refused
# for the same reason, not as a directory holding an earlier run.
[ ! -e "$STUB_DIR/evidence/run.log" ] || fail "a refused start left run.log"
: >"$STUB_DIR/calls.log"
verify_refuses "again in the same run directory" 'earlier version of the proof'
# Another run takes the run directory between the checks and the reservation of run.log: this run
# refuses and leaves the other's run.log as it is.
prepare reserved-meanwhile; echo "$STUB_DIR/evidence/run.log" >"$STUB_DIR/run-log-at-read"
verify_refuses "with run.log taken meanwhile" 'another run uses'
[ "$(cat "$STUB_DIR/evidence/run.log")" = "another run" ] || fail "the other run's run.log was overwritten"

echo "$CASES cases, $FAILS failures"
[ "$FAILS" = 0 ]
