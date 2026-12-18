# shellcheck shell=bash disable=SC2154,SC2015,SC2016
# Sourced by verify.sh (and by test-restore.sh, with a stub kubectl): the undoing of everything the
# proof changes, the revocation probe's URL during the proof, the refusals that come before the proof
# changes anything, and the cleanup with the run's final result. Not run on its own.
#
# Expects from the caller: fd 3 (the run's stdout), kz and kd (kubectl on the zone's and the demonstrator's context), say and
# refuse, ZCTX, DCTX, NSM, NSD, NSB, NS_SCRATCH, GW_PODS, PROBE_LIST, PROBE_URL, ZONE_URL, EVIDENCE,
# LOG, work and FAILED.

# ---- restoration of everything the proof changes
# RESTORE holds one command per change still to undo, the last change last. A command that fails stays
# in the list, to be tried again (by the next restore_all; the cleanup tries twice), and a command
# still failing at the end is named in the run's final result and counted as a failure.
RESTORE=()
RESTORE_RETRY_DELAY=5
undo_last() { # undo_last: the last change undone; it leaves the list only when its command succeeded
  local n=${#RESTORE[@]}
  [ "$n" -gt 0 ] || return 0
  if eval "${RESTORE[n-1]}" >>"$LOG" 2>&1; then RESTORE=("${RESTORE[@]:0:n-1}"); return 0; fi
  say "restore failed, kept to be tried again: ${RESTORE[n-1]}"
  return 1
}
restore_all() { # every change still in the list, the last first; the ones that fail stay in the list
  local i left=()
  for (( i=${#RESTORE[@]}-1; i>=0; i-- )); do
    if ! eval "${RESTORE[i]}" >>"$LOG" 2>&1; then
      say "restore failed, kept to be tried again: ${RESTORE[i]}"
      left=("${RESTORE[i]}" "${left[@]}")
    fi
  done
  RESTORE=("${left[@]}")
}
# q <word>: the word quoted for a shell, for the commands printed to be run by hand
q() { printf '%q' "$1"; }
# as_typed <command>: a restore command as an operator types it (kubectl with its context, quoted).
# Plain string substitution: a context may hold any character (an EKS ARN holds '/').
as_typed() {
  local s=" $1" p zr dr
  zr="kubectl --context $(q "$ZCTX") "; dr="kubectl --context $(q "$DCTX") "
  for p in ' ' ';' '&' '|' '{' '('; do
    s=${s//"${p}kz "/"${p}${zr}"}
    s=${s//"${p}kd "/"${p}${dr}"}
  done
  printf '%s\n' "${s# }"
}

# ---- the revocation probe's URL during the proof
# The zone gateway reads the URL from its configuration (key relay of the ConfigMap otel-gateway, as
# the installer rendered it from telemetryExport.revocationStatusListUrl) when it starts. relay.orig
# is that configuration as found, relay.probe the same text with the one occurrence of the URL
# replaced. Both changes are JSON patches whose first operation tests that data.relay still holds the
# text the proof expects, so an edit made by someone else meanwhile is never overwritten.
GW_CONFIG=otel-gateway
URL_SWITCHED=no
PROBE_URL_LEFT=no
PROBE_OUTCOME=""
ORIG_URL=""
gw_relay() { # gw_relay <file>: data.relay as it is now, byte for byte; fails when it cannot be read
  kz -n "$NSM" get configmap "$GW_CONFIG" -o json >"$1.json" \
    && jq -e '.data.relay | type == "string"' "$1.json" >/dev/null \
    && jq -j '.data.relay' "$1.json" >"$1"
}
gw_swap() { # gw_swap <expected file> <new file>: data.relay becomes the new text only if it holds the expected one
  jq -n --rawfile from "$1" --rawfile to "$2" \
    '[{op: "test", path: "/data/relay", value: $from}, {op: "replace", path: "/data/relay", value: $to}]' >"$work/relay-patch.json" \
    && kz -n "$NSM" patch configmap "$GW_CONFIG" --type=json --patch-file "$work/relay-patch.json"
}
relay_targets_probe() { # relay_targets_probe <file>: the configuration's revocation target is PROBE_URL
  python3 -c '
import sys, yaml
try:
    t = yaml.safe_load(open(sys.argv[1]))["receivers"]["http_check/revocation"]["targets"]
    sys.exit(0 if any(x.get("endpoint") == sys.argv[2] for x in t) else 1)
except Exception:
    sys.exit(2)
' "$1" "$PROBE_URL" 2>/dev/null
}
relay_state() { # relay_state: data.relay now, as original, probe, other or unreadable (copy in relay.now)
  if ! gw_relay "$work/relay.now" 2>>"$LOG"; then echo unreadable
  elif cmp -s "$work/relay.now" "$work/relay.orig"; then echo original
  elif cmp -s "$work/relay.now" "$work/relay.probe"; then echo probe
  else echo other; fi
}
# snapshot_object <kind> <namespace> <name> <file>: the object, without its server-set fields, in the
# file; succeeds only when it was read and written, and the file holds that kind, namespace and name.
snapshot_object() {
  local check='.kind == $k and .metadata.namespace == $ns and .metadata.name == $n' rc
  rm -f "$4"
  kz -n "$2" get "$1" "$3" -o json >"$4.read" 2>>"$LOG" \
    && jq -e --arg k "$1" --arg ns "$2" --arg n "$3" "$check" "$4.read" >/dev/null \
    && jq 'del(.metadata.resourceVersion, .metadata.uid, .metadata.creationTimestamp, .metadata.generation, .metadata.managedFields, .status)' "$4.read" >"$4" \
    && jq -e --arg k "$1" --arg ns "$2" --arg n "$3" "$check" "$4" >/dev/null
  rc=$?
  rm -f "$4.read"
  [ "$rc" = 0 ] || rm -f "$4"
  return "$rc"
}
gw_restart() { kz -n "$NSM" delete pod -l "$GW_PODS" && kz -n "$NSM" rollout status deploy/otel-gateway --timeout=180s; }
# relay_retarget <file> <from URL> <to URL> <out>: the configuration with the probe's target, and
# nothing else, changed from one URL to the other, written to out; fails (writing nothing) when the
# configuration's target is not the first URL or when that cannot be done exactly. The text is
# changed where the URL is written, once; the result is accepted only when its target, read back
# from it, is the second URL, and when it equals the configuration everywhere but at that target,
# compared path by path (a node shared through an anchor and its aliases is compared again at each
# of its other paths, where a change shows).
relay_retarget() {
  python3 - "$@" <<'PY'
import sys, yaml
src, old, new, out = sys.argv[1:5]
text = open(src).read()
TARGET = ("receivers", "http_check/revocation", "targets", 0, "endpoint")
def target(doc):
    targets = doc["receivers"]["http_check/revocation"]["targets"]
    if len(targets) != 1 or not targets[0]["endpoint"]:
        sys.exit("the configuration does not name exactly one revocation probe URL")
    return targets[0]["endpoint"]
try:
    url = target(yaml.safe_load(text))
except (KeyError, IndexError, TypeError, AttributeError, yaml.YAMLError):
    sys.exit("the configuration has no http_check/revocation target")
if url != old:
    sys.exit(f"the probe's target is {url}, not {old}")
if text.count(old) != 1:
    sys.exit(f"the URL {old} is not written exactly once in the configuration")
changed = text.replace(old, new)
try:
    doc = yaml.safe_load(changed)
    endpoint = target(doc)
except (KeyError, IndexError, TypeError, AttributeError, yaml.YAMLError):
    sys.exit("the configuration with the URL replaced has no http_check/revocation target")
# First the target, read back: replacing the one occurrence of the URL in the text must have made it
# the new URL (the occurrence may be another, a comment, with the target written in another form).
if endpoint != new:
    sys.exit(f"replacing {old} in the configuration's text does not make the probe's target {new}")
def same(a, b, path=()):
    if path == TARGET:
        return True
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(same(a[k], b[k], path + (k,)) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(same(x, y, path + (i,)) for i, (x, y) in enumerate(zip(a, b)))
    return type(a) is type(b) and a == b
if not same(yaml.safe_load(text), doc):
    sys.exit("replacing the URL would change more than the probe's target")
open(out, "w").write(changed)
PY
}
# probe_url_plan: reads the gateway's configuration and decides, before the proof changes anything.
# Sets ORIG_URL; writes relay.orig and, when the URL must change, relay.probe (relay_retarget).
probe_url_plan() {
  gw_relay "$work/relay.orig" 2>>"$LOG" && [ -s "$work/relay.orig" ] \
    || refuse "the zone gateway's configuration (configmap $NSM/$GW_CONFIG) cannot be read"
  ORIG_URL=$(python3 - "$work/relay.orig" <<'PY'
import sys, yaml
try:
    targets = yaml.safe_load(open(sys.argv[1]))["receivers"]["http_check/revocation"]["targets"]
    url = targets[0]["endpoint"]
except (KeyError, IndexError, TypeError, AttributeError, yaml.YAMLError):
    sys.exit("the configuration has no http_check/revocation target")
if len(targets) != 1 or not url:
    sys.exit("the configuration does not name exactly one revocation probe URL")
print(url)
PY
  ) || refuse "the revocation probe's URL cannot be taken from configmap $NSM/$GW_CONFIG"
  if [ "$ORIG_URL" != "$PROBE_URL" ]; then
    relay_retarget "$work/relay.orig" "$ORIG_URL" "$PROBE_URL" "$work/relay.probe" \
      || refuse "the revocation probe's URL cannot be taken from configmap $NSM/$GW_CONFIG"
  fi
  if [ "$ORIG_URL" = "$PROBE_URL" ] && [ "$ZONE_URL" != "$PROBE_URL" ]; then
    refuse "the zone gateway already probes the proof's list ($PROBE_URL) and the zone file names $ZONE_URL: an earlier run did not put the URL back. Put the zone's URL back over the configuration in force, changing only the probe's target (compare it with otel-gateway-relay.before.yaml in that run's directory; the commands are in README.md), then run the proof"
  fi
}
# refuse_old_proof_objects: an earlier version of the proof named its status list like the zone's
# (Deployment and Service status-list, with its label app.kubernetes.io/part-of=verify-observability)
# and its pair proof-gateway-to-status-list. Their leftovers are refused, never deleted: the proof
# never deletes deploy/status-list or svc/status-list. A lookup that fails refuses too.
refuse_old_proof_objects() {
  local found old="" kind
  found=$(kz -n "$NSM" get authorizationpolicy.security.istio.io proof-gateway-to-status-list --ignore-not-found -o name 2>>"$LOG") \
    || refuse "the management namespace $NSM cannot be checked for objects of an earlier proof"
  [ -z "$found" ] || old="authorizationpolicy proof-gateway-to-status-list"
  for kind in deployment.apps service; do
    found=$(kz -n "$NSM" get "$kind" status-list --ignore-not-found -o json 2>>"$LOG") \
      || refuse "the management namespace $NSM cannot be checked for objects of an earlier proof"
    [ -n "$found" ] && jq -e '.metadata.labels["app.kubernetes.io/part-of"] == "verify-observability"' <<<"$found" >/dev/null \
      && old="${old:+$old, }$kind status-list (label app.kubernetes.io/part-of=verify-observability)"
  done
  [ -z "$old" ] || refuse "objects of an earlier version of the proof are in $NSM: $old. The proof does not delete them (status-list is the name of the zone's own status list): remove them by hand, reinstall the zone's status list if it was replaced (README.md), then run the proof"
}
patch_cmd() { # patch_cmd <in force> <new>: the command that puts new in force only over what is in force
  printf '%s' "jq -n --rawfile from $1 --rawfile to $2 '[{op: \"test\", path: \"/data/relay\", value: \$from}, {op: \"replace\", path: \"/data/relay\", value: \$to}]' | kubectl --context $(q "$ZCTX") -n $(q "$NSM") patch configmap $GW_CONFIG --type=json --patch-file /dev/stdin"
}
# recovery <state> <name>: prints how to put the zone's URL back by hand over the configuration in
# force (in relay.now, unless state is unreadable), changing the probe's target and nothing else:
# a change someone else made elsewhere in it stays. The patch tests that the configuration is still
# the one read. Names only files it wrote, or files the printed commands write.
recovery() {
  local cur="$EVIDENCE/otel-gateway-relay.$2.yaml" fixed="$EVIDENCE/otel-gateway-relay.$2.fixed.yaml" rc k
  k="kubectl --context $(q "$ZCTX") -n $(q "$NSM")"
  if [ "$1" = unreadable ] || ! cp "$work/relay.now" "$cur" 2>>"$LOG"; then
    say "  configmap $NSM/$GW_CONFIG could not be read (or saved). First fetch and save the configuration in force, and in a copy of it change only the probe's target ($PROBE_URL) back to $ORIG_URL:"
    say "  $k get configmap $GW_CONFIG -o json | jq -j .data.relay >current.yaml && cp current.yaml fixed.yaml"
    say "  then, with fixed.yaml edited (the patch refuses if the configuration changed since it was saved):"
    say "  $(patch_cmd current.yaml fixed.yaml)"
  else
    relay_targets_probe "$cur"; rc=$?
    if [ "$rc" = 1 ]; then
      say "  the configuration in force, kept as $(q "$cur"), does not point the probe at $PROBE_URL: nothing of the proof's to change in it."
    elif relay_retarget "$cur" "$PROBE_URL" "$ORIG_URL" "$fixed" 2>>"$LOG"; then
      say "  the configuration in force is kept as $(q "$cur"); $(q "$fixed") is the same with only the probe's target back to $ORIG_URL. Put it in force (the patch refuses if the configuration changed since it was read):"
      say "  $(patch_cmd "$(q "$cur")" "$(q "$fixed")")"
    else
      say "  the configuration in force is kept as $(q "$cur"), but its probe's target cannot be changed back exactly (see $LOG). In a copy of it change only that target to $ORIG_URL:"
      say "  cp $(q "$cur") fixed.yaml"
      say "  then, with fixed.yaml edited (the patch refuses if the configuration changed since it was read):"
      say "  $(patch_cmd "$(q "$cur")" fixed.yaml)"
    fi
  fi
  say "  then restart the gateway: $k delete pod -l $GW_PODS"
}
# not_determined <state> <name> <why>: the proof cannot tell whether the switch in force is its own.
# It leaves the configuration in force and keeps its status list and pair, which the gateway may be
# probing; the run exits 125. Order matters: a TERM may land between any two commands (the cleanup
# only ignores it once it has started), so the objects are marked kept first, and the switch is
# marked as not the proof's (which alone would let the cleanup delete them) only at the very end.
not_determined() {
  PROBE_URL_LEFT=yes
  PROBE_OUTCOME="NOT DETERMINED: $3; configmap $NSM/$GW_CONFIG left in force$( [ "$1" = unreadable ] && echo " (it could not be read)"), with the proof's status list and pair; how to put \`$ORIG_URL\` back is in run.log"
  say "NOT DETERMINED: $3. The proof leaves configmap $NSM/$GW_CONFIG in force, and its status list with it. To restore the service once any other writer is done:"
  recovery "$1" "$2"
  say "  and remove the proof's objects (below)."
  URL_SWITCHED=no
}
switch_probe_url() { # the gateway probes the proof's list from here on; no-op when it already does
  [ "$ORIG_URL" != "$PROBE_URL" ] || return 0
  cp "$work/relay.orig" "$EVIDENCE/otel-gateway-relay.before.yaml" \
    && cp "$work/relay.probe" "$EVIDENCE/otel-gateway-relay.probe.yaml" || return 1
  local patched=yes state rc
  # From here until the patch's outcome is known the switch is in doubt: an interruption leaves
  # URL_SWITCHED=unknown, and the cleanup then reverts nothing and keeps the proof's objects.
  URL_SWITCHED=unknown
  if gw_swap "$work/relay.orig" "$work/relay.probe" >>"$LOG" 2>&1; then URL_SWITCHED=yes; else patched=no; fi
  state=$(relay_state)
  if [ "$patched" = no ]; then
    # A refused patch with the proof's URL in force (the same bytes, another configuration that names
    # it), or with a configuration that cannot be read or parsed, was someone else's switch or cannot
    # be told apart from it. Only a configuration as found, or one known not to name the URL, is not.
    rc=1
    case $state in
      original) rc=1;;
      other) relay_targets_probe "$work/relay.now"; rc=$?;;
      *) rc=0;;
    esac
    if [ "$rc" != 1 ]; then
      not_determined "$state" found-at-switch "the proof's patch of configmap $NSM/$GW_CONFIG was refused, and the configuration in force $( case $state in probe) echo "already points the probe at $PROBE_URL";; unreadable) echo "could not be read";; *) [ "$rc" = 0 ] && echo "points the probe at $PROBE_URL" || echo "could not be parsed";; esac): another writer (another run of the proof?) made that switch, or it cannot be told who did"
      return 1
    fi
    URL_SWITCHED=no
    say "the revocation probe's URL was not changed: $( [ "$state" = other ] && echo "configmap $NSM/$GW_CONFIG was edited after the proof read it, and the proof left it as it is" || echo "the patch was refused (see $LOG)")"
    return 1
  fi
  case $state in
    probe) ;;
    original)
      URL_SWITCHED=no
      say "the revocation probe's URL was not changed: the patch was applied, but configmap $NSM/$GW_CONFIG read back as the configuration as found (put back by someone else)"
      return 1;;
    *)
      # Patched, then someone else's edit, or a configuration that cannot be read: the restore
      # reports it and never overwrites it.
      say "configmap $NSM/$GW_CONFIG does not hold the proof's configuration after the switch (edited meanwhile, or unreadable)"
      return 1;;
  esac
  gw_restart >>"$LOG" 2>&1 || return 1
  say "revocation probe: $ORIG_URL -> $PROBE_URL for the run (configmap $NSM/$GW_CONFIG, gateway restarted); the configuration as found: $EVIDENCE/otel-gateway-relay.before.yaml"
}
restore_probe_url() { # the configuration as found, only over the proof's own; then new gateway pods
  case $URL_SWITCHED in
    yes) ;;
    unknown)
      # Interrupted while the switch's patch was in flight: whether it was applied, and so whose the
      # configuration in force is, cannot be told.
      local s; s=$(relay_state)
      not_determined "$s" found-at-cleanup "the run was interrupted before the outcome of its patch of configmap $NSM/$GW_CONFIG was known"
      return 0;;
    *) return 0;;
  esac
  local state how restart
  state=$(relay_state)
  if [ "$state" = probe ]; then
    gw_swap "$work/relay.probe" "$work/relay.orig" >>"$LOG" 2>&1
    state=$(relay_state)
    how="put back with a JSON patch that first tested it still held the proof's configuration, then compared with cmp"
  else
    how="already the configuration as found when the cleanup read it (compared with cmp), left as it is"
  fi
  restart="kubectl --context $(q "$ZCTX") -n $(q "$NSM") delete pod -l $GW_PODS"
  case $state in
    original)
      # URL_SWITCHED=no only once the outcome is known (and PROBE_URL_LEFT set where the restart
      # failed), as in not_determined.
      if gw_restart >>"$LOG" 2>&1; then
        PROBE_OUTCOME="restored: \`$ORIG_URL\` again, configmap $NSM/$GW_CONFIG byte for byte as found ($how), gateway restarted"
        say "revocation probe: $ORIG_URL again (configmap $NSM/$GW_CONFIG byte for byte as found: $how; gateway restarted)"
      else
        PROBE_URL_LEFT=yes
        PROBE_OUTCOME="NOT RESTARTED: configmap $NSM/$GW_CONFIG byte for byte as found (\`$ORIG_URL\`; $how), but the gateway's pods were not seen restarted and may still probe \`$PROBE_URL\`; delete them by hand"
        say "NOT RESTARTED: configmap $NSM/$GW_CONFIG is byte for byte as found ($ORIG_URL), but the gateway's pods were not seen restarted and may still probe $PROBE_URL. Restart them by hand:"
        say "  $restart"
      fi
      URL_SWITCHED=no;;
    other)
      PROBE_URL_LEFT=yes
      PROBE_OUTCOME="NOT RESTORED: configmap $NSM/$GW_CONFIG holds a third configuration, neither the one found (\`$ORIG_URL\`) nor the proof's (\`$PROBE_URL\`): someone edited it during the run. Left untouched; kept as otel-gateway-relay.found-at-restore.yaml, and how to put \`$ORIG_URL\` back over it is in run.log"
      say "NOT RESTORED: configmap $NSM/$GW_CONFIG holds a third configuration (edited during the run), neither the one found nor the proof's; the proof left it untouched. To put $ORIG_URL back over it by hand:"
      recovery other found-at-restore;;
    *)
      PROBE_URL_LEFT=yes
      PROBE_OUTCOME="NOT RESTORED: configmap $NSM/$GW_CONFIG $( [ "$state" = probe ] && echo "still holds the proof's configuration (\`$PROBE_URL\`)" || echo "could not be read") instead of \`$ORIG_URL\`; how to put it back by hand is in run.log"
      say "NOT RESTORED: configmap $NSM/$GW_CONFIG $( [ "$state" = probe ] && echo "still holds the proof's configuration ($PROBE_URL)" || echo "could not be read") instead of $ORIG_URL. Put it back by hand:"
      recovery "$state" found-at-restore;;
  esac
}

# ---- the cleanup and the run's final result
RUN_COMPLETE=no
# The proof's objects of the management namespace, by name (never by a label: a label selector would
# also remove an object of the zone that carries the proof's label). They are kept while the gateway
# may still probe PROBE_URL, so that the probe keeps a list to read until the URL is put back.
probe_objects() { echo "deployment.apps/$PROBE_LIST service/$PROBE_LIST authorizationpolicy.security.istio.io/proof-gateway-to-$PROBE_LIST configmap/status-list-fixture"; }
cleanup() {
  # Once the cleanup has started it runs to the end: a further INT or TERM (a second Ctrl-C) is
  # ignored, so that the restores, the probe URL's among them, are never cut short.
  trap '' INT TERM
  restore_all
  if [ "${#RESTORE[@]}" -gt 0 ]; then sleep "$RESTORE_RETRY_DELAY"; restore_all; fi
  restore_probe_url
  kz -n "$NSD" delete pod obs-client --ignore-not-found --wait=false >/dev/null 2>&1
  kz -n "$NSD" delete deploy,svc,authorizationpolicy,serviceaccount -l app.kubernetes.io/part-of=verify-observability --ignore-not-found --wait=false >/dev/null 2>&1
  kz -n "$NSM" delete pod obs-gateway-standin --ignore-not-found --wait=false >/dev/null 2>&1
  local objects kept_note="" i
  objects=$(probe_objects)
  if [ "$PROBE_URL_LEFT" = no ]; then
    # shellcheck disable=SC2086
    kz -n "$NSM" delete $objects --ignore-not-found --wait=false >/dev/null 2>&1
  else
    kept_note="kept in $NSM, because the gateway may still probe $PROBE_URL: $objects. Once the gateway's configuration is back and its pods restarted, remove them: kubectl --context $(q "$ZCTX") -n $(q "$NSM") delete $objects --ignore-not-found"
    say "Objects of the proof $kept_note"
  fi
  kd -n "$NSB" delete pod obs-demonstrator-probe log-export-reader --ignore-not-found --wait=false >/dev/null 2>&1
  kz delete namespace "$NS_SCRATCH" --ignore-not-found --wait=false >/dev/null 2>&1
  for i in "${!RESTORE[@]}"; do say "NOT RESTORED (run it by hand): $(as_typed "${RESTORE[i]}")"; done
  # The record (written before the cleanup) gets the cleanup's actual outcome, never an assumed one.
  if [ -f "$EVIDENCE/evidence.md" ]; then
    {
      if [ -n "$PROBE_OUTCOME" ]; then echo; echo "## Revocation probe after the run"; echo; echo "- $PROBE_OUTCOME"; fi
      if [ -n "$kept_note" ]; then echo; echo "## Objects of the proof kept"; echo; echo "- $kept_note"; fi
      if [ "${#RESTORE[@]}" -gt 0 ]; then
        echo; echo "## Restores not done"; echo
        for i in "${!RESTORE[@]}"; do echo "- \`$(as_typed "${RESTORE[i]}")\`"; done
      fi
    } >>"$EVIDENCE/evidence.md"
  fi
  rm -rf "$work"
  local total=$((FAILED + ${#RESTORE[@]}))
  if [ "$RUN_COMPLETE" = yes ]; then
    # The final result, published only now, after the cleanup: the failed checks and the restores not done.
    if [ -f "$EVIDENCE/record.json" ]; then
      jq --argjson failed "$total" --argjson checks "$FAILED" --arg probe "${PROBE_OUTCOME:-not changed}" --arg kept "$kept_note" \
        --args '. + {failed: $failed, failedChecks: $checks, restoresNotDone: $ARGS.positional, probeRestore: $probe, keptObjects: $kept}' \
        "${RESTORE[@]}" <"$EVIDENCE/record.json" >"$EVIDENCE/record.json.new" \
        && mv "$EVIDENCE/record.json.new" "$EVIDENCE/record.json"
    fi
    if [ -f "$EVIDENCE/evidence.md" ]; then
      { echo; echo "## Result"; echo; echo "- Failed: $total ($FAILED checks, ${#RESTORE[@]} restores not done)$( [ "$PROBE_URL_LEFT" = yes ] && echo "; the revocation probe's URL not confirmed back (exit 125)")"; } >>"$EVIDENCE/evidence.md"
    fi
    say "failed: $total ($FAILED checks, ${#RESTORE[@]} restores not done)"
    echo "$EVIDENCE" >&3
    [ "$PROBE_URL_LEFT" = no ] || exit 125
    [ "$total" -le 124 ] || total=124
    exit "$total"
  fi
  # An interrupted or refused run keeps its exit status, except when the gateway's probe URL is not
  # confirmed back.
  [ "$PROBE_URL_LEFT" = no ] || exit 125
}
