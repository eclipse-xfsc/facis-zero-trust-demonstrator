#!/usr/bin/env bash
# Cases for timeouts.sh against a simulated kubectl and helm (no cluster): the order of the upgrades in
# both directions, a run continued half way or after a failed or killed upgrade, and the refusals, after which
# nothing may have been upgraded.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
mkdir "$work/bin"; export STATE="$work/state" PATH="$work/bin:$PATH" KUBECONFIG="$work/kubeconfig"

# The live state is the three limits in $STATE; $STATE.deployed holds the limits of the last revisions that
# succeeded, where --reuse-values starts, and $STATE.<release> the status of the release's last revision. The
# log holds each upgrade as "<release> <its limits>".
cat > "$work/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
read -r w p v < "$STATE"
policy=Fail; [ "${CASE:-}" != open ] || [ "$w" -eq 3 ] || policy=Ignore
[ "${CASE:-}" != wasopen ] || policy=Ignore
case "$*" in
  *validatingwebhookconfiguration*) jq -n --argjson w "$w" --arg f "$policy" '{webhooks: [{name: "validation.gatekeeper.sh", timeoutSeconds: $w, failurePolicy: $f,
    namespaceSelector: {matchExpressions: [{key: "facis.ztd/admission-proof", operator: "In", values: ["true"]}]}}]}' ;;
  *providers.externaldata*) jq -n --argjson p "$p" '{spec: {timeout: $p}}' ;;
  *"get deploy ztd-admission-provider"*) jq -n --arg v "--request-timeout=${v}s" '{spec: {template: {spec: {containers: [{args: [$v]}]}}}}' ;;
  "config current-context") echo test ;;
  *) echo "no answer for: $*" >&2; exit 9 ;;
esac
STUB
cat > "$work/bin/helm" <<'STUB'
#!/usr/bin/env bash
read -r w p v < "$STATE"
manifest() { # release
  if [ "$1" = gatekeeper ]; then printf 'kind: ValidatingWebhookConfiguration\n  timeoutSeconds: %s\n' "$w"
  else printf 'kind: Provider\n  timeout: %s\n            - --request-timeout=%ss\n  replicas: %s\n' "$p" "$v" "${2:-2}"; fi
}
case "$*" in
  "plugin install"*) ;;
  list*) chart=${CHART:-gatekeeper-3.23.1}; jq -n --arg c "$chart" '[{name: "gatekeeper", chart: $c}]' ;;
  "get manifest "*--revision*) [ "${!#}" = 5 ] || replicas=${PENDING_REPLICAS:-2}    # the pending one may change more
    read -r w p v < "$STATE.deployed"; [ "${!#}" = 5 ] || read -r w p v < "$STATE"; manifest "$3" "${replicas:-2}"
    [ "${!#}" = 5 ] || [ -z "${PENDING_BLANK:-}" ] || printf '\n  \n' ;;
  "get manifest "*) manifest "$3" ;;
  "history "*) jq -n --arg s "$(cat "$STATE.$2")" '[{revision: 4, status: "superseded"}, {revision: 5, status: "deployed"}] + if $s == "deployed" then [] else [{revision: 6, status: $s}] end' ;;
  "upgrade "*)
    read -r dw dp dv < "$STATE.deployed"
    if [ "$2" = gatekeeper ]; then w=$dw; else p=$dp; v=$dv; fi
    for a in "$@"; do case "$a" in
      validatingWebhookTimeoutSeconds=*) w=${a#*=} ;;
      provider.timeoutSeconds=*) p=${a#*=} ;;
      requestTimeout=*) v=${a#*=}; v=${v%s} ;;
    esac; done
    [ "$2" = gatekeeper ] || [ "$v" -lt "$p" ] || { echo "requestTimeout must be shorter" >&2; exit 1; }    # as the chart does
    case "$*" in
      *--dry-run=server*) replicas=2; [ "${CASE:-}" != drift ] || replicas=1
        manifest "$2" "$replicas" | jq -Rs '{manifest: .}'; exit ;;
    esac
    ! grep -q pending "$STATE.$2" || { echo "another operation is in progress" >&2; exit 1; }
    if [ "$2" = gatekeeper ]; then echo "gatekeeper $w" >> "$STATE.log"; else echo "admission $p $v" >> "$STATE.log"; fi
    echo "$w $p $v" > "$STATE"
    if [ "${CASE:-}" = broken ] && [ "$2" = admission ]; then echo failed > "$STATE.$2"; echo "upgrade failed" >&2; exit 1; fi
    echo deployed > "$STATE.$2"
    if [ "$2" = gatekeeper ]; then echo "$w $dp $dv"; else echo "$dw $p $v"; fi > "$STATE.deployed" ;;
  *) echo "no answer for: $*" >&2; exit 9 ;;
esac
STUB
chmod +x "$work/bin/kubectl" "$work/bin/helm"
# The pinned digest is checked against the archive: this stands in for it.
printf '#!/usr/bin/env bash\necho "%s  x"\n' "$(sed -n 's/^GATEKEEPER_CHART_SHA256=//p' "$here/../tools/pins.env")" > "$work/bin/sha256sum"
chmod +x "$work/bin/sha256sum"
touch "$work/gatekeeper-$(sed -n 's/^GATEKEEPER_CHART_VERSION=//p' "$here/../tools/pins.env").tgz"

failures=0
# check <name> <live limits> <arguments> <expected status> <expected upgrades, ";" between them> [text]
# GATEKEEPER, ADMISSION: the status of the release's last revision; DEPLOYED: the limits of the last good ones.
check() {
  local out status=0 done_
  echo "$2" > "$STATE"; echo "${DEPLOYED:-$2}" > "$STATE.deployed"; : > "$STATE.log"
  echo "${GATEKEEPER:-deployed}" > "$STATE.gatekeeper"; echo "${ADMISSION:-deployed}" > "$STATE.admission"
  # shellcheck disable=SC2086 # the arguments are separate words
  out=$(BIN="$work" "$here/timeouts.sh" $3 2>&1) || status=$?
  done_=$(paste -sd ';' "$STATE.log")
  if [ "$status" -eq "$4" ] && [ "$done_" = "$5" ] && grep -qF -- "${6:-}" <<<"$out"; then echo "ok    $1"
  else echo "FAIL  $1: status $status, upgrades '$done_', output: $out"; failures=$((failures + 1)); fi
}
check "raise: webhook, provider, verifier" "3 2 1" "10 8 6" 0 "gatekeeper 10;admission 8 1;admission 8 6"
check "lower: verifier, provider, webhook" "10 8 6" "3 2 1" 0 "admission 8 1;admission 2 1;gatekeeper 3"
check "a raise that stopped half way is continued" "10 2 1" "10 8 6" 0 "admission 8 1;admission 8 6"
check "and is undone" "10 8 1" "3 2 1" 0 "admission 2 1;gatekeeper 3"
check "nothing to do" "10 8 6" "10 8 6" 0 "" "already 6 s"
check "show" "10 8 6" "show" 0 "" "10 8 6"
DRY_RUN=1 check "dry run, raise" "3 2 1" "10 8 6" 0 "" "nothing was changed"
DRY_RUN=1 check "dry run, lower" "10 8 6" "3 2 1" 0 "" "nothing was changed"
# An upgrade that failed after its objects were applied, or whose Helm was killed.
CASE=broken check "a failed upgrade stops the run" "3 2 1" "10 8 6" 1 "gatekeeper 10;admission 8 1"
ADMISSION=failed DEPLOYED="10 2 1" check "after a failed provider step: continued" "10 8 1" "10 8 6" 0 "admission 8 1;admission 8 6"
ADMISSION=failed DEPLOYED="10 2 1" check "after a failed provider step: undone" "10 8 1" "3 2 1" 0 "admission 8 1;admission 2 1;gatekeeper 3"
ADMISSION=failed DEPLOYED="10 8 1" check "a failed verifier step is completed, not skipped" "10 8 6" "10 8 6" 0 "admission 8 6" "completing it"
GATEKEEPER=failed DEPLOYED="3 2 1" check "a failed webhook step is completed" "10 2 1" "10 8 6" 0 "gatekeeper 10;admission 8 1;admission 8 6"
for target in "10 8 6" "3 2 1"; do
  ADMISSION=pending-upgrade DEPLOYED="10 2 1" check "a killed upgrade, to $target: the way out is named" "10 8 1" "$target" 1 "" "helm rollback admission 5 "
done
PENDING_REPLICAS=1 ADMISSION=pending-upgrade DEPLOYED="10 2 1" check "a killed upgrade that changed more: no rollback is named" "10 8 1" "10 8 6" 1 "" "would undo that too"
PENDING_BLANK=1 ADMISSION=pending-upgrade DEPLOYED="10 2 1" check "a killed upgrade that also moved blank lines: the way out is named" "10 8 1" "10 8 6" 1 "" "helm rollback admission 5 "
PENDING_BLANK=1 PENDING_REPLICAS=1 ADMISSION=pending-upgrade DEPLOYED="10 2 1" check "blank lines do not hide another change" "10 8 1" "10 8 6" 1 "" "would undo that too"
# Refusals.
DRY_RUN=true check "DRY_RUN is not 1" "3 2 1" "10 8 6" 1 "" "DRY_RUN is 1 or not set"
check "verifier not shorter than provider" "3 2 1" "10 6 6" 1 "" "must satisfy"
check "webhook above the API server's maximum" "3 2 1" "31 8 6" 1 "" "must satisfy"
check "not a number" "3 2 1" "10 8 6s" 1 "" "not a whole number"
check "one limit up, another down" "10 8 6" "12 8 5" 1 "" "only rises or only falls"
CASE=drift check "the release would change elsewhere" "10 2 1" "10 8 6" 1 "" "more than the time limits"
printf '#!/usr/bin/env bash\nexit 2\n' > "$work/bin/diff"; chmod +x "$work/bin/diff"
check "the comparison itself fails" "3 2 1" "10 8 6" 1 "" "nothing was changed in this step"
rm "$work/bin/diff"
CASE=open check "the webhook no longer fails closed" "3 2 1" "10 8 6" 1 "gatekeeper 10" "no longer fails closed"
CASE=wasopen check "the webhook did not fail closed before" "10 8 6" "10 8 6" 1 "" "no longer fails closed"
CHART=gatekeeper-3.22.0 check "another Gatekeeper chart" "3 2 1" "10 8 6" 1 "" "installed Gatekeeper chart"
CHART=ztd-0.1.0 check "the umbrella layout" "3 2 1" "10 8 6" 1 "" "standalone layout"
KUBECONFIG="" check "no cluster named" "3 2 1" "10 8 6" 1 "" "set KUBECONFIG"
[ "$failures" -eq 0 ]
