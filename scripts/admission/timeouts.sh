#!/usr/bin/env bash
# Change the three admission time limits of an installed zone, one Helm upgrade per limit, in the order
# that keeps each limit below the one around it at every moment:
#
#   webhook   the API server waits for Gatekeeper      (validatingWebhookTimeoutSeconds)
#   provider  Gatekeeper waits for the provider        (provider.timeoutSeconds, object Provider)
#   verifier  the provider waits for a verification    (requestTimeout, --request-timeout)
#
#   KUBECONFIG=<zone> BIN=<dir holding the Gatekeeper chart archive> \
#   [DRY_RUN=1] scripts/admission/timeouts.sh <webhook> <provider> <verifier>    whole seconds
#   KUBECONFIG=<zone> scripts/admission/timeouts.sh show
#
#   scripts/admission/timeouts.sh 10 8 6    raise: webhook, then provider, then verifier
#   scripts/admission/timeouts.sh 3 2 1     lower: verifier, then provider, then webhook
#
# Every other value of the two releases is kept (--reuse-values). Before each upgrade a server-side dry
# run of it is compared with the installed release: if anything but the time limits differs, it stops.
# Before the first upgrade and after each one the live limits are read, with the webhook's scope and
# failurePolicy: Fail. The comparison is with the installed release, not with the live objects: an edit made
# past Helm is not seen.
#
# A run that stopped half way is safe, and is continued, or undone, by running the script again; a release
# whose last upgrade failed is completed. If Helm itself was killed, the release stays pending and Helm
# refuses any upgrade. If that upgrade changed only time limits, the script prints the rollback that clears it;
# if it changed anything else, such as the trusted keys, a rollback would undo that, so it only says so.
#
# The limits are cluster-wide: they hold for every namespace labelled facis.ztd/admission-proof=true.
# Only the verifier's limit restarts pods, the provider's, which empties both replicas' caches.
# DRY_RUN=1 shows the order and what each upgrade would change; it sends server-side dry runs only.
#
# Standalone layout only (releases gatekeeper and admission). In the umbrella layout the limits are the
# zone file's (gatekeeper.validatingWebhookTimeoutSeconds, admissionProvider.provider.timeoutSeconds,
# admissionProvider.requestTimeout) and one upgrade changes them all, not in this order: change them here
# before the zone moves to that layout.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env
# shellcheck source=scripts/admission/checks.sh
. scripts/admission/checks.sh
die() { echo "timeouts: $*" >&2; exit 1; }
: "${KUBECONFIG:?set KUBECONFIG to the zone}"

# The live limits, in whole seconds: "<webhook> <provider> <verifier>".
limits() {
  local t verifier
  t=$(admission_timeouts) || return 1
  verifier=$(jq -r '.requestTimeout | capture("^(?<n>[0-9]+)s$").n' <<<"$t" 2>/dev/null) || return 1
  jq -er --arg v "$verifier" 'select(.webhook != null and .provider != null) | "\(.webhook) \(.provider) \($v)"' <<<"$t"
}

if [ "${1:-}" = show ] && [ $# -eq 1 ]; then
  now=$(limits) || die "the limits could not be read"
  echo "webhook, provider, verifier (s): $now"
  exit
fi
[ $# -eq 3 ] || { awk 'NR > 1 && !/^#/ {exit} NR > 1' "$0" >&2; exit 2; }
for n in "$@"; do [[ "$n" =~ ^[1-9][0-9]?$ ]] || die "'$n' is not a whole number of seconds"; done
if [ "$3" -ge "$2" ] || [ "$2" -ge "$1" ] || [ "$1" -gt 30 ]; then
  die "the limits must satisfy verifier < provider < webhook <= 30, read $3, $2, $1"
fi

case "${DRY_RUN:-}" in "" | 1) ;; *) die "DRY_RUN is 1 or not set, not '$DRY_RUN'" ;; esac
: "${BIN:?set BIN}"
chart="$BIN/gatekeeper-$GATEKEEPER_CHART_VERSION.tgz"
[ -f "$chart" ] || die "Gatekeeper chart not found: $chart"
sha=$(if command -v sha256sum >/dev/null; then sha256sum "$chart"; else shasum -a 256 "$chart"; fi | cut -d' ' -f1)
[ "$sha" = "$GATEKEEPER_CHART_SHA256" ] || die "$chart is not the pinned chart"
[ "$(admission_layout)" = standalone ] || die "the standalone layout is not installed here"
[ "$(helm list -n "$admission_ns" -o json | jq -r '.[] | select(.name == "gatekeeper") | .chart')" = "gatekeeper-$GATEKEEPER_CHART_VERSION" ] ||
  die "the installed Gatekeeper chart is not $GATEKEEPER_CHART_VERSION"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
admission_helm_home "$work/helm"

# Manifests are compared without their blank lines, which a chart from another checkout may place elsewhere.
no_blank_lines() { sed '/^[[:space:]]*$/d'; }
# differences <file> <file>: the lines that differ; fails when they could not be compared.
differences() {
  local status=0
  diff "$1" "$2" > "$work/diff" || status=$?
  [ "$status" -le 1 ] || return 1
  grep '^[<>]' "$work/diff" || true
}
# The status of a release's last revision: deployed or failed. Any other is an upgrade that is running, or
# that was killed.
status() {
  local history last deployed number changes
  history=$(helm history "$1" -n "$admission_ns" -o json) || die "the history of release $1 could not be read"
  last=$(jq -r '.[-1].status' <<<"$history")
  case "$last" in deployed | failed) echo "$last"; return ;; esac
  number=$(jq -r '.[-1].revision' <<<"$history")
  deployed=$(jq -r '[.[] | select(.status == "deployed") | .revision][-1] // empty' <<<"$history")
  [ -n "$deployed" ] || die "release $1 is $last and has no deployed revision; nothing was changed"
  if ! { helm get manifest "$1" -n "$admission_ns" --revision "$deployed" | no_blank_lines > "$work/deployed" &&
    helm get manifest "$1" -n "$admission_ns" --revision "$number" | no_blank_lines > "$work/last" &&
    [ -s "$work/deployed" ] && [ -s "$work/last" ] && changes=$(differences "$work/deployed" "$work/last"); }; then
    die "release $1 is $last, and what revision $number changes could not be read; nothing was changed"
  fi
  if [ -n "$changes" ] && grep -qvE '^[<>] +(timeoutSeconds: [0-9]+|timeout: [0-9]+|- --request-timeout=[0-9]+s)$' <<<"$changes"; then
    die "release $1 is $last, and its revision $number changes more than the time limits: a rollback to $deployed would undo that too, for example a removed key. Find out what that upgrade was and finish it first; nothing was changed"
  fi
  die "release $1 is $last. If no Helm command is running on it, clear it with: helm rollback $1 $deployed -n $admission_ns --no-hooks --wait; then run this again"
}
gatekeeper_status=$(status gatekeeper)
admission_status=$(status admission)

read -r w p v <<<"$(limits)"
[ -n "${v:-}" ] || die "the limits could not be read"
echo "context: $(kubectl config current-context)"
echo "now:  webhook $w s, provider $p s, verifier $v s"
echo "then: webhook $1 s, provider $2 s, verifier $3 s"
if [ "$1" -ge "$w" ] && [ "$2" -ge "$p" ] && [ "$3" -ge "$v" ]; then order="webhook provider verifier"
elif [ "$1" -le "$w" ] && [ "$2" -le "$p" ] && [ "$3" -le "$v" ]; then order="verifier provider webhook"
else die "some limits would rise and others fall; go through a set that only rises or only falls"; fi

# upgrade <release> [helm args]: one Helm upgrade, which sets the release's limits to $w, or to $p and $v. Both
# are always given, because after a failed upgrade --reuse-values starts from the revision before it. No hooks:
# the chart is the installed one, so its CRD and namespace-label jobs have nothing to do.
upgrade() {
  local release=$1; shift
  case "$release" in
    gatekeeper) helm upgrade gatekeeper "$chart" -n "$admission_ns" --reuse-values --no-hooks --post-renderer ztd-webhook-scope \
      --set validatingWebhookTimeoutSeconds="$w" "$@" ;;
    admission) helm upgrade admission deployment/helm/admission -n "$admission_ns" --reuse-values \
      --set provider.timeoutSeconds="$p" --set requestTimeout="${v}s" "$@" ;;
  esac
}
# only_limits <release>: what the upgrade would change, which must be its time limits, to $w, $p and $v, and
# nothing else. Only those lines are printed: the admission release holds a private key.
only_limits() {
  local release=$1 changes allowed
  case "$release" in
    gatekeeper) allowed="^(<   timeoutSeconds: [0-9]+|>   timeoutSeconds: $w)\$" ;;
    admission) allowed="^(<   timeout: [0-9]+|>   timeout: $p|< +- --request-timeout=[0-9]+s|> +- --request-timeout=${v}s)\$" ;;
  esac
  helm get manifest "$release" -n "$admission_ns" | no_blank_lines > "$work/installed" || return 1
  upgrade "$release" --dry-run=server -o json | jq -er .manifest | no_blank_lines > "$work/next" || return 1
  [ -s "$work/installed" ] && [ -s "$work/next" ] || return 1
  changes=$(differences "$work/installed" "$work/next") || return 1
  [ -n "$changes" ] || { echo "      no change to the release's objects"; return; }
  if grep -qvE "$allowed" <<<"$changes"; then
    echo "the $release upgrade would change more than the time limits; compare the installed $release release with this checkout" >&2
    return 1
  fi
  printf '      %s\n' "${changes//$'\n'/$'\n'      }"
}
check() { # <webhook> <provider> <verifier>: the live state
  local now unscoped
  now=$(limits) || die "the limits could not be read back"
  [ "$now" = "$1 $2 $3" ] || die "the live limits are $now, expected $1 $2 $3"
  [ "$(kubectl get validatingwebhookconfiguration gatekeeper-validating-webhook-configuration -o json |
    jq -r '.webhooks[] | select(.name == "validation.gatekeeper.sh") | .failurePolicy')" = Fail ] || die "the webhook no longer fails closed"
  unscoped=$(admission_unscoped) || die "the webhook's scope could not be read"
  [ -z "$unscoped" ] || die "webhooks not scoped to facis.ztd/admission-proof=true: $unscoped"
}

check "$w" "$p" "$v"

for limit in $order; do
  release=admission; last=$admission_status
  case "$limit" in
    webhook) from=$w; to=$1; release=gatekeeper; last=$gatekeeper_status ;;
    provider) from=$p; to=$2 ;;
    verifier) from=$v; to=$3 ;;
  esac
  if [ "$from" -eq "$to" ] && [ "$last" = deployed ]; then echo "== $limit: already $to s"; continue; fi
  echo "== $limit: $from s to $to s$([ "$last" = deployed ] || echo " (the last upgrade of release $release failed: completing it)")"
  case "$limit" in webhook) w=$to ;; provider) p=$to ;; verifier) v=$to ;; esac
  only_limits "$release" || die "nothing was changed in this step"
  if [ "${DRY_RUN:-}" != 1 ]; then
    upgrade "$release" --wait --timeout 5m >/dev/null
    check "$w" "$p" "$v"
    echo "      live: webhook $w s, provider $p s, verifier $v s; scope and failurePolicy: Fail unchanged"
  fi
  case "$release" in gatekeeper) gatekeeper_status=deployed ;; *) admission_status=deployed ;; esac
done
[ "${DRY_RUN:-}" != 1 ] || echo "dry run: nothing was changed"
