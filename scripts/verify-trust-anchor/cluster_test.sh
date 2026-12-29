#!/usr/bin/env bash
# The cases of how scripts/verify-trust-anchor/verify.sh treats kind clusters, with a kind stand-in
# first on PATH that records every call and answers as the case says. What this file looks for is a
# `kind delete cluster` for a cluster the run did not make: after a listing that failed, after a
# creation that failed (another run may hold the name by then), for a cluster that was there before.
#
#   scripts/verify-trust-anchor/cluster_test.sh
#
# No cluster and no network: the real kind is never called. Needs the other tools verify.sh asks for
# on PATH (it looks for them before it starts). Exit status: the number of failed cases.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin"
# The stand-in. KIND_LIST: the names `get clusters` prints, or `fail`. KIND_CREATE: ok or fail.
# `get kubeconfig` always fails, which ends a run that came that far; `delete cluster` succeeds.
cat >"$work/bin/kind" <<'KIND'
#!/usr/bin/env bash
echo "$*" >>"$KIND_CALLS"
case "$1 $2" in
  "get clusters") [ "$KIND_LIST" != fail ] || { echo 'ERROR: failed to list clusters' >&2; exit 1; }
    [ -z "$KIND_LIST" ] && echo 'No kind clusters found.' >&2
    [ -z "$KIND_LIST" ] || printf '%s\n' $KIND_LIST ;;
  "create cluster") [ "$KIND_CREATE" = ok ] || { echo 'ERROR: failed to create cluster: node(s) already exist for a cluster with the name' >&2; exit 1; } ;;
  "get kubeconfig") echo 'ERROR: the stand-in gives no kubeconfig' >&2; exit 1 ;;
  "delete cluster") ;;
  *) exit 1 ;;
esac
KIND
chmod +x "$work/bin/kind"

failures=0 cases=0
# case_of <title> <names listed, or fail> <creation: ok or fail> <exit status, or nonzero> <calls> [text] [VAR=value...]
# calls: what the run asked of kind, in order: l a listing, c a creation, k a kubeconfig, d a deletion
case_of() {
  local title=$1 list=$2 create=$3 want_rc=$4 want_calls=$5 text=${6:-} rc=0 calls
  shift 5; [ $# -eq 0 ] || shift
  cases=$((cases + 1))
  : >"$work/calls"
  env PATH="$work/bin:$PATH" KIND_CALLS="$work/calls" KIND_LIST="$list" KIND_CREATE="$create" CLUSTER=rta-case "$@" \
    "$here/verify.sh" --out "$work/out" >"$work/run.out" 2>&1 </dev/null || rc=$?
  calls=$(sed -e 's/^get clusters.*/l/' -e 's/^create cluster.*/c/' -e 's/^get kubeconfig.*/k/' -e 's/^delete cluster --name rta-case$/d/' "$work/calls" | tr -d '\n')
  if [ "$calls" = "$want_calls" ] && { [ "$rc" = "$want_rc" ] || { [ "$want_rc" = nonzero ] && [ "$rc" != 0 ]; }; } \
      && { [ -z "$text" ] || grep -qF -- "$text" "$work/run.out"; }; then
    echo "ok    $title"
  else
    failures=$((failures + 1))
    echo "FAIL  $title: kind was asked $calls (wanted $want_calls), exit $rc (wanted $want_rc)${text:+, and the output must hold: $text}"
    tail -5 "$work/run.out" | sed 's/^/        /' | cut -c1-240
  fi
}

case_of "a listing that fails stops the run: nothing is made, nothing deleted" fail ok 64 l 'kind could not list the clusters'
case_of "a creation that fails deletes nothing: the name may be another run's cluster by then" "other" fail 64 lc 'kind could not create the cluster rta-case'
case_of "a cluster of that name that is there already stops the run, untouched" "other rta-case" ok 64 l 'exists and is not this run'
case_of "with REUSE=1 it is used, and not deleted when the run ends" "other rta-case" ok nonzero lk '' REUSE=1
case_of "a name that only begins like the cluster's is another cluster: the run makes its own" "rta-case-2" ok nonzero lckd
case_of "a cluster the run made is deleted when the run ends early" "" ok nonzero lckd
case_of "and is left with KEEP=1" "" ok nonzero lck '' KEEP=1

echo "$cases cases, $failures failed"
exit "$failures"
