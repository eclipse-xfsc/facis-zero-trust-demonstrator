#!/usr/bin/env bash
# The refusals of train-tamper.sh's guard, on a kept run: each case alters a copy of the kept run's
# directory (or, for the two Helm cases, puts a mark in zone A that is taken away again), runs the
# script, and records its exit status, its message, that no records directory was made and that the
# objects of both zones are the ones that were there.
#
#   guard-cases.sh <worktree with the script> <kept run directory> <transcript file>
set -uo pipefail
tree=$1 kept=$(cd "$2" && pwd) transcript=$3
script=$tree/scripts/verify-atls-gateway/train-tamper.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
ka() { kubectl --kubeconfig "$kept/kubeconfig-a" "$@"; }
kb() { kubectl --kubeconfig "$kept/kubeconfig-b" "$@"; }
# What is in the planes the scenario touches: a recreated or edited object changes its line.
state() {
  for z in a b; do
    kubectl --kubeconfig "$kept/kubeconfig-$z" get deployments,services,configmaps,secrets,serviceaccounts \
      -n ztd-mgmt -o jsonpath='{range .items[*]}{.kind}/{.metadata.name} {.metadata.uid} {.metadata.generation}{"\n"}{end}'
    kubectl --kubeconfig "$kept/kubeconfig-$z" get deployments,services,configmaps \
      -n ztd-data -o jsonpath='{range .items[*]}{.kind}/{.metadata.name} {.metadata.uid} {.metadata.generation}{"\n"}{end}'
  done | sort | shasum -a 256 | cut -c1-16
}
copy() { # NAME: a copy of the kept run's directory, without its records
  mkdir -p "$tmp/$1"
  cp "$kept/kubeconfig-a" "$kept/kubeconfig-b" "$kept/zone-a.yaml" "$kept/environment.json" "$tmp/$1/"
  echo "$tmp/$1"
}
failed=0
run_case() { # NAME DIR EXPECTED-MESSAGE-PART DESCRIPTION
  local name=$1 dir=$2 want=$3 before after code msg made ok
  before=$(state)
  msg=$("$script" --out "$dir" 2>&1 >/dev/null); code=$?
  after=$(state)
  [ -e "$dir/train-tamper" ] && made=yes || made=no
  ok=yes
  [ "$code" = 125 ] && [[ "$msg" == *"$want"* ]] && [ "$made" = no ] && [ "$before" = "$after" ] || { ok=no; failed=$((failed + 1)); }
  {
    echo "== $name: $4"
    echo "exit status: $code"
    echo "message: ${msg//$tmp/<copy>}"
    echo "records directory made: $made"
    echo "objects of both zones before and after: $before $after"
    echo "refused as expected, nothing changed: $ok"
    echo
  } | tee -a "$transcript"
}
: >"$transcript"
{
  echo "train-tamper.sh at $(git -C "$tree" rev-parse HEAD), tree dirty: $([ -z "$(git -C "$tree" status --porcelain)" ] && echo false || echo true)"
  echo "kept run: $(jq -c '{proof, commit, dirty, started, ended}' "$kept/environment.json")"
  echo "zone A resolver of the kept run (ztd-mgmt/ztd-tcr): $(ka -n ztd-mgmt get deployment ztd-tcr --ignore-not-found -o name | grep -c .) deployment"
  echo "started $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo
} | tee -a "$transcript"

d=$(copy not-a-run); jq '.proof = "verify-train-resolve"' "$kept/environment.json" >"$d/environment.json"
run_case not-a-run "$d" "is not a verify-atls-gateway run's" "environment.json names another proof"

d=$(copy wrong-context); kubectl --kubeconfig "$d/kubeconfig-a" config rename-context kind-ztd-atls-a kind-elsewhere >/dev/null
run_case wrong-context "$d" "has the context 'kind-elsewhere', not kind-ztd-atls-a" "kubeconfig-a's context is not kind-ztd-atls-a"

d=$(copy wrong-cluster); cp "$kept/kubeconfig-b" "$d/kubeconfig-a"
kubectl --kubeconfig "$d/kubeconfig-a" config rename-context kind-ztd-atls-b kind-ztd-atls-a >/dev/null
run_case wrong-cluster "$d" "not one of kind cluster ztd-atls-a" "kubeconfig-a has the right context name and reaches another cluster (zone B's)"

d=$(copy unreachable); kubectl --kubeconfig "$d/kubeconfig-b" config set-cluster kind-ztd-atls-b --server=https://127.0.0.1:1 >/dev/null
run_case unreachable "$d" "zone b's nodes could not be read" "kubeconfig-b's API server does not answer"

if ka -n ztd-mgmt get deployment ztd-tcr >/dev/null 2>&1; then
  d=$(copy helm-resolver); ka -n ztd-mgmt label deployment ztd-tcr app.kubernetes.io/managed-by=Helm >/dev/null
  run_case helm-resolver "$d" "ztd-mgmt/ztd-tcr is managed by Helm" "zone A's ztd-tcr carries Helm's managed-by label"
  ka -n ztd-mgmt label deployment ztd-tcr app.kubernetes.io/managed-by- >/dev/null
  d=$(copy helm-resolver-annotation); ka -n ztd-mgmt annotate deployment ztd-tcr meta.helm.sh/release-name=ztd-tcr >/dev/null
  run_case helm-resolver-annotation "$d" "ztd-mgmt/ztd-tcr is managed by Helm" "zone A's ztd-tcr carries Helm's release annotation"
  ka -n ztd-mgmt annotate deployment ztd-tcr meta.helm.sh/release-name- >/dev/null
else
  echo "== helm-resolver: not run, the kept run has no ztd-tcr" | tee -a "$transcript"; echo | tee -a "$transcript"
fi

d=$(copy helm-release)
kb -n default create secret generic sh.helm.release.v1.ztd-tcr.v1 --from-literal=release=none >/dev/null
kb -n default label secret sh.helm.release.v1.ztd-tcr.v1 owner=helm name=ztd-tcr >/dev/null
run_case helm-release "$d" "zone b has a Helm release named ztd-tcr" "zone B holds a Helm release record named ztd-tcr (in another namespace)"
kb -n default delete secret sh.helm.release.v1.ztd-tcr.v1 >/dev/null

echo "ended $(date -u +%Y-%m-%dT%H:%M:%SZ); cases not refused as expected: $failed" | tee -a "$transcript"
exit "$failed"
