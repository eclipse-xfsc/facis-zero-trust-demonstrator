#!/usr/bin/env bash
# shellcheck disable=SC2015,SC2317 # pass and fail return 0, so "check && pass || fail" is if-then-else; cleanup runs from the trap
# The installer's install-time values file (scripts/install-zone/install.sh, ZONE_VALUES_EXTRA) on a
# real cluster: one kind cluster with Cilium (scripts/dev/kind-cilium-up.sh), the kind zone's base
# releases (umbrella, SPIRE, Istio sidecar mode, zone-policy) installed by the installer from the CI
# zone file with an extra file that sets another trust domain. The extra value must land in every
# release that reads it, while the zone file in Git is unchanged:
#
#   log         the run names the extra file and the key it set, and prints no value of the file
#   umbrella    release ztd's values hold the extra file's zone.trustDomain, and its other zone keys
#   SPIRE       the SPIRE server's configuration has the extra file's trust domain
#   Istio       istiod's mesh configuration has the extra file's trust domain
#   policy      zone-policy's allow rules name principals in the extra file's trust domain, none in
#               the zone file's
#   identity    every SPIRE agent attested with a SPIFFE ID in the extra file's trust domain
#   Git         the zone file is unchanged
#
#   scripts/verify-install-values/kind.sh [--out DIR]
#       DIR (default .dev/verify-install-values under the repository; a relative DIR is taken from
#       the caller's directory) receives verdict.txt, the install log, the extra file and
#       environment.json. KEEP=1 keeps the cluster.
#
# Needs docker, kind, kubectl, helm, cilium, jq, python3 with PyYAML, and 6 GB free on the Docker
# disk. The cluster (ztd-ivf) is this run's, with its own kubeconfig: an existing one refuses the run,
# and the caller's kubectl context is not changed. Exit status: the number of failed checks; 125
# refused.
set -uo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
usage() { echo "usage: $0 [--out DIR]" >&2; exit 125; }
out=$root/.dev/verify-install-values
if [ "${1:-}" = --out ]; then
  [ $# -ge 2 ] && [ -n "$2" ] || usage
  case $2 in /*) out=$2 ;; *) out=$PWD/$2 ;; esac
  shift 2
fi
[ $# -eq 0 ] || usage
cd "$root" || exit 125
cluster=ztd-ivf
ctx=kind-$cluster
zone=deployment/helm/ztd/ci/values.yaml
day_domain=day.facis-ztd.local
for tool in docker kind kubectl helm cilium jq python3; do
  command -v "$tool" >/dev/null || { echo "missing tool: $tool" >&2; exit 125; }
done
if kind get clusters 2>/dev/null | grep -qx "$cluster"; then
  echo "kind cluster $cluster exists; delete it first (kind delete cluster --name $cluster)" >&2; exit 125
fi
free_gb=$(df -BG --output=avail "$(docker info -f '{{.DockerRootDir}}' 2>/dev/null || echo /)" | tail -n 1 | tr -dc 0-9)
[ "${free_gb:-0}" -ge 6 ] || { echo "only ${free_gb:-0} GB free on the Docker disk; the run needs 6" >&2; exit 125; }

mkdir -p "$out"
out=$(cd "$out" && pwd)
: >"$out/verdict.txt"
export KUBECONFIG=$out/kubeconfig
failures=0
pass() { echo "PASS  $*" | tee -a "$out/verdict.txt"; }
fail() { echo "FAIL  $*" | tee -a "$out/verdict.txt"; failures=$((failures + 1)); }
step() { echo; echo "== $*"; }
k() { kubectl --context "$ctx" "$@"; }
cleanup() {
  if [ "${KEEP:-}" = 1 ]; then echo "kept: cluster $cluster (KUBECONFIG=$KUBECONFIG)"
  else kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; rm -f "$KUBECONFIG"; fi
}
trap cleanup EXIT
zone_sha=$(git hash-object "$zone")
want_domain=$(python3 -c 'import sys,yaml; print(yaml.safe_load(open(sys.argv[1]))["zone"]["trustDomain"])' "$zone")

step "The cluster: kind with Cilium, three nodes"
KIND_CLUSTER=$cluster scripts/dev/kind-cilium-up.sh >"$out/cluster.log" 2>&1 \
  || { fail "cluster: $(tail -n 3 "$out/cluster.log")"; exit "$failures"; }

step "The extra file: another trust domain, outside the repository"
printf 'zone:\n  trustDomain: %s\n' "$day_domain" >"$out/extra.yaml"

step "The base releases through scripts/install-zone with ZONE_VALUES_EXTRA"
started=$(date +%s)
if ZONE_VALUES=$zone ZONE_VALUES_EXTRA=$out/extra.yaml KUBE_CONTEXT=$ctx \
    scripts/install-zone/install.sh install ztd spire-crds spire istio-base istiod istio-cni zone-policy >"$out/install.log" 2>&1; then
  pass "install: the base releases installed with the extra file ($(( $(date +%s) - started )) s)"
else
  fail "install: $(tail -n 3 "$out/install.log")"; exit "$failures"
fi

grep -q "layered the install-time values file $out/extra.yaml over the zone file $zone; keys set: zone.trustDomain\$" "$out/install.log" \
  && pass "log: names the extra file and the key zone.trustDomain" || fail "log: no layering line naming the file and its key"
grep -q "$day_domain" "$out/install.log" && fail "log: prints the extra file's value" || pass "log: prints no value of the extra file"

helm --kube-context "$ctx" get values ztd -n ztd-system -o json >"$out/ztd-values.json"
jq -e --arg d "$day_domain" '.zone.trustDomain == $d and .zone.name == "kind" and .zone.storageClass == "standard"' "$out/ztd-values.json" >/dev/null \
  && pass "umbrella: release ztd has zone.trustDomain $day_domain and keeps the zone file's other zone keys" \
  || fail "umbrella: release ztd's zone values: $(jq -c .zone "$out/ztd-values.json")"

k -n spire-system get configmap -o json | jq -r '.items[].data // {} | to_entries[] | .value' >"$out/spire-config.txt"
grep -q "\"trust_domain\": *\"$day_domain\"\|trust_domain = \"$day_domain\"" "$out/spire-config.txt" \
  && pass "SPIRE: the server's trust_domain is $day_domain" || fail "SPIRE: no trust_domain $day_domain in spire-system's configuration"

k -n istio-system get configmap istio -o jsonpath='{.data.mesh}' >"$out/istio-mesh.yaml"
grep -q "trustDomain: $day_domain" "$out/istio-mesh.yaml" \
  && pass "Istio: istiod's mesh configuration has trustDomain $day_domain" || fail "Istio: $(grep trustDomain "$out/istio-mesh.yaml")"

k get authorizationpolicies -A -o json >"$out/authorizationpolicies.json"
day_rules=$(jq --arg d "$day_domain/" '[.items[] | select(tostring | contains($d))] | length' "$out/authorizationpolicies.json")
git_rules=$(jq --arg d "$want_domain/" '[.items[] | select(tostring | contains($d))] | length' "$out/authorizationpolicies.json")
[ "$day_rules" -gt 0 ] && [ "$git_rules" -eq 0 ] \
  && pass "policy: $day_rules allow rules name principals in $day_domain, none in $want_domain" \
  || fail "policy: $day_rules rules in $day_domain, $git_rules in $want_domain"

step "The agents' identities"
agents=$(k -n spire-system get pods -l app.kubernetes.io/name=agent -o name)
attested=0 total=0
for pod in $agents; do
  total=$((total + 1))
  k -n spire-system logs "$pod" -c spire-agent >"$out/agent-$total.log" 2>&1
  grep -q "Node attestation was successful.*spiffe_id=\"spiffe://$day_domain/spire/agent/" "$out/agent-$total.log" && attested=$((attested + 1))
done
[ "$total" -gt 0 ] && [ "$attested" -eq "$total" ] \
  && pass "identity: all $total SPIRE agents attested in $day_domain" \
  || fail "identity: $attested of $total SPIRE agents attested in $day_domain"

[ "$(git hash-object "$zone")" = "$zone_sha" ] && git diff --quiet -- "$zone" \
  && pass "Git: $zone is unchanged" || fail "Git: $zone changed"

jq -n --arg commit "$(git rev-parse HEAD)" --arg dirty "$(git status --porcelain | wc -l)" \
  --arg kind "$(kind version)" --arg helm "$(helm version --short)" --arg zone "$zone" --arg domain "$day_domain" \
  '{commit: $commit, uncommitted_files: ($dirty | tonumber), kind: $kind, helm: $helm, zone_file: $zone, extra_trust_domain: $domain}' \
  >"$out/environment.json"
echo
echo "$(grep -c '^PASS' "$out/verdict.txt") passed, $failures failed; records in $out"
exit "$failures"
