#!/usr/bin/env bash
# The trust relationship between the two zones, read on both in one run (Annex A row ZT-03, Trust
# Zone): zone-read.sh once per zone, one run identifier for both, then the check that the two records
# come from two clusters. Each zone's own resolver is asked for the other zone's gateway (accepted
# with the measurement TRAIN publishes for it) and for two names outside the relationship (a zone the
# framework does not declare, a zone of another domain: refused, CHAN-ZONE-UNKNOWN); the cases and
# what a record holds are in zone-read.sh. Reads only: nothing in either zone is changed.
#
#   ZONE_A_KUBECONFIG=<file> ZONE_B_KUBECONFIG=<file> scripts/train-resolve/trust-zone-read.sh --out <dir>
#
# Environment: ZONE_A_CONTEXT (default zerotrust-a) and ZONE_B_CONTEXT (default zerotrust-b), the
# kubectl contexts of the two zones (docs/environments/osc.md); ZONE_A_KUBECONFIG and
# ZONE_B_KUBECONFIG, each zone's kubeconfig file (default: KUBECONFIG as usual; two files that give
# their user entry one name cannot be joined in one KUBECONFIG, the first file's credential would go
# to both clusters); RUN_ID (default: the start time and the commit); and what zone-read.sh reads
# (FRAMEWORK, TCR_NAMESPACE, TCR_DEPLOYMENT, TCR_PORT, OUTSIDE_DOMAIN). Writes <dir>/zone-a and
# <dir>/zone-b (zone-read.sh's record of each zone), <dir>/run.json and <dir>/verdict.txt; what an
# earlier run left of them in <dir> is removed first. Give a directory outside the repository, or the
# records count as uncommitted files of the tree they describe.
# Exit status: the number of failed checks, at most three: one per zone whose read did not pass (its
# own checks are in its verdict.txt), one when the two records are not this run's or not two clusters'.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
out=""
while [ $# -gt 0 ]; do
  case $1 in
    --out) out=$2; shift 2 ;;
    *) echo "trust-zone-read: unknown argument $1" >&2; exit 64 ;;
  esac
done
[ -n "$out" ] || { echo 'trust-zone-read: --out <dir> is required' >&2; exit 64; }
context_a=${ZONE_A_CONTEXT:-zerotrust-a}
context_b=${ZONE_B_CONTEXT:-zerotrust-b}
[ "$context_a" != "$context_b" ] || { echo "trust-zone-read: both zones name the context $context_a" >&2; exit 64; }
run=${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-$(git -C "$root" rev-parse --short=8 HEAD)}
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
mkdir -p "$out"
rm -f "$out/run.json"
: >"$out/verdict.txt"
failures=0
for zone in a b; do
  context=$context_a kubeconfig=${ZONE_A_KUBECONFIG:-${KUBECONFIG:-}}
  [ "$zone" = a ] || { context=$context_b; kubeconfig=${ZONE_B_KUBECONFIG:-${KUBECONFIG:-}}; }
  failed=0
  KUBECONFIG=$kubeconfig RUN_ID=$run KUBE_CONTEXT=$context ZONE=$zone "$root/scripts/train-resolve/zone-read.sh" --out "$out/zone-$zone" || failed=$?
  if [ "$failed" -eq 0 ]; then echo "PASS  zone $zone, read from context $context: every check passed" | tee -a "$out/verdict.txt"
  else echo "FAIL  zone $zone, read from context $context: zone-read.sh ended with status $failed" | tee -a "$out/verdict.txt"; failures=$((failures + 1)); fi
done

# Two records of one cluster would show nothing about two zones: the contexts differ by the check
# above, the clusters by the UID each one gave for its kube-system namespace. Both records must be
# this run's: a zone whose read stopped before writing its record has none.
uid_a=$(jq -r '.cluster.uid // ""' "$out/zone-a/environment.json" 2>/dev/null || true)
uid_b=$(jq -r '.cluster.uid // ""' "$out/zone-b/environment.json" 2>/dev/null || true)
run_a=$(jq -r '.run // ""' "$out/zone-a/environment.json" 2>/dev/null || true)
run_b=$(jq -r '.run // ""' "$out/zone-b/environment.json" 2>/dev/null || true)
if [ "$run_a" != "$run" ] || [ "$run_b" != "$run" ]; then
  echo "FAIL  the two zones do not both have a record of run $run (zone a: '${run_a:-none}', zone b: '${run_b:-none}')" | tee -a "$out/verdict.txt"; failures=$((failures + 1))
elif [ -n "$uid_a" ] && [ -n "$uid_b" ] && [ "$uid_a" != "$uid_b" ]; then
  echo "PASS  the two records come from two clusters: contexts $context_a and $context_b, two kube-system UIDs" | tee -a "$out/verdict.txt"
else
  echo "FAIL  the two records do not come from two clusters: kube-system UIDs '${uid_a}' and '${uid_b}'" | tee -a "$out/verdict.txt"; failures=$((failures + 1))
fi

jq -n --arg run "$run" --arg started "$started" --arg finished "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg commit "$(git -C "$root" rev-parse HEAD)" --arg dirty "$(git -C "$root" status --porcelain | wc -l | tr -d ' ')" \
  --arg contextA "$context_a" --arg contextB "$context_b" --arg uidA "$uid_a" --arg uidB "$uid_b" --arg failures "$failures" \
  '{proof: "trust-zone-read", run: $run, startedAt: $started, finishedAt: $finished, commit: $commit,
    uncommittedFiles: ($dirty | tonumber), failures: ($failures | tonumber),
    zones: {a: {context: $contextA, clusterUID: $uidA, record: "zone-a"}, b: {context: $contextB, clusterUID: $uidB, record: "zone-b"}}}' >"$out/run.json"
echo "$failures check(s) failed" | tee -a "$out/verdict.txt"
exit "$failures"
