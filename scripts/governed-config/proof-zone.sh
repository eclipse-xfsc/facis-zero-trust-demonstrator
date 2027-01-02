#!/usr/bin/env bash
# Local proof of the IF-06 trust-zone selection: zone A's attested gateway resolves its peer under
# the TRAIN trust-scheme pointer the selection names (scripts/governed-config/zone.sh). Change and
# revert go through scripts/governed-config/command.cjs (the workflow, the real adapter and the
# durable journal), a reviewer's approval on GitHub, and scripts/governed-config/reconcile.mjs.
# Read-back is the running gateway's own lookup: a probe call, the pointer the resolver was asked
# under, and the egress decision.
#
#   ATLS_DIR=<kept verify-atls-gateway run> KUBECONFIG=$ATLS_DIR/kubeconfig-a CONSUMERS=trust-zone \
#   CONFIG_BASE=<config branch> GITHUB_TOKEN=<fork writer> APPROVERS=<logins> scripts/governed-config/proof-zone.sh --out DIR
#
# Approvals are not given by this script: it prints each PR URL and waits up to APPROVAL_WAIT
# seconds (default 3600) for an approval by someone in APPROVERS, other than the author and not
# in EXCLUDED_REVIEWERS; otherwise it stops before merge (exit 3). Exit status: failed checks.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ "${1:-}" = --out ] || { echo "usage: proof-zone.sh --out DIR" >&2; exit 64; }
case $2 in /*) ;; *) echo "refused: --out needs an absolute path" >&2; exit 64 ;; esac
: "${APPROVERS:?name the logins whose approval counts}"
out=$2; mkdir -p "$out"; chmod 700 "$out"
repo=Fune5tiAtlas/facis-zero-trust-demonstrator
export JOURNAL="$out/governed.json" OBSERVATIONS="$out/observations.jsonl"
[ -f "$JOURNAL" ] || { umask 077; echo '{"version":1,"active":null,"records":[]}' > "$JOURNAL"; }
failures=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1: $3" | tee -a "$out/verdict.txt"; else echo "FAIL  $1: expected $2, got $3" | tee -a "$out/verdict.txt"; failures=$((failures + 1)); fi; }
cmd() { node "$here/command.cjs" "$@" | tee -a "$out/commands.jsonl" | tail -1; }
probe() { # the running gateway's answer for one A -> B call, labelled
  bash "$here/zone.sh" probe | jq -c --arg l "$1" '. + {label:$l}' | tee -a "$out/probes.jsonl" | tail -1
}
outcome() { jq -r 'if .probe_ran != true then "probe-did-not-run" else
  "\(.lookup_pointers|tostring) \(if .http == "200" then "200" else "no-200" end) \(.decision.decision) \(.decision.code // "-")" end' <<<"$1"; }
reconcile() { node "$here/reconcile.mjs" | tee -a "$out/reconciler.jsonl"; }
field() { jq -r "$1" <<<"$2"; }
. "$here/approval.sh"
until_settled() {
  local id=$1 last
  for _ in $(seq 1 40); do
    last=$(cmd observer config-status "{\"change_id\":\"$id\"}")
    case $(field .data.progress "$last") in verified|rolled-back|rejected) break ;; esac
    reconcile >/dev/null; sleep 5
  done
  echo "$last"
}
change_row() { printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$(field .data.change.change_id "$2")" "$(field .data.change.pr_url "$2")" "$(field .data.progress "$2")" "$(field .data.receipt.revision "$2")" >> "$out/change-to-PR.tsv"; }
zone() { printf '{"kind":"trust-zone","target":"%s","payload":{"zone":"%s"}}' "$1" "$2"; }
[ -f "$out/change-to-PR.tsv" ] || printf 'step\tchange_id\tpr_url\tprogress\treceipt_revision\n' > "$out/change-to-PR.tsv"

base=$(probe baseline)
check "baseline: zone B selected, the lookup asked under zone-b, call accepted" '["zone-b"] 200 established -' "$(outcome "$base")"

r=$(cmd observer config-submit "$(zone zone-a zone-a)" || true)
check "observer submit refused" "403 CFG-NOT-AUTHORISED" "$(field '"\(.status) \(.code)"' "$r")"
r=$(cmd operator config-submit "$(zone zone-c zone-c)" || true)
check "unknown zone refused" "400 CFG-SCHEMA-INVALID" "$(field '"\(.status) \(.code)"' "$r")"
r=$(cmd operator config-submit "$(zone zone-a zone-b)" || true)
check "zone payload not matching its target refused" "400 CFG-SCHEMA-INVALID" "$(field '"\(.status) \(.code)"' "$r")"
r=$(cmd operator config-submit "$(zone zone-b zone-b)" || true)
check "selecting the running zone refused" "422 CFG-NO-CHANGE" "$(field '"\(.status) \(.code)"' "$r")"

sub=$(cmd operator config-submit "$(zone zone-a zone-a)")
id=$(field .data.change.change_id "$sub"); pr=$(field .data.change.pr_url "$sub")
check "change submitted as a PR" "200 review" "$(field '"\(.status) \(.data.progress)"' "$sub")"
change_row change "$sub"
again=$(node -e '
const m=require(process.argv[1]);const p=m.createGovernedPublisher({request:m.githubRequest(process.env.GITHUB_TOKEN),
  base:process.env.CONFIG_BASE,registry:async()=>true,observe:async()=>({}),receipts:async()=>undefined});
const j=JSON.parse(require("fs").readFileSync(process.env.JOURNAL,"utf8")).records.find(r=>r.public.change.change_id===process.argv[2]);
p.submit(j.public.change,{baseline:j.baseline,baseRevision:j.baseRevision}).then(x=>console.log(x.pr_url));' \
  "$here/../../flows/demonstrator/governed-publisher.cjs" "$id")
check "retry of the same change_id returns the same PR" "$pr" "$again"
check "one PR for the change_id" 1 "$(gh api "repos/$repo/pulls?state=all&head=Fune5tiAtlas:config/zt45/$id" --jq length)"
check "open PR is not verified" review "$(field .data.progress "$(cmd observer config-status "{\"change_id\":\"$id\"}")")"
reconcile
check "unapproved PR not merged" open "$(gh api "repos/$repo/pulls/${pr##*/}" --jq .state)"
check "running selection unchanged while in review" '["zone-b"] 200 established -' "$(outcome "$(probe in-review)")"
await_approval "$pr"
done1=$(until_settled "$id")
check "change verified by read-back" "verified true" "$(field '"\(.data.progress) \(.data.readBack.matched)"' "$done1")"
change_row change-verified "$done1"
after=$(probe after-change)
check "after the change: the lookup asked under zone-a, zone B's gateway is not in zone A's list, call refused" \
  '["zone-a"] no-200 refused CHAN-MEASUREMENT-UNPUBLISHED' "$(outcome "$after")"

rev=$(cmd operator config-revert "{\"change_id\":\"$id\"}")
rid=$(field .data.change.change_id "$rev"); change_row revert "$rev"
check "revert submitted as a PR" "200 review" "$(field '"\(.status) \(.data.progress)"' "$rev")"
await_approval "$(field .data.change.pr_url "$rev")"
done2=$(until_settled "$rid")
check "revert rolled back by read-back" "rolled-back true" "$(field '"\(.data.progress) \(.data.readBack.matched)"' "$done2")"
change_row revert-rolled-back "$done2"
check "after the revert: the baseline lookup and decision again" '["zone-b"] 200 established -' "$(outcome "$(probe after-revert)")"
echo "failures: $failures" | tee -a "$out/verdict.txt"
exit "$failures"
