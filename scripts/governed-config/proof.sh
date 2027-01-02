#!/usr/bin/env bash
# Local proof of IF-06 governed configuration (policy-ref guard-b) on the cluster that
# scripts/verify-tsa-policy/verify.sh leaves with KEEP=1: change, review, merge, deploy, observe,
# revert, and the refusals. Each command goes through scripts/governed-config/command.cjs (the
# workflow, the real adapter and the durable journal); the reconciler merges and deploys.
#
#   GITHUB_TOKEN=<fork writer> APPROVERS=<logins> KUBECONFIG=<kind> \
#   V1=<ref> V2=<ref> scripts/governed-config/proof.sh --out DIR
#
# HOST_REGISTRY and BUNDLE_REPOSITORY (scripts/governed-config/kind.cjs) must name that cluster's registry. Approvals are not given by this script (scripts/governed-config/approval.sh): it prints each PR URL and waits up to APPROVAL_WAIT seconds for an approval by a human in APPROVERS, other than the author and outside EXCLUDED_REVIEWERS, else stops before merge (exit 3). Exit status: failed checks.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
[ "${1:-}" = --out ] || { echo "usage: proof.sh --out DIR" >&2; exit 64; }
case $2 in /*) ;; *) echo "refused: --out needs an absolute path" >&2; exit 64 ;; esac
: "${APPROVERS:?name the logins whose approval counts}"
out=$2; mkdir -p "$out"; chmod 700 "$out"
repo=Fune5tiAtlas/facis-zero-trust-demonstrator
base=${CONFIG_BASE:-config/zt45-local}
export JOURNAL="$out/governed.json" CONFIG_BASE="$base"
[ -f "$JOURNAL" ] || { umask 077; echo '{"version":1,"active":null,"records":[]}' > "$JOURNAL"; }
failures=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1: $3" | tee -a "$out/verdict.txt"; else echo "FAIL  $1: expected $2, got $3" | tee -a "$out/verdict.txt"; failures=$((failures + 1)); fi; }
cmd() { node "$here/command.cjs" "$@" | tee -a "$out/commands.jsonl" | tail -1; }
decide() { # the guard's decision for the fixed probe request, under the running policy
  node -e 'const k=require(process.argv[1]);const d=k.decide("zt45-"+process.argv[2]);console.log(JSON.stringify({at:new Date().toISOString(),label:process.argv[2],allow:d.allow,rule_id:d.rule_id,bundle_revision:d.bundle_revision}))' \
    "$here/kind.cjs" "$1" | tee -a "$out/decisions.jsonl" | tail -1
}
reconcile() { node "$here/reconcile.mjs" | tee -a "$out/reconciler.jsonl"; }
. "$here/approval.sh"
approve() { await_approval "$1"; }
until_settled() { # status until verified/rolled-back, reconciling in between; prints the last
  local id=$1 last
  for _ in $(seq 1 45); do
    last=$(cmd observer config-status "{\"change_id\":\"$id\"}")
    case $(jq -r .data.progress <<<"$last") in verified|rolled-back|rejected) break ;; esac
    reconcile >/dev/null; sleep 4
  done
  echo "$last"
}
field() { jq -r "$1" <<<"$2"; }
change_row() { printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$(field .data.change.change_id "$2")" "$(field .data.change.pr_url "$2")" "$(field .data.progress "$2")" "$(field .data.receipt.revision "$2")" >> "$out/change-to-PR.tsv"; }
policy() { printf '{"kind":"policy-ref","target":"guard-b","payload":{"bundle":"%s","revision":"%s"}}' "$1" "$2"; }
printf 'step\tchange_id\tpr_url\tprogress\treceipt_revision\n' > "$out/change-to-PR.tsv"

baseline=$(decide baseline)
check "baseline decision" "true v1" "$(field '"\(.allow) \(.bundle_revision)"' "$baseline")"

r=$(cmd observer config-submit "$(policy "$V2" v2)" || true)
check "observer submit refused" "403 CFG-NOT-AUTHORISED" "$(field '"\(.status) \(.code)"' "$r")"
r=$(cmd operator config-submit "$(policy "$V2" v9)" || true)
check "absent policy revision refused" "422 CFG-REGISTRY-INVALID" "$(field '"\(.status) \(.code)"' "$r")"

sub=$(cmd operator config-submit "$(policy "$V2" v2)")
id=$(field .data.change.change_id "$sub"); pr=$(field .data.change.pr_url "$sub")
check "change submitted as a PR" "200 review" "$(field '"\(.status) \(.data.progress)"' "$sub")"
change_row change "$sub"
# A provider retry of the same change_id (lost acknowledgement) must find the same PR.
again=$(node -e '
const p=require(process.argv[1]).createGovernedPublisher({request:require(process.argv[1]).githubRequest(process.env.GITHUB_TOKEN),
  base:process.env.CONFIG_BASE,registry:async()=>true,observe:async()=>({}),receipts:async()=>undefined});
const j=JSON.parse(require("fs").readFileSync(process.env.JOURNAL,"utf8")).records.find(r=>r.public.change.change_id===process.argv[2]);
p.submit(j.public.change,{baseline:j.baseline,baseRevision:j.baseRevision}).then(x=>console.log(x.pr_url));' \
  "$root/flows/demonstrator/governed-publisher.cjs" "$id")
check "retry of the same change_id returns the same PR" "$pr" "$again"
check "one PR for the change_id" 1 "$(gh api "repos/$repo/pulls?state=all&head=Fune5tiAtlas:config/zt45/$id" --jq length)"
r=$(cmd observer config-status "{\"change_id\":\"$id\"}")
check "open PR is not verified" review "$(field .data.progress "$r")"
reconcile
check "unapproved PR not merged" open "$(gh api "repos/$repo/pulls/${pr##*/}" --jq .state)"
check "running policy unchanged while in review" "true v1" "$(field '"\(.allow) \(.bundle_revision)"' "$(decide in-review)")"
approve "$pr"
done1=$(until_settled "$id")
check "change verified by read-back" "verified true" "$(field '"\(.data.progress) \(.data.readBack.matched)"' "$done1")"
change_row change-verified "$done1"
check "guard outcome after the change" "false m3-scope-withdrawn v2" "$(field '"\(.allow) \(.rule_id) \(.bundle_revision)"' "$(decide after-change)")"

rev=$(cmd operator config-revert "{\"change_id\":\"$id\"}")
rid=$(field .data.change.change_id "$rev"); change_row revert "$rev"
check "revert submitted as a PR" "200 review" "$(field '"\(.status) \(.data.progress)"' "$rev")"
approve "$(field .data.change.pr_url "$rev")"
done2=$(until_settled "$rid")
check "revert rolled back by read-back" "rolled-back true" "$(field '"\(.data.progress) \(.data.readBack.matched)"' "$done2")"
change_row revert-rolled-back "$done2"
check "guard outcome after the revert equals the baseline" "true m3-report-summary v1" "$(field '"\(.allow) \(.rule_id) \(.bundle_revision)"' "$(decide after-revert)")"

# Stale baseline: a verified change, then the config branch moves outside the workflow.
c=$(cmd operator config-submit "$(policy "$V2" v2)"); cid=$(field .data.change.change_id "$c"); change_row stale-change "$c"
approve "$(field .data.change.pr_url "$c")"
check "second change verified" verified "$(field .data.progress "$(until_settled "$cid")")"
head=$(gh api "repos/$repo/git/ref/heads/$base" --jq .object.sha)
gh api -X PUT "repos/$repo/contents/demonstrator/drift/$(date -u +%Y%m%dT%H%M%SZ).md" -f branch="$base" \
  -f message='Change the config branch outside the workflow (stale-baseline check)' \
  -f content="$(printf 'out-of-band edit at %s\n' "$(date -u +%FT%TZ)" | base64)" --jq .commit.sha >> "$out/drift.txt"
r=$(cmd operator config-revert "{\"change_id\":\"$cid\"}" || true)
check "revert on a moved baseline refused" "422 CFG-BASELINE-CHANGED" "$(field '"\(.status) \(.code)"' "$r")"
# Restore the original policy with a new reviewed change.
d=$(cmd operator config-submit "$(policy "$V1" v1)"); did=$(field .data.change.change_id "$d"); change_row restore "$d"
approve "$(field .data.change.pr_url "$d")"
check "restore verified" verified "$(field .data.progress "$(until_settled "$did")")"
check "guard outcome restored" "true m3-report-summary v1" "$(field '"\(.allow) \(.rule_id) \(.bundle_revision)"' "$(decide final)")"
echo "base head before drift: $head" >> "$out/drift.txt"
echo "failures: $failures" | tee -a "$out/verdict.txt"
exit "$failures"
