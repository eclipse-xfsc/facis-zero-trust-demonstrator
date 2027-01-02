# shellcheck shell=bash
# Sourced by the IF-06 proofs: wait for a human approval on GitHub; never approve.
# Needs repo, out, here and GITHUB_TOKEN set by the caller.
export EXCLUDED_REVIEWERS=${EXCLUDED_REVIEWERS:-Fune5ti}   # the reconciler refuses their approvals too
await_approval() { # PR URL: wait until the effective decision on the exact head is an approval by a
  # human other than the author, outside EXCLUDED_REVIEWERS and, when APPROVERS is set, in it (the
  # reconciler's own merge gate).
  local n=${1##*/} deadline=$(($(date +%s) + ${APPROVAL_WAIT:-3600})) who
  echo "APPROVAL NEEDED: $1 (waiting up to $(( ${APPROVAL_WAIT:-3600} / 60 )) min, from $(date -u +%FT%TZ))" | tee -a "$out/approvals-awaited.txt"
  # REQUEST_REVIEWER: a collaborator asked for the review through GitHub's review request.
  [ -z "${REQUEST_REVIEWER:-}" ] || gh api -X POST "repos/$repo/pulls/$n/requested_reviewers" -f "reviewers[]=$REQUEST_REVIEWER" --jq '.requested_reviewers[].login' >/dev/null || true
  while [ "$(date +%s)" -lt "$deadline" ]; do
    who=$(node -e '
const m=require(process.argv[1]);const r=m.githubRequest(process.env.GITHUB_TOKEN);const R="/repos/"+m.REPO;const n=process.argv[2];
const ex=(process.env.EXCLUDED_REVIEWERS||"").split(",");const only=process.env.APPROVERS?process.env.APPROVERS.split(","):undefined;
(async()=>{const pr=await r("GET",R+"/pulls/"+n);
const reviews=await m.listAll(r,R+"/pulls/"+n+"/reviews");const events=await m.listAll(r,R+"/issues/"+n+"/events");
const eff=m.approvers(pr,reviews,events,ex,only);const row=x=>({id:x.id,reviewer:x.user?.login,type:x.user?.type,state:x.state,commit_id:x.commit_id,submitted_at:x.submitted_at});
if(eff.length)console.log(JSON.stringify({pr:Number(n),head:pr.head.sha,approved_by:eff.map(row),reviews:reviews.map(row)}));})();' \
      "$here/../../flows/demonstrator/governed-publisher.cjs" "$n" || true)
    if [ -n "$who" ]; then
      echo "$who" >> "$out/approvals.jsonl"   # the paged review list the decision was taken on
      echo "approved: $1 by $(jq -r '[.approved_by[].reviewer] | join(",")' <<<"$who")" | tee -a "$out/approvals-awaited.txt"
      return 0
    fi
    sleep 30
  done
  echo "no approval within the wait for $1; stopped before merge" | tee -a "$out/approvals-awaited.txt"
  exit 3
}
