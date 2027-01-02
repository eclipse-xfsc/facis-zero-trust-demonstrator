'use strict';
// Server-only IF-06 publisher adapter (docs/governed-config.md, "Adapter required from the
// publishing team"). Its only write is a pull request on the team fork's config branch. It never
// merges, deploys or publishes: a separate reconciler (scripts/governed-config/reconcile.mjs)
// merges an approved PR and applies it, and writes the receipt this adapter reads.
const REPO = 'Fune5tiAtlas/facis-zero-trust-demonstrator';   // ponytail: one allow-listed fork
const PREFIX = 'config/zt45/';                                 // one head branch per change_id
const FILES = {'trust-zone':() => 'demonstrator/config/trust-zone.json',
  'policy-ref':target => `demonstrator/config/policy-${target}.json`};
// The other kinds keep their whole payload in one file per kind and target.
for (const k of ['protected-resource', 'participant-backend', 'mock-replacement', 'attestation-procedure', 'dns-record'])
  FILES[k] = target => `demonstrator/config/${k}-${target}.json`;
const sha = v => typeof v === 'string' && /^[0-9a-f]{40}$/.test(v);

// request(method, path, body) -> parsed JSON; throws an Error with .status on HTTP failure.
function githubRequest(token, api = 'https://api.github.com') {
  return async (method, path, body) => {
    const res = await fetch(api + path, {method, signal:AbortSignal.timeout(8000), headers:{
      authorization:`Bearer ${token}`, accept:'application/vnd.github+json',
      'x-github-api-version':'2022-11-28', ...(body ? {'content-type':'application/json'} : {})},
      body:body ? JSON.stringify(body) : undefined});
    if (!res.ok) throw Object.assign(Error(`github ${res.status}`), {status:res.status});
    return res.status === 204 ? null : res.json();
  };
}

// Every item of a paged GitHub list. Fails closed past 10 pages rather than decide on a part.
async function listAll(request, path) {
  const items = [];
  for (let page = 1; page <= 10; page++) {
    const batch = await request('GET', `${path}${path.includes('?') ? '&' : '?'}per_page=100&page=${page}`);
    items.push(...batch);
    if (batch.length < 100) return items;
  }
  throw Error('CFG-HISTORY-TOO-LONG');
}

// The effective decision of each reviewer other than the author is their latest approval or
// change request. It counts when at least one approves the head commit and nobody's latest decision
// requests changes. For a merged PR only reviews submitted before the merge count, and a review
// dismissed at or after the merge fails closed: its state at the merge is no longer known.
// excluded: logins whose approval this deployment does not accept; an approval also counts only
// from a human account (type User). only: when given, the only logins whose approval counts (the
// deployment's independent reviewers). Change requests block whoever makes them.
function approved(pr, reviews, events = [], excluded = [], only = undefined) {
  return approvers(pr, reviews, events, excluded, only).length > 0;
}
// The approving reviews the decision rests on: the effective approvals of eligible humans on the
// head commit, or none when the decision is not an approval.
function approvers(pr, reviews, events = [], excluded = [], only = undefined) {
  const merged = pr.merged_at;
  const barred = excluded.map(x => x.trim().toLowerCase());
  const named = only?.map(x => x.trim().toLowerCase());
  const dismissedAt = new Map(events.filter(e => e.event === 'review_dismissed')
    .map(e => [e.dismissed_review?.review_id, e.created_at]));
  const latest = new Map();
  for (const r of reviews) {
    if (!r.user?.login || r.user.login === pr.user.login) continue;
    if (merged && r.submitted_at === merged) return [];   // same second as the merge: order unknown
    if (merged && !(r.submitted_at && r.submitted_at < merged)) continue;   // the decision at merge time
    if (merged && r.state === 'DISMISSED' && !(dismissedAt.get(r.id) < merged)) return [];
    if (!['APPROVED', 'CHANGES_REQUESTED', 'DISMISSED'].includes(r.state)) continue;
    latest.set(r.user.login, r);   // GitHub lists reviews oldest first
  }
  const decisions = [...latest.values()];
  if (decisions.some(r => r.state === 'CHANGES_REQUESTED')) return [];
  return decisions.filter(r => r.state === 'APPROVED' && r.commit_id === pr.head.sha && r.user.type === 'User' &&
    !barred.includes(r.user.login.toLowerCase()) && (!named || named.includes(r.user.login.toLowerCase())));
}

// kinds: the kinds this deployment has a running consumer for; others are refused before any PR.
function createGovernedPublisher({request, repo = REPO, base, prefix = PREFIX, registry, observe, receipts, journal, kinds = Object.keys(FILES), excludedReviewers = [], approvers:only}) {
  if (repo !== REPO || typeof base !== 'string' || !/^config\/[a-z0-9-]+$/.test(base) || !/^config\/[a-z0-9-]+\/$/.test(prefix) ||
      [request, registry, observe, receipts].some(f => typeof f !== 'function')) throw Error('CFG-PUBLISHER-CONFIG');
  const owner = repo.split('/')[0];
  const r = (method, path, body) => request(method, `/repos/${repo}${path}`, body);
  const path = change => (kinds.includes(change.kind) && FILES[change.kind]?.(change.target)) || (() => { throw Error('CFG-UNSUPPORTED-KIND'); })();
  const head = async branch => (await r('GET', `/git/ref/heads/${branch}`)).object.sha;
  async function file(change, ref) {
    const f = await r('GET', `/contents/${path(change)}?ref=${ref}`);
    return {blob:f.sha, value:JSON.parse(Buffer.from(f.content, 'base64').toString('utf8'))};
  }
  async function pull(id) {
    const list = await r('GET', `/pulls?state=all&head=${owner}:${prefix}${id}&base=${base}`);
    if (list.length > 1) throw Error('CFG-DUPLICATE-PR');   // must never happen; refuse to guess
    return list[0];
  }
  // The file holds the declared configuration; the TRAIN entry identity stays with the selection.
  function declared(change, value) {
    if (change.kind === 'trust-zone') {
      // The selection is a consumer setting, not a TRAIN entry (docs/governed-config.md): an entry
      // identity is optional, but never half of one.
      const baseline = {kind:'trust-zone', target:value.zone, payload:{zone:value.zone}};
      if (value.framework === undefined && value.uuid === undefined) return {baseline};
      if (typeof value.framework !== 'string' || typeof value.uuid !== 'string') throw Error('CFG-TRAIN-MAPPING-MISSING');
      return {baseline, framework:value.framework, uuid:value.uuid};
    }
    if (change.kind === 'policy-ref') return {baseline:{kind:'policy-ref', target:change.target, payload:{bundle:value.bundle, revision:value.revision}}};
    return {baseline:{kind:change.kind, target:change.target, payload:value}};
  }
  return {
    journal,
    async validate(change) {
      const baseRevision = await head(base);
      const {baseline, ...identity} = declared(change, (await file(change, baseRevision)).value);
      // The declared baseline must be what is running, or a revert could restore a value nobody started from.
      const seen = await this.readBack(baseline);
      if (JSON.stringify(seen.effective) !== JSON.stringify(baseline) ||
          seen.framework !== identity.framework || seen.uuid !== identity.uuid) throw Error('CFG-BASELINE-NOT-RUNNING');
      const out = {json_schema:true, shacl:true, baseline, baseRevision, ...identity};   // no shapes for these kinds
      if (change.kind === 'policy-ref') out.registry = await registry(change.payload.bundle, change.payload.revision) === true;
      return out;
    },
    // Exactly one PR per change_id: the head branch is named by it, so a retry after a lost
    // acknowledgement finds the same branch and PR instead of opening another.
    async submit(change, context) {
      const id = change.change_id, branch = prefix + id;
      const existing = await pull(id);
      if (existing) return {change_id:id, pr_url:existing.html_url};
      if (!sha(context.baseRevision)) throw Error('CFG-BASELINE-INVALID');
      let at;
      try { at = await head(branch); } catch (e) {
        if (e.status !== 404) throw e;
        await r('POST', '/git/refs', {ref:`refs/heads/${branch}`, sha:context.baseRevision});
        at = context.baseRevision;
      }
      if (at === context.baseRevision) {
        const {blob, value} = await file(change, context.baseRevision);
        if (JSON.stringify(declared(change, value).baseline) !== JSON.stringify(context.baseline)) throw Error('CFG-BASELINE-CHANGED');
        const next = change.kind === 'trust-zone' ?
          {zone:change.payload.zone, ...(context.framework ? {framework:context.framework, uuid:context.uuid} : {})} : change.payload;
        await r('PUT', `/contents/${path(change)}`, {branch, sha:blob,
          message:`Set ${change.kind} ${change.target} for change ${id}`,
          content:Buffer.from(JSON.stringify(next, null, 2) + '\n').toString('base64')});
      } else {
        // Our own earlier, interrupted attempt: one commit on the expected baseline.
        const c = await r('GET', `/git/commits/${at}`);
        if (c.parents.length !== 1 || c.parents[0].sha !== context.baseRevision || !c.message.includes(id)) throw Error('CFG-BRANCH-FOREIGN');
      }
      try {
        const pr = await r('POST', '/pulls', {head:branch, base, title:`Configuration change ${id}`,
          body:`IF-06 change_id: ${id}\nkind: ${change.kind}\ntarget: ${change.target}` +
            (context.reverts ? `\nreverts: ${context.reverts}` : '') + '\n\nMerged only by the reconciler after an approval by another reviewer.'});
        return {change_id:id, pr_url:pr.html_url};
      } catch (e) {
        const again = e.status === 422 && await pull(id);
        if (again) return {change_id:id, pr_url:again.html_url};
        throw e;
      }
    },
    // Reads only. An open PR is review; merged needs the reconciler's receipt for that merge
    // commit before it is published. No PR yet is unknown, never rejected.
    async status(id) {
      const pr = await pull(id);
      if (!pr) throw Error('CFG-SUBMISSION-UNKNOWN');
      const out = {change_id:id, pr_url:pr.html_url};
      if (pr.state === 'open') return {...out, status:'review'};
      if (!pr.merged_at) return {...out, status:'rejected'};
      if (!approved(pr, await listAll(r, `/pulls/${pr.number}/reviews`), await listAll(r, `/issues/${pr.number}/events`), excludedReviewers, only)) {
        throw Error('CFG-MERGED-WITHOUT-APPROVAL');
      }
      const receipt = await receipts(id);
      if (!receipt || receipt.change_id !== id || receipt.revision !== pr.merge_commit_sha) return {...out, status:'merged'};
      return {...out, status:'published', receipt};
    },
    // The running system's answer, never the request: observe() asks the consumer itself.
    async readBack(change) {
      const seen = await observe(change.kind, change.target);
      const target = change.kind === 'trust-zone' ? seen.payload.zone : change.target;
      return {effective:{kind:change.kind, target, payload:seen.payload},
        ...(seen.framework !== undefined ? {framework:seen.framework, uuid:seen.uuid} : {})};
    }
  };
}

module.exports = {createGovernedPublisher, githubRequest, approved, approvers, listAll, REPO, PREFIX, FILES};
