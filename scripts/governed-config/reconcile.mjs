// The deployment side of IF-06 on the local demonstrator, separate from the ORCE adapter:
//   1. merges an open config PR only when it changes exactly one mapped file with a valid value for
//      a consumer this cluster runs, was never closed or reopened, carries an effective approval by
//      someone other than its author on its head commit, and its head is one commit on the current
//      config branch head. The merge is a fast-forward of the config branch to that head
//      (PATCH ref, force false): GitHub refuses it if the branch moved, so the reviewed baseline is
//      the one merged onto. Otherwise the PR is closed.
//   2. deploys the config branch head when it is an approved, fast-forwarded config PR's head without
//      a receipt, and only then writes the receipt {change_id, revision} the adapter's status() reads.
// One pass per run. ponytail: run one reconciler at a time (no cross-process lock).
//   GITHUB_TOKEN=<fork writer> KUBECONFIG=<kind> node scripts/governed-config/reconcile.mjs
// CONSUMER names the module that maps files to settings and applies them (default ./kind.cjs, the
// kind clusters; ./local.cjs for the local services of scripts/governed-config/local-up.sh).
// CONFIG_PREFIX is the head-branch prefix, APPROVERS the comma list of the only logins whose approval
// counts (required).
import {createRequire} from 'node:module';
const require = createRequire(import.meta.url);
const {githubRequest, approved:approvedBy, listAll, REPO} = require('../../flows/demonstrator/governed-publisher.cjs');
const kind = require(process.env.CONSUMER || './kind.cjs');

const BASE = process.env.CONFIG_BASE || 'config/zt45-local';
const PREFIX = process.env.CONFIG_PREFIX || 'config/zt45/';
// A consumer can fix its own approver list and refuse another; the default takes the env list.
const APPROVERS = typeof kind.approversFrom === 'function' ? kind.approversFrom(process.env.APPROVERS) :
  (process.env.APPROVERS || '').split(',').filter(x => x.trim());
// Logins whose approval this deployment does not accept (EXCLUDED_REVIEWERS, comma-separated).
const excluded = (process.env.EXCLUDED_REVIEWERS || '').split(',').filter(Boolean);
const approved = (pr, reviews, events) => approvedBy(pr, reviews, events, excluded, APPROVERS);
if (!/^config\/[a-z0-9-]+$/.test(BASE) || !/^config\/[a-z0-9-]+\/$/.test(PREFIX)) throw Error('CFG-PUBLISHER-CONFIG');
// On a public repository any account can approve a pull request, so the reviewers are always named.
if (!APPROVERS.length) throw Error('CFG-NO-REVIEWERS');
const gh = githubRequest(process.env.GITHUB_TOKEN);
const r = (m, p, b) => gh(m, `/repos/${REPO}${p}`, b);
const all = p => listAll(r, p);
const log = (event, detail) => console.log(JSON.stringify({at:new Date().toISOString(), event, ...detail}));
const ours = pr => pr.base.ref === BASE && pr.head.ref.startsWith(PREFIX) && pr.head.repo?.full_name === REPO;
const idOf = pr => pr.head.ref.slice(PREFIX.length);
const pulls = async state => (await all(`/pulls?state=${state}&base=${BASE}`)).filter(ours);
const reviewsOf = pr => all(`/pulls/${pr.number}/reviews`);
const decoded = f => JSON.parse(Buffer.from(f.content, 'base64').toString('utf8'));

// The single mapped file a PR modifies, as [kind, target, path], for a consumer this deployment runs.
async function mapped(pr) {
  const files = await all(`/pulls/${pr.number}/files`);
  if (files.length !== 1 || files[0].status !== 'modified') return undefined;
  const setting = kind.mapped(files[0].filename);
  return setting && [...setting, files[0].filename];
}
// Never closed (before a merge) or reopened, one commit on its baseline, and the decision at merge.
async function eligible(pr) {
  const events = await all(`/issues/${pr.number}/events`);
  if (events.some(e => e.event === 'reopened' || (e.event === 'closed' && (!pr.merged_at || e.created_at < pr.merged_at)))) return false;
  const built = await r('GET', `/git/commits/${pr.head.sha}`);
  return built.parents.length === 1 && approved(pr, await reviewsOf(pr), events);
}
const valid = async (setting, value) => await kind.valid(setting[0], setting[1], value) === true;
async function close(pr, code) {
  await r('POST', `/issues/${pr.number}/comments`, {body:`Closed by the reconciler: ${code}.`});
  await r('PATCH', `/pulls/${pr.number}`, {state:'closed'});
  log('closed', {pr:pr.number, code});
}

let mergedNow = false;
for (const pr of await pulls('open')) {
  // Already fast-forwarded (an earlier pass stopped before GitHub marked it merged): leave it to settle;
  // the merged-PR checks below decide about deployment.
  if ((await r('GET', `/git/ref/heads/${BASE}`)).object.sha === pr.head.sha) { log('awaiting-merged-flag', {pr:pr.number}); mergedNow = true; continue; }
  if (!approved(pr, await reviewsOf(pr), await all(`/issues/${pr.number}/events`))) {
    log('awaiting-approval', {pr:pr.number}); continue;
  }
  if (!await eligible(pr)) { await close(pr, 'CFG-REVIEW-REJECTED'); continue; }
  const target = await mapped(pr);
  if (!target) { await close(pr, 'CFG-UNMAPPED-FILES'); continue; }
  if (!await valid(target, decoded(await r('GET', `/contents/${target[2]}?ref=${pr.head.sha}`)))) { await close(pr, 'CFG-VALUE-INVALID'); continue; }
  // The reviewed baseline must be the branch head now; the ref update below is then a fast-forward
  // GitHub refuses (422) if the branch moves in between. ponytail: no compare-and-swap on refs, so a
  // force-push rewinding the branch in that window is not caught; only the reconciler writes it.
  const head = (await r('GET', `/git/ref/heads/${BASE}`)).object.sha;
  if ((await r('GET', `/git/commits/${pr.head.sha}`)).parents[0]?.sha !== head) { await close(pr, 'CFG-BASELINE-CHANGED'); continue; }
  try {
    await r('PATCH', `/git/refs/heads/${BASE}`, {sha:pr.head.sha, force:false});   // fast-forward only
  } catch (e) {
    if (e.status === 422) { await close(pr, 'CFG-BASELINE-CHANGED'); continue; }
    throw e;
  }
  log('merged', {pr:pr.number, head:pr.head.sha});
  mergedNow = true;
}

// The deployed revision is the config branch head. Every merge is a fast-forward of one reviewed
// commit, so the head holds the newest state; only the PR whose head it is gets applied. An older
// merge without a receipt is superseded, never re-applied. ponytail: a cluster runs one consumer
// (CONSUMERS), so the head PR's file is that cluster's whole state; a superseded change can only
// arise out of band (the workflow lock admits one change at a time) and stays `merged` until the
// approved recovery procedure (docs/governed-config.md, durable publication state). GitHub marks a fast-forwarded PR merged
// shortly after the ref moves.
const head = (await r('GET', `/git/ref/heads/${BASE}`)).object.sha;
let pr;
for (let i = 0; i < (mergedNow ? 15 : 1) && !pr; i++) {
  pr = (await pulls('closed')).find(p => p.merged_at && p.head.sha === head);
  if (!pr && mergedNow) await new Promise(done => setTimeout(done, 2000));
}
if (!pr) log('head-not-a-config-pr', {head});
else if (!await kind.receipts(idOf(pr))) {
  const id = idOf(pr), target = await mapped(pr);
  const value = target && decoded(await r('GET', `/contents/${target[2]}?ref=${head}`));
  if (pr.merge_commit_sha !== head) log('refused-not-fast-forward', {pr:pr.number});
  else if (!await eligible(pr)) log('refused-ineligible-merge', {pr:pr.number});
  else if (!target) log('refused-unmapped-files', {pr:pr.number});
  else if (!await valid(target, value)) log('refused-invalid-value', {pr:pr.number});
  else {
    try {
      await kind.apply(target[0], target[1], value);
      const receipt = {change_id:id, revision:head,
        ...(target[0] === 'trust-zone' && value.framework ? {framework:value.framework, uuid:value.uuid} : {})};
      kind.writeReceipt(receipt);
      log('applied', {pr:pr.number, ...receipt, value});
    } catch (e) { log('apply-failed', {pr:pr.number, error:e.message}); }
  }
}
