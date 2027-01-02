// Checks a local-proof.sh output folder against GitHub and the deployment receipts, per change and
// per revert: the qualifying review on the merged head by an expected approver (never the author,
// never anyone outside the list), the merge commit equal to the deployment receipt, the settled
// progress, and the observed value after the change and after the revert.
// The expected scope is explicit: each named class needs a settled change and revert, and the
// observations must equal the baseline (local.cjs SETTINGS), the change (CHANGES) and the baseline again.
// Approvers: local.cjs APPROVERS only, under the environment the reconciler accepts (approversFrom).
//   GITHUB_TOKEN=... LOCAL_RUN=<dir> node check-evidence.mjs <out dir> <receipts.json> <class,...>
// Prints one PASS/FAIL line per check; exit status is the number of failures.
import fs from 'node:fs';
import path from 'node:path';
import {createRequire} from 'node:module';

const require = createRequire(import.meta.url);
const {approved, listAll} = require('../../flows/demonstrator/governed-publisher.cjs');
const {approversFrom, SETTINGS, CHANGES} = require('./local.cjs');
const [out, receiptsFile, list] = process.argv.slice(2);
const expected = approversFrom(process.env.APPROVERS), classes = list.split(',');
const REPO = 'Fune5tiAtlas/facis-zero-trust-demonstrator';
const gh = p => fetch(`https://api.github.com/repos/${REPO}${p}`, {headers:{authorization:`Bearer ${process.env.GITHUB_TOKEN}`,
  accept:'application/vnd.github+json'}}).then(r => r.json());
const tsv = f => { const [h, ...rows] = fs.readFileSync(path.join(out, f), 'utf8').trim().split('\n').map(l => l.split('\t'));
  return rows.map(r => Object.fromEntries(h.map((k, i) => [k, r[i]]))); };
const receipts = JSON.parse(fs.readFileSync(receiptsFile, 'utf8'));
let failures = 0;
const check = (name, ok, detail) => { console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}: ${detail}`); if (!ok) failures++; };

// The last settled row per step (a step resumed after an interruption is settled again).
const settled = new Map(tsv('change-to-PR.tsv').filter(r => r.step.endsWith('settled') && r.change_id !== 'null').map(r => [r.step, r]));
for (const c of classes) for (const step of [`${c} change settled`, `${c} revert settled`])
  check(`${step} present`, settled.has(step), settled.get(step)?.pr_url ?? 'missing');
for (const row of [...settled.values()].filter(r => classes.includes(r.step.split(' ')[0]))) {
  const n = row.pr_url.split('/').pop();
  const pr = await gh(`/pulls/${n}`), reviews = await listAll((m, p) => gh(p), `/pulls/${n}/reviews`),
    events = await listAll((m, p) => gh(p), `/issues/${n}/events`);
  const effective = new Map();
  for (const r of reviews) if (r.submitted_at < pr.merged_at && ['APPROVED', 'CHANGES_REQUESTED', 'DISMISSED'].includes(r.state) &&
    r.user.login !== pr.user.login) effective.set(r.user.login, r);
  const approvers = [...effective.values()].filter(r => r.state === 'APPROVED' && r.commit_id === pr.head.sha).map(r => r.user.login);
  const receipt = receipts[row.change_id];
  check(`${row.step} PR #${n}`, row.progress === (row.step.includes('revert') ? 'rolled-back' : 'verified'), `progress ${row.progress}`);
  check(`${row.step} PR #${n} review`, approved(pr, reviews, events, [], expected) && approvers.length > 0 && approvers.every(a => expected.includes(a)) &&
    [...effective.keys()].every(a => expected.includes(a)),
    `approved on head ${pr.head.sha.slice(0, 8)} before merge by ${approvers.join(',') || 'nobody'}; decisions before merge from ${[...effective.keys()].join(',')}; author ${pr.user.login}`);
  check(`${row.step} PR #${n} receipt`, Boolean(pr.merged_at) && receipt?.revision === pr.merge_commit_sha && row.receipt_revision === pr.merge_commit_sha,
    `merge ${pr.merge_commit_sha?.slice(0, 8)}, receipt ${receipt?.revision?.slice(0, 8)}`);
}
const obs = tsv('journey-before-after-revert.tsv');
const same = (a, b) => a !== undefined && JSON.stringify(JSON.parse(a)) === JSON.stringify(b);
for (const setting of Object.keys(SETTINGS).filter(k => classes.includes(k.split('/')[0]))) {
  // The last observation per label (a resumed step observes again).
  const of = label => obs.filter(o => o.setting === setting && o.label === label).map(o => o.observed).at(-1);
  const [base, after, back] = ['baseline', 'after-change', 'after-revert'].map(of);
  check(`${setting} observed`, same(base, SETTINGS[setting]) && same(after, CHANGES[setting]) && same(back, SETTINGS[setting]),
    `baseline ${base}, after change ${after} (deployed ${JSON.stringify(CHANGES[setting])}), after revert ${back}`);
}
console.log(`approver list: ${expected.join(',')}`);
process.exit(failures);
