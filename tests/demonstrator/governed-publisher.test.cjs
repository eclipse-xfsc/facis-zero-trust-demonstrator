'use strict';
// The IF-06 publisher adapter against an in-memory GitHub, driven through the governed workflow.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {sources} = require('./auth-fixture.cjs');
const {createGovernedPublisher, approved, listAll, REPO, PREFIX} = require('../../flows/demonstrator/governed-publisher.cjs');
const validate = new Function('nodeUrl','crypto','https','node','context','global','Buffer',
  sources.standalone + '\nreturn validateConfigChange;')(
  require('node:url'),crypto,{}, {status(){}}, {}, {set(){}}, Buffer);
const operator = {role:'ztd-operator',claims:{preferred_username:'operator-fixture'}};
const observer = {role:'ztd-observer',claims:{preferred_username:'observer-fixture'}};
const BASE = 'config/zt45-local';
const ZONE_FILE = 'demonstrator/config/trust-zone.json', POLICY_FILE = 'demonstrator/config/policy-guard-b.json';
const ident = {framework:'facis-ztd.local', uuid:'5b0e3f0c-6c1e-4a52-9a43-1f1f4b8f2a10'};

// Minimal GitHub: refs, commits with whole-tree file maps, pulls, reviews.
function fakeGitHub() {
  const hash = x => crypto.createHash('sha1').update(JSON.stringify(x)).digest('hex');
  const commits = new Map(), refs = new Map(), pulls = [], reviews = new Map(), events = new Map(), calls = [];
  const commit = (parent, files, message) => {
    const s = hash({parent, files, message, n:commits.size});
    commits.set(s, {parents:parent ? [{sha:parent}] : [], files, message});
    return s;
  };
  const enc = v => JSON.stringify(v, null, 2) + '\n';
  refs.set(BASE, commit(null, {[ZONE_FILE]:enc({zone:'zone-a', ...ident}),
    [POLICY_FILE]:enc({bundle:'registry.local/tsa-bundles@sha256:' + '1'.repeat(64), revision:'v1'})}, 'init'));
  const fail = status => { throw Object.assign(Error('gh ' + status), {status}); };
  const gh = {commits, refs, pulls, reviews, events, calls, commit, enc,
    merge(pr, by = 'Fune5tiAtlas') {
      const c = commits.get(pr.head.sha);
      const m = commit(refs.get(BASE), c.files, 'Merge ' + pr.head.ref);
      refs.set(BASE, m);
      Object.assign(pr, {state:'closed', merged_at:new Date(Date.now() + 1000).toISOString(), merge_commit_sha:m, merged_by:{login:by}});
      return m;
    },
    async request(method, path, body) {
      calls.push(method + ' ' + path);
      const p = path.replace(`/repos/${REPO}`, '');
      let m;
      if (method === 'GET' && (m = p.match(/^\/git\/ref\/heads\/(.+)$/))) return refs.has(m[1]) ? {object:{sha:refs.get(m[1])}} : fail(404);
      if (method === 'GET' && (m = p.match(/^\/git\/commits\/(\w+)$/))) return commits.get(m[1]);
      if (method === 'GET' && (m = p.match(/^\/contents\/(.+)\?ref=(\w+)$/))) {
        const content = commits.get(m[2])?.files[m[1]] ?? fail(404);
        return {sha:hash(content), content:Buffer.from(content).toString('base64')};
      }
      if (method === 'POST' && p === '/git/refs') {
        const name = body.ref.replace('refs/heads/', '');
        if (refs.has(name)) fail(422);
        refs.set(name, body.sha);
        return {};
      }
      if (method === 'PUT' && (m = p.match(/^\/contents\/(.+)$/))) {
        const at = refs.get(body.branch), files = commits.get(at).files;
        if (hash(files[m[1]]) !== body.sha) fail(409);
        refs.set(body.branch, commit(at, {...files, [m[1]]:Buffer.from(body.content, 'base64').toString()}, body.message));
        return {};
      }
      if (method === 'GET' && p.startsWith('/pulls?')) {
        const q = new URLSearchParams(p.slice(7));
        return pulls.filter(pr => `Fune5tiAtlas:${pr.head.ref}` === q.get('head') && pr.base.ref === q.get('base'));
      }
      if (method === 'POST' && p === '/pulls') {
        if (pulls.some(pr => pr.head.ref === body.head && pr.state === 'open')) fail(422);
        const pr = {number:pulls.length + 1, state:'open', merged_at:null, user:{login:'Fune5tiAtlas'},
          head:{ref:body.head, sha:refs.get(body.head)}, base:{ref:body.base}, body:body.body,
          html_url:`https://github.com/${REPO}/pull/${pulls.length + 1}`};
        pulls.push(pr);
        return pr;
      }
      if (method === 'GET' && (m = p.match(/^\/pulls\/(\d+)\/reviews(?:\?.*)?$/))) return reviews.get(Number(m[1])) || [];
      if (method === 'GET' && (m = p.match(/^\/issues\/(\d+)\/events(?:\?.*)?$/))) return events.get(Number(m[1])) || [];
      throw Error('unexpected ' + method + ' ' + path);
    }
  };
  return gh;
}

function setup() {
  const gh = fakeGitHub();
  const running = {zone:'zone-a', policy:{bundle:'registry.local/tsa-bundles@sha256:' + '1'.repeat(64), revision:'v1'}};
  const receipts = new Map();
  const bundles = new Set([`registry.local/tsa-bundles@sha256:${'1'.repeat(64)} v1`, `registry.local/tsa-bundles@sha256:${'2'.repeat(64)} v2`]);
  const publisher = createGovernedPublisher({request:gh.request, base:BASE,
    registry:async (bundle, revision) => bundles.has(bundle + ' ' + revision),
    receipts:async id => receipts.get(id),
    observe:async kind => kind === 'trust-zone' ? {payload:{zone:running.zone}, ...ident} : {payload:{...running.policy}}});
  let locked = false;
  const make = () => require('../../flows/demonstrator/governed-config.js');
  return {gh, running, receipts, publisher, make, lock:{
    begin() { if (locked) return null; locked = true; return () => { locked = false; }; },
    get held() { return locked; }}};
}
async function flowOf(s) {
  const {createGovernedConfig} = await import('../../flows/demonstrator/governed-config.js');
  return createGovernedConfig({provider:s.publisher, validate, fixtureOnly:true,
    randomUUID:() => crypto.randomUUID(), beginPublication:() => s.lock.begin()});
}
const zone = z => ({kind:'trust-zone', target:z, payload:{zone:z}});
const pr = (s, r) => s.gh.pulls.find(p => p.head.ref === PREFIX + r.data.change.change_id);
const approve = (s, p, login = 'lfortes-dev', state = 'APPROVED') =>
  s.gh.reviews.set(p.number, [...(s.gh.reviews.get(p.number) || []), {state, commit_id:p.head.sha, user:{login, type:'User'}, submitted_at:new Date().toISOString()}]);
// What the reconciler does after an approved merge: apply, then write the receipt.
function deploy(s, r, effect) {
  const p = pr(s, r);
  effect();
  s.receipts.set(r.data.change.change_id, {change_id:r.data.change.change_id, revision:p.merge_commit_sha,
    ...(r.data.change.kind === 'trust-zone' ? ident : {})});
}
const status = (f, r, who = observer) => f.command('config-status', {change_id:r.data.change.change_id}, who);

test('the adapter is bound to the allow-listed fork and a config branch', () => {
  const ok = {request:async () => {}, registry:async () => true, observe:async () => ({}), receipts:async () => null};
  assert.throws(() => createGovernedPublisher({...ok, base:'main'}));
  assert.throws(() => createGovernedPublisher({...ok, base:BASE, repo:'eclipse-xfsc/facis-zero-trust-demonstrator'}));
  assert.ok(createGovernedPublisher({...ok, base:BASE}));
});

test('zone change: PR open and merged cannot verify; approved, deployed and observed can; revert restores', async () => {
  const s = setup(), f = await flowOf(s);
  const sub = await f.command('config-submit', zone('zone-b'), operator);
  assert.equal(sub.status, 200);
  assert.equal(sub.data.progress, 'review');
  const p = pr(s, sub);
  assert.match(sub.data.change.pr_url, /\/pull\/1$/);
  assert.deepEqual(JSON.parse(s.gh.commits.get(p.head.sha).files[ZONE_FILE]), {zone:'zone-b', ...ident});
  assert.equal((await status(f, sub)).data.progress, 'review');
  // Desired value written to the PR and echoed nowhere else: still not verified.
  approve(s, p, 'Fune5tiAtlas');   // the author's own approval does not count
  approve(s, p);
  approve(s, p, 'rgomes-ui', 'CHANGES_REQUESTED');   // an outstanding change request blocks
  assert.equal(approved(p, s.gh.reviews.get(p.number)), false);
  approve(s, p, 'rgomes-ui');
  assert.equal(approved(p, s.gh.reviews.get(p.number)), true);
  s.gh.merge(p);
  assert.equal((await status(f, sub)).data.progress, 'merged');
  s.receipts.set(sub.data.change.change_id, {change_id:sub.data.change.change_id, revision:p.merge_commit_sha, ...ident});
  // Receipt present but the running consumer still answers zone-a.
  assert.equal((await status(f, sub)).data.progress, 'read-back-mismatch');
  assert.equal(s.lock.held, true);
  s.running.zone = 'zone-b';
  const done = await status(f, sub);
  assert.equal(done.data.progress, 'verified');
  assert.equal(done.data.readBack.matched, true);
  assert.equal(s.lock.held, false);

  const rev = await f.command('config-revert', {change_id:sub.data.change.change_id}, operator);
  assert.equal(rev.data.progress, 'review');
  const rp = pr(s, rev);
  assert.deepEqual(JSON.parse(s.gh.commits.get(rp.head.sha).files[ZONE_FILE]), {zone:'zone-a', ...ident});
  assert.equal(s.gh.commits.get(rp.head.sha).parents[0].sha, p.merge_commit_sha);
  approve(s, rp, 'rgomes-ui'); s.gh.merge(rp);
  deploy(s, rev, () => { s.running.zone = 'zone-a'; });
  assert.equal((await status(f, rev)).data.progress, 'rolled-back');
});

test('policy change: an unknown revision is refused before any PR; a known one takes effect', async () => {
  const s = setup(), f = await flowOf(s);
  const absent = await f.command('config-submit', {kind:'policy-ref', target:'guard-b',
    payload:{bundle:'registry.local/tsa-bundles@sha256:' + '2'.repeat(64), revision:'v9'}}, operator);
  assert.equal(absent.status, 422);
  assert.equal(absent.code, 'CFG-REGISTRY-INVALID');
  assert.equal(s.gh.pulls.length, 0);
  const v2 = {bundle:'registry.local/tsa-bundles@sha256:' + '2'.repeat(64), revision:'v2'};
  const sub = await f.command('config-submit', {kind:'policy-ref', target:'guard-b', payload:v2}, operator);
  assert.equal(sub.data.progress, 'review');
  const p = pr(s, sub);
  assert.deepEqual(JSON.parse(s.gh.commits.get(p.head.sha).files[POLICY_FILE]), v2);
  approve(s, p); s.gh.merge(p);
  deploy(s, sub, () => { s.running.policy = {...v2}; });
  assert.equal((await status(f, sub)).data.progress, 'verified');
});

test('a lost submit acknowledgement leaves exactly one PR for the change_id', async () => {
  const s = setup();
  const real = s.publisher.submit;
  s.publisher.submit = async (...a) => { await real(...a); throw Error('ack lost'); };
  const f = await flowOf(s);
  const sub = await f.command('config-submit', zone('zone-b'), operator);
  assert.equal(sub.status, 202);
  assert.equal(sub.data.progress, 'submission-unknown');
  assert.equal((await f.command('config-submit', zone('zone-b'), operator)).status, 409);
  assert.equal((await status(f, sub)).data.progress, 'review');
  // A provider-side retry of the same change_id finds the same PR.
  const again = await real(sub.data.change, {baseRevision:'0'.repeat(40)});
  assert.equal(again.pr_url, sub.data.change.pr_url ?? pr(s, sub).html_url);
  assert.equal(s.gh.pulls.length, 1);
});

test('observer cannot submit or revert; observer status is read-only', async () => {
  const s = setup(), f = await flowOf(s);
  for (const type of ['config-submit', 'config-revert']) {
    const r = await f.command(type, type === 'config-submit' ? zone('zone-b') : {change_id:crypto.randomUUID()}, observer);
    assert.deepEqual(r, {status:403, code:'CFG-NOT-AUTHORISED'});
  }
  assert.equal(s.gh.calls.length, 0);
  const sub = await f.command('config-submit', zone('zone-b'), operator);
  const before = s.gh.calls.length;
  await status(f, sub);
  assert.ok(s.gh.calls.slice(before).every(c => c.startsWith('GET ')));
});

test('a revert after the config branch drifted is refused with CFG-BASELINE-CHANGED', async () => {
  const s = setup(), f = await flowOf(s);
  const sub = await f.command('config-submit', zone('zone-b'), operator);
  const p = pr(s, sub);
  approve(s, p); s.gh.merge(p);
  deploy(s, sub, () => { s.running.zone = 'zone-b'; });
  assert.equal((await status(f, sub)).data.progress, 'verified');
  // Someone changes the config branch outside the workflow.
  const head = s.gh.refs.get(BASE);
  s.gh.refs.set(BASE, s.gh.commit(head, {...s.gh.commits.get(head).files}, 'out of band'));
  const rev = await f.command('config-revert', {change_id:sub.data.change.change_id}, operator);
  assert.equal(rev.status, 422);
  assert.equal(rev.code, 'CFG-BASELINE-CHANGED');
  assert.equal(s.gh.pulls.length, 1);
});

test('a read-back naming another TRAIN entry never verifies', async () => {
  const s = setup(), f = await flowOf(s);
  const sub = await f.command('config-submit', zone('zone-b'), operator);
  const p = pr(s, sub);
  approve(s, p); s.gh.merge(p);
  deploy(s, sub, () => { s.running.zone = 'zone-b'; });
  s.publisher.readBack = async c => ({effective:c, framework:ident.framework, uuid:crypto.randomUUID()});
  assert.equal((await status(f, sub)).data.progress, 'read-back-mismatch');
});

test('a merge without a prior approval never publishes, even if approved afterwards', async () => {
  const s = setup(), f = await flowOf(s);
  const sub = await f.command('config-submit', zone('zone-b'), operator);
  const p = pr(s, sub);
  s.gh.merge(p);
  s.receipts.set(sub.data.change.change_id, {change_id:sub.data.change.change_id, revision:p.merge_commit_sha, ...ident});
  s.running.zone = 'zone-b';
  assert.equal((await status(f, sub)).data.progress, 'unavailable');
  s.gh.reviews.set(p.number, [{state:'APPROVED', commit_id:p.head.sha, user:{login:'lfortes-dev', type:'User'}, submitted_at:'2999-01-01T00:00:00Z'}]);
  assert.equal((await status(f, sub)).data.progress, 'unavailable');
});

test('no PR when the running state differs from the declared baseline or the kind has no consumer', async () => {
  const s = setup(), f = await flowOf(s);
  s.running.zone = 'zone-b';
  assert.equal((await f.command('config-submit', zone('zone-b'), operator)).status, 503);
  s.running.zone = 'zone-a';
  const only = createGovernedPublisher({...s.publisher, request:s.gh.request, base:BASE, kinds:['policy-ref'],
    registry:async () => true, observe:async () => ({payload:{zone:'zone-a'}, ...ident}), receipts:async () => undefined});
  await assert.rejects(only.validate({kind:'trust-zone', target:'zone-b', payload:{zone:'zone-b'}}), /CFG-UNSUPPORTED-KIND/);
  assert.equal(s.gh.pulls.length, 0);
});

test('a closed unmerged PR is a rejection; approvals count only on the merged head', () => {
  const pr0 = {user:{login:'Fune5tiAtlas'}, head:{sha:'a'.repeat(40)}};
  assert.equal(approved(pr0, [{state:'APPROVED', commit_id:'b'.repeat(40), user:{login:'x', type:'User'}}]), false);
  assert.equal(approved(pr0, [{state:'COMMENTED', commit_id:'a'.repeat(40), user:{login:'x', type:'User'}}]), false);
  assert.equal(approved(pr0, [{state:'APPROVED', commit_id:'a'.repeat(40), user:{login:'x', type:'User'}}]), true);
});

test('a review dismissed after the merge fails closed; one dismissed before it does not count', () => {
  const pr0 = {user:{login:'Fune5tiAtlas'}, head:{sha:'a'.repeat(40)}, merged_at:'2026-12-17T10:00:00Z'};
  const ok = {id:1, state:'APPROVED', commit_id:'a'.repeat(40), user:{login:'x', type:'User'}, submitted_at:'2026-12-17T09:00:00Z'};
  const blocked = {id:2, state:'DISMISSED', commit_id:'a'.repeat(40), user:{login:'y', type:'User'}, submitted_at:'2026-12-17T09:10:00Z'};
  const at = t => [{event:'review_dismissed', created_at:t, dismissed_review:{review_id:2}}];
  assert.equal(approved(pr0, [ok, blocked], at('2026-12-17T11:00:00Z')), false);
  assert.equal(approved(pr0, [ok, blocked], []), false);
  assert.equal(approved(pr0, [ok, blocked], at('2026-12-17T09:30:00Z')), true);
});

test('a trust-zone selection without a TRAIN entry identity verifies; half an identity is refused', async () => {
  const s = setup();
  s.gh.refs.set(BASE, s.gh.commit(s.gh.refs.get(BASE), {...s.gh.commits.get(s.gh.refs.get(BASE)).files,
    [ZONE_FILE]:s.gh.enc({zone:'zone-a'})}, 'selection only'));
  s.publisher.readBack = async c => ({effective:{kind:'trust-zone', target:s.running.zone, payload:{zone:s.running.zone}}});
  const f = await flowOf(s);
  const sub = await f.command('config-submit', zone('zone-b'), operator);
  assert.equal(sub.data.progress, 'review');
  const p = pr(s, sub);
  assert.deepEqual(JSON.parse(s.gh.commits.get(p.head.sha).files[ZONE_FILE]), {zone:'zone-b'});
  approve(s, p); s.gh.merge(p);
  s.receipts.set(sub.data.change.change_id, {change_id:sub.data.change.change_id, revision:p.merge_commit_sha});
  s.running.zone = 'zone-b';
  assert.equal((await status(f, sub)).data.progress, 'verified');
  s.gh.refs.set(BASE, s.gh.commit(s.gh.refs.get(BASE), {...s.gh.commits.get(s.gh.refs.get(BASE)).files,
    [ZONE_FILE]:s.gh.enc({zone:'zone-b', framework:'facis-ztd.local'})}, 'half an identity'));
  await assert.rejects(s.publisher.validate(zone('zone-a')), /CFG-TRAIN-MAPPING-MISSING/);
});

test('listAll reads every page and refuses an unbounded history', async () => {
  const pages = n => async (m, p) => { const page = Number(new URLSearchParams(p.split('?')[1]).get('page'));
    return Array.from({length:page < n ? 100 : 7}, (_, i) => page * 1000 + i); };
  assert.equal((await listAll(pages(3), '/pulls/1/reviews')).length, 207);
  await assert.rejects(listAll(pages(99), '/x?state=all'), /CFG-HISTORY-TOO-LONG/);
});

test('a review recorded in the merge second fails closed', () => {
  const pr0 = {user:{login:'Fune5tiAtlas'}, head:{sha:'a'.repeat(40)}, merged_at:'2026-12-17T10:00:00Z'};
  const ok = {id:1, state:'APPROVED', commit_id:'a'.repeat(40), user:{login:'x', type:'User'}, submitted_at:'2026-12-17T09:00:00Z'};
  assert.equal(approved(pr0, [ok]), true);
  assert.equal(approved(pr0, [ok, {id:2, state:'CHANGES_REQUESTED', commit_id:'a'.repeat(40), user:{login:'y', type:'User'}, submitted_at:'2026-12-17T10:00:00Z'}]), false);
});

test('an excluded or non-human approval never counts, but their change request still blocks', () => {
  const pr0 = {user:{login:'Fune5tiAtlas'}, head:{sha:'a'.repeat(40)}};
  const rv = (login, state, type = 'User') => ({state, commit_id:'a'.repeat(40), user:{login, type}});
  assert.equal(approved(pr0, [rv('Fune5ti', 'APPROVED')], [], ['Fune5ti']), false);
  assert.equal(approved(pr0, [rv('bot', 'APPROVED', 'Bot')]), false);
  assert.equal(approved(pr0, [rv('Fune5ti', 'CHANGES_REQUESTED'), rv('lfortes-dev', 'APPROVED')], [], ['Fune5ti']), false);
  assert.equal(approved(pr0, [rv('lfortes-dev', 'APPROVED')], [], ['Fune5ti']), true);
  assert.equal(approved(pr0, [rv('fune5ti', 'APPROVED')], [], [' Fune5ti ']), false);
});

test('with an approver list only its logins approve, and anyone else can still block', () => {
  const pr0 = {head:{sha:'a'.repeat(40)}, user:{login:'author'}, merged_at:null};
  const rv = (login, state) => ({id:login, state, commit_id:'a'.repeat(40), user:{login, type:'User'}});
  const decide = (...reviews) => approved(pr0, reviews, [], ['Fune5ti'], [' LFortes-dev ', 'Fune5ti', 'author']);
  assert.equal(decide(rv('lfortes-dev', 'APPROVED')), true);
  assert.equal(decide(rv('someone', 'APPROVED')), false);
  assert.equal(decide(rv('Fune5ti', 'APPROVED')), false);   // listed, but excluded
  assert.equal(decide(rv('author', 'APPROVED')), false);    // listed, but the author
  assert.equal(decide(rv('someone', 'CHANGES_REQUESTED'), rv('lfortes-dev', 'APPROVED')), false);
  assert.equal(approved(pr0, [rv('lfortes-dev', 'APPROVED')], [], [], []), false);   // an empty list approves nobody
});

test('the kind consumer maps and accepts only the settings its cluster runs', async () => {
  const load = consumers => {
    const file = require.resolve('../../scripts/governed-config/kind.cjs');
    const before = process.env.CONSUMERS;
    delete require.cache[file];
    if (consumers) process.env.CONSUMERS = consumers; else delete process.env.CONSUMERS;
    try { return require(file); }
    finally { delete require.cache[file]; if (before === undefined) delete process.env.CONSUMERS; else process.env.CONSUMERS = before; }
  };
  const zoneFile = 'demonstrator/config/trust-zone.json', policyFile = 'demonstrator/config/policy-guard-b.json';
  const policy = load(), zone = load('trust-zone');
  assert.deepEqual(policy.mapped(policyFile), ['policy-ref', 'guard-b']);
  assert.equal(policy.mapped(zoneFile), undefined);
  assert.deepEqual(zone.mapped(zoneFile), ['trust-zone', 'zone']);
  assert.equal(zone.mapped(policyFile), undefined);
  assert.equal(zone.mapped('README.md'), undefined);
  const uuid = '01234567-89ab-cdef-0123-456789abcdef';
  assert.equal(await policy.valid('trust-zone', 'zone', {zone:'zone-a'}), false);
  assert.equal(await zone.valid('trust-zone', 'zone', {zone:'zone-a'}), true);
  assert.equal(await zone.valid('trust-zone', 'zone', {zone:'zone-b', framework:'f.example', uuid}), true);
  assert.equal(await zone.valid('trust-zone', 'zone', {zone:'zone-c'}), false);
  assert.equal(await zone.valid('trust-zone', 'zone', {zone:'zone-a', uuid}), false);
  assert.equal(await policy.valid('policy-ref', 'guard-b', {bundle:'elsewhere@sha256:' + 'a'.repeat(64), revision:'v1'}), false);
});

test('the local proof approves a real protected resource and no other role', () => {
  const local = require('../../scripts/governed-config/validator.cjs');
  const real = target => () => local({kind:'mock-replacement', target, payload:{adapter:'real'}});
  assert.equal(real('protected-resource')().payload.adapter, 'real');
  assert.throws(real('participant-backend'), {code:'CFG-REAL-API-UNAVAILABLE'});
});

test('a whole-payload kind on its own file and prefix: attestation mode change, approver list, revert', async () => {
  const s = setup();
  const FILE = 'demonstrator/config/attestation-procedure-zone-a-zone-b.json', prefix = 'config/zt80/';
  const head = s.gh.refs.get(BASE);
  s.gh.refs.set(BASE, s.gh.commit(head, {...s.gh.commits.get(head).files, [FILE]:s.gh.enc({mode:'mutual'})}, 'declare the mode'));
  let running = 'mutual';
  s.publisher = createGovernedPublisher({request:s.gh.request, base:BASE, prefix, approvers:['lfortes-dev'],
    kinds:['attestation-procedure'], registry:async () => false, receipts:async id => s.receipts.get(id),
    observe:async () => ({payload:{mode:running}})});
  const f = await flowOf(s);
  const change = {kind:'attestation-procedure', target:'zone-a-zone-b', payload:{mode:'server-side'}};
  assert.equal((await f.command('config-submit', {...change, payload:{mode:'none'}}, operator)).code, 'CFG-SCHEMA-INVALID');
  const sub = await f.command('config-submit', change, operator);
  assert.equal(sub.data.progress, 'review');
  const p = s.gh.pulls.find(x => x.head.ref === prefix + sub.data.change.change_id);
  assert.deepEqual(JSON.parse(s.gh.commits.get(p.head.sha).files[FILE]), {mode:'server-side'});
  approve(s, p, 'Fune5ti');   // not on the approver list: does not count
  assert.equal(approved(p, s.gh.reviews.get(p.number), [], [], ['lfortes-dev']), false);
  s.gh.merge(p);
  s.receipts.set(sub.data.change.change_id, {change_id:sub.data.change.change_id, revision:p.merge_commit_sha});
  running = 'server-side';
  assert.equal((await status(f, sub)).data.progress, 'unavailable');   // merged without a listed approval
  s.gh.reviews.set(p.number, []);
  approve(s, p);   // lfortes-dev, before the merge
  p.merged_at = new Date(Date.now() + 60000).toISOString();
  assert.equal((await status(f, sub)).data.progress, 'verified');
  const rev = await f.command('config-revert', {change_id:sub.data.change.change_id}, operator);
  const rp = s.gh.pulls.find(x => x.head.ref === prefix + rev.data.change.change_id);
  assert.deepEqual(JSON.parse(s.gh.commits.get(rp.head.sha).files[FILE]), {mode:'mutual'});
});

test('the local proof refuses an exclusion that names one of its approvers', () => {
  // A process of its own: the module reads LOCAL_RUN and EXCLUDED_REVIEWERS from the environment.
  const run = excluded => require('node:child_process').spawnSync(process.execPath,
    ['-e', "require('./scripts/governed-config/local.cjs').approversFrom(undefined)"],
    {cwd:require('node:path').join(__dirname, '../..'), encoding:'utf8',
      env:{...process.env, LOCAL_RUN:require('node:os').tmpdir(), EXCLUDED_REVIEWERS:excluded}});
  const refused = run('Fune5ti, LFORTES-dev');
  assert.notEqual(refused.status, 0);
  assert.match(refused.stderr, /EXCLUDED_REVIEWERS names an approver/);
  assert.equal(run('Fune5ti').status, 0, run('Fune5ti').stderr);
});

test('the reconciler and the command runner refuse to start without named reviewers', () => {
  const {spawnSync} = require('node:child_process'), path = require('node:path');
  const root = path.join(__dirname, '../..'), env = {...process.env, GITHUB_TOKEN:'unused'};
  for (const k of ['CONSUMER', 'CONFIG_BASE', 'CONFIG_PREFIX']) delete env[k];
  for (const list of ['', ' , ']) for (const args of [['reconcile.mjs'], ['command.cjs', 'observer', 'config-status', '{}']]) {
    const run = spawnSync(process.execPath, [path.join(root, 'scripts/governed-config', args[0]), ...args.slice(1)], {env:{...env, APPROVERS:list}, encoding:'utf8'});
    assert.notEqual(run.status, 0);
    assert.match(run.stderr, /CFG-NO-REVIEWERS/);
  }
});

test('the policy consumer changes only a kind cluster, and succeeds only once the policy is active', async t => {
  const fs = require('node:fs'), path = require('node:path');
  const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'governed-kind-'));
  const before = {PATH:process.env.PATH, ACTIVATION_WAIT:process.env.ACTIVATION_WAIT, ATLS_DIR:process.env.ATLS_DIR};
  const file = require.resolve('../../scripts/governed-config/kind.cjs');
  t.after(() => { for (const [k, v] of Object.entries(before)) if (v === undefined) delete process.env[k]; else process.env[k] = v;
    delete require.cache[file]; fs.rmSync(dir, {recursive:true}); });
  const at = name => path.join(dir, name);
  fs.writeFileSync(at('kubectl'), `#!/bin/sh
case "$*" in
  *current-context*) cat ${at('context')} ;;
  *"--context kind-tsa get nodes"*) echo '{"items":[{"spec":{"providerID":"kind://docker/tsa/tsa-control-plane"}}]}' ;;
  *"get nodes"*) echo '{"items":[{"spec":{"providerID":"kind://docker/tsa/a"}},{"spec":{}}]}' ;;
  *"--context kind-tsa "*) ;;
  *) exit 1 ;;
esac
case "$*" in
  *logs*) printf '{"msg":"bundle activated","bundle":"%s","revision":"%s"}\\n' "$(cat ${at('bundle')})" "$(cat ${at('activated')})" ;;
  *exec*) printf '{"bundle_revision":"%s"}' "$(cat ${at('revision')})" ;;
esac
`, {mode:0o755});
  fs.writeFileSync(at('helm'), `#!/bin/sh\necho "$@" >> ${at('helm.log')}\n`, {mode:0o755});
  const running = (bundle, revision, activated = revision) => { for (const [k, v] of Object.entries({bundle, revision, activated})) fs.writeFileSync(at(k), v); };
  Object.assign(process.env, {PATH:dir + path.delimiter + before.PATH, ACTIVATION_WAIT:'0'});
  delete process.env.ATLS_DIR; delete require.cache[file];
  const kind = require(file), value = {bundle:'registry/b@sha256:' + 'b'.repeat(64), revision:'v2'};
  fs.writeFileSync(at('context'), 'kind-in-name-only');
  running(value.bundle, 'v2');
  await assert.rejects(async () => kind.apply('policy-ref', 'guard-b', value), /CFG-NOT-A-KIND-CLUSTER/);
  assert.equal(fs.existsSync(at('helm.log')), false);
  fs.writeFileSync(at('context'), 'kind-tsa');
  running('registry/b@sha256:' + 'a'.repeat(64), 'v1');   // the sidecar refused v2: v1 still serves
  await assert.rejects(async () => kind.apply('policy-ref', 'guard-b', value), /CFG-NOT-ACTIVATED/);
  fs.writeFileSync(at('context'), 'kind-other');   // a later switch of context moves nothing
  running(value.bundle, 'v2', 'v1');   // the evaluator and the sidecar name different policies
  await assert.rejects(async () => kind.apply('policy-ref', 'guard-b', value), /CFG-NOT-ACTIVATED/);
  for (const wait of ['180s', 'Infinity', '-1']) {
    process.env.ACTIVATION_WAIT = wait;
    await assert.rejects(async () => kind.apply('policy-ref', 'guard-b', value), /CFG-PUBLISHER-CONFIG/);
  }
  process.env.ACTIVATION_WAIT = '30';
  setTimeout(() => running(value.bundle, 'v2'), 500);   // activated while it waits
  await kind.apply('policy-ref', 'guard-b', value);
  assert.doesNotMatch(fs.readFileSync(at('helm.log'), 'utf8'), /kind-other/);
  assert.match(fs.readFileSync(at('helm.log'), 'utf8'), /--kube-context kind-tsa/);
});
