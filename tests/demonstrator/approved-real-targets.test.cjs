'use strict';
// The approved real targets: the deployment's list (FACIS_APPROVED_REAL_TARGETS) is the only way a
// configuration change can choose the real adapter, for a listed role, and the request never names
// the service. The ORCE chart renders the setting with toJson; the string below is what it renders
// for its ci/approved-targets-values.yaml.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const {once} = require('node:events');
const {fixture, response, sources} = require('./auth-fixture.cjs');

const CHART_RENDERED = '{"participant-backend":"http://ztd-participant-b.ztd-data.svc:8085"}';
const load = source => new Function('nodeUrl','crypto','https','node','context','global','Buffer',
  source + '\nreturn {approvedRealTargets, validateConfigChange};')(
  require('node:url'), crypto, {}, {status(){}}, {}, {set(){}}, Buffer);
const real = target => ({kind:'mock-replacement', target, payload:{adapter:'real'}});
const code = fn => { try { fn(); } catch (e) { return e.code; } return 'accepted'; };

for (const [name, source] of Object.entries(sources)) {
  const {approvedRealTargets, validateConfigChange} = load(source);

  test(name + ': the setting is read strictly, and anything else approves nothing', () => {
    for (const raw of [undefined, null, '']) assert.deepEqual(approvedRealTargets(raw), {targets:{}});
    assert.deepEqual(approvedRealTargets(CHART_RENDERED).targets, {'participant-backend':'http://ztd-participant-b.ztd-data.svc:8085'});
    assert.deepEqual(approvedRealTargets('{"participant-backend":"https://participant.example.test"}').targets,
      {'participant-backend':'https://participant.example.test'});
    for (const raw of ['not json', '[]', '"x"', '1', 'null', '{"protected-resource":"https://r.example.test"}',
      '{"issuer":"https://i.example.test"}', '{"participant-backend":1}', '{"participant-backend":"ftp://p.example.test"}',
      '{"participant-backend":"http://p.example.test/demo"}', '{"participant-backend":"http://p.example.test/"}',
      '{"participant-backend":"http://p.example.test?x=1"}', '{"participant-backend":"http://u:p@p.example.test"}',
      '{"participant-backend":"http://p.example.test:80"}', '{"participant-backend":"HTTP://P.example.test"}',
      '{"participant-backend":"http://p.example.test","protected-resource":"https://r.example.test"}']) {
      const read = approvedRealTargets(raw);
      assert.deepEqual(read.targets, {}, raw);
      assert.match(read.error, /^FACIS_APPROVED_REAL_TARGETS approves nothing: /, raw);
    }
  });

  test(name + ': real is accepted for a listed role only', () => {
    const approved = approvedRealTargets(CHART_RENDERED).targets;
    assert.equal(code(() => validateConfigChange(real('participant-backend'))), 'CFG-REAL-API-UNAVAILABLE');
    assert.equal(code(() => validateConfigChange(real('participant-backend'), approved)), 'accepted');
    assert.equal(code(() => validateConfigChange(real('protected-resource'), approved)), 'CFG-REAL-API-UNAVAILABLE');
    // The payload stays exactly {adapter}: the request never names the service.
    assert.equal(code(() => validateConfigChange({...real('participant-backend'), payload:{adapter:'real', baseURL:'http://other.example.test'}}, approved)), 'CFG-SCHEMA-INVALID');
    for (const target of ['participant-backend', 'protected-resource'])
      assert.equal(code(() => validateConfigChange({kind:'mock-replacement', target, payload:{adapter:'mock'}}, approved)), 'accepted');
  });

  test(name + ': the engine previews real only for an approved role and tells the UI which roles', async () => {
    for (const [setting, roles] of [[undefined, []], ['[]', []], [CHART_RENDERED, ['participant-backend']]]) {
      const {a, req, session} = fixture(source, setting === undefined ? {} : {approvedRealTargets:setting});
      session();
      const status = response(); await a.status(req(), status);
      assert.deepEqual(status.body.approvedRealRoles, roles);
      for (const target of ['participant-backend', 'protected-resource']) {
        const r = response(); await a.command(req('config-preview', real(target)), r, () => assert.fail());
        if (roles.includes(target)) { assert.equal(r.body.ok, true); assert.equal(r.body.data.applied, false); }
        else assert.equal(r.body.error.code, 'CFG-REAL-API-UNAVAILABLE');
      }
    }
  });
}

// The engine itself, with fixture hooks and provider (a live binding cannot publish before a live reset).
function engine(source, setting, baseline) {
  const f = fixture(source);
  const scenarioHooks = new Function('nodeUrl','crypto','https','node','context','global','Buffer',
    source + '\nreturn scenarioHooks;')(require('node:url'), crypto, {}, {status(){}}, {}, {set(){}}, Buffer);
  const hooks = scenarioHooks({now:f.a.now, mode:'fixture'});
  const meta = {framework:'trust.fixture.invalid', uuid:'0b6f6f3e-4a59-4f0e-9d5e-6c1f3f1d2a10'};
  const calls = [];
  const provider = {
    async validate() { calls.push('validate'); return {json_schema:true, shacl:true, baseline:baseline(), baseRevision:'a'.repeat(40), ...meta}; },
    async submit({change_id}) { calls.push('submit'); return {change_id, pr_url:'https://github.com/example/project/pull/1'}; },
    async status(change_id) { calls.push('status'); return {change_id, status:'rejected'}; },
    async readBack() { calls.push('readBack'); return {effective:baseline(), ...meta}; }
  };
  const auth = new f.a.constructor({governedFixtureProvider:provider, hooks, now:f.a.now,
    ...(setting === undefined ? {} : {approvedRealTargets:setting})});
  auth.request = f.a.request; auth.sessions = f.a.sessions;
  f.session('op', {preferred_username:'operator-fixture'});
  const run = async (type, data) => { const res = response(); await auth.command(f.req(type, data, 'op'), res, () => assert.fail('no direct writer')); return res; };
  const status = async () => { const res = response(); await auth.status(f.req('status', {}, 'op'), res); return res.body; };
  return {auth, calls, provider, run, status};
}
const memoryJournal = () => { let saved = {version:1, active:null, records:[]}; return {load:() => saved, save:s => { saved = s; return true; }, get saved() { return saved; }}; };

for (const [name, source] of Object.entries(sources)) {
  test(name + ': through the engine, real is submitted only when approved, and mock always can be', async () => {
    const mock = {kind:'mock-replacement', target:'participant-backend', payload:{adapter:'mock'}};
    let baseline = mock;
    const approved = engine(source, CHART_RENDERED, () => baseline);
    assert.equal((await approved.status()).governedConfigEnabled, true);
    const submitted = await approved.run('config-submit', real('participant-backend'));
    assert.equal(submitted.body.ok, true, JSON.stringify(submitted.body));
    assert.deepEqual(approved.calls, ['validate', 'submit']);
    for (const setting of [undefined, '[]', 'not json']) {
      const none = engine(source, setting, () => baseline);
      const refused = await none.run('config-submit', real('participant-backend'));
      assert.equal(refused.statusCode, 400); assert.equal(refused.body.error.code, 'CFG-REAL-API-UNAVAILABLE');
      assert.deepEqual(none.calls, []);
    }
    // With real in effect (the provider's baseline) and no approval, going back to mock still works.
    baseline = real('participant-backend');
    const back = engine(source, undefined, () => baseline);
    const reverted = await back.run('config-submit', mock);
    assert.equal(reverted.body.ok, true, JSON.stringify(reverted.body));
    assert.deepEqual(back.calls, ['validate', 'submit']);
  });

  test(name + ': a journal holding a real change restores, and the change stays readable, without the approval', async () => {
    const {createGovernedConfig} = await import('../../flows/demonstrator/governed-config.js');
    const journal = memoryJournal(), mock = {kind:'mock-replacement', target:'participant-backend', payload:{adapter:'mock'}};
    const operator = {role:'ztd-operator', claims:{preferred_username:'operator-fixture'}};
    const governed = (a, into = journal) => { const f = engine(source, undefined, () => mock);
      return createGovernedConfig({validate:a.validateShape, approve:a.validateChange, provider:f.provider, journal:into,
        beginPublication:() => () => {}, randomUUID:() => crypto.randomUUID()}); };
    const on = governed(fixture(source, {approvedRealTargets:CHART_RENDERED}).a);
    const submitted = await on.command('config-submit', real('participant-backend'), operator);
    assert.equal(submitted.code, undefined, JSON.stringify(submitted));
    await on.command('config-status', {change_id:submitted.data.change.change_id}, operator);
    assert.ok(journal.saved.records.some(r => r.public.change.payload.adapter === 'real'));
    for (const setting of [undefined, '[]', 'not json']) {
      const off = governed(fixture(source, setting === undefined ? {} : {approvedRealTargets:setting}).a);
      assert.equal(off.enabled, true, String(setting));
      const read = await off.command('config-status', {change_id:submitted.data.change.change_id}, operator);
      assert.ok([200, 202].includes(read.status), JSON.stringify(read));
      assert.equal(read.data.change.payload.adapter, 'real');
      const fresh = governed(fixture(source, setting === undefined ? {} : {approvedRealTargets:setting}).a, memoryJournal());
      assert.deepEqual(await fresh.command('config-submit', real('participant-backend'), operator), {status:400, code:'CFG-REAL-API-UNAVAILABLE'});
    }
  });

  test(name + ': a pending real change is restored and verified without the approval; a revert to real needs it', async () => {
    const {createGovernedConfig} = await import('../../flows/demonstrator/governed-config.js');
    const mock = {kind:'mock-replacement', target:'participant-backend', payload:{adapter:'mock'}};
    const operator = {role:'ztd-operator', claims:{preferred_username:'operator-fixture'}};
    const meta = {framework:'trust.fixture.invalid', uuid:'0b6f6f3e-4a59-4f0e-9d5e-6c1f3f1d2a10'};
    const ref = n => 'a'.repeat(39) + n, pr_url = 'https://github.com/example/project/pull/1';
    const governed = (setting, state, journal) => {
      const {a} = fixture(source, setting === undefined ? {} : {approvedRealTargets:setting});
      return createGovernedConfig({validate:a.validateShape, approve:a.validateChange, journal,
        beginPublication:() => () => {}, randomUUID:() => crypto.randomUUID(), provider:{
          async validate() { return {json_schema:true, shacl:true, baseline:state.value, baseRevision:state.rev, ...meta}; },
          async submit(change) { return {change_id:change.change_id, pr_url}; },
          async status(change_id) { return {change_id, status:state.stage, pr_url, receipt:{change_id, revision:state.rev, ...meta}}; },
          async readBack() { return {effective:state.value, ...meta}; }}});
    };
    const status = (g, r) => g.command('config-status', {change_id:r.data.change.change_id}, operator);
    const revert = (g, r) => g.command('config-revert', {change_id:r.data.change.change_id}, operator);

    // Submitted while approved, still in review when ORCE restarts without the approval.
    const state = {value:mock, rev:ref(0), stage:'review'}, journal = memoryJournal();
    const submitted = await governed(CHART_RENDERED, state, journal).command('config-submit', real('participant-backend'), operator);
    assert.equal(submitted.data.progress, 'review', JSON.stringify(submitted));
    const off = governed(undefined, state, journal);
    assert.equal(off.enabled, true);
    Object.assign(state, {value:real('participant-backend'), rev:ref(1), stage:'published'});
    assert.equal((await status(off, submitted)).data.progress, 'verified');
    // Backing it out to mock needs no approval.
    Object.assign(state, {stage:'review'});
    const back = await revert(off, submitted);
    assert.equal(back.data.change.payload.adapter, 'mock', JSON.stringify(back));
    Object.assign(state, {value:mock, rev:ref(2), stage:'published'});
    assert.equal((await status(off, back)).data.progress, 'rolled-back');

    // With real in effect, a change to mock is verified; reverting it would restore real: refused.
    const was = {value:real('participant-backend'), rev:ref(0), stage:'review'}, none = governed(undefined, was, memoryJournal());
    const toMock = await none.command('config-submit', mock, operator);
    assert.equal(toMock.data.progress, 'review', JSON.stringify(toMock));
    Object.assign(was, {value:mock, rev:ref(1), stage:'published'});
    assert.equal((await status(none, toMock)).data.progress, 'verified');
    Object.assign(was, {stage:'review'});
    assert.deepEqual(await revert(none, toMock), {status:400, code:'CFG-REAL-API-UNAVAILABLE'});
  });

  test(name + ': the deployed setting is read from the environment, and a bad one is logged', () => {
    const warnings = [];
    const UIAuth = new Function('nodeUrl','crypto','https','node','context','global','Buffer', source + '\nreturn UIAuth;')(
      require('node:url'), crypto, {request() { throw new Error('no network'); }}, {warn:m => warnings.push(m), status(){}}, {}, {set(){}}, Buffer);
    const previous = globalThis.env;
    try {
      for (const [raw, roles, warned] of [[CHART_RENDERED, ['participant-backend'], 0], ['', [], 0], ['{"participant-backend":"http://p.example.test/x"}', [], 1]]) {
        globalThis.env = {get:n => n === 'FACIS_APPROVED_REAL_TARGETS' ? raw : ''};
        warnings.length = 0;
        const a = new UIAuth({now:() => 1802304000000});
        assert.deepEqual(Object.keys(a.approvedRealTargets), roles, raw);
        assert.equal(warnings.length, warned, raw);
        if (warned) assert.match(warnings[0], /^FACIS_APPROVED_REAL_TARGETS approves nothing: /);
      }
    } finally { if (previous === undefined) delete globalThis.env; else globalThis.env = previous; }
  });
}

// The replacement adapter's real Participant: its own POST /demo, at exactly the approved base URL.
const ask = {requestId:'real-request', correlationId:'real-correlation', resource:'sample-report', action:'read', scenario:'success'};
async function participant(t, answer = body => ({status:200, data:{mode:'token', source:'sample', outcome:'success',
  reasonCode:'RESOURCE_REPORT_RETURNED', explanation:'Controlled service response.', timestamp:new Date().toISOString(),
  requestId:body.requestId, correlationId:body.correlationId,
  safeData:{resource:'sample-report', action:'read', report:{id:'r1', title:'Report', content:'Report content.'}}}})) {
  const calls = [];
  const app = http.createServer(async (req, res) => {
    const chunks = []; for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString() || '{}');
    calls.push({method:req.method, url:req.url, body, correlationId:req.headers['x-correlation-id']});
    const {status, data} = answer(body);
    res.writeHead(status, {'content-type':'application/json'}); res.end(JSON.stringify(data));
  });
  app.listen(0, '127.0.0.1'); await once(app, 'listening');
  t.after(async () => { app.closeAllConnections(); await new Promise(resolve => app.close(resolve)); });
  return {calls, base:'http://127.0.0.1:' + app.address().port};
}
async function adapters() {
  const mod = await import('../../flows/demonstrator/replacement-adapters.mjs');
  const role = (kind, name, baseURL) => ({kind, role:name, contract:mod.replacementContracts[name], ...(baseURL ? {baseURL} : {})});
  return {mod, role};
}

test('a real Participant is called at its approved base URL through its own interface, and labelled real', async t => {
  const {mod, role} = await adapters(), p = await participant(t);
  const journey = await mod.createReplacementJourney({participant:role('real', 'participant-backend', p.base), resource:role('mock', 'protected-resource')},
    {'participant-backend':p.base});
  const result = await journey.run(ask);
  assert.equal(result.ok, true); assert.equal(result.mode, 'real'); assert.equal(result.securitySource, 'participant');
  assert.equal(result.safeData.report.content, 'Report content.');
  assert.deepEqual(p.calls.map(c => [c.method, c.url]), [['POST', '/demo']]);
  assert.deepEqual(p.calls[0].body, {requestId:ask.requestId, correlationId:ask.correlationId, resource:'sample-report', action:'read'});
  assert.equal(p.calls[0].correlationId, ask.correlationId);
  assert.ok(result.events.every(e => e.mode === 'real' && e.securitySource === 'participant'));
});

test('a real target not approved, approved elsewhere, or for the resource, is refused before any call', async t => {
  const {mod, role} = await adapters(), p = await participant(t);
  const mockResource = role('mock', 'protected-resource');
  for (const [config, approved, want] of [
    [{participant:role('real', 'participant-backend', p.base), resource:mockResource}, undefined, /REPLACEMENT_TARGET_NOT_APPROVED/],
    [{participant:role('real', 'participant-backend', p.base), resource:mockResource}, {'participant-backend':'http://127.0.0.1:1'}, /REPLACEMENT_TARGET_NOT_APPROVED/],
    [{participant:role('real', 'participant-backend', p.base + '/'), resource:mockResource}, {'participant-backend':p.base}, /REPLACEMENT_TARGET_NOT_APPROVED/],
    [{participant:role('mock', 'participant-backend'), resource:role('real', 'protected-resource', p.base)}, {'protected-resource':p.base}, /REPLACEMENT_TARGET_NOT_APPROVED/],
    [{participant:role('real', 'participant-backend', p.base), resource:role('sample-http', 'protected-resource', p.base)}, {'participant-backend':p.base}, /REPLACEMENT_CONFIG_INVALID/],
    [{participant:role('real', 'participant-backend', p.base), resource:mockResource}, [p.base], /REPLACEMENT_CONFIG_INVALID/],
    [{participant:role('real', 'participant-backend', p.base), resource:mockResource}, {'participant-backend':1}, /REPLACEMENT_CONFIG_INVALID/],
    [{participant:role('real', 'participant-backend', p.base + '/x'), resource:mockResource}, {'participant-backend':p.base + '/x'}, /REPLACEMENT_CONFIG_INVALID/]])
    await assert.rejects(mod.createReplacementJourney(config, approved), want);
  assert.deepEqual(p.calls, []);
});

test('a real Participant refusal keeps its reason, and an answer outside its contract is refused', async t => {
  const {mod, role} = await adapters();
  const denied = await participant(t, body => ({status:403, data:{mode:'token', source:'sample', outcome:'denied', reasonCode:'TOKEN_FORBIDDEN',
    explanation:'Refused.', timestamp:new Date().toISOString(), requestId:body.requestId, correlationId:body.correlationId, safeData:{}}}));
  const wrong = await participant(t, body => ({status:200, data:{mode:'sample', outcome:'ready', request:body}}));
  for (const [p, outcome, reasonCode] of [[denied, 'denied', 'TOKEN_FORBIDDEN'], [wrong, 'error', 'REPLACEMENT_RESPONSE_INVALID']]) {
    const journey = await mod.createReplacementJourney({participant:role('real', 'participant-backend', p.base), resource:role('mock', 'protected-resource')},
      {'participant-backend':p.base});
    const result = await journey.run(ask);
    assert.equal(result.ok, false); assert.equal(result.outcome, outcome); assert.equal(result.reasonCode, reasonCode);
    assert.deepEqual(result.safeData, {}); assert.equal(result.mode, 'real');
  }
});
