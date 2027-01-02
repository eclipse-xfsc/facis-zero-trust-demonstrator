const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const source = fs.readFileSync(path.resolve(__dirname, '../../ui/demonstrator/src/index.js'), 'utf8');

// Keep computed properties and the real session / command client. No service is contacted.
async function fixture(flags = {}, reply = () => ({data:{}})) {
  const calls = [], timers = new Map();
  let component, timer = 0;
  const session = {mode:'oidc', state:'authenticated', role:'ztd-operator', canOperate:true, csrf:'sample', ...flags};
  const window = { location:{pathname:'/dev/facis-demo/'}, Vue:{
    defineComponent(value) { if (value.name === 'FacisZeroTrustDemo') component = value; return value; },
    createApp() { return {component() {}, mount() {}}; }
  }};
  vm.runInNewContext(source, {
    window, AbortSignal, console,
    document: {querySelector(s) { return s.includes('facis-auth-mode') ? {content:'oidc'} : s === '#app' ? {} : null; }},
    setTimeout(fn, delay) { timers.set(++timer, {fn,delay}); return timer; },
    clearTimeout(id) { timers.delete(id); },
    async fetch(url, options) {
      if (url.endsWith('/session')) return {ok:true, json:async () => ({...session})};
      const request = JSON.parse(options.body);
      const command = url.startsWith('/dev/ztd/scenario/') ? {type:'scenario-' + url.split('/').pop(), data:request} : request;
      calls.push(command);
      const {status = 200, data, error} = await reply(command.type, command.data);
      const ok = status < 400;
      return {ok, status, text:async () => JSON.stringify({ok, data, error})};
    }
  });
  const app = {...component.data(), $refs:{}, $nextTick:fn => fn()};
  for (const [key, fn] of Object.entries(component.methods)) app[key] = fn.bind(app);
  for (const [key, fn] of Object.entries(component.computed)) Object.defineProperty(app, key, {get:fn.bind(app)});
  app.syncStatus = async () => {};
  component.mounted.call(app);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(app.isAuthenticated, true);
  return {app, calls, session, timers, template:component.template};
}

test('model separates planned token-store issuance from wallet limits and observed access', async () => {
  const {app, template, calls} = await fixture();
  const model = template.slice(template.indexOf('class="credential-journey"'),template.indexOf('class="assurance-panel"'));
  assert.match(model, /After Zone A provisioning, the plan is [^<]+fresh participant-reader SD-JWT VC for the Zone A token store/);
  assert.match(model, /Fresh issuance evidence unavailable in this view[\s\S]+Presentation and access/);
  assert.match(model, /Zone B wallet supports only the holder side of OID4VCI/);
  assert.match(model, /no OID4VCI issuer endpoint for fresh issuance to a wallet/);
  assert.match(model, /issuance result and signed issue time[\s\S]+Presentation\.[\s\S]+Token issuance\.[\s\S]+Resource access\./);
  assert.match(model, /Conceptual wallet journey[\s\S]+OID4VP[\s\S]+OCM W-Stack roles remain proposals/);
  assert.doesNotMatch(model, /<button|@click|<time|Wallet receipt unconfirmed|Zone A · Holder side/);
  app.applyFlowState({runId:'demo-1', adapterMode:'token', terminal:true, reasonCode:'TOKEN_FORBIDDEN',
    reason:'Participant refusal', evidence:[{timestamp:'bad timestamp', detail:'No timestamp'}]});
  assert.equal(app.journeySource, 'Participant token path');
  assert.equal(app.journeyObservation, 'TOKEN_FORBIDDEN · Participant refusal');
  assert.equal(app.eventMessages[0].at, 'Unknown');
  app.flowAvailable = false;
  assert.match(app.journeyObservation, /unavailable/);
  for (const status of ['invalid','untrusted','not verified','unknown','not granted','unavailable','expired','unprotected']) {
    assert.notEqual(app.statusClass(status), 'status-success');
  }
  assert.equal(calls.length, 0);
});

test('live hooks require confirmation, only the seeded profile, and recovery before a new request', async () => {
  const {app, session, calls} = await fixture({scenarioLive:true, scenarioState:'idle'}, type => {
    session.scenarioState = type === 'scenario-revoke' ? 'revoked' : 'idle';
    session.scenarioResetRequired = session.scenarioState === 'revoked';
    return {data:{scenario:{attemptId:'a'.repeat(43), mode:'live', fixtureOnly:false}}};
  });
  await app.scenarioHook('tamper');
  await app.runNext();
  await app.scenarioHook('revoke');
  assert.equal(app.pendingHook, 'revoke');
  assert.equal(calls.length, 0);
  await app.scenarioHook('revoke');
  assert.deepEqual(calls, [{type:'scenario-revoke', data:{profile:'participant-reader'}}]);
  assert.equal(app.liveReady, false);
  assert.match(app.scenarioMessage, /Reset before/);
  assert.equal(app.requestTokenReport,undefined);
  await app.scenarioHook('revoke');
  await app.scenarioHook('reset');
  assert.equal(calls.length, 1);
  await app.scenarioHook('reset');
  assert.deepEqual(calls[1], {type:'scenario-reset', data:{}});
  assert.equal(app.liveReady, true);
});

test('revocation instructions require explicit acquisition support from the current live binding', async () => {
  for (const capability of [undefined, false, 'true', true]) {
    const {app, calls} = await fixture({scenarioLive:true, scenarioState:'revoked', scenarioResetRequired:true,
      scenarioAcquireRoute:capability});
    assert.equal(app.scenarioMessage.includes('acquire-route'), capability === true);
    assert.equal(app.scenarioMessage.includes('read-back'), capability !== true);
    assert.match(app.scenarioMessage, /Reset before/);
    assert.equal(calls.length, 0);
  }
});

test('hook inspector distinguishes the HTTP failure category, runner reason and observed acquisition', async () => {
  const record = {attemptId:'a'.repeat(43), mode:'live', hook:'revoke', step:'acquire-route',
    failureCode:'SCENARIO_HTTP_FAILURE', runnerCode:'HOOK-STALE-GENERATION', outcome:'SCENARIO_RESTORE_FAILED'};
  const {app, template} = await fixture({scenarioLive:true,scenarioState:'idle'}, type => type === 'scenario-evidence' ?
    {data:{evidence:{records:[record]}}} : {status:503,error:{code:record.outcome},data:{scenario:record}});
  await app.scenarioHook('revoke');
  await app.scenarioHook('revoke');
  assert.match(app.errorMessage, /SCENARIO_RESTORE_FAILED/);
  const expected = 'Failed step: acquire-route · Category: SCENARIO_HTTP_FAILURE · Runner reason: HOOK-STALE-GENERATION';
  assert.equal(app.hookDiagnostics(app.scenarioHookResult), expected);
  await app.loadScenarioEvidence();
  assert.equal(app.hookDiagnostics(app.scenarioEvidence.records[0]), expected);
  assert.match(template, /hookDiagnostics\(row\)/);
  assert.equal(app.hookDiagnostics({runnerCode:'unrecognised response body'}), '');
  const step = result => app.hookStepResult({step:'acquire-route',result});
  assert.equal(step({outcome:'activated'}), 'Activated');
  assert.equal(step({outcome:'refused',code:'CRED-OUTCOME-NOT-VERIFIED',cause:'CRED-REVOKED'}),
    'Refused · CRED-OUTCOME-NOT-VERIFIED · Cause: CRED-REVOKED');
  assert.equal(step({outcome:'refused',code:'POL-RULE-DENY',cause:''}), 'Refused · POL-RULE-DENY · No cause supplied');
});

test('shared operation locks, observers, and unavailable modes cannot send a live request', async () => {
  for (const flags of [
    {scenarioLive:true,scenarioState:'busy'}, {scenarioLive:true,scenarioState:'publication'},
    {scenarioLive:true,scenarioState:'idle',canOperate:false}, {scenarioMode:'unavailable'}
  ]) {
    const {app,calls} = await fixture(flags);
    assert.equal(app.requestTokenReport,undefined);
    await app.scenarioHook('reset');
    await app.scenarioHook('reset');
    await app.runNext();
    assert.deepEqual(calls, []);
  }
});

for(const flags of [{},{scenarioFixtures:true},{scenarioLive:true,scenarioState:'idle'},
  {scenarioLive:true,scenarioState:'revoked',canOperate:false},{scenarioMode:'unavailable'}]) {
  test('Zone A instructions are read-only and separate report IDs from runner evidence '+JSON.stringify(flags),async()=>{
    const {app,template,calls,timers}=await fixture(flags);
    const before=timers.size;
    app.setActiveView('participant');
    assert.equal(timers.size,before);
    assert.deepEqual(calls,[]);
    assert.match(template,/Before revocation[\s\S]*report-read[\s\S]*request ID/);
    assert.match(template,/After verified restore[\s\S]*report-read[\s\S]*distinct request ID/);
    assert.match(template,/runner attempt IDs and results in a separate record/);
    assert.doesNotMatch(source,/participant-(?:demo|state|reset)|requestTokenReport|pollParticipant|resetParticipant|Request report \(token\)|View Participant history/);
    app.setActiveView('journey');
    assert.deepEqual(calls,[]);
  });
}

test('preview never enables submission for an unbound provider or observer', async () => {
  for (const flags of [{}, {governedConfigEnabled:'true'}, {governedConfigEnabled:true,canOperate:false}]) {
    const {app,calls} = await fixture(flags);
    app.draftPreview = {...app.currentDraft(), phase:'preview'};
    await app.governedChange('submit');
    await app.governedChange('submit');
    assert.deepEqual(calls, []);
  }
});

test('a rejected draft displays the review service reason and cannot be reverted', async () => {
  const {app} = await fixture({governedConfigEnabled:true}, (type,data) =>
    type === 'config-preview' ? {data:{preview:{...data,phase:'preview'}}} : {
      status:422,error:{code:'CFG-BASELINE-CHANGED'},
      data:{progress:'rejected',change:{change_id:'change-1',reason_code:'CFG-BASELINE-CHANGED'}}
    });
  await app.previewDraft();
  await app.governedChange('submit');
  await app.governedChange('submit');
  assert.equal(app.configRecord.change.reason_code, 'CFG-BASELINE-CHANGED');
  assert.match(app.configProgress, /Rejected/);
  assert.equal(app.canRevert, false);
});

test('the live source is the runner and a reset clears a legacy token view',async()=>{
  const {app}=await fixture({scenarioLive:true,scenarioState:'idle'});
  app.applyFlowState({runId:'legacy',scenario:'participant-token',adapterMode:'token'});
  app.applyFlowState(null,{adapterMode:'runner'});
  assert.equal(app.runState,null);
  assert.equal(app.journeySource,'Scenario runner');
  assert.match(app.journeyObservation,/Zone A operator/);
  assert.equal(app.selectedScenarioId,'atlas-successful-call');
});

test('the preview must match and only matched read-back permits a separate revert request', async () => {
  const original = 'change-1';
  let status = 'review';
  const {app,calls} = await fixture({governedConfigEnabled:true}, (type,data) => {
    if (type === 'config-preview') return {data:{preview:{...data,phase:'preview'}}};
    if (type === 'config-submit') return {status:202,data:{change:{change_id:original,phase:'preview'},progress:'submission-unknown'}};
    if (type === 'config-revert') return {data:{change:{change_id:'change-2'},progress:'review',reverts:original}};
    if (status === 'offline') throw Error();
    return {data:{change:{change_id:original,phase:'applied'},progress:status,readBack:{matched:status==='verified'}}};
  });
  await app.previewDraft();
  app.draftConfig.target = 'zone-b';
  await app.governedChange('submit');
  assert.equal(app.draftPreview, null);
  assert.match(app.configError, /Preview/);
  await app.previewDraft();
  await app.governedChange('submit');
  assert.equal(calls.length, 2);
  await app.governedChange('submit');
  assert.equal(app.configLookup, original);
  assert.match(app.configProgress, /unconfirmed/);
  assert.deepEqual(calls[2],{type:'config-submit',data:{kind:'trust-zone',target:'zone-b',payload:{zone:'zone-b'}}});
  for (status of ['review','merged','published','read-back-mismatch','verified','offline']) {
    await app.governedChange('status');
    assert.equal(app.canRevert, status === 'verified');
  }
  assert.match(app.configProgress, /Last known/);
  status = 'verified';
  await app.governedChange('status');
  await app.governedChange('revert');
  assert.equal(calls.at(-1).type,'config-status');
  await app.governedChange('revert');
  assert.deepEqual(calls.at(-1),{type:'config-revert',data:{change_id:original}});
  assert.equal(app.configLookup, 'change-2');
  assert.equal(app.configRecord.reverts, original);
  assert.equal(app.canRevert, false);
});

test('background Journey status does not cancel TRAIN reads and stale draft previews are discarded', async () => {
  let release;
  const {app} = await fixture({}, () => new Promise(resolve => {release = resolve;}));
  const train = app.trainCommand('read');
  app.epoch++;
  release({data:{train:{saved:{issuers:[]}}}});
  await train;
  assert.equal(app.trainSaved.issuers.length, 0);
  const preview = app.previewDraft();
  app.clearConfigError();
  release({data:{preview:{phase:'preview'}}});
  await preview;
  assert.equal(app.draftPreview,null);
});

test('IF-01 renders server freshness even when a panel clock is slightly ahead', async () => {
  const ts = new Date(Date.now() + 2000).toISOString();
  const feed = {source:'IF-01',version:2,run_id:'demo',connected:true,panels:{
    'guard-b':{state:'allowed',ts},'policy-b':{state:'allowed',ts,unavailable_reason:'VIS-STALE'}
  }};
  const {app} = await fixture({}, () => ({data:{feed}}));
  Object.assign(app,{activeView:'security-feed',feedRunOverride:'demo'});
  await app.pollFeed();
  assert.equal(app.securityFeed.panels['guard-b'].state,'allowed');
  assert.equal(app.securityFeed.panels['policy-b'].state,'UNKNOWN');
  app.stopFeed();
});

test('IF-01 keeps stale panels unknown and discards late or malformed observations', async () => {
  let release;
  const {app,timers} = await fixture({}, () => new Promise(resolve => {release = resolve;}));
  Object.assign(app,{activeView:'security-feed',feedRunOverride:'demo',runState:{runId:'journey'}});
  const feed = {source:'IF-01',version:2,run_id:'demo',connected:true,last_seq:2,
    panels:{'guard-b':{state:'allowed',unavailable_reason:'VIS-STALE'},'participant-a':{state:'ready'}}};
  let pending = app.pollFeed();
  release({data:{feed}});
  await pending;
  assert.equal(app.securityFeed.panels['guard-b'].state,'UNKNOWN');
  assert.equal(app.securityFeed.panels['participant-a'].state,'ready');
  assert.match(app.feedStatus,/1 unknown of 2/);
  pending = app.pollFeed();
  timers.get(app.feedDeadline).fn();
  release({data:{feed}});
  await pending;
  assert.equal(app.securityFeed.panels['participant-a'].state,'UNKNOWN');
  pending = app.pollFeed();
  release({data:{feed:{...feed,panels:{'guard-b':null}}}});
  await pending;
  assert.match(app.feedStatus,/VIS-DISCONNECTED/);
});
