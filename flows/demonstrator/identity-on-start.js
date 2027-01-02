'use strict';
const FLOW_BUILD_ID = 'c7ad4b901acbf8a2be408e1b54a729735bf13c5220fad677dcac7e81b94b92aa';
const OidcSearchParams = nodeUrl.URLSearchParams; const OidcURL = nodeUrl.URL;
const ISSUER = 'https://keycloak.85.215.131.155.sslip.io/realms/facis-ztd';
const ORIGIN = 'https://orce.85-215-131-155.sslip.io';
const ROLE_OPERATOR = 'ztd-operator', ROLE_OBSERVER = 'ztd-observer';
const SESSION_COOKIE = '__Secure-facis-ui', TX_COOKIE = '__Secure-facis-oidc';
const err = code => Object.assign(new Error(code), { code });
const random = () => crypto.randomBytes(32).toString('base64url');
const same = (a, b) => typeof a === 'string' && typeof b === 'string' && Buffer.byteLength(a) === Buffer.byteLength(b) && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
function cookies(req) {
  const values = Object.create(null);
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i <= 0) continue;
    const name=part.slice(0,i).trim(), value=part.slice(i+1).trim();
    // Cookie headers omit Path. A conflicting pair must never select a session by order.
    values[name] = Object.hasOwn(values,name) && values[name] !== value ? null : value;
  }
  return values;
}
function cookie(res, name, value, maxAge, frame = false, path = '/dev/ztd') {
  res.append('Set-Cookie', `${name}=${value}; Path=${path}; HttpOnly; Secure; SameSite=${frame ? 'None' : 'Lax'}; Max-Age=${maxAge}`);
}
function safeHeaders(res) { res.set('Cache-Control', 'no-store'); res.set('Pragma', 'no-cache'); res.set('X-Content-Type-Options', 'nosniff'); res.set('Referrer-Policy', 'no-referrer'); }
function reply(res, status, code, state) { safeHeaders(res); res.status(status).json({ ok: false, error: { code }, ...(state ? { state } : {}) }); }
function role(claims) { const roles = Array.isArray(claims.realm_access?.roles) ? claims.realm_access.roles : []; const op = roles.includes(ROLE_OPERATOR), ob = roles.includes(ROLE_OBSERVER); return op === ob ? null : op ? ROLE_OPERATOR : ROLE_OBSERVER; }
// The approved real targets: FACIS_APPROVED_REAL_TARGETS, a JSON object from a role to the base URL
// (an origin, http or https, nothing after it) of the service approved to replace its mock. Only the
// Participant backend can be: the protected resource is reached through the guard alone. Read once,
// strictly: a setting that is not exactly that approves nothing, and says why.
const REAL_ROLES = ['participant-backend'];
const NO_REAL_TARGETS = Object.freeze({});
// Every role a real service can replace, approved or not: the shape a stored change may have.
const REAL_SHAPE = Object.freeze(Object.fromEntries(REAL_ROLES.map(role => [role, true])));
function approvedRealTargets(raw) {
  if (raw === undefined || raw === null || raw === '') return {targets:NO_REAL_TARGETS};
  const refused = reason => ({targets:NO_REAL_TARGETS, error:'FACIS_APPROVED_REAL_TARGETS approves nothing: '+reason});
  let value;
  try { value = JSON.parse(String(raw)); } catch { return refused('it is not JSON'); }
  if (!value || typeof value !== 'object' || Array.isArray(value)) return refused('it is not an object of role to base URL');
  const targets = {};
  for (const [role, base] of Object.entries(value)) {
    if (!REAL_ROLES.includes(role)) return refused(JSON.stringify(role).slice(0,80)+' is not a role a real service can replace');
    let url; try { url = new OidcURL(String(base)); } catch { return refused('the base URL of '+role+' is not a URL'); }
    if (typeof base !== 'string' || !['http:','https:'].includes(url.protocol) || url.username || url.password || url.origin !== base) return refused('the base URL of '+role+' is not an http or https origin without credentials, path, query or fragment');
    targets[role] = url.origin;
  }
  return {targets:Object.freeze(targets)};
}
function validateConfigChange(d, approved = NO_REAL_TARGETS) {
  const object = v => v && typeof v === 'object' && !Array.isArray(v);
  const exact = (v, keys) => object(v) && Object.keys(v).length === keys.length && keys.every(k => Object.hasOwn(v,k));
  const fail = () => { throw err('CFG-SCHEMA-INVALID'); };
  if (!exact(d,['kind','target','payload'])) fail();
  const targets = {'trust-zone':['zone-a','zone-b'],'policy-ref':['guard-a','guard-b'],measurement:['zone-a-gateway','zone-b-gateway'],'mock-replacement':['participant-backend','protected-resource'],
    'protected-resource':['sample-report'],'participant-backend':['journey'],'attestation-procedure':['zone-a-zone-b'],'dns-record':['zone-a-trust-list']};
  if (typeof d.kind!=='string' || !Object.hasOwn(targets,d.kind) || !targets[d.kind].includes(d.target)) fail();
  const p=d.payload;
  // One field from a fixed set: the services, backends and modes the deployment offers.
  const choice = (key, values) => { if (!exact(p,[key]) || !values.includes(p[key])) fail(); };
  if (d.kind==='trust-zone' && (!exact(p,['zone']) || p.zone!==d.target)) fail();
  if (d.kind==='measurement' && (!exact(p,['digest']) || typeof p.digest!=='string' || !/^sha256:[0-9a-f]{64}$/.test(p.digest))) fail();
  if (d.kind==='mock-replacement') {
    choice('adapter',['mock','real']);
    // real only for a role the deployment approved a target for; the target is the server's, never the request's.
    if (p.adapter==='real' && !Object.hasOwn(approved,d.target)) throw err('CFG-REAL-API-UNAVAILABLE');
  }
  if (d.kind==='protected-resource') choice('endpoint',['resource-a','resource-b']);
  if (d.kind==='participant-backend') choice('backend',['participant-a','participant-b']);
  if (d.kind==='attestation-procedure') choice('mode',['mutual','server-side','client-side']);
  if (d.kind==='dns-record' && (!exact(p,['uri']) || typeof p.uri!=='string' || p.uri.length>200 ||
    !/^https:\/\/[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+(\/[A-Za-z0-9._~-]+)*\/?$/.test(p.uri))) fail();
  if (d.kind==='policy-ref' && (!exact(p,['bundle','revision']) || [p.bundle,p.revision].some(v=>typeof v!=='string' || !v.trim() || v.length>200))) fail();
  return {...d, payload:{...p}, validation:d.kind==='policy-ref'?'awaiting-registry':'local-schema-valid', phase:'preview'};
}
const SCENARIO_ROUTES = {
  '/ztd/scenario/reset':'reset', '/ztd/scenario/revoke':'revoke', '/ztd/scenario/tamper':'tamper'
};
const FIXTURE_GATEWAY = 'gateway-b';
const FIXTURE_MEASUREMENT = '1'.repeat(64);
const FIXTURE_CREDENTIAL = 'https://issuer.fixture.invalid#urn:uuid:00000000-0000-4000-8000-0000000000aa';
const SCENARIO_MUTATIONS = ['start','next','reset'];

function scenarioHooks({now = Date.now, step, mode = 'fixture', runtime, audit} = {}) {
  const live = mode === 'live';
  const label = {mode,fixtureOnly:mode === 'fixture'};
  const operatorOf = s => {
    const value = live ? s.operatorClaim : s.claims.preferred_username;
    return typeof value==='string' && value.trim() ? value : undefined;
  };
  const recovered = runtime?.recovery;
  let lock = recovered ? {holder:null,phase:'failed',runId:recovered.runId,
    previousAttemptId:recovered.attemptId,baseline:recovered.status===0 ? {status:0} : {}} : null;
  let publicationLock = null;
  let generation = random();
  let seeded = false;
  let preparation = null;
  const attempts = new Map(), refusals = new Map(), runs = new Map();
  const copy = value => JSON.parse(JSON.stringify(value));
  function retain(map,key,value) {
    if (!map.has(key) && map.size >= 256) map.delete(map.keys().next().value);
    map.set(key,value);
  }
  function record(row,refused = false) {
    retain(refused ? refusals : attempts,row.attemptId,copy(row));
    if (row.runId) {
      const entries=runs.get(row.runId) || [];
      retain(runs,row.runId,[...entries.slice(-63),copy(row)]);
    }
  }
  function evidence(runId,attemptId) {
    const value = runId ? runs.get(runId) : attempts.get(attemptId) || refusals.get(attemptId);
    return value ? {runId,attemptId,records:copy(runId ? value : [value]),...label} : null;
  }
  function rejectAttempt(s, hook, data, code) {
    const input=!label.fixtureOnly ? {} : Object.fromEntries(['scenario','profile','variant']
      .filter(k=>typeof data?.[k]==='string' && data[k].length<=120).map(k=>[k,data[k]]));
    const row={attemptId:random(),hook,operator:operatorOf(s),
      input,at:new Date(now()).toISOString(),
      outcome:code,readBack:[],steps:[],...label};
    record(row,true);
    return row;
  }
  const fixture = {bit:0,measurements:[FIXTURE_MEASUREMENT],reported:FIXTURE_MEASUREMENT};
  const runStep = live ? runtime.step : step || (async (name, value) => {
    switch (name) {
      case 'publish-status': fixture.bit = value; return;
      case 'read-status': return fixture.bit;
      case 'publish-measurements': fixture.measurements = [...value]; return;
      case 'read-measurements': return [...fixture.measurements];
      case 'gateway-measurement': return fixture.reported;
      case 'verify-revocation': return fixture.bit === 1 ? 'revoked' : 'verified';
      case 'verify-new-channel': return fixture.measurements.includes(fixture.reported) ? 'attested' : 'CHAN-MEASUREMENT-MISMATCH';
      case 'reset-resource': return {status:'reset',seedVersion:'v1'};
      case 'reset-participant': return {state:'idle',history:[{state:'idle',reason:'reset'}]};
      case 'observe-bootstrap': return 'ready';
      default: return true; // Synthetic cache expiry and token retirement steps.
    }
  });
  const owner = s => JSON.stringify([s.subject,s.sid]);
  const conflict = code => ({status:409,code});
  const scenario = type => type === 'revoke' ? 'atlas-revoked-credential' :
    type === 'tamper' ? 'atlas-tampered-measurement' : null;
  const result = () => ({generation});
  function getStatus() {
    const state = mode === 'unavailable' ? mode : publicationLock ? 'publication' :
      lock?.phase === 'ready' && lock.expected === scenario('revoke') ? 'revoked' :
      lock?.phase || (seeded ? 'idle' : 'unseeded');
    return {scenarioMode:mode,scenarioLive:live,scenarioAcquireRoute:Boolean(live && runtime.requireAcquisition),scenarioFixtures:label.fixtureOnly,scenarioState:state,
      scenarioLocked:Boolean(lock || publicationLock),scenarioRecoveryRequired:state==='failed',
      scenarioResetRequired:['unseeded','failed','finished'].includes(state) || (live && state==='revoked')};
  }
  function checkpoint(action, attemptId, runId) {
    runtime.checkpoint({version:1,action,attemptId,runId,at:now(),status:lock.baseline.status,
      holder:crypto.createHash('sha256').update(lock.holder).digest('hex')});
  }
  function gate(type, s, data) {
    if (!SCENARIO_MUTATIONS.includes(type)) return null;
    if (mode === 'unavailable') return 'SCENARIO_HOOK_UNAVAILABLE';
    if (publicationLock) return 'SCENARIO_CONFLICT';
    // Live resource access runs outside ORCE. Only the scenario routes
    // can coordinate changes to the live seed.
    if (live || type === 'reset') return 'SCENARIO_USE_HOOK';
    if (lock && (lock.holder !== owner(s) || ['busy','failed'].includes(lock.phase))) return 'SCENARIO_CONFLICT';
    if (type === 'next') return lock?.phase === 'running' ? null : 'SCENARIO_NOT_STARTED';
    if (!seeded) return 'SCENARIO_RESET_REQUIRED';
    if (lock?.phase === 'running') return 'SCENARIO_CONFLICT';
    if (lock?.expected && lock.expected !== data.scenario) return 'SCENARIO_CONFLICT';
    if (['atlas-revoked-credential','atlas-tampered-measurement'].includes(data.scenario) &&
        lock?.expected !== data.scenario) return 'SCENARIO_HOOK_REQUIRED';
    return null;
  }
  function start(s, data, expectedGeneration, runId) {
    if (!runId || expectedGeneration !== generation) return {code:'SCENARIO_CONFLICT'};
    const code = gate('start',s,data);
    if (code) return {code};
    if (!lock) lock = {holder:owner(s),baseline:{},phase:'ready'};
    lock.phase = 'running';
    lock.runId = runId;
    retain(runs,runId,[]);
    const rows = preparation ? [{...preparation,runId}] : [];
    for (const row of rows) record(row);
    return {evidence:rows};
  }
  function publication(current) {
    return mode==='unavailable' || publicationLock || (live && !seeded && !current) ||
      (lock && current !== lock) ? conflict('SCENARIO_CONFLICT') : {status:200};
  }
  function beginPublication({recover=false}={}) {
    // Recovery may resume a read-only poll before the first reset, never a new submission.
    if (recover ? (!live || publicationLock || (lock && lock.phase!=='failed')) : publication().status!==200) return null;
    const release = live ? runtime.acquire() : () => {};
    if (!release) return null;
    publicationLock = release;
    return () => { if (publicationLock === release) { publicationLock = null; release(); } };
  }
  async function hook(type, data, s, holderPresent) {
    const operator = operatorOf(s);
    const steps = [];
    const attemptId=random();
    let runId=lock?.holder===owner(s) ? lock.runId : undefined;
    let baseline, failureStep, input, failureCode, runnerCode;
    const previousAttemptId=lock?.previousAttemptId;
    const recovery=type==='reset' && Boolean(lock && (lock.phase==='failed' || lock.holder!==owner(s)));
    const structuredBaseline = value => JSON.parse(JSON.stringify(value));
    const complete = (status,code) => {
      const row = {attemptId,runId,hook:type,operator,input,baseline:baseline ? structuredBaseline(baseline) : undefined,
        at:new Date(now()).toISOString(),outcome:code || 'ok',step:failureStep,
        recovery:recovery && Boolean(baseline),previousAttemptId,failureCode,runnerCode,
        readBack:steps.filter(x=>x.step.startsWith('read-')),steps,...label};
      record(row);
      if (status===200 && type!=='reset') preparation = row;
      return {status,code,step:failureStep,record:row};
    };
    if (mode==='unavailable') return complete(503,'SCENARIO_HOOK_UNAVAILABLE');
    if (publicationLock || (live && lock?.phase==='running')) return complete(409,'SCENARIO_CONFLICT');
    if (lock && (lock.phase === 'busy' || (lock.holder !== owner(s) &&
        (type !== 'reset' || holderPresent(lock.holder))) ||
        (type !== 'reset' && lock.phase !== 'ready'))) return complete(409,'SCENARIO_CONFLICT');
    if (live) {
      input = data?.profile==='participant-reader' ? {profile:'participant-reader'} : {};
    } else if (data && typeof data==='object' && !Array.isArray(data)) {
      input = Object.fromEntries(['profile','credential','gateway','measurement']
        .filter(k=>typeof data[k]==='string' && data[k].length<=128).map(k=>[k,data[k]]));
    }
    const exact = keys => data && typeof data === 'object' && !Array.isArray(data) &&
      Object.keys(data).length === keys.length && keys.every(k=>Object.hasOwn(data,k));
    if (typeof operator !== 'string' || !operator) return complete(403,'UI-NOT-AUTHORISED');
    if (live && !['reset','revoke'].includes(type)) return complete(503,'SCENARIO_STEP_UNAVAILABLE');
    if ((type==='reset' && !exact([])) ||
        (type==='revoke' && ((!exact(['profile']) && (live || !exact(['profile','credential']))) || data.profile!=='participant-reader' || (Object.hasOwn(data,'credential') && data.credential!==FIXTURE_CREDENTIAL))) ||
        (type==='tamper' && (!exact(['gateway','measurement']) || data.gateway!==FIXTURE_GATEWAY ||
          typeof data.measurement!=='string' || !/^[0-9a-f]{64}$/.test(data.measurement)))) return complete(400,'INVALID_SCENARIO_INPUT');
    if (type !== 'reset' && (!seeded || lock?.expected)) return complete(409,'SCENARIO_RESET_REQUIRED');
    const release = live && runtime.acquire();
    if (live && !release) return complete(409,'SCENARIO_CONFLICT');
    const prior = lock;
    if (!lock) lock={holder:owner(s),baseline:{},phase:'ready'};
    runId=lock.runId; // Preserve ownership of restore evidence even across recovery takeover.
    lock.holder=owner(s);
    lock.phase='busy';
    baseline=lock.baseline;
    const stepContext = live ? Object.freeze({scenarioId:attemptId,preferredUsername:operator,subject:s.subject}) : undefined;
    async function perform(name, value, check = () => true) {
      failureStep=name;
      if (name==='publish-measurements' && publication(lock).status!==200) throw Error();
      const observed = await runStep(name,value,stepContext);
      steps.push({step:live && name==='fixture-cache-expiry' ? 'cache-expiry' : name,result:observed,at:new Date(now()).toISOString(),
        ...(name==='fixture-cache-expiry' ? {waitSeconds:Math.max(value.statusListSeconds||0,value.trustListSeconds||0),simulated:!live} : {})});
      if (!check(observed)) throw err('SCENARIO_READBACK_MISMATCH');
      failureStep=undefined;
      return observed;
    }
    const equals = wanted => actual => JSON.stringify(wanted)===JSON.stringify(actual);
    try {
      if (live) {
        failureStep='recovery-checkpoint';
        checkpoint(type,attemptId,runId);
        lock.previousAttemptId = attemptId;
        failureStep=undefined;
      }
      if (type==='reset') {
        await perform('publish-status',0);
        await perform('read-status',undefined,equals(0));
        if (baseline.measurements) {
          await perform('publish-measurements',baseline.measurements);
          await perform('read-measurements',undefined,equals(baseline.measurements));
        }
        await perform('fixture-cache-expiry',{statusListSeconds:60,trustListSeconds:baseline.measurements ? 300 : 0},equals(true));
        await perform('reset-resource',undefined,v=>v?.status==='reset' && v.seedVersion==='v1');
        await perform('reset-participant',undefined,v=>v?.state==='idle' && v.history?.length===1 &&
          v.history[0].state==='idle' && v.history[0].reason==='reset');
        await perform('observe-bootstrap',undefined,equals('ready'));
        if (live) {
          failureStep='recovery-checkpoint';
          runtime.checkpoint(null);
          failureStep=undefined;
        }
        seeded=true;
        lock=null;
        preparation=null;
        generation=random();
      } else if (type==='revoke') {
        await perform('read-status',undefined,equals(0));
        baseline.status=0;
        if (live) {
          failureStep='recovery-checkpoint';
          checkpoint(type,attemptId,runId);
          failureStep=undefined;
        }
        await perform('publish-status',1);
        await perform('read-status',undefined,equals(1));
        await perform('fixture-cache-expiry',{statusListSeconds:60},equals(true));
        await perform('retire-fixture-token',data.profile,equals(true));
        await perform('verify-revocation',undefined,equals('revoked'));
        if (live && runtime.requireAcquisition) {
          await perform('acquire-route',undefined,v=>v?.outcome==='refused' &&
            v.code==='CRED-OUTCOME-NOT-VERIFIED' && v.cause==='CRED-REVOKED');
        }
      } else {
        const published=await perform('read-measurements',undefined,Array.isArray);
        const running=await perform('gateway-measurement');
        if (published.length!==1 || published[0]!==running || typeof running!=='string' ||
            !/^[0-9a-f]{64}$/.test(running)) { lock=prior; return complete(409,'SCENARIO_BASELINE_UNAVAILABLE'); }
        if (published.includes(data.measurement)) { lock=prior; return complete(400,'INVALID_SCENARIO_INPUT'); }
        baseline.measurements=[...published];
        await perform('publish-measurements',[data.measurement]);
        await perform('read-measurements',undefined,equals([data.measurement]));
        await perform('fixture-cache-expiry',{trustListSeconds:300},equals(true));
        await perform('verify-new-channel',undefined,equals('CHAN-MEASUREMENT-MISMATCH'));
      }
      if (lock) { lock.phase='ready'; lock.expected=scenario(type); }
      return complete(200);
    } catch (error) {
      const reasons = ['SCENARIO_AUTH_UNCONFIGURED','SCENARIO_AUTH_REJECTED','SCENARIO_BACKEND_CONFLICT',
        'SCENARIO_HTTP_FAILURE','SCENARIO_STEP_TIMEOUT','SCENARIO_CONNECTION_FAILED',
        'SCENARIO_RESPONSE_INVALID','SCENARIO_RESPONSE_TOO_LARGE','SCENARIO_CONTRACT_INVALID',
        'SCENARIO_READBACK_MISMATCH','SCENARIO_STEP_UNAVAILABLE','SCENARIO_CHECKPOINT_UNAVAILABLE'];
      if (/^HOOK-[A-Z0-9-]{1,60}$/.test(error?.runnerCode || '')) runnerCode=error.runnerCode;
      failureCode = failureStep==='recovery-checkpoint' ? 'SCENARIO_CHECKPOINT_UNAVAILABLE' :
        reasons.includes(error?.code) ? error.code : 'SCENARIO_STEP_FAILED';
      lock.phase='failed';
      return complete(503,type==='reset'?'SCENARIO_RESTORE_FAILED':'SCENARIO_HOOK_FAILED');
    } finally { if (release) release(); }
  }
  return {mode,audit,gate,start,hook,publication,beginPublication,result,evidence,rejectAttempt,getStatus};
}

function configuredScenarioHooks() {
  if (typeof env === 'undefined') return null;
  const mode = env.get('FACIS_SCENARIO_MODE') || '';
  const fixture = env.get('FACIS_SCENARIO_FIXTURES') === '1';
  if (!mode && !fixture || mode==='disabled' && !fixture) return null;
  const audit=typeof global.get==='function' ? global.get('facisScenarioAudit') : undefined;
  if (mode==='fixture' || !mode && fixture) return scenarioHooks({audit});
  if (mode==='live' && !fixture) {
    try {
      const binding = global.get('facisScenarioRuntime');
      const runtime = typeof audit?.write==='function' && binding?.mode==='live' && binding.bind();
      if (runtime && ['acquire','step','checkpoint'].every(key=>typeof runtime[key]==='function'))
        return scenarioHooks({mode,runtime,audit});
    } catch { /* Missing binding, unavailable storage or an outstanding operation. */ }
  }
  return scenarioHooks({mode:'unavailable',audit});
}

// BEGIN embedded governed-config.js
// IF-06 orchestration. The deployment supplies a trusted PR adapter, never a TSPA writer.
// The factory is self-contained so the identity flow can embed the same implementation.
// validate checks a change's shape, for new changes and for what the journal, the provider's baseline
// and read-back hold; approve (optional) checks only what is newly submitted, a revert included, so a
// change the deployment no longer approves can still be read and backed out.
function createGovernedConfig({provider, validate, approve, beginPublication, randomUUID, now = Date.now,
  fixtureOnly = false, journal, timeoutMs = 10000} = {}) {
  const commands = ['config-submit', 'config-status', 'config-revert'];
  let enabled = false, stopped = false;
  const records = new Map();
  let active = null;
  const copy = value => JSON.parse(JSON.stringify(value));
  const auditTime = () => new Date(now()).toISOString();
  const validId = value => typeof value === 'string' &&
    /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(value);
  const revision = value => typeof value === 'string' && /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(value);
  const reject = (status, code) => ({status, code});
  const result = (row, status = 200) => ({status, data:copy(row.public)});
  const unavailable = () => reject(503, 'CFG-PROVIDER-UNAVAILABLE');
  const conflict = () => reject(409, 'SCENARIO_CONFLICT');
  // Bound the caller even if the integration ignores its own deadline.
  // Expiry after submission never permits a second publication.
  async function call(method,...args) {
    let timer;
    try {
      const deadline = new Promise((_,fail) => {timer = setTimeout(() => fail(Error()),timeoutMs);});
      return await Promise.race([provider[method](...args),deadline]);
    } finally { clearTimeout(timer); }
  }

  // Use the exact same local validation as preview. Keep uncontracted issuer
  // changes out even if a future adapter claims to understand them.
  function draft(input) {
    if (!['trust-zone','policy-ref','measurement','mock-replacement','protected-resource','participant-backend',
      'attestation-procedure','dns-record'].includes(input?.kind)) throw Error();
    const {kind, target, payload} = validate(input);
    if (kind === 'measurement' && !/^sha256:[0-9a-f]{64}$/.test(payload.digest)) throw Error();
    return {kind, target, payload:copy(payload)};
  }
  function same(a, b) {
    return a.kind === b.kind && a.target === b.target &&
      Object.keys(a.payload).length === Object.keys(b.payload).length &&
      Object.keys(a.payload).every(k => Object.hasOwn(b.payload, k) && a.payload[k] === b.payload[k]);
  }
  function release(row) {
    if (active !== row) return;
    row.release();
    active = null;
  }
  // The pending change is already journalled before provider submission.
  // Release only this instance's publication lease. Never clear the journal
  // or release a scenario hook owned by a different operation.
  function stop() {
    stopped = true;
    enabled = false;
    if (active) release(active);
  }
  function remember(row) {
    if (records.size >= 128) {
      const candidates = [...records.values()].filter(r => r !== row.original);
      const evict = candidates.find(r => r.public.progress === 'rejected') || candidates[0];
      records.delete(evict.public.change.change_id);
    }
    records.set(row.public.change.change_id,row);
  }
  // Only the private server journal may supply these records. Never persist
  // adapter objects, promises, sessions, lock callbacks or provider responses.
  function checkpoint(finished = false) {
    if (stopped) return false;
    if (fixtureOnly === true) return true;
    try {
      const snapshot = {version:1,active:finished ? null : active.public.change.change_id,
        records:[...records.values()].map(({public:data,baseline,baseRevision,identity,merged,revertId}) =>
          ({public:data,baseline,baseRevision,identity,merged,revertId}))};
      if (journal.save(copy(snapshot)) !== true) throw Error();
      return true;
    } catch {
      enabled = false;
      return false;
    }
  }
  function recorded(row,status = 200,finished = false) {
    if (!checkpoint(finished)) return unavailable();
    if (finished) release(row);
    return result(row,status);
  }
  function restore() {
    journal ??= provider.journal;
    if (typeof journal?.load !== 'function' || typeof journal.save !== 'function') throw Error();
    const snapshot = copy(journal.load());
    if (snapshot?.version !== 1 || !Array.isArray(snapshot.records) || snapshot.records.length > 128 ||
        (snapshot.active !== null && !validId(snapshot.active))) throw Error();
    for (const saved of snapshot.records) {
      const {public:data,baseline,baseRevision,identity,merged,revertId} = saved;
      const {change,progress,receipt,readBack,reverts} = data;
      const {change_id:id,kind,target,payload,requested_by:actor,phase} = change;
      const pending = id === snapshot.active;
      const states = pending ? ['submission-unknown','unavailable','review','merged','published','read-back-mismatch'] :
        ['verified','rolled-back','rejected'];
      if (!validId(id) || records.has(id) || !states.includes(progress) ||
          typeof actor !== 'string' || !actor.trim() || (reverts && !validId(reverts)) ||
          (revertId && !validId(revertId)) || (merged !== undefined && merged !== true) ||
          (pending && phase !== (change.pr_url ? 'applied' : 'validated'))) throw Error();
      draft({kind,target,payload});
      const row = {public:data,merged,revertId};
      if (progress === 'rejected') {
        if (phase !== 'rejected' || typeof change.reason_code !== 'string') throw Error();
      } else {
        if (!revision(baseRevision) || !identity || typeof identity !== 'object' || Array.isArray(identity) ||
            Object.keys(identity).some(k => !['framework','uuid'].includes(k))) throw Error();
        if (Object.keys(identity).length && (typeof identity.framework !== 'string' ||
            !/^[a-z0-9.-]{1,253}$/.test(identity.framework) || !validId(identity.uuid))) throw Error();
        row.baseline = draft(baseline);
        if (row.baseline.kind !== kind || (kind !== 'trust-zone' && row.baseline.target !== target) ||
            same(row.baseline,change)) throw Error();
        row.identity = identity;
        row.baseRevision = baseRevision;
        if (receipt && (!validReceipt(row,receipt) || !merged)) throw Error();
        if (!pending && (!receipt || readBack?.matched !== true || !change.pr_url ||
            phase !== (reverts ? 'rolled_back' : 'applied'))) throw Error();
      }
      if (change.pr_url) markPR(row,change);
      if (pending && reverts) {
        row.original = records.get(reverts);
        if (row.original?.revertId !== id || row.original.public.progress !== 'verified' ||
            !same(change,row.original.baseline)) throw Error();
      }
      records.set(id,row);
    }
    if (snapshot.active !== null) {
      const row = records.get(snapshot.active);
      if (!row) throw Error();
      row.release = beginPublication({recover:true});
      if (typeof row.release !== 'function') throw Error();
      active = row;
    }
  }
  try {
    enabled = Number.isSafeInteger(timeoutMs) && timeoutMs > 0 && timeoutMs <= 10000 &&
      [validate, beginPublication, randomUUID].every(fn => typeof fn === 'function') &&
      (approve === undefined || typeof approve === 'function') &&
      ['validate','submit','status','readBack'].every(key => typeof provider?.[key] === 'function');
    if (enabled && fixtureOnly !== true) restore();
  } catch { enabled = false; }
  function validReceipt(row,receipt) {
    return receipt?.change_id === row.public.change.change_id && revision(receipt.revision) &&
      receipt.revision.length === row.baseRevision.length && receipt.revision !== row.baseRevision &&
      (!row.public.receipt || receipt.revision === row.public.receipt.revision) &&
      receipt.framework === row.identity.framework && receipt.uuid === row.identity.uuid;
  }
  function markPR(row, state) {
    const change = row.public.change;
    if (state?.change_id !== change.change_id || typeof state.pr_url !== 'string' ||
        !/^https:\/\/github\.com\/[a-zA-Z0-9_-]+\/[a-zA-Z0-9_.-]+\/pull\/[1-9][0-9]*$/.test(state.pr_url) ||
        (change.pr_url && change.pr_url !== state.pr_url)) throw Error();
    if (!change.pr_url) Object.assign(change, {phase:'applied', pr_url:state.pr_url, audit_ts:auditTime()});
  }

  async function submit(input, operator, original) {
    if (active) return conflict();
    if (original && (original.public.progress !== 'verified' || original.revertId)) {
      return reject(409, 'CFG-REVERT-NOT-AVAILABLE');
    }
    let next;
    try { next = draft(input); if (approve) approve(next); }
    catch (e) { return reject(400, e.code === 'CFG-REAL-API-UNAVAILABLE' ? e.code : 'CFG-SCHEMA-INVALID'); }
    let id, unlock;
    try {
      id = randomUUID();
      if (!validId(id) || records.has(id)) return unavailable();
      unlock = beginPublication();
    } catch { return unavailable(); }
    if (typeof unlock !== 'function') return conflict();
    const change = {change_id:id, ...next, requested_by:operator, phase:'preview'};
    const row = {release:unlock, original, public:{change, progress:'submission-unknown'}};
    if (original) row.public.reverts = original.public.change.change_id;
    active = row;
    let context;
    try {
      const validation = await call('validate',copy(change), {reverts:row.public.reverts});
      if (stopped) return unavailable();
      const fail = code => {
        Object.assign(change,{phase:'rejected',reason_code:code});
        row.public.progress = 'rejected';
        remember(row);
        const saved = checkpoint(true);
        release(row);
        return saved ? {...result(row,422),code} : unavailable();
      };
      if (validation?.json_schema === false) return fail('CFG-SCHEMA-INVALID');
      if (validation?.shacl === false) return fail('CFG-SHAPE-INVALID');
      if (next.kind === 'policy-ref' && validation?.registry === false) return fail('CFG-REGISTRY-INVALID');
      if (validation?.json_schema !== true || validation.shacl !== true ||
          (next.kind === 'policy-ref' && validation.registry !== true)) throw Error();
      // A reviewed revert requires a known previous value. Creation/removal needs
      // its own approved contract; never treat an absent baseline as deletion.
      row.baseline = draft(validation.baseline);
      if (row.baseline.kind !== next.kind ||
          (next.kind !== 'trust-zone' && row.baseline.target !== next.target) ||
          !revision(validation.baseRevision)) return fail('CFG-BASELINE-INVALID');
      if (original && (!same(row.baseline, original.public.change) ||
          validation.baseRevision !== original.public.receipt.revision)) return fail('CFG-BASELINE-CHANGED');
      if (same(row.baseline, next)) return fail('CFG-NO-CHANGE');
      row.identity = {};
      if (validation.framework !== undefined || validation.uuid !== undefined) {
        if (typeof validation.framework !== 'string' || !/^[a-z0-9.-]{1,253}$/.test(validation.framework) ||
            !validId(validation.uuid)) return fail('CFG-BASELINE-INVALID');
        row.identity = {framework:validation.framework, uuid:validation.uuid};
      }
      if (original && (row.identity.framework !== original.identity.framework ||
          row.identity.uuid !== original.identity.uuid)) return fail('CFG-BASELINE-CHANGED');
      row.baseRevision = validation.baseRevision;
      context = {baseline:copy(row.baseline), baseRevision:row.baseRevision,
        ...row.identity, ...(original ? {reverts:row.public.reverts} : {})};
      change.phase = 'validated';
      change.validation = {json_schema:true, shacl:true};
    } catch {
      release(row);
      return unavailable();
    }

    remember(row);
    if (original) original.revertId = id;
    if (!checkpoint()) {
      release(row);
      return unavailable();
    }
    row.submitting = true;
    try {
      // Only this call can request a PR. Never retry a lost acknowledgement.
      const response = await call('submit',copy(change), context);
      if (stopped) return unavailable();
      markPR(row,response);
      row.public.progress = 'review';
      return recorded(row);
    } catch {
      if (stopped) return unavailable();
      row.public.progress = 'submission-unknown';
      return result(row, 202);
    } finally { row.submitting = false; }
  }

  async function reconcile(row) {
    const data = row.public, change = data.change;
    try {
      const state = await call('status',change.change_id);
      if (stopped) return unavailable();
      if (state?.change_id !== change.change_id) throw Error();
      // Rejection means the adapter has positively established no publish took place.
      if (state.status === 'rejected' && !row.merged) {
        if (change.pr_url || state.pr_url) markPR(row, state);
        change.phase = 'rejected';
        change.reason_code = 'CFG-REVIEW-REJECTED';
        data.progress = 'rejected';
        if (row.original) delete row.original.revertId;
        return recorded(row,200,true);
      }
      markPR(row, state);
      if (state.status === 'review' && !row.merged) data.progress = 'review';
      else if (state.status === 'merged' && !data.receipt) {
        row.merged = true;
        data.progress = 'merged';
      } else if (state.status === 'published') {
        row.merged = true;
        const receipt = state.receipt;
        if (!validReceipt(row,receipt)) throw Error();
        data.receipt ??= {change_id:change.change_id, revision:receipt.revision, ...row.identity, observedAt:auditTime()};
        data.progress = 'published';
        delete data.readBack;
        const proof = await call('readBack',copy(change), copy(data.receipt));
        if (stopped) return unavailable();
        const matched = proof?.framework === row.identity.framework && proof?.uuid === row.identity.uuid &&
          same(change, draft(proof.effective));
        data.readBack = {observedAt:auditTime(), matched};
        if (!matched) data.progress = 'read-back-mismatch';
        else {
          data.progress = row.original ? 'rolled-back' : 'verified';
          if (row.original) {
            change.phase = 'rolled_back';
            row.original.public.progress = 'rolled-back';
            row.original.public.revertedBy = change.change_id;
          }
          return recorded(row,200,true);
        }
      } else throw Error();
      return recorded(row);
    } catch {
      // Receipts remain evidence of publication, never of effective state.
      data.progress = data.receipt ? 'published' : 'unavailable';
      delete data.readBack;
      return recorded(row, 202);
    }
  }

  async function command(type, data, session) {
    if (!commands.includes(type)) return reject(400, 'INVALID_COMMAND');
    const operator = session?.claims?.preferred_username;
    if ((session?.role !== 'ztd-operator' && !(type === 'config-status' && session?.role === 'ztd-observer')) ||
        typeof operator !== 'string' || !operator.trim()) return reject(403, 'CFG-NOT-AUTHORISED');
    if (!enabled) return unavailable();
    if (type === 'config-submit') return submit(data, operator);
    if (!data || !validId(data.change_id) || Object.keys(data).length !== 1) return reject(400, 'CFG-SCHEMA-INVALID');
    const row = records.get(data.change_id);
    if (!row) return reject(404, 'CFG-CHANGE-NOT-FOUND');
    if (type === 'config-revert') return submit(row.baseline, operator, row);
    if (row.submitting) return reject(409, 'CFG-SUBMISSION-IN-PROGRESS');
    if (active !== row) return result(row);
    // Multiple observers share one read-only poll. No observer can initiate a change.
    row.poll ??= reconcile(row).finally(() => { delete row.poll; });
    return row.poll;
  }
  return {get enabled() { return enabled; }, busy:() => active !== null, command, stop};
}

// END embedded governed-config.js
class UIAuth {
  constructor(options = {}) {
    this.refreshHooks=options.refreshHooks;
    const setting = name => typeof env !== 'undefined' && typeof env.get === 'function' ? env.get(name) : '';
    const issuerSetting = setting('FACIS_OIDC_ISSUER');
    this.issuer = options.issuer || issuerSetting || ISSUER;
    this.origin = options.origin || setting('FACIS_UI_ORIGIN') || ORIGIN;
    try {
      const ui = new OidcURL(this.origin), id = new OidcURL(this.issuer);
      if (ui.protocol !== 'https:' || ui.origin !== this.origin || id.protocol !== 'https:' ||
          this.issuer !== id.origin + id.pathname ||
          !/^\/realms\/[A-Za-z0-9._-]+$/.test(id.pathname)) throw Error();
    } catch { throw err('INVALID_IDENTITY_CONFIG'); }
    const approved = approvedRealTargets(options.approvedRealTargets !== undefined ? options.approvedRealTargets : setting('FACIS_APPROVED_REAL_TARGETS'));
    if (approved.error && typeof node !== 'undefined' && typeof node.warn === 'function') node.warn(approved.error);
    this.approvedRealTargets = approved.targets;
    // Shape only, for what is already recorded; the approval, for what is newly asked for.
    this.validateShape = d => validateConfigChange(d, REAL_SHAPE);
    this.validateChange = d => validateConfigChange(d, this.approvedRealTargets);
    this.clientId = 'ztd-ui'; this.loginMode = options.loginMode === 'password' ? 'password' : 'pkce'; this.passwordPending = 0; this.loginAttempts = new Map(); this.fetch = options.fetch || null; this.now = options.now || Date.now;
    this.attachHooks(options.hooks || null,options);
    this.callback = this.origin + '/dev/ztd/oidc/callback'; this.ui = this.origin + '/dev/facis-demo/'; this.postLogout = this.origin + '/dev/facis-demo/';
    this.protocol = this.issuer + '/protocol/openid-connect'; this.sessions = new Map(); this.ended = new Map(); this.transactions = new Map(); this.replays = new Map(); this.keys = null; this.keyAt = 0; this.keyFetch = null; this.refreshes = new Map(); this.limit = 500; this.generation = 0;
  }
  attachHooks(hooks,options) {
    this.hooks=hooks;
    const fixtureOnly=hooks?.mode==='fixture';
    this.governed=createGovernedConfig({
      provider:fixtureOnly ? options.governedFixtureProvider :
        hooks?.mode==='live' ? options.governedProvider : undefined,
      fixtureOnly, journal:fixtureOnly ? undefined : options.governedJournal,
      validate:this.validateShape, approve:this.validateChange, now:this.now, randomUUID:()=>crypto.randomUUID(),
      beginPublication:hooks?.beginPublication
    });
  }
  reset() { this.generation += 1; this.sessions.clear(); this.ended.clear(); this.transactions.clear(); this.replays.clear(); }
  cleanup() { const now = this.now(); for (const [k, v] of this.transactions) if (v.expires <= now) this.transactions.delete(k); for (const [k, v] of this.replays) if (v <= now) this.replays.delete(k); for (const [k, v] of this.ended) if (v <= now) this.ended.delete(k); for (const [k, v] of this.sessions) if (now - v.created >= 8 * 3600000 || now - v.last >= 30 * 60000) { this.sessions.delete(k); this.markExpired(k); } }
  markExpired(key) { if (this.ended.size >= this.limit) this.ended.delete(this.ended.keys().next().value); this.ended.set(key, this.now() + 300000); }
  async request(url, options = {}, tokenErrors = false) {
    // Native TLS transport: fixed issuer endpoints, absolute timeout, bounded body; no redirects.
    if (![this.protocol + '/token', this.protocol + '/certs'].includes(url)) throw err('INVALID_IDENTITY_ENDPOINT');
    const data = await new Promise((resolve, reject) => {
      let settled = false; const finish = (e, v) => { if (settled) return; settled = true; clearTimeout(timer); e ? reject(e) : resolve(v); };
      const request = https.request(url, { method: options.method || 'GET', headers: options.headers || {}, rejectUnauthorized: true }, response => {
        let size = 0, parts = []; response.on('data', chunk => { size += chunk.length; if (size > 131072) { finish(err('INVALID_IDENTITY_RESPONSE')); response.destroy(); request.destroy(); } else parts.push(chunk); });
        response.on('error', () => finish(err('IDENTITY_PROVIDER_UNAVAILABLE')));
        response.on('end', () => finish(null, { status: response.statusCode, text: Buffer.concat(parts).toString('utf8') }));
      });
      const timer = setTimeout(() => { finish(err('IDENTITY_PROVIDER_UNAVAILABLE')); request.destroy(); }, 10000);
      request.on('error', () => finish(err('IDENTITY_PROVIDER_UNAVAILABLE')));
      if (options.body) request.write(String(options.body)); request.end();
    });
    if (data.status < 200 || data.status >= 300) {
      if (!tokenErrors) throw err('IDENTITY_PROVIDER_UNAVAILABLE');
      let body; try { body = JSON.parse(data.text); } catch { throw err('INVALID_IDENTITY_RESPONSE'); }
      throw err(data.status >= 500 ? 'IDENTITY_PROVIDER_UNAVAILABLE' : ({ unauthorized_client: 'CLIENT_NOT_ALLOWED', invalid_client: 'CLIENT_NOT_ALLOWED', invalid_grant: 'LOGIN_REJECTED', invalid_scope: 'LOGIN_SCOPE_REJECTED' }[body.error] || 'LOGIN_REJECTED'));
    }
    try { return JSON.parse(data.text); } catch { throw err('INVALID_IDENTITY_RESPONSE'); }
  }
  async jwks(force = false) {
    if (this.keys && !force && this.now() - this.keyAt < 60000) return this.keys;
    if (this.keyFetch) return this.keyFetch;
    this.keyFetch = this.request(this.protocol + '/certs').then(data => { if (!Array.isArray(data.keys) || data.keys.length > 32) throw err('INVALID_JWKS'); this.keys = data.keys; this.keyAt = this.now(); return this.keys; }).finally(() => { this.keyFetch = null; }); return this.keyFetch;
  }
  async verify(token, { nonce = undefined, logout = false, requireSubject = true } = {}) {
    if (typeof token !== 'string' || token.length > 32768) throw err('INVALID_TOKEN'); const parts = token.split('.'); if (parts.length !== 3) throw err('INVALID_TOKEN'); let h, c;
    try { h = JSON.parse(Buffer.from(parts[0], 'base64url')); c = JSON.parse(Buffer.from(parts[1], 'base64url')); } catch { throw err('INVALID_TOKEN'); }
    if (h.alg !== 'RS256' || typeof h.kid !== 'string' || h.crit || !c || Array.isArray(c)) throw err('INVALID_TOKEN');
    let keys = await this.jwks(); let key = keys.find(k => k.kid === h.kid && k.kty === 'RSA' && (!k.alg || k.alg === 'RS256') && (!k.use || k.use === 'sig'));
    if (!key) { keys = await this.jwks(true); key = keys.find(k => k.kid === h.kid && k.kty === 'RSA' && (!k.alg || k.alg === 'RS256') && (!k.use || k.use === 'sig')); }
    if (!key || Buffer.from(key.n || '', 'base64url').length < 256) throw err('INVALID_TOKEN');
    let valid = false; try { valid = crypto.verify('RSA-SHA256', Buffer.from(parts[0] + '.' + parts[1]), crypto.createPublicKey({ key, format: 'jwk' }), Buffer.from(parts[2], 'base64url')); } catch { } if (!valid) throw err('INVALID_TOKEN');
    const now = Math.floor(this.now() / 1000), aud = typeof c.aud === 'string' ? [c.aud] : c.aud;
    if (c.iss !== this.issuer || !Array.isArray(aud) || !aud.includes(this.clientId) || (c.azp && c.azp !== this.clientId) || typeof c.iat !== 'number' || c.iat > now + 30 || (c.nbf && c.nbf > now + 30)) throw err('INVALID_TOKEN');
    if (!logout) { if (typeof c.exp !== 'number' || !Number.isFinite(c.exp)) throw err('TOKEN_EXP_MISSING'); if ((requireSubject || c.sub !== undefined) && (typeof c.sub !== 'string' || !c.sub)) throw err('TOKEN_SUB_MISSING'); if (c.exp <= now) { node.warn('FACIS token timing: remainingSeconds=' + Math.floor(c.exp - now) + ', lifetimeSeconds=' + Math.floor(c.exp - c.iat) + ', runtimeEpochSeconds=' + now + ', issuedAtEpochSeconds=' + c.iat); throw err('EXPIRED'); } }
    if (nonce && !same(nonce, c.nonce)) throw err('INVALID_NONCE');
    if (logout) { const events = c.events; if (now - c.iat > 300 || (c.exp !== undefined && c.exp <= now) || !c.jti || typeof c.jti !== 'string' || c.nonce !== undefined || !events || typeof events !== 'object' || !Object.hasOwn(events, 'http://schemas.openid.net/event/backchannel-logout') || !events['http://schemas.openid.net/event/backchannel-logout'] || typeof events['http://schemas.openid.net/event/backchannel-logout'] !== 'object' || Array.isArray(events['http://schemas.openid.net/event/backchannel-logout']) || (!c.sid && !c.sub)) throw err('INVALID_LOGOUT_TOKEN'); }
    return c;
  }
  async token(form) { return this.request(this.protocol + '/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new OidcSearchParams({ ...form, client_id: this.clientId }) }, true); }
  async tokens(data, nonce, previous) {
    let access, id; try { access = await this.verify(data.access_token); } catch (e) { node.warn('FACIS login: access token validation failed [' + (['INVALID_TOKEN', 'EXPIRED', 'TOKEN_EXP_MISSING', 'TOKEN_SUB_MISSING', 'INVALID_JWKS', 'IDENTITY_PROVIDER_UNAVAILABLE'].includes(e.code) ? e.code : 'VALIDATION_ERROR') + ']'); throw e; } try { id = await this.verify(data.id_token, { nonce, requireSubject: true }); } catch (e) { node.warn('FACIS login: ID token validation failed [' + (['INVALID_TOKEN', 'EXPIRED', 'TOKEN_EXP_MISSING', 'TOKEN_SUB_MISSING', 'INVALID_NONCE', 'INVALID_JWKS', 'IDENTITY_PROVIDER_UNAVAILABLE'].includes(e.code) ? e.code : 'VALIDATION_ERROR') + ']'); throw e; }
    const username = typeof access.preferred_username === 'string' && access.preferred_username ? access.preferred_username : access.sub;
    if ((access.sub !== id.sub) || (access.sid && id.sid && access.sid !== id.sid) || (previous && (id.sub !== previous.subject || (previous.sid && (id.sid || access.sid) !== previous.sid))) || typeof data.refresh_token !== 'string' || !data.refresh_token || data.refresh_token.length > 32768 || (previous && data.refresh_token === previous.refresh)) throw err('INVALID_IDENTITY_RESPONSE');
    return { access: data.access_token, idToken: data.id_token, refresh: data.refresh_token, claims: { ...access, preferred_username: username }, operatorClaim:access.preferred_username, subject: access.sub, username, sid: id.sid || access.sid, role: role(access), expires: access.exp * 1000 };
  }
  async session(req) {
    this.cleanup(); const key = cookies(req)[SESSION_COOKIE]; let s = this.sessions.get(key); if (!s) throw err(this.ended.has(key) ? 'EXPIRED' : 'LOGGED_OUT');
    if (this.now() >= s.expires) { this.sessions.delete(key); this.markExpired(key); throw err('EXPIRED'); }
    // Revalidate signature, issuer, audience and expiry on every request; never accept browser claims.
    const verifiedAccess = await this.verify(s.access); if (verifiedAccess.sub !== s.subject) throw err('INVALID_IDENTITY_RESPONSE'); s.operatorClaim = verifiedAccess.preferred_username; s.claims = { ...verifiedAccess, preferred_username: verifiedAccess.preferred_username || verifiedAccess.sub }; s.role = role(verifiedAccess);
    if (s.expires - this.now() < 60000) {
      if (!this.refreshes.has(key)) this.refreshes.set(key, this.token({ grant_type: 'refresh_token', refresh_token: s.refresh }).then(d => this.tokens(d, null, s)).then(updated => { if (!this.sessions.has(key)) throw err('LOGGED_OUT'); Object.assign(s, updated); return s; }).catch(e => { this.sessions.delete(key); throw e; }).finally(() => this.refreshes.delete(key)));
      s = await this.refreshes.get(key);
    }
    if (!this.sessions.has(key)) throw err('LOGGED_OUT'); s.last = this.now();
    // A prior flow may have owned the shared binding during initialization.
    if (this.hooks?.mode==='unavailable' && this.refreshHooks) {
      const next = this.refreshHooks();
      if (next.hooks?.mode==='live') this.attachHooks(next.hooks,next);
    }
    return s;
  }
  async login(req, res) {
    this.cleanup(); if (this.transactions.size >= this.limit) return reply(res, 503, 'IDENTITY_BUSY');
    const tx = random(), state = random(), nonce = random(), verifier = random(); this.transactions.set(tx, { state, nonce, verifier, expires: this.now() + 300000 }); cookie(res, TX_COOKIE, tx, 300); safeHeaders(res);
    const q = new OidcSearchParams({ client_id: this.clientId, redirect_uri: this.callback, response_type: 'code', scope: 'openid profile roles', state, nonce, code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256' }); res.redirect(303, this.protocol + '/auth?' + q);
  }
  async callbackHandler(req, res) {
    const generation = this.generation; const tx = cookies(req)[TX_COOKIE], v = this.transactions.get(tx); this.transactions.delete(tx); cookie(res, TX_COOKIE, '', 0); safeHeaders(res);
    const q = req.query; if (!v || v.expires <= this.now() || !same(v.state, q.state) || typeof q.code !== 'string' || q.code.length > 4096 || (q.iss && q.iss !== this.issuer)) return reply(res, 400, 'INVALID_OIDC_CALLBACK');
    try { this.cleanup(); if (this.sessions.size >= this.limit) throw err('IDENTITY_BUSY'); const data = await this.token({ grant_type: 'authorization_code', code: q.code, redirect_uri: this.callback, code_verifier: v.verifier }); const s = await this.tokens(data, v.nonce); if (generation !== this.generation) throw err('LOGIN_FAILED'); s.created = s.last = this.now(); s.csrf = random(); const key = random(); const old = cookies(req)[SESSION_COOKIE]; this.sessions.delete(old); this.sessions.set(key, s); this.sessionCookie(res, key, 8 * 3600); res.redirect(303, this.ui); } catch (e) { node.warn('FACIS login failed [' + (['CLIENT_NOT_ALLOWED', 'LOGIN_REJECTED', 'LOGIN_SCOPE_REJECTED', 'INVALID_IDENTITY_RESPONSE', 'IDENTITY_PROVIDER_UNAVAILABLE', 'INVALID_TOKEN', 'INVALID_NONCE', 'INVALID_JWKS', 'EXPIRED', 'TOKEN_EXP_MISSING', 'TOKEN_SUB_MISSING', 'IDENTITY_BUSY', 'LOGIN_FAILED'].includes(e.code) ? e.code : 'INTERNAL_ERROR') + ']'); return reply(res, 401, 'LOGIN_FAILED'); }
  }
  async status(req, res) {
    res.set('X-FACIS-Flow-Build',FLOW_BUILD_ID);
    try { const s = await this.session(req); safeHeaders(res); res.json({ mode: 'oidc', state: s.role ? 'authenticated' : 'denied', username: s.claims.preferred_username, role: s.role,
    ...(this.hooks?.getStatus() || {scenarioMode:'disabled',scenarioState:'disabled',scenarioFixtures:false,scenarioLive:false,scenarioLocked:false,scenarioRecoveryRequired:false,scenarioResetRequired:false}),
    governedConfigEnabled: this.governed.enabled, approvedRealRoles: Object.keys(this.approvedRealTargets), canOperate: s.role === ROLE_OPERATOR, csrf: s.csrf }); } catch (e) { reply(res, e.code === 'IDENTITY_PROVIDER_UNAVAILABLE' ? 503 : 401, e.code || 'IDENTITY_UNAVAILABLE', e.code === 'EXPIRED' ? 'expired' : 'logged out'); } }
  csrf(req, s) { return req.headers.origin === this.origin && same(req.headers['x-facis-csrf'], s.csrf); }
  sessionCookie(res,value,maxAge,frame=false) {
    cookie(res,SESSION_COOKIE,value,maxAge,frame);
    cookie(res,SESSION_COOKIE,'',0,frame,'/dev');
  }
  async scenarioHook(route, req, res) {
    if (!Object.hasOwn(SCENARIO_ROUTES,route)) return reply(res,404,'INVALID_COMMAND');
    const action=SCENARIO_ROUTES[route];
    let s;
    try { s=await this.session(req); }
    catch (e) {
      res.set('X-Request-ID',this.decision('denied',e.code || 'IDENTITY_UNAVAILABLE',action));
      return reply(res,401,e.code || 'IDENTITY_UNAVAILABLE');
    }
    const hooks=this.hooks;
    const id=crypto.randomUUID();
    res.set('X-Request-ID',id);
    const audit=(state,reason,attemptId,record)=>{
      const row={event:'scenario.decision',correlation_id:id,at:new Date(this.now()).toISOString(),
        actor:crypto.createHash('sha256').update(JSON.stringify([this.issuer,s.subject])).digest('hex'),
        action,state,reason_code:reason,attemptId};
      if (record) {
        const observed=record.steps?.find(item=>item.step==='acquire-route')?.result;
        if (record.step) row.step=record.step;
        if (record.failureCode) row.failureCode=record.failureCode;
        if (record.runnerCode) row.runnerCode=record.runnerCode;
        if (observed?.outcome==='activated') row.acquireRoute={outcome:'activated'};
        if (observed?.outcome==='refused') row.acquireRoute={
          outcome:'refused',code:observed.code,cause:observed.cause};
      }
      try {
        if (typeof hooks?.audit?.write==='function') {
          if (hooks.audit.write(row)===false) throw Error();
        } else if (hooks?.mode==='live') throw Error();
        else node.log?.(JSON.stringify(row));
        return true;
      } catch {
        node.warn?.('Scenario audit unavailable');
        return false;
      }
    };
    if (!this.csrf(req,s)) { audit('denied','CSRF_DENIED'); return reply(res,403,'CSRF_DENIED','denied'); }
    if (s.role !== ROLE_OPERATOR) {
      const record=s.role===ROLE_OBSERVER && hooks?.rejectAttempt(s,action,null,'UI-NOT-AUTHORISED');
      audit('denied','UI-NOT-AUTHORISED',record?.attemptId);
      if (!record) return reply(res,403,'UI-NOT-AUTHORISED','denied');
      safeHeaders(res);
      return res.status(403).json({ok:false,state:'denied',error:{code:'UI-NOT-AUTHORISED'},data:{scenario:record}});
    }
    if (!hooks) { audit('denied','SCENARIO_HOOK_UNAVAILABLE'); return reply(res,503,'SCENARIO_HOOK_UNAVAILABLE'); }
    if (!audit('requested','UI-AUTHORISED')) return reply(res,503,'SCENARIO_AUDIT_UNAVAILABLE');
    const holderPresent = owner => [...this.sessions.values()].some(session =>
      JSON.stringify([session.subject,session.sid]) === owner && session.expires > this.now());
    const result = await hooks.hook(action,req.body ?? {},s,holderPresent);
    const recorded=audit(result.code?'failed':'completed',result.code || 'UI-AUTHORISED',result.record?.attemptId,result.record);
    safeHeaders(res);
    if (!recorded) return res.status(503).json({ok:false,error:{code:'SCENARIO_AUDIT_UNAVAILABLE'},
      data:{scenario:result.record}});
    return res.status(result.status).json(result.code ? {ok:false,state:result.status===403?'denied':undefined,
      error:{code:result.code,step:result.step},data:{scenario:result.record}} :
      {ok:true,data:{scenario:result.record}});
  }
  decision(state, reasonCode, action) {
    const correlationId = crypto.randomUUID();
    // Log the server decision ID and an allow-listed action only.
    const line=JSON.stringify({event:'ui.authorization', correlation_id:correlationId,
      state,reason_code:reasonCode,action});
    if (state==='denied') node.warn?.(line);
    else if (['security-feed-status','status','config-status','train-status'].includes(action)) node.debug?.(line);
    else node.log?.(line);
    return correlationId;
  }
  async command(req, res, emit) {
    const commands = ['status', 'start', 'next', 'reset', 'config-preview', 'config-submit', 'config-status', 'config-revert', 'train-status', 'train-read', 'train-credential', 'security-feed-status', 'scenario-evidence', 'train-create', 'train-update'];
    const action = commands.includes(req.body?.type) ? req.body.type : 'invalid';
    const record = (state,code) => res.set('X-Request-ID', this.decision(state,code,action));
    const refuse = (status,code,state) => {
      record('denied',code);
      return reply(res,status,code,state);
    };
    const allow = () => { record('allowed','UI-AUTHORISED'); safeHeaders(res); };
    let s; try { s = await this.session(req); } catch (e) { return refuse( 401, e.code || 'IDENTITY_UNAVAILABLE', e.code === 'EXPIRED' ? 'expired' : 'logged out'); }
    const p = req.body; if (!p || typeof p !== 'object' || Array.isArray(p) || !commands.includes(p.type)) return refuse( 400, 'INVALID_COMMAND');
    if (!this.csrf(req, s)) return refuse( 403, 'CSRF_DENIED', 'denied');
    if (!s.role || (!['status','config-status','train-status','train-read','train-credential','security-feed-status','scenario-evidence'].includes(p.type) && s.role !== ROLE_OPERATOR)) return refuse( 403, p.type.startsWith('config-') ? 'CFG-NOT-AUTHORISED' : 'UI-NOT-AUTHORISED', 'denied');
    if (p.type==='scenario-evidence') {
      if (!this.hooks) return refuse(503,'SCENARIO_HOOK_UNAVAILABLE');
      const d=p.data;
      if (!d || typeof d!=='object' || Object.keys(d).length!==1 ||
          !(typeof d.runId==='string' && /^[a-f0-9-]{36}$/.test(d.runId) ||
            typeof d.attemptId==='string' && /^[A-Za-z0-9_-]{43}$/.test(d.attemptId))) return refuse(400,'INVALID_COMMAND');
      const evidence=this.hooks.evidence(d.runId,d.attemptId);
      if (!evidence) return refuse(404,'SCENARIO_EVIDENCE_NOT_FOUND');
      allow();
      return res.json({ok:true,data:{evidence}});
    }
    if (p.type === 'train-create' || p.type === 'train-update') return refuse( 403, 'TRAIN_DIRECT_WRITE_DISABLED');
    if (p.type === 'security-feed-status' && p.data?.runId !== undefined &&
        (typeof p.data.runId !== 'string' || !/^[A-Za-z0-9._-]{1,64}$/.test(p.data.runId))) {
      return refuse( 400, 'INVALID_COMMAND');
    }
    if (['config-submit','config-status','config-revert'].includes(p.type)) {
      // Only a signed preferred_username can be used as the change author.
      const actor = {role:s.role,claims:{preferred_username:s.operatorClaim}};
      const r = await this.governed.command(p.type,p.data,actor);
      if (r.code) { record('denied',r.code); safeHeaders(res); } else allow();
      return res.status(r.status).json({ok:!r.code,...(r.code ? {error:{code:r.code}} : {}),data:r.data});
    }
    if (p.type === 'config-preview') {
      let preview; try { preview = this.validateChange(p.data); } catch (e) { return refuse( 400, e.code || 'CFG-SCHEMA-INVALID'); }
      allow(); return res.json({ ok: true, data: { preview, requested_by: s.claims.preferred_username, applied: false } });
    }
    const data = {}; for (const k of ['commandId', 'runId', 'scenario', 'serviceScenario', 'profile', 'variant', 'credentialToRevoke']) if (p.data?.[k] !== undefined) { if (typeof p.data[k] !== 'string' || p.data[k].length > 120) return refuse( 400, 'INVALID_COMMAND'); data[k] = p.data[k]; }
    const rejectCommand = (status,code) => {
      if (!this.hooks || p.type!=='start') return refuse(status,code);
      const {attemptId}=this.hooks.rejectAttempt(s,p.type,data,code);
      record('denied',code); safeHeaders(res);
      return res.status(status).json({ok:false,error:{code,attemptId}});
    };
    if (this.hooks && p.type==='start' && (typeof data.scenario !== 'string' || !data.commandId?.trim())) return rejectCommand(400,'INVALID_COMMAND');
    const conflict = this.hooks?.gate(p.type,s,data);
    if (conflict) return rejectCommand(conflict==='SCENARIO_HOOK_UNAVAILABLE' ? 503 : conflict==='UI-NOT-AUTHORISED' ? 403 : 409,conflict);
    allow();
    req.facis = { userId: 'oidc-shared-review', subject: s.claims.sub, username: s.claims.preferred_username, role: s.role, scope: 'oidc-review' };
    const scenarioFixture = this.hooks?.mode==='fixture' && ['status','start','next'].includes(p.type) ? this.hooks.result() : null;
    const scenarioLive = this.hooks?.mode==='live' && p.type==='status' ? this.hooks.result() : null;
    if (scenarioFixture && p.type==='start') {
      // The internal HTTP request carries the final gate across the Node-RED links.
      // No client input can supply it. Journey calls it after validation, before saving.
      const expected = scenarioFixture.generation;
      req.facis.startScenario = runId => this.hooks.start(s,data,expected,runId);
      req.facis.rejectScenarioStart = code => this.hooks.rejectAttempt(s,p.type,data,code).attemptId;
    }
    emit({ type: p.type, data, req, res, _facisAuthResponse: true,
      ...(scenarioFixture ? {scenarioFixture} : {}),...(scenarioLive ? {scenarioLive} : {}) });
  }
  async logout(req, res) {
    let s; try { s = await this.session(req); } catch { this.sessionCookie(res, '', 0); return reply(res, 401, 'LOGGED_OUT', 'logged out'); } if (req.headers.origin !== this.origin || !same(req.headers['x-facis-csrf'] || req.body?.csrf, s.csrf)) return reply(res, 403, 'CSRF_DENIED'); this.sessions.delete(cookies(req)[SESSION_COOKIE]); this.sessionCookie(res, '', 0); safeHeaders(res);
    const q = new OidcSearchParams({ client_id: this.clientId, id_token_hint: s.idToken, post_logout_redirect_uri: this.postLogout }); res.redirect(303, this.protocol + '/logout?' + q);
  }
  async backchannel(req, res) { try { const c = await this.verify(req.body?.logout_token, { logout: true }); this.cleanup(); if (this.replays.has(c.jti) || this.replays.size >= this.limit) throw err('INVALID_LOGOUT_TOKEN'); this.replays.set(c.jti, this.now() + 300000); for (const [key, s] of this.sessions) if ((c.sid ? s.sid === c.sid && (!c.sub || s.subject === c.sub) : s.subject === c.sub)) this.sessions.delete(key); safeHeaders(res); res.status(200).end(); } catch { return reply(res, 400, 'INVALID_LOGOUT_TOKEN'); } }
  frontchannel(req, res) { const { iss, sid } = req.query; safeHeaders(res); res.set('Content-Security-Policy', `default-src 'none'; frame-ancestors ${new OidcURL(this.issuer).origin}`); if (iss !== this.issuer || typeof sid !== 'string' || !sid) return reply(res, 400, 'INVALID_LOGOUT_REQUEST'); for (const [key, s] of this.sessions) if (s.sid === sid) this.sessions.delete(key); this.sessionCookie(res, '', 0); res.status(200).end(); }
}


function privateBindings() {
  const value = key => typeof global.get==='function' ? global.get(key) : undefined;
  const hooks=configuredScenarioHooks();
  return {hooks, governedProvider:hooks?.mode==='live' ? value('facisGovernedProvider') : undefined,
    governedJournal:hooks?.mode==='live' ? value('facisGovernedJournal') : undefined,
    governedFixtureProvider:hooks?.mode==='fixture' ? value('facisGovernedFixtureProvider') : undefined};
}
context._facisAuth = new UIAuth({...privateBindings(),refreshHooks:privateBindings});
global.set('facisUiAuthActive', true);
node.status({ fill: 'green', shape: 'dot', text: 'PKCE session boundary' });
