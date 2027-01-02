'use strict';
// No network. These tests exercise mode selection and recovery with a stub
// transport and a virtual cache wait. They cannot establish live readiness.
const test = require('node:test');
const assert = require('node:assert/strict');
const {EventEmitter} = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const https = require('node:https');
const {fixture,response,sources} = require('./auth-fixture.cjs');
const createRuntime = require('../../flows/demonstrator/scenario-runtime.cjs');
const {STEP_NAMES} = require('../../flows/demonstrator/scenario-step-client.mjs');
const profile = {profile:'participant-reader'};
const live = {FACIS_SCENARIO_MODE:'live'};

function harness(binding,options=live,audit={write(){}}) {
  const {a,session,req} = fixture();
  const context = {};
  const init = new Function('nodeUrl','crypto','https','node','context','global','Buffer','env',sources.standalone);
  init(require('node:url'),crypto,{}, {status(){}},context,
    {get:key=>key==='facisScenarioRuntime' ? binding : key==='facisScenarioAudit' ? audit : undefined,set(){}},Buffer,{get:key=>options[key]});
  a.hooks = context._facisAuth.hooks;
  a.refreshHooks = context._facisAuth.refreshHooks;
  for (const id of ['one','two','observer']) session(id,{sub:'test-'+id,sid:'session-'+id,
    preferred_username:'operator-'+id,realm_access:{roles:[id==='observer' ? 'ztd-observer' : 'ztd-operator']}});
  session('missing-name',{sub:'test-no-operator',preferred_username:undefined});
  return {a,async status() {
    const res=response();
    await a.status(req('status',{},'one'),res);
    return res.body;
  },async hook(name,data={},id='one') {
    const res=response(),r=req('unused',{},id);
    r.body=data;
    await a.scenarioHook('/ztd/scenario/'+name,r,res);
    return res;
  }, async command(type,data={},id='one') {
    const res=response();
    await a.command(req(type,data,id),res,msg=>{res.forwarded=msg;});
    return res;
  }};
}

function local(t) {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'scenario-runtime-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const recoveryFile=path.join(dir,'state.json');
  // Deliberately test-only wire shapes. Actual provider codecs are required
  // in server settings and are never derived from these examples.
  const contracts=Object.fromEntries(STEP_NAMES.map(name=>[name,{
    path:name,method:'POST',encode:value=>({value}),decode:data=>data.result
  }]));
  const config={baseURL:'https://test.invalid/',recoveryFile,contracts,getBearerToken:async()=>'test-only'};
  const calls=[];
  let bit=0, fault=null;
  t.mock.method(https,'request',(url,opts,cb)=>{
    const step=new URL(url).pathname.slice(1);
    const req=new EventEmitter();
    req.destroy=()=>{};
    req.end=data=>queueMicrotask(()=>{
      assert.equal(opts.rejectUnauthorized,true);
      assert.equal(opts.headers.authorization,'Bearer test-only');
      assert.ok(fs.existsSync(recoveryFile),'mark recovery before any outbound call');
      calls.push(step);
      if (step==='publish-status') bit=JSON.parse(data).value;
      const responses={'publish-status':true,'read-status':bit,'retire-fixture-token':true,
        'verify-revocation':bit?'revoked':'verified','reset-resource':{status:'reset',seedVersion:'v1'},
        'reset-participant':{state:'idle',history:[{state:'idle',reason:'reset'}]},'observe-bootstrap':'ready'};
      const res=new EventEmitter();
      res.destroy=()=>{};
      res.statusCode=fault===step?503:200;
      res.headers={'content-type':'application/json'};
      cb(res);
      res.emit('data',Buffer.from(JSON.stringify({result:responses[step],private:'test-only'})));
      res.emit('end');
    });
    return req;
  });
  function runtime() {
    const bound=createRuntime(config);
    return {mode:'live',bind() {
      const real=bound.bind();
      return {...real,step(name,value) {
        if (!['cache-expiry','fixture-cache-expiry'].includes(name)) return real.step(name,value);
        assert.equal(value.statusListSeconds,60);
        calls.push('wait-60');
        return true;
      }};
    }};
  }
  return {config,runtime,recoveryFile,calls,fail:step=>{fault=step;}};
}

test('only explicit modes enable hooks and a broken live binding always fails closed',async()=>{
  assert.equal((await harness(null,{}).status()).scenarioMode,'disabled');
  for (const options of [{FACIS_SCENARIO_FIXTURES:'1'},{FACIS_SCENARIO_MODE:'fixture'}]) {
    const h=harness(null,options);
    assert.equal((await h.status()).scenarioFixtures,true);
    assert.equal((await h.hook('reset')).body.data.scenario.fixtureOnly,true);
  }
  for (const [options,binding] of [[live,null],[live,{mode:'live',bind:()=>({})}],
    [{...live,FACIS_SCENARIO_FIXTURES:'1'},null],[{FACIS_SCENARIO_MODE:'typo'},null]]) {
    const h=harness(binding,options);
    const status=await h.status();
    assert.equal(status.scenarioMode,'unavailable');
    assert.equal(status.scenarioFixtures,false);
    assert.equal(status.scenarioLive,false);
    assert.equal((await h.hook('reset')).statusCode,503);
    assert.equal((await h.command('participant-demo')).statusCode,400);
    const denied=await h.command('start',{scenario:'test-only',commandId:'s'});
    const trace=await h.command('scenario-evidence',{attemptId:denied.body.error.attemptId});
    assert.deepEqual(trace.body.data.evidence.records[0].input,{});
    assert.equal(h.a.hooks.beginPublication(),null);
  }
});

test('server binding requires HTTPS, all codecs and a private persistent marker',t=>{
  const {config}=local(t);
  assert.throws(()=>createRuntime({...config,baseURL:'http://test.invalid/'}),{code:'SCENARIO_CONFIG_INVALID'});
  assert.throws(()=>createRuntime({...config,contracts:{}}),{code:'SCENARIO_CONTRACT_INCOMPLETE'});
  assert.throws(()=>createRuntime({...config,recoveryFile:'relative'}),{code:'SCENARIO_CHECKPOINT_UNAVAILABLE'});
  const runtime=createRuntime(config);
  const a=runtime.bind();
  const release=a.acquire();
  assert.equal(a.acquire(),null);
  assert.throws(()=>runtime.bind(),{code:'SCENARIO_CHECKPOINT_UNAVAILABLE'});
  release();
  const b=runtime.bind();
  assert.equal(a.acquire(),null);
  assert.throws(()=>a.checkpoint(null),{code:'SCENARIO_CHECKPOINT_UNAVAILABLE'});
  assert.throws(()=>b.step('read-status'),{code:'SCENARIO_CHECKPOINT_UNAVAILABLE'});
});

test('a live binding without an audit writer does not dispatch requests',async t=>{
  const io=local(t),h=harness(io.runtime(),live,null);
  assert.equal((await h.status()).scenarioMode,'unavailable');
  assert.equal((await h.hook('reset')).statusCode,503);
  assert.deepEqual(io.calls,[]);
});

test('a replacement flow waits for the current lease and then binds on the next authenticated request',async t=>{
  const io=local(t),runtime=io.runtime();
  const prior=runtime.bind();
  const release=prior.acquire();
  const h=harness(runtime);
  assert.equal((await h.status()).scenarioMode,'unavailable');
  assert.equal((await h.hook('reset')).statusCode,503);
  assert.deepEqual(io.calls,[]);
  release();
  const ready=await h.status();
  assert.equal(ready.scenarioMode,'live');
  assert.equal(ready.scenarioResetRequired,true);
  assert.equal(prior.acquire(),null);
  assert.equal((await h.hook('reset')).statusCode,200);
});

test('live binding never dispatches fixture profiles, raw credentials, unsupported hooks or simulated journeys',async t=>{
  const io=local(t),h=harness(io.runtime());
  const status=await h.status();
  assert.equal(status.scenarioMode,'live');
  assert.equal(status.scenarioFixtures,false);
  assert.equal(status.scenarioLive,true);
  assert.equal(status.scenarioResetRequired,true);
  assert.equal((await h.command('participant-demo')).statusCode,400);
  assert.equal((await h.hook('reset',{},'observer')).statusCode,403);
  assert.equal((await h.hook('reset',{},'missing-name')).statusCode,403);
  assert.equal((await h.command('participant-demo',{},'missing-name')).statusCode,400);
  assert.equal((await h.hook('tamper')).statusCode,503);
  const invalid=await h.hook('revoke',{...profile,credential:'test-only'});
  assert.equal(invalid.statusCode,400);
  assert.doesNotMatch(JSON.stringify(invalid.body),/test-only/);
  assert.equal((await h.hook('revoke',{profile:'unknown'})).statusCode,400);
  assert.deepEqual(io.calls,[]);
  assert.equal((await h.hook('reset')).statusCode,200);
  assert.equal(fs.existsSync(io.recoveryFile),false);
  for (const type of ['reset','start','next']) {
    assert.equal((await h.command(type,{commandId:'s',scenario:'atlas-successful-call'})).statusCode,409);
  }
  for (const data of [{scenario:'atlas-revoked-credential'},{profile:'participant-writer'},{variant:'rule-deny'}]) {
    assert.equal((await h.command('participant-demo',data)).statusCode,400);
  }
  const revoke=await h.hook('revoke',profile);
  assert.equal(revoke.statusCode,200);
  const row=revoke.body.data.scenario;
  assert.equal(row.mode,'live');
  assert.equal(row.fixtureOnly,false);
  assert.deepEqual(row.readBack.map(x=>x.result),[0,1]);
  const wait=row.steps.find(x=>x.step==='cache-expiry');
  assert.equal(wait.simulated,false);
  assert.equal(wait.waitSeconds,60);
  assert.equal(row.steps.at(-1).result,'revoked');
  assert.equal((await h.status()).scenarioState,'revoked');
  assert.equal((await h.command('participant-demo')).statusCode,400);
  assert.equal((await h.hook('reset',{},'two')).statusCode,409);
  const raw=fs.readFileSync(io.recoveryFile,'utf8');
  assert.equal(JSON.parse(raw).status,0);
  assert.doesNotMatch(raw+JSON.stringify(row),/session-one|test-only/);
  assert.deepEqual(io.calls,['publish-status','read-status','wait-60','reset-resource','reset-participant',
    'observe-bootstrap','read-status','publish-status','read-status','wait-60','retire-fixture-token','verify-revocation']);
});

test('failure stops at the failed step, retains recovery through a restart, clears only after verified reset',async t=>{
  const io=local(t),h=harness(io.runtime());
  await h.hook('reset');
  io.fail('retire-fixture-token');
  const failed=await h.hook('revoke',profile);
  assert.equal(failed.statusCode,503);
  assert.equal(failed.body.error.step,'retire-fixture-token');
  assert.equal(io.calls.at(-1),'retire-fixture-token');
  assert.equal(failed.body.data.scenario.failureCode,'SCENARIO_HTTP_FAILURE');
  assert.equal((await h.status()).scenarioRecoveryRequired,true);
  assert.equal(h.a.hooks.beginPublication(),null);
  const restarted=harness(io.runtime());
  assert.equal((await restarted.status()).scenarioRecoveryRequired,true);
  assert.equal((await restarted.command('participant-demo')).statusCode,400);
  io.fail('observe-bootstrap');
  const restore=await restarted.hook('reset',{},'two');
  assert.equal(restore.statusCode,503);
  assert.equal(restore.body.data.scenario.previousAttemptId,failed.body.data.scenario.attemptId);
  assert.equal(restore.body.data.scenario.baseline.status,0);
  assert.equal(fs.existsSync(io.recoveryFile),true);
  io.fail(null);
  const confirmed=await restarted.hook('reset',{},'two');
  assert.equal(confirmed.statusCode,200);
  assert.equal(confirmed.body.data.scenario.recovery,true);
  assert.equal(fs.existsSync(io.recoveryFile),false);
  assert.equal((await restarted.status()).scenarioState,'idle');
});

test('runner and publication remain serialized while all legacy commands are retired',async t=>{
  const io=local(t),h=harness(io.runtime());
  await h.hook('reset');
  const release=h.a.hooks.beginPublication();
  assert.equal((await h.status()).scenarioState,'publication');
  assert.equal(h.a.hooks.beginPublication(),null);
  assert.equal((await h.hook('revoke',profile)).statusCode,409);
  assert.equal((await h.hook('reset')).statusCode,409);
  release();
  const baseline=io.calls.slice();
  for (const type of ['participant-demo','participant-state','participant-reset']) {
    const res=await h.command(type,{confirmShared:'yes'});
    assert.equal(res.statusCode,400);
    assert.equal(res.forwarded,undefined);
  }
  assert.deepEqual(io.calls,baseline);
  assert.equal((await h.status()).scenarioState,'idle');
  assert.equal((await h.hook('revoke',profile)).statusCode,200);
  assert.equal(h.a.hooks.beginPublication(),null);
  const reset=await h.hook('reset');
  assert.equal(reset.statusCode,200);
  const attemptId=reset.body.data.scenario.attemptId;
  const audit=await h.command('scenario-evidence',{attemptId},'observer');
  assert.equal(audit.statusCode,200);
  assert.equal((await h.status()).scenarioState,'idle');
});

test('corrupt or unwritable recovery storage prevents outbound calls',async t=>{
  const io=local(t);
  fs.writeFileSync(io.recoveryFile,'broken');
  const unavailable=harness(io.runtime());
  assert.equal((await unavailable.status()).scenarioMode,'unavailable');
  fs.unlinkSync(io.recoveryFile);
  const h=harness(io.runtime());
  fs.mkdirSync(io.recoveryFile);
  const result=await h.hook('reset');
  assert.equal(result.statusCode,503);
  assert.equal(result.body.error.step,'recovery-checkpoint');
  assert.equal((await h.status()).scenarioRecoveryRequired,true);
  assert.deepEqual(io.calls,[]);
});

test('durable hook audit preserves the observed acquisition result and safe failure details',async t=>{
  const {createAudit}=require('../../flows/demonstrator/scenario-audit.cjs');
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'scenario-durable-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const file=path.join(fs.realpathSync(dir),'private.jsonl');
  fs.writeFileSync(file,'',{mode:0o600});
  const refused={outcome:'refused',code:'CRED-OUTCOME-NOT-VERIFIED',cause:'CRED-REVOKED'};
  for (const observed of [refused,{outcome:'activated'},{...refused,cause:'UNEXPECTED'},null]) {
    let bit=0;
    const binding={mode:'live',bind:()=>({
      requireAcquisition:true,acquire:()=>()=>{},checkpoint(){},
      async step(name,value) {
        if (name==='publish-status') bit=value;
        if (name==='acquire-route' && !observed)
          throw Object.assign(Error('omit-this'),{code:'SCENARIO_HTTP_FAILURE',runnerCode:'HOOK-STEP-FAILED'});
        return {'publish-status':true,'read-status':bit,'fixture-cache-expiry':true,
          'reset-resource':{status:'reset',seedVersion:'v1'},
          'reset-participant':{state:'idle',history:[{state:'idle',reason:'reset'}]},
          'observe-bootstrap':'ready','retire-fixture-token':true,'verify-revocation':'revoked',
          'acquire-route':{...observed,private:'omit-this'}}[name];
      }
    })};
    const h=harness(binding,live,createAudit({file}));
    assert.equal((await h.hook('reset')).statusCode,200);
    const res=await h.hook('revoke',profile);
    const success=observed===refused;
    assert.equal(res.statusCode,success?200:503);
    const data=fs.readFileSync(file,'utf8');
    assert.doesNotMatch(data,/omit-this|operator-one/);
    const last=JSON.parse(data.trim().split('\n').at(-1));
    assert.equal(last.attemptId,res.body.data.scenario.attemptId);
    assert.equal(last.state,success?'completed':'failed');
    assert.equal(last.step,success?undefined:'acquire-route');
    assert.deepEqual(last.acquireRoute,observed??undefined);
    assert.equal(last.failureCode,success?undefined:observed?'SCENARIO_READBACK_MISMATCH':'SCENARIO_HTTP_FAILURE');
    assert.equal(last.runnerCode,observed?undefined:'HOOK-STEP-FAILED');
    const invalid={...last,step:'arbitrary',failureCode:'unbounded message',runnerCode:'unbounded message',
      acquireRoute:{outcome:'refused',code:'unbounded message',cause:'other'},extra:'omit-this'};
    createAudit({file}).write(invalid);
    const safe=JSON.parse(fs.readFileSync(file,'utf8').trim().split('\n').at(-1));
    for (const k of ['step','failureCode','runnerCode','acquireRoute','extra']) assert.equal(Object.hasOwn(safe,k),false);
  }
});
