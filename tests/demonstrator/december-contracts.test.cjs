'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {EventEmitter} = require('node:events');
const {Readable} = require('node:stream');
const crypto = require('node:crypto');
const {sources} = require('./auth-fixture.cjs');
const {createScenarioStepClient,createRunnerContracts} =
  require('../../flows/demonstrator/scenario-step-client.mjs');

function fake(reply) {
  const calls = [];
  let time = 0;
  return {calls, now:() => time, wait:async ms => { time += ms; },
    request(url,options,callback) {
      const req = new EventEmitter();
      req.destroy = () => {};
      req.end = raw => {
        const call = {url,...options,body:raw && JSON.parse(raw),at:time};
        calls.push(call);
        const [statusCode,json] = reply(call);
        const res = Readable.from([Buffer.from(JSON.stringify(json))]);
        callback(Object.assign(res,{statusCode,headers:{'content-type':'application/json'}}));
      };
      return req;
    }};
}
const user = {subject:'subject-1',operatorClaim:'operator-1',sid:'sample-1',claims:{preferred_username:'other'}};
const context = {scenarioId:'test-1',preferredUsername:'operator-1',subject:'subject-1'};
const idle = {state:'idle',history:[{state:'idle',reason:'reset'}]};
const seed = {status:'reset',seedVersion:'v1'};
const refusal = {outcome:'refused',code:'CRED-OUTCOME-NOT-VERIFIED',cause:'CRED-REVOKED'};
function client(transport, reserveGeneration = () => 1) {
  return createScenarioStepClient({baseURL:'https://runner.invalid',getBearerToken:() => 'test-only',
    contracts:createRunnerContracts({reserveGeneration})},transport);
}

test('runner contracts follow the ORCE lock across reset, revocation and restoration',async () => {
  let bit = 1, generation = 10, held = false;
  const wire = fake(({url,body}) => {
    const step = url.split('/').pop();
    if (step === 'publish-status') bit = body.value;
    const value = {'publish-status':bit,'read-status':bit,'reset-resource':seed,
      'reset-participant':idle,'observe-bootstrap':'ready','retire-fixture-token':true,
      'verify-revocation':bit === 1 ? 'revoked' : 'verified','acquire-route':refusal}[step];
    return [200,{requestId:body.requestId,step,value}];
  });
  const runtime = {requireAcquisition:true,acquire() { assert.equal(held,false); held=true; return () => { held=false; }; },
    checkpoint() {},step:client(wire,() => ++generation)};
  const factory = new Function('nodeUrl','crypto','https','node','context','global','Buffer',
    sources.embedded + '\nreturn scenarioHooks;')(require('node:url'),crypto,{}, {status(){}},{},{set(){}},Buffer);
  const hooks = factory({mode:'live',runtime,now:wire.now});
  for (const action of ['reset','revoke','reset']) {
    const result = await hooks.hook(action,action === 'reset' ? {} : {profile:'participant-reader'},user,()=>true);
    assert.equal(result.status,200,JSON.stringify(result.record));
    assert.equal(held,false);
    const group = wire.calls.filter(c=>c.body.scenarioId === result.record.attemptId);
    assert.equal(group.length,action==='revoke' ? 6 : 5);
    if (action==='revoke') assert.deepEqual(result.record.steps.at(-1).result,refusal);
    for (const {body,headers,url,rejectUnauthorized} of group) {
      assert.equal(body.generation,generation);
      assert.deepEqual(body.operator,{preferredUsername:'operator-1',subject:'subject-1'});
      assert.equal(headers.authorization,'Bearer test-only');
      assert.equal(rejectUnauthorized,true);
      assert.match(url,/^https:\/\/runner\.invalid\/steps\//);
      if (url.endsWith('retire-fixture-token')) assert.equal(body.value,'participant-reader');
      else if (!url.endsWith('publish-status')) assert.equal(Object.hasOwn(body,'value'),false);
    }
  }
  assert.equal(generation,13);
  assert.equal(new Set(wire.calls.map(c=>c.body.requestId)).size,16);
  assert.equal(bit,0);
  assert.equal(wire.now(),180000);
});

test('runner rejects wrong receipt, wrong step, wrong signed status acknowledgement and mixed responses',async () => {
  for (const changed of [{requestId:'another'},{step:'read-status'},{value:true},{value:0},{error:{code:'failed'}}]) {
    const wire = fake(({body}) => [200,{requestId:body.requestId,step:'publish-status',value:1,...changed}]);
    await assert.rejects(client(wire)('publish-status',1,context),{code:'SCENARIO_RESPONSE_INVALID'});
    assert.equal(wire.calls.length,1);
  }
});
test('runner requires a trusted generation and verified actor before sending',async () => {
  const wire = fake(()=>[500,{}]);
  for (const ctx of [undefined,{}, {...context,subject:''},{...context,preferredUsername:' '},{...context,scenarioId:'?'}])
    await assert.rejects(client(wire)('read-status',undefined,ctx),{code:'SCENARIO_CONTRACT_INVALID'});
  await assert.rejects(client(wire,()=>0)('read-status',undefined,context),{code:'SCENARIO_CONTRACT_INVALID'});
  assert.equal(wire.calls.length,0);
});

test('runner failures preserve the HTTP category and only a recognised, correlated code',async()=>{
  const categories=[
    [401,'SCENARIO_AUTH_REJECTED',['HOOK-UNAUTHENTICATED']],
    [409,'SCENARIO_BACKEND_CONFLICT',['HOOK-REQUEST-CONFLICT','HOOK-REQUEST-IN-FLIGHT','HOOK-STALE-GENERATION']],
    [400,'SCENARIO_HTTP_FAILURE',['HOOK-REQUEST-INVALID','HOOK-STEP-UNSUPPORTED','HOOK-STEP-INVALID']],
    [503,'SCENARIO_HTTP_FAILURE',['HOOK-RECORD-FAILED','HOOK-AUTH-UNAVAILABLE','HOOK-STEP-UNAVAILABLE']],
    [502,'SCENARIO_HTTP_FAILURE',['HOOK-STEP-FAILED','HOOK-BACKEND-UNREACHABLE']]
  ];
  for (const [status,category,runnerCodes] of categories) {
    for (const code of runnerCodes) {
      const wire=fake(({body})=>[status,{...(status===401?{}:{requestId:body.requestId}),step:'read-status',
        error:{code,detail:'private diagnostic'}}]);
      await assert.rejects(client(wire)('read-status',undefined,context),error=>{
        assert.equal(error.code,category);
        assert.equal(error.runnerCode,code);
        assert.equal(error.step,'read-status');
        assert.doesNotMatch(JSON.stringify(error)+error.message,/private diagnostic/);
        return true;
      });
      assert.equal(wire.calls.length,1);
    }
  }
  for (const changed of [{error:{code:'HOOK-UNEXPECTED'}},{error:{code:'HOOK-REQUEST-CONFLICT',detail:'x'.repeat(8192)}},
    {step:'another'},{requestId:'another'},{value:true},{error:null}]) {
    const wire=fake(({body})=>[409,{requestId:body.requestId,step:'read-status',
      error:{code:'HOOK-REQUEST-CONFLICT'},...changed}]);
    await assert.rejects(client(wire)('read-status',undefined,context),error=>{
      assert.equal(error.code,'SCENARIO_BACKEND_CONFLICT');
      assert.equal(error.runnerCode,undefined);
      return true;
    });
  }
});

test('the live hook records a mismatched acquisition and requires recovery',async()=>{
  for (const observed of [{outcome:'activated'},{...refusal,cause:'CRED-EXPIRED'}]) {
    let bit=0;
    const wire=fake(({url,body})=>{
      const step=url.split('/').pop();
      if (step==='publish-status') bit=body.value;
      const value={'publish-status':bit,'read-status':bit,'reset-resource':seed,
        'reset-participant':idle,'observe-bootstrap':'ready','retire-fixture-token':true,
        'verify-revocation':'revoked','acquire-route':observed}[step];
      return [200,{requestId:body.requestId,step,value}];
    });
    const factory=new Function('nodeUrl','crypto','https','node','context','global','Buffer',
      sources.standalone+'\nreturn scenarioHooks;')(require('node:url'),crypto,{}, {status(){}},{},{set(){}},Buffer);
    const hooks=factory({mode:'live',runtime:{step:client(wire),acquire:()=>()=>{},checkpoint(){},
      requireAcquisition:true},now:wire.now});
    assert.equal((await hooks.hook('reset',{},user,()=>true)).status,200);
    const result=await hooks.hook('revoke',{profile:'participant-reader'},user,()=>true);
    assert.equal(result.status,503);
    assert.equal(result.record.step,'acquire-route');
    assert.equal(result.record.failureCode,'SCENARIO_READBACK_MISMATCH');
    assert.deepEqual(result.record.steps.at(-1).result,observed);
    assert.equal(hooks.getStatus().scenarioRecoveryRequired,true);
  }
});

test('hook evidence distinguishes generation storage loss from runner conflicts',async()=>{
  const factory=new Function('nodeUrl','crypto','https','node','context','global','Buffer',
    sources.standalone+'\nreturn scenarioHooks;')(require('node:url'),crypto,{}, {status(){}},{},{set(){}},Buffer);
  for (const storageFault of [false,true]) {
    const wire=fake(({body})=>[409,{requestId:body.requestId,step:'publish-status',
      error:{code:'HOOK-STALE-GENERATION',detail:'private diagnostic'}}]);
    const step=client(wire,()=>{ if (storageFault) throw Error('private storage path'); return 7; });
    const hooks=factory({mode:'live',runtime:{step,acquire:()=>()=>{},checkpoint(){},
      requireAcquisition:true},now:wire.now});
    const result=await hooks.hook('reset',{},user,()=>true);
    assert.equal(result.status,503);
    const record=hooks.evidence(undefined,result.record.attemptId).records[0];
    assert.equal(record.failureCode,storageFault?'SCENARIO_CHECKPOINT_UNAVAILABLE':'SCENARIO_BACKEND_CONFLICT');
    assert.equal(record.runnerCode,storageFault?undefined:'HOOK-STALE-GENERATION');
    assert.doesNotMatch(JSON.stringify(record),/private/);
    assert.equal(wire.calls.length,storageFault?0:1);
    assert.equal(hooks.getStatus().scenarioRecoveryRequired,true);
  }
});

test('acquisition projects documented outcomes without retaining arbitrary fields',async () => {
  for (const result of [{outcome:'activated'},{...refusal,cause:'other'},{...refusal,code:'TOK-NO-UPSTREAM'}]) {
    const wire=fake(({body})=>[200,{requestId:body.requestId,step:'acquire-route',value:{...result,private:'omit'}}]);
    assert.deepEqual(await client(wire)('acquire-route',undefined,context),result);
    assert.equal(wire.calls.length,1);
  }
  for (const value of [{outcome:'invalid'},{outcome:'refused'},{...refusal,code:'a'.repeat(65)},
    {...refusal,cause:'unsuitable text'},{...refusal,cause:{}}]) {
    const wire=fake(({body})=>[200,{requestId:body.requestId,step:'acquire-route',value}]);
    await assert.rejects(client(wire)('acquire-route',undefined,context),{code:'SCENARIO_RESPONSE_INVALID'});
  }
});
test('private runner binding reads a rotating file on every call and preserves generation across a restart',async t=>{
  const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
  const {forRunner}=require('../../flows/demonstrator/scenario-runtime.cjs');
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'runner-fixture-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const recoveryFile=path.join(dir,'checkpoint'), counter=recoveryFile+'.generation';
  const tokenFile=path.join(dir,'test-input');
  const opts={baseURL:'https://runner.invalid',tokenFile,recoveryFile};
  const unavailable={mode:'unavailable',code:'SCENARIO_CHECKPOINT_UNAVAILABLE'};
  assert.deepEqual(forRunner(opts),unavailable);
  fs.writeFileSync(counter,'41');
  assert.deepEqual(forRunner(opts),{mode:'unavailable',code:'SCENARIO_AUTH_UNCONFIGURED'});
  const wire=fake(({body})=>[200,{requestId:body.requestId,step:'read-status',value:0}]);
  t.mock.method(require('node:https'),'request',wire.request);
  for (let n=0;n<2;n++) {
    fs.writeFileSync(tokenFile,'sample-start');
    const runtime=forRunner(opts);
    const binding=runtime.bind();
    assert.equal(binding.requireAcquisition,true);
    const release=binding.acquire();
    assert.throws(()=>runtime.bind(),{code:'SCENARIO_CHECKPOINT_UNAVAILABLE'});
    const action={...context,scenarioId:'attempt-'+n};
    for (const suffix of ['a','b']) {
      fs.writeFileSync(tokenFile,'sample-'+suffix+'\n');
      assert.equal(await binding.step('read-status',undefined,action),0);
      assert.equal(wire.calls.at(-1).headers.authorization,'Bearer sample-'+suffix);
      assert.equal(wire.calls.at(-1).body.generation,42+n);
    }
    fs.unlinkSync(tokenFile);
    await assert.rejects(binding.step('read-status',undefined,action),{code:'SCENARIO_AUTH_UNCONFIGURED'});
    release();
    const rebound=runtime.bind();
    assert.equal(binding.acquire(),null);
    const unlock=rebound.acquire();
    assert.equal(typeof unlock,'function');
    unlock();
  }
  assert.equal(fs.readFileSync(counter,'utf8').trim(),'43');
  assert.equal(wire.calls.length,4);
  assert.ok(wire.calls.every(c=>c.method==='POST' && c.url==='https://runner.invalid/steps/read-status'));
  fs.writeFileSync(counter,'corrupt');
  assert.deepEqual(forRunner(opts),unavailable);
});

test('settings remain loadable with invalid runner setup, TTL or mount',t=>{
  const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
  const {forRunner}=require('../../flows/demonstrator/scenario-runtime.cjs');
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'runner-setup-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const recoveryFile=path.join(dir,'state'),tokenFile=path.join(dir,'fixture');
  const opts={baseURL:'https://runner.invalid',tokenFile,recoveryFile};
  fs.writeFileSync(recoveryFile+'.generation','0');
  fs.writeFileSync(tokenFile,'local-test');
  for (const options of [undefined,null,{}, {...opts,statusCacheSeconds:90},{...opts,statusCacheSeconds:'60'},
    {...opts,baseURL:'http://runner.invalid'},{...opts,tokenFile:recoveryFile},{...opts,recoveryFile:'relative'}]) {
    const unavailable=forRunner(options);
    assert.deepEqual(unavailable,{mode:'unavailable',code:'SCENARIO_CONFIG_INVALID'});
    assert.ok(Object.isFrozen(unavailable));
    assert.equal(unavailable.bind,undefined);
  }
  assert.equal(forRunner({...opts,statusCacheSeconds:60}).mode,'live');
  fs.writeFileSync(tokenFile,'bad input');
  assert.deepEqual(forRunner(opts),{mode:'unavailable',code:'SCENARIO_AUTH_UNCONFIGURED'});
});

test('generation storage loss after binding propagates a typed checkpoint failure without a request',async t=>{
  const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
  const {forRunner}=require('../../flows/demonstrator/scenario-runtime.cjs');
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'runner-checkpoint-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const recoveryFile=path.join(dir,'state'),tokenFile=path.join(dir,'fixture');
  fs.writeFileSync(recoveryFile+'.generation','0');
  fs.writeFileSync(tokenFile,'local-test');
  const wire=fake(()=>[500,{}]);
  t.mock.method(require('node:https'),'request',wire.request);
  const session=forRunner({baseURL:'https://runner.invalid',tokenFile,recoveryFile}).bind();
  const release=session.acquire();
  fs.unlinkSync(recoveryFile+'.generation');
  await assert.rejects(session.step('publish-status',0,context),{
    code:'SCENARIO_CHECKPOINT_UNAVAILABLE',message:'SCENARIO_CHECKPOINT_UNAVAILABLE',step:'publish-status'
  });
  release();
  assert.equal(wire.calls.length,0);
});

test('runner budgets a separate bootstrap deadline inside the browser window',async t=>{
  const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
  const {forRunner}=require('../../flows/demonstrator/scenario-runtime.cjs');
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'runner-deadline-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const recoveryFile=path.join(dir,'state'),tokenFile=path.join(dir,'fixture');
  fs.writeFileSync(recoveryFile+'.generation','0');
  fs.writeFileSync(tokenFile,'local-test');
  const wire=fake(({url,body})=>{
    const step=url.split('/').pop();
    return [200,{requestId:body.requestId,step,value:step==='read-status'?0:'ready'}];
  });
  t.mock.method(require('node:https'),'request',wire.request);
  const timers=[],timer=global.setTimeout;
  t.mock.method(global,'setTimeout',(fn,ms,...args)=>{
    timers.push(ms);
    return timer(fn,ms,...args);
  });
  const session=forRunner({baseURL:'https://runner.invalid',tokenFile,recoveryFile}).bind();
  const release=session.acquire();
  await session.step('read-status',undefined,context);
  await session.step('observe-bootstrap',undefined,context);
  release();
  assert.deepEqual(timers,[45000,150000]);
  assert.ok(4*timers[0]+60000+timers[1]<420000);
  assert.ok(6*timers[0]+60000<420000);
});
