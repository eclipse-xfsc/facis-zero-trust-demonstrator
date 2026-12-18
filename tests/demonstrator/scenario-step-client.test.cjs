'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const http=require('node:http');
const crypto=require('node:crypto');
const {EventEmitter}=require('node:events');
const {sources}=require('./auth-fixture.cjs');
const load=()=>import('../../flows/demonstrator/scenario-step-client.mjs');
const actor={subject:'fixture-subject',sid:'fixture-session',claims:{preferred_username:'fixture-operator'}};
const profile={profile:'participant-reader'};

// Artificial wire format for generic transport tests only. The runner
// binding is exercised separately in december-contracts.test.cjs.
function contracts(names) {
  return Object.fromEntries(names.map(name=>[name,{
    path:name,method:'POST',encode:value=>({profile:'participant-reader',...(value===undefined?{}:{value})}),
    decode:json=>{if(json.ok!==true)throw Error();return json.result;}
  }]));
}
async function setup(t, overrides={}) {
  const {createScenarioStepClient,STEP_NAMES}=await load();
  let bit=0,clock=0,mode='ok',faultStep=null;
  const calls=[], waits=[];
  const server=http.createServer((req,res)=>{
    let raw='';req.on('data',chunk=>{raw+=chunk;});req.on('end',()=>{
      const step=req.url.split('/').at(-1);
      const input=JSON.parse(raw||'{}');
      calls.push({step,input,at:clock});
      assert.equal(req.headers.authorization,'Bearer local-fixture-token');
      if(step===faultStep) {
        if(mode==='timeout')return;
        if(mode==='disconnect'){req.socket.destroy();return;}
        if(mode==='redirect'){res.writeHead(302,{location:'https://other.invalid/private'});res.end();return;}
        if(mode==='oversized'){res.writeHead(200,{'content-type':'application/json'});res.end('x'.repeat(65537));return;}
        if(mode==='invalid-json'){res.writeHead(200,{'content-type':'application/json'});res.end('private response body');return;}
        if(mode==='failed-state'){res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({ok:true,result:{state:'failed_presentation'}}));return;}
        res.writeHead(Number(mode),{'content-type':'application/json'});res.end(JSON.stringify({token:'must-not-appear-in-errors'}));return;
      }
      let result;
      switch(step){
        case 'publish-status': bit=input.value;result=true;break;
        case 'read-status':result=bit;break;
        case 'retire-fixture-token':result=true;break;
        case 'verify-revocation':result=bit?'revoked':'verified';break;
        case 'reset-resource':result={status:'reset',seedVersion:'v1',privateCredential:'do-not-export'};break;
        case 'reset-participant':result={state:'idle',history:[{state:'idle',reason:'reset'}],token:'do-not-export'};break;
        case 'observe-bootstrap':result='ready';break;
      }
      res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({ok:true,result}));
    });
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  t.after(()=>{server.closeAllConnections();return new Promise(resolve=>server.close(resolve));});
  const cfg={baseURL:'https://steps.fixture.invalid/scenario',getBearerToken:async()=> 'local-fixture-token',contracts:contracts(STEP_NAMES),timeoutMs:1000,...overrides};
  const step=createScenarioStepClient(cfg,{
    now:()=>clock,wait:async ms=>{waits.push(ms);clock+=ms;},
    request:(url,opts,cb)=>{
      const target=new URL(url);
      assert.equal(target.origin,'https://steps.fixture.invalid');
      assert.equal(opts.rejectUnauthorized,true);
      return http.request('http://127.0.0.1:'+server.address().port+target.pathname,opts,cb);
    }
  });
  const factory=new Function('nodeUrl','crypto','https','node','context','global','Buffer',
    sources.standalone+'\nreturn scenarioHooks;')(require('node:url'),crypto,{}, {status(){}},{},{set(){}},Buffer);
  const hooks=factory({step,now:()=>clock});
  return {step,hooks,calls,waits,clock:()=>clock,bit:()=>bit,
    fault:(name,value)=>{faultStep=name;mode=value;},
    hook:(type,input={})=>hooks.hook(type,input,actor,()=>true)};
}

test('HTTPS step adapter drives Reset -> Revoke -> Restore through existing ORCE lock/evidence without a credential copy',async t=>{
  const f=await setup(t);
  const reset=await f.hook('reset');assert.equal(reset.status,200);
  assert.deepEqual(f.calls.map(x=>x.step),['publish-status','read-status','reset-resource','reset-participant','observe-bootstrap']);
  assert.equal(f.calls[2].at,60000,'resource reset follows the complete status-list TTL');
  const revoked=await f.hook('revoke',profile);assert.equal(revoked.status,200);assert.equal(f.bit(),1);
  assert.equal(f.calls.find(x=>x.step==='retire-fixture-token').at,120000);
  assert.equal(revoked.record.fixtureOnly,true,'HTTP mock is never labelled live');
  assert.deepEqual(revoked.record.input,profile);
  assert.deepEqual(revoked.record.readBack.map(x=>x.result),[0,1]);
  assert.equal(f.hooks.publication().status,409);
  assert.equal((await f.hook('reset')).status,200);assert.equal(f.bit(),0);
  assert.equal(f.hooks.publication().status,200);assert.deepEqual(f.waits,[60000,60000,60000]);
  assert.doesNotMatch(JSON.stringify({reset,revoked,calls:f.calls}),/privateCredential|do-not-export|local-fixture-token/);
});

test('failed remote restore retains ORCE lock and blocks another journey until recovery succeeds',async t=>{
  const f=await setup(t);await f.hook('reset');await f.hook('revoke',profile);
  f.fault('reset-resource','503');const result=await f.hook('reset');
  assert.equal(result.status,503);assert.equal(result.step,'reset-resource');
  assert.equal(f.calls.at(-1).step,'reset-resource');
  assert.equal(f.hooks.gate('start',actor,{scenario:'atlas-successful-call'}),'SCENARIO_CONFLICT');
  f.fault(null,'ok');assert.equal((await f.hook('reset')).status,200);
  assert.equal(f.hooks.gate('start',actor,{scenario:'atlas-successful-call'}),null);
});

for(const [failure,code] of [['401','SCENARIO_AUTH_REJECTED'],['403','SCENARIO_AUTH_REJECTED'],['409','SCENARIO_BACKEND_CONFLICT'],['503','SCENARIO_HTTP_FAILURE'],['202','SCENARIO_HTTP_FAILURE'],['redirect','SCENARIO_HTTP_FAILURE'],['oversized','SCENARIO_RESPONSE_TOO_LARGE'],['invalid-json','SCENARIO_RESPONSE_INVALID'],['disconnect','SCENARIO_CONNECTION_FAILED'],['timeout','SCENARIO_STEP_TIMEOUT']]){
  test('remote '+failure+' fails once without retry, redirect or private error content',async t=>{
    const f=await setup(t,{timeoutMs:failure==='timeout'?40:1000});f.fault('publish-status',failure);
    await assert.rejects(f.step('publish-status',1),e=>{
      assert.equal(e.code,code);assert.equal(e.step,'publish-status');
      assert.doesNotMatch(String(e),/token|private response|other.invalid/);return true;
    });
    assert.equal(f.calls.length,1);
  });
}
test('wrong bootstrap/reset result is not accepted as ready; unsupported tamper makes no request',async t=>{
  const f=await setup(t);f.fault('reset-participant','failed-state');
  await assert.rejects(f.step('reset-participant'),{code:'SCENARIO_RESPONSE_INVALID'});
  const before=f.calls.length;
  await assert.rejects(f.step('publish-measurements',['fixture']),{code:'SCENARIO_STEP_UNAVAILABLE'});
  assert.equal(f.calls.length,before);
});
test('unapproved profile/status inputs and missing token are rejected before network access',async t=>{
  const f=await setup(t);
  await assert.rejects(f.step('retire-fixture-token','other-profile'),{code:'INVALID_SCENARIO_INPUT'});
  await assert.rejects(f.step('publish-status',2),{code:'INVALID_SCENARIO_INPUT'});
  assert.equal(f.calls.length,0);
  const bad=await setup(t,{getBearerToken:()=>''});
  await assert.rejects(bad.step('read-status'),{code:'SCENARIO_AUTH_UNCONFIGURED'});assert.equal(bad.calls.length,0);
  const missing=await setup(t,{getBearerToken:()=>{throw Error('private token-file path');}});
  await assert.rejects(missing.step('read-status'),e=>e.code==='SCENARIO_AUTH_UNCONFIGURED' && !e.message.includes('private'));
  assert.equal(missing.calls.length,0);
});
test('cache wait is local, uses the longest TTL and tolerates early timer wakeups',async()=>{
  const {createScenarioStepClient,STEP_NAMES}=await load();let clock=0;const waits=[];
  const step=createScenarioStepClient({baseURL:'https://fixture.invalid',getBearerToken:()=>'',contracts:contracts(STEP_NAMES)},
    {now:()=>clock,wait:async ms=>{waits.push(ms);clock+=waits.length===1?1000:ms;},request:()=>assert.fail('cache wait must stay in ORCE')});
  assert.equal(await step('fixture-cache-expiry',{statusListSeconds:60,trustListSeconds:300}),true);
  assert.equal(clock,300000);assert.deepEqual(waits,[300000,299000]);
  assert.equal(await step('cache-expiry',{statusListSeconds:60}),true);
  assert.equal(clock,360000);
  await assert.rejects(step('fixture-cache-expiry',{statusListSeconds:59}),{code:'SCENARIO_CACHE_WAIT_INVALID'});
});
test('configuration requires explicit HTTPS origin and all seven contracts',async()=>{
  const {createScenarioStepClient,STEP_NAMES}=await load();
  const base={baseURL:'https://fixture.invalid',getBearerToken:()=> 'local-fixture-token',contracts:contracts(STEP_NAMES)};
  for(const baseURL of ['http://fixture.invalid','https://user:pass@fixture.invalid','https://fixture.invalid/?token=x'])
    assert.throws(()=>createScenarioStepClient({...base,baseURL}),{code:'SCENARIO_CONFIG_INVALID'});
  assert.throws(()=>createScenarioStepClient({...base,contracts:{}}),{code:'SCENARIO_CONTRACT_INCOMPLETE'});
  const invalid=contracts(STEP_NAMES);invalid['read-status'].path='https://elsewhere.invalid';
  assert.throws(()=>createScenarioStepClient({...base,contracts:invalid}),{code:'SCENARIO_CONTRACT_INVALID'});
});
test('TLS verification failure is surfaced without retry or weakening certificate checks',async()=>{
  const {createScenarioStepClient,STEP_NAMES}=await load();let calls=0;
  const step=createScenarioStepClient({baseURL:'https://fixture.invalid',getBearerToken:()=> 'local-fixture-token',contracts:contracts(STEP_NAMES)},
    {request:(_url,opts)=>{calls++;assert.equal(opts.rejectUnauthorized,true);const req=new EventEmitter();req.destroy=()=>{};req.end=()=>queueMicrotask(()=>req.emit('error',Object.assign(Error('certificate'),{code:'CERT_HAS_EXPIRED'})));return req;}});
  await assert.rejects(step('read-status'),{code:'SCENARIO_CONNECTION_FAILED'});assert.equal(calls,1);
});
