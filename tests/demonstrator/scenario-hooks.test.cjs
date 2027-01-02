'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {inflateSync} = require('node:zlib');
const {root,fixture,response,sources} = require('./auth-fixture.cjs');
const flowSource = name => fs.readFileSync(path.join(root,'flows/demonstrator',name),'utf8');

function harness(step) {
  const {a,session,req} = fixture();
  for (const [id,role] of [['one','ztd-operator'],['two','ztd-operator'],['observer','ztd-observer']])
    session(id,{sub:'subject-'+id,sid:'sid-'+id,preferred_username:id,realm_access:{roles:[role]}});
  const factory = new Function('nodeUrl','crypto','https','node','context','global','Buffer',
    sources.standalone+'\nreturn scenarioHooks;')(require('node:url'),crypto,{}, {status(){}},{},{set(){}},Buffer);
  a.hooks=factory({now:a.now,step});
  const route=new Function('msg','node','context',flowSource('identity-on-message.js'));
  const call=(name,data={},key='one',csrf=true)=>new Promise(resolve=>{
    const r=req('unused',{},key);
    Object.assign(r,{url:'/ztd/scenario/'+name,method:'POST',body:data});
    r.headers['content-type']='application/json';
    if (!csrf) delete r.headers['x-facis-csrf'];
    route({req:r},{send(out){resolve({status:out[0].statusCode,body:JSON.parse(out[0].payload)});},done(){}},{_facisAuth:a});
  });
  async function command(type,data={},key='one') {
    const res=response(); let forwarded;
    await a.command(req(type,data,key),res,msg=>{forwarded=msg;});
    return {status:res.statusCode,body:res.body,forwarded};
  }
  return {a,call,command};
}
const fixtureRoot=path.join(root,'features/fixtures/oid4vp');
const read = name => fs.readFileSync(path.join(fixtureRoot,name),'utf8');
const credential='https://issuer.fixture.invalid#urn:uuid:00000000-0000-4000-8000-0000000000aa';
const revoke={profile:'participant-reader',credential};
const tamper={gateway:'gateway-b',measurement:'2'.repeat(64)};
const baseline=['1'.repeat(64)];
function fixtureStep(override) {
  let status='clear', measurements=baseline;
  const calls=[];
  const data = Object.fromEntries(['valid','revoked'].map(id=>[id,JSON.parse(read('cases/'+id+'.json'))]));
  const issuers=JSON.parse(read('trusted-issuers.json'));
  function bit(name, row) {
    const [header,data,sig] = read('status-lists/'+name+'.jwt').trim().split('.');
    const head=JSON.parse(Buffer.from(header,'base64url'));
    const payload=JSON.parse(Buffer.from(data,'base64url'));
    const key=issuers[payload.iss].keys.find(k=>k.kid===head.kid);
    assert.ok(crypto.verify('sha256',Buffer.from(header+'.'+data),{
      key:crypto.createPublicKey({key,format:'jwk'}),dsaEncoding:'ieee-p1363'},Buffer.from(sig,'base64url')));
    const issuerClaim = JSON.parse(Buffer.from(row.input.vp_token.split('~')[0].split('.')[1],'base64url'));
    assert.equal(payload.sub,issuerClaim.status.status_list.uri);
    const fixed=Date.parse(row.input.now)/1000;
    assert.ok(fixed>=payload.iat && fixed<payload.exp);
    assert.equal(payload.status_list.bits,1);
    const idx=issuerClaim.status.status_list.idx;
    assert.equal(idx,42);
    const list=inflateSync(Buffer.from(payload.status_list.lst,'base64url'));
    return (list[idx>>3]>>(idx%8))&1;
  }
  const step = async (name,value)=>{
    calls.push(name);
    if (override) { const result=await override(name,value); if (result !== undefined) return result; }
    switch(name) {
      case 'publish-status': status=value===1?'revoked':'clear'; return;
      case 'read-status': return bit(status,status==='revoked'?data.revoked:data.valid);
      case 'verify-revocation': return bit(status,data.revoked)===1 ? data.revoked.expect.status : data.valid.expect.status;
      case 'read-measurements': return measurements;
      case 'gateway-measurement': return baseline[0];
      case 'publish-measurements': measurements=value;return;
      case 'verify-new-channel': return measurements.includes(baseline[0])?'attested':'CHAN-MEASUREMENT-MISMATCH';
      case 'reset-resource': return {status:'reset',seedVersion:'v1'};
      case 'reset-participant': return {state:'idle',history:[{state:'idle',reason:'reset'}]};
      case 'observe-bootstrap': return 'ready';
      default:return true;
    }
  };
  return {step,calls};
}
test('all hook routes deny observer and invalid CSRF before any fixture/downstream action',async()=>{
  const io=fixtureStep(), h=harness(io.step);
  for(const [name,body] of [['reset',{}],['revoke',revoke],['tamper',tamper]]) {
    const res=await h.call(name,body,'observer');
    assert.equal(res.status,403);
    assert.equal(res.body.state,'denied');
    assert.equal((await h.call(name,body,'one',false)).status,403);
  }
  assert.deepEqual(io.calls,[]);
});
test('revocation reads signed official status-list fixtures and locks out other operators and independent publication',async()=>{
  const io=fixtureStep(), h=harness(io.step);
  assert.equal((await h.call('reset')).status,200);
  assert.equal((await h.call('revoke',{...revoke,credential:'foreign'})).status,400);
  const result=await h.call('revoke',revoke);
  assert.equal(result.status,200);
  assert.deepEqual(result.body.data.scenario.readBack.map(x=>x.result),[0,1]);
  assert.equal(result.body.data.scenario.operator,'one');
  assert.equal(result.body.data.scenario.fixtureOnly,true);
  assert.equal((await h.call('reset',{},'two')).status,409);
  assert.equal((await h.call('tamper',tamper,'two')).status,409);
  assert.equal(h.a.hooks.publication().status,409);
  assert.equal((await h.command('start',{scenario:'atlas-revoked-credential',commandId:'attempt'},'two')).status,409);
  const start=await h.command('start',{scenario:'atlas-revoked-credential',commandId:'first'});
  assert.ok(start.forwarded.scenarioFixture);
  assert.ok(start.forwarded.req.facis.startScenario('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa').evidence);
  assert.equal((await h.command('start',{scenario:'atlas-revoked-credential',commandId:'attempt'})).status,409);
  const restored=await h.call('reset');
  assert.equal(restored.status,200);
  assert.deepEqual(restored.body.data.scenario.steps.map(s=>s.step),[
    'publish-status','read-status','fixture-cache-expiry','reset-resource','reset-participant','observe-bootstrap']);
  assert.equal(restored.body.data.scenario.readBack[0].result,0);
  assert.notEqual(h.a.hooks.result().generation,start.forwarded.scenarioFixture.generation);
  assert.equal(h.a.hooks.publication().status,200);
});
test('busy hook and failed restore block the next run; another operator can recover a lost holder',async()=>{
  let begin,release,fail=false;
  const entered=new Promise(r=>{begin=r;});
  let wait=false;
  const io=fixtureStep(async name=>{
    if (wait && name==='publish-measurements') { wait=false; begin(); await new Promise(r=>{release=r;}); }
    if (fail && name==='reset-participant') return {state:'failed'};
  });
  const h=harness(io.step);
  await h.call('reset');
  wait=true;
  const pending=h.call('tamper',tamper);
  await entered;
  assert.equal((await h.call('reset',{},'one')).status,409);
  assert.equal((await h.command('start',{scenario:'atlas-tampered-measurement',commandId:'attempt'})).status,409);
  assert.equal(h.a.hooks.publication().status,409);
  release();
  assert.equal((await pending).status,200);
  fail=true;
  const broken=await h.call('reset');
  assert.equal(broken.status,503);
  assert.equal(broken.body.error.step,'reset-participant');
  assert.equal(io.calls.at(-1),'reset-participant');
  assert.equal((await h.command('start',{scenario:'atlas-successful-call',commandId:'attempt'})).status,409);
  assert.equal((await h.call('reset',{},'two')).status,409);
  h.a.sessions.delete('one');
  fail=false;
  assert.equal((await h.call('reset',{},'two')).status,200);
  assert.ok((await h.command('start',{scenario:'atlas-successful-call',commandId:'new-run'},'two')).forwarded);
});
test('tamper rejects bad baseline or a published value without writing; guarded window needs a closing checkpoint',async()=>{
  let rollout=true;
  const io=fixtureStep(name=>name==='read-measurements'&&rollout?[...baseline,tamper.measurement]:undefined);
  const h=harness(io.step);
  await h.call('reset');
  assert.equal((await h.call('tamper',tamper)).status,409);
  assert.ok(!io.calls.includes('publish-measurements'));
  rollout=false;
  assert.equal((await h.call('tamper',{...tamper,measurement:baseline[0]})).status,400);
  assert.ok(!io.calls.includes('publish-measurements'));
  const snippet=flowSource('journey-engine.js').split('function fixtureGuardProof')[1].split('const finishAtlas')[0];
  const proof=new Function('trace','function fixtureGuardProof'+snippet+'return fixtureGuardProof(trace);');
  const checkpoint={seq:1,callerZone:'b',control:true};
  const trace={channelRefused:true,firstSeq:1,events:[checkpoint]};
  assert.equal(proof(trace),'blocked');
  assert.equal(proof({...trace,events:[]}),'inconclusive');
  assert.equal(proof({...trace,restarted:true}),'inconclusive');
  assert.equal(proof({...trace,firstSeq:0}),'inconclusive');
  assert.equal(proof({...trace,firstSeq:0,events:[{seq:0,callerZone:'a'},checkpoint]}),'traffic-observed');
});
test('both flow exports contain matching hook routes and preserve Security feed',()=>{
  for(const name of ['identity_flow.json','current-facis-flows.json']) {
    const nodes=JSON.parse(flowSource(name));
    const identity=nodes.find(n=>n.id==='facis-native-identity-engine');
    assert.equal(identity.initialize,flowSource('identity-on-start.js'));
    assert.equal(identity.func,flowSource('identity-on-message.js'));
    for(const action of ['reset','revoke','tamper']) {
      const entry=nodes.find(n=>n.url==='/ztd/scenario/'+action);
      assert.equal(entry.method,'post');
      assert.deepEqual(entry.wires,[[identity.id]]);
    }
    assert.ok(nodes.some(n=>n.id==='facis-native-security-feed'));
  }
});
test('prepared revocation and tamper journeys stay offline, keep evidence, and reset clears old run',async()=>{
  for (const [hook,input,name,expected] of [
    ['revoke',revoke,'atlas-revoked-credential','CRED-OUTCOME-NOT-VERIFIED'],
    ['tamper',tamper,'atlas-tampered-measurement','CHAN-MEASUREMENT-MISMATCH']
  ]) {
    const h=harness(fixtureStep().step), memory=new Map();
    const flow={get:k=>memory.get(k),set:(k,value)=>memory.set(k,value)};
    const nodes=JSON.parse(flowSource('journey_flow.json'));
    const fn=id=>new Function('msg','flow','env','Buffer',nodes.find(n=>n.id===id).func);
    async function run(type,data,key='one') {
      const {forwarded}=await h.command(type,data,key);
      assert.ok(forwarded);
      forwarded.journeyAdapterConfig={mode:'http-sample',participantUrl:'https://never-send.example'};
      const result=fn('journey-engine')(fn('journey-sample-fixtures')(forwarded,flow),flow);
      assert.ok(!Array.isArray(result) && !result.url,'Fixture journey must not dispatch HTTP');
      return result.payload.data.state;
    }
    await h.call('reset');
    assert.equal((await h.command('start',{scenario:name,commandId:'attempt'})).status,409);
    assert.equal((await h.call(hook,input)).status,200);
    let state=await run('start',{scenario:name,commandId:'s'});
    const runId=state.runId;
    assert.equal((await run('status',{},'observer')).runId,runId);
    for(let i=1;!state.terminal && i<=4;i++) state=await run('next',{runId,commandId:'step'+i});
    assert.equal(state.fixtureOnly,true);
    assert.ok(state.fixtureEvents.some(e=>e.payload.reason_code===expected));
    assert.ok(state.evidence.some(e=>e.data?.hook===hook && e.data?.operator==='one'));
    if (hook==='tamper') assert.equal(state.tamperEvidence.verdict,'blocked');
    if (hook==='revoke') assert.ok(!state.fixtureEvents.some(e=>e.source.startsWith('guard')||e.source.startsWith('protected-resource')));
    assert.equal((await h.call('reset')).status,200);
    assert.equal(await run('status',{},'observer'),null);
  }
});
test('fixture login sends the secure session cookie to both the hook and Journey paths',async()=>{
  for (const [source,enabled] of [[sources.standalone,true],[sources.embedded,true],[sources.standalone,false]]) {
    const f=fixture(source);
    if (enabled) f.a.hooks={};
    const {transaction,request}=await f.begin();
    f.a.token=async()=>f.tokens({},transaction.nonce);
    const login=response(); await f.a.callbackHandler(request,login);
    assert.equal(login.statusCode,303);
    const cookies=login.headers['Set-Cookie'].filter(v=>v.startsWith('__Secure-facis-ui='));
    const matchesPath=(url,cookiePath)=>url===cookiePath || url.startsWith(cookiePath+'/');
    const active=cookies.find(v=>!v.includes('Max-Age=0'));
    const path=/Path=([^;]+)/.exec(active)[1];
    assert.equal(matchesPath('/dev/ztd/scenario/reset',path),true);
    assert.equal(matchesPath('/dev/scenario/reset',path),false);
    assert.equal(path,'/dev/ztd');
    assert.equal(matchesPath('/dev/ztd/api/journey',path),true);
    assert.match(active,/HttpOnly; Secure; SameSite=Lax/);
    assert.ok(cookies.some(v=>v.includes('Path=/dev;') && v.includes('Max-Age=0')));
  }
});
test('a malformed start cannot acquire the scenario lock',async()=>{
  const h=harness(fixtureStep().step);
  await h.call('reset');
  assert.equal((await h.command('start',{scenario:'atlas-successful-call'})).status,400);
  assert.equal(h.a.hooks.publication().status,200);
});
function journeyHttp(h) {
  const {EventEmitter}=require('node:events');
  const identity=JSON.parse(flowSource('identity_flow.json'));
  const route=new Function('msg','node','context',identity.find(n=>n.id==='facis-native-identity-engine').func);
  const reply=new Function('msg',identity.find(n=>n.id==='facis-native-journey-reply').func);
  const journey=JSON.parse(flowSource('journey_flow.json'));
  const run=id=>new Function('msg','flow','env','Buffer',journey.find(n=>n.id===id).func);
  const memory=new Map(), flow={get:k=>memory.get(k),set:(k,v)=>memory.set(k,v)};
  return (type,data,key='one')=>new Promise((resolve,reject)=>{
    const native=new EventEmitter();
    const req={method:'POST',url:'/ztd/api/journey',headers:{cookie:'__Secure-facis-ui='+key,
      origin:h.a.origin,'x-facis-csrf':'local-csrf','content-type':'application/json'},body:{type,data}};
    route({req,res:{_res:native}},{
      send(outputs) {
        try {
          const result=outputs[0] || reply(run('journey-engine')(run('journey-sample-fixtures')(outputs[1],flow),flow));
          resolve({status:result.statusCode,body:typeof result.payload==='string'?JSON.parse(result.payload):result.payload});
        } catch(e) { reject(e); }
        finally { native.emit('finish'); }
      },done(){}
    },{_facisAuth:h.a});
  });
}
test('identity and Journey reject invalid starts without consuming the prepared lock or command ID',async()=>{
  for (const [hook,input,scenario,bad,reason,correct] of [
    ['revoke',revoke,'atlas-revoked-credential',{profile:'invalid'},'INVALID_PROFILE',{profile:'participant-reader'}],
    [null,null,'atlas-wrong-scope',{variant:'invalid'},'INVALID_VARIANT',{variant:'rule-deny'}]
  ]) {
    const h=harness(fixtureStep().step), http=journeyHttp(h);
    assert.equal((await h.call('reset')).status,200);
    if (hook) assert.equal((await h.call(hook,input)).status,200);
    const rejected=await http('start',{scenario,commandId:'same-command',...bad});
    assert.equal(rejected.status,400);
    assert.equal(rejected.body.error.code,reason);
    assert.equal((await http('status',{})).body.data.state,null);
    assert.equal(h.a.hooks.publication().status,hook?409:200);
    const accepted=await http('start',{scenario,commandId:'same-command',...correct});
    assert.equal(accepted.status,200);
    assert.equal(accepted.body.data.state.scenario,scenario);
    assert.equal((await http('start',{scenario,commandId:'second',...correct})).status,409);
  }
});
test('revoke followed by reset and tamper keeps only the preparation of each run',async()=>{
  const h=harness(fixtureStep().step), http=journeyHttp(h);
  async function complete(hook,input,scenario,steps) {
    assert.equal((await h.call(hook,input)).status,200);
    const started=await http('start',{scenario,commandId:hook});
    assert.equal(started.status,200);
    let state=started.body.data.state;
    for(let i=0;i<steps;i++) state=(await http('next',{runId:state.runId,commandId:hook+'-'+i})).body.data.state;
    assert.equal(state.terminal,true);
    const evidence=state.evidence.filter(e=>e.event==='fixture.scenario.hook');
    assert.deepEqual(evidence.map(e=>e.data.hook),[hook]);
    assert.equal(evidence[0].data.operator,'one');
  }
  assert.equal((await h.call('reset')).status,200);
  await complete('revoke',revoke,'atlas-revoked-credential',2);
  assert.equal((await h.call('reset')).status,200);
  await complete('tamper',tamper,'atlas-tampered-measurement',1);
});
test('failed restore and recovery stay in the old run after the next run starts',async()=>{
  let failed=false;
  const h=harness(fixtureStep(name=>failed && name==='reset-participant'?{state:'failed'}:undefined).step);
  const http=journeyHttp(h);
  const evidence=async runId=>(await http('scenario-evidence',{runId},'two')).body.data.evidence.records;
  await h.call('reset');
  await h.call('revoke',revoke);
  const old=(await http('start',{scenario:'atlas-revoked-credential',commandId:'old'})).body.data.state;
  await http('next',{runId:old.runId,commandId:'old-2'});
  await http('next',{runId:old.runId,commandId:'old-3'});
  failed=true;
  const restore=await h.call('reset');
  assert.equal(restore.status,503);
  assert.equal(restore.body.data.scenario.runId,old.runId);
  assert.equal(restore.body.data.scenario.step,'reset-participant');
  assert.equal((await http('start',{scenario:'atlas-successful-call',commandId:'blocked'})).status,409);
  failed=false;
  h.a.sessions.delete('one');
  const recovery=await h.call('reset',{},'two');
  assert.equal(recovery.status,200);
  assert.equal(recovery.body.data.scenario.runId,old.runId);
  assert.equal(recovery.body.data.scenario.recovery,true);
  await h.call('tamper',tamper,'two');
  const next=(await http('start',{scenario:'atlas-tampered-measurement',commandId:'new'},'two')).body.data.state;
  assert.notEqual(next.runId,old.runId);
  const oldRows=await evidence(old.runId);
  assert.deepEqual(oldRows.map(r=>[r.hook,r.outcome]),[['revoke','ok'],['reset','SCENARIO_RESTORE_FAILED'],['reset','ok']]);
  assert.deepEqual(oldRows.slice(1).map(r=>r.attemptId),[restore.body.data.scenario.attemptId,recovery.body.data.scenario.attemptId]);
  assert.equal(oldRows.at(-1).recovery,true);
  assert.deepEqual(oldRows.slice(1).map(r=>r.operator),['one','two']);
  assert.deepEqual((await evidence(next.runId)).map(r=>r.hook),['tamper']);
  assert.deepEqual(next.evidence.filter(e=>e.event==='fixture.scenario.hook').map(e=>e.data.hook),['tamper']);
});
test('failed hook or validation attempt is retrieved by its own ID before a run exists',async()=>{
  const h=harness(fixtureStep().step),http=journeyHttp(h);
  await h.call('reset');
  const denied=await h.call('revoke',revoke,'observer');
  const badHook=await h.call('tamper',{...tamper,measurement:'bad'});
  const badStart=await http('start',{scenario:'atlas-wrong-scope',commandId:'retry',variant:'invalid'});
  assert.equal(denied.status,403);
  assert.equal(badHook.status,400);
  assert.equal(badStart.body.error.code,'INVALID_VARIANT');
  const accepted=await http('start',{scenario:'atlas-wrong-scope',commandId:'retry',variant:'rule-deny'});
  assert.equal(accepted.status,200);
  for(const [id,hook,outcome] of [
    [denied.body.data.scenario.attemptId,'revoke','UI-NOT-AUTHORISED'],
    [badHook.body.data.scenario.attemptId,'tamper','INVALID_SCENARIO_INPUT'],
    [badStart.body.error.attemptId,'start','INVALID_VARIANT']
  ]) {
    const found=await http('scenario-evidence',{attemptId:id});
    assert.equal(found.status,200);
    const {records}=found.body.data.evidence;
    assert.equal(records.length,1);
    assert.equal(records[0].attemptId,id);
    assert.equal(records[0].hook,hook);
    assert.equal(records[0].outcome,outcome);
    assert.equal(records[0].runId,undefined);
  }
  assert.equal((await http('scenario-evidence',{runId:accepted.body.data.state.runId})).body.data.evidence.records.length,0);
  assert.equal((await http('scenario-evidence',{attemptId:'a'.repeat(43)})).status,404);
});

test('conflicting duplicate cookies always require fresh authentication, logout clears both paths',async()=>{
  for (const source of Object.values(sources)) {
    const f=fixture(source);
    f.session('a'); f.session('b');
    for (const second of ['b','stale','']) {
      const pairs=['__Secure-facis-ui=a','__Secure-facis-ui='+second];
      for(const parts of [pairs,[...pairs].reverse()]) {
        const req=f.req(),r=response();
        req.headers.cookie=parts.join('; ');
        await f.a.status(req,r);
        assert.equal(r.statusCode,401);
        assert.equal(r.body.error.code,'LOGGED_OUT');
      }
    }
    const req=f.req('status',{},'a'),r=response();
    req.headers.cookie+='; __Secure-facis-ui=a';
    await f.a.logout(req,r);
    assert.equal(r.statusCode,303);
    for(const path of ['/dev/ztd','/dev']) assert.ok(r.headers['Set-Cookie'].some(v=>
      v.includes('Path='+path+';')&&v.includes('Max-Age=0')));
  }
});
test('observer denials cannot evict operator attempts',async()=>{
  const h=harness(fixtureStep().step);
  const success=await h.call('reset');
  const id=success.body.data.scenario.attemptId;
  for(let i=0;i<270;i++) assert.equal((await h.call('reset',{},'observer')).status,403);
  const record=h.a.hooks.evidence(undefined,id);
  assert.equal(record.records[0].outcome,'ok');
});
test('hook decisions persist opaque actors and separate outcomes, without private values',async t=>{
  const dir=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'decision-audit-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const file=path.join(fs.realpathSync(dir),'private.jsonl');
  const {createAudit}=require('../../flows/demonstrator/scenario-audit.cjs');
  assert.equal(createAudit({file}),null);
  fs.writeFileSync(file,'',{mode:0o600});
  const h=harness(fixtureStep().step);
  h.a.hooks.audit=createAudit({file});
  assert.equal((await h.call('reset',{},'observer')).status,403);
  const reset=await h.call('reset');
  const text=fs.readFileSync(file,'utf8');
  const rows=text.trim().split('\n').map(l=>JSON.parse(l));
  assert.deepEqual(rows.map(r=>r.state),['denied','requested','completed']);
  assert.equal(rows[1].correlation_id,rows[2].correlation_id);
  assert.match(rows[1].actor,/^[0-9a-f]{64}$/);
  assert.notEqual(rows[1].actor,rows[0].actor);
  assert.equal(rows[2].attemptId,reset.body.data.scenario.attemptId);
  assert.doesNotMatch(text,/subject-one|observer|session-one|local-csrf/);
  fs.unlinkSync(file);
  assert.equal((await h.call('reset')).body.error.code,'SCENARIO_AUDIT_UNAVAILABLE');
});
