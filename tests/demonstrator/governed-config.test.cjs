'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const journalFor = require('../../flows/demonstrator/governed-journal.cjs');
const {sources} = require('./auth-fixture.cjs');
const validate = new Function('nodeUrl','crypto','https','node','context','global','Buffer',
  sources.standalone + '\nreturn validateConfigChange;')(
  require('node:url'),crypto,{}, {status(){}}, {}, {set(){}}, Buffer);
const operator = {role:'ztd-operator',claims:{preferred_username:'operator-fixture'}};
const observer = {role:'ztd-observer',claims:{preferred_username:'observer-fixture'}};
const zone = z => ({kind:'trust-zone',target:z,payload:{zone:z}});
const a = zone('zone-a'), b = zone('zone-b');
const id = r => ({change_id:r.data.change.change_id});
const ref = ending => 'a'.repeat(39)+ending;

async function setup() {
  const {createGovernedConfig} = await import('../../flows/demonstrator/governed-config.js');
  const log = [];
  const meta = {framework:'trust.fixture.invalid',uuid:crypto.randomUUID()};
  const state = {value:a, rev:ref(0), stage:'review', locked:false, submitted:[]};
  const provider = {
    async validate(change) {
      log.push('validate');
      return {json_schema:true, shacl:true, baseline:state.value, baseRevision:state.rev, ...meta};
    },
    async submit(change,context) {
      log.push('submit');
      state.submitted.push({change,context});
      return {change_id:change.change_id,pr_url:'https://github.com/example/project/pull/'+state.submitted.length};
    },
    async status(change_id) {
      log.push('status');
      return {change_id,status:state.stage,pr_url:'https://github.com/example/project/pull/'+state.submitted.length,
        receipt:{change_id,revision:state.rev,...meta,extra:'private-provider-detail'}};
    },
    async readBack() {
      log.push('readBack');
      return {effective:state.value,...meta,extra:'private-readback-detail'};
    }
  };
  const make = options => createGovernedConfig({
    validate,provider,fixtureOnly:true,randomUUID:()=>crypto.randomUUID(),beginPublication(){
      if (state.locked) return null;
      state.locked = true;
      return () => {state.locked = false;};
    },...options});
  const flow = make();
  return {state,log,provider,flow,meta,make,submit:()=>flow.command('config-submit',b,operator),
    status:request=>flow.command('config-status',id(request),observer),
    revert:request=>flow.command('config-revert',id(request),operator)};
}

test('IF-06 needs a trusted adapter, all four operations and the shared publication lock',async()=>{
  const f = await setup();
  for (const options of [{provider:null},{provider:{...f.provider,submit:null}},{beginPublication:null}]) {
    const flow = f.make(options);
    assert.equal(flow.enabled,false);
    assert.equal((await flow.command('config-submit',b,operator)).status,503);
  }
  f.state.locked = true;
  assert.equal((await f.submit()).status,409);
  const unavailable = f.make({beginPublication(){throw Error('private-provider-detail');}});
  assert.deepEqual(await unavailable.command('config-submit',b,operator),{status:503,code:'CFG-PROVIDER-UNAVAILABLE'});
  assert.deepEqual(f.log,[]);
});

test('IF-06 enforces the authenticated actor and excludes unapproved and read-only input',async()=>{
  const f = await setup();
  for (const type of ['config-submit','config-revert']) {
    assert.equal((await f.flow.command(type,b,observer)).status,403);
    assert.equal((await f.flow.command(type,b,{role:'ztd-operator',claims:{}})).status,403);
  }
  for (const data of [{...b,requested_by:'spoof'}, {...b,kind:'issuer'}, {...b,kind:'dns-record'},
    {...b,payload:{zone:'zone-a'}}, {kind:'measurement',target:'zone-b-gateway',payload:{digest:'sha256:'+'A'.repeat(64)}},
    {kind:'mock-replacement',target:'participant-backend',payload:{adapter:'real'}}]) {
    assert.equal((await f.flow.command('config-submit',data,operator)).status,400);
  }
  assert.deepEqual(f.log,[]);
});

test('IF-06 rejects bad SHACL, unknown policies and no-op changes before PR submission',async()=>{
  const f = await setup();
  const fail = await f.flow.command('config-submit',a,operator);
  assert.equal(fail.code,'CFG-NO-CHANGE');
  assert.deepEqual((await f.status(fail)).data,fail.data);
  const policy = {kind:'policy-ref',target:'guard-a',payload:{bundle:'test',revision:'v2'}};
  assert.equal((await f.flow.command('config-submit',policy,operator)).status,503);
  f.provider.validate = async()=>({json_schema:true,shacl:true,registry:false});
  assert.equal((await f.flow.command('config-submit',policy,operator)).code,'CFG-REGISTRY-INVALID');
  f.provider.validate = async()=>({json_schema:true,shacl:false});
  assert.equal((await f.submit()).data.change.reason_code,'CFG-SHAPE-INVALID');
  f.provider.validate = async()=>{throw Error('private-provider-detail');};
  assert.deepEqual(await f.submit(),{status:503,code:'CFG-PROVIDER-UNAVAILABLE'});
  assert.equal(f.state.locked,false);
  assert.equal(f.state.submitted.length,0);
});

test('IF-06 keeps review, merge, receipt, read-back and reviewed revert distinct',async()=>{
  const f = await setup();
  const submit = await f.submit();
  assert.equal(submit.data.change.requested_by,operator.claims.preferred_username);
  assert.equal(submit.data.change.phase,'applied');
  assert.equal(submit.data.progress,'review');
  assert.equal(f.state.submitted[0].change.phase,'validated');
  assert.deepEqual(f.state.submitted[0].context.baseline,a);
  assert.equal(f.state.submitted[0].context.baseRevision,ref(0));
  assert.equal((await f.revert(submit)).status,409);
  f.state.stage='merged';
  assert.equal((await f.status(submit)).data.progress,'merged');
  assert.equal(f.log.includes('readBack'),false);
  f.state.stage='published';
  f.state.rev=ref(1);
  const notYet = await f.status(submit);
  assert.equal(notYet.data.progress,'read-back-mismatch');
  assert.equal(notYet.data.readBack.matched,false);
  assert.equal(f.state.locked,true);
  f.state.value=b;
  const verified=await f.status(submit);
  assert.equal(verified.data.progress,'verified');
  assert.equal(verified.data.receipt.revision,ref(1));
  assert.equal(verified.data.readBack.matched,true);
  assert.doesNotMatch(JSON.stringify(verified),/private-/);
  assert.equal(f.state.locked,false);
  f.state.stage='review';
  const revert=await f.revert(submit);
  assert.equal(revert.data.reverts,id(submit).change_id);
  assert.equal(revert.data.change.phase,'applied');
  assert.notEqual(id(revert).change_id,id(submit).change_id);
  assert.equal(f.state.submitted[1].context.reverts,id(submit).change_id);
  assert.deepEqual(f.state.submitted[1].change.payload,a.payload);
  assert.equal(f.state.locked,true);
  f.state.value=a;
  f.state.stage='published';
  f.state.rev=ref(2);
  const done=await f.status(revert);
  assert.equal(done.data.change.phase,'rolled_back');
  assert.equal(done.data.progress,'rolled-back');
  assert.equal((await f.status(submit)).data.revertedBy,id(revert).change_id);
  assert.equal(f.state.locked,false);
  assert.equal((await f.revert(submit)).status,409);
  assert.equal(f.state.submitted.length,2);
});

test('IF-06 reconciles an ambiguous PR response without resubmitting or losing the lock',async()=>{
  const f = await setup();
  const original=f.provider.submit;
  f.provider.submit=async(...args)=>{await original(...args); throw Error('private-provider-detail');};
  const first=await f.submit();
  assert.equal(first.status,202);
  assert.equal(first.data.progress,'submission-unknown');
  assert.equal(first.data.change.phase,'validated');
  assert.doesNotMatch(JSON.stringify(first),/private-/);
  assert.equal((await f.submit()).status,409);
  const review = await f.status(first);
  assert.equal(review.data.change.phase,'applied');
  assert.equal(review.data.progress,'review');
  f.state.stage='rejected';
  const rejection=await f.status(first);
  assert.equal(rejection.data.progress,'rejected');
  assert.equal(rejection.data.change.phase,'rejected');
  assert.equal(f.state.locked,false);
  assert.equal(f.state.submitted.length,1);
});

test('IF-06 validates receipt identity, ignores stale status and keeps pending proof locked', async()=>{
  const f=await setup();
  const request=await f.submit();
  const poll=f.provider.status;
  f.state.stage='published';
  f.state.value=b;
  f.state.rev=ref(1);
  for (const override of [{change_id:crypto.randomUUID()}, {framework:'other.invalid'}, {uuid:crypto.randomUUID()},
    {revision:'bad'}, {revision:'abcdef0'}, {revision:ref(0)}, {revision:'b'.repeat(64)},
    {revision:'a'.repeat(39)}, {revision:'a'.repeat(41)}, {revision:'A'.repeat(40)}]) {
    f.provider.status=async change_id=>{
      const s=await poll(change_id); Object.assign(s.receipt,override); return s;
    };
    assert.equal((await f.status(request)).data.progress,'unavailable');
  }
  assert.equal(f.log.includes('readBack'),false);
  f.provider.status=poll;
  f.provider.readBack=async()=>{throw Error('private-readback-detail');};
  assert.equal((await f.status(request)).data.progress,'published');
  f.state.stage='rejected';
  assert.notEqual((await f.status(request)).data.progress,'rejected');
  f.state.stage='published';
  f.provider.readBack=async()=>({effective:b,...f.meta,uuid:crypto.randomUUID()});
  assert.equal((await f.status(request)).data.progress,'read-back-mismatch');
  assert.equal(f.state.locked,true);
  assert.equal((await f.submit()).status,409);
});

test('IF-06 never uses an unexpected PR URL and refuses a revert after baseline drift',async()=>{
  const f=await setup();
  const submit=f.provider.submit;
  f.provider.submit=async(...args)=>({...await submit(...args),pr_url:'https://example.invalid/?secret=private-detail'});
  const request=await f.submit();
  assert.equal(request.data.progress,'submission-unknown');
  assert.doesNotMatch(JSON.stringify(request),/private-detail/);
  f.state.stage='published'; f.state.value=b; f.state.rev=ref(1);
  assert.equal((await f.status(request)).data.progress,'verified');
  f.state.rev=ref(2);
  assert.equal((await f.revert(request)).code,'CFG-BASELINE-CHANGED');
  assert.equal(f.state.locked,false);
  assert.equal(f.state.submitted.length,1);
});

test('IF-06 excludes another request during validation and coalesces observer status reads',async()=>{
  const f=await setup();
  const original=f.provider.validate;
  let resume;
  f.provider.validate=async (...args)=>{await new Promise(r=>{resume=r;}); return original(...args);};
  const waiting=f.submit();
  assert.equal(f.flow.busy(),true);
  assert.equal((await f.submit()).status,409);
  resume();
  const request=await waiting;
  await Promise.all([f.status(request),f.status(request)]);
  assert.equal(f.log.filter(v=>v==='status').length,1);
  assert.equal(f.state.submitted.length,1);
});

test('IF-06 preserves published measurement identity and requires the actual policy revision',async()=>{
  const measurement = digit => ({kind:'measurement',target:'zone-b-gateway',payload:{digest:'sha256:'+digit.repeat(64)}});
  const policy = revision => ({kind:'policy-ref',target:'guard-b',payload:{bundle:'fixture',revision}});
  for (const [before,after] of [[measurement('1'),measurement('2')],[policy('v1'),policy('v2')]]) {
    const f = await setup();
    f.state.value = before;
    const validation = f.provider.validate;
    f.provider.validate = async (...args)=>({...await validation(...args),registry:true});
    const request = await f.flow.command('config-submit',after,operator);
    assert.equal(request.data.progress,'review');
    const {context} = f.state.submitted[0];
    assert.equal(context.framework,f.meta.framework);
    assert.equal(context.uuid,f.meta.uuid);
    f.state.stage = 'published';
    f.state.rev = ref(1);
    assert.equal((await f.status(request)).data.progress,'read-back-mismatch');
    f.state.value = after;
    assert.equal((await f.status(request)).data.progress,'verified');
    const revert = await f.revert(request);
    assert.equal(revert.data.progress,'review');
    assert.deepEqual(revert.data.change.payload,before.payload);
    assert.equal(f.state.submitted[1].context.uuid,f.meta.uuid);
  }
});

test('IF-06 rejects abbreviated baselines and accepts matching full SHA-256 revisions',async()=>{
  const f = await setup();
  f.state.rev = '123abcd';
  const rejected = await f.submit();
  assert.equal(rejected.code,'CFG-BASELINE-INVALID');
  assert.deepEqual((await f.status(rejected)).data,rejected.data);
  f.state.rev = 'c'.repeat(64);
  const request = await f.submit();
  f.state.stage = 'published';
  f.state.rev = 'd'.repeat(64);
  f.state.value = b;
  assert.equal((await f.status(request)).data.progress,'verified');
});

test('IF-06 deadlines release validation only and never resubmit ambiguous changes',{timeout:3000},async()=>{
  const f = await setup();
  const flow = f.make({timeoutMs:10});
  const submit = () => flow.command('config-submit',b,operator);
  const stall = () => new Promise(()=>{});
  const {validate,submit:send,status,readBack} = f.provider;
  f.provider.validate = stall;
  assert.equal((await submit()).status,503);
  assert.equal(f.state.locked,false);
  f.provider.validate = validate;
  f.provider.submit = async (...args)=>{await send(...args); return stall();};
  const request = await submit();
  assert.equal(request.status,202);
  assert.equal(request.data.progress,'submission-unknown');
  const poll = () => flow.command('config-status',id(request),observer);
  f.provider.status = stall;
  assert.equal((await poll()).data.progress,'unavailable');
  f.provider.status = status;
  f.state.stage = 'published';
  f.state.rev = ref(1);
  f.state.value = b;
  f.provider.readBack = stall;
  const waiting = await poll();
  assert.equal(waiting.status,202);
  assert.equal(waiting.data.progress,'published');
  assert.equal(f.state.locked,true);
  assert.equal((await submit()).status,409);
  f.provider.readBack = readBack;
  assert.equal((await poll()).data.progress,'verified');
  assert.equal(f.state.locked,false);
  assert.equal(f.state.submitted.length,1);
});

function localFile(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(),'if06-records-'));
  const filename = path.join(dir,'records.json');
  t.after(()=>{fs.rmSync(filename,{force:true}); fs.rmdirSync(dir);});
  return filename;
}

test('IF-06 production needs a readable, valid journal and durable reservation before submission',async t=>{
  const f = await setup();
  const filename = localFile(t);
  const factory = journal => f.make({fixtureOnly:false,journal});
  assert.equal(factory(undefined).enabled,false);
  assert.equal(factory(journalFor(filename)).enabled,false);
  assert.equal(fs.existsSync(filename),false);
  fs.writeFileSync(filename,'{',{mode:0o600});
  assert.equal(factory(journalFor(filename)).enabled,false);
  const empty = {version:1,active:null,records:[]};
  fs.writeFileSync(filename,JSON.stringify({...empty,active:crypto.randomUUID()}));
  assert.equal(factory(journalFor(filename)).enabled,false);
  fs.writeFileSync(filename,JSON.stringify(empty));
  const flow = factory(journalFor(filename));
  assert.equal(flow.enabled,true);
  fs.writeFileSync(filename,'state changed externally');
  assert.equal((await flow.command('config-submit',b,operator)).status,503);
  assert.equal(flow.enabled,false);
  assert.equal(f.state.locked,false);
  assert.equal(f.state.submitted.length,0);
  assert.equal(fs.readFileSync(filename,'utf8'),'state changed externally');
});

test('IF-06 restart recovers pending PR and revert, preserves rejection and never publishes twice',async t=>{
  const f = await setup();
  const filename = localFile(t);
  fs.writeFileSync(filename,JSON.stringify({version:1,active:null,records:[]}),{mode:0o600});
  const read = () => JSON.parse(fs.readFileSync(filename,'utf8'));
  const locks = [];
  function restart() {
    const flow = f.make({fixtureOnly:false,journal:journalFor(filename),beginPublication(options){
      locks.push(options?.recover === true ? 'recover' : 'start');
      return () => locks.push('release');
    }});
    assert.equal(flow.enabled,true);
    return flow;
  }
  const submit = f.provider.submit;
  f.provider.submit = async (change,context)=>{
    assert.equal(read().active,change.change_id);
    await submit(change,context);
    throw Error('lost acknowledgement');
  };
  let flow = restart();
  const rejected = await flow.command('config-submit',a,operator);
  const first = await flow.command('config-submit',b,operator);
  assert.equal(first.data.progress,'submission-unknown');
  flow = restart();
  assert.equal(locks.at(-1),'recover');
  assert.equal(flow.busy(),true);
  assert.equal((await flow.command('config-submit',b,operator)).status,409);
  assert.deepEqual((await flow.command('config-status',id(rejected),observer)).data,rejected.data);
  f.state.stage = 'published';
  f.state.value = b;
  f.state.rev = ref(1);
  const verified = await flow.command('config-status',id(first),observer);
  assert.equal(verified.data.progress,'verified');
  assert.equal(read().active,null);
  assert.equal(locks.at(-1),'release');
  flow = restart();
  const rollback = await flow.command('config-revert',id(first),operator);
  assert.equal(rollback.data.reverts,id(first).change_id);
  flow = restart();
  assert.equal(locks.at(-1),'recover');
  f.state.value = a;
  f.state.rev = ref(2);
  assert.equal((await flow.command('config-status',id(rollback),observer)).data.progress,'rolled-back');
  flow = restart();
  assert.equal((await flow.command('config-status',id(first),observer)).data.revertedBy,id(rollback).change_id);
  assert.equal((await flow.command('config-revert',id(first),operator)).status,409);
  assert.equal(f.state.submitted.length,2);
  assert.doesNotMatch(fs.readFileSync(filename,'utf8'),/private-|lost acknowledgement/);
});

test('IF-06 cannot release a pending publication on failed journal write or reacquire without lock',async()=>{
  const f = await setup();
  let state = {version:1,active:null,records:[]};
  const journal = {load:()=>state,save(value){state=value;return true;}};
  f.provider.journal = journal;
  const flow = f.make({fixtureOnly:false});
  const request = await flow.command('config-submit',b,operator);
  assert.equal(state.active,id(request).change_id);
  assert.equal(f.make({fixtureOnly:false,beginPublication:()=>null}).enabled,false);
  journal.save = () => {throw Error('private-storage-detail');};
  f.state.stage = 'published';
  f.state.value = b;
  f.state.rev = ref(1);
  assert.deepEqual(await flow.command('config-status',id(request),observer),
    {status:503,code:'CFG-PROVIDER-UNAVAILABLE'});
  assert.equal(flow.busy(),true);
  assert.equal(flow.enabled,false);
  assert.equal(f.state.locked,true);
});

test('stopping an identity flow releases its own lease and restores a pending review on rebind',async()=>{
  const f=await setup();
  let snapshot={version:1,active:null,records:[]};
  const journal={load:()=>snapshot,save(s){snapshot=s;return true;}};
  const start=()=>f.make({fixtureOnly:false,journal});
  const first=start();
  const request=await first.command('config-submit',b,operator);
  assert.equal(request.data.progress,'review');
  assert.equal(f.state.locked,true);
  const old=JSON.stringify(snapshot);
  const stop=JSON.parse(fs.readFileSync(path.resolve(__dirname,'../../flows/demonstrator/identity_flow.json')))
    .find(n=>n.id==='facis-native-identity-engine').finalize;
  const context={_facisAuth:{governed:first,reset(){}}};
  new Function('context','global',stop)(context,{set(){}});
  assert.equal(context._facisAuth,null);
  assert.equal(f.state.locked,false);
  assert.equal(JSON.stringify(snapshot),old);
  const next=start();
  assert.ok(next.enabled && next.busy() && f.state.locked);
  first.stop();
  assert.equal(f.state.locked,true);
  assert.equal((await next.command('config-submit',b,operator)).status,409);
  assert.equal((await next.command('config-status',id(request),observer)).data.progress,'review');
  f.state.stage='published'; f.state.value=b; f.state.rev=ref(1);
  assert.equal((await next.command('config-status',id(request),observer)).data.progress,'verified');
  assert.equal(f.state.locked,false);
  assert.equal(snapshot.active,null);
  assert.equal(f.state.submitted.length,1);
});

test('late status callback from retired flow cannot overwrite a reconciled journal',async()=>{
  const f=await setup();
  let snapshot={version:1,active:null,records:[]};
  const journal={load:()=>snapshot,save(s){snapshot=s;return true;}};
  const start=()=>f.make({fixtureOnly:false,journal});
  const first=start();
  const request=await first.command('config-submit',b,operator);
  const status=f.provider.status;
  let finish;
  f.provider.status=change_id=>new Promise(resolve=>{finish=()=>resolve({change_id,
    status:'review',pr_url:request.data.change.pr_url});});
  const late=first.command('config-status',id(request),observer);
  first.stop();
  f.provider.status=status;
  const next=start();
  f.state.stage='published'; f.state.value=b; f.state.rev=ref(1);
  assert.equal((await next.command('config-status',id(request),observer)).data.progress,'verified');
  const verified=JSON.stringify(snapshot);
  finish();
  assert.equal((await late).status,503);
  assert.equal(JSON.stringify(snapshot),verified);
  assert.equal(f.state.locked,false);
  assert.equal((await first.command('config-submit',b,operator)).status,503);
});

test('stopping during validation cannot publish a draft from a retired flow',async()=>{
  const f=await setup();
  const validate=f.provider.validate;
  let finish;
  f.provider.validate=()=>new Promise(resolve=>{finish=()=>resolve(validate());});
  const pending=f.submit();
  f.flow.stop();
  finish();
  assert.equal((await pending).status,503);
  assert.equal(f.state.locked,false);
  assert.deepEqual(f.state.submitted,[]);
});
