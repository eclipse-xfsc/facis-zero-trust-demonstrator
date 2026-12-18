'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {sources,fixture,response} = require('./auth-fixture.cjs');
const zone = target => ({kind:'trust-zone',target,payload:{zone:target}});
const change = zone('zone-b');

function setup(source, {withProvider=true, withHooks=true,productionOnly=false,mode='fixture'}={}) {
  const f = fixture(source);
  const scenarioHooks = new Function('nodeUrl','crypto','https','node','context','global','Buffer',
    source + '\nreturn scenarioHooks;')(require('node:url'),crypto,{}, {status(){}}, {}, {set(){}}, Buffer);
  const runtime = mode === 'live' ?
    {acquire:()=>()=>{},step:()=>assert.fail('The publication path never runs scenario steps')} : undefined;
  const hooks = withHooks ? scenarioHooks({now:f.a.now,mode,runtime}) : null;
  const calls = [];
  const pr_url = 'https://github.com/example/project/pull/42';
  const provider = {
    async validate() {
      calls.push('validate');
      return {json_schema:true,shacl:true,baseRevision:'a'.repeat(40),baseline:zone('zone-a')};
    },
    async submit({change_id}) {
      calls.push('submit');
      return {change_id,pr_url};
    },
    async status(change_id) {
      calls.push('status');
      return {change_id,pr_url,status:'published',receipt:{change_id,revision:'b'.repeat(40)}};
    },
    async readBack() {
      calls.push('readBack');
      return {effective:change};
    }
  };
  const auth = new f.a.constructor({
    governedProvider:productionOnly ? provider : undefined,
    governedFixtureProvider:withProvider && !productionOnly ? provider : undefined,
    governedJournal:{load(){return {version:1,active:null,records:[]};}, save(){return true;}},
    hooks,now:f.a.now
  });
  auth.request = f.a.request;
  auth.sessions = f.a.sessions;
  f.session('op',{preferred_username:'operator-fixture'});
  f.session('ob',{preferred_username:'observer-fixture',realm_access:{roles:['ztd-observer']}});
  f.session('missing',{preferred_username:undefined});
  const run = async (actor,type,data,csrf=true) => {
    const req = f.req(type,data,actor);
    if (!csrf) delete req.headers['x-facis-csrf'];
    const res = response();
    await auth.command(req,res,()=>assert.fail('Governed commands cannot dispatch to a direct writer'));
    return res;
  };
  const status = async actor => {
    const res = response();
    await auth.status(f.req('status',{},actor),res);
    return res.body;
  };
  function refreshAs(preferred_username) {
    f.advance(250000);
    auth.token = async () => f.tokens({preferred_username});
  }
  return {calls,run,status,refreshAs};
}

for (const [name,source] of Object.entries(sources)) {
  test(name+' IF-06 stays preview-only without a provider or shared publication lock',async()=>{
    for (const options of [{withProvider:false},{withHooks:false},{productionOnly:true},
      {mode:'live'},{mode:'unavailable',productionOnly:true}]) {
      const f = setup(source,options);
      assert.equal((await f.status('op')).governedConfigEnabled,false);
      assert.equal((await f.run('op','config-preview',change)).body.data.applied,false);
      assert.equal((await f.run('op','config-submit',change)).statusCode,503);
      assert.deepEqual(f.calls,[]);
    }
  });

  test(name+' IF-06 live binding cannot publish before the first live reset',async()=>{
    const f = setup(source,{mode:'live',productionOnly:true});
    assert.equal((await f.status('op')).governedConfigEnabled,true);
    assert.equal((await f.run('op','config-submit',change)).statusCode,409);
    assert.deepEqual(f.calls,[]);
  });

  test(name+' IF-06 requires a signed username, operator role and CSRF on submission',async()=>{
    const f = setup(source);
    assert.equal((await f.status('op')).governedConfigEnabled,true);
    for (const role of ['ob','missing']) {
      const denied = await f.run(role,'config-submit',change);
      assert.equal(denied.statusCode,403);
      assert.equal(denied.body.error.code,'CFG-NOT-AUTHORISED');
    }
    assert.equal((await f.run('op','config-submit',change,false)).statusCode,403);
    assert.equal((await f.run('op','config-submit',{...change,requested_by:'forged'})).statusCode,400);
    const upper = {kind:'measurement',target:'zone-b-gateway',payload:{digest:'sha256:'+'A'.repeat(64)}};
    for (const kind of ['config-preview','config-submit']) {
      assert.equal((await f.run('op',kind,upper)).statusCode,400);
    }
    assert.deepEqual(f.calls,[]);
  });

  test(name+' IF-06 uses the current signed username after refresh and refuses a missing one',async()=>{
    const absent = setup(source);
    absent.refreshAs(undefined);
    const denied = await absent.run('op','config-submit',change);
    assert.equal(denied.statusCode,403);
    assert.equal(denied.body.error.code,'CFG-NOT-AUTHORISED');
    assert.deepEqual(absent.calls,[]);
    const updated = setup(source);
    updated.refreshAs('updated-fixture-actor');
    const submitted = await updated.run('op','config-submit',change);
    assert.equal(submitted.statusCode,200);
    assert.equal(submitted.body.data.change.requested_by,'updated-fixture-actor');
    assert.deepEqual(updated.calls,['validate','submit']);
  });

  test(name+' IF-06 blocks scenario mutations until publication and allows observer reconciliation',async()=>{
    const f = setup(source);
    const submit = await f.run('op','config-submit',change);
    assert.equal(submit.statusCode,200);
    assert.equal(submit.body.data.change.requested_by,'operator-fixture');
    assert.equal(submit.body.data.progress,'review');
    const key = {change_id:submit.body.data.change.change_id};
    assert.equal((await f.status('ob')).scenarioState,'publication');
    assert.equal((await f.run('ob','config-revert',key)).statusCode,403);
    assert.equal((await f.run('op','reset',{})).statusCode,409);
    assert.equal((await f.run('ob','config-status',key,false)).statusCode,403);
    assert.deepEqual(f.calls,['validate','submit']);
    const observed = await f.run('ob','config-status',key);
    assert.equal(observed.statusCode,200);
    assert.equal(observed.body.data.progress,'verified');
    assert.equal(observed.body.data.readBack.matched,true);
    assert.equal((await f.status('op')).scenarioLocked,false);
    assert.deepEqual(f.calls,['validate','submit','status','readBack']);
  });
}
