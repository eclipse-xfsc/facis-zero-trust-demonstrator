const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const {setTimeout: delay} = require('node:timers/promises');
const {fixture,response,root} = require('./auth-fixture.cjs');
const path = require('node:path');
const dir = path.join(root,'flows/demonstrator');
const source = name => fs.readFileSync(path.join(dir,name),'utf8');

const init = source('security-feed-on-start.js');
const message = new Function('msg','context',source('security-feed-on-message.js'));
const stop = new Function('context',source('security-feed-on-stop.js'));
const invoke = new Function('env','context','feedHTTPS','feedUrl','feedFS','node',
  init + '\nreturn {snapshot,event,readConfig,createSecurityFeed};');
const refRoot = path.join(root,'docs/contracts/fixtures');
const official = (name,file) => JSON.parse(fs.readFileSync(path.join(refRoot,name,file+'.json'),'utf8'));
const schema = invoke({get:()=>undefined},{},require('node:https'),require('node:url'));
const demo = official('if01-snapshot.v2','valid-policy-panel');
const run = demo.run_id;
const guardRun = 'guard-20261212T100000.123456789Z';
const policyRun = 'policy-20261212T100005.123456789Z';
const time = Date.parse(demo.panels['policy-b'].ts);
const at = new Date(time).toISOString();
const payload = (source,seq,version = 2,overrides = {}) => ({
  ...(version === 2 ? {version:2} : {}),run_id:run,source,seq,ts:at,kind:'step',
  payload:{state:'ready'},...overrides
});
const sse = e => 'id: '+e.seq+'\r\ndata: '+JSON.stringify(e)+'\r\n\r\n';

test('validates every supplied event fixture (both versions) and v2 snapshot fixture', () => {
  for (const dir of ['if01-event.v1','if01-event.v2','if01-snapshot.v2']) {
    const validate = dir.includes('event') ? schema.event : schema.snapshot;
    for (const file of fs.readdirSync(path.join(refRoot,dir))) {
      const row = official(dir,file.replace(/\.json$/,''));
      assert.equal(Boolean(validate(row,row.run_id)),file.startsWith('valid-'),file);
    }
  }
  for (const family of ['guard','gateway','connector','token-store','policy','participant','protected-resource']) {
    for (const zone of ['a','b']) assert.ok(schema.event(payload(family+'-'+zone,7),run));
  }
  for (const name of ['admission','verification','feed-bridge']) assert.ok(schema.event(payload(name,7),run));
  assert.equal(schema.event(payload('participant-b',7,1),run),null,'v1 source set differs');
  assert.equal(schema.event(payload('participant-b',7,2,{ts:'2026-02-31T12:00:00Z'}),run),null);
  const config = (url,stale)=>schema.readConfig(url,stale,guardRun,policyRun);
  assert.equal(config('http://example.test','3000'),null);
  assert.equal(config('https://user@example.test','3000'),null);
  for (const missing of [undefined,null,'']) assert.equal(config('https://example.test',missing).stale,300000);
  for (const invalid of ['-1','0','30s',' ']) assert.equal(config('https://example.test',invalid),null);
  assert.equal(config('',undefined),null);
});

async function until(condition) {
  for (let i=0;i<100;i++) {
    const result = condition();
    if (result) return result;
    await delay(10);
  }
  assert.fail('Timed out waiting for fixture state');
}

async function setup(t, respond, configOverride = {}) {
  let clock = time;
  const calls = [];
  const server = http.createServer((req,res)=>{
    const url = new URL(req.url,'http://fixture.invalid');
    calls.push({path:url.pathname,run:url.searchParams.get('run_id'),from:url.searchParams.get('from_seq')});
    respond(url,res,calls);
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const context = {};
  const cfg = {FACIS_IF01_BASE_URL:'https://feed.example.test/bridge',FACIS_IF01_STALE_MS:'5000',
    FACIS_IF01_GUARD_RUN_ID:guardRun,FACIS_IF01_POLICY_RUN_ID:run,...configOverride};
  const api = invoke({get:key=>cfg[key]},context,require('node:https'),require('node:url'),fs);
  // Keep the production HTTPS-only configuration. Redirect the test transport to
  // a loopback HTTP server to exercise streaming bytes without credentials.
  context._facisSecurityFeed.stop();
  context._facisSecurityFeed = api.createSecurityFeed(api.readConfig(cfg.FACIS_IF01_BASE_URL,cfg.FACIS_IF01_STALE_MS,
    cfg.FACIS_IF01_GUARD_RUN_ID,cfg.FACIS_IF01_POLICY_RUN_ID,undefined,cfg.FACIS_IF01_PARTICIPANT_RUN_ID),{
    now:()=>clock,request:(url,opts,cb)=>{
      const target = new URL(url);
      assert.equal(target.origin,'https://feed.example.test');
      assert.equal(opts.rejectUnauthorized,true);
      assert.equal(opts.method,'GET');
      assert.deepEqual(Object.keys(opts.headers),['accept']);
      return http.request('http://127.0.0.1:'+server.address().port+target.pathname+target.search,
        {method:opts.method,headers:opts.headers},cb);
    }
  });
  t.after(()=>{
    stop(context);
    server.closeAllConnections();
    return new Promise(resolve=>server.close(resolve));
  });
  function view(selectedRun=run,role='ztd-observer') {
    return message({type:'security-feed-status',data:{runId:selectedRun},
      req:{facis:{role,scope:'oidc-review'}}},context).payload;
  }
  return {calls,view,get:selectedRun=>view(selectedRun).data.feed,advance:ms=>{clock+=ms;},close:()=>stop(context)};
}
function reply(res,snap) {
  res.writeHead(200,{'Content-Type':'application/json'});
  res.end(JSON.stringify(snap));
}
function stream(res) {
  res.writeHead(200,{'Content-Type':'text/event-stream; charset=utf-8'});
  res.write(': heartbeat\r\n\r\n');
  return res;
}
test('snapshot then mixed SSE, both roles, all target families, dedup and run isolation', async t => {
  const other = guardRun;
  const f = await setup(t,(url,res)=>{
    const chosen = url.searchParams.get('run_id');
    if (url.pathname.endsWith('/snapshot')) return reply(res,chosen === run ? demo :
      {version:2,run_id:other,as_of_seq:1,panels:{}});
    stream(res);
    if (chosen !== run) {
      res.write(sse(payload('participant-a',2,2,{run_id:other,payload:{state:'ready'}})));
      return;
    }
    const a = payload('guard-a',7,1);
    const b = payload('participant-b',8);
    const c = payload('protected-resource-a',9,2,{correlation_id:'fx-local-1'});
    const d = {...official('if01-event.v2','valid-policy-presentation-required'),run_id:run,seq:10,ts:at};
    const wire = sse(a)+sse(b)+sse({...b,payload:{state:'lost'}})+sse(c)+sse(d);
    res.write(wire.slice(0,51));
    setImmediate(()=>res.write(wire.slice(51)));
  });
  assert.equal(f.get().reasonCode,'FEED_CONNECTING');
  await until(()=>f.get().panels['policy-b']?.seq===10);
  assert.deepEqual(f.calls.slice(0,2),[
    {path:'/bridge/v2/snapshot',run,from:null},{path:'/bridge/v2/events',run,from:'7'}
  ]);
  const observer = f.view().data.feed;
  assert.deepEqual(observer,f.view(run,'ztd-operator').data.feed);
  assert.equal(observer.panels['guard-a'].state,'ready');
  assert.equal(observer.panels['participant-b'].state,'ready');
  assert.equal(observer.panels['protected-resource-a'].correlation_id,'fx-local-1');
  assert.equal(observer.panels['policy-b'].reason_code,'POL-PRESENTATION-REQUIRED');
  assert.equal(observer.panels['policy-b'].ts,at);
  const projected = JSON.stringify(observer);
  assert.doesNotMatch(projected,/token_subject|caller_spiffe_id|bundle_revision|rule_id/);
  assert.equal(f.view(run,'other').ok,false);
  await until(()=>f.get(other).panels['participant-a']);
  assert.deepEqual(Object.keys(f.get(other).panels),['participant-a']);
  assert.equal(f.get().panels['participant-a'],undefined);
});
test('stale is per panel; disconnect and gap require a fresh snapshot before revealing state', async t => {
  let snap = 0;
  let live;
  const f = await setup(t,(url,res)=>{
    if (url.pathname.endsWith('/snapshot')) {
      snap++;
      const panels = {...demo.panels,'participant-b':{state:'ready',ts:new Date(time-1000).toISOString()}};
      return reply(res,{...demo,panels,as_of_seq:snap===4?9:snap===2?7:6});
    }
    live=stream(res);
  });
  await until(()=>f.get().connected);
  f.advance(4001);
  assert.equal(f.get().panels['participant-b'].state,'UNKNOWN');
  assert.equal(f.get().panels['participant-b'].unavailable_reason,'VIS-STALE');
  assert.equal(f.get().panels['policy-b'].state,'denied');
  live.destroy();
  await until(()=>f.get().reasonCode==='VIS-DISCONNECTED');
  assert.ok(Object.values(f.get().panels).every(p=>p.state==='UNKNOWN'));
  f.advance(2100);
  await until(()=>f.get().connected && snap===2);
  assert.equal(f.calls.at(-1).from,'8');
  const gap = {...official('if01-event.v2','valid-gap'),seq:9,run_id:run,ts:at};
  live.write(sse(gap));
  await until(()=>f.get().reasonCode==='VIS-STALE');
  assert.ok(Object.values(f.get().panels).every(p=>p.state==='UNKNOWN'));
  f.advance(2100);
  await until(()=>f.get().reasonCode==='VIS-STALE' && snap===3);
  assert.equal(f.get().connected,false);
  f.advance(2100);
  await until(()=> {
    const current = f.get();
    if (snap === 3 && !current.connected) f.advance(100);
    return current.connected && snap === 4;
  });
  assert.equal(f.calls.at(-1).from,'10');
  live.write(sse(payload('participant-b',10,2,{ts:new Date(time+10000).toISOString()})));
  await until(()=>f.get().panels['participant-b']?.seq===10);
  assert.equal(f.get().panels['participant-b'].state,'ready');
});

test('default 300-second threshold uses each panel timestamp, never heartbeat or another panel event', async t => {
  let live;
  const f=await setup(t,(url,res)=>{
    if(url.pathname.endsWith('/snapshot'))return reply(res,demo);
    live=stream(res);
  },{FACIS_IF01_STALE_MS:undefined});
  await until(()=>f.get().connected);
  for(let i=0;i<29;i++){f.advance(10000);f.get();}
  live.write(sse(payload('participant-a',7,2,{ts:new Date(time+290000).toISOString()})));
  live.write(': heartbeat\r\n\r\n');
  await until(()=>f.get().panels['participant-a']?.seq===7);
  f.advance(9999);assert.equal(f.get().panels['policy-b'].state,'denied');
  f.advance(1);
  assert.equal(f.get().panels['policy-b'].state,'UNKNOWN');
  assert.equal(f.get().panels['policy-b'].unavailable_reason,'VIS-STALE');
  assert.equal(f.get().panels['participant-a'].state,'ready');
});
test('sequence jumps or malformed/cross-run messages do not advance trusted state', async t => {
  let live;
  const f = await setup(t,(url,res)=>{
    if (url.pathname.endsWith('/snapshot')) return reply(res,demo);
    live=stream(res);
  });
  await until(()=>f.get().connected);
  live.write(sse(payload('participant-b',7,2,{run_id:'foreign-run'})));
  await until(()=>f.get().reasonCode==='FEED_INVALID_DATA');
  assert.equal(f.get().panels['participant-b'],undefined);
  f.advance(2200);
  await until(()=>f.get().connected);
  live.write(sse(payload('participant-b',8)));
  await until(()=>f.get().reasonCode==='VIS-STALE');
  assert.equal(f.get().panels['policy-b'].state,'UNKNOWN');
  assert.equal(f.get().panels['participant-b'],undefined);
});
test('404/410, unconfigured feed and missing run use distinct states', async t => {
  const f = await setup(t,(url,res)=>{
    if (url.searchParams.get('run_id') === guardRun) return res.writeHead(404).end();
    if (url.pathname.endsWith('/snapshot')) return reply(res,demo);
    res.writeHead(410).end();
  });
  assert.equal(f.get('').reasonCode,'FEED_RUN_REQUIRED');
  assert.deepEqual(f.calls,[]);
  await until(()=>f.get(guardRun).reasonCode==='FEED_UNKNOWN_RUN');
  await until(()=>f.get().reasonCode==='FEED_EVICTED_RUN');
  assert.equal(f.get().panels['policy-b'].state,'UNKNOWN');
  const before = f.calls.length;
  f.advance(2500);
  assert.equal(f.get().reasonCode,'FEED_EVICTED_RUN');
  assert.equal(f.calls.length,before);
  f.close();
  assert.equal(f.get().reasonCode,'FEED_UNCONFIGURED');
});
test('identity command checks session, both roles, origin/CSRF and run ID before dispatch', async () => {
  for (const role of ['ztd-observer','ztd-operator']) {
    const {a,session,req}=fixture();
    session('session-a',{realm_access:{roles:[role]}});
    let sent;
    const call = async request => {
      const res = response();
      await a.command(request,res,msg=>{sent=msg;});
      return res.statusCode;
    };
    assert.equal(await call(req('security-feed-status',{runId:run},'no-session')),401);
    const bad = req('security-feed-status',{runId:run});
    delete bad.headers['x-facis-csrf'];
    assert.equal(await call(bad),403);
    assert.equal(await call(req('security-feed-status',{runId:'other&from_seq=2'})),400);
    assert.equal(sent,undefined);
    assert.equal(await call(req('security-feed-status',{runId:run})),200);
    assert.equal(sent.data.runId,run);
    assert.equal(sent.req.facis.role,role);
  }
});
test('installer uses the same feed functions and HTTP wiring as the standalone export', async t => {
  const combined = JSON.parse(source('current-facis-flows.json'));
  const standalone = JSON.parse(source('identity_flow.json'));
  const check = nodes => {
    const identity = nodes.find(n=>n.id==='facis-native-identity-engine');
    assert.equal(identity.outputs,5);
    assert.equal(identity.func,source('identity-on-message.js'));
    assert.deepEqual(identity.wires[4],['facis-native-security-feed']);
    const feed = nodes.find(n=>n.id==='facis-native-security-feed');
    assert.ok(feed.libs.some(lib=>lib.var==='feedFS' && lib.module==='fs'));
    assert.equal(feed.initialize,init);
    assert.equal(feed.func,source('security-feed-on-message.js'));
    assert.equal(feed.finalize,source('security-feed-on-stop.js'));
    assert.deepEqual(feed.wires,[['facis-native-journey-reply']]);
  };
  check(combined);
  check(standalone);
  const os = require('node:os');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(),'if01-install-'));
  t.after(()=>fs.rmSync(tmp,{recursive:true,force:true}));
  const {install,rollback} = await import('../../scripts/application/install.mjs');
  const settings = {userDir:tmp,origin:'https://demo.example.test',issuer:'https://id.example.test/realms/facis-ztd'};
  const applied = install(settings,{apply:true,runtimeStopped:true,initialize:true});
  check(JSON.parse(fs.readFileSync(path.join(tmp,'flows.json'),'utf8')));
  assert.deepEqual(install(settings,{apply:true,runtimeStopped:true}).changed,[]);
  assert.deepEqual(rollback(tmp,applied.backup,{runtimeStopped:true}),{rolledBack:true});
});
test('HTTP Function routes an authenticated read to the feed and returns its projected JSON', async () => {
  const {EventEmitter}=require('node:events');
  const nodes=JSON.parse(source('identity_flow.json'));
  const returnHttp=new Function('msg',nodes.find(n=>n.id==='facis-native-journey-reply').func);
  const route=new Function('msg','node','context',source('identity-on-message.js'));
  const {a,session,req}=fixture();
  session('session-a',{realm_access:{roles:['ztd-observer']}});
  const request = req('security-feed-status',{runId:run});
  Object.assign(request,{url:'/ztd/api/journey',method:'POST'});
  request.headers['content-type']='application/json';
  const nativeResponse=new EventEmitter();
  let resolve;
  const projected=new Promise(done=>{resolve=done;});
  let error;
  route({req:request,res:{_res:nativeResponse}},{
    send(outputs) {
      try {
        assert.equal(outputs.length,5);
        assert.ok(outputs.slice(0,4).every(x=>x===null));
        const context={_facisSecurityFeed:{status:id=>{
          assert.equal(id,run);
          return {available:false,reasonCode:'FEED_UNCONFIGURED'};
        }}};
        const response=returnHttp(message(outputs[4],context));
        assert.equal(response.statusCode,200);
        assert.equal(response.headers['Cache-Control'],'no-store');
        resolve(response.payload.data.feed);
      } catch (e) { error=e;resolve(null); }
      finally {nativeResponse.emit('finish');}
    },done(){}
  },{_facisAuth:a});
  const result=await projected;
  if (error) throw error;
  assert.deepEqual(result,{available:false,reasonCode:'FEED_UNCONFIGURED'});
});

test('configured runs use an exact pair from the producer logs and never list or guess an ID',t => {
  const values = {FACIS_IF01_BASE_URL:'https://feed.invalid',FACIS_IF01_GUARD_RUN_ID:guardRun,
    FACIS_IF01_POLICY_RUN_ID:policyRun};
  const calls = [];
  function start() {
    const ctx = {};
    invoke({get:key=>values[key]},ctx,{request:url=>{
      calls.push(url);
      return {on(){},end(){},destroy(){}};
    }},require('node:url'));
    t.after(()=>stop(ctx));
    return ctx._facisSecurityFeed;
  }
  const f=start();
  const listed={available:false,reasonCode:'FEED_RUN_REQUIRED',choices:[guardRun,policyRun]};
  assert.deepEqual(f.status(),listed);
  assert.deepEqual(f.status('unrelated-journey'),listed);
  assert.deepEqual(calls,[]);
  for (const id of listed.choices) assert.equal(f.status(id).run_id,id);
  assert.deepEqual(calls,listed.choices.map(id=>'https://feed.invalid/v2/snapshot?run_id='+id));
  f.stop();
  values.FACIS_IF01_GUARD_RUN_ID='guard-20261212T113402.000000001Z';
  const after=start();
  assert.deepEqual(after.status(guardRun).choices,[values.FACIS_IF01_GUARD_RUN_ID,policyRun]);
  assert.equal(calls.length,2);
  assert.equal(after.status(policyRun).run_id,policyRun);
  assert.equal(after.status(values.FACIS_IF01_GUARD_RUN_ID).run_id,values.FACIS_IF01_GUARD_RUN_ID);
  assert.equal(calls.length,4);
});
test('a partial, malformed or swapped producer pair leaves the configured feed unavailable',()=>{
  for (const args of [[guardRun,''],[undefined,policyRun],[policyRun,guardRun],
    ['guard-x&run_id=y',policyRun],[guardRun,'policy-'+'1'.repeat(60)]])
    assert.equal(schema.readConfig('https://feed.invalid','',...args),null);
});

test('live mode without both producer IDs never opens a feed request',t=>{
  const ctx={}, config={FACIS_IF01_BASE_URL:'https://feed.invalid',FACIS_SCENARIO_MODE:'live'};
  let sent=0;
  invoke({get:key=>config[key]},ctx,{request:()=>{sent++;}},require('node:url'));
  t.after(()=>stop(ctx));
  assert.equal(ctx._facisSecurityFeed.status(guardRun).reasonCode,'FEED_UNCONFIGURED');
  assert.equal(sent,0);
});

function configuredFeed(t,overrides,readFileSync) {
  const {PassThrough} = require('node:stream');
  const values = {FACIS_IF01_BASE_URL:'https://feed.invalid',FACIS_IF01_GUARD_RUN_ID:guardRun,
    FACIS_IF01_POLICY_RUN_ID:policyRun,...overrides};
  const calls = [], warnings = [], ctx = {};
  const request = (url,options,reply)=>{
    calls.push({url,options});
    const res = new PassThrough();
    const snapshot = url.includes('/snapshot?');
    res.statusCode = 200;
    res.headers = {'content-type':snapshot?'application/json':'text/event-stream'};
    return {
      on(){},destroy(){res.destroy();},
      end() {
        queueMicrotask(()=>{
          reply(res);
          if (snapshot) res.end(JSON.stringify({...demo,run_id:new URL(url).searchParams.get('run_id')}));
        });
      }
    };
  };
  invoke({get:key=>values[key]},ctx,{request},require('node:url'),{readFileSync},{warn:line=>warnings.push(line)});
  t.after(()=>stop(ctx));
  return {calls,warnings,status:run=>ctx._facisSecurityFeed.status(run)};
}

test('only IF-01 requests use the mounted CA, for snapshot and events',async t=>{
  const pem = require('node:tls').rootCertificates[0];
  const reads = [];
  const custom = configuredFeed(t,{FACIS_IF01_CA_FILE:'/mounted/ca.pem'},(...args)=>{reads.push(args);return pem;});
  const standard = configuredFeed(t,{});
  await until(()=>custom.status(guardRun).connected && standard.status(policyRun).connected);
  assert.deepEqual(reads,[['/mounted/ca.pem','utf8']]);
  assert.deepEqual(custom.warnings,[]);
  assert.deepEqual(custom.calls.map(c=>new URL(c.url).pathname),['/v2/snapshot','/v2/events']);
  for (const {options} of custom.calls) {
    assert.equal(options.ca,pem);
    assert.equal(options.rejectUnauthorized,true);
  }
  assert.equal(standard.calls.length,2);
  for (const {options} of standard.calls) {
    assert.equal(Object.hasOwn(options,'ca'),false);
    assert.equal(options.rejectUnauthorized,true);
  }
  assert.doesNotMatch(JSON.stringify(custom.status(guardRun)),/CERTIFICATE|mounted/);
});

test('a configured but unreadable or malformed CA disables the feed without logging file contents',t=>{
  for (const read of [()=>{throw Error('private-error');},()=>'',()=>'private-text']) {
    const f = configuredFeed(t,{FACIS_IF01_CA_FILE:'/private-path'},read);
    assert.equal(f.status(guardRun).reasonCode,'FEED_UNCONFIGURED');
    assert.deepEqual(f.calls,[]);
    assert.equal(f.warnings.length,1);
    assert.match(f.warnings[0],/FACIS_IF01_CA_FILE/);
    assert.doesNotMatch(f.warnings[0],/private/);
  }
});

test('all modes reject missing or malformed producer IDs and log one redacted diagnostic',t=>{
  for (const mode of [undefined,'fixture','disabled','live']) {
    for (const [guard,policy] of [[undefined,undefined],['guard-private',''],[policyRun,guardRun],
      ['guard-private&query',policyRun]]) {
      const f = configuredFeed(t,{FACIS_SCENARIO_MODE:mode,
        FACIS_IF01_GUARD_RUN_ID:guard,FACIS_IF01_POLICY_RUN_ID:policy});
      for (let i=0;i<20;i++) assert.equal(f.status('guard-'+i).reasonCode,'FEED_UNCONFIGURED');
      assert.deepEqual(f.calls,[]);
      assert.equal(f.warnings.length,1);
      assert.match(f.warnings[0],/FACIS_IF01_GUARD_RUN_ID.*FACIS_IF01_POLICY_RUN_ID/);
      assert.doesNotMatch(f.warnings[0],/private|20261212/);
    }
  }
  const off = configuredFeed(t,{FACIS_IF01_BASE_URL:'',FACIS_IF01_GUARD_RUN_ID:'',FACIS_IF01_POLICY_RUN_ID:''});
  assert.equal(off.status(guardRun).reasonCode,'FEED_UNCONFIGURED');
  assert.deepEqual(off.warnings,[]);
});

test('unlisted IDs cannot occupy feed slots in fixture mode',async t=>{
  const f = configuredFeed(t,{FACIS_SCENARIO_MODE:'fixture'});
  for (let i=0;i<32;i++) assert.equal(f.status('policy-'+i).reasonCode,'FEED_RUN_REQUIRED');
  assert.deepEqual(f.calls,[]);
  await until(()=>f.status(guardRun).connected && f.status(policyRun).connected);
  assert.equal(f.calls.length,4);
});

test('a configured Participant run replays its retained events into a bounded history', async t => {
  const prun = 'participant-b-0123456789abcdef01234567';
  const step = (seq,state,detail,correlation = prun) => ({version:2,run_id:prun,seq,ts:at,source:'participant-b',
    kind:'step',correlation_id:correlation,payload:{state,reason_code:'APP-'+state.toUpperCase().replace(/_/g,'-'),detail}});
  let live;
  const f = await setup(t,(url,res)=>{
    const chosen = url.searchParams.get('run_id');
    if (url.pathname.endsWith('/snapshot')) return reply(res,chosen === prun ?
      {version:2,run_id:prun,as_of_seq:1,panels:{'participant-b':{state:'registered',ts:at}}} : demo);
    live = stream(res);
    if (chosen === prun) res.write(sse(step(0,'registering','registration'))+sse(step(1,'registered','registration')));
  },{FACIS_IF01_PARTICIPANT_RUN_ID:prun});
  assert.deepEqual(f.get(null).choices,[guardRun,run,prun]);
  await until(()=>f.get(prun).history?.length===2);
  assert.deepEqual(f.calls.slice(0,2),[{path:'/bridge/v2/snapshot',run:prun,from:null},{path:'/bridge/v2/events',run:prun,from:'0'}]);
  // Replayed events fill the history only; the snapshot panel stays as it was.
  assert.equal(f.get(prun).panels['participant-b'].state,'registered');
  assert.equal(f.get(prun).panels['participant-b'].seq,undefined);
  live.write(sse(step(2,'ready','status'))+sse(step(3,'success','request','req-1'))+sse(step(4,'unavailable','free text')));
  await until(()=>f.get(prun).history.length===5);
  const view = f.get(prun);
  assert.deepEqual(view.history.map(e=>[e.seq,e.detail,e.state,e.correlation_id]),[
    [0,'registration','registering',prun],[1,'registration','registered',prun],[2,'status','ready',prun],
    [3,'request','success','req-1'],[4,undefined,'unavailable',prun]]);
  assert.equal(view.history[3].reason_code,'APP-SUCCESS');
  assert.equal(view.history[3].source,'participant-b');
  assert.equal(view.panels['participant-b'].seq,4);
  for (let seq=5;seq<70;seq++) live.write(sse(step(seq,'ready','status')));
  await until(()=>f.get(prun).history.at(-1)?.seq===69);
  assert.equal(f.get(prun).history.length,50);
  assert.equal(f.get(prun).history[0].seq,20);
  // The Guard and Policy runs keep their snapshot cursor and carry no history.
  await until(()=>f.get(run).connected);
  assert.equal(f.calls.find(c=>c.run===run && c.path.endsWith('/events')).from,'7');
  assert.equal(Object.hasOwn(f.get(run),'history'),false);
  for (const bad of ['participant-c-0123456789abcdef01234567','participant-b-xyz','guard-b-0123456789abcdef01234567'])
    assert.equal(schema.readConfig('https://feed.invalid','',guardRun,policyRun,undefined,bad),null);
  assert.deepEqual(schema.readConfig('https://feed.invalid','',guardRun,policyRun).runs,[guardRun,policyRun]);
});

test('a Participant replay continues after the bridge reports events it no longer holds', async t => {
  const prun = 'participant-a-89abcdef0123456789abcdef';
  const step = seq => ({version:2,run_id:prun,seq,ts:at,source:'participant-a',kind:'step',correlation_id:prun,
    payload:{state:'ready',reason_code:'APP-STEP-COMPLETED',detail:'status'}});
  const gap = {...official('if01-event.v2','valid-gap'),run_id:prun,seq:0,ts:at};
  let live;
  const f = await setup(t,(url,res)=>{
    const chosen = url.searchParams.get('run_id');
    if (url.pathname.endsWith('/snapshot')) return reply(res,chosen === prun ?
      {version:2,run_id:prun,as_of_seq:8,panels:{'participant-a':{state:'ready',ts:at}}} : demo);
    live = stream(res);
    // As the bridge answers from_seq=0 when events 0 to 4 were dropped: a gap at 0, then 5 on.
    if (chosen === prun) res.write(sse(gap)+[5,6,7,8].map(s=>sse(step(s))).join(''));
  },{FACIS_IF01_PARTICIPANT_RUN_ID:prun});
  await until(()=>f.get(prun).history?.length===5);
  assert.equal(f.get(prun).connected,true);
  assert.deepEqual(f.get(prun).history.map(e=>[e.seq,e.kind]),[[0,'gap'],[5,'step'],[6,'step'],[7,'step'],[8,'step']]);
  assert.equal(f.get(prun).history[0].reason_code,'VIS-STALE');
  live.write(sse(step(9)));
  await until(()=>f.get(prun).history.at(-1)?.seq===9);
  assert.equal(f.get(prun).panels['participant-a'].seq,9);
});
