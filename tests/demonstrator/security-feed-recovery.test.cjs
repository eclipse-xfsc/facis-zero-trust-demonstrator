const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const {EventEmitter} = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const {setTimeout: delay} = require('node:timers/promises');
const {fixture} = require('./auth-fixture.cjs');

const source = name => fs.readFileSync(path.join(__dirname,'../../flows/demonstrator',name),'utf8');
const create = new Function('env','context','feedHTTPS','feedUrl',
  source('security-feed-on-start.js') + '\nreturn createSecurityFeed;')(
  {get:()=>undefined},{},require('node:https'),require('node:url'));
const handle = new Function('msg','context',source('security-feed-on-message.js'));
const stop = new Function('context',source('security-feed-on-stop.js'));
const run = 'guard-loopback-test';
const ts = ms => new Date(Date.UTC(2026,0,1) + ms).toISOString();
function frame(seq,ms,source='guard-a',state='ready') {
  const data = {version:2,run_id:run,seq,source,kind:'step',ts:ts(ms),payload:{state}};
  return 'id: '+seq+'\ndata: '+JSON.stringify(data)+'\n\n';
}

// Keep the request/response lifecycle of the real bridge. Only the test
// transport is redirected to plain HTTP on a dynamically assigned local port.
async function localBridge(t,initialTime=0) {
  let now = Date.parse(ts(0));
  let stream;
  let received = 0;
  const starts = [];
  const snapshot = {version:2,run_id:run,as_of_seq:0,panels:{'guard-a':{ts:ts(initialTime),state:'ready'}}};
  const server = http.createServer((req,res)=>{
    const url = new URL(req.url,'http://127.0.0.1');
    assert.equal(url.searchParams.get('run_id'),run);
    if (url.pathname === '/v2/snapshot') {
      res.writeHead(200,{'content-type':'application/json'}).end(JSON.stringify(snapshot));
      return;
    }
    assert.equal(url.pathname,'/v2/events');
    starts.push(url.searchParams.get('from_seq'));
    stream = res;
    res.writeHead(200,{'content-type':'text/event-stream'});
    res.flushHeaders();
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const context = {_facisSecurityFeed:create({base:'https://feed.invalid',stale:5000,runs:[run,'policy-loopback']},{
    now:()=>now,
    request:(url,opts,reply)=>{
      const {pathname,search} = new URL(url);
      return http.request({host:'127.0.0.1',port:server.address().port,path:pathname+search,
        headers:opts.headers,method:opts.method},res=>{
        reply(res);
        if (pathname === '/v2/events') res.on('data',chunk=>{received+=Buffer.byteLength(chunk);});
      });
    }
  })};
  t.after(()=>{
    stop(context);
    server.closeAllConnections();
    return new Promise(resolve=>server.close(resolve));
  });
  const read = ()=>handle({type:'security-feed-status',data:{runId:run},
    req:{facis:{role:'ztd-observer',scope:'oidc-review'}}},context).payload.data.feed;
  async function wait(predicate) {
    for (let i=0;i<200;i++) {
      const status = read();
      if (predicate(status)) return status;
      await delay(10);
    }
    assert.fail('Unexpected final feed state: '+JSON.stringify(read()));
  }
  await wait(s=>s.connected);
  return {read,wait,starts,snapshot,context,received:()=>received,
    send:chunk=>stream.write(chunk),advance:ms=>{now+=ms;}};
}

test('snapshot and SSE allow two seconds of future skew at receipt and display',async t=>{
  const f = await localBridge(t,2000);
  assert.equal(f.read().panels['guard-a'].state,'ready');
  f.advance(100);
  f.send(frame(1,2100,'guard-a','attested')+frame(2,2101,'policy-b'));
  const {panels} = await f.wait(s=>s.last_seq===2);
  assert.equal(panels['guard-a'].state,'attested');
  assert.equal(panels['policy-b'].unavailable_reason,'VIS-STALE');
  f.advance(-1);
  assert.equal(f.read().panels['guard-a'].unavailable_reason,'VIS-STALE');
  f.advance(2);
  assert.equal(f.read().panels['guard-a'].state,'attested');
  assert.equal(f.read().panels['policy-b'].state,'UNKNOWN');
});

test('a clock regression or excessive future observation masks only that source until new evidence',async t=>{
  const f = await localBridge(t);
  f.advance(1000);
  f.send(frame(1,800)+frame(2,700,'guard-a','lost')+frame(3,600,'policy-b'));
  const {panels,snapshot_seq} = await f.wait(s=>s.last_seq===3);
  assert.equal(snapshot_seq,0);
  assert.equal(panels['guard-a'].state,'UNKNOWN');
  assert.equal(panels['guard-a'].unavailable_reason,'VIS-STALE');
  assert.equal(panels['policy-b'].state,'ready');
  f.send(frame(4,3001));
  await f.wait(s=>s.last_seq===4);
  f.advance(1000);
  assert.equal(f.read().panels['guard-a'].state,'UNKNOWN');
  f.send(frame(5,1800));
  assert.equal((await f.wait(s=>s.last_seq===5)).panels['guard-a'].state,'ready');
});

test('idle SSE with only comments and duplicates recovers at the refreshed snapshot cursor',async t=>{
  const f = await localBridge(t);
  f.advance(4900);
  const replay = ': heartbeat\n\n'+frame(0,4900);
  f.send(replay);
  await f.wait(()=>f.received()===Buffer.byteLength(replay));
  assert.equal(f.read().panels['guard-a'].ts,ts(0));
  f.advance(100);
  const stale = f.read();
  assert.equal(stale.reasonCode,'VIS-STALE');
  assert.equal(stale.panels['guard-a'].state,'UNKNOWN');
  f.snapshot.as_of_seq = 7;
  f.snapshot.panels = {'policy-b':{ts:ts(6500),state:'ready'}};
  f.advance(2000);
  const fresh = await f.wait(s=>s.connected);
  assert.deepEqual(f.starts,['1','8']);
  assert.equal(fresh.snapshot_seq,7);
  assert.equal(fresh.last_seq,7);
  assert.deepEqual(Object.keys(fresh.panels),['policy-b']);
  assert.equal(fresh.panels['policy-b'].state,'ready');
});

test('id-only, mismatched and oversized UTF-8 frames cannot advance the accepted cursor',async t=>{
  const f = await localBridge(t);
  for (const bad of ['id: 1\r\n\r\n',frame(1,0).replace('id: 1','id: 2'),': '+'€'.repeat(25000)]) {
    f.send(bad);
    const invalid = await f.wait(s=>s.reasonCode==='FEED_INVALID_DATA');
    assert.equal(invalid.last_seq,0);
    assert.equal(invalid.panels['guard-a'].state,'UNKNOWN');
    f.advance(2000);
    await f.wait(s=>s.connected);
  }
  assert.deepEqual(f.starts,['1','1','1','1']);
  f.send(frame(1,6000));
  assert.equal((await f.wait(s=>s.last_seq===1)).panels['guard-a'].state,'ready');
});

test('authenticated journey command projects a loopback decision without raw detail',async t=>{
  const f = await localBridge(t);
  const decision = {version:2,run_id:run,seq:1,source:'policy-b',kind:'decision',
    ts:ts(0),correlation_id:'loopback-request',payload:{state:'denied',
      reason_code:'POL-PRESENTATION-REQUIRED',detail:'unprojected',token_subject:'not_evaluated',
      caller_spiffe_id:'not_evaluated',rule_id:'rule',bundle_revision:'revision',resource:'GET /test'}};
  f.send('id: 1\ndata: '+JSON.stringify(decision)+'\n\n');
  await f.wait(s=>s.last_seq===1);
  const route = new Function('msg','node','context',source('identity-on-message.js'));
  const nodes = JSON.parse(source('identity_flow.json'));
  const toHttp = new Function('msg',nodes.find(n=>n.id==='facis-native-journey-reply').func);
  const {a,session,req} = fixture();
  session('session-a',{realm_access:{roles:['ztd-observer']}});
  const request = Object.assign(req('security-feed-status',{runId:run}),{url:'/ztd/api/journey',method:'POST'});
  request.headers['content-type'] = 'application/json';
  const native = new EventEmitter();
  const result = await new Promise((resolve,reject)=>route({req:request,res:{_res:native}},{
    send(outputs) {
      try { resolve(toHttp(handle(outputs[4],f.context))); }
      catch(error) { reject(error); }
      finally { native.emit('finish'); }
    },done(){}
  },{_facisAuth:a}));
  assert.equal(result.statusCode,200);
  assert.equal(result.headers['Cache-Control'],'no-store');
  const panel = result.payload.data.feed.panels['policy-b'];
  assert.equal(panel.state,'denied');
  assert.equal(panel.reason_code,'POL-PRESENTATION-REQUIRED');
  assert.equal(panel.correlation_id,'loopback-request');
  assert.doesNotMatch(JSON.stringify(result.payload),/unprojected|token_subject|caller_spiffe_id|rule_id|bundle_revision/);
});
