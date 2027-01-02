const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {spawnSync} = require('node:child_process');
const origin = 'https://demo.example.test';
const sessionPath = '/dev/ztd/api/session';
const assetPath = '/dev/facis-demo/';
const flowFile = path.resolve(__dirname,'../../flows/demonstrator/current-facis-flows.json');
const initialize = JSON.parse(fs.readFileSync(flowFile,'utf8')).find(n=>n.id==='facis-native-identity-engine').initialize;
const expected=/const FLOW_BUILD_ID = '([0-9a-f]{64})';/.exec(initialize)[1];
const loginRequired = (id=expected) => Response.json({ok:false,error:{code:'LOGGED_OUT'},state:'logged out'},
  {status:401,headers:id ? {'X-FACIS-Flow-Build':id} : {}});
async function exercise(respond,timeoutMs = 7000) {
  const {checkStartup}=await import('../../scripts/application/check-startup.mjs');
  let time=0;
  const calls=[];
  const result=await checkStartup({origin},{
    timeoutMs,now:()=>time,wait:ms=>{time+=ms;},
    async request(url,options) {
      calls.push({url,options});
      return respond(new URL(url).pathname,time);
    }
  });
  return {calls,result};
}

test('startup tolerates a slow runtime and stale asset, then verifies all nine files and the session route',async()=>{
  const {calls,result}=await exercise((route,time)=>{
    if (time===0) return new Response('starting',{status:503});
    if (route===sessionPath) return loginRequired();
    if (time===2000 && route===assetPath+'index.css') return new Response('stale asset');
    return new Response(fs.readFileSync(path.join(__dirname,'../../ui/demonstrator/src',route.slice(assetPath.length))));
  });
  assert.equal(result.ready,true);
  assert.equal(result.assets,9);
  assert.equal(result.elapsedMs,4000);
  assert.deepEqual(result.observations.map(a=>a.check),['session','index.css','ready']);
  assert.equal(calls.filter(c=>c.url===origin+sessionPath).length,3);
  for (const {url,options} of calls) {
    assert.ok(url===origin+sessionPath || url.startsWith(origin+assetPath));
    assert.equal(options.method,'GET');
    assert.equal(options.credentials,'omit');
    assert.equal(options.redirect,'error');
    assert.equal(options.cache,'no-store');
    assert.ok(options.signal instanceof AbortSignal);
  }
});

test('a default web page, unrelated 401 or network failure never counts as readiness or exposes bodies',async()=>{
  const {calls,result}=await exercise((_,time)=>{
    if (time===0) return new Response('private response body',{status:200});
    if (time===2000) return Response.json({state:'logged out',error:{code:'other'}},{status:401});
    throw Error('private connection error');
  },4500);
  assert.equal(result.ready,false);
  assert.equal(result.code,'STARTUP_TIMEOUT');
  assert.equal(result.elapsedMs,4500);
  assert.equal(calls.length,3);
  assert.ok(calls.every(c=>c.url===origin+sessionPath));
  assert.doesNotMatch(JSON.stringify(result),/private/);
});

test('a valid session route with an incomplete deployment times out with a specific asset name',async()=>{
  const {result}=await exercise(route=>route===sessionPath ? loginRequired() : new Response('missing',{status:404}),2500);
  assert.equal(result.ready,false);
  assert.deepEqual(result.observations.map(a=>a.reason),['STARTUP_ASSET_MISMATCH','STARTUP_ASSET_MISMATCH']);
  assert.equal(result.observations.at(-1).check,'index.html');
});

test('startup refuses invalid origins or unbounded timeouts before performing any request',async()=>{
  const {checkStartup}=await import('../../scripts/application/check-startup.mjs');
  let calls=0;
  const request = ()=>{calls++;};
  for (const value of [undefined,'http://example.test','https://example.test/path','https://user@example.test']) {
    await assert.rejects(checkStartup({origin:value},{request}),/STARTUP_ORIGIN_REQUIRED|INSTALL_IDENTITY_CONFIG_INVALID/);
  }
  for (const timeoutMs of [0,NaN,Infinity,-1,1000000]) {
    await assert.rejects(checkStartup({origin},{request,timeoutMs}),/STARTUP_TIMEOUT_INVALID/);
  }
  assert.equal(calls,0);
  const cli=path.resolve(__dirname,'../../scripts/application/check-startup.mjs');
  const r=spawnSync(process.execPath,[cli,path.join(path.dirname(cli),'config.example.json'),'--timeout-ms=0'],{encoding:'utf8'});
  assert.equal(r.status,1);
  assert.equal(JSON.parse(r.stderr).code,'STARTUP_TIMEOUT_INVALID');
});

test('old session flow cannot pass on fresh static files',async()=>{
  for (const id of [null,'a'.repeat(64)]) {
    const {calls,result}=await exercise(route=>route===sessionPath ? loginRequired(id) : new Response('fresh'),2100);
    assert.equal(result.ready,false);
    assert.ok(result.observations.every(a=>a.reason==='STARTUP_FLOW_MISMATCH'));
    assert.ok(calls.every(c=>c.url===origin+sessionPath));
  }
});
test('loaded flow reports the graph digest, which covers non-identity nodes too',async()=>{
  const {fixture,response,sources}=require('./auth-fixture.cjs');
  const {expectedBuild,stampBuild}=await import('../../scripts/application/flow-build.mjs');
  assert.equal(expected,expectedBuild());
  for(const src of [sources.standalone,sources.embedded]) {
    const f=fixture(src), r=response();
    await f.a.status(f.req(),r);
    assert.equal(r.statusCode,401);
    assert.equal(r.headers['X-FACIS-Flow-Build'],expected);
  }
  const graph=JSON.parse(fs.readFileSync(flowFile,'utf8'));
  graph.find(n=>n.type==='http in').url += '-updated';
  assert.notEqual(stampBuild(graph),expected);
  assert.equal(stampBuild(graph),stampBuild(graph));
});
