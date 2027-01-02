const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {EventEmitter} = require('node:events');
const {fixture,response} = require('./auth-fixture.cjs');

const flow = name => new URL('../../flows/demonstrator/' + name, 'file://' + __filename);
const source = fs.readFileSync(flow('train-runtime.js'),'utf8');
const execute = new Function('msg','env','node','nodeHTTPS',source);
const framework = 'trust.facis.cloud';
const list = {TrustServiceStatusList:{
  FrameworkInformation:{FrameworkName:{Name:framework}},
  TrustServiceProviderList:{TrustServiceProvider:[{UUID:'fixture-issuer',TSPName:'Example',ignored:'private-field'}]}
}};
const vc = {type:['VerifiableCredential','TrustListCredential'],issuer:{id:'did:example:issuer'},
  validFrom:'2026-01-01T00:00:00Z',credentialSubject:{ignored:'not projected'},proof:{ignored:'not evaluated'}};

async function run(type, options = {}) {
  const {role = 'ztd-observer', scope = 'oidc-review', configured = framework,
    status = 200, body = list, networkError = false, timeout = false} = options;
  const calls = [];
  let destroyed = false;
  let sent;
  const finished = new Promise((resolve,reject) => {
    const nodeHTTPS = {request(opts,respond) {
      calls.push(opts);
      const request = new EventEmitter();
      request.destroy = () => { destroyed = true; };
      request.end = () => queueMicrotask(() => {
        if (timeout) return;
        if (networkError) return request.emit('error',new Error('controlled failure'));
        const res = new EventEmitter();
        res.statusCode = status;
        res.destroy = () => { destroyed = true; };
        respond(res);
        if (!destroyed) {
          res.emit('data',Buffer.from(typeof body === 'string' ? body : JSON.stringify(body)));
          res.emit('end');
        }
      });
      return request;
    }};
    const node = {send(result) { sent = result.payload; }, done() { queueMicrotask(() => resolve(sent)); }};
    try {
      const invoke = timeout ? new Function('msg','env','node','nodeHTTPS','setTimeout',
        source) : execute;
      const msg = {type,data:{host:'unapproved.invalid',framework:'unapproved.invalid'},req:{facis:{role,scope}}};
      const result = invoke(msg,{get:key => {assert.equal(key,'TRAIN_FRAMEWORK');return configured;}},node,nodeHTTPS,
        (handler,delay) => {assert.equal(delay,10000);return setTimeout(handler,5);});
      if (result) resolve(result.payload);
    } catch (error) { reject(error); }
  });
  return {payload:await finished,calls,destroyed};
}
test('both roles read TRAIN only over verified unauthenticated HTTPS using fixed routes', async () => {
  for (const role of ['ztd-observer','ztd-operator']) {
    const read = await run('train-read',{role});
    assert.deepEqual(read.calls,[{hostname:'tspa.facis.cloud',port:443,
      path:'/tspa-service/tspa/v1/trust.facis.cloud/trust-list',method:'GET',rejectUnauthorized:true,
      headers:{accept:'application/json, application/vc+ld+json, application/ld+json'}}]);
    assert.deepEqual(JSON.parse(JSON.stringify(read.payload.data.train.saved.issuers)),
      [{uuid:'fixture-issuer',name:'Example'}]);
    assert.ok(Number.isFinite(Date.parse(read.payload.data.train.saved.observedAt)));
    const credential = await run('train-credential',{role,body:vc});
    assert.equal(credential.calls[0].path,'/tspa-service/tspa/v1/trust.facis.cloud/vc/trust-list');
    const data = credential.payload.data.train.result;
    assert.equal(data.issuer,'did:example:issuer');
    assert.equal(data.signatureValidation,'Not performed');
    assert.equal(data.trustResolution,'Not performed');
    assert.ok(!('proof' in data) && !('credentialSubject' in data));
  }
});
test('readiness, missing framework and rejected commands never call TRAIN', async () => {
  const readiness = await run('train-status');
  assert.equal(readiness.payload.data.train.canApply,false);
  assert.equal(readiness.payload.data.train.available,null);
  for (const args of [
    ['train-read',{configured:''}],['train-read',{configured:'other.invalid'}],
    ['train-read',{scope:'other'}],['train-read',{role:'admin'}],
    ['train-create',{}],['train-update',{role:'ztd-operator'}],['security-feed-status',{}],
  ]) {
    const result = await run(...args);
    assert.equal(result.payload.ok,false);
    assert.deepEqual(result.calls,[]);
  }
});
test('redirect, HTTP rejection, invalid or oversized response, network error and timeout are unavailable', async () => {
  for (const options of [{status:302},{status:404},{body:''},{body:'{}'},
    {body:'x'.repeat(1024*1024+1)},{networkError:true},{timeout:true}]) {
    const result = await run('train-read',options);
    assert.deepEqual(result.payload,{ok:false,error:{code:'TRAIN_READ_UNAVAILABLE'}});
    assert.equal(result.calls.length,1);
    if (options.timeout || options.status) assert.equal(result.destroyed,true);
  }
  assert.equal((await run('train-credential',{body:list})).payload.ok,false);
});
test('identity boundary rejects TRAIN direct writes and bad CSRF', async () => {
  for (const role of ['ztd-observer','ztd-operator']) {
    const {a,session,req} = fixture();
    session('session-a',{realm_access:{roles:[role]}});
    let emitted = [];
    async function command(type, csrf=true) {
      const r = req(type); if (!csrf) delete r.headers['x-facis-csrf'];
      const res = response();
      await a.command(r,res,msg=>emitted.push(msg));
      return res;
    }
    assert.equal((await command('train-create')).statusCode,403);
    assert.equal((await command('train-update')).statusCode,403);
    assert.equal((await command('train-update',false)).statusCode,403);
    assert.deepEqual(emitted,[]);
    await command('train-read');
    assert.equal(emitted.length,1);
    assert.equal(emitted[0].req.facis.role,role);
  }
});
test('standalone and combined TRAIN exports match the runnable source and have no legacy module dependency', () => {
  for (const name of ['train_flow.json','current-facis-flows.json']) {
    const nodes = JSON.parse(fs.readFileSync(flow(name),'utf8'));
    const fn = nodes.find(n => n.id === 'train-runtime');
    assert.equal(fn.func,source);
    assert.deepEqual(fn.libs,[{var:'nodeHTTPS',module:'https'}]);
    assert.doesNotMatch(JSON.stringify(nodes),/TRAIN_BACKEND_URL|TRAIN_BRIDGE_|train-feed|createHmac/);
  }
});
