'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {root, fixture, response, sources} = require('./auth-fixture.cjs');
const read = name => fs.readFileSync(path.join(root,'flows/demonstrator',name),'utf8').replace(/\r\n/g,'\n');
const commands = ['participant-state','participant-demo','participant-reset'];
const roles = ['ztd-observer','ztd-operator'];
const flow = JSON.parse(read('current-facis-flows.json'));
const tab = JSON.parse(read('journey_flow.json'));
const source = read('participant-runtime.js');

for (const name of ['current-facis-flows.json','identity_flow.json','journey_flow.json',
  'participant-runtime.js','identity-on-start.js','identity-on-message.js','journey-engine.js']) {
  test(name+' contains no retired Participant route or trust override',()=>{
    const s = read(name);
    assert.ok(!s.includes([160,44,12,245].join('.')));
    assert.doesNotMatch(s,/PARTICIPANT_(?:CA_FILE|TOKEN_SOURCE|PUBLIC_CA)/);
    for(const type of commands) assert.ok(!s.includes(type),type);
  });
}
test('upgrading preserves the former node ID without external modules or a transport',()=>{
  const retired = flow.find(n=>n.id==='participant-runtime');
  assert.deepEqual(retired,tab.find(n=>n.id===retired.id));
  assert.deepEqual(retired.libs,[]);
  assert.equal(retired.func,source);
  assert.doesNotMatch(source,/https?|request\(|fetch\(|require\(|CERTIFICATE/);
  const identity=flow.find(n=>n.id==='facis-native-identity-engine');
  assert.equal(identity.outputs,5);
  assert.equal(identity.wires.length,5);
});

for (const type of commands) {
  test('legacy link refuses '+type+' without reading network, credentials or state',()=>{
    const execute = new Function('msg',source);
    for(const role of roles) {
      const msg={type,req:{facis:{role}},data:{confirmShared:'yes'},headers:{unused:true},url:'unused'};
      const result=execute(msg);
      assert.deepEqual(result.payload,{ok:false,error:{code:'INVALID_COMMAND'}});
      assert.equal(result.headers,undefined);
      assert.equal(result.url,undefined);
    }
  });
  for (const role of roles) for (const [label,body] of Object.entries(sources)) {
    test(label+' denies stale '+type+' from '+role+' before dispatch',async()=>{
      const {a,session,req}=fixture(body);
      session('session-a',{realm_access:{roles:[role]}});
      const result=response();
      await a.command(req(type,{confirmShared:'yes'}),result,()=>assert.fail('unexpected dispatch'));
      assert.equal(result.statusCode,400);
      assert.equal(result.body.error.code,'INVALID_COMMAND');
    });
  }
}
const journey=new Function('msg','flow',read('journey-engine.js'));
const samples=new Function('msg',read('journey-sample-fixtures.js'));
for(const role of roles) {
  const identity={role,userId:'viewer',scope:'oidc-review'};
  const previous={viewer:{ownerId:'viewer',adapterMode:'token',runId:'old-report',result:'success'}};
  const store={get:k=>k==='journeyStates'?previous:undefined,set:()=>assert.fail('unexpected write')};
  test(role+' live status cannot display legacy token evidence or enable reports',()=>{
    const msg={type:'status',data:{},req:{facis:identity},scenarioLive:{generation:'test'}};
    const output=journey(samples(msg),store).payload.data;
    assert.equal(output.state,null);
    assert.deepEqual(output.supportedCommands,['status']);
    assert.equal(output.adapterMode,'runner');
    assert.equal(output.transport,'Scenario runner');
    assert.equal(output.fixtureOnly,false);
    assert.equal(output.sample,false);
    assert.deepEqual(output.atlasCatalog,[]);
  });
  test(role+' fixture status ignores a pre-upgrade token result',()=>{
    const msg={type:'status',data:{},req:{facis:identity}};
    const out=journey(samples(msg),store).payload.data;
    assert.equal(out.state,null);
    assert.equal(out.fixtureOnly,true);
  });
}

const guide=fs.readFileSync(path.join(root,'docs/ztd-demo-walkthrough.md'),'utf8');
test('the operator record has two distinct report-read phases outside the runner record',()=>{
  const report=guide.split('### Zone A report record')[1].split('### Supporting')[0];
  const runner=guide.split('### ORCE runner record')[1].split('Keep the acquisition')[0];
  assert.equal(report.split('report-read').length-1,2);
  assert.match(report,/Request ID.*Result/);
  assert.match(report,/Before revocation[\s\S]*After verified restore/);
  assert.match(runner,/Attempt ID[\s\S]*acquire-route[\s\S]*Restore/);
  assert.doesNotMatch(runner,/report-read/);
});
test('the supervised sequence requires fresh external reports around the runner actions',()=>{
  const steps=guide.split('## Scenario window')[1].split('### ORCE runner record')[0]
    .split(/\n[1-5]\. /).slice(1);
  assert.equal(steps.length,5);
  assert.match(steps[1],/Zone A operator.*report-read.*request ID/);
  assert.match(steps[2],/Prepare live revocation/);
  assert.match(steps[3],/acquire-route.*CRED-OUTCOME-NOT-VERIFIED.*CRED-REVOKED/);
  assert.match(steps[4],/Only after verified restore.*report-read.*distinct request ID/);
});
test('the installer never directs the operator to a retired Participant control',()=>{
  const install=fs.readFileSync(path.join(root,'ui/demonstrator/INSTALL.md'),'utf8');
  assert.match(install,/report-read.*Zone A token path/);
  assert.doesNotMatch(install,/GET \/state|POST \/demo|POST \/reset|PARTICIPANT_(?:CA_FILE|TOKEN_SOURCE)/);
});
test('live status cannot initiate an optional HTTP sample even with a configured sample adapter',()=>{
  const msg={type:'status',data:{},scenarioLive:{generation:'test'},
    req:{facis:{role:'ztd-operator',userId:'viewer',scope:'oidc-review'}},
    journeyAdapterConfig:{mode:'http-sample',participantUrl:'https://example.invalid'}};
  const out=journey(samples(msg),{get(){},set:()=>assert.fail('write')});
  assert.equal(out.payload.data.adapterMode,'runner');
  assert.equal(out.url,undefined);
  assert.equal(out.payload.data.state,null);
  assert.deepEqual(out.payload.data.supportedCommands,['status']);
});

const message=(type,data)=>({type,data,req:{facis:{role:'ztd-operator',userId:'shared',scope:'oidc-review'}}});
function fixtureJourney() {
  const memory=new Map();
  const flow={get:key=>memory.get(key),set:(key,value)=>memory.set(key,value)};
  return {command(msg) {
    const output=journey(samples(msg),flow);
    assert.equal(output.url,undefined);
    assert.equal(output.method,undefined);
    return output.payload;
  }};
}

test('Explicit fixture acquisition never claims a grant, substitution or Guard decision',()=>{
  const h=fixtureJourney(), scenarioFixture={generation:'fixture'};
  function step(type,data) {
    const msg=message(type,data);
    msg.req.facis.startScenario=()=>({evidence:[]});
    return h.command({...msg,scenarioFixture});
  }
  const result=step('start',{scenario:'atlas-revoked-credential',commandId:'start'});
  let s=result.data.state;
  const spec=result.data.atlasCatalog.find(x=>x.id===s.scenario);
  assert.deepEqual(spec.steps.map(x=>x.id),['challenge','verification','acquisition']);
  for(let i=0;i<2;i++)s=step('next',{commandId:'next'+i,runId:s.runId}).data.state;
  assert.equal(s.reasonCode,'CRED-REVOKED');
  assert.deepEqual(s.fixtureEvents.map(x=>x.payload.reason_code).filter(Boolean),
    ['CRED-REVOKED','CRED-OUTCOME-NOT-VERIFIED']);
  assert.deepEqual(s.notExecuted,['Guard not called','Resource not called']);
  assert.equal(s.fixtureOnly,true);
  assert.equal(s.policyChecks[2].status,'Not evaluated');
  assert.equal(s.connection.status,'Not observed (fixture)');
  assert.doesNotMatch(s.reason,/no channel/i);
});

test('Tamper rehearsal records gateway-b for the handshake and refusal',()=>{
  const h=fixtureJourney(), scenarioFixture={generation:'fixture'};
  const start=message('start',{scenario:'atlas-tampered-measurement',commandId:'tamper'});
  start.req.facis.startScenario=()=>({evidence:[]});
  const {runId}=h.command({...start,scenarioFixture}).data.state;
  const next=message('next',{runId,commandId:'refusal'});
  const state=h.command({...next,scenarioFixture}).data.state;
  assert.deepEqual(state.fixtureEvents.map(e=>[e.source,e.payload.state]),[
    ['gateway-b','connecting'],['gateway-b','handshake'],['gateway-b','refused']
  ]);
  assert.equal(state.reasonCode,'CHAN-MEASUREMENT-MISMATCH');
  assert.equal(state.tamperEvidence.verdict,'blocked');
  assert.equal(state.tamperEvidence.fixtureOnly,true);
});

test('successful call retains both Zone A reports, service trace and separate visualization',()=>{
  const row=guide.split('\n').find(line=>line.startsWith('| **Successful call**'));
  assert.match(row,/section 4\]\(#4-record-the-two-zone-a-reports\)/);
  assert.match(row,/each Zone A operator report.*own service request ID and redacted evidence reference/i);
  assert.match(row,/correlated service trace and separate visualization evidence/);
  assert.doesNotMatch(row,/hosted response/i);
});
