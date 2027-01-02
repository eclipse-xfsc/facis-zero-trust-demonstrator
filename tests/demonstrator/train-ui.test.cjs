const test=require('node:test'), assert=require('node:assert/strict'), fs=require('node:fs'), vm=require('node:vm');
function fixture(command) {
  let component;const calls=[];
  let source=fs.readFileSync(new URL('../../ui/demonstrator/src/index.js','file://'+__filename),'utf8');
  source=source.replace('async function identityCommand(type, data = {}) {','async function identityCommand(type,data={}) { return window.testCommand(type,data); }\nasync function unusedIdentityCommand(type,data={}) {');
  const window={location:{pathname:'/dev/facis-demo/'},testCommand:async(type,data)=>{calls.push({type,data});return command(type,data);},Vue:{defineComponent(c){if(c.name==='FacisZeroTrustDemo')component=c;return c;},createApp(){return {component(){},mount(){}};}}};
  vm.runInNewContext(source,{window,document:{querySelector:s=>s==='#app'?{}:null},setTimeout,clearTimeout,AbortSignal,console});
  const app={...component.data(),isAuthenticated:true,canOperate:true,epoch:1};
  for(const [key,method] of Object.entries(component.methods))app[key]=method.bind(app);
  return {app,calls};
}
test('TRAIN UI exposes reads and refuses mutations for both roles',async()=>{
  for (const canOperate of [false,true]) {
    const f=fixture(()=>({train:{saved:{framework:'trust.facis.cloud',issuers:[]}}}));
    f.app.canOperate=canOperate;
    await f.app.trainCommand('create');await f.app.trainCommand('update');
    assert.equal(f.calls.length,0);
    await f.app.trainCommand('read');
    assert.equal(f.calls[0].type,'train-read');
    assert.equal(f.app.trainSaved.framework,'trust.facis.cloud');
  }
});
test('TRAIN UI marks a previous list stale and clears failed credential results',async()=>{
  const f=fixture(async()=>{throw {code:'TRAIN_READ_UNAVAILABLE'};});
  f.app.trainSaved={framework:'trust.facis.cloud'};f.app.trainCredential={issuer:'old'};
  await f.app.trainCommand('read');
  assert.equal(f.app.trainSaved.framework,'trust.facis.cloud');
  assert.equal(f.app.trainStale,true);
  assert.match(f.app.trainStatusError,/Unavailable/);
  await f.app.trainCommand('credential');assert.equal(f.app.trainCredential,null);
});
test('TRAIN UI prevents duplicate calls and discards results after logout',async()=>{
  let release;const f=fixture(()=>new Promise(resolve=>{release=resolve;}));
  const task=f.app.trainCommand('read');await f.app.trainCommand('read');assert.equal(f.calls.length,1);
  f.app.isAuthenticated=false;release({train:{saved:{framework:'late'}}});await task;
  assert.equal(f.app.trainSaved,null);assert.equal(f.app.trainLoading,false);
});
test('security panel reads as observer, reports unavailable and drops late results when closed',async()=>{
  let release;
  const f=fixture(async()=>new Promise(resolve=>{release=resolve;}));
  Object.assign(f.app,{identityMode:true,canOperate:false,activeView:'security-feed',feedRunOverride:'approved-run',runState:{runId:'unrelated-journey'}});
  const pending=f.app.pollFeed();await f.app.pollFeed();assert.equal(f.calls.length,1);
  assert.equal(f.calls[0].type,'security-feed-status');
  assert.equal(f.calls[0].data.runId,'approved-run');
  const feed={source:'IF-01',version:2,connected:true,run_id:'approved-run',panels:{'guard-b':{state:'denied'}}};
  release({feed});await pending;assert.equal(f.app.securityFeed.panels['guard-b'].state,'denied');
  const later=f.app.pollFeed();f.app.stopFeed();f.app.activeView='journey';release({feed});await later;
  assert.equal(f.app.securityFeed,null);assert.equal(f.app.feedTimer,null);
  const unavailable=fixture(async()=>({feed:{available:false,reasonCode:'FEED_UNCONFIGURED'}}));
  Object.assign(unavailable.app,{identityMode:true,activeView:'security-feed'});
  await unavailable.app.pollFeed();
  assert.equal(unavailable.app.feedStatus,'Unavailable: feed not configured');
  assert.equal(unavailable.app.securityFeed,null);assert.equal(unavailable.app.feedTimer,null);unavailable.app.stopFeed();
});
test('feed UI switches runs without displaying late responses and masks prior state after disconnect',async()=>{
  let reply;
  const f=fixture(()=>new Promise(resolve=>{reply=resolve;}));
  Object.assign(f.app,{identityMode:true,canOperate:false,activeView:'security-feed',feedRunOverride:'demo-1',runState:{runId:'unrelated-journey'}});
  const old=f.app.pollFeed(),oldReply=reply;
  f.app.feedRunInput='demo-2';
  f.app.selectFeedRun();
  assert.equal(f.calls[1].data.runId,'demo-2');
  oldReply({feed:{source:'IF-01',version:2,run_id:'demo-1',panels:{'guard-a':{state:'allowed'}}}});
  await old;assert.equal(f.app.securityFeed,null);
  reply({feed:{source:'IF-01',version:2,connected:true,run_id:'demo-2',panels:{
    'participant-a':{state:'ready'},'policy-b':{state:'denied',reason_code:'POL-PRESENTATION-REQUIRED'}
  }}});
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(f.app.securityFeed.run_id,'demo-2');
  const pending=f.app.pollFeed();
  reply({feed:{source:'IF-01',version:2,run_id:'demo-1',panels:{}}});
  await pending;
  assert.equal(f.app.securityFeed.run_id,'demo-2');
  assert.equal(f.app.securityFeed.panels['policy-b'].state,'UNKNOWN');
  assert.equal(f.app.securityFeed.panels['policy-b'].unavailable_reason,'VIS-DISCONNECTED');
  f.app.stopFeed();
});
test('fixture hook UI displays denied, conflict and restore failure without retrying',async()=>{
  for (const [httpStatus,code,label] of [[403,'UI-NOT-AUTHORISED',/denied/],
    [409,'SCENARIO_CONFLICT',/Conflict/],[503,'SCENARIO_RESTORE_FAILED',/SCENARIO_RESTORE_FAILED/]]) {
    const f=fixture(()=>{throw {httpStatus,code};});
    f.app.identity={scenarioFixtures:true};
    await f.app.scenarioHook('reset');
    assert.equal(f.calls.length,1);
    assert.equal(f.calls[0].type,'scenario-reset');
    assert.match(f.app.errorMessage,label);
  }
  const f=fixture(()=>assert.fail('Observer sent a hook'));
  f.app.identity={scenarioFixtures:true};f.app.canOperate=false;
  await f.app.scenarioHook('reset');
  assert.match(f.app.errorMessage,/denied/);
  assert.deepEqual(f.calls,[]);
});
test('fixture UI retrieves archived evidence by run ID or attempt ID',async()=>{
  const f=fixture((type,data)=>({evidence:{records:[{hook:'reset',attemptId:'fixture',...data}]}}));
  f.app.identity={scenarioFixtures:true};
  f.app.scenarioEvidenceId='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  await f.app.loadScenarioEvidence();
  assert.equal(f.calls[0].type,'scenario-evidence');
  assert.equal(f.calls[0].data.runId,f.app.scenarioEvidenceId);
  assert.equal(f.app.scenarioEvidence.records[0].hook,'reset');
  f.app.scenarioEvidenceId='B'.repeat(43);
  await f.app.loadScenarioEvidence();
  assert.equal(f.calls[1].data.attemptId,f.app.scenarioEvidenceId);
});

test('feed selection never substitutes a journey ID or silently switches producer',async()=>{
  const producer='guard-20261211T144221.111369752Z';
  const f=fixture(async(type,data)=>({feed:data.runId ?
    {source:'IF-01',version:2,run_id:data.runId,connected:true,panels:{}} :
    {available:false,reasonCode:'FEED_RUN_REQUIRED',choices:[producer,'bad&query']}}));
  Object.assign(f.app,{identityMode:true,activeView:'security-feed',runState:{runId:'journey-1'}});
  await f.app.pollFeed();
  assert.equal(f.calls[0].data.runId,undefined);
  assert.deepEqual(Array.from(f.app.feedChoices),[producer]);
  f.app.feedRunInput=producer;
  f.app.selectFeedRun();
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(f.app.securityFeed.run_id,producer);
  f.app.runState={runId:'journey-2'};
  await f.app.pollFeed();
  assert.equal(f.calls.at(-1).data.runId,producer);
  f.app.stopFeed();
});

test('a replaced producer clears the previous selection and prompts for the new configured ID',async()=>{
  const f=fixture(async()=>({feed:{available:false,reasonCode:'FEED_RUN_REQUIRED',choices:['guard-new','policy-same']}}));
  Object.assign(f.app,{identityMode:true,activeView:'security-feed',runState:{runId:'other'},
    feedRunInput:'guard-old',feedRunOverride:'guard-old',securityFeed:{run_id:'guard-old',panels:{}}});
  await f.app.pollFeed();
  assert.equal(f.app.securityFeed,null);
  assert.equal(f.app.feedRunInput,'');
  assert.equal(f.app.feedRunOverride,'');
  assert.deepEqual(Array.from(f.app.feedChoices),['guard-new','policy-same']);
  assert.match(f.app.feedStatus,/Run unavailable/);
  assert.equal(f.app.feedTimer,null);
  f.app.stopFeed();
});
