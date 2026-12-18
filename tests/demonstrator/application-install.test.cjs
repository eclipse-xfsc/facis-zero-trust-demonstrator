const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {spawnSync} = require('node:child_process');
const directoryLink = process.platform === 'win32' ? 'junction' : 'dir';
async function setup(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(),'facis-install-'));
  t.after(() => fs.rmSync(dir,{recursive:true,force:true}));
  return {dir,config:{userDir:dir,origin:'https://demo.example.test',issuer:'https://id.example.test/realms/facis-ztd'},...await import('../../scripts/application/install.mjs')};
}
test('offline installation plans without writes; applies twice without duplicate routes or IDs',async t=>{
  const {dir,config,install}=await setup(t);
  const unrelated={id:'owned-by-runtime',type:'tab',label:'Runtime'};
  fs.writeFileSync(path.join(dir,'flows.json'),JSON.stringify([unrelated]));
  const credentials=Buffer.from('controlled-opaque-runtime-credential-file');
  fs.writeFileSync(path.join(dir,'flows_cred.json'),credentials);
  const plan=install(config);assert.equal(plan.applied,false);assert.equal(fs.readdirSync(dir).length,2);
  const example=require('../../scripts/application/config.example.json');
  const examplePlan=install({...example,userDir:dir});
  assert.equal(examplePlan.callback,example.origin+'/dev/ztd/oidc/callback');
  assert.equal(examplePlan.applied,false);
  assert.notEqual(examplePlan.revision,plan.revision);
  assert.throws(()=>install(config,{apply:true}),/INSTALL_RUNTIME_MUST_BE_STOPPED/);
  const first=install(config,{apply:true,runtimeStopped:true});assert.equal(first.applied,true);
  const second=install(config,{apply:true,runtimeStopped:true});assert.deepEqual(second.changed,[]);
  const nodes=JSON.parse(fs.readFileSync(path.join(dir,'flows.json')));
  assert.equal(new Set(nodes.map(n=>n.id)).size,nodes.length);
  assert.deepEqual(nodes.find(n=>n.id===unrelated.id),unrelated);
  assert.deepEqual(fs.readFileSync(path.join(dir,'flows_cred.json')),credentials);
  assert.deepEqual(fs.readFileSync(path.join(dir,'uibuilder/facis-demo/src/vendor/LICENSE.vue')),
    fs.readFileSync(path.join(__dirname,'../../ui/demonstrator/src/vendor/LICENSE.vue')));
});
test('upgrade replaces stable-ID nodes and rollback restores exact prior flows/assets',async t=>{
  const {dir,config,install,rollback}=await setup(t);
  install(config,{apply:true,runtimeStopped:true,initialize:true});
  const flow=path.join(dir,'flows.json'),asset=path.join(dir,'uibuilder/facis-demo/src/index.css');
  const nodes=JSON.parse(fs.readFileSync(flow));nodes.find(n=>n.id==='facis-native-identity-engine').name='Previous version';
  fs.writeFileSync(flow,JSON.stringify(nodes));fs.writeFileSync(asset,'previous stylesheet');
  const before=fs.readFileSync(flow);
  const changed=install(config,{apply:true,runtimeStopped:true});
  assert.ok(changed.changed.includes('flows.json'));
  rollback(dir,changed.backup,{runtimeStopped:true});
  assert.deepEqual(fs.readFileSync(flow),before);assert.equal(fs.readFileSync(asset,'utf8'),'previous stylesheet');
});
test('duplicate HTTP routes and incompatible existing IDs fail before asset writes',async t=>{
  const {dir,config,install}=await setup(t);
  for(const node of [{id:'foreign',type:'http in',method:'post',url:'/ztd/api/journey'},
    {id:'facis-native-identity-engine',type:'http in',url:'/other'}]) {
    const raw=JSON.stringify([node]);fs.writeFileSync(path.join(dir,'flows.json'),raw);
    assert.throws(()=>install(config,{apply:true,runtimeStopped:true}),/INSTALL_(ROUTE|ID)_COLLISION/);
    assert.equal(fs.readFileSync(path.join(dir,'flows.json'),'utf8'),raw);
    assert.equal(fs.existsSync(path.join(dir,'uibuilder')),false);
  }
});
test('symlinks, path escape, credential destinations and untrusted identity origins are rejected',async t=>{
  const {dir,config,install}=await setup(t);
  for(const invalid of [{flowsFile:'../escape.json'},{flowsFile:'flows_cred.json'},
    {origin:'http://example.test'},{issuer:'https://example.test/realm?secret=wrong'},{secret:'not-accepted'}])
    assert.throws(()=>install({...config,...invalid}));
  fs.symlinkSync(os.tmpdir(),path.join(dir,'uibuilder'),directoryLink);
  fs.writeFileSync(path.join(dir,'flows.json'),'[]');
  assert.throws(()=>install(config),/INSTALL_SYMLINK_REFUSED/);
});
test('identity origin and issuer render consistently; rollback refuses later manual edits',async t=>{
  const {dir,config,install,rollback}=await setup(t);
  const applied=install({...config,origin:'https://ui.example.test',issuer:'https://id.example.test/realms/test'},
    {apply:true,runtimeStopped:true,initialize:true});
  const nodes=JSON.parse(fs.readFileSync(path.join(dir,'flows.json')));
  const init=nodes.find(n=>n.id==='facis-native-identity-engine').initialize;
  assert.ok(init.includes('const ORIGIN = "https://ui.example.test";'));
  assert.equal(applied.callback,'https://ui.example.test/dev/ztd/oidc/callback');
  fs.appendFileSync(path.join(dir,'uibuilder/facis-demo/src/index.css'),'manual edit');
  assert.throws(()=>rollback(dir,applied.backup,{runtimeStopped:true}),/INSTALL_ROLLBACK_CONFLICT/);
});
test('failed flow commit restores already-written assets and leaves credentials intact',async t=>{
  const {dir,config,install}=await setup(t);
  install(config,{apply:true,runtimeStopped:true,initialize:true});
  const flow=path.join(dir,'flows.json'), css=path.join(dir,'uibuilder/facis-demo/src/index.css');
  const nodes=JSON.parse(fs.readFileSync(flow));nodes.find(n=>n.id==='facis-native-identity-engine').name='Old';
  fs.writeFileSync(flow,JSON.stringify(nodes));fs.writeFileSync(css,'old asset');
  const before=fs.readFileSync(flow), rename=fs.renameSync;let failed=false;
  fs.renameSync=(a,b)=>{if(b===flow && !failed){failed=true;throw Error('controlled failure');}return rename(a,b);};
  try {assert.throws(()=>install(config,{apply:true,runtimeStopped:true}),/controlled failure/);}
  finally {fs.renameSync=rename;}
  assert.deepEqual(fs.readFileSync(flow),before);assert.equal(fs.readFileSync(css,'utf8'),'old asset');
  assert.equal(fs.existsSync(path.join(dir,'.facis-install-lock')),false);
});
test('held lifecycle lock prevents a second writer and never changes flows',async t=>{
  const {dir,config,install}=await setup(t);fs.mkdirSync(path.join(dir,'.facis-install-lock'));
  assert.throws(()=>install(config,{apply:true,runtimeStopped:true}),/INSTALL_LOCKED/);
  assert.equal(fs.existsSync(path.join(dir,'flows.json')),false);
  fs.rmdirSync(path.join(dir,'.facis-install-lock'));
  fs.writeFileSync(path.join(dir,'flows.json'),'[]');
  const mkdir = fs.mkdirSync;
  const unrelated = {id:'runtime-update-before-lock',type:'tab'};
  fs.mkdirSync = function (target,options) {
    if (target === path.join(dir,'.facis-install-lock')) {
      fs.writeFileSync(path.join(dir,'flows.json'),JSON.stringify([unrelated]));
    }
    return mkdir(target,options);
  };
  try { install(config,{apply:true,runtimeStopped:true}); }
  finally { fs.mkdirSync = mkdir; }
  const flows = JSON.parse(fs.readFileSync(path.join(dir,'flows.json')));
  assert.deepEqual(flows.find(node => node.id === unrelated.id),unrelated);
});

test('a second error while undoing an install still restores other assets and requests volume recovery',async t=>{
  const {dir,config,install}=await setup(t);
  const src=path.join(dir,'uibuilder/facis-demo/src');
  const css=path.join(src,'index.css'),html=path.join(src,'index.html');
  const original=fs.renameSync;
  fs.renameSync=(a,b)=>{
    if(b===path.join(dir,'flows.json')) throw Error('controlled install error');
    return original(a,b);
  };
  const unlink=fs.unlinkSync;
  fs.unlinkSync=p=>{
    if (p===css) throw Error('controlled recovery error');
    return unlink(p);
  };
  try {assert.throws(()=>install(config,{apply:true,runtimeStopped:true,initialize:true}),/INSTALL_VOLUME_RECOVERY_REQUIRED/);}
  finally {fs.renameSync=original;fs.unlinkSync=unlink;}
  assert.equal(fs.existsSync(html),false);
  assert.equal(fs.existsSync(css),true);
  assert.equal(fs.existsSync(path.join(dir,'.facis-install-lock')),false);
});

test('a symlinked ancestor supports plan, apply and rollback; the userDir and dangling child links are refused',async t=>{
  const {dir,install,rollback}=await setup(t);
  const alias=path.join(dir,'alias'), parent=path.join(dir,'parent');
  fs.mkdirSync(parent);
  fs.symlinkSync(parent,alias,directoryLink);
  const userDir=path.join(alias,'data');
  const config={userDir,origin:'https://demo.example.test',issuer:'https://id.example.test/realms/facis-ztd'};
  assert.ok(install(config,{initialize:true}).changed.includes('flows.json'));
  const result=install(config,{apply:true,runtimeStopped:true,initialize:true});
  assert.ok(rollback(userDir,result.backup,{runtimeStopped:true}).rolledBack);
  assert.throws(()=>install({...config,userDir:alias}),/INSTALL_SYMLINK_REFUSED/);
  fs.symlinkSync(path.join(dir,'missing'),path.join(userDir,'flows.json'),process.platform === 'win32' ? 'junction' : 'file');
  assert.throws(()=>install(config),/INSTALL_SYMLINK_REFUSED/);
});

test('review plan compares rendered nodes, includes prior routes and manifest, and makes no writes',async t=>{
  const {dir,config,install}=await setup(t);
  const previous=[
    {id:'facis-native-identity-engine',type:'function',z:'facis-native-identity-tab',func:'previous'},
    {id:'old-managed',type:'comment'},
    {id:'existing-ui',type:'uibuilder',url:'facis-demo',d:true},
    {id:'existing-http',type:'http in',method:'get',url:'/:section/*'}
  ];
  const manifest={managedIds:['old-managed']};
  const flowPath=path.join(dir,'flows.json');
  fs.writeFileSync(flowPath,JSON.stringify(previous));
  fs.writeFileSync(path.join(dir,'.facis-application.json'),JSON.stringify(manifest));
  assert.equal(install(config).nodeDiff,undefined);
  const {nodeDiff}=install({...config,origin:'https://demo.example.test'},{nodeDiff:true});
  assert.deepEqual(nodeDiff.existingManifest,manifest);
  assert.deepEqual(nodeDiff.removed,[previous[1]]);
  assert.ok(nodeDiff.added.some(n=>n.id==='module-journey'));
  assert.deepEqual(nodeDiff.existingRoutes.map(n=>n.url),['facis-demo','/:section/*']);
  assert.equal(install(config).disabledRouteConflicts[0].disabledIds[0],'existing-ui');
  const [changed]=nodeDiff.replaced;
  assert.deepEqual(changed.before,previous[0]);
  assert.ok(changed.fields.includes('wires') && changed.fields.includes('func'));
  assert.ok(changed.after.initialize.includes('https://demo.example.test'));
  assert.deepEqual(JSON.parse(fs.readFileSync(flowPath)),previous);
  assert.equal(fs.readdirSync(dir).length,2);
});

test('CLI round trip: clean install, no-op reapply, upgrade and both rollbacks',async t=>{
  const {dir}=await setup(t);
  const target=path.join(dir,'runtime'),configFile=path.join(dir,'settings.json');
  const flow=path.join(target,'active-flows.json');
  const config={userDir:target,flowsFile:'active-flows.json',origin:'https://demo.example.test',issuer:'https://id.example.test/realms/facis-ztd'};
  const configure=() => fs.writeFileSync(configFile,JSON.stringify(config));
  configure();
  function invoke(action,...options) {
    const r=spawnSync(process.execPath,[path.resolve(__dirname,'../../scripts/application/install.mjs'),
      action,configFile,...options],{encoding:'utf8'});
    assert.equal(r.status,0,r.stderr);
    return JSON.parse(r.stdout);
  }
  const initial=invoke('plan','--initialize');
  assert.equal(fs.existsSync(target),false);
  const first=invoke('apply','--runtime-stopped','--initialize');
  assert.equal(initial.revision,first.revision);
  assert.deepEqual(invoke('apply','--runtime-stopped').changed,[]);
  assert.equal(fs.existsSync(path.join(target,'flows.json')),false);
  const previous=fs.readFileSync(flow);
  config.origin='https://alternate.example.test';
  configure();
  const next=invoke('apply','--runtime-stopped');
  assert.notEqual(first.revision,next.revision);
  assert.notDeepEqual(fs.readFileSync(flow),previous);
  assert.ok(invoke('rollback','--runtime-stopped','--backup='+next.backup).rolledBack);
  assert.deepEqual(fs.readFileSync(flow),previous);
  assert.ok(invoke('rollback','--runtime-stopped','--backup='+first.backup).rolledBack);
  for (const file of first.changed) assert.equal(fs.existsSync(path.join(target,file)),false);
});

test('damaged prior contents abort rollback without changing the new installation',async t=>{
  const {dir,config,install,rollback}=await setup(t);
  const options={apply:true,runtimeStopped:true};
  install(config,{...options,initialize:true});
  const result=install({...config,origin:'https://next.example.test'},options);
  const backup=path.join(dir,result.backup);
  const journal=JSON.parse(fs.readFileSync(path.join(backup,'journal.json')));
  const savedFlow=journal.files.find(e=>e.path==='flows.json');
  fs.appendFileSync(path.join(backup,savedFlow.backup),'corrupted');
  assert.throws(()=>rollback(dir,result.backup,options),/INSTALL_BACKUP_INVALID/);
  assert.deepEqual(install({...config,origin:'https://next.example.test'}).changed,[]);
});

test('a late rollback write error reinstates the installed release and allows a retry',async t=>{
  const {dir,config,install,rollback}=await setup(t);
  const options={apply:true,runtimeStopped:true};
  const updated={...config,origin:'https://next.example.test'};
  install(config,{...options,initialize:true});
  const result=install(updated,options);
  const rename=fs.renameSync;
  let failed=false;
  fs.renameSync=(a,b)=>{
    if (!failed && b===path.join(dir,'flows.json')) {failed=true;throw Error('controlled rollback write error');}
    return rename(a,b);
  };
  try {assert.throws(()=>rollback(dir,result.backup,options),/controlled rollback write error/);}
  finally {fs.renameSync=rename;}
  assert.deepEqual(install(updated).changed,[]);
  assert.ok(rollback(dir,result.backup,options).rolledBack);
  assert.deepEqual(install(config).changed,[]);
});

test('rollback preserves support for the previous release journal format',async t=>{
  const {dir,config,install,rollback}=await setup(t);
  const options={apply:true,runtimeStopped:true};
  fs.writeFileSync(path.join(dir,'flows.json'),'[]');
  const applied=install(config,options);
  const journalPath=path.join(dir,applied.backup,'journal.json');
  const journal=JSON.parse(fs.readFileSync(journalPath));
  delete journal.version;
  delete journal.flowName;
  for (const file of journal.files) delete file.priorHash;
  fs.writeFileSync(journalPath,JSON.stringify(journal));
  assert.ok(rollback(dir,applied.backup,options).rolledBack);
  assert.equal(fs.readFileSync(path.join(dir,'flows.json'),'utf8'),'[]');
});

test('literal HTTP and uibuilder collisions account for mount boundaries, slash variants and case',async t=>{
  const {dir,config,install}=await setup(t);
  const file=path.join(dir,'flows.json');
  for (const [type,url,method] of [
    ['http in','ZTD/api/journey/','PoSt'], ['http in','//ztd//api/session/','GET'],
    ['uibuilder','/Facis-DEMO/'], ['uibuilder','facis-demo/nested'], ['uibuilder','/ZTD/API'],
    ['http in','/facis-demo/index.js','get']
  ]) {
    fs.writeFileSync(file,JSON.stringify([{id:'unrelated',type,url,method}]));
    assert.throws(()=>install(config),/INSTALL_ROUTE_COLLISION/,url);
    assert.throws(()=>install(config,{apply:true,runtimeStopped:true}),/INSTALL_ROUTE_COLLISION/,url);
    assert.deepEqual(fs.readdirSync(dir),['flows.json']);
  }
  fs.writeFileSync(file,JSON.stringify([
    {id:'other-method',type:'http in',method:'get',url:'ztd/api/journey/'},
    {id:'similar',type:'uibuilder',url:'facis-demo-other'}
  ]));
  assert.deepEqual(install(config).disabledRouteConflicts,[]);
});

test('disabled nodes and tabs are reported, reactivation causes the same checks to block',async t=>{
  const {dir,config,install}=await setup(t);
  const previous=[
    {id:'disabled-tab',type:'tab',disabled:true},
    {id:'route-on-tab',type:'http in',z:'disabled-tab',url:'/ZTD/api/session/',method:'get'},
    {id:'disabled-ui',type:'uibuilder',d:true,url:'/facis-demo'}
  ];
  const file=path.join(dir,'flows.json');
  fs.writeFileSync(file,JSON.stringify(previous));
  const plan=install(config);
  assert.deepEqual(plan.disabledRouteConflicts.flatMap(c=>c.disabledIds).sort(),['disabled-ui','route-on-tab']);
  const applied=install(config,{apply:true,runtimeStopped:true});
  assert.deepEqual(applied.disabledRouteConflicts,plan.disabledRouteConflicts);
  const existing=JSON.parse(fs.readFileSync(file));
  existing.find(n=>n.id==='disabled-tab').disabled=false;
  fs.writeFileSync(file,JSON.stringify(existing));
  assert.throws(()=>install(config),/INSTALL_ROUTE_COLLISION/);
});

test('installer rejects a prefixed OIDC issuer path before writing files',async t=>{
  const {dir,config,install}=await setup(t);
  const issuer='https://id.example.test/auth/realms/facis-ztd';
  assert.throws(()=>install({...config,issuer},{apply:true,runtimeStopped:true,initialize:true}),
    /INSTALL_IDENTITY_CONFIG_INVALID/);
  assert.deepEqual(fs.readdirSync(dir),[]);
});

test('installer preserves an explicitly configured alternate OIDC realm',async t=>{
  const {dir,config,install}=await setup(t);
  const issuer='https://id.example.test/realms/other';
  install({...config,issuer},{apply:true,runtimeStopped:true,initialize:true});
  const engine=JSON.parse(fs.readFileSync(path.join(dir,'flows.json'))).find(n=>n.id==='facis-native-identity-engine');
  assert.ok(engine.initialize.includes('const ISSUER = '+JSON.stringify(issuer)+';'));
});

test('OIDC issuer renders a canonical dotted realm and rejects alternate spellings',async t=>{
  const {dir,config,install}=await setup(t);
  const issuer='https://id.example.test/realms/example.tenant-01_A';
  for (const bad of [issuer+'/',issuer+'#',issuer+'?',issuer+'?query',issuer.replace('id.','ID.'),
    issuer.replace('/realms','/other/../realms'),issuer.replace('/realms',':443/realms'),
    issuer.replace('id.','user@id.'),'not-a-url']) {
    assert.throws(()=>install({...config,issuer:bad},{initialize:true}),/INSTALL_IDENTITY_CONFIG_INVALID/);
  }
  install({...config,issuer},{apply:true,runtimeStopped:true,initialize:true});
  const engine=JSON.parse(fs.readFileSync(path.join(dir,'flows.json'))).find(n=>n.id==='facis-native-identity-engine');
  assert.ok(engine.initialize.includes('const ISSUER = '+JSON.stringify(issuer)+';'));
});

test('missing flows require deliberate initialization of an empty directory only',async t=>{
  const {dir,config,install}=await setup(t);
  const options={apply:true,runtimeStopped:true};
  assert.throws(()=>install(config),/INSTALL_FLOWS_MISSING/);
  assert.throws(()=>install(config,options),/INSTALL_FLOWS_MISSING/);
  assert.deepEqual(fs.readdirSync(dir),[]);
  fs.writeFileSync(path.join(dir,'real-flows.json'),'[]');
  assert.throws(()=>install(config,{...options,initialize:true}),/INSTALL_INITIALIZE_NOT_EMPTY/);
  assert.throws(()=>install({...config,flowsFile:'real-flows.json'},{initialize:true}),/INSTALL_INITIALIZE_NOT_EMPTY/);
  assert.deepEqual(fs.readdirSync(dir),['real-flows.json']);
});

test('CLI rejects misplaced, empty or duplicate backup options before writing',async t=>{
  const {dir,config}=await setup(t);
  const settings=path.join(dir,'config.json');
  fs.writeFileSync(settings,JSON.stringify(config));
  const backup='--backup=.facis-backups/1234-abcd';
  const cli=path.resolve(__dirname,'../../scripts/application/install.mjs');
  for (const [action,...args] of [['plan',backup],['apply',backup,'--runtime-stopped'],
    ['rollback','--backup='],['rollback',backup,backup+'2'],['plan','--resume-interrupted']]) {
    const r=spawnSync(process.execPath,[cli,action,settings,...args],{encoding:'utf8'});
    assert.equal(r.status,1);
    assert.equal(JSON.parse(r.stderr).code,'INSTALL_USAGE');
  }
  assert.deepEqual(fs.readdirSync(dir),['config.json']);
});

test('lock creation reports filesystem failure separately from an existing writer',async t=>{
  const {dir,config,install,rollback}=await setup(t);
  const options={apply:true,runtimeStopped:true};
  fs.writeFileSync(path.join(dir,'flows.json'),'[]');
  const mkdir=fs.mkdirSync;
  fs.mkdirSync=(target,opts)=>{
    if (target===path.join(dir,'.facis-install-lock')) throw Object.assign(Error('simulated'),{code:'EACCES'});
    return mkdir(target,opts);
  };
  try {
    assert.throws(()=>install(config,options),/INSTALL_LOCK_FAILED/);
    assert.throws(()=>rollback(dir,'.facis-backups/1234-abcd',options),/INSTALL_LOCK_FAILED/);
  } finally {fs.mkdirSync=mkdir;}
  assert.deepEqual(fs.readdirSync(dir),['flows.json']);
});

test('interrupted apply requires explicit, journal-bound recovery of known file states only',async t=>{
  const {dir,config,install,rollback}=await setup(t);
  const file=path.join(dir,'flows.json');
  const src=path.join(dir,'uibuilder/facis-demo/src');
  const html=path.join(src,'index.html');
  fs.mkdirSync(src,{recursive:true});
  fs.writeFileSync(file,'[]');
  fs.writeFileSync(html,'previous');
  // Stop a separate process after committing two assets, leaving flows and other assets untouched.
  const child=spawnSync(process.execPath,['--input-type=module','-e',[
    "import fs from 'node:fs';",
    "import path from 'node:path';",
    "import {install} from './scripts/application/install.mjs';",
    "const rename=fs.renameSync;",
    "fs.renameSync=(a,b)=>{rename(a,b);if(path.basename(b)==='index.css')process.exit(87);};",
    "install({userDir:process.argv[1],origin:'https://demo.example.test',issuer:'https://id.example.test/realms/facis-ztd'},{apply:true,runtimeStopped:true});"
  ].join('\n'),dir],{cwd:path.resolve(__dirname,'../..'),encoding:'utf8'});
  assert.equal(child.status,87,child.stderr);
  const pending=path.join(dir,'.facis-install-pending.json');
  const {backup}=JSON.parse(fs.readFileSync(pending));
  const opts={runtimeStopped:true,resumeInterrupted:true};
  const installed=fs.readFileSync(html);
  assert.notEqual(installed.toString(),'previous');
  assert.throws(()=>rollback(dir,backup,opts),/INSTALL_LOCKED/);
  // The child has exited. The operator must independently confirm exclusivity before retiring a stale lock.
  fs.rmdirSync(path.join(dir,'.facis-install-lock'));
  assert.throws(()=>install(config,{apply:true,runtimeStopped:true}),/INSTALL_RECOVERY_REQUIRED/);
  assert.throws(()=>rollback(dir,backup,{runtimeStopped:true}),/INSTALL_RECOVERY_REQUIRED/);
  assert.throws(()=>rollback(dir,backup+'1',opts),/INSTALL_RECOVERY_INVALID/);
  const journal=path.join(dir,backup,'journal.json');
  const original=fs.readFileSync(journal);
  fs.appendFileSync(journal,' ');
  assert.throws(()=>rollback(dir,backup,opts),/INSTALL_RECOVERY_INVALID/);
  fs.writeFileSync(journal,original);
  fs.unlinkSync(file);
  assert.throws(()=>rollback(dir,backup,opts),/INSTALL_ROLLBACK_CONFLICT/);
  fs.writeFileSync(file,'unexpected');
  assert.throws(()=>rollback(dir,backup,opts),/INSTALL_ROLLBACK_CONFLICT/);
  assert.deepEqual(fs.readFileSync(html),installed);
  fs.writeFileSync(file,'[]');
  assert.ok(rollback(dir,backup,opts).rolledBack);
  assert.equal(fs.readFileSync(html,'utf8'),'previous');
  assert.equal(fs.existsSync(path.join(src,'index.css')),false);
  assert.equal(fs.existsSync(pending),false);
  assert.throws(()=>rollback(dir,backup,opts),/INSTALL_RECOVERY_INVALID/);
});

test('plan and apply require both explicit origin and issuer before touching disk',async t=>{
  const {dir,config,install}=await setup(t);
  for (const key of ['origin','issuer']) {
    const partial={...config};
    delete partial[key];
    for (const input of [partial,{...partial,[key]:null},{...partial,[key]:''}]) {
      for (const apply of [false,true]) assert.throws(
        ()=>install(input,{apply,runtimeStopped:true,initialize:true}),/INSTALL_IDENTITY_CONFIG_INVALID/);
    }
  }
  assert.deepEqual(fs.readdirSync(dir),[]);
});

const cliNames=['install','check-startup','image-review','evidence-check','package-runtime'];
const scripts=path.resolve(__dirname,'../../scripts/application');

test('stdin imports do not run the CLIs or try to resolve the stdin marker',()=>{
  const {pathToFileURL}=require('node:url');
  const imports=cliNames.map(name=>'import '+JSON.stringify(pathToFileURL(path.join(scripts,name+'.mjs')).href)+';');
  const child=spawnSync(process.execPath,['--input-type=module','-'],{
    input:imports.join('\n')+'\nconsole.log("imports complete");',encoding:'utf8',timeout:15000
  });
  assert.equal(child.status,0,child.stderr);
  assert.equal(child.stdout.trim(),'imports complete');
  assert.equal(child.stderr,'');
});

for (const flags of [[],['--preserve-symlinks-main']]) {
  test('linked CLI output, writes and rollback '+(flags[0]||'with default resolution'),async t=>{
    const {dir}=await setup(t);
    const alias=path.join(dir,'linked tools');
    // File links exercise a launcher with no sibling modules. Windows junctions need no elevation.
    if (process.platform==='win32') fs.symlinkSync(scripts,alias,'junction');
    else {
      fs.mkdirSync(alias);
      for (const name of cliNames) fs.symlinkSync(path.join(scripts,name+'.mjs'),path.join(alias,name+'.mjs'));
    }
    function run(name,...args) {
      const child=spawnSync(process.execPath,[...flags,path.join(alias,name+'.mjs'),...args],
        {cwd:dir,encoding:'utf8',timeout:15000});
      assert.equal(child.status,0,child.stderr);
      assert.ok(child.stdout.trim(),name+' must emit a result');
      return JSON.parse(child.stdout);
    }
    const userDir=path.join(dir,'data');
    fs.mkdirSync(userDir);
    const config=path.join(dir,'config.json');
    fs.writeFileSync(config,JSON.stringify({userDir,origin:'https://demo.example.test',
      issuer:'https://id.example.test/realms/facis-ztd'}));
    const plan=run('install','plan',config,'--initialize');
    assert.equal(plan.applied,false);
    const first=run('install','apply',config,'--initialize','--runtime-stopped');
    assert.equal(first.applied,true);
    assert.equal(first.revision,plan.revision);
    const active=path.join(userDir,'flows.json');
    assert.ok(fs.existsSync(active));
    assert.equal(run('install','rollback',config,'--runtime-stopped','--backup='+first.backup).rolledBack,true);
    assert.equal(fs.existsSync(active),false);
    assert.equal(run('evidence-check','--inventory').length,28);
    assert.equal(run('package-runtime','stage',path.join(fs.realpathSync(dir),'private')).files.length,4);

    // Check an offline preflight against a disposable input tree without building an image.
    const write=(file,body)=>{
      const dest=path.join(dir,file);
      fs.mkdirSync(path.dirname(dest),{recursive:true});
      fs.writeFileSync(dest,body);
    };
    write('deployment/docker/orce/Dockerfile','FROM runtime@sha256:'+'a'.repeat(64)+' AS orce\nCOPY flows/lifecycle.json /data/lifecycle.json\n');
    write('.github/workflows/ci.yml','aquasec/trivy:0.74.0 image --exit-code 1 --severity HIGH,CRITICAL');
    write('.dockerignore','');
    write('flows/lifecycle.json','[]');
    assert.equal(run('image-review','--check',dir).target,'ORCE lifecycle');

    // Inject only an offline transport. The CLI must find the real checkout and load all assets.
    const preload=path.join(dir,'local-response.mjs');
    const {pathToFileURL}=require('node:url');
    const url=file=>JSON.stringify(pathToFileURL(path.resolve(scripts,file)).href);
    write('local-response.mjs',[
      "import fs from 'node:fs';",
      'import {expectedBuild} from '+url('flow-build.mjs')+';',
      'const base=new URL('+url('../../ui/demonstrator/src/index.html')+');',
      "globalThis.fetch=async url=>url.endsWith('/dev/ztd/api/session')?",
      "Response.json({state:'logged out',error:{code:'LOGGED_OUT'}},{status:401,headers:{'X-FACIS-Flow-Build':expectedBuild()}}):",
      "new Response(fs.readFileSync(new URL(url.split('/dev/facis-demo/')[1],base)));"
    ].join('\n'));
    const result=spawnSync(process.execPath,[...flags,'--import',pathToFileURL(preload).href,
      path.join(alias,'check-startup.mjs'),config,'--timeout-ms=2500'],{cwd:dir,encoding:'utf8',timeout:15000});
    assert.equal(result.status,0,result.stderr+result.stdout);
    const ready=JSON.parse(result.stdout);
    assert.equal(ready.ready,true);
    assert.equal(ready.assets,9);
  });
}

test('linked verification tools report argument errors instead of a silent success',async t=>{
  const {dir}=await setup(t);
  const alias=path.join(dir,'commands');
  fs.symlinkSync(scripts,alias,directoryLink);
  for(const name of ['check-startup','image-review']) {
    const child=spawnSync(process.execPath,['--preserve-symlinks-main',path.join(alias,name+'.mjs')],
      {cwd:dir,encoding:'utf8',timeout:15000});
    assert.equal(child.status,name==='check-startup'?1:2,child.stderr);
    assert.match(child.stderr,name==='check-startup'?/STARTUP_USAGE/:/ORCE image review incomplete/);
  }
});
