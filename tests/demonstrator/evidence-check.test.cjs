'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const {spawnSync} = require('node:child_process');
const script = path.resolve(__dirname, '../../scripts/application/evidence-check.mjs');
const load = () => import('../../scripts/application/evidence-check.mjs');
const commit = 'a'.repeat(40);
const digest = 'sha256:' + 'b'.repeat(64);

function scratch(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'evidence-check-'));
  t.after(() => fs.rmSync(root, {recursive:true, force:true}));
  return root;
}

// All observations here are synthetic, local and discarded. No release evidence is generated.
function example(root, groups, records, id) {
  const index = groups.findIndex(g => g.ids.includes(id));
  const g = groups[index];
  const r = records[index];
  for (const key of Object.keys(r)) if (r[key] === '') r[key] = 'test-only';
  Object.assign(r, {mode:g.mode, outcome:'observed', commit, digest, observedAt:new Date().toISOString()});
  if (r.reportRequestIds) r.reportRequestIds={beforeRevocation:'service-first',afterVerifiedRestore:'service-second'};
  const dir = path.join(root, g.directory);
  fs.mkdirSync(dir, {recursive:true});
  for (const [key, a] of Object.entries(r.proof)) {
    a.file = key+'.txt';
    const data = Buffer.from('test-only synthetic component result for '+id+' '+key);
    a.sha256 = crypto.createHash('sha256').update(data).digest('hex');
    fs.writeFileSync(path.join(dir, a.file), data);
  }
  return r;
}

test('Annex grouping counts two shared executions once and keeps supplemental rows separate', async t => {
  const {groups, inspect} = await load();
  const report = inspect([], scratch(t), commit, digest);
  assert.deepEqual(report.totals.application, {rows:21,executions:19,reviewableRows:0,reviewableExecutions:0});
  assert.equal(report.totals.shared.rows,9);
  assert.equal(new Set(groups.flatMap(g => g.ids)).size,30);
  assert.deepEqual(groups.filter(g => g.ids.length>1).map(g=>g.ids),[['ZT-42','ZT-79'],['ZT-46','ZT-81']]);
  assert.equal(report.complete,false);
});

test('one receipt cannot claim both wallet issuance and presentation by omitting the wallet proof', async t => {
  const {groups, template, inspect} = await load();
  const root = scratch(t);
  const records = template();
  const r = example(root,groups,records,'ZT-81');
  const summary = () => inspect([r],root,commit,digest).totals.application;
  assert.equal(summary().reviewableRows,2);
  assert.equal(summary().reviewableExecutions,1);
  delete r.proof['wallet-receipt'];
  assert.equal(summary().reviewableRows,0);
});

test('release drift, fixtures, old records, lost correlation and invalid metadata cannot qualify', async t => {
  const {groups, template, inspect} = await load();
  const root = scratch(t);
  const r = example(root,groups,template(),'ZT-39');
  const count = changes => inspect([{...r,...changes}],root,commit,digest).totals.application.reviewableRows;
  assert.equal(count({}),1);
  for (const mutation of [{commit:'0'.repeat(40)},{digest:'sha256:'+'1'.repeat(64)},{mode:'fixture'},
    {mode:'historical'},{mode:'controlled'},{mode:'review'},{outcome:'failed'},{outcome:'blocked'},
    {fixtureOnly:true},{simulated:true},{historical:true},{dryRun:true},
    {environment:'offline'},{observedAt:'2020-02-31T12:05:20Z'},{observedAt:'2999-01-01T00:00:00Z'},
    {observedAt:'2020-01-01'},{correlationId:' '},{tests:['BDD-ZT-038']}]) assert.equal(count(mutation),0);
});

test('release review requires a client decision, exact paired IDs and a unique execution', async t => {
  const {groups, template, inspect} = await load();
  const root = scratch(t);
  const r = example(root,groups,template(),'ZT-42');
  const count = records => inspect(records,root,commit,digest).totals.application.reviewableRows;
  assert.equal(count([r]),2);
  assert.equal(count([r,r]),0);
  assert.equal(count([{...r,ids:['ZT-42']}]),0);
  delete r.proof['client-approval'];
  assert.equal(count([r]),0);
});

test('missing refusal audits, changed files, path escape and symlinks are rejected', async t => {
  const {groups, template, inspect} = await load();
  const root = scratch(t);
  const r = example(root,groups,template(),'ZT-41');
  const folder = path.join(root,groups.find(g => g.ids.includes('ZT-41')).directory);
  const check = () => inspect([r],root,commit,digest).totals.application.reviewableRows;
  const a = r.proof['refusal-audit'];
  const file = path.join(folder,a.file);
  const orig = a.file;
  assert.equal(check(),1);
  a.file = '../bdd-zt-041/'+orig;
  assert.equal(check(),0);
  a.file=orig;
  fs.writeFileSync(file,'changed');
  assert.equal(check(),0);
  fs.unlinkSync(file);
  assert.equal(check(),0);
  const outside=path.join(root,'unrelated.txt');
  fs.writeFileSync(outside,'test-only synthetic component result for ZT-41 refusal-audit');
  try {fs.symlinkSync(outside,file);} catch (err) {
    if (err.code === 'EPERM' && process.platform === 'win32') return;
    throw err;
  }
  assert.equal(check(),0);
});

test('supplemental revocation evidence requires retry and recovery independently of main rows', async t => {
  const {groups, template, inspect} = await load();
  const root = scratch(t);
  const r = example(root,groups,template(),'ZT-51');
  const initial = inspect([r],root,commit,digest);
  assert.equal(initial.totals.shared.reviewableRows,1);
  assert.equal(initial.totals.application.reviewableRows,0);
  delete r.proof['successful-retry'];
  delete r.proof.recovery;
  const row = inspect([r],root,commit,digest).checks.find(c => c.ids.includes('ZT-51'));
  assert.ok(row.issues.some(v=>v.includes('successful-retry')));
  assert.ok(row.issues.some(v=>v.includes('recovery')));
});

test('CLI emits a blank inventory and returns distinct incomplete and malformed exits without echoing inputs', t => {
  const root=scratch(t);
  const invoke = (...args) => spawnSync(process.execPath,[script,...args],{cwd:root,encoding:'utf8'});
  const blank=invoke('--template');
  assert.equal(blank.status,0,blank.stderr);
  const records=JSON.parse(blank.stdout);
  assert.equal(records.length,28);
  const file=path.join(root,'review.json');
  records[0].actual='private-note-never-echo';
  fs.writeFileSync(file,JSON.stringify(records));
  const result=invoke('--check',file,commit,digest);
  assert.equal(result.status,1);
  assert.equal(JSON.parse(result.stdout).totals.application.reviewableRows,0);
  assert.doesNotMatch(result.stdout+result.stderr,/private-note-never-echo/);
  fs.writeFileSync(file,'invalid-private-note-never-echo');
  const bad=invoke('--check',file,commit,digest);
  assert.equal(bad.status,2);
  assert.doesNotMatch(bad.stdout+bad.stderr,/private-note-never-echo/);
});

test('a complete synthetic packet remains a packaging result, with unknown requirements rejected', async t => {
  const {groups, template, inspect} = await load();
  const root = scratch(t);
  const records = template();
  for (const g of groups) example(root, groups, records, g.ids[0]);
  const packet = inspect(records,root,commit,digest);
  assert.equal(packet.complete,true);
  assert.equal(packet.totals.application.reviewableRows,21);
  assert.equal(packet.totals.shared.reviewableRows,9);
  assert.ok(packet.checks.every(r => r.status === 'reviewable'));
  assert.equal(inspect([...records,{ids:['ZT-999']}],root,commit,digest).complete,false);
});

test('a default week excludes stale observations while an explicit cutoff supports historical review', async t => {
  const {groups, template, inspect} = await load();
  const root = scratch(t);
  const r = example(root,groups,template(),'ZT-42');
  const check = since => inspect([r],root,commit,digest,since);
  r.observedAt = new Date(Date.now() - 8*86400000).toISOString();
  assert.equal(check().totals.application.reviewableRows,0);
  r.observedAt = '2020-05-01T10:00:00+02:00';
  const result = check('2020-05-01T08:00:00Z');
  assert.equal(result.since,'2020-05-01T08:00:00.000Z');
  assert.equal(result.totals.application.reviewableRows,2);
  assert.equal(check('2020-05-01T08:00:00.001Z').totals.application.reviewableRows,0);
  assert.throws(()=>check('2999-01-01T00:00:00Z'),/cutoff/);
  assert.throws(()=>check('2020-05-01T08:00:00'),/cutoff/);
  const file=path.join(root,'historical.json');
  fs.writeFileSync(file,JSON.stringify([r]));
  const invoke = since => spawnSync(process.execPath,[script,'--check',file,commit,digest,'--since',since],{encoding:'utf8'});
  const historical=invoke('2020-05-01T08:00:00Z');
  assert.equal(historical.status,1);
  assert.equal(JSON.parse(historical.stdout).totals.application.reviewableRows,2);
  assert.equal(invoke('not-a-cutoff').status,2);
});

test('tiny, padded and repeated attachments fail even with correct hashes', async t => {
  const {groups, template, inspect} = await load();
  const root = scratch(t);
  const r = example(root,groups,template(),'ZT-05');
  const dir = path.join(root, groups.find(g=>g.ids.includes('ZT-05')).directory);
  const check = () => inspect([r],root,commit,digest).checks.find(c=>c.ids.includes('ZT-05')).issues.join();
  const proof = r.proof.trust;
  for (const data of ['x','   '.repeat(33)+'xy','?'.repeat(65),Buffer.alloc(64)]) {
    fs.writeFileSync(path.join(dir,proof.file),data);
    proof.sha256=crypto.createHash('sha256').update(data).digest('hex');
    assert.match(check(),/trust: insufficient content/);
  }
  const other = r.proof.connection;
  fs.copyFileSync(path.join(dir,other.file),path.join(dir,proof.file));
  proof.sha256=other.sha256;
  assert.match(check(),/trust: duplicate content of connection/);
  r.proof.trust=other;
  assert.match(check(),/trust: duplicate content of connection/);
});

test('bad IDs report one-based record positions without echoing untrusted content', async t => {
  const {inspect} = await load();
  const input = [null, {}, {ids:[]}, {ids:['ZT-05','hidden-value']}, {ids:['ZT-05','ZT-05']}, {ids:[null]}];
  const result = inspect(input,scratch(t),commit,digest);
  assert.equal(result.malformed,true);
  assert.deepEqual(result.recordIssues.map(e=>e.record),[1,2,3,4,5,6]);
  assert.equal(result.recordIssues[3].position,2);
  assert.deepEqual(result.checks.find(c=>c.ids.includes('ZT-05')).records,[4,5]);
  assert.doesNotMatch(JSON.stringify(result),/hidden-value/);
});

test('a missing Annex or a missing required row reports a controlled error, including paired rows', async t => {
  const root = scratch(t);
  const copy = path.join(root,'scripts/application/evidence-check.mjs');
  const annex = path.join(root,'features/annex/annex-a.json');
  fs.mkdirSync(path.dirname(copy),{recursive:true});
  fs.mkdirSync(path.dirname(annex),{recursive:true});
  fs.copyFileSync(script,copy);
  const invoke = action => spawnSync(process.execPath,[copy,action],{encoding:'utf8'});
  const missing=invoke('--inventory');
  assert.equal(missing.status,2);
  assert.match(missing.stderr,/Annex A catalogue/);
  const original = JSON.parse(fs.readFileSync(path.resolve(path.dirname(script),'../../features/annex/annex-a.json'),'utf8'));
  for (const id of ['ZT-05','ZT-79']) {
    fs.writeFileSync(annex,JSON.stringify({rows:original.rows.filter(r=>r.id!==id)}));
    const result=invoke('--template');
    assert.equal(result.status,2);
    assert.equal(result.stdout,'');
    assert.equal(result.stderr.trim(),'Missing required Annex row '+id);
  }
  const module = await import(require('node:url').pathToFileURL(copy).href);
  assert.throws(()=>module.inspect([],root,commit,digest),/Missing required Annex row ZT-79/);
  assert.throws(()=>module.template(),/Missing required Annex row ZT-79/);
});

test('Zone A reports need distinct request IDs and cannot substitute for ZT-39 or ZT-74 service and UI proof',async t=>{
  const {groups,template,inspect}=await load();
  const root=scratch(t);
  for (const id of ['ZT-39','ZT-74']) {
    const row=example(root,groups,template(),id);
    const count=overrides=>inspect([{...row,...overrides}],root,commit,digest).totals.application.reviewableRows;
    assert.equal(count({}),1);
    for (const reportRequestIds of [null,{}, {beforeRevocation:'a'}, {beforeRevocation:'a',afterVerifiedRestore:' a '}])
      assert.equal(count({reportRequestIds}),0);
    for (const key of ['zone-a-report-record','ui',...(id==='ZT-39'?
      ['dynamic-registration','token','connector-pep','response','refusal-audit']:
      ['trusted-channel','registration-event','request-event','status-event'])]) {
      const proof={...row.proof};
      delete proof[key];
      assert.equal(count({proof}),0,key);
    }
  }
});
