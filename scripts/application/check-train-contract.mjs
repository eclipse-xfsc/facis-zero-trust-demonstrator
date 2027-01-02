// Offline compatibility check only. No cluster, publisher, PR or credentials.
import fs from 'node:fs';
import {randomUUID} from 'node:crypto';
import assert from 'node:assert/strict';
import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';
import {createGovernedConfig} from '../../flows/demonstrator/governed-config.js';

const root = new URL('../../docs/contracts/',import.meta.url);
const file = name => new URL(name,root);
const read = name => JSON.parse(fs.readFileSync(file(name),'utf8'));
const change = read('if06-config-change.v1.schema.json');
const ajv = new Ajv2020({strict:true,strictTypes:false,strictRequired:false,allowUnionTypes:true});
addFormats(ajv);
const issuer = change.properties.kind.enum.includes('issuer');
const list = issuer && ajv.compile(read('train-trust-list.v1.schema.json'));
const schema = ajv.compile(change);
const checked = item => assert.ok(schema(item),ajv.errorsText(schema.errors));
const actor = {role:'ztd-operator',claims:{preferred_username:'example-operator'}};
const identity = {framework:'trust.example.invalid',uuid:randomUUID()};
const zone = key => ({kind:'trust-zone',target:key,payload:{zone:key}});
const baseline = zone('zone-a');
let current = baseline, revision = '123abcd'.padEnd(40,'0'), pending, submissions = 0, locked = false;
const info = change_id => ({change_id,pr_url:'https://github.com/example/project/pull/'+submissions});
const provider = {
  async validate(item) {
    checked(item);
    return {...identity,baseline:current,baseRevision:revision,json_schema:true,shacl:true};
  },
  async submit(item,context) {
    checked(item);
    assert.deepEqual(context.baseline,current);
    assert.equal(context.baseRevision,revision);
    submissions++;
    pending = item;
    return info(item.change_id);
  },
  async status(id) {
    assert.equal(pending.change_id,id);
    revision = ('123abc'+submissions).padEnd(40,'0');
    current = zone(pending.target);
    return {...info(id),status:'published',receipt:{change_id:id,revision,...identity}};
  },
  async readBack() {return {effective:current,...identity};}
};
let issuerReachedValidator = false;
const flow = createGovernedConfig({provider,randomUUID,fixtureOnly:true,
  validate(input) {
    if (input.kind === 'issuer') issuerReachedValidator=true;
    else assert.deepEqual(input,zone(input.target));
    return input;
  },
  beginPublication() {
    assert.equal(locked,false);
    locked=true;
    return () => {locked=false;};
  }});
const command = async (type,data) => {
  const result = await flow.command(type,data,actor);
  assert.ok(result.data?.change,result.code);
  checked(result.data.change);
  return result.data;
};
const proposal = await command('config-submit',zone('zone-b'));
const id = {change_id:proposal.change.change_id};
assert.equal((await command('config-status',id)).progress,'verified');
assert.deepEqual(current,zone('zone-b'));
const revert = await command('config-revert',id);
assert.equal(revert.reverts,id.change_id);
assert.equal((await command('config-status',{change_id:revert.change.change_id})).progress,'rolled-back');
assert.deepEqual(current,baseline);
assert.equal(locked,false);
assert.equal(submissions,2);

let issuerFixtures = 0;
if (issuer) {
  const folder='fixtures/if06-config-change.v1/';
  for (const name of fs.readdirSync(file(folder)).filter(n=>/^(in)?valid-issuer-.*\.json$/.test(n))) {
    assert.equal(schema(read(folder+name)),name.startsWith('valid-'),name);
    issuerFixtures++;
  }
  assert.ok(issuerFixtures>0);
  // Model the candidate's reversible suspend/update semantics in memory only.
  const before = read('fixtures/train-trust-list.v1/valid-two-issuers.json');
  assert.ok(list(before));
  const copy = structuredClone(before);
  const original = before.issuers[0];
  assert.notEqual(original.status,'suspended');
  const draft = (operation,entry) => ({change_id:randomUUID(),requested_by:actor.claims.preferred_username,
    phase:'preview',kind:'issuer',target:before.framework,payload:{operation,issuer:entry}});
  const suspend = draft('suspend',{id:original.id});
  checked(suspend);
  const {kind,target,payload} = suspend;
  assert.equal((await flow.command('config-submit',{kind,target,payload},actor)).status,400);
  assert.equal(issuerReachedValidator,false);
  assert.equal(submissions,2);
  copy.issuers[0].status = 'suspended';
  assert.ok(list(copy));
  const restore = draft('update',structuredClone(original));
  checked(restore);
  copy.issuers[0] = restore.payload.issuer;
  assert.ok(list(copy));
  assert.deepEqual(copy,before);
}
console.log(JSON.stringify({offline:true,zone:'verified-and-rolled-back',issuerSchema:issuer,
  issuerFixtures,issuerModel:issuer ? 'restored' : 'absent',issuerWritesEnabled:false,liveProviderTested:false}));
