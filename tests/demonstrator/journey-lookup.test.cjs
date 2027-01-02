'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const load = name => new Function('msg','flow',fs.readFileSync(
  path.join(__dirname,'../../flows/demonstrator',name+'.js'),'utf8'));
const samples = load('journey-sample-fixtures');
const journey = load('journey-engine');

function start(scenario) {
  const values = new Map();
  const flow = {get:key=>values.get(key),set:(key,value)=>values.set(key,value)};
  const msg = samples({type:'start',data:{scenario,commandId:'lookup'},
    req:{facis:{userId:'review',role:'ztd-operator',scope:'oidc-review'}}},flow);
  const {payload} = journey(msg,flow);
  return {payload,state:values.get('journeyStates')?.review};
}

test('Inherited names and coerced keys immediately return INVALID_SCENARIO without starting a run',()=>{
  for (const id of ['constructor','__proto__','toString','valueOf','hasOwnProperty',['atlas-successful-call']]) {
    const {payload,state} = start(id);
    assert.equal(payload.ok,false);
    assert.equal(payload.error.code,'INVALID_SCENARIO');
    assert.equal(state,undefined);
  }
});

test('Own fixture names and sample aliases still resolve',()=>{
  for (const [id,expected] of [['atlas-successful-call','atlas-successful-call'],['success','successful-access'],['revoked','revoked-credential']]) {
    const {payload,state} = start(id);
    assert.equal(payload.ok,true);
    assert.equal(state.scenario,expected);
  }
});
