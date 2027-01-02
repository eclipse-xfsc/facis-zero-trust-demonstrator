'use strict';
// The UI's own IF-06 validator (validateConfigChange in the identity flow), for the scripts that act
// as the flow does: the command runner and the local consumer's value check. A deployment approves a
// real service for the participant backend alone; the local proof approves its own protected resource,
// whose cloud-api adapter it runs, and no other role.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const source = fs.readFileSync(path.join(__dirname, '../../flows/demonstrator/identity-on-start.js'), 'utf8');
const LOCAL_REAL = Object.freeze({'protected-resource':true});
const validate = new Function('nodeUrl', 'crypto', 'https', 'node', 'context', 'global', 'Buffer',
  source + '\nreturn validateConfigChange;')(require('node:url'), crypto, {}, {status() {}}, {}, {set() {}}, Buffer);
module.exports = Object.assign(d => validate(d, LOCAL_REAL), {LOCAL_REAL});
