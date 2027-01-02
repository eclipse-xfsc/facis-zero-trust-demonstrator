'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const {execFileSync} = require('node:child_process');

test('standalone sources, tab exports and install bundle have identical bindings', () => {
  const script = path.resolve(__dirname, '../../scripts/application/sync-flows.mjs');
  const result = execFileSync(process.execPath,[script,'--check'],{encoding:'utf8'});
  assert.match(result, /nodes checked, 0 files updated/);
});
