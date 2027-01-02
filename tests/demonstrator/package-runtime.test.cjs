const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {spawnSync} = require('node:child_process');
const {createHash} = require('node:crypto');

const script = 'scripts/application/package-runtime.mjs';
const names = ['scenario-runtime.cjs','scenario-step-client.mjs','scenario-audit.cjs','governed-journal.cjs'];

function setup(t) {
  const parent = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'ztd-stage-'));
  t.after(() => fs.rmSync(parent, {recursive:true, force:true}));
  const target = path.join(parent, 'runtime');
  const release = path.join(parent, 'release');
  const source = path.join(release, 'flows/demonstrator');
  fs.mkdirSync(source, {recursive:true});
  fs.mkdirSync(path.join(release, 'scripts/application'), {recursive:true});
  fs.copyFileSync(path.resolve(__dirname, '../..', script), path.join(release, script));
  for (const name of names) fs.writeFileSync(path.join(source, name), "throw Error('never load " + name + "');\n");
  fs.writeFileSync(path.join(source, 'local.json'), 'local fixture');
  function run(...args) {
    const result = spawnSync(process.execPath, [script, ...args], {cwd:release, encoding:'utf8', windowsHide:true});
    assert.ifError(result.error);
    return result;
  }
  function refuse(...args) {
    const result = run(...args);
    assert.equal(result.status, 1, result.stdout);
    assert.match(result.stderr.trim(), /^RUNTIME_[A-Z_]+$/);
    assert.equal(result.stdout, '');
    return result.stderr.trim();
  }
  function ok(...args) {
    const result = run(...args);
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
  }
  return {parent, target, release, source, ok, refuse};
}

test('stage copies only the reviewed modules, without running it, and verify reproduces the release hashes', t => {
  const {source, target, ok} = setup(t);
  const files = names.map(name => {
    const bytes = fs.readFileSync(path.join(source, name));
    return {name, size:bytes.length, sha256:createHash('sha256').update(bytes).digest('hex')};
  });
  assert.deepEqual(ok('stage', target), {action:'stage', activated:false, files});
  assert.deepEqual(fs.readdirSync(target).sort(), [...names].sort());
  assert.deepEqual(ok('verify', target), {action:'verify', activated:false, files});
  if (process.platform !== 'win32') {
    assert.equal(fs.statSync(target).mode & 0o777, 0o700);
    for (const name of names) assert.equal(fs.statSync(path.join(target, name)).mode & 0o777, 0o600);
  }
});

test('missing source, invalid arguments and unsafe destinations leave no staged files', t => {
  const {release, parent, target, source, refuse} = setup(t);
  refuse('verify', target);
  refuse('stage');
  refuse('stage', target, 'extra');
  refuse('activate', target);
  refuse('stage', 'relative');
  refuse('stage', path.join(release, 'runtime'));
  refuse('stage', parent + path.sep + '..' + path.sep + 'runtime');
  refuse('stage', path.join(parent, 'uibuilder'));
  refuse('stage', path.join(parent, 'missing', 'runtime'));
  fs.unlinkSync(path.join(source, names[1]));
  refuse('stage', target);
  assert.deepEqual(fs.readdirSync(parent), ['release']);
});

test('existing directories and managed settings remain untouched', t => {
  const {parent, target, refuse} = setup(t);
  fs.mkdirSync(target, {mode:0o700});
  const settings = path.join(target, 'settings.js');
  fs.writeFileSync(settings, 'preserve');
  assert.equal(refuse('stage', target), 'RUNTIME_TARGET_EXISTS');
  assert.equal(refuse('stage', path.join(target, 'private')), 'RUNTIME_MANAGED_DIRECTORY');
  assert.deepEqual(fs.readdirSync(target), ['settings.js']);
  assert.equal(fs.readFileSync(settings, 'utf8'), 'preserve');
  assert.deepEqual(fs.readdirSync(parent).sort(), ['release','runtime']);
});

test('verify detects changed bytes, extra files and missing files without repairing them', t => {
  const {target, ok, refuse} = setup(t);
  ok('stage', target);
  const file = path.join(target, names[0]);
  fs.appendFileSync(file, 'changed');
  assert.equal(refuse('verify', target), 'RUNTIME_HASH_MISMATCH');
  assert.match(fs.readFileSync(file, 'utf8'), /changed$/);
  const extra = path.join(target, 'extra');
  fs.writeFileSync(extra, 'preserve');
  assert.equal(refuse('verify', target), 'RUNTIME_FILE_SET');
  assert.equal(fs.readFileSync(extra, 'utf8'), 'preserve');
  fs.unlinkSync(extra);
  fs.unlinkSync(file);
  assert.equal(refuse('verify', target), 'RUNTIME_FILE_SET');
  assert.equal(fs.existsSync(file), false);
});

test('stage and verify reject linked directories and substituted files', t => {
  const {parent, target, source, ok, refuse} = setup(t);
  const alias = path.join(parent, 'alias');
  const type = process.platform === 'win32' ? 'junction' : 'dir';
  const real = path.join(parent, 'real');
  fs.mkdirSync(real, {mode:0o700});
  fs.symlinkSync(real, alias, type);
  refuse('stage', path.join(alias, 'runtime'));
  assert.deepEqual(fs.readdirSync(real), []);
  ok('stage', target);
  const link = path.join(parent, 'link');
  fs.symlinkSync(target, link, type);
  refuse('verify', link);
  const file = path.join(target, names[0]);
  fs.unlinkSync(file);
  const copy = path.join(parent, 'copy');
  fs.copyFileSync(path.join(source, names[0]), copy);
  fs.linkSync(copy, file);
  assert.equal(refuse('verify', target), 'RUNTIME_FILE_INVALID');
});

test('stage enforces platform-specific private path constraints', t => {
  const {parent, target, ok, refuse} = setup(t);
  if (process.platform === 'win32') {
    assert.equal(refuse('stage', target + ':stream'), 'RUNTIME_PATH_INVALID');
    assert.equal(refuse('stage', target + '.'), 'RUNTIME_PATH_INVALID');
    assert.equal(refuse('stage', path.toNamespacedPath(target)), 'RUNTIME_PATH_INVALID');
    assert.equal(fs.existsSync(target), false);
    return;
  }
  fs.chmodSync(parent, 0o755);
  assert.equal(refuse('stage', target), 'RUNTIME_PRIVATE_DIRECTORY_REQUIRED');
  assert.equal(fs.existsSync(target), false);
  fs.chmodSync(parent, 0o700);
  ok('stage', target);
  fs.chmodSync(path.join(target, names[1]), 0o644);
  assert.equal(refuse('verify', target), 'RUNTIME_FILE_PERMISSIONS');
});

test('the real release modules loads from an isolated directory without any provider', t => {
  const {target} = setup(t);
  const release = path.resolve(__dirname, '../..');
  for (const action of ['stage', 'verify']) {
    const result = spawnSync(process.execPath, [script, action, target], {cwd:release, encoding:'utf8', windowsHide:true});
    assert.equal(result.status, 0, result.stderr);
    assert.equal(JSON.parse(result.stdout).activated, false);
  }
  assert.equal(typeof require(path.join(target, 'scenario-runtime.cjs')), 'function');
});
