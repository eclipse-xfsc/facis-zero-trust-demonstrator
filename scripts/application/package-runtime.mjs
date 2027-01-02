import {createHash} from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
const moduleFile = fs.realpathSync(new URL(import.meta.url));

const release = path.resolve(path.dirname(moduleFile),'../..');
const names = ['scenario-runtime.cjs', 'scenario-step-client.mjs','scenario-audit.cjs','governed-journal.cjs'];
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const fail = code => { throw new Error('RUNTIME_' + code); };
const stat = file => fs.lstatSync(file, {throwIfNoEntry:false});

function privateDirectory(dir) {
  const info = stat(dir);
  if (!info?.isDirectory()) fail('DIRECTORY_REQUIRED');
  if (process.platform !== 'win32' && (info.uid !== process.getuid() || (info.mode & 0o077))) {
    fail('PRIVATE_DIRECTORY_REQUIRED');
  }
}

function destination(input) {
  if (!path.isAbsolute(input) || input !== input.trim() || input.includes('\0')) fail('PATH_INVALID');
  const target = path.resolve(input);
  const {root} = path.parse(target);
  const relative = path.relative(release, target);
  if (target === root || (relative !== '..' && !relative.startsWith('..' + path.sep) &&
    !path.isAbsolute(relative))) fail('PATH_INVALID');
  if (process.platform === 'win32' && (!/^[a-z]:[\\/]/i.test(input) || input.slice(2).includes(':'))) {
    fail('PATH_INVALID');
  }
  const parts = input.slice(root.length).split(process.platform === 'win32' ? /[\\/]/ : '/');
  if (parts.some(p => !p || /[. ]$/.test(p) ||
    /^(?:\.git|\.node-red|node_modules|uibuilder|public|html|www|wwwroot)$/i.test(p))) fail('PATH_INVALID');
  // Walk top-down so an alias is rejected before looking inside its destination.
  let dir = root;
  for (const part of parts.slice(0, -1)) {
    dir = path.join(dir, part);
    if (!stat(dir)?.isDirectory()) fail('DIRECTORY_REQUIRED');
    if (['settings.js', 'flows.json', '.facis-application.json'].some(file => stat(path.join(dir, file)))) {
      fail('MANAGED_DIRECTORY');
    }
  }
  privateDirectory(path.dirname(target));
  return target;
}

function readFile(file, staged) {
  const info = stat(file);
  if (!info?.isFile() || info.nlink !== 1 || !info.size || info.size > 1024 * 1024) fail('FILE_INVALID');
  if (staged && process.platform !== 'win32' &&
    (info.uid !== process.getuid() || (info.mode & 0o177))) fail('FILE_PERMISSIONS');
  return fs.readFileSync(file);
}

function packageRuntime(action, input, ...extra) {
  if (!['stage','verify'].includes(action) || !input || extra.length) fail('USAGE');
  const target = destination(input);
  const source = path.join(release, 'flows/demonstrator');
  if (!stat(path.dirname(source))?.isDirectory() || !stat(source)?.isDirectory()) fail('SOURCE_INVALID');
  // Treat the reviewed release as the reference. Never evaluate modules or load host settings.
  const approved = names.map(name => ({name, bytes:readFile(path.join(source, name), false)}));
  if (action === 'stage') {
    if (stat(target)) fail('TARGET_EXISTS');
    fs.mkdirSync(target, {mode:0o700});
    for (const {name, bytes} of approved) {
      fs.writeFileSync(path.join(target, name), bytes, {flag:'wx', mode:0o600});
    }
  }
  privateDirectory(target);
  const entries = fs.readdirSync(target);
  if (entries.length !== names.length || names.some(name => !entries.includes(name))) fail('FILE_SET');
  const files = approved.map(({name, bytes}) => {
    const sha256 = digest(bytes);
    if (digest(readFile(path.join(target, name), true)) !== sha256) fail('HASH_MISMATCH');
    return {name, size:bytes.length, sha256};
  });
  return {action, activated:false, files};
}

// Older Node releases lack import.meta.main. Stdin has no file to resolve.
const entry = process.argv[1];
if (import.meta.main ?? (entry && entry !== '-' && fs.existsSync(entry) && fs.realpathSync(entry) === moduleFile)) {
  try {
    console.log(JSON.stringify(packageRuntime(...process.argv.slice(2))));
  } catch (error) {
    console.error(/^RUNTIME_[A-Z_]+$/.test(error.message) ? error.message : 'RUNTIME_IO_FAILURE');
    process.exitCode = 1;
  }
}
