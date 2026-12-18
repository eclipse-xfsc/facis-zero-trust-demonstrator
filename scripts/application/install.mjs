import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
const moduleFile = fs.realpathSync(new URL(import.meta.url));
const digest = b => crypto.createHash('sha256').update(b).digest('hex');
const fail = code => { throw new Error(code); };
const releaseDirectory = path.resolve(path.dirname(moduleFile), '../..');
const assets = ['index.html','index.css','index.js','vendor/vue.global.js','vendor/LICENSE.vue',
  'assets/Facis-logo.svg','assets/favicon-32x32.png','assets/favicon-192x192.png','assets/apple-touch-icon-180x180.png'];
export function releaseAssets(releaseRoot = releaseDirectory) {
  return assets.map(name => {
    const source = fs.readFileSync(path.join(releaseRoot,'ui/demonstrator/src',name));
    if (!source.length || source.length > 2 * 1024 * 1024) fail('INSTALL_ASSET_INVALID');
    return [name,source];
  });
}
export function applicationOrigin(config) {
  const origin = config.origin;
  let u;
  try { u = new URL(origin); } catch { fail('INSTALL_IDENTITY_CONFIG_INVALID'); }
  if (u.protocol !== 'https:' || u.origin !== origin) fail('INSTALL_IDENTITY_CONFIG_INVALID');
  return origin;
}
function applicationIssuer(config) {
  const issuer = config.issuer;
  let u;
  try { u = new URL(issuer); } catch { fail('INSTALL_IDENTITY_CONFIG_INVALID'); }
  // Compare exactly as OIDC does, including default ports, dot segments and empty query/fragment delimiters.
  if (u.protocol !== 'https:' || issuer !== u.origin + u.pathname ||
      !/^\/realms\/[A-Za-z0-9._-]+$/.test(u.pathname)) fail('INSTALL_IDENTITY_CONFIG_INVALID');
  return issuer;
}
function validFlowName(name) {
  return typeof name === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]*\.json$/.test(name) && !/cred/i.test(name);
}
function safeTarget(root, name) {
  const target = path.resolve(root, name);
  if (!target.startsWith(root + path.sep)) fail('INSTALL_PATH_INVALID');
  let p = target;
  // The host may alias an ancestor (e.g. /var). The user directory and its contents must be real paths.
  while (true) {
    if (fs.lstatSync(p, {throwIfNoEntry:false})?.isSymbolicLink()) fail('INSTALL_SYMLINK_REFUSED');
    if (p === root) break;
    p = path.dirname(p);
  }
  return target;
}
function atomic(file, bytes) {
  fs.mkdirSync(path.dirname(file), {recursive:true, mode:0o700});
  const temp = file + '.facis-' + crypto.randomUUID();
  try { fs.writeFileSync(temp, bytes, {mode:0o600, flag:'wx'}); fs.renameSync(temp, file); }
  finally { if (fs.existsSync(temp)) fs.unlinkSync(temp); }
}
function acquireLock(root) {
  const lock = safeTarget(root,'.facis-install-lock');
  try { fs.mkdirSync(lock,{mode:0o700}); }
  catch (error) { fail(error.code === 'EEXIST' ? 'INSTALL_LOCKED' : 'INSTALL_LOCK_FAILED'); }
  return lock;
}
// Leave this marker in place after an interruption. Only a verified owner can retire a stale lock.
const pendingPath = root => safeTarget(root,'.facis-install-pending.json');
function beginPending(root,backup,journal) {
  const file = pendingPath(root);
  if (fs.existsSync(file)) fail('INSTALL_RECOVERY_REQUIRED');
  atomic(file,Buffer.from(JSON.stringify({backup,journalHash:digest(journal)}) + '\n'));
}
function endPending(root) {
  try { fs.unlinkSync(pendingPath(root)); } catch { fail('INSTALL_RECOVERY_REQUIRED'); }
}
function nodes(raw) {
  const values = JSON.parse(raw);
  if (!Array.isArray(values) || values.some(n => !n || typeof n.id !== 'string' || !n.id || typeof n.type !== 'string')) fail('INSTALL_FLOWS_INVALID');
  if (new Set(values.map(n => n.id)).size !== values.length) fail('INSTALL_DUPLICATE_ID');
  return values;
}
function checkRoutes(merged) {
  const byId = new Map(merged.map(n => [n.id,n]));
  const disabled = node => node?.d === true || node?.disabled === true;
  const inactive = node => {
    if (disabled(node) || disabled(byId.get(node.z))) return true;
    const seen = new Set();
    for (let group = node.g; group && !seen.has(group); group = byId.get(group)?.g) {
      if (disabled(byId.get(group))) return true;
      seen.add(group);
    }
    return false;
  };
  const conflicts = [];
  const routes = [];
  for (const n of merged) {
    if (n.type !== 'http in' && n.type !== 'uibuilder') continue;
    // Both use the same HTTP root. Compare literal paths case-insensitively with optional trailing slash.
    const url = path.posix.normalize('/' + String(n.url ?? '').trim()).replace(/\/+$/,'').toLowerCase() || '/';
    const mount = n.type === 'uibuilder';
    const method = String(n.method || 'get').toLowerCase();
    const off = inactive(n);
    for (const other of routes) {
      const overlap = other.url === url || (mount && other.url.startsWith(url === '/' ? '/' : url + '/')) ||
        (other.mount && url.startsWith(other.url === '/' ? '/' : other.url + '/'));
      if (!overlap) continue;
      if (mount || other.mount) {
        if (!(mount && other.mount) && !['get','head'].includes(mount ? other.method : method)) continue;
      } else if (method !== other.method) continue;
      if (!off && !other.off) fail('INSTALL_ROUTE_COLLISION');
      conflicts.push({ids:[other.id,n.id],disabledIds:[...(other.off ? [other.id] : []),...(off ? [n.id] : [])]});
    }
    routes.push({id:n.id,url,mount,method,off});
  }
  return conflicts;
}
function reviewNodes(previous, merged, manifest) {
  const before = new Map(previous.map(node => [node.id,node]));
  const after = new Map(merged.map(node => [node.id,node]));
  const added = merged.filter(node => !before.has(node.id));
  const removed = previous.filter(node => !after.has(node.id));
  const replaced = [];
  for (const node of merged) {
    const old = before.get(node.id);
    if (!old || isDeepStrictEqual(old,node)) continue;
    const fields = [...new Set([...Object.keys(old),...Object.keys(node)])]
      .filter(field => !isDeepStrictEqual(old[field],node[field]));
    replaced.push({id:node.id,fields,before:old,after:node});
  }
  const existingRoutes = previous.filter(node => ['http in','uibuilder'].includes(node.type))
    .map(({id,type,method,url,z}) => ({id,type,method,url,z}));
  return {existingManifest:manifest,existingRoutes,added,replaced,removed};
}
export function install(config, {releaseRoot = releaseDirectory,
  apply = false, runtimeStopped = false, nodeDiff = false, initialize = false} = {}) {
  if (apply && nodeDiff) fail('INSTALL_USAGE');
  if (Object.keys(config).some(k => !['userDir','flowsFile','origin','issuer'].includes(k))) fail('INSTALL_CONFIG_INVALID');
  if (typeof config.userDir !== 'string' || !path.isAbsolute(config.userDir)) fail('INSTALL_PATH_INVALID');
  const root = path.resolve(config.userDir);
  if (root === path.parse(root).root) fail('INSTALL_PATH_INVALID');
  if (!['origin','issuer'].every(key => Object.hasOwn(config,key) && typeof config[key] === 'string'))
    fail('INSTALL_IDENTITY_CONFIG_INVALID');
  const origin = applicationOrigin(config);
  const issuer = applicationIssuer(config);
  const flowName = config.flowsFile ?? 'flows.json';
  if (!validFlowName(flowName)) fail('INSTALL_PATH_INVALID');
  const flowPath = safeTarget(root, flowName);
  const manifestPath = safeTarget(root, '.facis-application.json');
  const prepare = () => prepareInstallation(root, flowPath, manifestPath, releaseRoot, origin, issuer, nodeDiff, initialize);
  if (apply && fs.existsSync(safeTarget(root,'.facis-install-lock'))) fail('INSTALL_LOCKED');
  const plan = prepare();
  if (!apply || !plan.changed.length) return plan.result;
  if (!runtimeStopped) fail('INSTALL_RUNTIME_MUST_BE_STOPPED');
  fs.mkdirSync(root,{recursive:true,mode:0o700});
  const lock = acquireLock(root);
  try {
    // A previous installer or rollback may have finished between the plan and the lock.
    const {changed,result} = prepare();
    return changed.length ? applyChanges(root,changed,result,flowName) : result;
  } finally { fs.rmdirSync(lock); }
}
function prepareInstallation(root, flowPath, manifestPath, releaseRoot, origin, issuer, nodeDiff, initialize) {
  // Recheck the previously resolved paths after obtaining the writer lock.
  safeTarget(root,flowPath);
  safeTarget(root,manifestPath);
  if (fs.existsSync(pendingPath(root))) fail('INSTALL_RECOVERY_REQUIRED');
  const exists = fs.existsSync(flowPath);
  if (exists && initialize) fail('INSTALL_INITIALIZE_NOT_EMPTY');
  if (!exists) {
    if (!initialize) fail('INSTALL_FLOWS_MISSING');
    if (fs.existsSync(root) && fs.readdirSync(root).some(name => name !== '.facis-install-lock')) {
      fail('INSTALL_INITIALIZE_NOT_EMPTY');
    }
  }
  const incoming = nodes(fs.readFileSync(path.join(releaseRoot,'flows/demonstrator/current-facis-flows.json')));
  const previous = exists ? nodes(fs.readFileSync(flowPath)) : [];
  const engine = incoming.find(n => n.id === 'facis-native-identity-engine');
  if (!engine || !engine.initialize.includes("const ISSUER = '") || !engine.initialize.includes("const ORIGIN = '")) fail('INSTALL_IDENTITY_SOURCE_INVALID');
  engine.initialize = engine.initialize.replace(/^const ISSUER = .*;$/m, () => 'const ISSUER = ' + JSON.stringify(issuer) + ';')
    .replace(/^const ORIGIN = .*;$/m, () => 'const ORIGIN = ' + JSON.stringify(origin) + ';');
  // Runtime coordinates /dev/ and the registered Keycloak URLs. No credentials/settings are edited here.
  const uiInstaller = incoming.find(n => n.id === 'facis-native-ui-files');
  if (uiInstaller) uiInstaller.func = uiInstaller.func.replace("const destinationRoot = '/data/uibuilder/facis-demo/src';",
    'const destinationRoot = ' + JSON.stringify(safeTarget(root,'uibuilder/facis-demo/src')) + ';');
  const ids = new Set(incoming.map(n => n.id));
  for (const existing of previous) {
    const replacement = incoming.find(n => n.id === existing.id);
    if (replacement && (existing.type !== replacement.type || existing.z !== replacement.z)) fail('INSTALL_ID_COLLISION');
  }
  const oldManifest = fs.existsSync(manifestPath) ? JSON.parse(fs.readFileSync(manifestPath)) : null;
  const removed = new Set(oldManifest?.managedIds || []);
  const merged = [...previous.filter(n => !ids.has(n.id) && !removed.has(n.id)), ...incoming];
  const disabledRouteConflicts = checkRoutes(merged);
  const desired = new Map();
  for (const [name,source] of releaseAssets(releaseRoot)) {
    desired.set(safeTarget(root,'uibuilder/facis-demo/src/' + name), source);
  }
  desired.set(flowPath, Buffer.from(JSON.stringify(merged,null,2) + '\n'));
  const revision = digest(Buffer.concat([...desired].map(([p,b]) => Buffer.from(path.relative(root,p) + ':' + digest(b) + '\n'))));
  desired.set(manifestPath, Buffer.from(JSON.stringify({version:1,revision,managedIds:[...ids],origin,issuer},null,2)+'\n'));
  const changed = [...desired].filter(([p,b]) => !fs.existsSync(p) || !fs.readFileSync(p).equals(b));
  const result = {revision, changed:changed.map(([p]) => path.relative(root,p)), applied:false,
    callback:origin + '/dev/ztd/oidc/callback', ui:origin + '/dev/facis-demo/',disabledRouteConflicts};
  if (nodeDiff) result.nodeDiff = reviewNodes(previous, merged, oldManifest);
  return {changed,result};
}
function applyChanges(root, changed, result, flowName) {
  const backupName = '.facis-backups/' + Date.now() + '-' + crypto.randomUUID();
  const backup = safeTarget(root,backupName);
  const journal = [];
  const written = [];
  fs.mkdirSync(backup,{recursive:true,mode:0o700});
  for (const [p,b] of changed) {
    const exists = fs.existsSync(p), index = journal.length;
    const prior = exists ? fs.readFileSync(p) : null;
    if (exists) fs.writeFileSync(path.join(backup,String(index)),prior,{mode:0o600,flag:'wx'});
    journal.push({path:path.relative(root,p), existed:exists, installedHash:digest(b), backup:String(index),
      priorHash:exists ? digest(prior) : null});
  }
  const journalBytes = Buffer.from(JSON.stringify({version:2,root,flowName,files:journal},null,2));
  atomic(path.join(backup,'journal.json'),journalBytes);
  beginPending(root,backupName,journalBytes);
  try {
    for (const [index,[p,b]] of changed.entries()) {
      atomic(p,b);
      written.push(journal[index]);
    }
  } catch (error) {
    let failed = false;
    for (const e of written.reverse()) {
      try {
        const p = safeTarget(root,e.path);
        if (e.existed) {
          const prior = fs.readFileSync(safeTarget(backup,e.backup));
          if (digest(prior) !== e.priorHash) fail('INSTALL_BACKUP_INVALID');
          atomic(p,prior);
        } else if (fs.existsSync(p)) fs.unlinkSync(p);
      } catch { failed = true; }
    }
    if (failed) fail('INSTALL_VOLUME_RECOVERY_REQUIRED');
    endPending(root);
    throw error;
  }
  endPending(root);
  result.applied = true; result.backup = backupName;
  return result;
}
export function rollback(root, backupName, {runtimeStopped = false, flowsFile, resumeInterrupted = false} = {}) {
  if (typeof root !== 'string' || !path.isAbsolute(root)) fail('INSTALL_PATH_INVALID');
  root = path.resolve(root);
  if (root === path.parse(root).root) fail('INSTALL_PATH_INVALID');
  if (!runtimeStopped) fail('INSTALL_RUNTIME_MUST_BE_STOPPED');
  if (typeof backupName === 'string') backupName = backupName.split(path.sep).join('/');
  if (typeof backupName !== 'string' || !/^\.facis-backups\/[0-9]+-[a-f0-9-]+$/.test(backupName)) fail('INSTALL_BACKUP_INVALID');
  const lock = acquireLock(root);
  try {
    const marker = pendingPath(root);
    if (fs.existsSync(marker) && !resumeInterrupted) fail('INSTALL_RECOVERY_REQUIRED');
    if (resumeInterrupted && !fs.existsSync(marker)) fail('INSTALL_RECOVERY_INVALID');
    const pending = resumeInterrupted && JSON.parse(fs.readFileSync(marker));
    if (resumeInterrupted && pending?.backup !== backupName) fail('INSTALL_RECOVERY_INVALID');
    const backup = safeTarget(root,backupName);
    const journalBytes = fs.readFileSync(safeTarget(backup,'journal.json'));
    if (resumeInterrupted && pending.journalHash !== digest(journalBytes)) fail('INSTALL_RECOVERY_INVALID');
    const journal = JSON.parse(journalBytes);
    // Older releases did not record hashes for the pre-install files.
    const legacy = journal.version === undefined;
    if (legacy && resumeInterrupted) fail('INSTALL_RECOVERY_INVALID');
    const flowName = flowsFile ?? journal.flowName ?? 'flows.json';
    if (journal.root !== root || !validFlowName(flowName) || (!legacy && (journal.version !== 2 ||
        flowName !== journal.flowName)) || !Array.isArray(journal.files) || !journal.files.length) fail('INSTALL_BACKUP_INVALID');
    const allowed = new Set([flowName,'.facis-application.json',...assets.map(name => path.join('uibuilder/facis-demo/src',name))]);
    // Preload both sides before changing any file. A failed write can be undone and retried.
    const files = journal.files.map((e,i) => {
      if (!e || !allowed.delete(e.path) || e.backup !== String(i) || typeof e.existed !== 'boolean') fail('INSTALL_BACKUP_INVALID');
      const p = safeTarget(root,e.path);
      const prior = e.existed ? fs.readFileSync(safeTarget(backup,e.backup)) : null;
      if (!legacy && e.priorHash !== (e.existed ? digest(prior) : null)) fail('INSTALL_BACKUP_INVALID');
      const installed = fs.existsSync(p) ? fs.readFileSync(p) : null;
      // Only an unfinished, hash-bound transaction can contain a mix of the two known states.
      if (resumeInterrupted && (prior === null ? installed === null : installed?.equals(prior))) return null;
      if (installed === null || digest(installed) !== e.installedHash) fail('INSTALL_ROLLBACK_CONFLICT');
      return {p,installed,prior};
    }).filter(Boolean);
    const restored = [];
    if (!resumeInterrupted) beginPending(root,backupName,journalBytes);
    try {
      for (const f of files.reverse()) {
        if (f.prior !== null) atomic(f.p,f.prior); else fs.unlinkSync(f.p);
        restored.push(f);
      }
    } catch (error) {
      let failed = false;
      for (const f of restored.reverse()) {
        try { atomic(f.p,f.installed); } catch { failed = true; }
      }
      if (failed) fail('INSTALL_VOLUME_RECOVERY_REQUIRED');
      if (!resumeInterrupted) endPending(root);
      throw error;
    }
    endPending(root);
    return {rolledBack:true};
  } finally { fs.rmdirSync(lock); }
}
// Older Node releases lack import.meta.main. Stdin has no file to resolve.
const entry = process.argv[1];
if (import.meta.main ?? (entry && entry !== '-' && fs.existsSync(entry) && fs.realpathSync(entry) === moduleFile)) {
  try {
    const args = process.argv.slice(2), action = args.shift();
    if (!['plan','apply','rollback'].includes(action)) fail('INSTALL_USAGE');
    const configFile = args.shift();
    const stopped = args.includes('--runtime-stopped');
    const nodeDiff = args.includes('--node-diff');
    const initialize = args.includes('--initialize');
    const resumeInterrupted = args.includes('--resume-interrupted');
    const backups = args.filter(a => a.startsWith('--backup='));
    const allowed = {plan:['--node-diff','--initialize'],apply:['--runtime-stopped','--initialize'],
      rollback:['--runtime-stopped','--resume-interrupted',...backups]};
    if (!configFile || new Set(args).size !== args.length || args.some(a => !allowed[action].includes(a)) ||
        (action === 'rollback' && (backups.length !== 1 || !backups[0].slice(9)))) fail('INSTALL_USAGE');
    const config = JSON.parse(fs.readFileSync(configFile,'utf8'));
    const result = action === 'rollback' ? rollback(config.userDir,backups[0].slice(9),
      {runtimeStopped:stopped,flowsFile:config.flowsFile,resumeInterrupted}) :
      install(config,{apply:action === 'apply',runtimeStopped:stopped,nodeDiff,initialize});
    console.log(JSON.stringify(result));
  } catch (error) {
    console.error(JSON.stringify({ok:false,code:/^INSTALL_[A-Z_]+$/.test(error.message)?error.message:'INSTALL_FAILED'}));
    process.exitCode = 1;
  }
}
