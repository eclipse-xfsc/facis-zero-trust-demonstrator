'use strict';
// The running consumers of five IF-06 configuration classes on disposable local services, for the
// publisher (observe, receipts) and the reconciler (mapped, valid, apply). Local proof only.
// scripts/governed-config/local-up.sh prepares LOCAL_RUN (binaries, fixtures, certificates) and
// starts everything; then:  LOCAL_RUN=<dir> node local.cjs up|down|observe <kind> <target>
//
//   protected-resource  sample-report      which Resource serves the participant backends
//   participant-backend journey            which participant backend the journey entry calls
//   mock-replacement    protected-resource the Resource's adapter: mock (sample) or real (cloud-api)
//   attestation-procedure zone-a-zone-b    the attestation mode of the zone A / zone B test peers
//   dns-record          zone-a-trust-list  the URI record in the authoritative test zone zt80.test
//
// Every observation comes from the running services: the IF-01 events and request logs of the
// application services, the attested-channel records of the peers, and DNS answers.
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const crypto = require('node:crypto');
const {spawn, execFileSync} = require('node:child_process');
const validate = require('./validator.cjs');

const RUN = process.env.LOCAL_RUN;
if (!RUN || !path.isAbsolute(RUN)) throw Error('LOCAL_RUN must name the absolute run directory');
const at = (...p) => path.join(RUN, ...p);
const HERE = __dirname;
const DNS_CONTAINER = 'ztd-zt80-dns';
// Child processes get a minimal environment: never the proof's GitHub credential.
const BASE_ENV = {PATH:process.env.PATH, HOME:process.env.HOME};
const DOCKER_ENV = {...BASE_ENV, DOCKER_CONTEXT:process.env.DOCKER_CONTEXT || 'desktop-linux'};
// The report each responder returns for sample-report: a routing or adapter observation counts only
// for a successful answer carrying the responder's own report.
const REPORT = {'resource-a':'FACIS-SAMPLE-REPORT-001', 'resource-b':'FACIS-SAMPLE-REPORT-ALT-001', mock:'FACIS-SAMPLE-REPORT-001', real:'CLOUD-PULL-REQUESTS'};
const PORT = {'resource-a':18081, 'resource-b':18082, 'participant-a':18091, 'participant-b':18092, journey:18100,
  'atls-server':18110, 'cmcd-a':18121, 'cmcd-b':18122, 'stand-in':18443, dns:18153, resolver:18154};
const addr = name => `127.0.0.1:${PORT[name]}`;
const RECORD = '_scheme._trust.zone-a.zt80.test';
const TTL = 10;

// The settings this deployment consumes, with the value it starts from (the config branch baseline).
const SETTINGS = {
  'protected-resource/sample-report':{endpoint:'resource-a'},
  'participant-backend/journey':{backend:'participant-a'},
  'mock-replacement/protected-resource':{adapter:'mock'},
  'attestation-procedure/zone-a-zone-b':{mode:'mutual'},
  'dns-record/zone-a-trust-list':{uri:'https://trust-a.zt80.test/lists/zone-a.json'}
};
// The ZT-80 review policy: only these team members' approvals count, and a deployment configured
// with any other list is refused. The change each class makes in the proof (the revert restores SETTINGS).
const APPROVERS = Object.freeze(['lfortes-dev', 'rgomes-ui', 'blopes-atals']);
const approversFrom = env => {
  if (env !== undefined && env !== APPROVERS.join(',')) throw Error(`CFG-PUBLISHER-CONFIG: APPROVERS must be ${APPROVERS.join(',')}`);
  // The proof, the UI host and the evidence check know this list only: an exclusion that touches it is refused.
  const excluded = (process.env.EXCLUDED_REVIEWERS || '').split(',').map(x => x.trim().toLowerCase());
  if (APPROVERS.some(a => excluded.includes(a))) throw Error('CFG-PUBLISHER-CONFIG: EXCLUDED_REVIEWERS names an approver');
  return [...APPROVERS];
};
const CHANGES = {
  'protected-resource/sample-report':{endpoint:'resource-b'},
  'participant-backend/journey':{backend:'participant-b'},
  'mock-replacement/protected-resource':{adapter:'real'},
  'attestation-procedure/zone-a-zone-b':{mode:'server-side'},
  'dns-record/zone-a-trust-list':{uri:'https://trust-b.zt80.test/lists/zone-a.json'}
};
const RESTARTS = {'protected-resource':['participant-a', 'participant-b'], 'participant-backend':['journey'],
  'mock-replacement':['resource-a'], 'attestation-procedure':['atls-server'], 'dns-record':[]};
const desired = (kind, target) => {
  try { return JSON.parse(fs.readFileSync(at('desired', `${kind}-${target}.json`), 'utf8')); }
  catch (e) { if (e.code === 'ENOENT') return SETTINGS[`${kind}/${target}`]; throw e; }
};

// --- processes -------------------------------------------------------------------------------
const cloudReal = () => Boolean(process.env.CLOUD_TOKEN_FILE);   // a read-only GitHub token file: the provider itself
function service(name) {
  const bin = n => at('bin', n);
  const resource = {endpoint:desired('protected-resource', 'sample-report').endpoint};
  switch (name) {
  case 'resource-a': {
    const real = desired('mock-replacement', 'protected-resource').adapter === 'real';
    return [bin('protected-resource'), [], {PROTECTED_RESOURCE_ADDRESS:addr(name), IF01_SOURCE:'protected-resource-a',
      PROTECTED_RESOURCE_ADAPTER_MODE:real ? 'cloud-api' : 'sample',
      ...(real ? cloudReal() ? {PROTECTED_RESOURCE_CLOUD_TOKEN_FILE:process.env.CLOUD_TOKEN_FILE} :
        {PROTECTED_RESOURCE_CLOUD_TOKEN_FILE:at('cloud', 'token'), PROTECTED_RESOURCE_CLOUD_API_URL:`https://${addr('stand-in')}`,
          PROTECTED_RESOURCE_CLOUD_CA_FILE:at('cloud', 'ca.pem')} : {})}];
  }
  case 'resource-b':
    return [bin('protected-resource'), [], {PROTECTED_RESOURCE_ADDRESS:addr(name), IF01_SOURCE:'protected-resource-b',
      PROTECTED_RESOURCE_ADAPTER_MODE:'sample-alternative'}];
  case 'participant-a': case 'participant-b':
    return [bin('participant'), [], {PARTICIPANT_ADDRESS:addr(name), IF01_SOURCE:name, PARTICIPANT_ADAPTER_MODE:'http-sample',
      PARTICIPANT_RESOURCE_URL:`http://${addr(resource.endpoint)}`}];
  case 'journey':
    return [process.execPath, [path.join(HERE, 'journey.mjs')], {JOURNEY_ADDRESS:addr(name),
      JOURNEY_PARTICIPANT_URL:`http://${addr(desired('participant-backend', 'journey').backend)}`}];
  case 'cmcd-a': case 'cmcd-b':
    return [bin('cmcd'), ['--config', at('atls', `zone-${name.slice(-1)}`, 'cmcd.json')], {}];
  case 'atls-server':
    return [bin('atls-probe'), ['server', '--listen', addr(name), ...peer('a'), '--sessions', '0', '--accept-timeout', '0',
      '--attestation-mode', desired('attestation-procedure', 'zone-a-zone-b').mode, '--record', at('records', 'atls-server.json')], {}];
  case 'stand-in':
    return [process.execPath, [path.join(HERE, 'cloud-stand-in.mjs')], {STAND_IN_ADDRESS:addr(name),
      CERT:at('cloud', 'cert.pem'), KEY:at('cloud', 'key.pem'), TOKEN_FILE:at('cloud', 'token')}];
  }
  throw Error(`unknown service ${name}`);
}
// The zone's attested-channel material: zone A is the listener, zone B the dialer.
function peer(zone) {
  const other = zone === 'a' ? 'b' : 'a';
  return ['--cmcd', addr(`cmcd-${zone}`), '--cert', at('atls', `zone-${zone}`, 'cert.pem'), '--key', at('atls', `zone-${zone}`, 'key.pem'),
    '--ca', at('atls', 'zone-a', 'ca.pem'), '--ca', at('atls', 'zone-b', 'ca.pem'), '--peer-id', `spiffe://${other}/gateway`];
}
const SERVICES = ['cmcd-a', 'cmcd-b', 'stand-in', 'resource-a', 'resource-b', 'participant-a', 'participant-b', 'journey', 'atls-server'];

const sleep = ms => new Promise(r => setTimeout(r, ms));
const alive = pid => { try { process.kill(pid, 0); return true; } catch { return false; } };
const pidOf = name => { try { return Number(fs.readFileSync(at('pids', `${name}.pid`), 'utf8')); } catch { return 0; } };
const listening = port => new Promise(ok => {
  const s = net.connect(port, '127.0.0.1', () => { s.destroy(); ok(true); });
  s.on('error', () => ok(false));
});
async function stop(name) {
  const pid = pidOf(name);
  if (pid && alive(pid)) {
    process.kill(pid, 'SIGTERM');
    for (let i = 0; i < 50 && alive(pid); i++) await sleep(100);
    if (alive(pid)) process.kill(pid, 'SIGKILL');
  }
  fs.rmSync(at('pids', `${name}.pid`), {force:true});
}
async function start(name) {
  const [cmd, args, env] = service(name);
  if (name !== 'atls-server' && await listening(PORT[name])) throw Error(`${name}: port ${PORT[name]} is already in use`);
  fs.mkdirSync(at('pids'), {recursive:true}); fs.mkdirSync(at('logs'), {recursive:true}); fs.mkdirSync(at('records'), {recursive:true});
  const log = fs.openSync(at('logs', `${name}.log`), 'a');
  // The atls server listens before it is probed: its port is not probed, the record says when.
  if (name === 'atls-server') fs.rmSync(at('records', 'atls-server.json'), {force:true});
  const child = spawn(cmd, args, {cwd:RUN, env:{PATH:process.env.PATH, ...env}, detached:true, stdio:['ignore', log, log]});
  child.unref();
  fs.writeFileSync(at('pids', `${name}.pid`), String(child.pid));
  for (let i = 0; i < 100; i++) {
    if (!alive(child.pid)) throw Error(`${name} exited at start (logs/${name}.log)`);
    if (name === 'atls-server' ? fs.existsSync(at('records', 'atls-server.json')) && record('atls-server.json').listen_addr : await listening(PORT[name])) return;
    await sleep(100);
  }
  throw Error(`${name} did not come up`);
}
const restart = async name => { await stop(name); await start(name); };

// The attested-channel fixtures are disposable and short-lived (one hour): renew them, and restart
// the cmcd and the zone A peer on them, once they are older than 40 minutes. Deployment and setup
// only (apply, `local.cjs renew`); a read-back never restarts anything.
async function freshAtls() {
  if (Date.now() - fs.statSync(at('atls', 'fixtures.json')).mtimeMs < 40 * 60000) return;
  execFileSync('go', ['test', '-count=1', '-run', '^TestWriteFixtures$', './internal/atls/atlstest/'], {cwd:path.join(HERE, '../..'),
    timeout:120000, stdio:'ignore', env:{...BASE_ENV,
      ATLS_FIXTURE_DIR:at('atls'), ATLS_FIXTURE_CMCD_A:addr('cmcd-a'), ATLS_FIXTURE_CMCD_B:addr('cmcd-b')}});
  for (const name of ['cmcd-a', 'cmcd-b', 'atls-server']) await restart(name);
}

// --- DNS: CoreDNS serving the zone authoritatively (:53) and a caching resolver in front (:54) ----
function zone(serial, uri) {
  return `$ORIGIN zt80.test.\n@ 3600 IN SOA ns.zt80.test. hostmaster.zt80.test. ${serial} 7200 3600 1209600 ${TTL}\n` +
    `@ 3600 IN NS ns.zt80.test.\nns 3600 IN A 127.0.0.1\n${RECORD}. ${TTL} IN URI 10 1 "${uri}"\n`;
}
function writeZone(uri) {
  const file = at('dns', 'zt80.test.db');
  const prev = fs.existsSync(file) ? Number(/SOA \S+ \S+ (\d+)/.exec(fs.readFileSync(file, 'utf8'))[1]) : 0;
  fs.writeFileSync(file + '.tmp', zone(Math.max(prev + 1, Math.floor(Date.now() / 1000)), uri));
  fs.renameSync(file + '.tmp', file);
}
const docker = (...args) => execFileSync('docker', args, {env:DOCKER_ENV, encoding:'utf8', timeout:60000, stdio:['ignore', 'pipe', 'pipe']});
function dnsUp() {
  fs.mkdirSync(at('dns'), {recursive:true});
  fs.writeFileSync(at('dns', 'Corefile'), `zt80.test.:53 {\n  file /etc/coredns/zt80.test.db {\n    reload 1s\n  }\n  log\n}\n` +
    `.:54 {\n  forward . 127.0.0.1:53\n  cache 300\n  log\n}\n`);
  writeZone(desired('dns-record', 'zone-a-trust-list').uri);
  try { docker('rm', '-f', DNS_CONTAINER); } catch {}
  docker('run', '-d', '--name', DNS_CONTAINER, '-p', `127.0.0.1:${PORT.dns}:53/udp`, '-p', `127.0.0.1:${PORT.dns}:53/tcp`,
    '-p', `127.0.0.1:${PORT.resolver}:54/udp`, '-v', `${at('dns')}:/etc/coredns:ro`, 'coredns/coredns:1.12.1', '-conf', '/etc/coredns/Corefile');
}
// One URI query; returns {uri, ttl, aa, status} from dig's answer.
function dig(port, recurse) {
  const out = execFileSync('dig', ['@127.0.0.1', '-p', String(port), recurse ? '+rec' : '+norec', '+tries=1', '+time=2', RECORD, 'URI'],
    {encoding:'utf8', timeout:10000, env:BASE_ENV});
  const flags = /;; flags: ([a-z ]+);/.exec(out)?.[1].split(' ') || [];
  const answer = out.split('\n').find(l => l.startsWith(RECORD + '.') && /\sURI\s/.test(l));
  const m = answer && /\s(\d+)\s+IN\s+URI\s+\d+\s+\d+\s+"([^"]*)"/.exec(answer);
  return {status:/status: ([A-Z]+)/.exec(out)?.[1], aa:flags.includes('aa'), ttl:m ? Number(m[1]) : null, uri:m ? m[2] : null};
}

// --- observations ----------------------------------------------------------------------------
const lines = name => { try { return fs.readFileSync(at('logs', `${name}.log`), 'utf8').split('\n'); } catch { return []; } };
const json = l => { try { return JSON.parse(l); } catch { return null; } };
const record = file => JSON.parse(fs.readFileSync(at('records', file), 'utf8'));
function note(entry) {
  const row = {at:new Date().toISOString(), ...entry};
  fs.appendFileSync(at('observations.jsonl'), JSON.stringify(row) + '\n');
  return row;
}
// The IF-01 events the application services emitted for one correlation ID, by source.
async function eventsFor(correlation, names) {
  for (let i = 0; i < 30; i++) {
    const seen = names.flatMap(n => lines(n).map(json).filter(e => e?.correlation_id === correlation).map(e => ({service:n, source:e.source, state:e.payload?.state, reason:e.payload?.reason_code})));
    if (seen.length >= 2) return seen;
    await sleep(100);
  }
  return names.flatMap(n => lines(n).map(json).filter(e => e?.correlation_id === correlation).map(e => ({service:n, source:e.source})));
}
// A journey run: the journey entry calls its participant backend, which calls its Resource.
async function journey(label) {
  const correlation = `zt80-${label}-${crypto.randomUUID().slice(0, 8)}`;
  const res = await fetch(`http://${addr('journey')}/run`, {method:'POST', signal:AbortSignal.timeout(10000),
    headers:{'content-type':'application/json'}, body:JSON.stringify({correlationId:correlation})});
  const body = await res.json();
  const events = await eventsFor(correlation, ['participant-a', 'participant-b', 'resource-a', 'resource-b']);
  return {correlation, answer:{status:body.status, outcome:body.answer?.outcome, reasonCode:body.answer?.reasonCode, report:body.answer?.safeData?.report?.id}, events};
}
// The one service with this source prefix that handled the run successfully, or null.
function only(j, prefix) {
  const s = [...new Set(j.events.filter(e => e.source?.startsWith(prefix)).map(e => e.state === 'success' ? e.source : 'failed'))];
  return j.answer.status === 200 && j.answer.outcome === 'success' && s.length === 1 && s[0] !== 'failed' ? s[0] : null;
}

const observers = {
  async 'protected-resource/sample-report'() {
    const j = await journey('resource');
    const source = only(j, 'protected-resource-'), endpoint = source && 'resource-' + source.slice(-1);
    note({setting:'protected-resource/sample-report', ...j});
    // Resource A answers with its mock or, when docked to the cloud API, the cloud report.
    const own = endpoint === 'resource-a' ? [REPORT['resource-a'], REPORT.real] : [REPORT[endpoint]];
    return {payload:{endpoint:endpoint && own.includes(j.answer.report) ? endpoint : null}};
  },
  // The participant counts only with a successful Resource on the same run and that Resource's report.
  async 'participant-backend/journey'() {
    const j = await journey('backend');
    const source = only(j, 'participant-'), resource = only(j, 'protected-resource-');
    // The participant must have called the Resource the deployment selected, and returned its report.
    const selected = desired('protected-resource', 'sample-report').endpoint;
    const own = resource !== `protected-resource-${selected.slice(-1)}` ? [] :
      resource === 'protected-resource-a' ? [REPORT['resource-a'], REPORT.real] : [REPORT['resource-b']];
    note({setting:'participant-backend/journey', ...j});
    return {payload:{backend:source && own.includes(j.answer.report) ? source : null}};
  },
  // Through the active journey: Resource A must be the one serving it, and its request log for that
  // run names the adapter that answered (sample is the mock, cloud-api the real API). Whether the
  // cloud answer came from the local stand-in is read from the stand-in's own request log.
  async 'mock-replacement/protected-resource'() {
    const served = () => lines('stand-in').map(json).filter(l => l?.status === 200).length;
    const before = served();
    const j = await journey('adapter');
    let done;
    for (let i = 0; i < 30 && !done; i++, await sleep(100))
      done = lines('resource-a').map(json).find(l => l?.msg === 'protected resource request completed' && l.correlationId === j.correlation);
    const logged = done?.adapter === 'cloud-api' ? 'real' : done?.adapter === 'sample' ? 'mock' : null;
    const adapter = logged && only(j, 'protected-resource-') === 'protected-resource-a' && j.answer.report === REPORT[logged] ? logged : null;
    note({setting:'mock-replacement/protected-resource', ...j, logged_adapter:done?.adapter ?? null,
      cloud_answered_by:logged !== 'real' ? null : served() > before ? 'local stand-in' : 'not the local stand-in'});
    return {payload:{adapter}};
  },
  // A fresh zone-B peer dials the running zone-A peer; each end's verdict on the other gives the
  // mode that was negotiated: mutual (both attested), server-side (only A), client-side (only B).
  async 'attestation-procedure/zone-a-zone-b'() {
    const file = `atls-client-${Date.now()}.json`;
    const mode = desired('attestation-procedure', 'zone-a-zone-b').mode;   // the zone-B peer's own configuration
    let exit = 0;
    try { execFileSync(at('bin', 'atls-probe'), ['client', '--connect', addr('atls-server'), ...peer('b'), '--attestation-mode', mode,
      '--record', at('records', file)], {cwd:RUN, timeout:30000, stdio:'ignore', env:BASE_ENV}); } catch (e) { exit = e.status ?? -1; }
    const client = record(file);
    let server;
    for (let i = 0; i < 30; i++, await sleep(100)) {
      const r = record('atls-server.json');   // the first session at the top level, later ones in further_sessions
      server = [r, ...(r.further_sessions || [])].find(s => client.binding && s.binding === client.binding);
      if (server?.verdict) break;
    }
    const c = client.verdict, s = server?.verdict;
    const negotiated = c === 'success' && s === 'success' ? 'mutual' : c === 'success' && s === 'not_attested' ? 'server-side' :
      c === 'not_attested' && s === 'success' ? 'client-side' : null;
    note({setting:'attestation-procedure/zone-a-zone-b', client_record:`records/${file}`, exit, client:{outcome:client.outcome, verdict:c,
      binding:client.binding, refusal:client.refusal?.sentinel}, server:{verdict:s ?? null, binding:server?.binding ?? null}, negotiated});
    return {payload:{mode:negotiated}};
  },
  // What a client sees: the caching resolver's answer, which may lag the zone until the TTL expires.
  async 'dns-record/zone-a-trust-list'() {
    const authoritative = dig(PORT.dns, false), resolver = dig(PORT.resolver, true);
    note({setting:'dns-record/zone-a-trust-list', record:RECORD, authoritative, resolver});
    return {payload:{uri:authoritative.aa && authoritative.uri === resolver.uri ? resolver.uri : resolver.uri && `stale:${resolver.uri}`}};
  }
};

const receiptsFile = () => at('receipts.json');
module.exports = {
  SETTINGS, CHANGES, APPROVERS, approversFrom, PORT, dig, journey, note, desired,
  mapped(file) {
    const m = /^demonstrator\/config\/(.+)\.json$/.exec(file);
    const key = m && Object.keys(SETTINGS).find(k => k.replace('/', '-') === m[1]);
    return key && key.split('/');
  },
  consumers:Object.keys(SETTINGS).map(k => k.split('/')[0]),   // the kinds served here
  async valid(kind, target, value) {
    if (!SETTINGS[`${kind}/${target}`]) return false;
    try { validate({kind, target, payload:value}); return true; } catch { return false; }
  },
  async registry() { return false; },   // no policy references locally
  async observe(kind, target) {
    const o = observers[`${kind}/${target}`];
    if (!o) throw Error('CFG-NO-CONSUMER');
    return o();
  },
  async receipts(id) {
    try { return JSON.parse(fs.readFileSync(receiptsFile(), 'utf8'))[id]; }
    catch (e) { if (e.code === 'ENOENT') return undefined; throw e; }
  },
  writeReceipt(receipt) {
    let all = {};
    try { all = JSON.parse(fs.readFileSync(receiptsFile(), 'utf8')); } catch (e) { if (e.code !== 'ENOENT') throw e; }
    all[receipt.change_id] = receipt;
    fs.writeFileSync(receiptsFile() + '.tmp', JSON.stringify(all, null, 2));
    fs.renameSync(receiptsFile() + '.tmp', receiptsFile());
  },
  // The reconciler's deployment step: record the value and restart what consumes it.
  async apply(kind, target, value) {
    if (!await module.exports.valid(kind, target, value)) throw Error('CFG-SCHEMA-INVALID');
    if (kind === 'attestation-procedure') await freshAtls();
    fs.mkdirSync(at('desired'), {recursive:true});
    const file = at('desired', `${kind}-${target}.json`), previous = fs.existsSync(file) ? fs.readFileSync(file) : null;
    fs.writeFileSync(file, JSON.stringify(value));
    try {
      if (kind === 'dns-record') writeZone(value.uri);
      for (const name of RESTARTS[kind]) await restart(name);
    } catch (e) {
      // A value the service refuses at start (e.g. an API failing the interface check) is rolled back.
      if (previous) fs.writeFileSync(file, previous); else fs.rmSync(file);
      for (const name of RESTARTS[kind]) await restart(name);
      throw e;
    }
  },
  renew:() => freshAtls(),
  async up() {
    for (const name of SERVICES) if (name !== 'stand-in' || !cloudReal()) await restart(name);
    dnsUp();
  },
  async down() {
    for (const name of [...SERVICES].reverse()) await stop(name);
    try { docker('rm', '-f', DNS_CONTAINER); } catch {}
  }
};

if (require.main === module) {
  const [cmd, ...args] = process.argv.slice(2);
  const run = {up:() => module.exports.up(), down:() => module.exports.down(), renew:() => module.exports.renew(),
    observe:async () => console.log(JSON.stringify(await module.exports.observe(...args)))}[cmd];
  if (!run) { console.error('usage: local.cjs up|down|observe <kind> <target>'); process.exit(64); }
  run().catch(e => { console.error(e.message); process.exit(1); });
}
