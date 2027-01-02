// Local host for the operator UI (ui/demonstrator/src) behind the identity flow's own HTTP boundary,
// for the ZT-80 run. One process, two ports: the operator's (UI_OPERATOR, default 127.0.0.1:18200)
// and the observer's (UI_OBSERVER, default 127.0.0.1:18201).
//
// Real: the identity flow's UIAuth (flows/demonstrator/identity-on-start.js) with its signature,
// issuer, audience and expiry checks, role from the signed realm roles, CSRF token, command
// dispatch and the embedded governed workflow in live mode, bound to the
// publisher adapter, the local consumer and the durable journal.
// Fixture: the identity provider. The sessions are signed locally with the test harness's key
// (tests/demonstrator/auth-fixture.cjs) as zt80-operator / zt80-observer, there is no OIDC login,
// and the host sets the session cookie and the expected Origin (it is the same-origin proxy).
//
//   GITHUB_TOKEN=... LOCAL_RUN=... JOURNAL=<abs> node ui-host.mjs     (approvers: local.cjs APPROVERS)
// Open http://127.0.0.1:18200/facis-demo/ (operator) or :18201 (observer). The scripted proof
// calls POST /ztd/api/journey on the same ports.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const ui = path.join(here, '../../ui/demonstrator/src');
const {fixture, sign, response} = require('../../tests/demonstrator/auth-fixture.cjs');
const {createGovernedPublisher, githubRequest} = require('../../flows/demonstrator/governed-publisher.cjs');
const journalFor = require('../../flows/demonstrator/governed-journal.cjs');
const local = require('./local.cjs');
const {LOCAL_REAL} = require('./validator.cjs');

// No scenario runtime runs locally, so the scenario hooks are reduced to what the governed workflow
// uses of them: live mode and the single publication lock (one change at a time).
let held = null;
const hooks = {mode:'live',
  beginPublication() { if (held) return null; const release = () => { if (held === release) held = null; }; held = release; return release; },
  getStatus:() => ({scenarioMode:'live', scenarioState:'disabled', scenarioFixtures:false, scenarioLive:true, scenarioLocked:Boolean(held),
    scenarioRecoveryRequired:false, scenarioResetRequired:false})};
const provider = createGovernedPublisher({request:githubRequest(process.env.GITHUB_TOKEN),
  base:process.env.CONFIG_BASE || 'config/zt80-local', prefix:process.env.CONFIG_PREFIX || 'config/zt80/',
  approvers:local.approversFrom(process.env.APPROVERS), registry:local.registry, observe:local.observe, receipts:local.receipts,
  kinds:['protected-resource', 'participant-backend', 'mock-replacement', 'attestation-procedure', 'dns-record']});
const f = fixture();   // only for its signing key and JWKS answer
const options = {governedProvider:provider, governedJournal:journalFor(process.env.JOURNAL)};
const auth = new f.a.constructor(options);
// The deployed flow never approves a real protected resource; this local proof does (validator.cjs).
auth.approvedRealTargets = LOCAL_REAL;
auth.validateShape = auth.validateChange;
auth.attachHooks(hooks, options);
auth.request = f.a.request;
if (!auth.governed.enabled) throw Error('governed configuration did not start (journal, provider or lock)');

// A fresh signed session per request, so the five-minute token never expires mid-run.
const CSRF = {operator:crypto.randomBytes(16).toString('hex'), observer:crypto.randomBytes(16).toString('hex')};
function session(role) {
  const now = Math.floor(Date.now() / 1000);
  const c = {iss:auth.issuer, aud:'ztd-ui', azp:'ztd-ui', sub:`zt80-${role}-subject`, sid:`zt80-${role}`, preferred_username:`zt80-${role}`,
    iat:now, exp:now + 300, realm_access:{roles:[`ztd-${role}`]}};
  auth.sessions.set(`zt80-${role}`, {access:sign(c), idToken:sign(c), refresh:'local-refresh', subject:c.sub, username:c.preferred_username,
    claims:c, role:`ztd-${role}`, sid:c.sid, expires:c.exp * 1000, created:Date.now(), last:Date.now(), csrf:CSRF[role]});
}
const request = (role, req, body) => ({headers:{cookie:`__Secure-facis-ui=zt80-${role}`, origin:auth.origin,
  'x-facis-csrf':req.headers['x-facis-csrf']}, body, query:{}});
const types = {'.html':'text/html', '.js':'text/javascript', '.css':'text/css', '.png':'image/png', '.svg':'image/svg+xml', '.woff2':'font/woff2'};

const serve = role => async (req, res) => {
  const send = (status, body) => { res.writeHead(status, {'content-type':'application/json', 'cache-control':'no-store'}); res.end(JSON.stringify(body)); };
  const url = new URL(req.url, 'http://local');
  if (req.method === 'GET' && url.pathname === '/ztd/api/session') {
    session(role);
    const r = response(); await auth.status(request(role, req), r);
    return send(r.statusCode, r.body);
  }
  if (req.method === 'POST' && url.pathname === '/ztd/api/journey') {
    let raw = '';
    for await (const chunk of req) raw += chunk;
    let body;
    try { body = JSON.parse(raw); } catch { return send(400, {ok:false, error:{code:'INVALID_COMMAND'}}); }
    if (!String(body.type).startsWith('config-')) return send(503, {ok:false, error:{code:'MODULE_OPERATION_FAILED'}});   // other modules are not hosted
    session(role);
    const r = response();
    await auth.command(request(role, req, body), r, () => { throw Error('direct dispatch'); });
    console.log(JSON.stringify({at:new Date().toISOString(), role, type:body.type, status:r.statusCode, code:r.body?.error?.code,
      change:r.body?.data?.change?.change_id, progress:r.body?.data?.progress}));
    return send(r.statusCode, r.body);
  }
  if (req.method === 'GET' && url.pathname === '/uibuilder/uibuilder.iife.min.js') { res.writeHead(200, {'content-type':'text/javascript'}); return res.end(''); }
  const rel = url.pathname.replace(/^\/facis-demo\/?/, '') || 'index.html';
  const file = path.join(ui, path.normalize(rel));
  if (!url.pathname.startsWith('/facis-demo') || !file.startsWith(ui + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) { res.writeHead(404); return res.end(); }
  res.writeHead(200, {'content-type':types[path.extname(file)] || 'application/octet-stream'});
  fs.createReadStream(file).pipe(res);
};
for (const [role, at] of [['operator', process.env.UI_OPERATOR || '127.0.0.1:18200'], ['observer', process.env.UI_OBSERVER || '127.0.0.1:18201']]) {
  const [host, port] = at.split(':');
  http.createServer(serve(role)).listen(Number(port), host, () => console.log(JSON.stringify({msg:'ui host listening', address:at, role})));
}
