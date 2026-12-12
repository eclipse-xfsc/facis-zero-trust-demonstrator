// Unit tests for the ztd-scenario-tamper node against a minimal stand-in for the Node-RED runtime,
// so they need no dependency. The hook script is replaced by a stub that prints fixed lines; the
// viewer's tokens are signed with a key made for the test, whose public half is the realm's JWKS.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdtempSync, writeFileSync, existsSync, readFileSync } from 'node:fs'
import { generateKeyPairSync, createSign } from 'node:crypto'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

const require = createRequire(import.meta.url)
const tamperNode = require('../ztd-scenario-tamper.js')
const { createVerifier, roleOf } = require('../lib/viewer.js')

const ISSUER = 'https://idp.example.test/realms/facis-ztd'
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
const other = generateKeyPairSync('rsa', { modulusLength: 2048 })
const jwks = { keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256', use: 'sig' }] }
const b64 = (value) => Buffer.from(JSON.stringify(value)).toString('base64url')

function token (claims = {}, { key = privateKey, header = {} } = {}) {
  const now = Math.floor(Date.now() / 1000)
  const body = { iss: ISSUER, aud: 'ztd-ui', azp: 'ztd-ui', sub: 'u-1', preferred_username: 'demo-operator', iat: now, exp: now + 300, realm_access: { roles: ['ztd-operator'] }, ...claims }
  const signed = `${b64({ alg: 'RS256', typ: 'JWT', kid: 'k1', ...header })}.${b64(body)}`
  return `${signed}.${createSign('RSA-SHA256').update(signed).sign(key).toString('base64url')}`
}
const observer = () => token({ preferred_username: 'demo-observer', realm_access: { roles: ['ztd-observer'] } })

function verifier (extra = {}) {
  let reads = 0
  const v = createVerifier({ issuer: ISSUER, keysUrl: 'https://idp.example.test/certs', readKeys: async () => { reads++; return JSON.stringify(jwks) }, ...extra })
  return Object.assign(v, { reads: () => reads })
}
const code = (promise) => promise.then(() => 'accepted', (err) => err.code)

test('viewer: an operator and an observer token give their role, name and subject', async () => {
  const v = verifier()
  assert.deepEqual(await v.verify(token()), { subject: 'u-1', username: 'demo-operator', role: 'ztd-operator' })
  assert.equal((await v.verify(observer())).role, 'ztd-observer')
  assert.equal(v.reads(), 1, 'the keys are read once and cached')
})

test('viewer: neither role, or both, is no role', async () => {
  assert.equal(roleOf({ realm_access: { roles: [] } }), null)
  assert.equal(roleOf({ realm_access: { roles: ['ztd-operator', 'ztd-observer'] } }), null)
  assert.equal(roleOf({}), null)
  assert.equal((await verifier().verify(token({ realm_access: { roles: ['offline_access'] } }))).role, null)
})

test('viewer: a token the realm did not sign, or not for this audience, issuer or time, is refused', async () => {
  const v = verifier()
  assert.equal(await code(v.verify(undefined)), 'TOKEN-MISSING')
  assert.equal(await code(v.verify('')), 'TOKEN-MISSING')
  assert.equal(await code(v.verify('a.b')), 'TOKEN-INVALID')
  assert.equal(await code(v.verify(token({}, { key: other.privateKey }))), 'TOKEN-INVALID')
  assert.equal(await code(v.verify(token({ iss: 'https://elsewhere.example.test/realms/facis-ztd' }))), 'TOKEN-INVALID')
  assert.equal(await code(v.verify(token({ aud: 'another-client' }))), 'TOKEN-INVALID')
  assert.equal(await code(v.verify(token({ azp: 'another-client' }))), 'TOKEN-INVALID')
  assert.equal(await code(v.verify(token({ sub: '' }))), 'TOKEN-INVALID')
  assert.equal(await code(v.verify(token({ exp: Math.floor(Date.now() / 1000) - 1 }))), 'TOKEN-EXPIRED')
  assert.equal(await code(v.verify(token({ iat: Math.floor(Date.now() / 1000) + 3600 }))), 'TOKEN-INVALID')
  assert.equal(await code(v.verify(token({}, { header: { alg: 'HS256' } }))), 'TOKEN-INVALID')
  // alg none: the claims of an operator with no signature at all
  const unsigned = `${b64({ alg: 'none', kid: 'k1' })}.${b64({ iss: ISSUER, aud: 'ztd-ui', sub: 'u', exp: 9999999999, iat: 1, realm_access: { roles: ['ztd-operator'] } })}.`
  assert.equal(await code(v.verify(unsigned)), 'TOKEN-INVALID')
  // a changed payload under the original signature
  const parts = token().split('.')
  parts[1] = b64({ ...JSON.parse(Buffer.from(parts[1], 'base64url')), preferred_username: 'someone-else' })
  assert.equal(await code(v.verify(parts.join('.'))), 'TOKEN-INVALID')
})

test('viewer: an unknown key id reads the keys once more; unreadable keys are their own failure', async () => {
  const v = verifier()
  await v.verify(token())
  assert.equal(await code(v.verify(token({}, { header: { kid: 'rotated' } }))), 'TOKEN-INVALID')
  assert.equal(v.reads(), 2)
  const broken = createVerifier({ issuer: ISSUER, keysUrl: 'https://idp.example.test/certs', readKeys: async () => { throw new Error('down') } })
  assert.equal(await code(broken.verify(token())), 'KEYS-UNAVAILABLE')
  assert.equal(createVerifier({}).configured, false)
})

test('viewer: the keys can be a mounted file', async () => {
  const file = join(mkdtempSync(join(tmpdir(), 'ztd-jwks-')), 'jwks.json')
  writeFileSync(file, JSON.stringify(jwks))
  const v = createVerifier({ issuer: ISSUER, keysUrl: pathToFileURL(file).href })
  assert.equal((await v.verify(token())).role, 'ztd-operator')
})

test('validate: the body of a tamper and of a restore', () => {
  const m = 'a'.repeat(64)
  assert.deepEqual(tamperNode.validate('tamper', { requestId: 'r-1', gateway: 'gateway-b', measurement: m }), {})
  assert.deepEqual(Object.keys(tamperNode.validate('tamper', { requestId: 'r-1', gateway: 'gateway-a', measurement: m })), ['gateway'])
  assert.deepEqual(Object.keys(tamperNode.validate('tamper', { requestId: 'r-1', gateway: 'gateway-b', measurement: m.toUpperCase() })), ['measurement'])
  assert.deepEqual(Object.keys(tamperNode.validate('tamper', { requestId: 'r-1', gateway: 'gateway-b', measurement: m.slice(1) })), ['measurement'])
  assert.deepEqual(Object.keys(tamperNode.validate('tamper', { requestId: 'r 1', gateway: 'gateway-b', measurement: m })), ['requestId'])
  assert.deepEqual(Object.keys(tamperNode.validate('tamper', { requestId: 'r-1', gateway: 'gateway-b', measurement: m, extra: 1 })), ['extra'])
  assert.deepEqual(tamperNode.validate('tamper', null), { body: 'must be a JSON object' })
  assert.deepEqual(tamperNode.validate('tamper', []), { body: 'must be a JSON object' })
  assert.deepEqual(tamperNode.validate('restore', { requestId: 'r-2' }), {})
  assert.deepEqual(Object.keys(tamperNode.validate('restore', { requestId: 'r-2', measurement: m })), ['measurement'])
})

function runtime () {
  const flowContext = new Map()
  const logs = []
  let Ctor
  const RED = {
    nodes: {
      createNode (node) {
        node.handlers = {}
        node.on = (event, fn) => { node.handlers[event] = fn }
        node.status = () => {}
        node.log = (line) => logs.push(line)
        node.context = () => ({ flow: { get: (k) => flowContext.get(k), set: (k, v) => flowContext.set(k, v) } })
      },
      registerType (_, ctor) { Ctor = ctor }
    }
  }
  tamperNode(RED)
  return {
    logs,
    context: () => flowContext.get('scenarioTamper'),
    node (config) { const n = {}; Ctor.call(n, { verifier: verifier(), ...config }); return n }
  }
}

// A stand-in for tamper.sh: records its arguments, then prints the given lines.
function stub (lines) {
  const dir = mkdtempSync(join(tmpdir(), 'ztd-tamper-stub-'))
  const marker = join(dir, 'ran')
  const script = join(dir, 'tamper.sh')
  writeFileSync(script, `printf '%s\\n' "$@" > ${JSON.stringify(marker)}\n` + lines.map((l) => `printf '%s\\n' ${JSON.stringify(l).replace(/\$/g, '\\$')}`).join('\n') + '\n')
  return { script, ran: () => existsSync(marker), args: () => readFileSync(marker, 'utf8').trim().split('\n') }
}
const event = (step, extra = {}) => 'EVENT_JSON=' + JSON.stringify({ step, status: 'succeeded', ts: '2026-01-01T00:00:00Z', ...extra })
const resultLine = (r) => 'RESULT_JSON=' + JSON.stringify(r)

function call (node, { payload, bearer, query } = {}) {
  return new Promise((resolve) => {
    const headers = bearer ? { 'x-forwarded-access-token': bearer } : {}
    node.handlers.input({ payload, req: { headers, query: query || {} } }, (msg) => resolve({ status: msg.statusCode, body: msg.payload }), () => {})
  })
}
async function finalResult (rt, requestId) {
  for (let i = 0; i < 300; i++) {
    const job = rt.context() && rt.context().jobs[requestId]
    if (job && job.result) return job.result
    await new Promise((r) => setTimeout(r, 10))
  }
  throw new Error('no final result in context')
}
const body = (requestId) => ({ requestId, gateway: 'gateway-b', measurement: 'b'.repeat(64) })

test('node: an operator\'s tamper is answered 202 at the accepted baseline and its result lands in the context', async () => {
  const rt = runtime()
  const s = stub([event('baseline'), event('accepted', { gateway: 'gateway-b', baseline: { values: ['c'.repeat(64)] }, ttlSeconds: 300 }),
    'sleep-is-not-run', event('publish'), resultLine({ ok: true, action: 'tamper', requestId: 'r-1', status: 200, code: null, detail: null, data: { readyAt: 'later' } })])
  const out = await call(rt.node({ operation: 'tamper', script: s.script }), { payload: body('r-1'), bearer: token() })
  assert.equal(out.status, 202)
  assert.equal(out.body.ok, true)
  assert.equal(out.body.action, 'tamper')
  assert.equal(out.body.data.accepted, true)
  assert.deepEqual(out.body.data.baseline, { values: ['c'.repeat(64)] })
  assert.equal(out.body.data.status, '/scenario/tamper?requestId=r-1')
  const final = await finalResult(rt, 'r-1')
  assert.equal(final.ok, true)
  assert.deepEqual(s.args(), ['tamper', '--request-id', 'r-1', '--operator', 'demo-operator', '--subject', 'u-1', '--gateway', 'gateway-b', '--measurement', 'b'.repeat(64)])
  const job = rt.context().jobs['r-1']
  assert.equal(job.operator, 'demo-operator')
  assert.deepEqual(job.events.map((e) => e.step), ['baseline', 'accepted', 'publish'])
})

test('node: an observer is answered 403 and nothing runs', async () => {
  const rt = runtime()
  const s = stub([resultLine({ ok: true, status: 200 })])
  const out = await call(rt.node({ operation: 'tamper', script: s.script }), { payload: body('r-2'), bearer: observer() })
  assert.equal(out.status, 403)
  assert.equal(out.body.ok, false)
  assert.equal(out.body.errors.action, 'UI-NOT-AUTHORISED')
  assert.equal(s.ran(), false)
  assert.equal(rt.context().jobs['r-2'], undefined)
  assert.deepEqual(rt.context().refused.map((r) => [r.status, r.code, r.operator]), [[403, 'UI-NOT-AUTHORISED', 'demo-observer']])
  // the restore is an operator action too
  const restore = await call(rt.node({ operation: 'restore', script: s.script }), { payload: { requestId: 'r-3' }, bearer: observer() })
  assert.equal(restore.status, 403)
  assert.equal(s.ran(), false)
})

test('node: no token, a forged token and a viewer with no role run nothing', async () => {
  const rt = runtime()
  const s = stub([resultLine({ ok: true, status: 200 })])
  const node = rt.node({ operation: 'tamper', script: s.script })
  assert.equal((await call(node, { payload: body('r-4') })).status, 401)
  const forged = await call(node, { payload: body('r-5'), bearer: token({}, { key: other.privateKey }) })
  assert.equal(forged.status, 401)
  assert.equal(forged.body.errors.action, 'HOOK-UNAUTHENTICATED')
  assert.equal((await call(node, { payload: body('r-6'), bearer: token({ realm_access: { roles: [] } }) })).status, 403)
  assert.equal(s.ran(), false)
  assert.ok(rt.logs.every((line) => !line.includes('eyJ')), 'no token in the log')
})

test('node: a malformed body is 400 before the token is looked at', async () => {
  const rt = runtime()
  const s = stub([resultLine({ ok: true, status: 200 })])
  const out = await call(rt.node({ operation: 'tamper', script: s.script }), { payload: { requestId: 'r-7', gateway: 'gateway-b', measurement: 'XYZ' } })
  assert.equal(out.status, 400)
  assert.equal(out.body.errors.action, 'HOOK-REQUEST-INVALID')
  assert.deepEqual(Object.keys(out.body.errors.fields), ['measurement'])
  assert.equal(s.ran(), false)
})

test('node: a refusal of the script before the accepted baseline is the answer, with its status', async () => {
  const rt = runtime()
  const refusal = { ok: false, action: 'tamper', requestId: 'r-8', status: 409, code: 'TAMPER-BASELINE-NOT-SINGLE', detail: 'the gateway\'s set holds 2 values: a rollout is in progress', data: { baseline: { values: ['a', 'b'] } } }
  const s = stub([event('baseline', { status: 'running' }), resultLine(refusal)])
  const out = await call(rt.node({ operation: 'tamper', script: s.script }), { payload: body('r-8'), bearer: token() })
  assert.equal(out.status, 409)
  assert.equal(out.body.ok, false)
  assert.equal(out.body.errors.action, 'TAMPER-BASELINE-NOT-SINGLE')
  assert.deepEqual((await finalResult(rt, 'r-8')).data, refusal.data)
})

test('node: a script that ends without a result is a failure, never a success', async () => {
  const rt = runtime()
  const out = await call(rt.node({ operation: 'tamper', script: stub(['not a result']).script }), { payload: body('r-9'), bearer: token() })
  assert.equal(out.status, 500)
  assert.equal(out.body.errors.action, 'HOOK-STEP-FAILED')
})

test('node: a requestId names one execution', async () => {
  const rt = runtime()
  const s = stub([event('accepted'), resultLine({ ok: true, status: 200, data: {} })])
  const node = rt.node({ operation: 'tamper', script: s.script })
  assert.equal((await call(node, { payload: body('r-10'), bearer: token() })).status, 202)
  await finalResult(rt, 'r-10')
  const again = await call(node, { payload: body('r-10'), bearer: token() })
  assert.equal(again.status, 409)
  assert.equal(again.body.errors.action, 'HOOK-REQUEST-CONFLICT')
})

test('node: a restore with nothing recorded is answered 200 by the script\'s result', async () => {
  const rt = runtime()
  const s = stub([resultLine({ ok: true, action: 'restore', requestId: 'r-11', status: 200, code: null, detail: null, data: { restored: false, reason: 'no tamper is recorded' } })])
  const out = await call(rt.node({ operation: 'restore', script: s.script }), { payload: { requestId: 'r-11' }, bearer: token() })
  assert.equal(out.status, 200)
  assert.deepEqual(out.body.data, { restored: false, reason: 'no tamper is recorded' })
  assert.deepEqual(s.args(), ['restore', '--request-id', 'r-11', '--operator', 'demo-operator', '--subject', 'u-1'])
})

test('node: status is readable by an observer and returns the lock with the named job', async () => {
  const rt = runtime()
  const tamper = stub([event('accepted'), resultLine({ ok: true, status: 200, data: { readyAt: 't' } })])
  await call(rt.node({ operation: 'tamper', script: tamper.script }), { payload: body('r-12'), bearer: token() })
  await finalResult(rt, 'r-12')
  const s = stub([resultLine({ ok: true, action: 'status', status: 200, data: { locked: true, tamper: { requestId: 'r-12' } } })])
  const node = rt.node({ operation: 'status', script: s.script })
  const out = await call(node, { bearer: observer(), query: { requestId: 'r-12' } })
  assert.equal(out.status, 200)
  assert.equal(out.body.data.locked, true)
  assert.equal(out.body.data.job.result.ok, true)
  assert.deepEqual(s.args(), ['status'])
  assert.equal((await call(node, { query: {} })).status, 401)
})

test('node: without a configured realm nothing is accepted', async () => {
  const rt = runtime()
  const s = stub([resultLine({ ok: true, status: 200 })])
  const out = await call(rt.node({ operation: 'tamper', script: s.script, verifier: createVerifier({}) }), { payload: body('r-13'), bearer: token() })
  assert.equal(out.status, 503)
  assert.equal(s.ran(), false)
})

test('node: a requestId that is a property every object has is a requestId like any other', async () => {
  const rt = runtime()
  for (const id of ['constructor', '__proto__', 'toString']) {
    const s = stub([resultLine({ ok: false, action: 'tamper', requestId: id, status: 409, code: 'TAMPER-BASELINE-NOT-SINGLE', detail: 'd', data: null })])
    const node = rt.node({ operation: 'tamper', script: s.script })
    const first = await call(node, { payload: body(id), bearer: token() })
    assert.equal(first.status, 409, id)
    assert.equal(first.body.errors.action, 'TAMPER-BASELINE-NOT-SINGLE', id) // the worker's answer, not "already used"
    assert.equal(s.ran(), true, id)
    const again = await call(node, { payload: body(id), bearer: token() })
    assert.equal(again.body.errors.action, 'HOOK-REQUEST-CONFLICT', id) // and only the repeat is refused
    const status = await call(rt.node({ operation: 'status', script: stub([resultLine({ ok: true, status: 200, data: { locked: false, tamper: null } })]).script }),
      { bearer: observer(), query: { requestId: id } })
    assert.equal(status.body.data.job.result.code, 'TAMPER-BASELINE-NOT-SINGLE', id)
    assert.equal(status.body.data.job.seq, undefined, id) // the retention order is not part of the answer
  }
})

test('node: the jobs kept are the newest by the order they started in, whatever their requestId', async () => {
  const rt = runtime()
  const s = stub([resultLine({ ok: false, action: 'tamper', requestId: 'x', status: 409, code: 'TAMPER-SCENARIO-LOCKED', detail: 'd', data: null })])
  const node = rt.node({ operation: 'tamper', script: s.script })
  for (let i = 0; i < 50; i++) await call(node, { payload: body(`run-${i}`), bearer: token() })
  // "7" is a whole number: an object lists that key before all the others, the oldest included.
  await call(node, { payload: body('7'), bearer: token() })
  const jobs = rt.context().jobs
  assert.equal(Object.keys(jobs).length, 50)
  assert.ok(jobs['7'], 'the newest job is kept')
  assert.equal(jobs['7'].result.code, 'TAMPER-SCENARIO-LOCKED')
  assert.equal(jobs['run-0'], undefined, 'the oldest job is the one dropped')
  assert.ok(jobs['run-1'])
  const again = await call(node, { payload: body('7'), bearer: token() })
  assert.equal(again.body.errors.action, 'HOOK-REQUEST-CONFLICT')
})
