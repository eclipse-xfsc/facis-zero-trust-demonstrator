// ztd-scenario-tamper: the ORCE side of the tamper hook (docs/scenarios.md, "Tamper"). One node per
// operation, each behind its own HTTP endpoint:
//
//   tamper   POST /scenario/tamper          {requestId, gateway, measurement}
//   restore  POST /scenario/tamper/restore  {requestId}
//   status   GET  /scenario/tamper          ?requestId=<id>
//
// The order of a call is the contract's. The body is validated (400). The viewer's access token,
// forwarded by the UI backend in X-Forwarded-Access-Token, is verified against the realm's keys
// (lib/viewer.js): no usable token is 401, a viewer without the operator role is 403, and in both cases
// nothing runs. Only then scripts/scenario-tamper/tamper.sh is started, with the operator's name.
// The answer waits for the script's baseline check: a refusal there (400, 409, 502, 503) is the
// answer and nothing was changed; once the script reports the baseline accepted the answer is 202,
// and the replacement, its read-back and the cache window go on in the background. Their progress
// and final result are kept in the flow context under scenarioTamper.jobs[requestId], which the
// status operation returns with the scenario lock.
'use strict'

const { spawn } = require('node:child_process')
const { createVerifier, ROLE_OPERATOR } = require('./lib/viewer.js')

const REQUEST_ID = /^[A-Za-z0-9._:-]{1,128}$/
const MEASUREMENT = /^[0-9a-f]{64}$/
const GATEWAYS = ['gateway-b'] // the contract's list; tamper.sh holds the same
const KEPT_JOBS = 50
const KEPT_REFUSALS = 50
const TOKEN_HEADER = 'x-forwarded-access-token'

// Field checks of a call's body, before anything else is looked at.
function validate (operation, body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return { body: 'must be a JSON object' }
  const fields = {}
  const known = operation === 'tamper' ? ['requestId', 'gateway', 'measurement'] : ['requestId']
  for (const key of Object.keys(body)) if (!known.includes(key)) fields[key] = 'is not a known parameter'
  if (typeof body.requestId !== 'string' || !REQUEST_ID.test(body.requestId)) {
    fields.requestId = 'is required: 1 to 128 characters of A-Z a-z 0-9 . _ : -'
  }
  if (operation === 'tamper') {
    if (!GATEWAYS.includes(body.gateway)) fields.gateway = `must be one of: ${GATEWAYS.join(', ')}`
    if (typeof body.measurement !== 'string' || !MEASUREMENT.test(body.measurement)) {
      fields.measurement = 'must be 64 lowercase hexadecimal characters'
    }
  }
  return fields
}

function answer (operation, requestId, status, ok, data, errors) {
  return { statusCode: status, payload: { type: 'result', ok, action: operation, requestId: requestId || null, data: data || null, errors: ok ? null : errors } }
}

module.exports = function (RED) {
  function ScenarioTamperNode (config) {
    RED.nodes.createNode(this, config)
    const node = this
    const operation = ['tamper', 'restore', 'status'].includes(config.operation) ? config.operation : 'tamper'
    const scriptPath = config.script || process.env.ZTD_SCENARIO_TAMPER_SCRIPT || '/opt/ztd/scripts/scenario-tamper/tamper.sh'
    const viewers = config.verifier || createVerifier({
      issuer: process.env.ZTD_VIEWER_ISSUER,
      audience: process.env.ZTD_VIEWER_AUDIENCE,
      keysUrl: process.env.ZTD_VIEWER_JWKS_URL
    })
    const flow = node.context().flow

    // Structured JSON log lines only: never a token, never a body.
    const log = (entry) => node.log(JSON.stringify({ node: 'ztd-scenario-tamper', operation, ...entry }))

    // The jobs are looked up in an object without a prototype: a requestId such as "constructor" or
    // "__proto__" is then a key like any other, never a property every object already has. What is
    // kept in the context is an ordinary object again, as the context's readers expect one.
    function state () {
      const kept = flow.get('scenarioTamper') || {}
      return { seq: kept.seq || 0, jobs: Object.assign(Object.create(null), kept.jobs), refused: kept.refused || [] }
    }
    function keep (all) { flow.set('scenarioTamper', { seq: all.seq, jobs: { ...all.jobs }, refused: all.refused }) }
    function store (requestId, update) {
      const all = state()
      const job = all.jobs[requestId] || { operation, operator: null, events: [], result: null, seq: ++all.seq }
      all.jobs[requestId] = { ...job, ...update(job) }
      // The oldest go first, by the order they were started in. Not by the order of the keys: an
      // object lists a requestId that is a whole number before every other, however new it is.
      const oldest = Object.keys(all.jobs).sort((a, b) => all.jobs[a].seq - all.jobs[b].seq)
      for (const id of oldest.slice(0, Math.max(0, oldest.length - KEPT_JOBS))) delete all.jobs[id]
      keep(all)
    }
    // A call refused before the script: kept beside the jobs, with who asked when that is known.
    function refuse (requestId, status, code, who, extra) {
      const all = state()
      all.refused = [...all.refused, { time: new Date().toISOString(), operation, requestId: requestId || null, status, code, operator: who || null }].slice(-KEPT_REFUSALS)
      keep(all)
      log({ event: 'scenario.tamper.refused', requestId: requestId || null, status, code, operator: who || null })
      node.status({ fill: 'red', shape: 'ring', text: `${operation} ${status}` })
      return answer(operation, requestId, status, false, null, { action: code, ...extra })
    }

    // run(args, onAccepted) -> the script's result line; onAccepted fires at its "accepted" event.
    function run (args, requestId, onAccepted) {
      return new Promise((resolve) => {
        let result = null
        let buffer = ''
        const child = spawn('bash', [scriptPath, ...args], { env: process.env, stdio: ['ignore', 'pipe', 'pipe'] })
        child.stdout.on('data', (chunk) => {
          buffer += chunk.toString()
          const lines = buffer.split(/\r?\n/)
          buffer = lines.pop()
          for (const line of lines) {
            if (line.startsWith('EVENT_JSON=')) {
              let event
              try { event = JSON.parse(line.slice('EVENT_JSON='.length)) } catch (_) { continue }
              if (requestId) store(requestId, (job) => ({ events: [...job.events, event] }))
              node.status({ fill: 'blue', shape: 'dot', text: `${event.step}:${event.status}` })
              if (event.step === 'accepted' && onAccepted) onAccepted(event)
            } else if (line.startsWith('RESULT_JSON=')) {
              try { result = JSON.parse(line.slice('RESULT_JSON='.length)) } catch (_) { result = null }
            }
          }
        })
        child.stderr.on('data', () => {}) // the script reports through RESULT_JSON; stderr is not relayed
        let completed = false
        const complete = () => { if (!completed) { completed = true; resolve(result) } }
        child.on('error', () => { result = null; complete() })
        child.on('close', complete)
      })
    }

    const failed = { ok: false, status: 500, code: 'HOOK-STEP-FAILED', detail: 'the hook ended without a result', data: null }

    node.on('input', async function (msg, send, done) {
      send = send || function () { node.send.apply(node, arguments) }
      const reply = (a) => { msg.statusCode = a.statusCode; msg.payload = a.payload; send(msg) }
      let ended = false
      const end = () => { if (!ended) { ended = true; done() } }
      const headers = (msg.req && msg.req.headers) || {}
      const body = operation === 'status' ? { requestId: msg.req && msg.req.query && msg.req.query.requestId } : msg.payload
      const requestId = body && typeof body === 'object' && typeof body.requestId === 'string' && REQUEST_ID.test(body.requestId) ? body.requestId : null

      try {
        // 1. the shape of the call
        if (operation !== 'status') {
          const fields = validate(operation, body)
          if (Object.keys(fields).length > 0) { reply(refuse(requestId, 400, 'HOOK-REQUEST-INVALID', null, { fields })); return end() }
        }

        // 2. the viewer: a token the realm signed, and the role it carries
        if (!viewers.configured) { reply(refuse(requestId, 503, 'HOOK-STEP-UNAVAILABLE', null, { detail: 'the viewer realm is not configured' })); return end() }
        let viewer
        try {
          viewer = await viewers.verify(headers[TOKEN_HEADER])
        } catch (err) {
          if (err && err.code === 'KEYS-UNAVAILABLE') { reply(refuse(requestId, 503, 'HOOK-AUTH-UNAVAILABLE', null, { detail: 'the realm\'s keys could not be read' })); return end() }
          reply(refuse(requestId, 401, 'HOOK-UNAUTHENTICATED', null, { detail: 'no valid access token of the viewer was forwarded' }))
          return end()
        }
        if (!viewer.role || (operation !== 'status' && viewer.role !== ROLE_OPERATOR)) {
          reply(refuse(requestId, 403, 'UI-NOT-AUTHORISED', viewer.username, { detail: 'the action needs the ztd-operator role' }))
          return end()
        }

        // status: the scenario lock, and the job when one is named
        if (operation === 'status') {
          const lock = await run(['status'], null, null)
          if (!lock || !lock.ok) { reply(answer(operation, requestId, 503, false, null, { action: (lock && lock.code) || 'HOOK-STEP-UNAVAILABLE', detail: lock && lock.detail })); return end() }
          const { seq, ...job } = (requestId && state().jobs[requestId]) || {}
          reply(answer(operation, requestId, 200, true, { ...lock.data, job: seq === undefined ? null : job }))
          return end()
        }

        // 3. one execution per requestId: a repeat never overwrites a recorded result
        if (state().jobs[requestId]) { reply(refuse(requestId, 409, 'HOOK-REQUEST-CONFLICT', viewer.username, { detail: 'this requestId was already used' })); return end() }
        store(requestId, () => ({ operation, operator: viewer.username, events: [], result: null }))
        node.status({ fill: 'blue', shape: 'dot', text: `${operation} checking` })
        log({ event: 'scenario.tamper.started', requestId, operator: viewer.username })

        const args = [operation, '--request-id', requestId, '--operator', viewer.username, '--subject', viewer.subject]
        if (operation === 'tamper') args.push('--gateway', body.gateway, '--measurement', body.measurement)

        // 4. the answer: 202 at the accepted baseline, or the script's own refusal when it ends first
        let answered = false
        const finished = run(args, requestId, (event) => {
          if (answered) return
          answered = true
          const { step, status, ts, ...data } = event
          reply(answer(operation, requestId, 202, true, { accepted: true, at: ts, ...data, status: `/scenario/tamper?requestId=${encodeURIComponent(requestId)}` }))
        })
        end()
        const result = (await finished) || failed
        store(requestId, () => ({ result }))
        log({ event: result.ok ? 'scenario.tamper.result' : 'scenario.tamper.failed', requestId, operator: viewer.username, ok: Boolean(result.ok), status: result.status, code: result.code || null })
        node.status(result.ok ? { fill: 'green', shape: 'dot', text: `${operation} done` } : { fill: 'red', shape: 'ring', text: `${operation} ${result.code || 'failed'}` })
        if (!answered) {
          answered = true
          const status = Number.isInteger(result.status) ? result.status : 500
          reply(answer(operation, requestId, status, Boolean(result.ok), result.data, { action: result.code || 'HOOK-STEP-FAILED', detail: result.detail || null, data: result.data || null }))
        }
      } catch (err) {
        // Nothing of the error goes out: it may quote a header.
        log({ event: 'scenario.tamper.error', requestId })
        reply(answer(operation, requestId, 500, false, null, { action: 'HOOK-STEP-FAILED', detail: 'the hook failed' }))
        end()
      }
    })
  }

  RED.nodes.registerType('ztd-scenario-tamper', ScenarioTamperNode)
}

module.exports.validate = validate
