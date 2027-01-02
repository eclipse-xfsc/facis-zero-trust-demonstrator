// ORCE settings for the FACIS ZTD image: the upstream settings, with their security replaced.
//
// The upstream file ships a fixed admin user; here every credential comes from the environment
// and ORCE refuses to start when one is missing. TLS 1.3 terminates in front of ORCE (ingress or
// mesh). The editor and admin API are served at the same address as the flow endpoints; adminAuth
// below decides who can use them.
'use strict'

const crypto = require('node:crypto')
const base = require('./settings.upstream.js')

function required (name) {
  const value = process.env[name]
  if (!value) throw new Error(`${name} must be set: ORCE does not start without its credentials`)
  return value
}

const readToken = Buffer.from(required('ORCE_READ_TOKEN'))

// The command endpoints as Express routes them: any case, with or without a trailing slash. The
// lifecycle command, and the tamper scenario hook's two calls (flows/lifecycle.json, both tabs).
const COMMAND_PATH = /^\/(lifecycle|scenario\/tamper(\/restore)?)\/?$/i
const COMMAND_LIMIT = '5mb' // the admin API's own default (apiMaxLength)
const readCommandBody = require('body-parser').text({ type: () => true, limit: COMMAND_LIMIT })

// ORCE does not accept compressed request bodies. A request passes with no Content-Encoding, or
// with a single "identity" in any case. Node.js has already taken the spaces off the value, and it
// joins repeated header lines with a comma, so two of them are refused too.
function identityBody (req) {
  const encoding = req.headers['content-encoding']
  return encoding === undefined || encoding.toLowerCase() === 'identity'
}

// A command refused here, before its flow, in the lifecycle flow's result shape.
function refuseCommand (res, status, message) {
  res.status(status).json({
    type: 'result',
    ok: false,
    action: null,
    requestId: null,
    data: null,
    ui: { toast: { kind: 'error', message: 'Please correct the highlighted fields.' } },
    errors: { fields: { command: message } }
  })
}

// 415 without reading the body: Accept-Encoding names the one coding ORCE takes (RFC 7694), and
// the connection closes so the rest of the body is not read either.
function refuseCompressed (req, res) {
  res.set({ 'Accept-Encoding': 'identity', Connection: 'close' })
  if (req.method === 'POST' && COMMAND_PATH.test(req.path)) return refuseCommand(res, 415, 'must not be compressed')
  res.status(415).type('text/plain').send('ORCE does not accept compressed request bodies')
}

// One JSON object per line for every record sent through the Node-RED logging API. Only these
// fields are written: never an error object or its stack, and never a payload merged into the
// top level, so a message cannot overwrite level or id. Output outside the logging API (console
// calls in function or third-party nodes, Node.js itself, the entrypoint) is not covered.
const LEVELS = { 10: 'fatal', 20: 'error', 30: 'warn', 40: 'info', 50: 'debug', 60: 'trace', 98: 'audit', 99: 'metric' }
function jsonLogger () {
  return function (record) {
    // A message whose conversion throws must not crash ORCE (the upstream logger guards the same).
    let msg
    try {
      msg = record.msg
      if (msg instanceof Error || (msg && typeof msg === 'object' && typeof msg.message === 'string')) msg = msg.message
      msg = typeof msg === 'string' ? msg : String(msg)
    } catch {
      msg = '[unprintable log message]'
    }
    process.stdout.write(JSON.stringify({
      time: new Date(record.timestamp || Date.now()).toISOString(),
      level: LEVELS[record.level] || String(record.level),
      type: record.type || null,
      name: record.name || null,
      id: record.id || null,
      msg
    }) + '\n')
  }
}

module.exports = {
  ...base,
  // Fixed on purpose: the upstream image sets FLOWS=flows.json, which would load its demo flows.
  flowFile: 'lifecycle.json',

  // The static file route is off. The editor's theme (editorTheme.page in the upstream settings)
  // still loads its stylesheets and script through the editor's own routes; the fonts and images
  // those ask for under /dynamicsrc/ are not served.
  httpStatic: false,

  // The editor and admin API. A person administers ORCE with the user; the acceptance runner
  // reads the lifecycle results from the flow context with a read-only bearer token.
  adminAuth: {
    type: 'credentials',
    users: [{ username: required('ORCE_ADMIN_USER'), password: required('ORCE_ADMIN_PASSWORD_HASH'), permissions: '*' }],
    tokens: function (token) {
      const offered = Buffer.from(String(token))
      const match = offered.length === readToken.length && crypto.timingSafeEqual(offered, readToken)
      return Promise.resolve(match ? { user: 'bdd-observer', permissions: 'read' } : null)
    }
  },

  // Every request Express serves passes here first, the flow endpoints' too, so the first check is
  // the one that ORCE does not accept compressed request bodies: a request with a Content-Encoding
  // other than a single identity is refused with 415 before its body is read (a command in the
  // shape below). Besides the few requests Node.js answers itself (an Expect it does not know,
  // CONNECT), only an OPTIONS request, which the CORS handler answers with 204, a request with
  // Connection: Upgrade and an Upgrade header (the editor's /comms WebSocket among them), which
  // Node.js hands to the upgrade listeners instead, and the uibuilder Socket.IO path, which its own
  // server takes before Express, do not come here; none of them decodes a Content-Encoding.
  //
  // The admin API is mounted at the same root as the flow endpoints and parses every JSON body
  // first. A malformed one would be refused there, with an HTML page and a plain-text stack
  // trace in the log, before the flow could refuse it. The body of a command (lifecycle, scenario
  // hook) is read here instead, as text, with the size limit the JSON parser applies; the parsing
  // is left to the flow, whose catch node answers and records the error as JSON. A body that
  // cannot be read at all (too large, a charset it cannot decode) is refused here in the same shape.
  // The match below is on the path under the shared root, so both roots are fixed here: a flow
  // endpoint under another root would reach the admin API's parser again.
  httpAdminRoot: '/',
  httpNodeRoot: '/',
  httpAdminMiddleware: function (req, res, next) {
    if (!identityBody(req)) return refuseCompressed(req, res)
    if (req.method !== 'POST' || !COMMAND_PATH.test(req.path)) return next()
    readCommandBody(req, res, function (err) {
      if (!err) return next()
      const tooLarge = err.status === 413
      refuseCommand(res, tooLarge ? 413 : 400, tooLarge ? `must not be larger than ${COMMAND_LIMIT}` : 'could not be read')
    })
  },

  // Replaces the upstream console logger: the only handler is the JSON one (TDR logging).
  logging: { json: { level: 'info', metrics: false, audit: false, handler: jsonLogger } },

  // The flow's own HTTP endpoints, including the lifecycle command endpoint.
  httpNodeAuth: { user: required('ORCE_HTTP_USER'), pass: required('ORCE_HTTP_PASSWORD_HASH') },

  // The admin API returns context values through the same encoder as the debug sidebar; the
  // lifecycle results must come back whole, not truncated at the 1000-character default.
  debugMaxLength: 1000000,

  // uibuilder sends usage telemetry (an instance id, versions, the platform and counts) to its
  // author's server by default. ORCE sends none: the log says "Telemetry: Off".
  uibuilder: { telemetryEnabled: false }
}
