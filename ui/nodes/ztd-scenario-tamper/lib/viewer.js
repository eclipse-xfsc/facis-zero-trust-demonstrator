// The viewer's role, read from the access token the UI backend forwards with an operator action
// (docs/identity-model.md, "Tokens and claims"): signature against the realm's JWKS, issuer,
// audience, expiry, and exactly one of the two realm roles. Nothing the caller states about the
// viewer is believed; only a token the realm signed is.
'use strict'

const crypto = require('node:crypto')
const fs = require('node:fs')
const http = require('node:http')
const https = require('node:https')

const ROLE_OPERATOR = 'ztd-operator'
const ROLE_OBSERVER = 'ztd-observer'
const KEYS_MAX_AGE_MS = 60000
const KEYS_MAX_BYTES = 131072
const TOKEN_MAX_LENGTH = 32768
const CLOCK_SKEW_SECONDS = 30

function failure (code, message) {
  return Object.assign(new Error(message || code), { code })
}

// A viewer holds exactly one role; neither or both is no role (docs/identity-model.md, "Roles").
function roleOf (claims) {
  const roles = claims && claims.realm_access && Array.isArray(claims.realm_access.roles) ? claims.realm_access.roles : []
  const operator = roles.includes(ROLE_OPERATOR)
  const observer = roles.includes(ROLE_OBSERVER)
  if (operator === observer) return null
  return operator ? ROLE_OPERATOR : ROLE_OBSERVER
}

// The realm's keys from where the server operator says they are: an http(s) URL (the realm's certs
// endpoint) or a file: URL (the same document, mounted). Never a location taken from a request.
function readKeys (location) {
  const url = new URL(location)
  if (url.protocol === 'file:') {
    return new Promise((resolve, reject) => {
      fs.readFile(url, 'utf8', (err, text) => err ? reject(failure('KEYS-UNAVAILABLE')) : resolve(text))
    })
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return Promise.reject(failure('KEYS-UNAVAILABLE'))
  return new Promise((resolve, reject) => {
    const request = (url.protocol === 'https:' ? https : http).get(url, { timeout: 10000 }, (response) => {
      if (response.statusCode !== 200) { response.resume(); return reject(failure('KEYS-UNAVAILABLE')) }
      let size = 0
      const parts = []
      response.on('data', (chunk) => {
        size += chunk.length
        if (size > KEYS_MAX_BYTES) { request.destroy(); reject(failure('KEYS-UNAVAILABLE')) } else parts.push(chunk)
      })
      response.on('end', () => resolve(Buffer.concat(parts).toString('utf8')))
      response.on('error', () => reject(failure('KEYS-UNAVAILABLE')))
    })
    request.on('timeout', () => request.destroy(failure('KEYS-UNAVAILABLE')))
    request.on('error', () => reject(failure('KEYS-UNAVAILABLE')))
  })
}

// createVerifier({ issuer, audience, keysUrl }) -> { configured, verify(token) }.
// verify resolves to { subject, username, role } or rejects with a code:
//   TOKEN-MISSING, TOKEN-INVALID, TOKEN-EXPIRED  the caller is not a known viewer (401)
//   KEYS-UNAVAILABLE                             the realm's keys could not be read (503)
function createVerifier (options) {
  const issuer = options.issuer || ''
  const audience = options.audience || 'ztd-ui'
  const keysUrl = options.keysUrl || (issuer ? `${issuer}/protocol/openid-connect/certs` : '')
  const read = options.readKeys || readKeys
  const now = options.now || Date.now
  let keys = null
  let keysAt = 0

  async function load (force) {
    if (keys && !force && now() - keysAt < KEYS_MAX_AGE_MS) return keys
    let document
    try { document = JSON.parse(await read(keysUrl)) } catch (_) { throw failure('KEYS-UNAVAILABLE') }
    if (!document || !Array.isArray(document.keys) || document.keys.length > 32) throw failure('KEYS-UNAVAILABLE')
    keys = document.keys
    keysAt = now()
    return keys
  }

  const usable = (kid) => (k) => k && k.kid === kid && k.kty === 'RSA' && (!k.alg || k.alg === 'RS256') && (!k.use || k.use === 'sig')

  async function verify (token) {
    if (typeof token !== 'string' || token.length === 0) throw failure('TOKEN-MISSING')
    if (token.length > TOKEN_MAX_LENGTH) throw failure('TOKEN-INVALID')
    const parts = token.split('.')
    if (parts.length !== 3) throw failure('TOKEN-INVALID')
    let header, claims
    try {
      header = JSON.parse(Buffer.from(parts[0], 'base64url'))
      claims = JSON.parse(Buffer.from(parts[1], 'base64url'))
    } catch (_) { throw failure('TOKEN-INVALID') }
    if (!header || header.alg !== 'RS256' || typeof header.kid !== 'string' || header.crit) throw failure('TOKEN-INVALID')
    if (!claims || typeof claims !== 'object' || Array.isArray(claims)) throw failure('TOKEN-INVALID')

    let key = (await load(false)).find(usable(header.kid))
    if (!key) key = (await load(true)).find(usable(header.kid)) // a key the realm rotated in
    if (!key || Buffer.from(String(key.n || ''), 'base64url').length < 256) throw failure('TOKEN-INVALID')
    let valid = false
    try {
      valid = crypto.verify('RSA-SHA256', Buffer.from(`${parts[0]}.${parts[1]}`),
        crypto.createPublicKey({ key: { kty: 'RSA', n: key.n, e: key.e }, format: 'jwk' }), Buffer.from(parts[2], 'base64url'))
    } catch (_) { valid = false }
    if (!valid) throw failure('TOKEN-INVALID')

    const seconds = Math.floor(now() / 1000)
    const aud = typeof claims.aud === 'string' ? [claims.aud] : claims.aud
    if (claims.iss !== issuer || !Array.isArray(aud) || !aud.includes(audience)) throw failure('TOKEN-INVALID')
    if (claims.azp !== undefined && claims.azp !== audience) throw failure('TOKEN-INVALID')
    if (typeof claims.sub !== 'string' || !claims.sub) throw failure('TOKEN-INVALID')
    if (typeof claims.iat !== 'number' || claims.iat > seconds + CLOCK_SKEW_SECONDS) throw failure('TOKEN-INVALID')
    if (claims.nbf !== undefined && (typeof claims.nbf !== 'number' || claims.nbf > seconds + CLOCK_SKEW_SECONDS)) throw failure('TOKEN-INVALID')
    if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp)) throw failure('TOKEN-INVALID')
    if (claims.exp <= seconds) throw failure('TOKEN-EXPIRED')
    return {
      subject: claims.sub,
      username: typeof claims.preferred_username === 'string' && claims.preferred_username ? claims.preferred_username : claims.sub,
      role: roleOf(claims)
    }
  }

  return { configured: Boolean(issuer && keysUrl), verify }
}

module.exports = { createVerifier, roleOf, ROLE_OPERATOR, ROLE_OBSERVER }
