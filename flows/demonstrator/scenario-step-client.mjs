import https from 'node:https';
import {randomUUID} from 'node:crypto';
import {performance} from 'node:perf_hooks';
import {setTimeout as sleep} from 'node:timers/promises';

export const STEP_NAMES = Object.freeze([
  'publish-status','read-status','retire-fixture-token','verify-revocation',
  'reset-resource','reset-participant','observe-bootstrap'
]);
const fail = (code, step) => Object.assign(new Error(code), {code, step});
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const maxBytes = 64 * 1024;
const maxErrorBytes = 8 * 1024;
const runnerCodes = new Set([
  'HOOK-UNAUTHENTICATED','HOOK-AUTH-UNAVAILABLE','HOOK-REQUEST-INVALID',
  'HOOK-REQUEST-CONFLICT','HOOK-REQUEST-IN-FLIGHT','HOOK-STALE-GENERATION',
  'HOOK-RECORD-FAILED','HOOK-STEP-UNAVAILABLE','HOOK-STEP-UNSUPPORTED',
  'HOOK-STEP-INVALID','HOOK-STEP-FAILED','HOOK-BACKEND-UNREACHABLE'
]);
function runnerReason(payload, name, requestId) {
  // Authentication and request parsing can fail before the runner has an ID.
  if (!requestId || !object(payload) || payload.step !== name ||
      (Object.hasOwn(payload,'requestId') && payload.requestId !== requestId) ||
      Object.hasOwn(payload,'value') || !runnerCodes.has(payload.error?.code)) return;
  return payload.error.code;
}
const reasonField = value => typeof value === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(value);

// Opt-in runner adapter. The settings owner provides an atomic, durable
// generation allocator shared by all attempts on the same runner. The context
// is created once per operator action, never from browser-supplied fields.
export function createRunnerContracts({reserveGeneration}) {
  if (typeof reserveGeneration !== 'function') throw fail('SCENARIO_CONFIG_INVALID');
  const generations = new WeakMap();
  const validClaim = s => typeof s === 'string' && s.trim() && Buffer.byteLength(s) <= 256;
  return Object.fromEntries([...STEP_NAMES,'acquire-route'].map(name => [name, {
    method:'POST', path:'steps/' + name,
    encode(value, context) {
      const {scenarioId,preferredUsername,subject} = context;
      if (typeof scenarioId !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(scenarioId) ||
          !validClaim(preferredUsername) || !validClaim(subject) ||
          (!['publish-status','retire-fixture-token'].includes(name) && value !== undefined))
        throw fail('SCENARIO_CONTRACT_INVALID',name);
      if (!generations.has(context)) {
        let generation;
        try { generation = reserveGeneration(); }
        catch { throw fail('SCENARIO_CHECKPOINT_UNAVAILABLE',name); }
        if (!Number.isSafeInteger(generation) || generation < 1) throw fail('SCENARIO_CONTRACT_INVALID',name);
        generations.set(context,generation);
      }
      return {requestId:randomUUID(),scenarioId,generation:generations.get(context),
        operator:{preferredUsername,subject},...(value === undefined ? {} : {value})};
    },
    decode(reply,{encoded}) {
      if (!object(reply) || reply.requestId !== encoded.requestId || reply.step !== name ||
          Object.hasOwn(reply,'error') || !Object.hasOwn(reply,'value'))
        throw fail('SCENARIO_RESPONSE_INVALID',name);
      if (name !== 'publish-status') return reply.value;
      if (reply.value !== encoded.value) throw fail('SCENARIO_RESPONSE_INVALID',name);
      return true;
    }
  }]));
}

export function createScenarioStepClient({baseURL, getBearerToken, contracts, timeoutMs = 15000, bootstrapTimeoutMs = timeoutMs}, {
  request = https.request, wait = sleep, now = () => performance.now()
} = {}) {
  let base;
  try { base = new URL(baseURL); } catch { throw fail('SCENARIO_ENDPOINT_INVALID'); }
  if (base.protocol !== 'https:' || base.username || base.password || base.search || base.hash ||
      typeof getBearerToken !== 'function' || !object(contracts) ||
      !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 120000 ||
      !Number.isSafeInteger(bootstrapTimeoutMs) || bootstrapTimeoutMs < 1 || bootstrapTimeoutMs > 150000)
    throw fail('SCENARIO_CONFIG_INVALID');
  const resolved = new Map();
  for (const [name, contract] of Object.entries(contracts)) {
    if ((!STEP_NAMES.includes(name) && name !== 'acquire-route') || !object(contract) ||
        !['GET','POST'].includes(contract.method) || typeof contract.path !== 'string' ||
        !/^[A-Za-z0-9][A-Za-z0-9/_-]*$/.test(contract.path) ||
        typeof contract.encode !== 'function' || typeof contract.decode !== 'function')
      throw fail('SCENARIO_CONTRACT_INVALID', name);
    const statuses = contract.statuses ?? [200], responseType = contract.responseType ?? 'json';
    if (!Array.isArray(statuses) || !statuses.length || statuses.some(status => ![200,201,204].includes(status)) ||
        !['json','empty'].includes(responseType)) throw fail('SCENARIO_CONTRACT_INVALID', name);
    const url = new URL(base.href.replace(/\/+$/, '') + '/' + contract.path);
    if (url.origin !== base.origin) throw fail('SCENARIO_CONTRACT_INVALID', name);
    resolved.set(name, {...contract, statuses:[...statuses], responseType, url: url.href});
  }
  if (STEP_NAMES.some(name => !resolved.has(name))) throw fail('SCENARIO_CONTRACT_INCOMPLETE');

  async function cacheExpiry(value) {
    if (!object(value) || Object.keys(value).some(key => !['statusListSeconds','trustListSeconds'].includes(key)))
      throw fail('SCENARIO_CACHE_WAIT_INVALID', 'fixture-cache-expiry');
    const status = value.statusListSeconds ?? 0, trust = value.trustListSeconds ?? 0;
    if (![0,60].includes(status) || ![0,300].includes(trust) || !(status || trust))
      throw fail('SCENARIO_CACHE_WAIT_INVALID', 'fixture-cache-expiry');
    // Called after read-back. Both cache TTLs run from this conservative start;
    // a heartbeat or an unrelated event cannot shorten either interval.
    const until = now() + Math.max(status, trust) * 1000;
    while (now() < until) await wait(Math.ceil(until - now()));
    return true;
  }

  function project(name, value) {
    switch (name) {
      case 'publish-status':
      case 'retire-fixture-token':
        if (value === true) return true;
        break;
      case 'read-status':
        if (value === 0 || value === 1) return value;
        break;
      case 'verify-revocation':
        if (value === 'verified' || value === 'revoked') return value;
        break;
      case 'acquire-route':
        // The hook compares the observed result with the expected refusal.
        // Keep the observed outcome even when that comparison will fail.
        if (value?.outcome === 'activated') return {outcome:'activated'};
        if (value?.outcome === 'refused' && reasonField(value.code) &&
            (value.cause === '' || reasonField(value.cause)))
          return {outcome:'refused',code:value.code,cause:value.cause};
        break;
      case 'reset-resource':
        if (value?.status === 'reset' && value.seedVersion === 'v1') return {status:'reset',seedVersion:'v1'};
        break;
      case 'reset-participant':
        if (value?.state === 'idle' && Array.isArray(value.history) && value.history.length === 1 &&
            value.history[0].state === 'idle' && value.history[0].reason === 'reset')
          return {state:'idle',history:[{state:'idle',reason:'reset'}]};
        break;
      case 'observe-bootstrap':
        if (value === 'ready') return value;
    }
    throw fail('SCENARIO_RESPONSE_INVALID', name);
  }

  return async function step(name, value, context) {
    if (name === 'fixture-cache-expiry' || name === 'cache-expiry') return cacheExpiry(value);
    const contract = resolved.get(name);
    // Tamper has not been offered by this backend. Never fabricate its result.
    if (!contract) throw fail('SCENARIO_STEP_UNAVAILABLE', name);
    if ((name === 'publish-status' && value !== 0 && value !== 1) ||
        (name === 'retire-fixture-token' && value !== 'participant-reader'))
      throw fail('INVALID_SCENARIO_INPUT', name);
    let token, body, encoded;
    try {
      token = await getBearerToken();
      if (typeof token !== 'string' || !/^[A-Za-z0-9\-._~+/]+=*$/.test(token) || token.length > 8192)
        throw fail('SCENARIO_AUTH_UNCONFIGURED', name);
    } catch { throw fail('SCENARIO_AUTH_UNCONFIGURED', name); }
    try {
      encoded = contract.encode(value,context);
      if (contract.method === 'GET') {
        if (encoded !== undefined) throw fail('SCENARIO_CONTRACT_INVALID', name);
      } else {
        if (!object(encoded)) throw fail('SCENARIO_CONTRACT_INVALID', name);
        body = JSON.stringify(encoded);
        if (Buffer.byteLength(body) > maxBytes) throw fail('SCENARIO_CONTRACT_INVALID', name);
      }
    } catch (error) {
      if (error?.code === 'SCENARIO_CHECKPOINT_UNAVAILABLE') throw fail(error.code, name);
      throw fail('SCENARIO_CONTRACT_INVALID', name);
    }
    const result = await new Promise((resolve, reject) => {
      let settled = false, req, response, httpFailure;
      const finish = (error, value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (error) { reject(httpFailure || error); response?.destroy(); req?.destroy(); }
        else resolve(value);
      };
      const deadline = name === 'observe-bootstrap' ? bootstrapTimeoutMs : timeoutMs;
      const timer = setTimeout(() => finish(fail('SCENARIO_STEP_TIMEOUT', name)), deadline);
      try {
        req = request(contract.url, {method:contract.method,rejectUnauthorized:true,
          headers:{accept:'application/json',authorization:'Bearer ' + token,
            ...(body ? {'content-type':'application/json','content-length':Buffer.byteLength(body)} : {})}}, res => {
          response = res;
          if (settled) { res.destroy(); return; }
          const json = res.headers['content-type']?.split(';')[0].trim().toLowerCase() === 'application/json';
          if (!contract.statuses.includes(res.statusCode)) {
            const code = [401,403].includes(res.statusCode) ? 'SCENARIO_AUTH_REJECTED' :
              res.statusCode === 409 ? 'SCENARIO_BACKEND_CONFLICT' : 'SCENARIO_HTTP_FAILURE';
            httpFailure = fail(code,name);
            if (!json || !encoded?.requestId) return finish(httpFailure);
          }
          if (contract.responseType === 'json' && !json)
            return finish(fail('SCENARIO_RESPONSE_INVALID', name));
          let size = 0;
          const parts = [];
          res.on('data', chunk => {
            if (settled) return;
            size += chunk.length;
            if (size > (httpFailure ? maxErrorBytes : maxBytes)) finish(fail('SCENARIO_RESPONSE_TOO_LARGE', name));
            else parts.push(chunk);
          });
          res.on('error', () => finish(fail('SCENARIO_CONNECTION_FAILED', name)));
          res.on('aborted', () => finish(fail('SCENARIO_CONNECTION_FAILED', name)));
          res.on('end', () => {
            if (settled) return;
            try {
              const text = Buffer.concat(parts).toString('utf8');
              if (httpFailure) {
                const code = runnerReason(JSON.parse(text),name,encoded.requestId);
                if (code) httpFailure.runnerCode = code;
                return finish(httpFailure);
              }
              if (contract.responseType === 'empty' && text.length) throw Error();
              const payload = contract.responseType === 'empty' ? null : JSON.parse(text);
              finish(null, project(name, contract.decode(payload, {status:res.statusCode,encoded})));
            }
            catch { finish(fail('SCENARIO_RESPONSE_INVALID', name)); }
          });
        });
        req.on('error', () => finish(fail('SCENARIO_CONNECTION_FAILED', name)));
        req.end(body);
      } catch { finish(fail('SCENARIO_CONNECTION_FAILED', name)); }
    });
    // No automatic retries: a timed-out mutation may have succeeded remotely.
    // The existing ORCE lock remains failed until an explicit restore succeeds.
    return result;
  };
}
