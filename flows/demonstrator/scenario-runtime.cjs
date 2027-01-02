'use strict';
// Private Node-RED settings module. Keep this file and the approved codecs
// outside the web root. One ORCE writer per recovery file, including rollouts.
const fs = require('node:fs');
const path = require('node:path');
const {randomUUID} = require('node:crypto');
const {createScenarioStepClient,createRunnerContracts} = require('./scenario-step-client.mjs');
const invalid = (code = 'SCENARIO_CHECKPOINT_UNAVAILABLE') => {
  throw Object.assign(new Error(code),{code});
};
function withCheckpoint(operation) {
  try { return operation(); }
  catch { invalid(); }
}

// Keep just the recovery marker. Never persist OIDC IDs, usernames, credentials,
// request/response bodies or the provider's error messages.
function marker(data) {
  if (!data || data.version !== 1 || !['reset','revoke','participant-demo'].includes(data.action) ||
      !/^[a-f0-9]{64}$/.test(data.holder) || !/^[A-Za-z0-9_-]{43}$/.test(data.attemptId) ||
      !Number.isSafeInteger(data.at) || data.at < 0 ||
      (data.status !== undefined && data.status !== 0) ||
      (data.runId !== undefined && !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(data.runId))) invalid();
  const {version,action,holder,attemptId,at,status,runId} = data;
  return {version,action,holder,attemptId,at,status,runId};
}

function syncDirectory(directory) {
  if (process.platform === 'win32') return;
  const fd = fs.openSync(directory,'r');
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

module.exports = function createScenarioRuntime({baseURL,contracts,getBearerToken,timeoutMs,bootstrapTimeoutMs,recoveryFile}) {
  if (typeof recoveryFile !== 'string' || !path.isAbsolute(recoveryFile)) invalid();
  const dir = path.dirname(recoveryFile);
  const requireAcquisition = Boolean(contracts?.['acquire-route']);
  const step = createScenarioStepClient({baseURL,contracts,getBearerToken,timeoutMs,bootstrapTimeoutMs});
  let epoch = 0, held = false;
  function read() {
    fs.accessSync(dir,fs.constants.R_OK | fs.constants.W_OK);
    const stat = fs.lstatSync(recoveryFile,{throwIfNoEntry:false});
    if (!stat) return null;
    if (!stat.isFile() || stat.size > 2048) invalid();
    return marker(JSON.parse(fs.readFileSync(recoveryFile,'utf8')));
  }
  function write(data) {
    if (data === null) {
      fs.unlinkSync(recoveryFile);
    } else {
      const line = JSON.stringify(marker(data)) + '\n';
      const temp = path.join(dir,'.scenario-' + randomUUID());
      const fd = fs.openSync(temp,'wx',0o600);
      try {
        try { fs.writeFileSync(fd,line); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
        fs.renameSync(temp,recoveryFile);
      } finally { fs.rmSync(temp,{force:true}); }
    }
    syncDirectory(dir);
  }

  // A hot redeploy cannot take over an in-flight hook or a governed change.
  // A fresh binding invalidates callbacks from the prior flow instance.
  return Object.freeze({mode:'live',bind() {
    if (held) invalid();
    const id = ++epoch, recovery = withCheckpoint(read);
    function acquire() {
      if (held || id !== epoch) return null;
      held = true;
      let active = true;
      return () => { if (active) { held = false; active = false; } };
    }
    const check = () => { if (!held || id !== epoch) invalid(); };
    return Object.freeze({recovery,acquire,requireAcquisition,
      checkpoint(data) { check(); withCheckpoint(() => write(data)); },
      step(name,value,context) { check(); return step(name,value,context); }
    });
  }});
};

// Production binding for the Zone A runner. Use one writer on persistent
// storage. The generation high-water mark must survive resets and rollbacks.
function configureRunner({baseURL,tokenFile,recoveryFile,statusCacheSeconds = 60}) {
  // The eight-operation integration waits locally. Its TTL must be confirmed
  // against the runner before rollout. There is no TTL discovery endpoint.
  if (statusCacheSeconds !== 60) invalid('SCENARIO_CONFIG_INVALID');
  if (![tokenFile,recoveryFile].every(p => typeof p === 'string' && path.isAbsolute(p)) ||
      [recoveryFile,recoveryFile+'.generation'].some(p => path.resolve(p) === path.resolve(tokenFile)))
    invalid('SCENARIO_CONFIG_INVALID');
  const counter = recoveryFile+'.generation';
  const directory = path.dirname(counter);
  // Provision with 0 for a new runner, or its last committed high-water mark.
  // Never silently recreate a missing counter after a restart.
  function lastGeneration() {
    const stat = fs.lstatSync(counter);
    if (!stat.isFile() || stat.size > 32) invalid();
    const raw = fs.readFileSync(counter,'utf8').trim();
    if (!/^(0|[1-9][0-9]*)$/.test(raw) || !Number.isSafeInteger(Number(raw)+1)) invalid();
    return Number(raw);
  }
  withCheckpoint(lastGeneration);
  function reserveGeneration() {
    const generation = lastGeneration()+1;
    const temp = path.join(directory,'.generation-'+randomUUID());
    const fd = fs.openSync(temp,'wx',0o600);
    try {
      try { fs.writeFileSync(fd,String(generation)+'\n'); fs.fsyncSync(fd); }
      finally { fs.closeSync(fd); }
      fs.renameSync(temp,counter);
      syncDirectory(directory);
    } finally { fs.rmSync(temp,{force:true}); }
    return generation;
  }
  function getBearerToken() {
    try {
      const stat = fs.statSync(tokenFile);
      if (!stat.isFile() || stat.size > 8194) invalid('SCENARIO_AUTH_UNCONFIGURED');
      const value = fs.readFileSync(tokenFile,'utf8').trim();
      if (value.length > 8192 || !/^[A-Za-z0-9\-._~+/]+=*$/.test(value)) invalid('SCENARIO_AUTH_UNCONFIGURED');
      return value;
    } catch { invalid('SCENARIO_AUTH_UNCONFIGURED'); }
  }
  // Validate the mount now, then re-read it for every request after rotation.
  getBearerToken();
  // The runner allows 30s for backend requests and 120s for bootstrap.
  // Leave room for the durable receipt and transport within the 420s UI budget.
  return module.exports({baseURL,recoveryFile,timeoutMs:45000,bootstrapTimeoutMs:150000,
    contracts:createRunnerContracts({reserveGeneration}),getBearerToken});
}

// Evaluate the settings entry once. Each flow bind shares the same epoch and
// lease. A bad deployment setting must leave unrelated flows loadable.
module.exports.forRunner = function forRunner(options) {
  try { return configureRunner(options); }
  catch (error) {
    const code = ['SCENARIO_CHECKPOINT_UNAVAILABLE','SCENARIO_AUTH_UNCONFIGURED'].includes(error?.code)
      ? error.code : 'SCENARIO_CONFIG_INVALID';
    return Object.freeze({mode:'unavailable',code});
  }
};
