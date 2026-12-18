'use strict';
// Private settings dependency. Require a pre-provisioned, dedicated file and
// flush every record before reporting success. No requests, responses or names.
const fs=require('node:fs');
const path=require('node:path');
// Keep diagnostic fields bounded even when a caller supplies extra metadata.
const steps = new Set(['publish-status','read-status','retire-fixture-token','verify-revocation',
  'acquire-route','reset-resource','reset-participant','observe-bootstrap','recovery-checkpoint',
  'fixture-cache-expiry','cache-expiry','publish-measurements','read-measurements',
  'gateway-measurement','verify-new-channel']);
const codeField = value => typeof value==='string' && /^[A-Za-z0-9_-]{1,64}$/.test(value);
function details({step,failureCode,runnerCode,acquireRoute}) {
  const result={};
  if (steps.has(step)) result.step=step;
  if (typeof failureCode==='string' && /^SCENARIO_[A-Z0-9_]{1,60}$/.test(failureCode))
    result.failureCode=failureCode;
  if (typeof runnerCode==='string' && /^HOOK-[A-Z0-9-]{1,60}$/.test(runnerCode))
    result.runnerCode=runnerCode;
  if (acquireRoute?.outcome==='activated') result.acquireRoute={outcome:'activated'};
  if (acquireRoute?.outcome==='refused' && codeField(acquireRoute.code) &&
      (acquireRoute.cause==='' || codeField(acquireRoute.cause))) {
    result.acquireRoute={outcome:'refused',code:acquireRoute.code,cause:acquireRoute.cause};
  }
  return result;
}
exports.createAudit=function createAudit({file}={}) {
  const open=()=>{
    if (typeof file!=='string' || !path.isAbsolute(file) ||
        fs.realpathSync(file)!==path.resolve(file)) throw Error('SCENARIO_AUDIT_UNAVAILABLE');
    const fd=fs.openSync(file,fs.constants.O_APPEND|fs.constants.O_WRONLY|(fs.constants.O_NOFOLLOW||0));
    try {
      const stat=fs.fstatSync(fd);
      if (!stat.isFile() || stat.nlink!==1 || process.platform!=='win32' &&
          (stat.uid!==process.getuid() || (stat.mode & 0o077)!==0)) throw Error();
      return fd;
    } catch { fs.closeSync(fd); throw Error('SCENARIO_AUDIT_UNAVAILABLE'); }
  };
  try { fs.closeSync(open()); } catch { return null; }
  return Object.freeze({write(record) {
    const {event,actor,correlation_id,at,action,state,reason_code,attemptId}=record;
    if (event!=='scenario.decision' || !/^[a-f0-9]{64}$/.test(actor) ||
        !/^[0-9a-f-]{36}$/.test(correlation_id) || new Date(at).toISOString()!==at ||
        !['reset','revoke','tamper'].includes(action) ||
        !['requested','denied','failed','completed'].includes(state) ||
        !/^[A-Z0-9_-]{1,80}$/.test(reason_code) ||
        (attemptId!==undefined && !/^[A-Za-z0-9_-]{43}$/.test(attemptId))) throw Error('SCENARIO_AUDIT_INVALID');
    const fd=open();
    try {
      fs.writeFileSync(fd,JSON.stringify({event,actor,correlation_id,at,action,state,reason_code,attemptId,
        ...details(record)})+'\n');
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    return true;
  }});
};
