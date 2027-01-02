// IF-06 orchestration. The deployment supplies a trusted PR adapter, never a TSPA writer.
// The factory is self-contained so the identity flow can embed the same implementation.
// validate checks a change's shape, for new changes and for what the journal, the provider's baseline
// and read-back hold; approve (optional) checks only what is newly submitted, a revert included, so a
// change the deployment no longer approves can still be read and backed out.
function createGovernedConfig({provider, validate, approve, beginPublication, randomUUID, now = Date.now,
  fixtureOnly = false, journal, timeoutMs = 10000} = {}) {
  const commands = ['config-submit', 'config-status', 'config-revert'];
  let enabled = false, stopped = false;
  const records = new Map();
  let active = null;
  const copy = value => JSON.parse(JSON.stringify(value));
  const auditTime = () => new Date(now()).toISOString();
  const validId = value => typeof value === 'string' &&
    /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(value);
  const revision = value => typeof value === 'string' && /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(value);
  const reject = (status, code) => ({status, code});
  const result = (row, status = 200) => ({status, data:copy(row.public)});
  const unavailable = () => reject(503, 'CFG-PROVIDER-UNAVAILABLE');
  const conflict = () => reject(409, 'SCENARIO_CONFLICT');
  // Bound the caller even if the integration ignores its own deadline.
  // Expiry after submission never permits a second publication.
  async function call(method,...args) {
    let timer;
    try {
      const deadline = new Promise((_,fail) => {timer = setTimeout(() => fail(Error()),timeoutMs);});
      return await Promise.race([provider[method](...args),deadline]);
    } finally { clearTimeout(timer); }
  }

  // Use the exact same local validation as preview. Keep uncontracted issuer
  // changes out even if a future adapter claims to understand them.
  function draft(input) {
    if (!['trust-zone','policy-ref','measurement','mock-replacement','protected-resource','participant-backend',
      'attestation-procedure','dns-record'].includes(input?.kind)) throw Error();
    const {kind, target, payload} = validate(input);
    if (kind === 'measurement' && !/^sha256:[0-9a-f]{64}$/.test(payload.digest)) throw Error();
    return {kind, target, payload:copy(payload)};
  }
  function same(a, b) {
    return a.kind === b.kind && a.target === b.target &&
      Object.keys(a.payload).length === Object.keys(b.payload).length &&
      Object.keys(a.payload).every(k => Object.hasOwn(b.payload, k) && a.payload[k] === b.payload[k]);
  }
  function release(row) {
    if (active !== row) return;
    row.release();
    active = null;
  }
  // The pending change is already journalled before provider submission.
  // Release only this instance's publication lease. Never clear the journal
  // or release a scenario hook owned by a different operation.
  function stop() {
    stopped = true;
    enabled = false;
    if (active) release(active);
  }
  function remember(row) {
    if (records.size >= 128) {
      const candidates = [...records.values()].filter(r => r !== row.original);
      const evict = candidates.find(r => r.public.progress === 'rejected') || candidates[0];
      records.delete(evict.public.change.change_id);
    }
    records.set(row.public.change.change_id,row);
  }
  // Only the private server journal may supply these records. Never persist
  // adapter objects, promises, sessions, lock callbacks or provider responses.
  function checkpoint(finished = false) {
    if (stopped) return false;
    if (fixtureOnly === true) return true;
    try {
      const snapshot = {version:1,active:finished ? null : active.public.change.change_id,
        records:[...records.values()].map(({public:data,baseline,baseRevision,identity,merged,revertId}) =>
          ({public:data,baseline,baseRevision,identity,merged,revertId}))};
      if (journal.save(copy(snapshot)) !== true) throw Error();
      return true;
    } catch {
      enabled = false;
      return false;
    }
  }
  function recorded(row,status = 200,finished = false) {
    if (!checkpoint(finished)) return unavailable();
    if (finished) release(row);
    return result(row,status);
  }
  function restore() {
    journal ??= provider.journal;
    if (typeof journal?.load !== 'function' || typeof journal.save !== 'function') throw Error();
    const snapshot = copy(journal.load());
    if (snapshot?.version !== 1 || !Array.isArray(snapshot.records) || snapshot.records.length > 128 ||
        (snapshot.active !== null && !validId(snapshot.active))) throw Error();
    for (const saved of snapshot.records) {
      const {public:data,baseline,baseRevision,identity,merged,revertId} = saved;
      const {change,progress,receipt,readBack,reverts} = data;
      const {change_id:id,kind,target,payload,requested_by:actor,phase} = change;
      const pending = id === snapshot.active;
      const states = pending ? ['submission-unknown','unavailable','review','merged','published','read-back-mismatch'] :
        ['verified','rolled-back','rejected'];
      if (!validId(id) || records.has(id) || !states.includes(progress) ||
          typeof actor !== 'string' || !actor.trim() || (reverts && !validId(reverts)) ||
          (revertId && !validId(revertId)) || (merged !== undefined && merged !== true) ||
          (pending && phase !== (change.pr_url ? 'applied' : 'validated'))) throw Error();
      draft({kind,target,payload});
      const row = {public:data,merged,revertId};
      if (progress === 'rejected') {
        if (phase !== 'rejected' || typeof change.reason_code !== 'string') throw Error();
      } else {
        if (!revision(baseRevision) || !identity || typeof identity !== 'object' || Array.isArray(identity) ||
            Object.keys(identity).some(k => !['framework','uuid'].includes(k))) throw Error();
        if (Object.keys(identity).length && (typeof identity.framework !== 'string' ||
            !/^[a-z0-9.-]{1,253}$/.test(identity.framework) || !validId(identity.uuid))) throw Error();
        row.baseline = draft(baseline);
        if (row.baseline.kind !== kind || (kind !== 'trust-zone' && row.baseline.target !== target) ||
            same(row.baseline,change)) throw Error();
        row.identity = identity;
        row.baseRevision = baseRevision;
        if (receipt && (!validReceipt(row,receipt) || !merged)) throw Error();
        if (!pending && (!receipt || readBack?.matched !== true || !change.pr_url ||
            phase !== (reverts ? 'rolled_back' : 'applied'))) throw Error();
      }
      if (change.pr_url) markPR(row,change);
      if (pending && reverts) {
        row.original = records.get(reverts);
        if (row.original?.revertId !== id || row.original.public.progress !== 'verified' ||
            !same(change,row.original.baseline)) throw Error();
      }
      records.set(id,row);
    }
    if (snapshot.active !== null) {
      const row = records.get(snapshot.active);
      if (!row) throw Error();
      row.release = beginPublication({recover:true});
      if (typeof row.release !== 'function') throw Error();
      active = row;
    }
  }
  try {
    enabled = Number.isSafeInteger(timeoutMs) && timeoutMs > 0 && timeoutMs <= 10000 &&
      [validate, beginPublication, randomUUID].every(fn => typeof fn === 'function') &&
      (approve === undefined || typeof approve === 'function') &&
      ['validate','submit','status','readBack'].every(key => typeof provider?.[key] === 'function');
    if (enabled && fixtureOnly !== true) restore();
  } catch { enabled = false; }
  function validReceipt(row,receipt) {
    return receipt?.change_id === row.public.change.change_id && revision(receipt.revision) &&
      receipt.revision.length === row.baseRevision.length && receipt.revision !== row.baseRevision &&
      (!row.public.receipt || receipt.revision === row.public.receipt.revision) &&
      receipt.framework === row.identity.framework && receipt.uuid === row.identity.uuid;
  }
  function markPR(row, state) {
    const change = row.public.change;
    if (state?.change_id !== change.change_id || typeof state.pr_url !== 'string' ||
        !/^https:\/\/github\.com\/[a-zA-Z0-9_-]+\/[a-zA-Z0-9_.-]+\/pull\/[1-9][0-9]*$/.test(state.pr_url) ||
        (change.pr_url && change.pr_url !== state.pr_url)) throw Error();
    if (!change.pr_url) Object.assign(change, {phase:'applied', pr_url:state.pr_url, audit_ts:auditTime()});
  }

  async function submit(input, operator, original) {
    if (active) return conflict();
    if (original && (original.public.progress !== 'verified' || original.revertId)) {
      return reject(409, 'CFG-REVERT-NOT-AVAILABLE');
    }
    let next;
    try { next = draft(input); if (approve) approve(next); }
    catch (e) { return reject(400, e.code === 'CFG-REAL-API-UNAVAILABLE' ? e.code : 'CFG-SCHEMA-INVALID'); }
    let id, unlock;
    try {
      id = randomUUID();
      if (!validId(id) || records.has(id)) return unavailable();
      unlock = beginPublication();
    } catch { return unavailable(); }
    if (typeof unlock !== 'function') return conflict();
    const change = {change_id:id, ...next, requested_by:operator, phase:'preview'};
    const row = {release:unlock, original, public:{change, progress:'submission-unknown'}};
    if (original) row.public.reverts = original.public.change.change_id;
    active = row;
    let context;
    try {
      const validation = await call('validate',copy(change), {reverts:row.public.reverts});
      if (stopped) return unavailable();
      const fail = code => {
        Object.assign(change,{phase:'rejected',reason_code:code});
        row.public.progress = 'rejected';
        remember(row);
        const saved = checkpoint(true);
        release(row);
        return saved ? {...result(row,422),code} : unavailable();
      };
      if (validation?.json_schema === false) return fail('CFG-SCHEMA-INVALID');
      if (validation?.shacl === false) return fail('CFG-SHAPE-INVALID');
      if (next.kind === 'policy-ref' && validation?.registry === false) return fail('CFG-REGISTRY-INVALID');
      if (validation?.json_schema !== true || validation.shacl !== true ||
          (next.kind === 'policy-ref' && validation.registry !== true)) throw Error();
      // A reviewed revert requires a known previous value. Creation/removal needs
      // its own approved contract; never treat an absent baseline as deletion.
      row.baseline = draft(validation.baseline);
      if (row.baseline.kind !== next.kind ||
          (next.kind !== 'trust-zone' && row.baseline.target !== next.target) ||
          !revision(validation.baseRevision)) return fail('CFG-BASELINE-INVALID');
      if (original && (!same(row.baseline, original.public.change) ||
          validation.baseRevision !== original.public.receipt.revision)) return fail('CFG-BASELINE-CHANGED');
      if (same(row.baseline, next)) return fail('CFG-NO-CHANGE');
      row.identity = {};
      if (validation.framework !== undefined || validation.uuid !== undefined) {
        if (typeof validation.framework !== 'string' || !/^[a-z0-9.-]{1,253}$/.test(validation.framework) ||
            !validId(validation.uuid)) return fail('CFG-BASELINE-INVALID');
        row.identity = {framework:validation.framework, uuid:validation.uuid};
      }
      if (original && (row.identity.framework !== original.identity.framework ||
          row.identity.uuid !== original.identity.uuid)) return fail('CFG-BASELINE-CHANGED');
      row.baseRevision = validation.baseRevision;
      context = {baseline:copy(row.baseline), baseRevision:row.baseRevision,
        ...row.identity, ...(original ? {reverts:row.public.reverts} : {})};
      change.phase = 'validated';
      change.validation = {json_schema:true, shacl:true};
    } catch {
      release(row);
      return unavailable();
    }

    remember(row);
    if (original) original.revertId = id;
    if (!checkpoint()) {
      release(row);
      return unavailable();
    }
    row.submitting = true;
    try {
      // Only this call can request a PR. Never retry a lost acknowledgement.
      const response = await call('submit',copy(change), context);
      if (stopped) return unavailable();
      markPR(row,response);
      row.public.progress = 'review';
      return recorded(row);
    } catch {
      if (stopped) return unavailable();
      row.public.progress = 'submission-unknown';
      return result(row, 202);
    } finally { row.submitting = false; }
  }

  async function reconcile(row) {
    const data = row.public, change = data.change;
    try {
      const state = await call('status',change.change_id);
      if (stopped) return unavailable();
      if (state?.change_id !== change.change_id) throw Error();
      // Rejection means the adapter has positively established no publish took place.
      if (state.status === 'rejected' && !row.merged) {
        if (change.pr_url || state.pr_url) markPR(row, state);
        change.phase = 'rejected';
        change.reason_code = 'CFG-REVIEW-REJECTED';
        data.progress = 'rejected';
        if (row.original) delete row.original.revertId;
        return recorded(row,200,true);
      }
      markPR(row, state);
      if (state.status === 'review' && !row.merged) data.progress = 'review';
      else if (state.status === 'merged' && !data.receipt) {
        row.merged = true;
        data.progress = 'merged';
      } else if (state.status === 'published') {
        row.merged = true;
        const receipt = state.receipt;
        if (!validReceipt(row,receipt)) throw Error();
        data.receipt ??= {change_id:change.change_id, revision:receipt.revision, ...row.identity, observedAt:auditTime()};
        data.progress = 'published';
        delete data.readBack;
        const proof = await call('readBack',copy(change), copy(data.receipt));
        if (stopped) return unavailable();
        const matched = proof?.framework === row.identity.framework && proof?.uuid === row.identity.uuid &&
          same(change, draft(proof.effective));
        data.readBack = {observedAt:auditTime(), matched};
        if (!matched) data.progress = 'read-back-mismatch';
        else {
          data.progress = row.original ? 'rolled-back' : 'verified';
          if (row.original) {
            change.phase = 'rolled_back';
            row.original.public.progress = 'rolled-back';
            row.original.public.revertedBy = change.change_id;
          }
          return recorded(row,200,true);
        }
      } else throw Error();
      return recorded(row);
    } catch {
      // Receipts remain evidence of publication, never of effective state.
      data.progress = data.receipt ? 'published' : 'unavailable';
      delete data.readBack;
      return recorded(row, 202);
    }
  }

  async function command(type, data, session) {
    if (!commands.includes(type)) return reject(400, 'INVALID_COMMAND');
    const operator = session?.claims?.preferred_username;
    if ((session?.role !== 'ztd-operator' && !(type === 'config-status' && session?.role === 'ztd-observer')) ||
        typeof operator !== 'string' || !operator.trim()) return reject(403, 'CFG-NOT-AUTHORISED');
    if (!enabled) return unavailable();
    if (type === 'config-submit') return submit(data, operator);
    if (!data || !validId(data.change_id) || Object.keys(data).length !== 1) return reject(400, 'CFG-SCHEMA-INVALID');
    const row = records.get(data.change_id);
    if (!row) return reject(404, 'CFG-CHANGE-NOT-FOUND');
    if (type === 'config-revert') return submit(row.baseline, operator, row);
    if (row.submitting) return reject(409, 'CFG-SUBMISSION-IN-PROGRESS');
    if (active !== row) return result(row);
    // Multiple observers share one read-only poll. No observer can initiate a change.
    row.poll ??= reconcile(row).finally(() => { delete row.poll; });
    return row.poll;
  }
  return {get enabled() { return enabled; }, busy:() => active !== null, command, stop};
}

export { createGovernedConfig };
