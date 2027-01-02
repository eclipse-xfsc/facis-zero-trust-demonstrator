'use strict';

const RUN_ID = /^[A-Za-z0-9._-]{1,64}$/;
const STATE = /^[a-z][a-z_]{0,31}$/;
const REASON = /^[A-Z]{2,5}(-[A-Z0-9]+)+$/;
const BASE_SOURCES = ['guard', 'gateway', 'connector', 'token-store'];
const V2_SOURCES = [...BASE_SOURCES, 'policy', 'participant', 'protected-resource'];
const EXTRA_SOURCES = ['verification', 'admission', 'feed-bridge'];
const KINDS = ['decision','admission','channel_state','token_event','credential_event','step','gap'];
const V2_FIELDS = ['caller_spiffe_id','token_subject','resource','bundle_revision','rule_id'];
const MAX_FRAME = 72 * 1024;
const CLOCK_SKEW_MS = 2_000;
const IDLE_MS = 30_000;
const REQUEST_MS = 8_000;
// A configured Participant run keeps its last events, replayed from sequence zero, so its
// registration, request and status steps stay visible. Only its own phase labels are shown.
const HISTORY = 50;
const PHASES = ['registration','status','request'];
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const shape = (value, required, optional = []) => object(value) &&
  required.every(key => Object.hasOwn(value, key)) &&
  Object.keys(value).every(key => required.includes(key) || optional.includes(key));
const matches = (value, pattern) => typeof value === 'string' && pattern.test(value);
const length = (value, min, max) => typeof value === 'string' &&
  [...value].length >= min && [...value].length <= max;
const seq = value => Number.isSafeInteger(value) && value >= 0 && value < Number.MAX_SAFE_INTEGER;
function timestamp(value) {
  if (typeof value !== 'string') return NaN;
  const match = /^(\d{4})-(\d{2})-(\d{2})[Tt](?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$/.exec(value);
  if (!match) return NaN;
  const [,y,m,d] = match;
  const days = [31, +y%4 === 0 && (+y%100 !== 0 || +y%400 === 0) ? 29 : 28,31,30,31,30,31,31,30,31,30,31];
  return +d >= 1 && +d <= days[+m-1] ? Date.parse(value) : NaN;
}
function source(value, version) {
  if (typeof value !== 'string') return false;
  return EXTRA_SOURCES.includes(value) ||
    (version === 2 ? V2_SOURCES : BASE_SOURCES).some(name => value === name + '-a' || value === name + '-b');
}
function snapshot(value, run) {
  if (!shape(value,['version','run_id','as_of_seq','panels']) || value.version !== 2 ||
      value.run_id !== run || !seq(value.as_of_seq) || !object(value.panels) ||
      !Object.entries(value.panels).every(([key,panel]) => source(key,2) &&
        shape(panel,['state','ts'],['reason_code']) && matches(panel.state,STATE) &&
        (!Object.hasOwn(panel,'reason_code') || matches(panel.reason_code,REASON)) &&
        Number.isFinite(timestamp(panel.ts)))) return null;
  return value;
}
function event(value, run) {
  if (!shape(value,['run_id','seq','ts','source','kind','payload'],['version','correlation_id'])) return null;
  const version = Object.hasOwn(value,'version') ? value.version : 1;
  if ((version !== 2 && Object.hasOwn(value,'version')) || value.run_id !== run || !seq(value.seq) ||
      !source(value.source,version) || !KINDS.includes(value.kind) || !Number.isFinite(timestamp(value.ts)) ||
      (Object.hasOwn(value,'correlation_id') && !length(value.correlation_id,1,128))) return null;
  const p = value.payload;
  const options = ['reason_code','rule_id','detail',...(version === 2 ? [...V2_FIELDS,'tenant'] : [])];
  if (!shape(p,['state'],options) || !matches(p.state,STATE) ||
      (Object.hasOwn(p,'reason_code') && !matches(p.reason_code,REASON)) ||
      (Object.hasOwn(p,'rule_id') && !length(p.rule_id,1,256)) ||
      (Object.hasOwn(p,'detail') && !length(p.detail,0,512))) return null;
  if (['decision','admission'].includes(value.kind) && !['allowed','denied'].includes(p.state)) return null;
  if (p.state === 'denied' && !p.reason_code) return null;
  if (value.kind === 'gap' && (value.source !== 'feed-bridge' || p.reason_code !== 'VIS-STALE')) return null;
  if (value.kind === 'channel_state' && (!['connecting','handshake','attested','draining','closed','refused','lost'].includes(p.state) ||
      (p.state === 'refused' && !matches(p.reason_code,/^CHAN(-[A-Z0-9]+)+$/)))) return null;
  if (version === 2) {
    if (value.kind === 'decision' && !V2_FIELDS.every(key => Object.hasOwn(p,key))) return null;
    if (Object.hasOwn(p,'caller_spiffe_id') && p.caller_spiffe_id !== 'not_evaluated' &&
        (!length(p.caller_spiffe_id,1,2048) || !matches(p.caller_spiffe_id,/^spiffe:\/\/[a-z0-9._-]+(\/[A-Za-z0-9._~%!$&'()*+,;=:@-]+)+$/))) return null;
    if (Object.hasOwn(p,'token_subject') && !length(p.token_subject,1,256)) return null;
    if (Object.hasOwn(p,'resource') && !matches(p.resource,/^[A-Z]{3,7} [^\s]{1,512}$/u)) return null;
    if (Object.hasOwn(p,'bundle_revision') && !length(p.bundle_revision,1,128)) return null;
    if (Object.hasOwn(p,'tenant') && !matches(p.tenant,/^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/)) return null;
  }
  return value;
}

// The producer log IDs are independent of the UI journey. The same two
// configured IDs bound the number of open streams in every scenario mode.
function readConfig(base, freshness, guardRun, policyRun, caPath, participantRun) {
  function invalid(problem) {
    if (typeof node !== 'undefined') node.warn('IF-01 disabled: ' + problem);
    return null;
  }
  if (!base && !guardRun && !policyRun && !caPath) return null;
  if (!matches(guardRun,/^guard-[A-Za-z0-9._-]+$/) || !matches(policyRun,/^policy-[A-Za-z0-9._-]+$/) ||
      !matches(guardRun,RUN_ID) || !matches(policyRun,RUN_ID)) {
    return invalid('check FACIS_IF01_GUARD_RUN_ID and FACIS_IF01_POLICY_RUN_ID against the producer logs');
  }
  if (participantRun && !matches(participantRun,/^participant-[ab]-[0-9a-f]{24}$/)) {
    return invalid('check FACIS_IF01_PARTICIPANT_RUN_ID against the producer log');
  }
  if (freshness === undefined || freshness === null || freshness === '') freshness = '300000';
  const stale = Number(freshness);
  if (!matches(freshness,/^[0-9]+$/) || !Number.isSafeInteger(stale) || stale < 1) {
    return invalid('check FACIS_IF01_STALE_MS');
  }
  let url;
  try {
    url = new feedUrl.URL(base);
  } catch { return invalid('check FACIS_IF01_BASE_URL'); }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) {
    return invalid('check FACIS_IF01_BASE_URL');
  }
  const config = {base:url.origin + url.pathname.replace(/\/+$/, ''),stale,runs:Object.freeze(participantRun ? [guardRun,policyRun,participantRun] : [guardRun,policyRun]),
    historyRun:participantRun || null};
  if (caPath) {
    // Load once at startup. Never alter the trust roots of the shared process.
    try {
      const ca = feedFS.readFileSync(caPath,'utf8');
      if (!ca.includes('-----BEGIN CERTIFICATE-----') || !ca.includes('-----END CERTIFICATE-----') ||
          ca.includes('PRIVATE KEY-----')) return invalid('expected a CA certificate bundle in FACIS_IF01_CA_FILE');
      config.ca = ca;
    } catch {
      return invalid('cannot read FACIS_IF01_CA_FILE');
    }
  }
  return config;
}

function createSecurityFeed(config, {now = Date.now, request = feedHTTPS.request} = {}) {
  const runs = new Map();
  let stopped = false;
  function cancel(entry) {
    entry.serial++;
    clearTimeout(entry.deadline);
    entry.request?.destroy();
    entry.request = null;
  }
  function suspend(entry, code) {
    cancel(entry);
    entry.connected = false;
    entry.code = code;
    entry.retryAt = now() + 2000;
  }
  // Arrival order is defined by seq. A producer clock regression must not
  // overwrite a more recent observation, or affect a different source.
  function observe(entry, key, panel, received) {
    const observed = timestamp(panel.ts);
    const latest = entry.latest.get(key);
    const suspect = observed > received + CLOCK_SKEW_MS || (latest !== undefined && observed < latest);
    if (!suspect) entry.latest.set(key,observed);
    entry.panels.set(key,{...panel,suspect});
  }
  function remember(entry, value) {
    const {state,reason_code,detail} = value.payload;
    entry.history.push({seq:value.seq,ts:value.ts,source:value.source,kind:value.kind,state,reason_code,
      correlation_id:value.correlation_id,detail:PHASES.includes(detail) ? detail : undefined});
    if (entry.history.length > HISTORY) entry.history.shift();
    entry.replayed = value.seq;
    entry.replayGap = value.kind === 'gap';
  }
  function reap() {
    for (const [run,entry] of runs) {
      if (now() - entry.used >= IDLE_MS) { cancel(entry); runs.delete(run); }
    }
  }
  const reaper = config ? setInterval(reap,IDLE_MS / 2) : null;

  function open(entry, mode) {
    const serial = ++entry.serial;
    const active = () => !stopped && entry.serial === serial;
    const failed = code => { if (active()) suspend(entry, code || 'VIS-DISCONNECTED'); };
    const snapshotMode = mode === 'snapshot';
    const from = entry.history ? Math.min(entry.replayed, entry.cursor) + 1 : entry.cursor + 1;
    const query = '?run_id=' + encodeURIComponent(entry.run) + (snapshotMode ? '' : '&from_seq=' + from);
    const mime = snapshotMode ? 'application/json' : 'text/event-stream';
    entry.deadline = setTimeout(failed,REQUEST_MS);
    try {
      entry.request = request(config.base + '/v2/' + mode + query,
        {method:'GET',headers:{accept:mime},rejectUnauthorized:true,...(config.ca ? {ca:config.ca} : {})}, res => {
          if (!active()) { res.destroy(); return; }
          if (res.statusCode === 404 || res.statusCode === 410) {
            failed(res.statusCode === 404 ? 'FEED_UNKNOWN_RUN' : 'FEED_EVICTED_RUN');
            return;
          }
          if (res.statusCode !== 200 || res.headers['content-type']?.split(';')[0].trim().toLowerCase() !== mime) {
            failed(); return;
          }
          res.on('error', () => failed());
          res.on('aborted', () => failed());
          if (snapshotMode) {
            const chunks = [];
            let size = 0;
            res.on('data', chunk => {
              if (!active()) return;
              size += chunk.length;
              if (size > MAX_FRAME) failed('FEED_INVALID_DATA');
              else chunks.push(chunk);
            });
            res.on('end', () => {
              if (!active()) return;
              let value;
              try { value = snapshot(JSON.parse(Buffer.concat(chunks).toString('utf8')), entry.run); } catch {}
              if (!value) return failed('FEED_INVALID_DATA');
              if (value.as_of_seq < entry.floor) return failed('VIS-STALE');
              clearTimeout(entry.deadline);
              entry.cursor = value.as_of_seq;
              entry.snapshotSeq = entry.cursor;
              entry.floor = entry.cursor;
              entry.panels.clear();
              const received = now();
              for (const [key,panel] of Object.entries(value.panels)) observe(entry,key,panel,received);
              open(entry,'events');
            });
            return;
          }
          clearTimeout(entry.deadline);
          entry.connected = true;
          entry.code = null;
          entry.lastProgress = now();
          let line = '', id, data, size = 0, afterCR = false, first = true;
          function takeLine() {
            if (!line) {
              if (id !== undefined && data === undefined) return failed('FEED_INVALID_DATA');
              if (data !== undefined) {
                let value;
                try { value = event(JSON.parse(data),entry.run); } catch {}
                if (!value || id !== String(value.seq)) return failed('FEED_INVALID_DATA');
                // A replay continues at the next sequence, or after the bridge's gap event (events
                // no longer buffered) at its first retained one; the gap row stays in the history.
                const replay = entry.history && value.seq <= entry.cursor &&
                  (value.seq === entry.replayed + 1 || (entry.replayGap && value.seq > entry.replayed));
                if (replay) remember(entry,value);
                if (value.seq > entry.cursor) {
                  if (value.kind === 'gap' || value.seq !== entry.cursor + 1) {
                    entry.floor = value.seq;
                    return failed('VIS-STALE');
                  }
                  entry.cursor = value.seq;
                  entry.floor = value.seq;
                  entry.lastProgress = now();
                  const {state,reason_code} = value.payload;
                  observe(entry,value.source,{state,reason_code,ts:value.ts,kind:value.kind,
                    seq:value.seq,correlation_id:value.correlation_id},entry.lastProgress);
                  if (entry.history) remember(entry,value);
                }
              }
              id = data = undefined;
              size = 0;
            } else if (line === 'id' || line === 'data') {
              return failed('FEED_INVALID_DATA');
            } else if (line.startsWith('id:') || line.startsWith('data:')) {
              const colon = line.indexOf(':');
              const field = line.slice(0,colon);
              const value = line.slice(colon + 1).replace(/^ /,'');
              if (field === 'id') {
                if (id !== undefined) return failed('FEED_INVALID_DATA');
                id = value;
              } else {
                if (data !== undefined) return failed('FEED_INVALID_DATA');
                data = value;
              }
            }
            line = '';
          }
          res.setEncoding('utf8');
          res.on('data', chunk => {
            if (first) { chunk = chunk.replace(/^\uFEFF/,''); first = false; }
            for (const ch of chunk) {
              if (!active()) return;
              if (afterCR) { afterCR = false; if (ch === '\n') continue; }
              if (ch === '\r' || ch === '\n') {
                afterCR = ch === '\r';
                takeLine();
              } else {
                line += ch;
                if ((size += Buffer.byteLength(ch,'utf8')) > MAX_FRAME) return failed('FEED_INVALID_DATA');
              }
            }
          });
          res.on('end', () => failed());
          res.on('close', () => failed());
        });
      entry.request.on('error', () => failed());
      entry.request.end();
    } catch { failed(); }
  }

  return {
    status(run) {
      if (!config?.runs || stopped) return {available:false,reasonCode:'FEED_UNCONFIGURED'};
      if (!config.runs.includes(run)) {
        return {available:false,reasonCode:'FEED_RUN_REQUIRED',choices:[...config.runs]};
      }
      reap();
      const time = now();
      let entry = runs.get(run);
      if (!entry) {
        entry = {run,used:time,serial:0,cursor:-1,floor:0,panels:new Map(),latest:new Map(),
          connected:false,code:'FEED_CONNECTING',...(run === config.historyRun ? {history:[],replayed:-1} : {})};
        runs.set(run,entry);
        open(entry,'snapshot');
      } else {
        entry.used = time;
        // The bridge need not send heartbeats. Recheck a quiet stream via
        // snapshot while the view is open. Comments and replays are not progress.
        if (entry.connected && time - entry.lastProgress >= config.stale) suspend(entry,'VIS-STALE');
        if (!entry.request && entry.code !== 'FEED_EVICTED_RUN' && time >= entry.retryAt) open(entry,'snapshot');
      }
      const panels = Object.fromEntries([...entry.panels].map(([key,panel]) => {
        const observed = timestamp(panel.ts);
        const unknown = !entry.connected ? entry.code :
          (panel.suspect || observed > time + CLOCK_SKEW_MS || time - observed >= config.stale ? 'VIS-STALE' : null);
        const safe = {state:unknown ? 'UNKNOWN' : panel.state,ts:panel.ts,reason_code:panel.reason_code,
          kind:panel.kind,seq:panel.seq,correlation_id:panel.correlation_id};
        if (unknown) safe.unavailable_reason = unknown;
        return [key,safe];
      }));
      return {available:true,source:'IF-01',version:2,run_id:run,connected:entry.connected,
        snapshot_seq:entry.snapshotSeq,last_seq:entry.cursor < 0 ? undefined : entry.cursor,
        reasonCode:entry.code,panels,...(entry.history ? {history:entry.history.map(e => ({...e}))} : {})};
    },
    stop() {
      stopped = true;
      if (reaper !== null) clearInterval(reaper);
      for (const entry of runs.values()) cancel(entry);
      runs.clear();
    }
  };
}

context._facisSecurityFeed = createSecurityFeed(readConfig(
  env.get('FACIS_IF01_BASE_URL'), env.get('FACIS_IF01_STALE_MS'),
  env.get('FACIS_IF01_GUARD_RUN_ID'), env.get('FACIS_IF01_POLICY_RUN_ID'),
  env.get('FACIS_IF01_CA_FILE'), env.get('FACIS_IF01_PARTICIPANT_RUN_ID')
));
