// Offline packaging check. It cannot grant acceptance or evaluate a security decision.
import {createHash} from 'node:crypto';
import {existsSync, readFileSync, realpathSync, statSync} from 'node:fs';
import {dirname, isAbsolute, relative, resolve, sep} from 'node:path';
const moduleFile = realpathSync(new URL(import.meta.url));

const application = {
  '05': 'connection trust allowed refusal-audit',
  '07': 'participant-interface resource-interface unchanged-core rejected-interface-audit',
  '08': 'approved-concept observer-walkthrough visibility-review',
  '09': 'registration presentation verification token channel guard response stopped-step-audit',
  '15': 'approved-release ionos-rollout application-check',
  '16': 'repository-build independent-cluster-reproduction',
  '17': 'manual-build publication independent-walkthrough',
  '39': 'dynamic-registration token connector-pep response ui refusal-audit zone-a-report-record',
  '41': 'role-comparison refusal-audit no-protected-payload',
  '42': 'concept-revision publication client-approval',
  '43': 'flow-inventory step-trace',
  '44': 'measurements credential-state train-zones messages decisions unavailable feed-reconnect feed-gap',
  '45': 'zone-change policy-change review publication read-back effect invalid-input-audit restore',
  '46': 'approved-journey illustration issuance wallet-receipt presentation trust access',
  '74': 'trusted-channel registration-event request-event status-event ui zone-a-report-record',
  '75': 'role-comparison refusal-audit no-protected-payload ui',
  '77': 'participant-replacement resource-replacement real-api-journey unchanged-core restore',
  '78': 'connection labelled-measurements sent blocked refusal-audit',
  '80': 'approved-scope effective-change invalid-input-audit coverage-review restore'
};
const shared = {
  '06': 'attribute-decision refusal-audit',
  '13': 'linux-image runtime-health',
  '27': 'logs metrics traces',
  '40': 'presentation-request verifier-result bound-token channel',
  '51': 'reset-baseline revocation read-back refusal-audit restore successful-retry recovery status-unavailable',
  '54': 'release-sbom signature publication',
  '56': 'reviewed-build pipeline-report',
  '73': 'upstream-response refusal-audit',
  '76': 'role-mapping refusal-audit'
};
const review = new Set(['16', '17', '42', '54', '56']);
const noRequest = new Set(['13', '15']);
const isObject = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const present = v => typeof v === 'string' && v.trim().length > 0;
const commitRE = /^[a-f0-9]{40}$/;
const digestRE = /^sha256:[a-f0-9]{64}$/;
const paired = {'42': '79', '46': '81'};
const week = 7 * 24 * 60 * 60 * 1000;

function inventory(annex, items, scope) {
  return Object.entries(items).sort(([a],[b]) => Number(a) - Number(b)).map(([number, checks]) => {
    const members = paired[number] ? [number, paired[number]] : [number];
    const tests = members.map(n => 'BDD-ZT-' + n.padStart(3, '0'));
    const rows = members.map((n, i) => {
      const id = 'ZT-' + n;
      const matches = annex.filter(r => r?.id === id);
      if (!matches.length) throw Error('Missing required Annex row ' + id);
      const [row] = matches;
      if (matches.length !== 1 || row.testId !== tests[i] || !present(row.status) ||
          !/^evidence\/(?:shared\/)?bdd-zt-\d{3}(?:-\d{3})?\/$/.test(row.evidencePath) ||
          JSON.stringify(row.sharedExecution) !== JSON.stringify(members.length > 1 ? tests : []))
        throw Error('Invalid or duplicate Annex row ' + id);
      return row;
    });
    const [source] = rows;
    if (rows.some(r => r.evidencePath !== source.evidencePath))
      throw Error('Inconsistent Annex evidence path for ' + source.id);
    return {scope, ids: rows.map(r => r.id), tests, directory: source.evidencePath,
      automation: rows.map(r => r.status), required: checks.split(' '),
      mode: review.has(number) ? 'review' : 'live', request: !review.has(number) && !noRequest.has(number)};
  });
}
function loadCatalogue() {
  let annex;
  try {
    annex = JSON.parse(readFileSync(resolve(dirname(moduleFile),'../../features/annex/annex-a.json'), 'utf8')).rows;
  } catch {
    return {error: 'Missing or unreadable Annex A catalogue'};
  }
  if (!Array.isArray(annex)) return {error: 'Invalid Annex A rows'};
  try {
    return {groups: [...inventory(annex, application, 'application'), ...inventory(annex, shared, 'shared')]};
  } catch (error) {
    return {error: error.message};
  }
}

// Keep imports safe on incomplete checkouts. Never validate against a partial inventory.
const catalogue = loadCatalogue();
export const groups = catalogue.groups ?? [];
function requireCatalogue() {
  if (catalogue.error) throw Error(catalogue.error);
}

export function template() {
  requireCatalogue();
  return groups.map(g => ({
    ids: g.ids, tests: g.tests, mode: 'unrecorded', outcome: 'unrecorded',
    commit: '', digest: '', environment: '', observedAt: '', runId: '',
    ...(g.request ? {correlationId: ''} : {}), role: '', prerequisites: '', input: '',
    baseline: '', expected: '', actual: '', defectOrRetest: '',
    ...(g.required.includes('zone-a-report-record') ?
      {reportRequestIds:{beforeRevocation:'',afterVerifiedRestore:''}} : {}),
    proof: Object.fromEntries(g.required.map(name => [name, {file: '', sha256: ''}]))
  }));
}

function validTime(value, now) {
  // A real explicit UTC offset is required. Check the calendar before Date normalizes it.
  if (!present(value) || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?(?:Z|[+-]\d\d:\d\d)$/.test(value)) return false;
  const local = new Date(value.slice(0, 19) + 'Z');
  return Number.isFinite(+local) && local.toISOString().slice(0, 19) === value.slice(0, 19) &&
    Number.isFinite(Date.parse(value)) && Date.parse(value) <= now;
}

function substantive(data) {
  let count = 0;
  let first;
  let varied = false;
  for (const byte of data) {
    if (byte === 0 || byte === 32 || (byte >= 9 && byte <= 13)) continue;
    first ??= byte;
    if (byte !== first) varied = true;
    if (++count >= 32 && varied) return true;
  }
  return false;
}

function fileIssue(root, dir, attachment) {
  if (!isObject(attachment) || typeof attachment.file !== 'string' ||
      !/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,119}$/.test(attachment.file) ||
      typeof attachment.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(attachment.sha256))
    return 'missing or invalid filename or digest';
  try {
    const folder = resolve(root, dir);
    const file = resolve(folder, attachment.file);
    const real = realpathSync(file);
    const rel = relative(root, real);
    if (isAbsolute(rel) || rel.startsWith('..' + sep) || relative(file, real)) return 'invalid path';
    const info = statSync(real);
    if (!info.isFile() || info.size > 32 * 1024 * 1024) return 'requires a regular file up to 32 MiB';
    const data = readFileSync(real);
    if (!substantive(data)) return 'insufficient content (32 nonblank bytes with variation required)';
    if (createHash('sha256').update(data).digest('hex') !== attachment.sha256) return 'digest mismatch';
  } catch {
    return 'missing or unreadable file';
  }
}

export function inspect(records, folder, commit, digest, since) {
  requireCatalogue();
  if (!Array.isArray(records) || !commitRE.test(commit) || !digestRE.test(digest))
    throw Error('Expected an array, exact commit and release digest');
  const now = Date.now();
  if (since !== undefined && !validTime(since, now)) throw Error('Invalid or future observation cutoff');
  const cutoff = since === undefined ? now - week : Date.parse(since);
  const root = realpathSync(folder);
  const known = new Set(groups.flatMap(g => g.ids));
  const recordIssues = [];
  records.forEach((r, i) => {
    // Reference positions, never arbitrary manifest values.
    const record = i + 1;
    if (!isObject(r) || !Array.isArray(r.ids) || !r.ids.length) {
      recordIssues.push({record, issue:'expected a nonempty ids array'});
    } else {
      r.ids.forEach((id, j) => {
        if (!known.has(id)) recordIssues.push({record, position:j + 1, issue:'unknown or invalid ID'});
        else if (r.ids.indexOf(id) !== j) recordIssues.push({record, position:j + 1, issue:'duplicate ID'});
      });
    }
  });
  const malformed = recordIssues.length > 0;
  const checks = groups.map(g => {
    const matches = [];
    records.forEach((r, i) => {
      if (Array.isArray(r?.ids) && r.ids.some(id => g.ids.includes(id))) matches.push(i + 1);
    });
    const issues = [];
    const result = () => ({ids: g.ids, scope: g.scope, directory: g.directory, automation: g.automation,
      records: matches, status: issues.length ? 'incomplete' : 'reviewable', issues});
    if (matches.length !== 1) {
      issues.push(matches.length ? 'duplicate' : 'missing');
      return result();
    }
    const r = records[matches[0] - 1];
    if (JSON.stringify(r.ids) !== JSON.stringify(g.ids) || JSON.stringify(r.tests) !== JSON.stringify(g.tests))
      issues.push('incorrect requirement or shared execution');
    if (r.mode !== g.mode) issues.push('requires ' + g.mode);
    if (r.fixtureOnly || r.simulated || r.historical || r.dryRun) issues.push('non-current evidence flag');
    if (r.outcome !== 'observed') issues.push('unobserved, blocked or failed');
    if (r.commit !== commit || r.digest !== digest) issues.push('different release');
    if (!validTime(r.observedAt, now)) issues.push('invalid or future observation time');
    else if (Date.parse(r.observedAt) < cutoff) issues.push('observation predates review window');
    for (const key of ['environment','runId','role','prerequisites','input','baseline','expected','actual',
      'defectOrRetest',...(g.request ? ['correlationId'] : [])]) {
      if (!present(r[key])) issues.push('missing ' + key);
    }
    if (r.mode === 'live' && present(r.environment) &&
      /\b(?:fixture|simulation|simulated|dry[- ]?run|historical|offline)\b/i.test(r.environment))
      issues.push('non-live environment');
    if (g.required.includes('zone-a-report-record')) {
      const pair = r.reportRequestIds;
      if (!isObject(pair) || !present(pair.beforeRevocation) || !present(pair.afterVerifiedRestore) ||
          pair.beforeRevocation.trim() === pair.afterVerifiedRestore.trim())
        issues.push('requires distinct Zone A report request IDs before revocation and after verified restore');
    }
    const seen = new Map();
    if (!isObject(r.proof)) issues.push('missing proof');
    else for (const name of g.required) {
      const attachment = r.proof[name];
      const issue = fileIssue(root, g.directory, attachment);
      if (issue) issues.push(name + ': ' + issue);
      else if (seen.has(attachment.sha256)) issues.push(name + ': duplicate content of ' + seen.get(attachment.sha256));
      else seen.set(attachment.sha256, name);
    }
    return result();
  });
  const totals = {};
  for (const scope of ['application','shared']) {
    const list = checks.filter(c => c.scope === scope);
    const ready = list.filter(c => c.status === 'reviewable');
    totals[scope] = {rows: list.flatMap(c => c.ids).length, executions: list.length,
      reviewableRows: ready.flatMap(c => c.ids).length, reviewableExecutions: ready.length};
  }
  return {since: new Date(cutoff).toISOString(), malformed, recordIssues, totals, checks,
    complete: !malformed && checks.every(c => c.status === 'reviewable')};
}

// Older Node releases lack import.meta.main. Stdin has no file to resolve.
const entry = process.argv[1];
if (import.meta.main ?? (entry && entry !== '-' && existsSync(entry) && realpathSync(entry) === moduleFile)) {
  const [action, file, commit, digest, ...extra] = process.argv.slice(2);
  try {
    requireCatalogue();
    let output;
    if (action === '--template' && file === undefined) output = template();
    else if (action === '--inventory' && file === undefined) output = groups;
    else if (action === '--check' && file && (!extra.length || (extra.length === 2 && extra[0] === '--since'))) {
      const records = JSON.parse(readFileSync(file, 'utf8').replace(/^\uFEFF/, ''));
      output = inspect(records, dirname(file), commit, digest, extra[1]);
      if (!output.complete) process.exitCode = 1;
    } else throw Error();
    console.log(JSON.stringify(output, null, 2));
  } catch {
    console.error(catalogue.error ?? 'Use --inventory, --template or --check <manifest.json> <40-hex commit> sha256:<64-hex digest> [--since <ISO timestamp with offset>]. Check input paths, JSON and cutoff.');
    process.exitCode = 2;
  }
}
