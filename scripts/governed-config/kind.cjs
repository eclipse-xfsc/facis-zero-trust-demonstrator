'use strict';
// The local demonstrator side of the IF-06 publisher: what the adapter reads from the running kind
// cluster (registry, receipts, effective state) and what the reconciler writes to it. Local proof
// only. policy-ref guard-b: the cluster scripts/verify-tsa-policy/verify.sh leaves with KEEP=1.
// trust-zone: zone A's attested gateway on the clusters scripts/verify-atls-gateway/verify.sh --kind
// leaves with KEEP=1 (scripts/governed-config/zone.sh, ATLS_DIR); KUBECONFIG is then zone A's.
const {execFileSync} = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const {FILES} = require('../../flows/demonstrator/governed-publisher.cjs');

const env = (k, d) => process.env[k] || d;
const TSA_NS = env('TSA_NAMESPACE', 'ztd-tsa'), GUARD_NS = env('GUARD_NAMESPACE', 'ztd-guard');
const RECEIPTS = {ns:env('RECEIPT_NAMESPACE', 'ztd-config'), name:'ztd-config-receipts'};
const HOST_REGISTRY = env('HOST_REGISTRY', 'http://127.0.0.1:5032');           // the registry, as the host reaches it
const BUNDLE_REPOSITORY = env('BUNDLE_REPOSITORY', 'ztd-zt45-registry:5000/tsa-bundles');   // the chart's bundle.repository
const ZONE_SH = path.join(__dirname, 'zone.sh');
const zone = (...args) => execFileSync('bash', [ZONE_SH, ...args], {encoding:'utf8', timeout:600000, stdio:['pipe', 'pipe', 'pipe']});
// Every trust-zone observation is kept for the evidence (OBSERVATIONS, a JSON-lines file).
const keep = o => { if (process.env.OBSERVATIONS) fs.appendFileSync(process.env.OBSERVATIONS, JSON.stringify(o) + '\n'); };
// The zone the running gateway resolved under: the pointer of the TCR lookup the probe caused, which
// must be the one pointer the running egress is configured with.
function observedZone(o) {
  const [p] = o.lookup_pointers ?? [];
  const one = JSON.stringify(o.configured_pointers) === JSON.stringify([p]) && JSON.stringify(o.lookup_pointers) === JSON.stringify([p]) &&
    o.probe_ran === true && o.decision !== null && (o.decision.decision === 'established') === (o.http === '200');
  return one && ['zone-a', 'zone-b'].includes(p) ? p : null;
}
// Every kubectl and helm call (receipts too) is bound to one kind cluster: zone A's kept one with the
// zone consumer, else the context current at the first call, refused unless every node is kind's.
const ZONE_A = process.env.ATLS_DIR ? ['--kubeconfig', path.join(process.env.ATLS_DIR, 'kubeconfig-a')] : [];
const run = (tool, args, timeout) => execFileSync(tool, [...ZONE_A, ...args], {encoding:'utf8', timeout, stdio:['pipe', 'pipe', 'pipe']});
let bound;
function context() {
  if (bound) return bound;
  const name = ZONE_A.length ? 'kind-ztd-atls-a' : run('kubectl', ['config', 'current-context'], 8000).trim();
  const nodes = JSON.parse(run('kubectl', ['--context', name, 'get', 'nodes', '-o', 'json'], 8000)).items;
  if (!nodes.length || !nodes.every(n => n.spec.providerID?.startsWith('kind://'))) throw Error('CFG-NOT-A-KIND-CLUSTER');
  return bound = name;
}
const kubectl = (...args) => run('kubectl', ['--context', context(), ...args], 8000);

// The request the guard sends for an entitled summary call (verify-tsa-policy's probe).
const PROBE = {correlation_id:'zt45-readback', source:{spiffe_id:'spiffe://zone-b.trust.invalid/ns/ztd-guard/sa/ztd-participant'},
  request:{method:'POST', path:'/demo', host:'ztd-guard:8080'},
  token:{present:true, sub:'subject', client_id:'client', jkt:'thumbprint', scope:'report:summary', aud:'https://guard.facis.invalid', proof_valid:true},
  tenant:'report-summary'};

function decide(correlation = PROBE.correlation_id) {
  const out = kubectl('-n', GUARD_NS, 'exec', 'client', '--', 'curl', '-sS', '-m', '5', '-X', 'POST',
    'http://ztd-policy-evaluator:8080/decision', '-H', 'Content-Type: application/json',
    '-H', `X-Forwarded-Client-Cert: URI=spiffe://zone-b.trust.invalid/ns/${GUARD_NS}/sa/ztd-guard`,
    '-d', JSON.stringify({...PROBE, correlation_id:correlation}));
  return JSON.parse(out);
}

// The bundle the TSA sidecar last activated, from its own log.
function activated() {
  const lines = kubectl('-n', TSA_NS, 'logs', 'deploy/tsa-policy-engine', '-c', 'bundle').split('\n');
  const last = lines.map(l => { try { return JSON.parse(l); } catch { return null; } })
    .filter(l => l?.msg === 'bundle activated').pop();
  return last && {bundle:last.bundle, revision:last.revision};
}

module.exports = {
  decide, activated,
  // The reconciler's mapping, file to [kind, target]: only what this cluster runs a consumer for.
  mapped(file) {
    const m = file === FILES['trust-zone']() ? ['trust-zone', 'zone'] :
      file === FILES['policy-ref']('guard-b') ? ['policy-ref', 'guard-b'] : undefined;
    return m && module.exports.supports(...m) ? m : undefined;
  },
  async valid(kind, target, value) {
    if (!module.exports.supports(kind, target)) return false;
    const keys = Object.keys(value).sort().join();
    if (kind === 'trust-zone') return ['zone-a', 'zone-b'].includes(value.zone) && (keys === 'zone' || (keys === 'framework,uuid,zone' &&
      typeof value.framework === 'string' && typeof value.uuid === 'string' &&
      /^[a-z0-9.-]{1,253}$/.test(value.framework) && /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(value.uuid)));
    return keys === 'bundle,revision' && await module.exports.registry(value.bundle, value.revision) === true;
  },
  // bundle is a digest reference <registry>/<repo>@sha256:<hex>; revision must be its tag.
  async registry(bundle, revision) {
    const m = /^(.+)@(sha256:[0-9a-f]{64})$/.exec(bundle);
    if (!m || m[1] !== BUNDLE_REPOSITORY || !/^[A-Za-z0-9._-]{1,128}$/.test(revision)) return false;
    const res = await fetch(`${HOST_REGISTRY}/v2/${BUNDLE_REPOSITORY.slice(BUNDLE_REPOSITORY.indexOf('/') + 1)}/manifests/${revision}`, {method:'HEAD', signal:AbortSignal.timeout(5000),
      headers:{accept:'application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json'}});
    return res.ok && res.headers.get('docker-content-digest') === m[2];
  },
  async receipts(id) {
    let cm;   // no receipt store yet: nothing was published. Any other read failure is an error.
    try { cm = JSON.parse(kubectl('-n', RECEIPTS.ns, 'get', 'configmap', RECEIPTS.name, '-o', 'json')); }
    catch (e) { if (/NotFound/.test(String(e.stderr))) return undefined; throw e; }
    return cm.data?.[id] ? JSON.parse(cm.data[id]) : undefined;
  },
  writeReceipt(receipt) {
    try { kubectl('create', 'namespace', RECEIPTS.ns); } catch {}
    try { kubectl('-n', RECEIPTS.ns, 'create', 'configmap', RECEIPTS.name); } catch {}
    kubectl('-n', RECEIPTS.ns, 'patch', 'configmap', RECEIPTS.name, '--type', 'merge',
      '-p', JSON.stringify({data:{[receipt.change_id]:JSON.stringify(receipt)}}));
  },
  // Read-back: the guard's policy decision answers with the revision it was taken under; the bundle
  // is the one the sidecar activated. Both come from the running services.
  async observe(kind, target) {
    if (kind === 'policy-ref' && target === 'guard-b') {
      const d = decide(), a = activated();
      // One policy only when both name the same revision: during a rollout they can differ.
      const revision = d.bundle_revision && d.bundle_revision === a?.revision ? a.revision : null;
      return {payload:{bundle:a?.bundle ?? null, revision}};
    }
    if (kind === 'trust-zone') {
      const o = JSON.parse(zone('probe'));
      keep({kind, ...o, observed_zone:observedZone(o)});
      return {payload:{zone:observedZone(o)}};
    }
    throw Error('CFG-NO-CONSUMER');   // no running consumer of this setting in the local cluster
  },
  // CONSUMERS: the kinds this cluster runs a consumer for (policy-ref: guard-b's TSA; trust-zone: zone A's gateway).
  consumers:env('CONSUMERS', 'policy-ref').split(','),
  supports(kind, target) {
    return module.exports.consumers.includes(kind) && (kind === 'trust-zone' || (kind === 'policy-ref' && target === 'guard-b'));
  },
  // Returns only once the setting is in effect: the caller then writes the receipt. The policy sidecar
  // verifies a bundle after the upgrade and can refuse it, and the previous policy then keeps serving.
  async apply(kind, target, value) {
    if (kind === 'policy-ref' && target === 'guard-b') {
      const wait = Number(env('ACTIVATION_WAIT', '180'));   // seconds
      if (!(wait >= 0 && wait <= 3600)) throw Error('CFG-PUBLISHER-CONFIG');
      run('helm', ['--kube-context', context(), 'upgrade', 'tsa', env('TSA_CHART', 'deployment/helm/tsa-policy'), '-n', TSA_NS, '--reuse-values',
        '--set', `bundle.ref=${value.bundle}`, '--set', `bundle.revision=${value.revision}`], 60000);
      const deadline = Date.now() + wait * 1000;
      for (;;) {
        // The pods are replaced meanwhile: a read that fails is asked again until the deadline.
        const seen = await module.exports.observe(kind, target).catch(() => undefined);
        if (seen?.payload.bundle === value.bundle && seen.payload.revision === value.revision) return;
        if (Date.now() >= deadline) throw Error('CFG-NOT-ACTIVATED');
        await new Promise(done => setTimeout(done, 3000));
      }
    }
    if (kind === 'trust-zone' && ['zone-a', 'zone-b'].includes(value.zone)) { zone('apply', value.zone); return; }
    throw Error('CFG-NO-CONSUMER');
  },
  observedZone
};
