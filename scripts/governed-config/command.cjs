'use strict';
// One IF-06 command through the governed workflow (flows/demonstrator/governed-config.js) bound to
// the real publisher adapter, the UI's own validator and the durable journal, as ORCE binds it.
// Each run is a fresh process: pending state comes back from the journal, as after a restart.
//   GITHUB_TOKEN=... KUBECONFIG=... JOURNAL=/abs/governed.json \
//     node scripts/governed-config/command.cjs <operator|observer> <config-submit|config-status|config-revert> '<json>'
// CONSUMER (default ./kind.cjs), CONFIG_PREFIX, APPROVERS and
// ACTOR (the session's username prefix, default zt45) select another local deployment.
const crypto = require('node:crypto');
const {createGovernedPublisher, githubRequest} = require('../../flows/demonstrator/governed-publisher.cjs');
const journalFor = require('../../flows/demonstrator/governed-journal.cjs');
const kind = require(process.env.CONSUMER || './kind.cjs');
const validate = require('./validator.cjs');

// As the reconciler: the reviewers are always named.
const approvers = typeof kind.approversFrom === 'function' ? kind.approversFrom(process.env.APPROVERS) :
  (process.env.APPROVERS || '').split(',').filter(x => x.trim());
if (!approvers.length) throw Error('CFG-NO-REVIEWERS');
const actor = process.env.ACTOR || 'zt45';
const sessions = {operator:{role:'ztd-operator', claims:{preferred_username:`${actor}-operator`}},
  observer:{role:'ztd-observer', claims:{preferred_username:`${actor}-observer`}}};

(async () => {
  const [who, type, data] = process.argv.slice(2);
  const {createGovernedConfig} = await import('../../flows/demonstrator/governed-config.js');
  const provider = createGovernedPublisher({request:githubRequest(process.env.GITHUB_TOKEN),
    base:process.env.CONFIG_BASE || 'config/zt45-local', prefix:process.env.CONFIG_PREFIX || undefined,
    registry:kind.registry, observe:kind.observe, receipts:kind.receipts, journal:journalFor(process.env.JOURNAL),
    kinds:kind.consumers,   // only kinds with a running consumer here
    approvers, excludedReviewers:(process.env.EXCLUDED_REVIEWERS || '').split(',').filter(Boolean)});
  // ponytail: the scenario lock is the journal's active record; one process at a time.
  const flow = createGovernedConfig({provider, validate, randomUUID:() => crypto.randomUUID(),
    beginPublication:() => () => {}});
  if (!flow.enabled) { console.log(JSON.stringify({status:503, code:'CFG-PROVIDER-UNAVAILABLE'})); process.exit(1); }
  const out = await flow.command(type, JSON.parse(data), sessions[who]);
  console.log(JSON.stringify({at:new Date().toISOString(), who, type, request:JSON.parse(data), ...out}));
})();
