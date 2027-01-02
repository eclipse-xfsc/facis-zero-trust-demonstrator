# Private ORCE dependencies

The application installer `scripts/application/install.mjs` handles the flows and UI assets.
The optional scenario hook runtime is a separate server-side dependency. Stage it from the
same reviewed release as the flows. Packaging the private modules alone leaves the running application unchanged. Installing the staged application changes the target even when live hooks are disabled.

## Stage and verify

Use Node.js with synchronous `require(esm)` support. Run
`node --test tests/demonstrator/package-runtime.test.cjs` on the intended Node.js version.
Run from the root of the reviewed checkout. This Linux example creates an isolated build
directory and verifies all private modules before handoff.

```sh
set -eu
private_dir=$(mktemp -d)
node scripts/application/package-runtime.mjs stage "$private_dir/runtime"
node scripts/application/package-runtime.mjs verify "$private_dir/runtime"
```

The destination must be a **new absolute path** under an existing, trusted private directory.
Keep it outside the release, ORCE user directory, managed settings and all served paths.
The tool rejects aliases, common web directories and recognised ORCE installation markers.
The operator must check custom serving paths. On POSIX the parent and staged directory
must be owned by the invoking user with no access for group or others. On Windows choose
a parent with a private inherited ACL. The tool does not inspect Windows ACLs.

The stage copies `scenario-runtime.cjs`, `scenario-step-client.mjs`,
`scenario-audit.cjs` and `governed-journal.cjs` from
`flows/demonstrator/`. Both commands return the size and SHA-256 of each file and
`activated: false`. Save the report alongside the reviewed release identifier, outside
the staged directory. Verification compares the exact file set and bytes with the checkout.
It assumes a trusted source tree. An interrupted or failed stage must be discarded.
Use a fresh destination for each retry. Verification never repairs files.

## Privileged runtime boundary

Only trusted administrators may deploy flows to the runtime with these bindings. A deployed flow can reach the runner, audit and review provider through `functionGlobalContext`. Viewer role checks apply to application requests. If flow deployers have different rights, isolate the privileged runtime or enforce caller authorization at the service boundary.

Complete the [platform installation checks](ztd-integration-checklist.md#platform-owner-checks-at-installation) with the platform owner. Keep static serving separate from runtime modules, settings, credentials and persistent state. Use one replica with a `Recreate` rollout or the equivalent guarantee of a single non-overlapping writer.

## Operator handoff

### IONOS change record

The IONOS Deployment `xfsc-orce` in `xfsc-orce-dev` has **no managed manifest or Helm values file**. The platform owner uses the live resources as the baseline. Leave the separate lifecycle ORCE `ztd-orce/orce` unchanged.

Before any change, the platform owner selects and verifies the explicit cluster context and namespace for each operation. Use the approved IONOS context for the application and the approved Zone A context for the source Secret. Never rely on the current default context. Stop if the target differs from the reviewed target.

1. Privately save the current Deployment `xfsc-orce`, settings ConfigMap `xfsc-orce-settings` including `settings.js`, and PVC definition `xfsc-orce-data`. Record a separate private reference for each. The PVC definition describes the claim. A verified cold backup of the stopped volume protects the data.
2. Review the Deployment and settings changes against those saved originals. Save the exact reviewed patch privately, including its revision and review reference. Exclude Secret values. If the baseline changes, review the diff again.
3. During the stopped installation, the platform owner applies that saved staging patch using the explicit IONOS cluster context and namespace `xfsc-orce-dev`. Keep the writer stopped until the application apply and backup record are complete. Record the applied revision, context reference, UTC and result. Keep the originals and patch available for rollback.

### Bearer and staging

At installation, the platform owner privately copies only the `token` key from the existing Zone A Secret `ztd-data/scenario-hooks-bearer` to the same key in the IONOS Secret `xfsc-orce-dev/scenario-hooks-bearer`. Mount the Secret directory read-only at `/run/secrets/scenario-runner` **without `subPath`**. Set `FACIS_RUNNER_TOKEN_FILE=/run/secrets/scenario-runner/token`. Keep the value out of chat, files shared for review, patches, logs and evidence. Do not generate or rotate the bearer during installation.

Stage with `FACIS_SCENARIO_MODE=disabled` and `FACIS_SCENARIO_FIXTURES` unset. The Secret directory is mounted during staging. The live runtime and audit bindings stay unloaded. Confirm both conditions after startup. **Keep live hooks disabled until the platform owner signs off** on the IONOS evidence for this installation.

Restrict the runner to the approved ORCE egress range. The application calls only the Zone A scenario runner for hook operations. Once enabled, the binding validates the mounted file on creation and reads it again on each request. There is no unauthenticated fallback.

Verify the **shared bearer** contains 32 to 8192 ASCII characters in total, including any padding. Use one or more characters from `[A-Za-z0-9._~+/-]` followed only by optional trailing `=` characters. No spaces, embedded padding or `Bearer ` prefix belong in the file. The platform owner checks the shared minimum before provisioning. Set `FACIS_RUNNER_TOKEN_FILE` to the mounted file, for example `/run/secrets/scenario-runner/token`. Mount the Secret directory read-only so a replacement reaches the process. Verify the runner hostname and full certificate chain with the application's default trust during installation.

1. Mount the verified runtime modules read-only, outside public paths. Ensure
   the runtime supports synchronous require of the ESM client. Use one ORCE
   writer, persistent private storage and a non-overlapping restart.
2. Provide an absolute recovery path and its separate sibling file with suffix
   `.generation`. Provision the latter once with the decimal value 0 for a
   fresh runner or reconcile its latest generation with the owner for a reused
   runner. Before restart, verify the mounted inputs and the writable state
   directory under the runtime identity. After any runner smoke test, reconcile
   the counter again before the first live action. Never reset this high-water
   mark to work around a conflict. The attempt counter increments
   once before the first request. Each step has its own request ID.
3. Set the approved HTTPS runner base URL, omitting the steps suffix. Provide
   the absolute token, recovery and audit paths in private server settings.
   These settings belong to ORCE, separately from the runner configuration.
4. Before first use, provision a dedicated regular file for the append-only
   JSONL audit log. Its path must be absolute with no aliases or additional
   hard links. On Linux use the runtime UID and mode `0600`. Preserve existing
   records. The sink opens an existing file and cannot create it.

### Settings patch for joint review

Record the current settings revision, reviewed diff, reviewer and rollback reference privately. Merge this block after the existing CommonJS settings export in the saved `settings.js` baseline from the settings ConfigMap. Keep all existing settings and other bindings. Confirm that the existing export has a writable `functionGlobalContext` object and that the two names are available before merging. The block leaves the runner unbound during staging. Verify the four mounted modules before live startup.

```js
if (process.env.FACIS_SCENARIO_MODE === 'live' && !process.env.FACIS_SCENARIO_FIXTURES) {
  const createRuntime = require('/opt/facis/runtime/scenario-runtime.cjs');
  const facisScenarioRuntime = createRuntime.forRunner({
    baseURL: process.env.FACIS_RUNNER_URL,
    tokenFile: process.env.FACIS_RUNNER_TOKEN_FILE,
    recoveryFile: process.env.FACIS_RUNNER_RECOVERY_FILE,
    statusCacheSeconds: 60
  });
  const facisScenarioAudit = require('/opt/facis/runtime/scenario-audit.cjs')
    .createAudit({file: process.env.FACIS_SCENARIO_AUDIT_FILE});
  if (facisScenarioRuntime.mode === 'live' && facisScenarioAudit) {
    Object.assign(module.exports.functionGlobalContext, {facisScenarioRuntime, facisScenarioAudit});
  }
}
```

### Activate and verify

Before activation, the platform owner must record IONOS evidence of an authorised reset completed by the approved application ORCE through the Zone A scenario runner. Confirm the result and restored seed. Document that the other ORCE, unrelated workloads and ingress cannot reach the runner or the real reset paths of the Zone A Participant and Zone B Resource. Cover NodePort, host networking and established connections on every IONOS node, with a paired healthy control for each negative check. Use the [platform access record](ztd-integration-checklist.md#platform-owner-checks-at-installation). Incomplete evidence leaves live hooks disabled. Reconcile the generation counter after the authorised validation reset.

- Ensure the existing settings export includes a `functionGlobalContext` object. After activation verify the two instances as `functionGlobalContext.facisScenarioRuntime` and `functionGlobalContext.facisScenarioAudit`. Keep other bindings unchanged. Create the runtime once during settings load so flow binds share a lock. A malformed runner URL, missing token mount or missing or malformed generation file gives an unavailable binding. The settings still load. Correct the cause and reload settings before enabling operations.
- Mount the audit file on persistent storage. Restrict its directory to the runtime identity and retain it according to the approved audit policy. Decisions use a hashed actor derived from the OIDC issuer and approved subject. Keep this durable record separate from the bounded UI lookup. A live installation requires a functioning sink. Fixtures can use a test sink.
- Use the approved TLS chain. The binding accepts only `statusCacheSeconds: 60`. Confirm that interval and the 120-second bootstrap timeout with the runner owner. ORCE does not negotiate a longer interval. Pause if the service requires one. The client allows 45 seconds per ordinary request and 150 seconds for bootstrap. With the local wait, budget up to 390 seconds for reset and 330 seconds for revocation. Test proxy and browser timeouts within the 420-second UI window.
- Only after the platform owner signs off, set `FACIS_SCENARIO_MODE=live` using the reviewed activation change and explicit IONOS context. Restart one writer without overlap and repeat the startup and role checks. Leave `FACIS_SCENARIO_FIXTURES` unset. Confirm runner status publication and read-back before the first **Reset scenario**. The first reset starts with `publish-status`. The UI uses the seeded `participant-reader`. An unavailable binding blocks dependent actions.
- The application routes are `/ztd/scenario/*` under the runtime's `/dev` mount. Each runner step uses `POST /steps/{name}`. ORCE checks the echoed request ID, step, acknowledged value and result. The actor comes from the authenticated session. The runner receives the hook attempt ID as `scenarioId`. ORCE waits 60 seconds locally after read-back. This step appears as `cache-expiry` in live evidence. Preserve the runner's error category and any recognized reason code alongside the attempt ID.
- The binding supports the original seven remote operations and the separate `acquire-route` check. Retain the observed activation or refusal fields. Only a refusal with code `CRED-OUTCOME-NOT-VERIFIED` and cause `CRED-REVOKED` satisfies the expected outcome. An activation or different refusal requires recovery. Follow the [walkthrough](ztd-demo-walkthrough.md#scenario-window).

### Durable hook evidence

Read the final `scenario.decision` for the matching correlation and attempt. On failure it retains the failing `step`, `failureCode` and recognized `runnerCode` when supplied. If acquisition returned an observation, `acquireRoute` retains the outcome and the refusal code and cause if applicable. An absent observation is not a refusal. Only selected fields are retained. Save the full redacted step trace from the bounded UI view before restart and keep the two external report records separately.

Publication uses the shared lock, the approved live `functionGlobalContext.facisGovernedProvider` and a private persistent journal. Configure the [governed workflow](governed-config.md) separately. Fixture mode uses only a dedicated test provider. The private module package contains no external provider, deployment settings or credentials. The platform owner supplies installation inputs separately.

## Rollback

Packaging the modules alone requires no runtime rollback. A staged installation can change settings, mounts and application files even with live hooks disabled. Stop new operations and reconcile pending external changes first. With the writer stopped, the platform owner uses the saved originals and explicit context to restore the reviewed configuration. Preserve the existing PVC and its contents. Retain the recovery
marker, generation high-water mark and audit records. Reconcile the counter
with the runner before using any restored volume. Restore the previous matched settings, runtime mount and flows
using the approved application rollback procedure with the process stopped. Restart one
instance and verify its mode, recovery status and UI before resuming operations.
Restoring local files cannot reverse changes already accepted by an external service.
