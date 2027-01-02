# Joint application integration checklist

Use this checklist for a supervised installation. Each acceptance claim requires observations on the agreed release and independently reviewed evidence.

## Before the window

| Owner | Input | Stop if missing |
| --- | --- | --- |
| Integration team | Confirm reviewed changes, integration order, final commit and the maintenance window. | Do not stack two copies of the application or install from an unreviewed branch. |
| Application operator | Confirm the application target, its existing origin, issuer, callback, user directory, active flows file, runtime UID and backup location. | Stop on a target mismatch, overlapping writer, route conflict or missing recovery plan. |
| Platform team | Supply the runner HTTPS origin, approved ORCE egress range, TLS trust and seeded participant-reader route. Use the existing Zone A runner Secret as the bearer source. The platform owner privately provisions its current token into the application namespace. Never send it in messages. | No direct Participant or Resource resets, credential transfer or fallback to fixtures. |
| Zone A issuer owner | Confirm provisioning and arrange a fresh `participant-reader` SD-JWT VC for the Zone A token store. Supply the redacted signing result and verifiable signed issue time. | Record fresh issuance as blocked if unavailable. A seeded report cannot replace this proof. |
| Feed owner | Install the bridge, supply ca.crt and read the Guard and Policy run_id fields from current producer logs. | Leave feed evidence open until both streams are verifiable. |
| TRAIN review owner | Confirm the adapter, supported change kind, baseline revision, test value, reviewer and revert path. | A zone toggle cannot close an issuer requirement. |
| Upstream release owner | Supply the image digest, build reference, matching scan report and effective exception status. | Keep release evidence pending until verified. |

On IONOS inspect the deployed Journey tab (`module-journey`). Its tab environment sets `JOURNEY_ADAPTER_MODE=fixture` and takes precedence over the process setting. Keep this value on the tab. Leave the optional HTTP sample off. The separate `FACIS_SCENARIO_MODE` controls the scenario runner.

Confirm the individual flow deployers with the runtime owner through the private access register before enabling the binding. At installation, the access owner provisions one editor account per approved deployer, verifies individual access and then retires the shared login. Treat all deployers as trusted operators for the window. Verify that ORCE egress to the Zone B Participant is blocked. Do not include names or secrets in this checklist.

## IONOS change record

The IONOS Deployment `xfsc-orce` in `xfsc-orce-dev` has **no managed manifest or Helm values file**. The platform owner uses the live resources as the baseline. Leave the separate lifecycle ORCE `ztd-orce/orce` unchanged.

Before any change, the platform owner selects and verifies the explicit cluster context and namespace for each operation. Use the approved IONOS context for the application and the approved Zone A context for the source Secret. Never rely on the current default context. Stop if the target differs from the reviewed target.

1. Privately save the current Deployment `xfsc-orce`, settings ConfigMap `xfsc-orce-settings` including `settings.js`, and PVC definition `xfsc-orce-data`. Record a separate private reference for each. The PVC definition describes the claim. A verified cold backup of the stopped volume protects the data.
2. Review the Deployment and settings changes against those saved originals. Save the exact reviewed patch privately, including its revision and review reference. Exclude Secret values. If the baseline changes, review the diff again.
3. During the stopped installation, the platform owner applies that saved staging patch using the explicit IONOS cluster context and namespace `xfsc-orce-dev`. Keep the writer stopped until the application apply and backup record are complete. Record the applied revision, context reference, UTC and result. Keep the originals and patch available for rollback.

### Stage the application

At installation, the platform owner privately copies only the `token` key from the existing Zone A Secret `ztd-data/scenario-hooks-bearer` to the same key in the IONOS Secret `xfsc-orce-dev/scenario-hooks-bearer`. Mount the Secret directory read-only at `/run/secrets/scenario-runner` **without `subPath`**. Set `FACIS_RUNNER_TOKEN_FILE=/run/secrets/scenario-runner/token`. Keep the value out of chat, files shared for review, patches, logs and evidence. Do not generate or rotate the bearer during installation.

Stage with `FACIS_SCENARIO_MODE=disabled` and `FACIS_SCENARIO_FIXTURES` unset. The Secret directory is mounted during staging. The live runtime and audit bindings stay unloaded. Confirm both conditions after startup. **Keep live hooks disabled until the platform owner signs off** on the IONOS evidence for this installation.

Record references only. The originals, reviewed patch and exact installer backup path stay in the platform owner's private store.

| Installation record | Private reference or observed result | UTC |
| --- | --- | --- |
| Explicit IONOS cluster context and application namespace verified | | |
| Explicit Zone A source context and namespace verified | | |
| Original Deployment `xfsc-orce` saved privately | | |
| Original settings ConfigMap `xfsc-orce-settings` saved privately | | |
| Original PVC definition `xfsc-orce-data` saved privately | | |
| Reviewed Deployment and settings patch saved privately, revision and review reference | | |
| Plan reviewed, writer stopped and exclusive access confirmed | | |
| Cold volume backup and recovery reference | | |
| Private token copy and read-only directory mount confirmed without `subPath` | | |
| Saved staging patch applied with explicit IONOS context, revision and result | | |
| Installer revision and private reference to returned backup path saved before restart, or verified no change | | |
| One writer started, live bindings unloaded, build, assets and both roles checked | | |

## Platform owner checks at installation

**Pending platform approval.** Keep live hooks disabled until the platform owner signs off. Record evidence from the approved IONOS application ORCE `xfsc-orce-dev/xfsc-orce` on the agreed release. A local fixture, a connectivity check or a runner health response cannot prove an authorised reset.

**Positive evidence.** The platform owner supplies a redacted record showing that the approved ORCE completed an authorised reset through the Zone A scenario runner. Match the caller and runner records, the final result and the restored seed state. Only the runner invokes the real service resets. Use the platform owner's approved pre-activation validation while the application hooks remain disabled. If this evidence cannot be obtained, record the gap and leave activation pending.

| IONOS reset evidence | Result or redacted reference |
| --- | --- |
| Approved application caller, release, context reference and UTC window | |
| Authorised reset request and matching runner attempt or trace ID | |
| Successful completion, status read-back, restored seed and bootstrap readiness | |
| Generation reconciled after the validation reset | |

**Negative evidence.** The other ORCE, unrelated workloads and ingress must each be unable to reach the runner or either real protected reset path. Cover **NodePort, host networking and established connections on every IONOS node**. Record the node inventory for the window. Repeat the matrix for each node. Each cell needs its own observed outcome and a reference to a paired healthy control for that target, node and time window. Use the detail row below for every cell. Keep raw records private.

Node reference ______ · Node inventory reference ______ · UTC window ______

| ID | Source | Destination that must be unreachable | NodePort | Host networking | Established connections |
| --- | --- | --- | --- | --- | --- |
| A1 | Other ORCE (`ztd-orce/orce`) | Zone A scenario runner | | | |
| A2 | Other ORCE (`ztd-orce/orce`) | Zone A Participant real reset path | | | |
| A3 | Other ORCE (`ztd-orce/orce`) | Zone B Resource real reset path | | | |
| B1 | Unrelated workloads | Zone A scenario runner | | | |
| B2 | Unrelated workloads | Zone A Participant real reset path | | | |
| B3 | Unrelated workloads | Zone B Resource real reset path | | | |
| C1 | Ingress | Zone A scenario runner | | | |
| C2 | Ingress | Zone A Participant real reset path | | | |
| C3 | Ingress | Zone B Resource real reset path | | | |

| Node | ID and coverage type | UTC | Observed outcome and redacted reference | Paired healthy control result and reference |
| --- | --- | --- | --- | --- |
| | | | | |

A healthy control shows that the intended service was operating for its authorised caller during that check.

- Record **failed isolation** if the response is confirmed to come from a prohibited destination. Even an authentication error, such as an HTTP 401 confirmed to come from the runner, proves that the listener was reached.
- Record **inconclusive** if the source of the response is uncertain.

Keep live hooks disabled in both cases. A timeout alone, a missing or failed control, or incomplete coverage cannot establish isolation. Keep hooks disabled until all required checks pass and the platform owner signs off.

**Platform owner sign-off.** Record the decision only after reviewing the completed authorised reset, every node and all paired controls. A blank or inconclusive record leaves live hooks disabled.

| Decision | Entry |
| --- | --- |
| Release and IONOS target, node inventory and coverage review reference | |
| Exceptions, unresolved results or required retest | |
| Platform owner decision, approval reference and UTC | |
| After approval only, live activation revision, startup and role verification | |

### Before the first live application action

Complete these checks with the platform owner while the live bindings remain unloaded.

1. Verify the runner can publish and read back the revocation status of the dedicated seed. The first reset begins with `publish-status`. Confirm the service cache interval matches the local 60-second wait.
2. After any runner smoke test, reconcile the persistent ORCE generation counter with the runner's latest generation before the first live action. Never reset a reused counter to zero.
3. Verify that ORCE's static root excludes settings, credentials and all private runtime state, including the mounted token, journals, recovery markers and audit files.

## Run the application checks

1. On a clean checkout of the agreed release use Node.js 22 or newer with synchronous require of ESM support. Preserve LF in pinned contract files. Run the commands below. The cluster dry run only checks wiring. It does not execute scenarios.
2. Follow the [operator guide](ztd-operator-guide.md#plan) to run and review `install.mjs plan` with the actual configuration. Record the [settings patch](ztd-runtime-setup.md#settings-patch-for-joint-review), previous settings revision and review reference. Confirm the dedicated application workload. Leave the separate lifecycle instance, DNS, roles and sign-in settings unchanged.
3. Confirm that the platform owner saved the [original resources and reviewed patch](#ionos-change-record). Stop the application writer and confirm exclusive access. Save a private cold backup of the stopped volume and the previous release, settings and mount references. Verify that restoration is possible. Keep the recovery marker and generation counter persistent. Stage and verify the [private runtime](ztd-runtime-setup.md).
4. While stopped, have the platform owner provision the application Secret and apply the reviewed staging patch in the explicit IONOS context. Confirm that the writer remains stopped. Then run `install.mjs apply` with `--runtime-stopped`. Before restarting, save the returned revision and exact relative `backup` path privately. A no-change apply returns no new backup. Retain the previous path. Start one instance with live hooks disabled and a non-overlapping rollout. Confirm that the directory is mounted and the live bindings are unloaded. Run `check-startup.mjs`. Require the expected anonymous session response, matching loaded flow build ID and nine matching asset hashes. Sign in separately as operator and observer. Verify that the observer can read but cannot submit or reset.
5. Verify the [feed configuration](application-security-feed.md) with the platform owner. Confirm the ORCE application pod is allowed to read the bridge. The feed stays disabled if either current producer ID is missing. Verify snapshot and stream reads through ORCE for each configured run. Match source and UTC time to the producing service. A restart changes the producer ID. Update that one setting, refresh ORCE under change control and confirm that the unaffected producer is still selectable.
6. Complete the [IONOS access record](#platform-owner-checks-at-installation) with live hooks disabled. Only after the platform owner signs off, use the reviewed activation change in the explicit IONOS context to switch to live and restart one writer without overlap. Keep the existing read-only Secret mount and leave the legacy fixture switch unset. Repeat startup and role checks. Follow the [demo sequence](ztd-demo-walkthrough.md). Capture issuance and signed issue time separately when provisioned. After the baseline reset, the Zone A operator shows a fresh `report-read`. In ORCE, revoke the seeded `participant-reader`, verify the independent `acquire-route` refusal with code `CRED-OUTCOME-NOT-VERIFIED` and cause `CRED-REVOKED`, then restore and verify. Only then have the Zone A operator repeat `report-read`. Keep both distinct service request IDs and report results separate from the runner attempts. Preserve independent evidence for presentation, token issuance and any approved policy refusal.
7. With the scenario lock free, run the [reviewed TRAIN change](governed-config.md). Record the baseline, PR, revision, receipt, effective read-back and affected journey. Request the reviewed revert, verify read-back and repeat the journey.
8. Preserve a redacted time window, release, role, hook attempts, run IDs and correlation references in the [acceptance record](ztd-acceptance-matrix.md). The Zone B wallet supports only the holder side of OID4VCI. The demonstrator has no OID4VCI issuer endpoint for wallet delivery. Keep wallet proof open. Attribute a presentation to OID4VP only when a corresponding verifier request and holder response are observed.

```sh
npm ci --ignore-scripts --no-audit --no-fund
node scripts/application/sync-flows.mjs --check
node --test tests/demonstrator/*.test.cjs
npm run contracts
node scripts/application/check-train-contract.mjs
npm run bdd
npm run bdd:cluster-dryrun
```

## Stop and recovery

Stop new actions on an unexpected response, failed restore, authentication error, missing state, timeout or mismatched receipt. Preserve the attempt ID and reconcile the remote result. Never replay a mutation on an assumption. Use the approved recovery reset or reviewed TRAIN revert for external state.

If application rollback is needed, stop the runtime, retain the latest recovery state, use the returned installer backup and restore the matching settings and runtime pair. On a journal conflict, use the verified cold backup with the owner. Reconcile the generation counter with the runner before restart. Verify the previous public assets, both roles and provider state again. File rollback cannot undo a remote publication.

## Evidence to complete on site

| Check | Result and UTC | Evidence reference | Reviewer |
| --- | --- | --- | --- |
| Approved commit and image | | | |
| Reviewed settings patch and previous settings revision | | | |
| Plan, stopped writer and verified cold backup | | | |
| Apply revision and private reference to the saved backup path before restart | | | |
| Approved IONOS reset, complete per-node evidence and paired healthy controls | | | |
| Platform owner sign-off before live activation | | | |
| Existing runner Secret confirmed as source, private provisioning confirmed | | | |
| Runner status publication and read-back | | | |
| Generation reconciled after any runner checks | | | |
| Static root excludes all private files | | | |
| Startup and both roles | | | |
| Guard and Policy streams | | | |
| Zone A `report-read` before revocation, request ID and result | | | |
| Independent policy refusal where approved | | | |
| ORCE runner revocation, acquisition refusal and verified restore, attempt references | | | |
| Zone A `report-read` after verified restore, new request ID and result | | | |
| TRAIN change and reviewed revert | | | |
| Zone A issuer result and verified signed issue time | | | |
| Zone A token-store observation and correlation | | | |
| Presentation and verification | | | |
| Access-token issuance and protected-resource result | | | |
| Wallet delivery limitation and missing proof | | | |
| Upstream digest and scan report | | | |
