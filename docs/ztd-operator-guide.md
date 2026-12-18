# Zero Trust demonstrator | Operator guide

Use this guide with the installed application package. Complete the [installation checklist](ztd-integration-checklist.md) and [demo walkthrough](ztd-demo-walkthrough.md) on the same reviewed revision. Record the actual target and release in the private run record.

## What is running where

| Location | Responsibility | Limit |
| --- | --- | --- |
| Application runtime | ORCE serves the UI at `/dev/facis-demo/`, checks viewer roles and coordinates the flows. Confirm the application workload, volume and active flow file with the runtime owner. | Update only managed application files in the agreed window. Preserve the domain, ingress, Service, credentials, realm and unrelated flows. |
| Identity and lifecycle | The configured Keycloak realm and `ztd-ui` client identify viewers. A separate service manages deployment lifecycle. | Neither is an application installation target. Refer lifecycle or client changes to the platform owner. |
| Zone A | The token store holds the scenario credential. Once provisioning is complete, the demonstrator issuer can sign a fresh `participant-reader` SD-JWT VC for that store. | Credentials stay on the zone. Only use the approved service from ORCE. |
| Zone B | The connector, verifier, Guard and resource provide access evidence. The wallet supports only the holder side of OID4VCI. | Read access to a zone does not enable a scenario service, a feed bridge or a change workflow. |

The runtime owner supplies the approved HTTPS origin. Confirm that the loaded build and browser assets match before collecting evidence. Repeat role, runner, external report, feed and configuration checks on the accepted release.

## Sign in and choose the right view

Open the application over HTTPS and select **Log in**. Use an existing account in the approved realm. Use separate browser profiles for the two roles. Verify the role displayed before proceeding. The viewer login does not issue a Participant credential.

| Role | Permitted work |
| --- | --- |
| `ztd-observer` | Follow the shared journey, read Zone A report instructions, inspect evidence, read the feed and TRAIN data, and check a change status when enabled. Mutating controls must be unavailable. |
| `ztd-operator` | Operate journeys and preview drafts. Coordinate the two report reads with the Zone A operator and use approved runner or review controls only in the allocated window. |

| View | Action and interpretation |
| --- | --- |
| **Journey** | Expand **How the components work**. Show the Zone A issuance result and signed issue time separately from presentation, access-token issuance and resource access. In fixture mode select the scenario, choose **Run journey**, then advance with **Continue to step**. A fixture illustrates the contract. An HTTP sample proves only the reported sample interaction. Live scenario controls use the runner for reset, revocation, the acquisition check and restore. |
| **Zone A reports** | Read the handoff instructions. The Zone A operator runs `report-read` on the Zone A token path before revocation and again after verified restore. Save the two distinct service request IDs and results in the [report record](ztd-demo-walkthrough.md#zone-a-report-record). |
| **Evidence** | Inspect the run and its recorded steps before resetting. Keep only the redacted fields in the [run record](ztd-demo-walkthrough.md#run-record). Preserve the source label for each result. |
| **Security feed** | Select the Guard or Policy ID configured from the current producer logs. Refresh that ID after a producer restart. Clear the field and select **View run** to return. Check each panel's own timestamp, reason and available event identifiers. See [feed interpretation](application-security-feed.md). |
| **Configuration** | Choose **Check integration readiness**, then **Read trust list** and **Read credential metadata**. Record the framework and fresh UTC observation. Retrieval alone does not establish signature validity. A marked previous result is historical. |

For ZT-39 and ZT-74, ask the Zone A operator for both report reads. Attach the [report record](ztd-demo-walkthrough.md#zone-a-report-record) with both distinct service request IDs. Follow the [matrix](ztd-acceptance-matrix.md) for the additional live registration, channel, refusal and visual evidence required by each row. Neither the instructions on screen nor the runner log proves those events.

### What the issuance step proves

Follow the [issuance walkthrough](ztd-demo-walkthrough.md#fresh-issuance-for-the-zone-a-token-store) with the Zone A owner. Preserve a redacted result and verification reference for the signed issue time. Keep a seeded run distinct from a new issuance. The demonstrator has no OID4VCI issuer endpoint for wallet delivery. The token store is a separate destination. No wallet receipt can be inferred. Identify a presentation as OID4VP only with an observed verifier request and correlated holder response.

### Journey and scenario resets

* **Reset** in Journey clears the journey for another run with hooks off. In fixture hook mode it invokes the fixture scenario reset. Save the evidence first. Neither action restores live zone services.
* **Reset scenario** restores the scenario seed in the displayed mode. In live mode run it before preparing revocation and again after the test, including after a failure. Wait for verified recovery. A fixture reset only affects the fixture. The [walkthrough](ztd-demo-walkthrough.md#scenario-window) gives the order and stop conditions.

## What must be connected

These are platform prerequisites. The [private runtime setup](ztd-runtime-setup.md) is separate from application installation. Do not enter service configuration, credentials or private keys in the UI.

| Capability | Required route or setting | If missing |
| --- | --- | --- |
| Zone A reports | The Zone A operator supplies the result and request ID for each fresh read. Direct Participant commands from ORCE are retired. | Keep that report open. Never infer service success from a runner receipt. |
| Journey adapter | The Journey tab (`module-journey`) sets `JOURNEY_ADAPTER_MODE=fixture` and overrides the process setting. Keep it on that tab during the live runner window. The optional HTTP sample uses a separate Participant endpoint. | Stop if the sample is active. Verify the effective value with the application owner. |
| Scenario hooks | Disabled by default. Isolated rehearsals may use `FACIS_SCENARIO_MODE=fixture` or the legacy `FACIS_SCENARIO_FIXTURES=1`. Live requires `FACIS_SCENARIO_MODE=live` alone, a single active coordinator, durable recovery state, the approved runner, durable audit and permitted ORCE egress. | Keep the live run blocked. Never combine fixture and live settings or copy a zone credential. |
| IF-01 | Verify the application pod has read access to the bridge. Missing either current producer ID disables the feed. Set `FACIS_IF01_BASE_URL` to the approved HTTPS bridge. Use `FACIS_IF01_CA_FILE` for the feed-specific PEM bundle. Both `FACIS_IF01_GUARD_RUN_ID` and `FACIS_IF01_POLICY_RUN_ID` must match current producer logs in every configured mode. The per-panel limit is `FACIS_IF01_STALE_MS=300000`. ORCE reads `/v2/snapshot` and `/v2/events`. | Treat stale, gapped or disconnected sources as `UNKNOWN`. After a producer restart update its ID, refresh the application and verify both streams. |
| TRAIN reads | The configured `TRAIN_FRAMEWORK` selects the public trust list and its credential metadata on the approved public TRAIN service. | Record missing configuration or the read failure. Do not reuse stale data. |
| IF-06 changes | The approved live review provider must support validation, PR creation, status and verified read-back. The scenario lock and durable journal must be available. Use a separate test adapter in fixture mode. Issuer edits remain disabled. | **Preview draft** only. Report which provider or approval is missing. |

For a configuration rehearsal, select **Trust zone** for `zone-a` or `zone-b`, or **Policy reference** for `guard-a` or `guard-b` with an approved registry bundle and revision. Measurement drafts require an approved gateway and SHA-256 digest. Mock replacement accepts only the mock adapter. It cannot demonstrate a real replacement. Preview the exact target and payload. Local validation cannot establish registry membership. Use the [governed workflow](governed-config.md) for a reviewed change and its revert.

## Install, verify and roll back

These steps are for the application installer and runtime owner. Start from the unpacked release root and follow the installation procedure in `ui/demonstrator/INSTALL.md`. Test clean installation in an isolated user directory first. Never empty the shared PVC to simulate a clean install.

### Plan

Confirm the application target above, actual file ownership, active image digest, runtime settings and prior revision. The Linux installer uses Node.js 22 or newer in a separate helper running as the runtime UID. The existing ORCE runtime supplies Node-RED, uibuilder and compatible Function modules.

Copy `scripts/application/config.example.json` outside the release. Set `userDir`, `flowsFile`, HTTPS `origin` and `issuer` from the actual deployment. Use the exact advertised issuer with a root-level `/realms/<realm>` path (configurable realm, no path prefix) and the public origin without a trailing slash. Check for runtime overrides `FACIS_OIDC_ISSUER` and `FACIS_UI_ORIGIN`. Mount the target at the same path read-only for planning. Keep detailed diffs private.

```sh
node scripts/application/install.mjs plan /mounted/application-config.json
```

For a first installation in a new empty user directory **only**, append `--initialize` to both plan and first apply. On a missing file during an upgrade, stop and check the volume and filename. Review active route or uibuilder collisions and any `disabledRouteConflicts` before proceeding.

### Apply during the maintenance window

Review managed IDs and route collisions. Agree who stops and restarts the application. Stop the runtime, confirm it is stopped and take a verified cold backup of the whole volume. Mount it read-write in the helper. The flag below asserts the stop. It does not stop the workload.

```sh
node scripts/application/install.mjs apply /mounted/application-config.json --runtime-stopped
```

Before restarting, save the returned revision and exact relative `backup` path privately when files change. An identical second apply without `--initialize` while stopped should report no changes. Keep the first backup path. Do not import flows manually or trigger the asset inject.

### Check startup

During installation, the platform owner privately provisions the application Secret and mounts its directory read-only as described in the [staging instructions](ztd-runtime-setup.md#bearer-and-staging). Start one application instance with live hooks disabled and the legacy fixture switch unset. Confirm that the live bindings are unloaded. Run the bounded check from a host with trusted HTTPS access to the configured origin. Keep live hooks disabled until the platform owner signs off on the [IONOS access record](ztd-integration-checklist.md#platform-owner-checks-at-installation). Repeat the startup check after activation.

```sh
node scripts/application/check-startup.mjs /mounted/application-config.json --timeout-ms=120000
```

Expect the anonymous session check to return HTTP 401 with `LOGGED_OUT`, a matching `X-FACIS-Flow-Build` header from the loaded flow and nine matching web assets. A passing probe still requires both role checks and the separate Zone A report evidence. A timeout calls for investigation. The probe never rolls back automatically.

### Roll back if needed

Preserve the failure record and reconcile pending external changes before reversing an upgrade. Stop the application again. Set the shell variable `backup` to the complete relative path returned by the changed apply and run the command below in the same helper.

```sh
node scripts/application/install.mjs rollback /mounted/application-config.json --backup="${backup:?use the returned backup path}" --runtime-stopped
```

On a hash conflict or lock, stop and reconcile with the owner. For an interrupted transaction with a reliable `.facis-install-pending.json`, use the matching pending backup and the `--resume-interrupted` procedure in `ui/demonstrator/INSTALL.md` only after confirming exclusive access. For `INSTALL_VOLUME_RECOVERY_REQUIRED`, use the verified cold volume backup while stopped. Restore any separately managed runtime settings through their owner. Reconcile the current runner generation and pending changes before restart. Recheck with the previous release, then repeat login and coordinate a fresh report with the Zone A operator. Application rollback cannot undo a zone change or a published change request.

## When to stop

If an older flow redeploy during review leaves hooks unavailable and configuration returning HTTP 503, pause and arrange a single ORCE restart with the runtime owner after checking for in-flight work. Follow [recovery during review](governed-config.md#redeploy-during-review). Keep the original change ID and journal. Never repeat the submission.

On session expiry, sign in again and check state before repeating an action. On denial, verify the displayed role. On a conflict or ambiguous shared operation, capture the reference, let the current run finish and reconcile the state with the operator. Do not retry a write on a timer. If a feed run is absent (404) or evicted (410), request a fresh correlated run. At the end, verify recovery, save the redacted run record and **Log out** of both profiles.
