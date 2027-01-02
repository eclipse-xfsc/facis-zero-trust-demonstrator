# Demonstrator installation

Use the unattended installer from a reviewed release. It installs the managed application flows and nine browser assets. The runtime owner provides ORCE, Node-RED, uibuilder, Function modules and persistent storage. The owner manages stop and start, identity settings, routes, certificates and private bindings separately.

## Before the window

- Identify the **application** workload, container, volume, mount, active flow file, UID and GID. Keep the separate deployment lifecycle instance, domain, ingress, Service, existing realm and accounts unchanged.
- Have the platform owner confirm that the static root exposes only approved assets. Exclude the user directory, runtime settings, private modules, credentials, backups, audit, recovery state and journals. Treat permission to deploy arbitrary flows as privileged. Deployed flows can use the runner and provider bindings. Isolate that runtime or require caller authorization at the service boundary if deployers have different rights.
- Use one active application writer with a non-overlapping rollout. Stage and verify the [private runtime](../../docs/ztd-runtime-setup.md) for live hooks. Confirm the three platform checks in the [integration checklist](../../docs/ztd-integration-checklist.md) before the first live action.
- Record the current image digest, runtime version, module restrictions, environment sources, restore references, mount paths and ownership. Verify a complete volume restore procedure. Arrange a maintenance window with the runtime owner.

## Automated application lifecycle (Linux)

Use a separate Linux helper with Node.js 22 or newer and the runtime UID. Run the commands from the unpacked release root. Keep a private application config outside the release and served paths. Copy `scripts/application/config.example.json` as a template and explicitly set these fields.

| Field | Required value |
| --- | --- |
| `userDir` | Absolute persistent runtime user directory at the same path in both helper and application |
| `flowsFile` | Actual active file basename, such as `flows.json`. Check the runtime startup settings. |
| `origin` | Canonical public HTTPS origin with no path, trailing slash or explicit default port |
| `issuer` | Exact canonical HTTPS issuer advertised by the provider and used in `iss`, with the exact path `/realms/<realm>` at the host root. The realm uses letters, digits, dot, underscore or hyphen. No trailing slash, query, credentials, fragment or explicit default port. |

Both `origin` and `issuer` must be supplied explicitly for plan and apply. The installer has no fallback for either field. The issuer realm is configurable. For example, `/realms/other` is valid when that is the advertised issuer path. A path prefix such as `/auth/realms/facis-ztd` and a trailing slash such as `/realms/facis-ztd/` are unsupported. Preserve the approved issuer on IONOS. Stop and consult the identity owner if it differs from the supported form.

Use the supported `/dev/` mount. Confirm that the public origin and client redirect and logout registrations match before installing. The installer does not change the proxy, realm, Secret mounts or Helm resources.

### Plan and apply

For an upgrade, mount the target read-only and plan against the existing file.

```sh
node scripts/application/install.mjs plan /mounted/application-config.json
```

For a **new, empty** user directory only, run the plan below instead. If an existing installation reports `INSTALL_FLOWS_MISSING`, stop and verify the mount, active filename and recovery plan. Do not initialize over an existing installation.

```sh
node scripts/application/install.mjs plan /mounted/application-config.json --initialize
```

For private review, add `--node-diff` to the plan and direct the output to restricted storage. It includes function bodies, complete changed nodes and possibly private inline values. Inspect managed node IDs, normalized HTTP routes and uibuilder mounts. Active conflicts block installation. Review `disabledRouteConflicts` before enabling affected nodes or tabs. Check any parameter, optional, wildcard and proxy routes that could also intercept requests. Resolve conflicts with the runtime owner and repeat the plan after any change.

Stop the runtime, confirm there are no other writers, take a verified cold backup of the full volume and mount it read-write in the helper. The flag `--runtime-stopped` is the caller's assertion. It does not stop or inspect processes. Use the same initialization choice as the plan. Run exactly one apply command.

```sh
# Upgrade
node scripts/application/install.mjs apply /mounted/application-config.json --runtime-stopped

# First installation in an empty directory only
node scripts/application/install.mjs apply /mounted/application-config.json --initialize --runtime-stopped
```

Before restarting, save the returned revision and exact relative `backup` path privately. A no-change apply produces no new backup. After successful initialization omit `--initialize` on all subsequent plans and applies. Reapplying the same bytes while stopped should report no changes. Retain the first backup path. Only rollback accepts `--backup`.

The installer merges stable managed node IDs, retains unrelated nodes and leaves the credentials file alone. The identity Function has **five outputs**. Preserve all supplied wiring, including the reserved third output, output 4 for TRAIN and output 5 for the Security feed. Do not import a second export or trigger **Install UI assets** on this path.

### Runtime configuration

Use `scripts/application/runtime.env.example` as an inventory for the running application process. Keep optional overrides unset unless deliberately configured. A setting in the installer shell alone has no effect on the running process. Check Function module support for the supplied built-ins, including `https`, `crypto`, `fs`, `url`, `http` and `util`.

| Variable | Effect |
| --- | --- |
| `FACIS_UI_ORIGIN` | Overrides the installed public origin. Use the same canonical HTTPS origin and matching registered client URLs. |
| `FACIS_OIDC_ISSUER` | Overrides the installed issuer. Apply the same realm and exact issuer checks as above. |
| `FACIS_UI_SOURCE_DIR` | Overrides the source directory of the legacy in-flow UI installer only. Point to a trusted local copy of `ui/demonstrator/src` if that legacy flow is used. The file installer uses the unpacked release. |
| `TRAIN_FRAMEWORK` | Use the supported public framework in `flows/demonstrator/train-runtime.js`. An unsupported or absent setting disables TRAIN reads. Confirm the corresponding public HTTPS route and trusted CA with the owner. |
| `JOURNEY_ADAPTER_MODE` | The Journey tab (`module-journey`) sets `fixture` in both flow exports. Verify it on that tab. A process variable cannot override the tab value. The optional `http-sample` uses a different Participant endpoint. Leave it off even when the scenario runner is live. |
| `FACIS_SCENARIO_MODE` | Leave unset or choose `disabled` with hooks off. Use `fixture` for local tests, `live` for the approved runner. Never combine live mode with `FACIS_SCENARIO_FIXTURES=1`. |

Configure live runner, mounted token path, recovery and audit files according to the [server binding](../../docs/ztd-runtime-setup.md). The settings file must remain loadable if a runner setting is invalid. The unavailable state blocks dependent actions. Correct the settings, reload the single writer and reconcile outstanding work before retrying.

### Security feed

With the platform owner, verify that the **ORCE application pod** is allowed to read the installed bridge over HTTPS. Check both snapshot and event stream access from this workload. A check from an operator workstation or the lifecycle pod cannot establish this. If either current producer ID is missing, the feed stays disabled. No browser credentials are sent to the bridge. See [feed checks](../../docs/application-security-feed.md).

| Variable | Value |
| --- | --- |
| `FACIS_IF01_BASE_URL` | Approved HTTPS base, optionally with a path prefix. Omit API suffixes, user information, query and fragment. |
| `FACIS_IF01_CA_FILE` | Path to the approved mounted PEM bundle for snapshot and stream requests only. Omit only if standard trust already verifies the bridge. Keep process-wide trust unchanged. |
| `FACIS_IF01_GUARD_RUN_ID` and `FACIS_IF01_POLICY_RUN_ID` | Both exact current IDs from the respective producer logs in every configured mode. Include fractional seconds. After a restart update the changed producer's ID, refresh ORCE and verify both choices. |
| `FACIS_IF01_PARTICIPANT_RUN_ID` | Optional exact current ID from the Participant log. Its view adds the run's recent registration, status and request events. |
| `FACIS_IF01_STALE_MS` | Default `300000` milliseconds. Evaluate each panel from its own event time. The future clock tolerance is two seconds. |

Both roles can select **Security feed** and inspect the configured runs separately. A gap or stale panel can produce `UNKNOWN` with `VIS-STALE`. Wait for a fresh snapshot after a gap or disconnect. A missing run (404) and an evicted run (410) need separate follow-up. Confirm the current producer ID before collecting evidence.

## Startup and installed assets

Start one instance through the approved lifecycle. From the same release with trusted HTTPS access and the explicit configured origin, run the bounded check.

```sh
node scripts/application/check-startup.mjs /mounted/application-config.json --timeout-ms=120000
```

Require `GET /dev/ztd/api/session` to return HTTP 401 with `LOGGED_OUT` for an anonymous request. The `X-FACIS-Flow-Build` response header must match the expected `buildId`, the SHA-256 digest calculated locally from the normalized flow graph with its digest slot blank. Preserve that header through the proxy. The probe also checks all nine public files byte for byte. Public assets alone cannot identify the loaded flow. On timeout, hold the rollout and investigate. The check neither inspects PID 1 nor rolls back automatically.

The installer copies the following files from `ui/demonstrator/src/` to `uibuilder/facis-demo/src/` under the configured user directory.

- `index.html`, `index.css`, `index.js`
- `vendor/vue.global.js`, `vendor/LICENSE.vue`
- `assets/Facis-logo.svg`, `assets/favicon-32x32.png`, `assets/favicon-192x192.png`, `assets/apple-touch-icon-180x180.png`

Check `/dev/facis-demo/` and the separate runtime dependency `/dev/uibuilder/uibuilder.iife.min.js`. Complete browser role checks and coordinate the two external Zone A reports before accepting the rollout.

## Session and logout checks

Use the registered `ztd-ui` client and authorization code with PKCE S256. Append these paths to the configured public origin.

| Endpoint | Path |
| --- | --- |
| Redirect | `/dev/ztd/oidc/callback` |
| Post-logout redirect | `/dev/facis-demo/` |
| Front-channel logout | `/dev/ztd/oidc/frontchannel-logout` with `iss` and `sid` |
| Back-channel logout | `/dev/ztd/oidc/backchannel-logout` with signed logout event and session or subject identifier |

The application session is scoped to `/dev/ztd` in every mode. Scenario HTTP nodes use `/ztd/scenario/*` under the runtime's `/dev` mount. Check login and logout clear the earlier broad-path cookie. Ambiguous duplicates require a fresh login. Check separate operator and observer profiles, authorization on the server, refresh and expiry, UI logout, administrator logout and both configured logout channels. A logged-out session must return 401 and the UI must disable protected actions.

## Zone A reports and ORCE scenario checks

The identity boundary at `/dev/ztd/api/journey` checks the viewer's session, origin and CSRF. The former direct Participant state, report and reset commands are retired. The retained node rejects obsolete messages locally. The UI offers no Participant polling, direct report button or Participant reset. No Participant CA or token-source override is needed. The platform owner will block ORCE egress to the Zone B Participant. Preserve that restriction during installation and recovery.

ORCE runs reset, revocation of the seeded `participant-reader`, independent acquisition refusal and restore through the approved scenario runner. Confirm the trusted flow deployers before enabling the binding. Stage with live hooks disabled. Before activation require the [platform access record](../../docs/ztd-integration-checklist.md#platform-owner-checks-at-installation). The platform owner privately provisions the application Secret from the existing Zone A runner Secret. Only the runner invokes service resets. Never retry a write on timeout without reconciling its outcome.

The Zone A operator shows a fresh `report-read` on the Zone A token path before revocation and another after verified restore. Save a distinct request ID and result for each in the report record. Keep the ORCE runner results and attempt IDs in the separate runner record. **Zone A reports** in the UI is read-only guidance.

Use [the walkthrough](../../docs/ztd-demo-walkthrough.md) to check baseline, access, independent refusal and recovery. The [governed workflow](../../docs/governed-config.md) explains publication through reviewed pull requests. Fixture rehearsals must use the dedicated test adapter. Record fixture evidence separately.

## Rollback and interrupted writes

Keep the runtime stopped. Preserve the latest private journal, audit, runner generation and recovery state. Reconcile remote operations before restoring files. For ordinary rollback set `backup` to the full relative path returned by the changed apply.

```sh
node scripts/application/install.mjs rollback /mounted/application-config.json --backup="${backup:?use the returned backup path}" --runtime-stopped
```

`INSTALL_LOCKED` means an existing lock. `INSTALL_LOCK_FAILED` signals another lock creation error. Confirm exclusive access and that the writer has exited before the owner archives a stale `.facis-install-lock` outside the user directory. Clearing a lock alone cannot restore data.

After an interrupted transaction with a reliable `.facis-install-pending.json`, set `backup` to its exact `backup` field. Only for that case use the command below. It requires the matching journal and known prior or installed state for each file.

```sh
node scripts/application/install.mjs rollback /mounted/application-config.json --backup="${backup:?use the pending backup path}" --runtime-stopped --resume-interrupted
```

An ordinary rollback checks installed hashes. Stop on unknown, missing or conflicting data. For an interrupted legacy transaction without a reliable marker, an unrecoverable conflict or `INSTALL_VOLUME_RECOVERY_REQUIRED`, use the verified cold backup with the volume owner. Restore settings and ownership separately. Reconcile the current runner generation and outstanding changes before restarting one instance. Recheck the previous release with its own startup check and both roles. File rollback cannot reverse a remote publication.
