# Demonstrator UI, flows and identity handoff

The application combines a browser UI, ORCE flows and a viewer identity boundary. Use one reviewed revision for installation, the startup check and the independent demo. Record the deployed build and evidence separately from this guide.

## Release contents

| Repository path | Purpose |
| --- | --- |
| `ui/demonstrator/INSTALL.md` | Automated install, upgrade, startup checks and interrupted-write recovery |
| `ui/demonstrator/src/` | Nine public files, including Vue and its licence |
| `flows/demonstrator/` | Identity, Participant, Journey, scenario, feed and configuration code with synchronized flow exports |
| `scripts/application/` | Installer, startup checker, private runtime staging, contract and evidence tools |
| `deployment/helm/facis-ztd-keycloak/` | Identity chart, client and role definitions for the identity owner |
| `tests/demonstrator/` | Controlled verification of the application and its service contracts |

## Install and verify

1. Confirm the application target and [joint installation checks](ztd-integration-checklist.md). Use the file installer in the [operator guide](ztd-operator-guide.md#install-verify-and-roll-back) with the runtime stopped. Preserve the existing realm, credentials, lifecycle service and unrelated flows. Keep all five identity Function outputs wired as supplied.
2. Stage the [private runtime](ztd-runtime-setup.md) outside served paths. Restrict permission to deploy flows to trusted administrators because flows can use the configured runner and provider. Use one active writer and a non-overlapping rollout.
3. Check the build identifier returned by the loaded flow, the expected anonymous session response and all nine browser assets. Verify separate operator and observer sign-ins through the configured realm using PKCE S256. Check expiry, refresh, application logout and both configured logout channels.
4. Open `/dev/facis-demo/` at the approved HTTPS origin. Follow the [demo walkthrough](ztd-demo-walkthrough.md). Capture each service observation and any missing input before signing out.

## What each result establishes

- **Viewer identity** governs access to the demonstrator. The Participant uses a separate machine identity. Viewer login cannot demonstrate fresh credential issuance.
- **Issuance** depends on Zone A provisioning. The planned demonstrator issuer signs a fresh `participant-reader` SD-JWT VC for the Zone A token store. Capture the redacted issuer result and verified signed issue time separately from presentation, access-token issuance and resource access. The Zone B wallet supports only the holder side of OID4VCI. The demonstrator has no OID4VCI issuer endpoint for wallet delivery. Keep wallet proof open. A presentation can be identified as OID4VP only with an observed verifier request and corresponding holder response.
- **Zone A reports** are shown by the Zone A operator. Save a fresh `report-read` request ID and result before revocation and another after verified restore. Keep these records separate from ORCE runner evidence. The UI provides instructions only.
- **Scenario controls** use the approved runner for shared resets and revocation. Verify signed status read-back, token retirement, independent acquisition refusal and restoration. Network restrictions on the service remain the platform owner's responsibility.
- **Security feed** reads the two [configured producers](application-security-feed.md) through a request-scoped CA. Compare current event timestamps and correlation references before attributing a decision to a component.
- **Configuration** supports public TRAIN reads and draft preview. Approved live changes require the [governed provider](governed-config.md), review, publication, effective read-back and a reviewed revert. Direct issuer edits remain unavailable. A fixture provider is for isolated tests only.
- **Connector, Protected Resource and replacement adapters** have separate controlled checks. A connected module or a local test alone cannot establish use of a live provider. Check the active path and its service evidence.

## Release evidence

Run `node scripts/application/sync-flows.mjs --check` and `node --test tests/demonstrator/*.test.cjs` from the reviewed checkout. Follow the [acceptance matrix](ztd-acceptance-matrix.md) for proof requirements. Keep raw logs, application state, credentials and rendered Secrets in authorized private storage. Share only redacted records tied to the release and test window.
