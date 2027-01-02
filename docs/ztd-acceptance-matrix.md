# Application acceptance and release evidence

This guide covers 21 Annex A rows in 19 application executions. ZT-16 is a shared reproduction contribution. ZT-42/79 and ZT-46/81 are paired executions. Nine additional platform contributions are tracked separately. Read `features/annex/annex-a.json` and the [catalogue](bdd-catalogue.md) from the reviewed checkout. Record results for that release separately.

## Execution matrix

Each numbered entry identifies one scenario. Use the referenced feature and the [Annex](bdd-catalogue.md) for the full acceptance wording. The checks below identify what to collect. The application team assembles the packet. Other parties named by role supply the indicated input or independent confirmation.

| ID | Required exercise and proof | Required handoff |
|---|---|---|
| ZT-05 | Capture the connection, trust decision, permitted communication and a blocked communication with the matching audit reason. | Approved concept, live events and refusal profile |
| ZT-08 | Have an observer follow the approved journey. Record visible outcomes at each step and log any invisible step as a defect. | Client reviewer and independent observer |
| ZT-09 | Trace registration through presentation, verification, token, channel, Guard and response. Prove a failing step halts the run with the actual reason. | Live Connector, verifier and feed |
| ZT-43 | Map every journey step to an ORCE flow ID at the installed revision. Attach an ordered runtime trace covering each step. | Application runtime and release inventory |
| ZT-44 | Compare expected and observed measurement, credential state, TRAIN zones, messages and decisions. Show unavailable values, event gaps and reconnect recovery. | Live IF-01 v2 feed, CA, configured Guard and Policy run IDs and real events |
| ZT-45 | Exercise both TRAIN zone and policy edits with an authorized operator. Record reviewed PR, publication, read-back, changed behaviour, invalid-input refusal and restoration. | Approved IF-06 route, policy registry and publisher |
| ZT-46 + ZT-81 | Illustrate the approved ORCE journey. Distinguish the issuing destination, signed issue time, presentation, trust decision, access token and protected response. ZT-46 specifically requires the credential to reach OCM W-Stack. | Preserve both test IDs. Record the Zone A proof separately and identify missing wallet evidence for client review. |
| ZT-78 | Record the UI showing connection state, explicitly labelled mocked TEE values, sent and blocked messages and the corresponding refusal reason. | Approved visual concept and matching telemetry |
| ZT-80 | Exercise supported configuration, actual effect, invalid-input rejection and revert. Document coverage of resources, backends, replacement, attestation and DNS. Keep restricted settings read-only. | Client decision on coverage beyond the available editable kinds |
| ZT-16 | Build documentation from the accepted repository revision. Independently reproduce each supported cluster setup and record outcomes. | Platform owner supplies cluster steps and independent reproduction |
| ZT-17 | Capture automated manual build, published output and a clean execution of setup and demo steps by another operator. | Documentation publisher and independent reviewer |
| ZT-42 + ZT-79 | One concept revision, repository and Pages publication, and dated client decision showing the required approval sequence. Record any unmet timing requirement explicitly. | FACIS approval or disposition |
| ZT-07 | Use the Participant and Resource interfaces to demonstrate replacement without changing the core. Reject an incompatible interface at configuration time and retain the audit. | Approved real API and adapter contract |
| ZT-39 | Link the Zone A report record to live dynamic client registration, token acquisition, Connector/PEP channel, protected response and corresponding UI. Also show a failed registration or authorization with a visible refusal and audit. A provisioned client alone leaves registration open. | Zone A operator, Connector owner and approved registration scenario |
| ZT-74 | Link the Zone A report record to the trusted Participant channel. Correlate live registration, request and status events published by the Participant backend with their visualization. The handoff screen alone is insufficient. | Zone A operator, Participant owner and live event source |
| ZT-77 | Replace each mock with its approved real API, repeat the journey and restore. Document unchanged core configuration. A single target proves only its own replacement. | API owner confirms each supported target and operation |
| ZT-41 | Compare permitted roles and different response content. Audit the refusal for an unauthorized role and demonstrate no protected content was returned. | Approved role profiles and Resource |
| ZT-75 | Show the matching UI result for each allowed role combination and an unauthorized attempt. Compare with service responses and refusal audit. | Role profiles and user-visible service evidence |
| ZT-15 | Record the approved release and application rollout. Check availability, both login roles and an application operation on that exact release. | Approved image and application revision |

Feature sources in table order are `features/js/visualization.feature`, `features/js/documentation.feature`, `features/go/authorization.feature`, `features/go/policy.feature` and `features/go/environments.feature`.

### Evidence boundary for ZT-46 and ZT-81

After Zone A provisioning, the planned [fresh issuance](ztd-demo-walkthrough.md#fresh-issuance-for-the-zone-a-token-store) is a `participant-reader` SD-JWT VC signed by the demonstrator issuer for the **Zone A token store**. Collect the redacted issuer result, signed issue time, verification reference and any independently observed token-store record. Record the later presentation, access-token issuance and resource response separately. Document whether the service trace links that access to this credential.

The **Zone B wallet** supports only the holder side of OID4VCI. The demonstrator has no OID4VCI issuer endpoint for wallet delivery. Neither an issuer result nor a token-store record satisfies the `wallet-receipt` proof. Leave that proof missing and the grouped record incomplete until the required evidence exists. Record any client review separately. The planned demonstration does not change the Annex criteria.

## Joint runs with platform owners

These contributions are outside the 21-row application denominator. Platform owners retain the full acceptance decision for these rows. The supplied records do not close any of them.

| ID | Evidence to request or provide |
|---|---|
| ZT-06 | Compare the permitted and denied attribute profiles on the same resource. Include the policy decision and refusal audit. |
| ZT-13 | Record each release image digest, Linux platform and workload health. Confirm which ORCE image needs a fresh build and rescan with its owner. |
| ZT-27 | Link application observations to the platform's exported logs, retained metrics and traces. |
| ZT-40 | The criterion requires an OID4VP verifier request from the counter-connector. Capture that request and the corresponding OCM W-Stack presentation, verification, bound token metadata and channel result from authorized services. Keep token contents out of the evidence. |
| ZT-51 | Use the reset and revocation sequence below. Obtain the verifier owner's evidence of monitoring, status mechanism and refusal when status is unavailable. |
| ZT-54 | Reference the release SBOM, authorized signature verification and publication record. |
| ZT-56 | Reference the reviewed build, release provenance and the CI owner's pipeline-control report. |
| ZT-73 | Show a trusted channel and permitted upstream result, followed by an audited unauthorized call returning no protected data. |
| ZT-76 | Compare role mappings and responses with the verifier's audited invalid or revoked credential outcome. |

## Joint demonstration sequence

1. **Start from a documented baseline.** Confirm the approved release, both zones, roles, test profiles and restore owner. Record an independent healthy run before changing scenario state. Observe the actual registration mode. Keep UI login and machine identity distinct.
2. **Demonstrate the two refusal points.** With approved test profiles, show an insufficient-entitlement Guard refusal with its rule and a revoked verification refusal before a protected call. The expected reasons in [the scenario specification](scenarios.md) include `POL-RULE-DENY`, `CRED-REVOKED` and `CRED-OUTCOME-NOT-VERIFIED`. Preserve the source and audit for each result. A transport failure proves neither decision. Capture a presentation-required flow only with the approved profile. Keep a seeded presentation separate from fresh issuance.
3. **Reset, revoke and recover.** Use only the approved demonstrator through its operator workflow. Confirm restored seeded status and any changed measurement baseline by read-back, observe the relevant cache waits, reset the Resource before the Participant and observe readiness. Capture a successful call, controlled revocation, read-back, expiry, fresh acquisition refusal, restoration and successful retry. Check operator exclusivity, observer refusal and recovery after a failed restore. If recovery is uncertain, halt the sequence for the restore owner. A Participant-only reset is incomplete.
4. **Verify the feed.** Correlate the snapshot with the subsequent stream, exercise duplicate and gap handling on controlled inputs, then verify real event ordering and recovery. Capture the source timestamp for each panel. Verify the agreed 300-second threshold independently per panel. Missing events leave the affected claim unresolved.
5. **Verify trust changes.** Separate issuer publication, zone settings, policy references and scenario status-list changes. Use the approved review route. Retain the publication receipt, effective public read-back and reverted value. Check whether the reviewed IF-06 schema supports issuer changes. A real issuer change still needs an approved publisher and UI mapping. A submitted PR alone does not demonstrate a changed trust list.
6. **Record the distinct measurement and replacement exercises.** Request the platform-owned measurement mismatch demonstration in the agreed test window. Capture the approved baseline, refusal reason, continuous Guard observations and closing control event, then evidence of recovery. Missing events make a negative claim inconclusive. Keep these records separate from a governed configuration change. Independently verify each real API replacement with its baseline and restore.
7. **Reconcile the release.** Record defects and retests against the same target. Match each accepted result to an execution ID and evidence folder. Obtain the release and client decisions separately. Cross-reference the two shared pairs only once each.

## Zone A evidence for ZT-39 and ZT-74

Direct Participant calls from ORCE are retired. For this demonstration the Zone A operator supplies the [two external reads](ztd-demo-walkthrough.md#zone-a-report-record) on the token path. Include the redacted table as `proof.zone-a-report-record` in each applicable group. Put its distinct service request IDs in `reportRequestIds.beforeRevocation` and `reportRequestIds.afterVerifiedRestore`. Keep the UTC times, results and trace references with the table. Use the actual service IDs, never runner attempt IDs.

The pair establishes the report observations only. Keep the other proof fields for each row and link the visible result to the corresponding service events. A static handoff, fixture or independent runner refusal cannot fill missing registration, channel or UI evidence. Leave the affected row open if those links are unavailable. The checker verifies structure and distinct IDs. Reviewers verify results, timing and correlation against the service records.

## Offline evidence check

The checker `scripts/application/evidence-check.mjs` reads the Annex from this checkout. It writes no files and calls no services. Use Node.js 22 or later from the repository root. Direct the blank template to a new file in a private working folder. Do not overwrite an existing manifest.

```sh
node scripts/application/evidence-check.mjs --inventory
node scripts/application/evidence-check.mjs --template > release-evidence.json
node scripts/application/evidence-check.mjs --check release-evidence.json <full-commit> sha256:<release-digest>
```

Replace the placeholders with a 40-character lowercase Git commit and the 64 lowercase hex characters of the chosen release artefact digest. Supply the intended release independently of the manifest. The template contains 28 blank records. Each record maps to the canonical Annex directory printed by `--inventory`, relative to the manifest's folder. For example, ZT-46 and ZT-81 share `evidence/shared/bdd-zt-046-081/`.

- Preserve each record's `ids` and `tests` arrays. Retain one record per execution group. Summarize multiple attempts in that record with separate source logs and retest references. Store historical or controlled results separately, with the appropriate mode, and do not relabel them.
- Use `mode` equal to `live` for current live exercises or `review` for review records as specified in the inventory. Document a failed, blocked or unrecorded attempt as such. Set `outcome` to `observed` only after checking the actual outcome against the expected result, including expected refusals. An unexpected failure remains `failed`.
- Fill the release commit and digest, environment, observation time in ISO 8601 with offset, run or review identifier, correlation where required, role, prerequisites, input, baseline, expected and actual outcomes and defect or retest notes. Retain the local time and offset in the run log. If no source correlation exists, leave it unresolved. Do not invent identifiers.
- For every proof key supply a plain filename in the canonical directory and its lowercase SHA-256 hex hash. Use sanitized regular files of up to 32 MiB each. Include at least 32 bytes excluding whitespace and NUL, with more than one distinct content byte. Each proof within a group needs distinct content. Extract the relevant events into separate, meaningful excerpts when several proofs rely on one trace. Remove secrets, account tokens and personal information from logs and manifests. Review redaction before sharing.
- By default the checker accepts observations from the last seven days. For an explicit release window or historical review append `--since <timestamp>` to `--check`, replacing `<timestamp>` with an ISO 8601 timestamp including its UTC offset. Check the printed inclusive lower bound. Reviewing historical records cannot establish live acceptance of another release.
- The checker validates grouping, required metadata, mode, release consistency, file locations and hashes. Exit 0 means the application and supplemental packets are structurally reviewable. Exit 1 indicates missing or inconsistent records. Malformed records are identified by their one-based record numbers. Exit 2 indicates bad input, an unreadable manifest, invalid JSON or missing required Annex rows. Counts for application and shared evidence remain separate.
- A complete packet still needs substantive review. The checker cannot determine whether a record is authentic, correctly labelled, complete in meaning or properly approved. It does not execute the BDD suites, check the timing of client decisions, validate measurement semantics or change any Annex status.

Follow the [BDD guide](bdd.md) for runner reports and the central traceability sheet. Catalogue, pending and cluster dry-run results cannot be used as live execution proof. Submit the sanitized evidence through the agreed private review process.
