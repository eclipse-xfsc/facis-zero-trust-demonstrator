# Zero Trust demonstrator | Rehearsal and live evidence

Use the rehearsal to verify the installed package and flag missing inputs before the live evidence run. Repeat on the accepted revision. A reviewer should be able to reproduce the result with the [operator guide](ztd-operator-guide.md), the run record below and the [acceptance matrix](ztd-acceptance-matrix.md).

## 1. Start two sessions

1. Ask the runtime owner for the installed revision, image digest, startup result, active scenario mode and agreed window. Record the UTC start. Open `/dev/facis-demo/` at the approved HTTPS origin in two independent browser profiles.
2. Select **Log in** as operator in one and observer in the other. Check the displayed roles. Have the observer follow the run without starting, changing or resetting it. Stop if that role can mutate state.
3. Use the row matching the actual session. Do not switch a shared installation to fixture mode for the presentation.

| Scenario mode | Exercise |
| --- | --- |
| Hooks off | Show the Journey fixtures only. Leave shared operations to the scheduled live window. |
| Fixture hooks | Rehearse fixture steps and recovery in isolation. Label every observation as a fixture. |
| Live hooks | Follow the [scenario window](#scenario-window). ORCE operates the runner. The Zone A operator performs both external report reads. |
| Unavailable or conflicting | Record the problem and involve the runtime owner. Do not bypass the block. Continue with available read-only views. |

## 2. Show issuance separately from access

Open **Journey** and expand **How the components work**. Explain the two destinations before the run. The **Zone A token store** can receive the planned demonstrator credential once provisioning is complete. The **Zone B wallet** supports only the holder side of OID4VCI. This demonstrator has no OID4VCI issuer endpoint that delivers a credential to a wallet. Fresh issuance to a wallet is therefore outside the demonstrated capability.

### Fresh issuance for the Zone A token store

1. Ask the Zone A owner to confirm provisioning and identify the approved issuer evidence for this run. Until provisioning is confirmed, mark this step **blocked**. Continue with a seeded demonstration only if clearly labelled.
2. Have the issuer owner show the demonstrator issuer signing a fresh `participant-reader` SD-JWT VC for the Zone A token store. Capture the redacted issuance result, credential profile, intended destination, signed issue time and a permitted correlation reference. Confirm the issue time against the signed credential through an authorized verifier. A browser clock, service log timestamp or previously seeded credential cannot establish fresh issuance.
3. Record token-store availability separately when the owner can verify it. Keep the credential and disclosures on the zone. Do not label the issuer result or token-store observation as a wallet receipt.

### Presentation and access

Follow the actual resource request. Record presentation and verifier outcome, access-token issuance, channel state, Guard decision and resource response as separate observations. Correlate them to the new credential only when the owners can demonstrate the link. If the access run uses a seeded credential, state that explicitly.

OID4VP is a presentation protocol. A live OID4VP claim requires a trace of the counter-connector's verifier request and the corresponding holder response. A fixture link, an OID4VCI holder capability or a successful report does not establish that exchange. Keep the [wallet-specific acceptance requirement](ztd-acceptance-matrix.md#execution-matrix) open where its evidence is unavailable.

## 3. Rehearse the decision paths

With hooks off, select **Security fixture scenario** and use **Reset** between cases. With fixture hooks enabled, use **Reset scenario** before each case and after the last one. Select the intended case and, for the two altered fixtures, choose **Prepare fixture revocation** or **Prepare gateway-b measurement fixture** as appropriate. These waits are simulated.

Choose **Run journey**, then **Continue to step** until the terminal result. Ask the observer to read the outcome and reason. Open **Evidence**, save the run reference and return to **Journey** before resetting.

| Selection | What the reviewer should see | What live acceptance still needs |
| --- | --- | --- |
| **Successful call** | Registration, verified presentation, issued token, attested channel, allowed decision and response. | Follow the [two-report procedure in section 4](#4-record-the-two-zone-a-reports). Each Zone A operator report needs its own service request ID and redacted evidence reference. Retain the correlated service trace and separate visualization evidence. |
| **Revoked credential** | `participant-reader`, verification `CRED-REVOKED`, acquisition refused, no protected request. Record the actual downstream refusal codes. | Live status publication and restoration plus an independently observed refused acquisition. |
| **Wrong scope** with `rule-deny` | `participant-no-entitlement`, verified credential, issued token, attested channel, then `POL-RULE-DENY` with `data.facis.guard.deny_no_entitlement`. | An approved profile selector or provider-driven run and the actual Guard event. |
| **Wrong scope** with `presentation-required` | `participant-unpresented`, `POL-PRESENTATION-REQUIRED` and the fixture presentation link. | A real Guard challenge. `TOK-MISSING` alone does not demonstrate this decision. |
| **Tampered measurement**, if offered | The gateway refuses the handshake with `CHAN-MEASUREMENT-MISMATCH`. | A separately approved exercise, a complete trace with no Guard decision, then a verified restored measurement. The eight runner operations do not include tampering. |

Keep **Final service scenario** separate. It controls the optional HTTP sample only. Exclude it from the live report and runner evidence.

## 4. Record the two Zone A reports

The Zone A operator runs `report-read` on the **Zone A token path**. ORCE shows the scenario runner results. Its **Zone A reports** view explains the handoff and does not send requests, poll a Participant or import report results. Keep the approved live record with the operators.

1. At step 2 of the scenario window, ask the Zone A operator to show a fresh report. At step 5, repeat only after verified restore. Use the same seeded `participant-reader` profile for both reads.
2. Label each action `report-read`. Save its own service request ID, UTC time, actual result, returned status and redacted evidence reference. Record any correlation ID as a separate field. A summary or cached result cannot establish a fresh full report. Never copy a report payload, token or credential into the record.
3. Check that the second request ID is distinct and the records bracket the runner actions. Missing, reused or unverified IDs leave the affected observation open. If a positive baseline cannot be confirmed, pause before revoking. If the second read fails, report that failure separately from the verified runner restore.
4. In the observer session open **Security feed** and inspect the configured Guard and Policy runs. Verify freshness against each source's own event timestamp (300 seconds). Refresh the affected producer ID after a restart. Correlate by the service mapping and UTC window. A feed run ID, a runner attempt ID or an ORCE session cannot replace a report request ID.

### Zone A report record

| Action | Phase | Request ID | UTC | Result and status | Correlation ID if available | Redacted reference |
| --- | --- | --- | --- | --- | --- | --- |
| `report-read` | Before revocation | | | | | |
| `report-read` | After verified restore | | | | | |

### Supporting service observations

For the [acceptance matrix](ztd-acceptance-matrix.md#zone-a-evidence-for-zt-39-and-zt-74), attach the two completed report rows as `zone-a-report-record` and copy their service request IDs into `reportRequestIds.beforeRevocation` and `reportRequestIds.afterVerifiedRestore`. Keep the runner record separate.

- **ZT-39.** Correlate dynamic registration, token, Connector/PEP channel and protected response with the live UI. Capture a separate failed registration or authorization, its visible refusal and audit. A preconfigured client cannot prove dynamic registration.
- **ZT-74.** Show the trusted Participant channel and trace its published registration, request and status events through to the visualization. Leave missing observations open. The handoff view itself is static.

Save producer ID, source, UTC event time, sequence, reason and correlation where available. A report alone does not establish registration, presentation, token issuance, channel security or a Guard decision. A gap, stale panel or missing event leaves that observation unproven.

| Evidence source | Expected for a complete success |
| --- | --- |
| `connector-b` | `registered` for fresh registration |
| `verification` | `verified` for the presentation |
| `connector-b` | `issued` with the expected key binding |
| `gateway-a` | `connecting`, `handshake`, then `attested` |
| `guard-b` | `allowed`, then `responded` for the protected resource |

**Interpret refusals carefully.** `TOKEN_SESSION_NOT_READY` and `TOKEN_AUTHORIZE_FAILED` occur before the protected request. `TOKEN_REJECTED` or `TOKEN_FORBIDDEN` alone cannot identify a Guard rule. For transport, TLS or response-contract errors, record the operation as unavailable or failed and preserve the error reference. Do not report a policy refusal.

## Scenario window

Complete the [platform owner checks](ztd-integration-checklist.md#platform-owner-checks-at-installation) first. Use the approved live `participant-reader` seed. Coordinate one window with the Zone A operator. Only the ORCE operator uses the runner. The two resets and one revocation include three 60-second waits. Allow additional time for service read-back, bootstrap, traces and both external reports. Save each hook attempt via **View hook evidence** before the next operation. Record external reports in [section 4](#4-record-the-two-zone-a-reports).

1. **Establish the baseline.** In **Journey**, choose **Reset scenario**, then **Confirm reset**. Check `publish-status` restores the seed, `read-status` verifies 0, the 60-second cache wait completes, `reset-resource` restores seed version `v1`, `reset-participant` returns idle, and `observe-bootstrap` confirms readiness. Stop if any step is unconfirmed.
2. **Before revocation, Zone A operator.** Show a fresh `report-read` on the Zone A token path. Save its service request ID, result and redacted evidence reference in the first report row. Confirm success with the ORCE operator before continuing. This external read does not consume an ORCE run. Do not insert another reset between the report and revocation.
3. **Prepare revocation.** Choose **Prepare live revocation**, then **Confirm revocation**. Check the initial 0, signed publication, read-back of 1, 60-second cache wait, `retire-fixture-token` and `verify-revocation` returning `revoked`. Record the step outcomes and the attempt ID. The seed remains on Zone A.
4. **Check the independent refusal.** Inspect the runner's `acquire-route` result in ORCE and obtain the provider trace. Require `refused`, code `CRED-OUTCOME-NOT-VERIFIED` and cause `CRED-REVOKED` before a protected request. This check is independent of the two successful report reads. If an activation or different refusal occurs, save the unexpected result and recover. If the route or trace is missing, mark the refusal blocked. A later substitution failure or a fixture cannot fill this gap.
5. **Restore even on failure, then repeat access.** In ORCE, confirm **Reset scenario** and verify all baseline steps again, including read-back of 0, the full cache wait and bootstrap readiness. Record the restore attempt and confirm the held state has cleared. Only after verified restore, the Zone A operator shows a new `report-read` on the token path. Save its distinct request ID from the service, result and redacted evidence reference in the second report row. Confirm the final seed state with the operator. If restore is unverified, keep the second report blocked.

### ORCE runner record

| Action | Attempt ID | Step request ID or trace | UTC | Observed result and reason | Redacted reference |
| --- | --- | --- | --- | --- | --- |
| Baseline reset | | | | | |
| Revoke seeded `participant-reader` | | | | | |
| Independent `acquire-route` within the revocation attempt | | | | | |
| Restore and verify | | | | | |

Keep the acquisition step linked to the revocation attempt. Use the provider trace for any step request ID that ORCE does not display. No runner step is a `report-read`.

If recovery is required, stop other actions. Check the latest attempt and actual provider state with the owner before resetting. If the original session expired, have the authorized replacement operator confirm the previous attempt is no longer active and use the recovery reset. If restoration cannot be verified, keep the scenario blocked and record the incident. A Journey reset, page reload or Participant-only reset cannot clear it.

## 5. Show trust configuration and review

1. In **Configuration**, check readiness, then select **Read trust list** and **Read credential metadata**. Record the current framework, timestamp and relevant published fields. Mark unavailable reads explicitly.
2. As operator, choose **Trust zone** and an approved target. Select **Preview draft**. Repeat separately for **Policy reference** with the approved bundle and revision. Verify an incomplete policy input cannot proceed. Do not submit a test value to a shared review system.
3. If the [review provider](governed-config.md) is available and the change is authorized, save the original published values and baseline run. Complete any active scenario recovery first. Preview the intended change, choose **Submit for review**, then **Confirm submission** once. Save the change ID and PR reference. Use **Check status** with that ID. A change in `applied` has a PR and still needs independent review, publication and matching read-back.
4. After `verified`, compare fresh published values and rerun the affected journey. Record the changed decision. Restore the scenario seed before requesting another publication. Use **Request revert** for the verified record, then **Confirm revert request**. Track the new change ID through review, publication and read-back to `rolled-back`. Rerun to prove the baseline is restored before the next exercise.

If the provider is absent, record preview only. Issuer edits are unavailable. If a submission returns `submission-unknown`, reconcile the existing change ID with the reviewer before any further action. Never resubmit an unconfirmed request.

## Run record

Copy this table once per exercise. Use **observed**, **failed**, **blocked** or **not run** for the result. Record the source separately. Keep unredacted runtime data in the approved evidence store only.

| Field | Entry |
| --- | --- |
| Date and UTC window, environment, revision, image digest | |
| Scenario, acceptance ID, profile, role and observer | |
| Source for each observation (fixture, sample, hosted, live feed or reviewed change) | |
| Journey ID, separate report and runner record references, correlation mapping and producer run IDs | |
| Issuance result, signed issue time, verification reference, destination and token-store observation | |
| Presentation, access-token issuance, trust decision and resource response with separate references | |
| Expected and observed steps, event times, sequences, HTTP status, reason and rule | |
| Change and revert IDs, PR references and verified read-back | |
| Verified restore reference, post-restore report reference and final seed state | |
| Result, redacted evidence reference, missing input, owner and next date | |

Redact account names, tokens, cookies, credentials, wallet contents and sensitive report data from screenshots and exports. Verify shared state has been restored or explicitly handed to the recovery owner. **Log out** of both profiles. Confirm neither can operate after logout.
