# ZT-47 and ZT-48 as executable BDD (2026-12-07)

Two G6 rows run as Go scenarios in the cluster mode, on a workstation (Darwin arm64, Go 1.27.0),
both on local services. ZT-47's verifier is the verification service's binary. ZT-48 is decided
together with the record of the privileged-operations runner's proof, run on kind with Keycloak.

| Row | Steps | Target, commit, run | Result |
|---|---|---|---|
| ZT-47 Continuous Authentication Enforcement | `internal/bdd/session_revalidation_rows_test.go` | `local-services`, commit `c402820d` with a clean tree, run `quality-rows-20261207T100128Z-c402820d`; Docker `postgres:16.10-alpine@sha256:0296606…`, `openbao/openbao:2.7.0@sha256:71156a1…` (dev mode, transit mounted); the verification service built from that commit | passed: GIVEN, WHEN (192 s), THEN |
| ZT-48 Least Privilege Access Control | `internal/bdd/least_privilege_rows_test.go` | `local-services`, the same commit, run and containers; the runner's proof `scripts/verify-access-runner/verify.sh` run on the same commit just before the rows, on 7 Dec from 10:01:28Z to 10:02:36Z, on its own throwaway kind cluster (`kindest/node:v1.35.8`) with `quay.io/keycloak/keycloak:26.7.4@sha256:82a7788…` and `adorsys/keycloak-config-cli:6.5.1-26@sha256:1b22dfa…` | passed: GIVEN, WHEN (130 s), THEN |

Both rows ran in one run on the commit `c402820d`: the tree had no changed path before the run or
after it. The runner's proof ran first and its output is the one the row was given. ZT-51, whose
token store test starts the verification service through the same helper as ZT-47's session, ran
in the same run and passed (WHEN 15 s). The [cucumber report](cucumber-report.json) of the run
holds the three rows.

```bash
scripts/verify-access-runner/verify.sh > <log>
BDD_ACCESS_RUNNER_LOG=<log> TOKEN_STORE_TEST_DATABASE_URL=postgres://... TRANSIT_TEST_ADDR=http://127.0.0.1:<port> TRANSIT_TEST_TOKEN=... \
  BDD_TARGET=local-services BDD_RUN_ID=<run> BDD_MODE=cluster GODOG_CUCUMBER_OUT=bundles/bdd/quality-rows-cluster.json \
  go test -count=1 -timeout 30m ./internal/bdd -godog.tags='@ZT-47,@ZT-48,@ZT-51'
```

The repository checks with the two rows in: `go run ./cmd/bddpack -check`; `go test ./internal/bdd`
strict, `BDD_MODE=catalogue` and `BDD_MODE=cluster-dryrun` (the two rows listed as skipped);
`mkdocs build`. `golangci-lint run` reports one finding, in `internal/feedforward/feedforward.go`,
a file this change does not touch. Not run here: the JavaScript scenarios.

## Rows

| Row | Decided from | What the decision requires |
|---|---|---|
| ZT-47 | `connector`: `TestParseServe`; `authelia`: `TestAccessDeadline`, `TestVP_AccessEndsOneLifespanAfterTheVerification`; `participant`: `TestSessionRevalidation` and the record it writes (`SESSION_REVALIDATION_RECORD`); `token-store/internal/server`: `TestGuardWithRealConnectorStorePolicyPostgresAndOpenBao` and its catalogue | all passed (a skip fails the row). **The interval is configurable and bounded:** it is the connector's access-token lifespan, taken from `--access-token-lifespan` or `CONNECTOR_ACCESS_TOKEN_LIFESPAN`, and a value above 15 minutes is refused at start. **Re-evaluated at the interval:** in the session record at least three tokens serve the session, each granted on a later verification of the credential than the one before and before that one's token expired, none living longer than the interval or beyond one interval after its verification. **The verifier is the verification service:** the record names `services/verification-service`, the issuer and the key id of its outcomes, and the outcome it signed for the credential once revoked in the issuer's status list is `revoked`, `CRED-REVOKED`. **Revoked automatically:** once the service answers `revoked`, the session's own renewal presents that outcome and is refused `400 CRED-OUTCOME-NOT-VERIFIED` with no token; access ends one interval after the last verification, and no request sent from then on is served (at least three were sent). A token used directly is served before its expiry and refused `401 token_expired` after it. **Authorization on every request:** in the guard's catalogue the allowed request carries the guard's and the policy's `allowed` events, and a request with no token (`401 TOK-MISSING`), an expired token (`401 TOK-EXPIRED`) or a scope the policy does not accept (`403 POL-RULE-DENY`) is denied with the guard's event. `TestSessionRecordDecider` (strict) refuses a copy of the [session record](zt-47/session-revalidation.json) with any one of these facts changed |
| ZT-48 | `participant`: `TestApplicationFeedEndToEnd` and the feed it writes (`APPLICATION_FEED_RECORD`); `protectedresource`: `TestTokenModeScopeTable`, `TestTokenModeVerifierRefusalNeverReachesHandler`; `token-store/internal/server`: the guard test and its catalogue; `accessrunner`: `TestVerifyGrant`, `TestGrantTimesAreBounded`, `TestGrantIsRecheckedBeforeDispatch`, `TestCallersAcceptOnlyTheRunnersAccessTokens`; and the output of one run of `scripts/verify-access-runner/verify.sh`, named by `BDD_ACCESS_RUNNER_LOG` | all tests passed; **minimum access:** the feed holds the reader's full report, the viewer's summary, the holder of both roles served, and the outsider refused with `APP-RESOURCE-SCOPE-INSUFFICIENT`; **beyond the privilege:** the guard's catalogue has the allowed request forwarded and insufficient scope `403 POL-RULE-DENY`; **privileged entitlement:** in the runner's output `TestRunnerAgainstKindAndKeycloak` and each of its seven parts passed, nothing failed or was skipped, and the package ended `ok` |

## ZT-47: the run

The session of run `quality-rows-20261207T100128Z-c402820d` ([record](zt-47/session-revalidation.json)):

- the verifier is the verification service's binary (`services/verification-service`), signing outcomes as
  `https://verification.zone-a.test` with the key `vs-e2e-6b500ad9e169-v1` of the run;
- interval 12 s; 71 requests served over three intervals, by five tokens granted on verifications
  at 10:05:09Z, 10:05:18Z, 10:05:27Z, 10:05:36Z and 10:05:45Z, none ending later than 12 s after its verification;
- the credential is revoked in its issuer's status list, and the service answers `revoked`
  (`CRED-REVOKED`) from 10:05:46.229Z; the last verification a token was granted on is
  10:05:45Z, so access ends at 10:05:57Z;
- 22 requests sent between the revocation and 10:05:57Z are still served, on the last verified
  token; the last of them at 10:05:56.914Z;
- the 3 requests sent from 10:05:57.416Z on are answered `502` without data; the session's own
  renewal presented the revoked outcome and was answered `400 CRED-OUTCOME-NOT-VERIFIED`, no token;
- a token used directly at the Resource: `200` before its expiry, `401 token_expired` after it.

The guard's catalogue of the same run: the allowed request `200` by rule `m3-report-summary`; no
token `401 TOK-MISSING`; expired token `401 TOK-EXPIRED`; insufficient scope `403 POL-RULE-DENY`
by rule `m3-scope-required`.

## ZT-48: the run

The row has two kinds of identity, each with its own proof.

**Participants** (the same run, real connector, PostgreSQL and OpenBao). The
Resource's lines of the feed the participant test wrote:

```text
role reader             success  APP-RESOURCE-REPORT-RETURNED
role viewer             success  APP-RESOURCE-SUMMARY-RETURNED
role reader_and_viewer  success  APP-RESOURCE-REPORT-RETURNED
role unauthorized       denied   APP-RESOURCE-SCOPE-INSUFFICIENT   (the outsider)
```

The guard's catalogue of the same run: the allowed request `200` by rule `m3-report-summary`;
insufficient scope `403 POL-RULE-DENY` by rule `m3-scope-required`.

**Operators.** The privileged entitlement is an operation of the
[privileged-operations runner](../../privileged-access.md): it runs only with an approval signed by
someone other than the caller, naming the caller, for operations of one role, valid for at most
eight hours. Its rules passed live in the run. Its end-to-end proof was run once for this run, on 7 Dec at 10:01Z on a
throwaway kind cluster with Keycloak, and its [output](zt-48/access-runner.log) is the record the
row [decides](zt-48/decision.txt) from. The seven parts, all passed:

- an operator of the role `cluster-operator` restarts a deployment, changing only its annotation,
  and reads a pod's log; an operator of the role `user-admin` lists, disables and enables a user;
- refused, and nothing changed: no caller token, a token of another client, another caller's
  approval, an approval the caller signed, a tampered approval, an operation outside the approval,
  a namespace outside the plane, a parameter beyond the operation's, a user privileged by role or
  by group;
- a revoked approval is refused, also after a chart upgrade, a rollback and a reinstall, and every
  call is refused while the revocation list cannot be read;
- an approval of eight seconds works before its end and is refused `grant_expired` after it, with
  the same caller token;
- the runner's ServiceAccount is allowed its operations and refused the other namespaces, verbs and
  resources the test names.

## Limits

- ZT-47 runs on local services, not on a cluster: no mesh, so the caller identity the verification
  service checks is set by the test where the sidecars would set it. The verifier is the
  verification service's binary, with its own database and its outcome key in OpenBao transit, on
  a credential issuer, a holder, a status list and a pinned FIXTURE trust list generated for the
  run: the row proves the service's judgement of a revoked credential and the enforcement of the
  interval, not a production issuer or trust framework. The test hands the Participant the
  service's client as its outcome source; the Participant binary's own token mode signs outcomes
  with a fixture key. The session calls the Resource directly; the guard's decision on every request
  is shown by the guard's own test in the same run, not on the session's path. The interval of the
  run is 12 s: the bound of 15 minutes is shown by the connector's configuration refusing more, not
  by a session of that length. The value deployed on a zone is not read.
- ZT-48 covers two kinds of identity: participants at the Resource and operators at the runner. The
  viewer's roles at the UI (observer, operator) are decided by TDR-BDD-05 and are not run again
  here. The participants' half is on local services, with the limits of ZT-41. The operators' half
  is decided from the names of the parts that passed in the runner's output: the output does not
  carry each observed status, which the test itself asserts. The runner's proof does not run the
  runner's pod. The row reruns the runner's proof only by being given a fresh output.
- ZT-48 does not cover the privileges the runner does not bound, which its
  [page](../../privileged-access.md#what-it-does-not-cover) lists: the runner's own credentials and
  whoever can change the runner, its chart or its configuration; the Keycloak bootstrap
  administrator of the master realm and the administrator credential of the realm import job; the
  administrative kubeconfigs of the clusters; a stolen caller token together with a grant for that
  caller, until either ends or the grant is revoked; an operation already started when its grant
  ends.
- Scope accepted in review on 7 Dec 2026: both rows are decided on local services, not on a zone, as
  ZT-51 is. ZT-48 is accepted for the participants at the Resource and for the operations made
  through the runner, with the exclusions above.

Saved here from the run: the [cucumber report](cucumber-report.json), ZT-47's
[session record](zt-47/session-revalidation.json), and ZT-48's [runner output](zt-48/access-runner.log)
and [decision](zt-48/decision.txt). Each row's `go test -json` logs, the guard's catalogues and the
feed stay in the run's evidence directories (`bundles/bdd/evidence/bdd-zt-047/`,
`bundles/bdd/evidence/bdd-zt-048/`), which are git-ignored.
