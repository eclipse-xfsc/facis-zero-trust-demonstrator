# Scenario decisions

This page fixes, for every journey in [Orchestrated flows](flows.md), the inputs a viewer may choose,
the values they may take, what each step emits on the security-state feed ([IF-01](api-docs.md)),
how each journey ends, and which role may run it. It also fixes the configuration boundary: which
governed changes ([IF-06](api-docs.md)) the UI may offer. The UI, the flows and the acceptance
scenarios are built against this page; a change to it goes through review like a contract change.

## Conventions

- **Zones.** The participant backend is in zone A; the protected resource is in zone B. The
  connector that registers clients and issues tokens for zone B's resources is `connector-b`; the
  token store holding upstream tokens for the backend is `token-store-a`; `gateway-a` opens the
  attested channel and `gateway-b` terminates it; `guard-b` decides at the resource.
- **Runs.** Every start of a journey is one `run_id`. Every request inside a run carries one
  `correlation_id`. The UI groups and orders by them as IF-01 prescribes.
- **Unknown, not stale.** On a sequence gap or a stale feed a panel shows `UNKNOWN`
  (`VIS-STALE`, `VIS-DISCONNECTED`), never its last value.
- **Reset.** Every journey starts from the seeded state; the [reset hook](#reset) restores it, including any
  revoked credential or altered measurement from the previous run.
- **Fixture-only.** Until the services in "Live from" exist, a run is driven from the fixture
  package in `features/fixtures/xfsc/` and the contract fixtures in `docs/contracts/fixtures/`, and
  its result is reported as fixture-only, never as live evidence.

## Participant profiles

The machine identities a journey runs with. They are not viewer accounts; viewers are in the
[Identity model](identity-model.md).

| Profile | Credential | Presented | Token scope | Used by |
|---|---|---|---|---|
| `participant-reader` | role `participant`, entitlement `read` | yes | `read` | Successful call, revoked credential |
| `participant-no-entitlement` | role `participant`, no entitlement | yes | `read` | Wrong scope |
| `participant-unpresented` | none yet | no | none | Credential issuance (start), presentation-required variant |

## Journeys

Priority sets the order of delivery and of the demonstration: P1 first.

| Journey | Priority | Role to start | Inputs (allowed values, default first) | Live from |
|---|---|---|---|---|
| Successful call | P1 | operator | profile: `participant-reader` | connector and guard; attested channel |
| Revoked credential | P1 | operator | profile: `participant-reader`; credential to revoke: the profile's own | as above, plus the verification service |
| Wrong scope | P1 | operator | profile: `participant-no-entitlement`; variant: `rule-deny` (default) or `presentation-required` (profile `participant-unpresented`) | connector and guard |
| Tampered measurement | P2 | operator | gateway: `gateway-b` (`gateway-a` once mutual attestation is specified, [Tamper](#tamper)); measurement: a digest that differs from the published one (the UI offers one generated value) | attested channel |
| Configuration change | P2 | operator | see [Configuration boundary](#configuration-boundary) | governed pipeline |
| Credential issuance | P3, provisional | operator | profile: `participant-unpresented` | OCM W-Stack; the scenario is still to be aligned with the client |
| Deployment lifecycle | — | operator | IF-08 command | available |

An observer may open any journey and watch a run started by an operator; every start, reset or input
control is disabled for the observer and returns `denied` if called.

### Successful call

| # | Step | Source | Kind | State | Reason |
|---|---|---|---|---|---|
| 1 | Backend registers | `connector-b` | `token_event` | `registered` | |
| 2 | Credential presented and verified | `verification` | `credential_event` | `verified` | |
| 3 | Token issued and key-bound | `connector-b` | `token_event` | `issued` | |
| 4 | Attested channel up | `gateway-a` | `channel_state` | `connecting` → `handshake` → `attested` | |
| 5 | Guard decides | `guard-b` | `decision` | `allowed` | |
| 6 | Resource responds | `guard-b` | `step` | `responded` | |

Ends in: the resource payload, every step green.

Step 1 is live: the connector emits `registered` with the new `client_id` in `detail` on an
accepted registration, and `refused` with `TOK-REGISTRATION-REJECTED` and the policy rule in
`rule_id` on one its policy refuses ([Connector service](connector.md#security-state-events)).

### Revoked credential

The operator revokes the profile's credential through the [revocation hook](#revocation) (its
status-list bit is set), then starts the run.

| # | Step | Source | Kind | State | Reason |
|---|---|---|---|---|---|
| 1 | Presentation checked against the status list | `verification` | `credential_event` | `revoked` | `CRED-REVOKED` |
| 2 | Grant refused | `connector-b` | `token_event` | `refused` | `CRED-OUTCOME-NOT-VERIFIED` |
| 3 | Token store fails closed | `token-store-a` | `token_event` | `refused` | `TOK-NO-UPSTREAM` |

Ends in: a refusal showing `CRED-REVOKED` as the cause. No protected-resource request is sent, so no
decision is asked of the guard; the acquisition's own requests to `connector-b` may still cross the
attested channel.

With the explicit acquisition of the [revocation hook](#revocation), step 3 is the acquisition's
refusal, `CRED-OUTCOME-NOT-VERIFIED`; `TOK-NO-UPSTREAM` is the substitution endpoint's answer when a
protected request finds no upstream token and its on-demand acquisition is refused.

Step 2 is where the outcome is first checked by its consumer. A caller that sends the outcome to
the grant unread is refused there, as shown. The token store reads the outcome before it asks for
a grant, so on a route it acquires for itself the same refusal comes from `token-store-a` and
`connector-b` is not asked for the grant, only for the challenge
([Token store](token-store.md#presentation-hook)). The store keeps `CRED-REVOKED` as the cause of
that refusal in its audit trail and its records, and a renewal ends at the attempt that meets it.

### Wrong scope

| # | Step | Source | Kind | State | Reason |
|---|---|---|---|---|---|
| 1 | Credential verified | `verification` | `credential_event` | `verified` | |
| 2 | Token issued | `connector-b` | `token_event` | `issued` | |
| 3 | Attested channel up | `gateway-a` | `channel_state` | `attested` | |
| 4 | Guard denies | `guard-b` | `decision` | `denied` | `POL-RULE-DENY`, `rule_id` `data.facis.guard.deny_no_entitlement` |

Ends in: a denial naming the rule and the reason code. In the `presentation-required` variant, step 4
is `denied` with `POL-PRESENTATION-REQUIRED` and the denial carries the OID4VP link to present a
credential; steps 1–3 do not occur.

### Tampered measurement

The operator replaces the expected measurement of the chosen gateway through the [tamper hook](#tamper). This
is a scenario input, reset after the run; the governed change of a measurement is the configuration
change journey.

| # | Step | Source | Kind | State | Reason |
|---|---|---|---|---|---|
| 1 | Handshake starts | `gateway-a` | `channel_state` | `connecting` → `handshake` | |
| 2 | Report compared and refused | `gateway-a` | `channel_state` | `refused` | `CHAN-MEASUREMENT-MISMATCH` |

Ends in: the handshake aborted. The proof that no application traffic passed is set out with the
[tamper hook](#tamper): the refusal itself, and no `guard-b` decision for a request from zone A while
`guard-b`'s feed is shown live.

### Configuration change

The operator chooses a change from the [Configuration boundary](#configuration-boundary). It moves
through the IF-06 phases; the UI shows each record as it changes.

| # | Step | Record | Phase | Reason |
|---|---|---|---|---|
| 1 | Previewed | IF-06 change | `preview` | |
| 2 | Validated (JSON Schema, and SHACL for domain data) | IF-06 change | `validated` or `rejected` | `CFG-SCHEMA-INVALID`, `CFG-SHAPE-INVALID` |
| 3 | Applied as a pull request | IF-06 change | `applied`, with `pr_url` | |
| 4 | Next run of the affected journey | IF-01 events | as that journey | |

Ends in: the affected journey's outcome changed, traceable to the pull request. `requested_by` is the
operator's `preferred_username`. A change requested without the operator role is `rejected` with
`CFG-NOT-AUTHORISED`.

### Credential issuance (provisional)

| # | Step | Source | Kind | State | Reason |
|---|---|---|---|---|---|
| 1 | First call refused | `guard-b` | `decision` | `denied` | `POL-PRESENTATION-REQUIRED` |
| 2 | Credential issued to the wallet | open: IF-01 has no issuer source yet | | | |
| 3 | Next call | as Successful call | | | |

Ends in: the previously refused call permitted. The issuer's events need an IF-01 source, which is a
contract change; the journey's details follow its alignment with the client.

## Scenario hooks

A hook changes the demonstrator's state for the run that follows, and the reset undoes it. Hooks are
operator actions ([Identity model](identity-model.md)): the UI calls ORCE, ORCE checks the viewer's
`ztd-operator` role and only then acts. An observer's call is answered `403` and the UI shows
`denied`; ORCE forwards nothing.

| Hook | ORCE endpoint | Used by | Status |
|---|---|---|---|
| Reset | `POST /scenario/reset` | every journey | planned, live on zone A on 7 December 2026. The two service resets it calls exist today |
| Revocation | `POST /scenario/revoke` | Revoked credential | planned, live on zone A on 7 December 2026 |
| Tamper | `POST /scenario/tamper` | Tampered measurement | built into the ORCE image, with a restore for the reset's step 2 (`POST /scenario/tamper/restore`) and a status read (`GET /scenario/tamper`); run on the two-zone test cluster on 9 December 2026 ([record](evidences/orce-tamper-hook-kind-2026-12-09/README.md)). Not installed on the zones: for 11 December 2026 the plan is that an operator runs its worker by hand from a workstation while ORCE drives the journey (`scripts/scenario-tamper/by-hand.sh`, rehearsed on the two-zone test cluster on 9 December 2026 with the trust-list writer's client read from a secret store under the writer's Lease: [record](evidences/orce-tamper-by-hand-kind-2026-12-09/README.md); made again on 10 December 2026 from a commit of the integration candidate, with one journey by hand: [record](evidences/orce-tamper-by-hand-kind-2026-12-10/README.md)). That run needs the attested gateways on the zones and, after the A → B cutover, a caller for the probe's request that the verifying zone's zone gateway admits: a zone's attested egress admits the zone gateway alone, so the probe's own workload of the two-zone test cluster (`scripts/scenario-tamper/probe-caller.yaml`) is not applied on a zone, and the probe through the zone gateway was not run ([scripts/scenario-tamper](../scripts/scenario-tamper/README.md), "Not done here"). On 9 December 2026 neither zone had the gateways. Without them the journey of 11 December 2026 runs on the two-zone test cluster, set up by `scripts/verify-atls-gateway/train-tamper-by-hand.sh --prepare` |

Zone A from S6 is the exception to the Tamper row's "is not applied on a zone", by the decision of
10 December 2026: there `probe-caller.yaml` is applied as a caller of zone A's zone gateway, never of
the attested egress ([The tamper probe's caller, from S6](environments/zone-window.md#the-tamper-probes-caller-from-s6)).

The services' own controls (`POST /reset` on the Participant and the Protected Resource) are
unauthenticated ([Application services](application-services.md#post-reset)). Before a hook is
declared live, those paths are reachable from ORCE only: a network policy and route restriction
admit ORCE alone, and a negative check from another workload and from the ingress records the
refusal.

Rules for every hook:

- **One scenario at a time.** ORCE holds one scenario lock from the hook through the run to the
  restore, recorded with its holder and the baseline the hook replaced. The holder's own hook writes,
  run start and restore proceed; any other hook, journey start, reset or trust-list publication is
  refused (`409`). If the holder is lost, an operator runs a recovery reset: it takes the lock over,
  restores the recorded baseline, and no journey starts until it succeeds.
- **Seeded material only.** A hook acts on the [participant profiles](#participant-profiles), their
  credentials' status-list entries and the TRAIN entries the demonstrator's pipeline publishes, which
  carry its `managed-by` marker. It never changes an entry the client manages.
- **Verified where the verifier reads it.** A hook succeeds only when the state it set is read back
  from where the verifier reads it, once the verifier's cache of that state has expired, and a
  positive check shows the verifier acting on it. A write whose read-back or check fails fails the
  hook and no run starts: the run would test something else.
- **A failed restore blocks.** If a restore fails, no journey starts until a reset succeeds.
- **Recorded.** Every call is kept in the run's evidence with the operator's `preferred_username`,
  the input, the baseline it replaced, the time, the outcome and the read-back value.
- **Fixture-only until live.** Before a hook is live its journey runs from the fixtures and is
  reported as fixture-only ([Conventions](#conventions)).

### Reset

Input: none. A live reset needs both services in token mode
([Application services](application-services.md#participant-lifecycle-and-get-state)). ORCE takes the scenario lock and runs the steps in this order, stopping at the first that
fails. State is restored first; acquisition restarts only once the verifiers hold the restored state.

| # | Step | Expected result |
|---|---|---|
| 1 | Status-list entries restored (with the revocation hook) | every seeded credential's entry is `0` (valid), read back from the published list |
| 2 | Measurements restored (with the tamper hook) | each gateway's set of `TEEM-sha256` values equals the baseline recorded by the hook, read back from the public trust list |
| 3 | Verifier caches expired | the status-list TTL (60 s, `internal/statuslist`) and, after step 2, the trust-list TTL (300 s, [staleness matrix](architecture.md#staleness-matrix)) have passed since the read-backs |
| 4 | `POST /reset` on the Protected Resource (zone B) | `200`, `status: reset`, `seedVersion: v1` |
| 5 | `POST /reset` on the Participant (zone A) | `200`, state `idle` with the single `idle` / `reset` entry; `503` `reset_wait_timeout` fails the reset |
| 6 | Participant bootstrap observed | in token mode `/state` reaches `ready`; a `failed_*` state fails the reset. In sample mode the state stays `idle` / `reset` and the journey is fixture-only |

Ends in: `200` with each step's result, or a failure naming the step. The reset does not touch
replay, consumption or key state ([Application services](application-services.md#post-reset)).

### Revocation

| Input | Allowed values |
|---|---|
| profile | `participant-reader` |
| credential | the profile's own credential |

1. ORCE sets the credential's entry in the status list it names to `1` (invalid), publishes the
   newly signed list and reads the entry back from the URL the credential names.
2. It waits out the status-list TTL (60 s) of every verifier replica.
3. It retires the profile route's live upstream token in the token store, without touching replay or
   consumption records, so the next acquisition presents the credential again.
4. Positive check: one verification of the profile's credential returns `revoked`.

The run then starts with an explicit acquisition for the route (`token-store acquire --route`), before
any protected request. Ends in: the [Revoked credential](#revoked-credential) journey. The
verification records the outcome as `revoked` with `CRED-REVOKED`, and `token-store-a` refuses the
acquisition with `CRED-OUTCOME-NOT-VERIFIED`. No protected request is sent, so the guard is not asked.
The acquisition itself still reaches `connector-b` for its challenge. `TOK-NO-UPSTREAM` is the token
store's answer to a later substitution whose on-demand acquisition is refused, as it is here; with
the explicit acquisition the run ends before that. Any
other profile or credential is refused (`400`). Restore: reset steps 1 and 3.

Depends on (on zone A: [the window's provisioning and switch](environments/zone-window.md)):

- a status-list service that signs the list with the demonstrator issuer's key: the release
  `ztd-status-list`, installed by `scripts/install-zone/provision-revocation.sh` and the zone
  installer;
- the route acquiring through the token store's presentation hook (`verification_outcomes`,
  [Token store](token-store.md#presentation-hook)). The Participant signs fixture outcomes itself and
  presents nothing, so a live revocation needs that route: on zone A, the route `participant-reader`
  of `scripts/install-token-path/install.sh revocation-route`, which presents the seed Job's
  credential through the verification service (rehearsed on kind by
  `scripts/verify-revocation-route/verify.sh`);
- a token-store operation that retires a route's live upstream token (step 3): the store's
  `POST /internal/retire`, from release v0.1.0-rc.5's token store on, which `revocation-route`
  installs on zone A.

Fixture runs use `features/fixtures/oid4vp/status-lists/clear.jwt` and `revoked.jwt`. Revocation
changes the list's content, not its availability, so the zone gateway's probe of the list stays up.

### Tamper

| Input | Allowed values |
|---|---|
| gateway | `gateway-b` |
| measurement | 64 lowercase hexadecimal characters outside the gateway's published set; the UI offers one generated value |

`gateway-a` follows once mutual attestation is specified for the channel: its altered measurement is
compared by `gateway-b`, which then emits the refusal.

1. ORCE records the gateway's published set of `TEEM-sha256` values as the baseline. The baseline
   must be exactly one value, equal to the measurement the running gateway reports; otherwise the
   hook is refused (`409`) before anything changes. More than one value means a rollout is in
   progress, and none means not published, which already fails closed
   ([ADR-0011 § 4.2](adr/0011-mock-tee-evidence-format-and-provisioning.md#42-carrier-and-wire-grammar-in-the-trust-list)).
2. It replaces the whole set with the given measurement through the measurement publisher, under the
   trust-list writer's Lease, and reads the entry back from the public trust list. The hook takes
   that Lease before the write and holds it until the restore, so the writer publishes nothing to the
   list in between.
3. It waits out the trust-list TTL (300 s), and the run opens a new channel: an established channel is
   not re-measured.

Ends in: the [Tampered measurement](#tampered-measurement) journey. The evidence that no application
traffic passed is positive and complete: `gateway-a` emits `channel_state` `refused`
`CHAN-MEASUREMENT-MISMATCH` for the run, and `guard-b` emits no decision for a request from zone A in
the run's window. The guard assigns its own request identifier, so the absence is checked by window
and source, not by the run's `correlation_id`. Absence counts only if `guard-b`'s feed was complete
to the end of the window: once the tested request has settled, a control request from a zone-B caller
closes the window, its `guard-b` decision arrives, and that producer's sequence is contiguous through
it. A gap is seen only once a later event arrives, so without this closing checkpoint a silent
producer would pass. A restart of the producer in the window, or a missing checkpoint, makes the
proof inconclusive. A malformed value, or one in the published set, is refused (`400`).

This is a scenario input: it never goes through IF-06, and reset step 2 restores the baseline. Any
operator may call the restore. When it is not the lock's holder, the run's record names both and
marks the restore as a takeover (`takenOver`): that is the part of the recovery reset that restores
the measurement, not the whole reset. A
permanent measurement change is the `measurement` kind of the
[Configuration change](#configuration-change) journey. Depends on the measurement publisher and on
the trust-list writer's Lease, which keep one writer on the list at a time. Where the hook's worker
is run with the trust-list writer's own client at the token issuer (by hand, on a zone), that client
is read from the zone's secret store only while the hook holds the Lease, for each call of the
publisher, and is kept nowhere else; the Lease is then taken before step 1, and a refusal at step 1
releases it. The `managed-by` marker
is still planned: measurement entries do not carry it, and the hook recognises its entry by the
publisher's identifier and the gateway's lookup key. The hook runs on the
two-zone test cluster first; in the zones only in a test window agreed with the client, since the
zone's attested traffic to that gateway is refused until the reset.

### Open

The live `presentation-required` variant of [Wrong scope](#wrong-scope) needs a token with a
presentation scope: without a token the guard refuses with `TOK-MISSING` before any policy runs, and
the policy returns `POL-PRESENTATION-REQUIRED` only for a valid token carrying a configured
presentation scope. Until a profile with such a token is specified, the tokenless variant with
`participant-unpresented` is fixture-only.

## Configuration boundary

What the UI may offer as an IF-06 change in this phase. Every change needs the operator role, is
validated before it is applied, and is applied only as a pull request; the UI never applies anything
to a cluster directly.

| Kind | Offered | Target | Payload | Validation |
|---|---|---|---|---|
| `trust-zone` | yes | `zone-a` or `zone-b` | `{"zone": "<target>"}` | target is a known zone |
| `policy-ref` | yes | `guard-a` or `guard-b` | `{"bundle": "<name>", "revision": "<revision>"}` | bundle and revision exist in the registry |
| `measurement` | yes | `zone-a-gateway` or `zone-b-gateway` | `{"digest": "sha256:<64 hex>"}` | digest present and well-formed |
| `mock-replacement` | yes | `participant-backend` or `protected-resource` | `{"adapter": "mock"}` or `{"adapter": "real"}` | `real` only for `participant-backend`, and only when the deployment lists its service ([approved real targets](governed-config.md#approved-real-targets)) |
| `protected-resource` | yes | `sample-report` | `{"endpoint": "resource-a" \| "resource-b"}` | one of the Resource services the deployment runs |
| `participant-backend` | yes | `journey` | `{"backend": "participant-a" \| "participant-b"}` | one of the participant backends the deployment runs |
| `attestation-procedure` | yes | `zone-a-zone-b` | `{"mode": "mutual" \| "server-side" \| "client-side"}` | an [attestation mode](attested-channel.md#attestation-modes); both ends are set together |
| `dns-record` | yes | `zone-a-trust-list` | `{"uri": "https://<host>/<path>"}` | HTTPS, no credentials, port, query or fragment, at most 200 characters |
| `issuer` | not yet — offered once the trust-list writer is live (planned for 15 December 2026) | a trust framework, e.g. `trust.facis.cloud` | `{"operation": "add" \| "update" \| "suspend" \| "remove", "issuer": {...}}`; suspend and remove carry the issuer's `id` only, e.g. `{"id": "issuer-a"}` | the payload against IF-06's per-operation shape (`$defs/issuerChange`), then the edited file against [train-trust-list.v1](contracts/train-trust-list.v1.schema.json) and its uniqueness rules ([TRAIN trust lists](train-trust-lists.md#from-the-ui-if-06-issuer-changes)) |

The payload shapes above are fixed here for the UI and the pipeline; they become part of the IF-06
contract when per-kind payload schemas are added to it. The `issuer` kind already has its payload
schema in the contract (`$defs/issuerChange`).
