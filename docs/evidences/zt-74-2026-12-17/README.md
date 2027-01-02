# ZT-74 Participant backend mock: its events in the operator's browser (17 Dec 2026, kind)

Requirement: *the participant backend mock simulates a participant backend using the trusted channel
and pushes status data to the visualization.*

This record follows one real Participant process, running in token mode in the mesh. It writes
registration, status and request events to its container log. Those events travel the IF-01 route:
node collector, central entry file, forwarder, then the feed bridge over HTTPS to the application
ORCE. Two logged-in browsers show them, one as the operator and one as the observer. Each event shown
matches the producer's run ID, sequence, timestamp, state, reason and correlation ID.

"Trusted channel" means here what was decided on 23 Nov for ZT-73 and ZT-74: the in-zone mesh, that
is mutual TLS between workload identities plus a DPoP-bound token through the Connector's guard.

| | |
|---|---|
| Run | 17 Dec 2026, 16:33:10–16:34:36 UTC (17:33–17:34 CET), [`timeline.txt`](timeline.txt) |
| Branch / tested SHA | `dec/zt74-ui-participant-events` @ `5f8a58781e1d4928d8146ef26723d82d58638b91`, clean tree ([`run.txt`](run.txt)) |
| Base | `merge/candidate-9dec` @ `f2b2be42` |
| Flow build | `14bad529b7b1e43a42a6b7c45ddabb5ed7c1e46cf72c6868b9c85c6ed331d4ed` (new; the candidate's was `b81be3b4…`). The ORCE returns it as `X-FACIS-Flow-Build`, and `check-startup.mjs` confirmed it together with all 9 assets ([`check-startup.json`](check-startup.json), [`anonymous-session.headers`](anonymous-session.headers)) |
| Where | kind cluster `ztd-zt74`: one node, Kubernetes v1.35.8, Istio 1.31.5 with istiod's CA, trust domain `cluster.local`, on Docker Desktop on an arm64 workstation. The cluster was created for this row and deleted afterwards. No zone and no IONOS object was touched. |
| Participant run | `participant-b-63a241304ccdb4649dbe76e1` ([`runs.json`](runs.json)) |
| Requests | served `1168f632ec01bda2c470eebe52d739fa` (200); refused `33570a830d5a11fa1cb759fb0dc961f7` (503, sent while the policy evaluator was scaled to zero) |
| Result | 18 of 18 checks PASS ([`verdict.txt`](verdict.txt)); the runner exited with status 0 |

## What changed (commits `124f92f6`, `42136e1c`, `eefa3332`, `c7aff1aa`; runner fixes up to `5f8a5878`)

On the candidate, the Security feed admits exactly two run IDs, Guard and Policy. It also shows only
the latest panel per source, so a Participant run would collapse to a single state.

- **`flows/demonstrator/security-feed-on-start.js`**
  - Adds the optional setting `FACIS_IF01_PARTICIPANT_RUN_ID`. The value must have the form
    `participant-a|b-<24 hex>`. A malformed value disables the feed, the same rule the Guard/Policy
    pair already follows.
  - For that run only, after the snapshot the stream opens at `from_seq=0`. The replayed events fill
    a history of at most 50 entries. The panels keep what the snapshot set.
  - If the bridge no longer holds the early events, it sends a gap event. The replay keeps that gap
    event as a history row and continues at the first event the bridge still holds.
  - Each history entry shows seq, ts, source, kind, state, reason and correlation ID. It also shows
    the phase (`registration`, `status` or `request`) when the producer wrote one of those labels. No
    other detail text is passed to the browser.
  - Guard and Policy runs behave as before.
- **`ui/demonstrator/src/index.js` and `index.css`:** adds a "Recent events of this run" table under
  the panels.
- **Flow exports:** regenerated with `node scripts/application/sync-flows.mjs --write`; `--check` is
  clean.
- **Docs:** `docs/application-security-feed.md`, `ui/demonstrator/INSTALL.md` and
  `scripts/application/runtime.env.example`.
- **Tests:** two new tests in `tests/demonstrator/security-feed-v2.test.cjs`, for the history and for
  the replay after a gap. `node --test tests/demonstrator/*.test.cjs` gives 407 pass, 0 fail.

- **Forwarder (`eefa3332`, `c7aff1aa`):** a new flag, `--log-events` (chart value `forwarder.logEvents`, off by
  default). When it is on, the forwarder logs the run, seq, source and correlation ID of each event in
  a request the bridge took whole. Those identifiers are nested under `event`, so a receipt never
  looks like an IF-01 event to the collector. It logs no payload. `internal/feedforward` has a test for it
  (`TestLogEventsNamesEachEventTheBridgeTook`). This run's bridge image was built from the tested tree
  (digest in [`run.txt`](run.txt)).

FACIS merge and target rollout pending.

## How it ran

1. **Base proof.** `scripts/verify-guard-catalogue/verify.sh --participant` ran with `KEEP=1`, from
   15:18 to 15:22 UTC, and passed all 24 of its checks
   ([`base-proof-verdict.txt`](base-proof-verdict.txt)). It set up the mesh chain:
   - PostgreSQL and OpenBao;
   - the Connector and the token store;
   - the guard with its policy evaluator;
   - the Protected Resource in token mode;
   - the Participant, installed from `deployment/helm/application-service` in token mode.

   That proof posts its own events to an in-mesh bridge. That bridge is not the one the browser read
   in this record.

2. **Browser proof.** `scripts/verify-participant-browser/kind.sh` ran on the kept cluster and
   produced this record. It set up the following:
   - **Collectors.** The zone's node collector (`file_log` over `/var/log/pods`) and the central
     entry's zone listener run as two pods of the pinned collector image.
     `scripts/verify-if01-central-feed/stamp.sh` rendered their configurations
     ([`collector-node.yaml`](collector-node.yaml), [`collector-entry.yaml`](collector-entry.yaml));
     its own checks are in [`stamp-checks.txt`](stamp-checks.txt). The entry's `zone-a` pipeline was
     renamed `zone-b`, because the Participant belongs to Zone B.
   - **Feed bridge.** It comes from `deployment/helm/feed-bridge` in `tls-proxy` mode
     ([`bridge-values.yaml`](bridge-values.yaml)). Its forwarder approves only the `ztd-m3`
     producers, for `zone-b`.
   - **Identity provider.** Keycloak 26.7.4 on PostgreSQL. Its realm is rendered from
     `deployment/helm/facis-ztd-keycloak`, with the client `ztd-ui` and PKCE S256.
   - **Application ORCE.**
     - Image: the one IONOS runs, `ecofacis/xfsc-orce:2.0.13` (digest in [`run.txt`](run.txt)).
     - Settings: the IONOS ones, with `/dev` as both roots ([`orce-settings.js`](orce-settings.js);
       the admin hash was generated for this run).
     - User directory: initialized by `scripts/application/install.mjs apply --initialize
       --runtime-stopped` ([`install-apply.json`](install-apply.json)). The image's own runtime
       modules were then added beside the installed files.
   - **TLS front.** One nginx serves `ui.zt74.test` and `id.zt74.test`, with a CA created for this run.
   - **Fresh producer.** The Participant was restarted, which gave a new process and a new run ID.
     The ORCE was then started with that run ID and the current Guard and Policy run IDs
     ([`orce-environment.json`](orce-environment.json)), with no scenario mode and no fixtures.
   - **Requests.** The operator pod asked the Participant for one report. It asked for a second one
     while the policy evaluator was scaled to zero.
   - **Browser.** `scripts/verify-participant-browser/capture.mjs` (Playwright 1.65.2, Chromium 159)
     logged in through Keycloak as `demo-operator` and as `demo-observer`. Each login used the
     authorization code flow with `code_challenge_method=S256`. In each session it opened **Security
     feed** and selected the Participant run ([`capture.txt`](capture.txt)).
   - **Cross-check.** `crosswalk.py` decided the 18 checks.

```sh
KEEP=1 GUARD_CATALOGUE_KIND_CLUSTER=ztd-zt74 GUARD_CATALOGUE_REGISTRY_NAME=kind-registry-ztd-zt74 \
GUARD_CATALOGUE_HOST_REGISTRY=127.0.0.1:5079 scripts/verify-guard-catalogue/verify.sh --participant --out <private dir>
ZTD_EVIDENCE_DIR=<private dir>/stamp scripts/verify-if01-central-feed/stamp.sh
KUBECONFIG=<kind kubeconfig> CLUSTER=ztd-zt74 REG=kind-registry-ztd-zt74:5000 HOST_REG=127.0.0.1:5079 \
CHAIN=<private dir>/stamp/chain.yaml ZTD_EVIDENCE_DIR=<new dir> PRIVATE=<new 0700 dir> \
PLAYWRIGHT_MODULE=<playwright package> scripts/verify-participant-browser/kind.sh   # exit status = failed checks
```

The test users' passwords and the local CA key were generated into the private directory. They were
never printed and are not in this record. The entry's `zone-b.jsonl` also stays private, because it
holds every pod's log. This record keeps the offset and SHA-256 of each Participant record line in it.

## Observed

### The browser

[`browser-events.png`](browser-events.png) shows the operator's session and
[`browser-events-observer.png`](browser-events-observer.png) the observer's. Both show "Connected",
run `participant-b-63a241304ccdb4649dbe76e1`, snapshot 6 and latest sequence 6. The `participant-b`
panel reads `unavailable` / `APP-TOKEN-RESOURCE-UNAVAILABLE`. The history table lists these events:

| Seq | Phase | State | Reason | Correlation |
|---|---|---|---|---|
| 0 | registration | registering | APP-STEP-STARTED | the run ID |
| 1 | registration | registered | APP-STEP-COMPLETED | the run ID |
| 2 | status | presenting | APP-STEP-STARTED | the run ID |
| 3 | status | acquiring_token | APP-STEP-STARTED | the run ID |
| 4 | status | ready | APP-STEP-COMPLETED | the run ID |
| 5 | request | success | APP-RESOURCE-SUMMARY-RETURNED | `1168f632…` (served) |
| 6 | request | unavailable | APP-TOKEN-RESOURCE-UNAVAILABLE | `33570a83…` (refused) |

The checks read the run ID, the status line and the signed-in identity from the page itself
([`browser-operator.json`](browser-operator.json), [`browser-observer.json`](browser-observer.json)).
They require every row, in order, to equal the producer's event in all seven cells: sequence, time,
source, phase, state, reason and correlation.

### The route, event by event

[`event-ID-crosswalk.tsv`](event-ID-crosswalk.tsv) gives the following for every event:

- the producer's timestamp;
- the end offset of its record line in the entry's `zone-b` file, and its stamps there:
  `ztd.source=collector`, zone `zone-b`, namespace `ztd-m3`;
- whether the forwarder's checkpoint has passed that line, and whether the forwarder logged a receipt
  for the event;
- whether the bridge holds it with all of the producer's fields, as the ORCE pod reads the bridge
  with its CA;
- whether each browser shows it.

[`producer-forwarder.jsonl`](producer-forwarder.jsonl) holds each producer line together with its
entry resource, its record line's offset and SHA-256, and the bridge's copy.

### Forwarder receipt

The forwarder's own durable state is in [`forwarder-checkpoint.json`](forwarder-checkpoint.json),
read from its pod's emptyDir. It names the entry file by inode 693925, which matches
[`entry-file.json`](entry-file.json), and by the digest of its first line. It stands at offset
112417741, past every record line of this run.

[`forwarder.log`](forwarder.log) holds the forwarder's `event forwarded` receipts (`--log-events`).
Each of the run's seven events has exactly one receipt there, naming the same run, seq, source and
correlation ID as the producer. No receipt names a seq the Participant did not write. The forwarder
writes such a receipt only after the bridge took the whole request. The log's counters show
`rejected: 0`. The forwarder's 1703 `namespace_mismatch` refusals come from receipts written in the
first, flat format by two earlier forwarder pods of this branch, which are still in the entry's file (897 + 806).
This attribution was measured in the private entry file and cannot be read from this record: the
refusal lines name no pod. Their top-level `run_id` and `seq` made the collector mark them as events, and the
forwarder refused them because they come from `ztd-observability`. In that file, none of the current
pod's receipts (nested format; 1001 when measured, 1002 in its log, which was read later) are marked.

### Only one writer

On this configured route, the forwarder is the bridge's only writer:

- the bridge listens for `/ingest` on its pod's loopback only;
- the chart's Envoy routes only the feed's GET paths;
- nothing in the runner posts to this bridge.

Loopback does not authenticate the process inside the pod, and the entry's OTLP listener has no
client authentication in this setup (see Limits).

### The refusal

[`refused-view.png`](refused-view.png) highlights the refused request's own row: state `unavailable`,
reason `APP-TOKEN-RESOURCE-UNAVAILABLE`.

- No success event exists under that ID at the producer, the bridge or the browser.
- [`refused.http`](refused.http) holds the 503 with an empty `safeData`.
- [`refused-view-guard.png`](refused-view-guard.png) shows the guard's run in the same browser:
  `guard-b denied`, `POL-PDP-UNAVAILABLE`, observed at 16:34:09.630Z. That is about 4 ms before the
  Participant's refusal event ([`browser-guard.json`](browser-guard.json)). The guard's event carries
  its own correlation ID, so it is matched to the refusal by caller and time window.

### The trusted channel

- [`hops-before.jsonl`](hops-before.jsonl) and [`hops-after.jsonl`](hops-after.jsonl) are the
  receivers' sidecar counters. They were taken before the Participant's restart and after the two
  requests.
- Over that interval the Participant's identity
  (`spiffe://cluster.local/ns/ztd-m3/sa/ztd-participant`) was served over `mutual_tls` at both
  receivers:
  - by the Connector: 2 × 200, the challenge and the token grant (plus the DPoP nonce round, answered 400);
  - by the guard: 1 × 200 and 1 × 503.
- The namespace is STRICT ([`mesh-policies.json`](mesh-policies.json)).
- The Participant's network policy opens only the Connector, the guard and istiod
  ([`participant-networkpolicy.json`](participant-networkpolicy.json)).
- Its configuration names those two endpoints and nothing else
  ([`participant-config.json`](participant-config.json)).

## Limits

- **Local kind only.** The path is the in-zone mesh with Istio's own CA (`cluster.local`). It is not
  the zones' SPIRE chain and not the attested inter-zone channel. OSC cutover and IONOS display
  remain pending.
- **Credentials as in the base proof.** The run's registrar provisioned the Participant's client at
  the Connector; the Participant's registration step confirms that client with an authenticated
  challenge. The role-carrying verifier outcome is a fixture signed with a key generated for the run.
- **Collector and entry.** These are the rendered pipelines in two plain pods. There is no zone
  gateway, no mTLS or client authentication between collector and entry, and no demonstrator
  namespace policies in `ztd-observability`.
- **Browser and identity provider.** The browser ran headless, with certificate checks off for the
  run-local CA. The ORCE trusts that CA through `NODE_EXTRA_CA_CERTS`. Keycloak ran `start-dev`
  behind the nginx front.
- **Emulation.** The application ORCE image is linux/amd64 and ran emulated on an arm64 node.
- **Refusal type.** The refusal shown is a dependency refusal (policy evaluator away), as in the
  earlier proofs. No unauthorised-caller case is shown here.
- **Policy run.** The Policy run configured in the ORCE ended when the evaluator was scaled down for
  the refusal. Its view was not used.
- **Branch only.** The application change exists on this branch only. FACIS merge and target rollout
  pending.
