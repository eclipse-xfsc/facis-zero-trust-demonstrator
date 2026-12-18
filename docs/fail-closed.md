# Fail-closed behaviour

Four components stand on the token path: the guard, the token store, the verification service and
the connector. Each refuses a request whenever a dependency it needs for that request does not
answer, and nothing behind it is reached or issued: no request at the protected resource, no token
from the connector. This page says, for each, what it answers with a dependency away, what it
reports, which records prove it, and where the behaviour is not fail closed
([Not fail closed](#not-fail-closed)). TRAIN's case is the zone entry's allow list
(`connector admit-peers`), in [its own section](#train-at-the-zone-entry).

The requirements are ZT-52, fail-secure behaviour (access denied when the policy engine is
unreachable, the failure detected and alerted within 30 seconds, degradation documented, each named
control-plane component unavailable in turn: policy engine, TRAIN, SPIRE and OCM), and ZT-51 for the
revocation infrastructure (verification fails closed and the protected resource is not reached).
SPIRE's case is [its own section](#spire): the mesh's certificates. [Limits](#limits) lists what the records below do not show.

## The guard

The guard refuses a request whenever a dependency it needs for that request does not answer, and it
reports each dependency's state so that an outage can be detected and alerted within 30 seconds, when
the observability stack scrapes the guard and evaluates its rules as described under Alerts. Its
dependencies are the policy engine (the policy evaluator, or the TSA behind it), the connector's key
set and the token store.

### What the guard answers

Every request is decided on its own: nothing the guard reports ever lets a request through. The
table is the hook's answer to a request that reaches it; separately, a guard that reports a
dependency down is not ready, and the mesh's routing then takes it out of its Service, so ordinary
traffic may not reach it at all.

| Dependency unreachable | A request is | Reported | Alert |
|---|---|---|---|
| Policy engine | refused, 503 `POL-PDP-UNAVAILABLE` | `policy_engine` down | `ZtdGuardDependencyDown{dependency="policy_engine"}` |
| Token store | refused, 503 `TOK-STORE-UNAVAILABLE` (the replay check is the first call) | `token_store` down | `ZtdGuardDependencyDown{dependency="token_store"}` |
| Token store, for substitution only | refused, 503 `TOK-STORE-UNAVAILABLE` | up, while its readiness answers | none |
| Connector key set, guard already holds the keys | **allowed** by the hook: the verifier keeps the keys it fetched for up to 5 minutes (`MaxStale`) | `key_set` down | `ZtdGuardDependencyDown{dependency="key_set"}` |
| Connector key set, guard never had them | refused, 503 `TOK-KEYSET-UNAVAILABLE` | `key_set` down | as above |
| The guard itself (its metrics) | not answered: Envoy refuses without its hook (`failure_mode_allow: false`) | none | `ZtdGuardScrapeFailing` |

"Key set unreachable" is the guard's path to the connector's key set; the token store reaches the
connector on its own path, and its readiness also checks the connector's issuer keys, so a stopped
connector can bring the token store down too.

When the key set returns, a guard that never had the keys keeps refusing until its verifier fetches
it again. The verifier fetches only when a request needs the keys, and at most once every 30 seconds
after its last attempt (`MinRefresh`), so recovery takes a request and up to 30 seconds plus the
fetch, although the guard reports ready as soon as its own check succeeds. The degraded case that
stays open on purpose is the warm guard's: a key rotation is not interrupted by a short connector
outage, at the price of verifying with keys the connector may no longer publish for up to five
minutes.

### What the guard reports

`cmd/guard` checks each dependency every 5 seconds, with a 2-second timeout, on the path the guard
itself uses and without a side effect: the policy engine must answer a request from no participant
with a valid denial, the key set must hold a key the verifier would use, the token store's
`/readyz` must answer 200 (that readiness itself checks PostgreSQL, OpenBao and the store's signing
keys, so it also falls when they do). A dependency counts as up only while its last check succeeded
at most 8 seconds ago; never checked means down.

- `GET /readyz` on the ops port answers 200 when all three are up and 503 with the list of those that
  are not. The chart uses it as the guard container's readiness, so a guard that cannot decide is
  taken out of its Service; `/healthz` stays the liveness check.
- `GET /metrics` serves `ztd_guard_dependency_up{dependency}` (all three always present) and
  `ztd_guard_refusals_total{reason_code}`, every refusal counted once by a code from the known set
  (others as `other`).

### Alerts

`deployment/helm/guard/alerts/guard-rules.yaml` is a plain Prometheus rule file for the scrape job
`ztd-guard`: a dependency down, a guard that cannot be scraped, a guard that does not report all three
dependencies, and no guard discovered. Each fires after 10 seconds. With a scrape every 5 seconds
(1-second timeout) and the group evaluated every 5 seconds, a dependency that stays down fires within
about 28 seconds of the outage (5 s to the next check, 2 s for it, 5 s to the next scrape, 1 s for
it, 5 s to the next evaluation, 10 s pending), and a guard whose checks stop within about 29 seconds.
These intervals are requirements on the observability stack that loads the file; it also owns
delivering a firing alert. The chart opens the guard's `/metrics` to one named scraper only
(`metrics.scraper`, see the chart's README).

`TestGuardFailsClosedPerDependency` (`services/token-store/internal/server`) proves this with the real
connector, policy evaluator, token store, PostgreSQL and OpenBao behind the real `cmd/guard`, each
made unreachable in turn at its network edge (new connections are closed without an answer; the
processes keep running), requests sent to the hook as Envoy sends them, and Prometheus from the
pinned image loading the rule file: the refusal and its code, readiness, the alert firing within 30
seconds of the outage (between 19.7 and 20.1 seconds for a dependency, 14.6 and 19.5 for the
scrape, in the [run of 11 December 2026](evidences/guard-fail-closed-go-2026-12-11/README.md) in both
token forms), recovery, the warm and the cold guard during a
key-set outage, the scrape alert when the guard stops, and the missing-series alert for a target that
reports two dependencies of three and then none, as one alert throughout. It does not run a mesh: the
scraper's authorization, the mesh's routing around a guard that is not ready, and the protected
resource behind the guard are not part of it. `ZtdGuardTargetAbsent` fires only when no guard at all
is discovered, and is not exercised.

The demonstrator's Prometheus (`deployment/helm/values/prometheus.yaml`) loads the dependency rule as
`ZtdGuardDependencyDown`, reading `ztd_guard_dependency_up` as the zone gateway scrapes it from the
guard's metrics Service every 5 s (1 s timeout) when the zone installs the guard; the guard admits the
gateway's identity (`metrics.scraper`, set in zone A's file). Its budget through the collectors: the
guard's check 5 + 2, scrape 5 + 1, batch 1, export 2, evaluation 5 and `for: 5s`, 26 s. On kind it fired
within 30 s of the policy evaluator's scale to zero, with the request refused, and resolved once the
evaluator was back ([record of 17 December 2026](evidences/zt-52-2026-12-17/README.md)). The other
three rules of the file (scrape failing, series missing, no target) are not loaded there.

### On kind

`scripts/verify-guard-catalogue/verify.sh` takes each dependency away from the deployed chain in the
mesh: the policy evaluator, the token store, and the connector from a guard pod that has never fetched
the key set (`pdp-down`, `store-down`, `keyset-cold`). Each request is refused with its code and
nothing reaches the protected resource (its log holds no record of the request); the guard's
`/readyz` names the dependency; once the dependency is back the same guard pod is ready and serves
again, with no restart ([record of 11 December 2026](evidences/guard-catalogue-kind-2026-12-11/README.md)).
With `--tsa` the guard's policy engine is the TSA policy service behind the evaluator; with the TSA
scaled to zero the request is refused `POL-PDP-UNAVAILABLE` with the evaluator's denial under the same
id, the resource is not reached, the guard's `/readyz` names `policy_engine`, and the guard recovers
the same way ([record](evidences/guard-catalogue-tsa-kind-2026-12-11/README.md)). Neither run has Prometheus.

## The token store

The store stands between the guard and the peer zone's connector: it checks a proof for replay and
substitutes the upstream token (both for the guard), and acquires tokens at the connector on a
verified outcome, from the verification service (or, in a proof, a fixture signer). Its `/readyz`
checks PostgreSQL, OpenBao and its signing keys.

| Dependency unreachable | A request is | Reported |
|---|---|---|
| PostgreSQL | substitution and the replay check refused, 503 `TOK-STORE-UNAVAILABLE` (a guard in front of it then refuses `TOK-STORE-UNAVAILABLE`, from the code: `services/guard/clients.go`; no record has a guard in front of a store without PostgreSQL) | `/readyz` 503, `postgres` and `signing_key` unreachable; the pod leaves Ready, `/healthz` stays 200 |
| OpenBao | substitution refused, 503 `TOK-STORE-UNAVAILABLE`, no credential in the answer | `/readyz` 503, `openbao` and `signing_key` unreachable |
| The issuer (the peer connector), refusing | substitution served while the route's token is valid; once none is, 409 `TOK-NO-UPSTREAM`; renewals audited `upstream.failed` / `renewal.failed` `ACQ-CHALLENGE-FAILED` | as recorded, not judged (a passing issuer check is cached for five minutes) |
| The issuer, silent | 503 `TOK-STORE-UNAVAILABLE` at the caller's deadline (10 s), not before | as above |
| The verification service, its PostgreSQL or its OpenBao | the acquisition fails, 503 to its caller, audited `upstream.failed` `ACQ-OUTCOME-UNAVAILABLE`; the connector issues no token and consumes no outcome | nothing of the store's own |

Recovery is the dependency coming back, with no restart and no statement against the database. The
records: the failure catalogue on kind
([record of 11 December 2026](evidences/token-store-failures-kind-2026-12-11/README.md),
`scripts/verify-token-store-failures/README.md` for each row), and the verification service's three
outages behind the store in the scenario-hook proof
([record](evidences/scenario-hooks-kind-2026-12-11/README.md)). The degraded case left open on purpose
is the replay record's, under [Not fail closed](#not-fail-closed).

## The verification service

The verification service signs the outcome of a presentation for the token store. Its `/readyz` is 200
while PostgreSQL answers and at least one issuer is trusted ([Verification service](verification-service.md)).

| Dependency unreachable | A request is | Reported |
|---|---|---|
| PostgreSQL | opening a request refused, 503, body `not ready` | not ready |
| OpenBao (transit, which signs the outcome) | a request is still opened (no signature needed); a presentation answered 500, body `signer`, no outcome; the request recorded consumed with detail `signer-failed` | **still Ready**: readiness does not ask OpenBao |
| The status list (revocation, ZT-51), unreachable or serving a list that does not verify, once the cached list has expired | the outcome is signed `failed` / `CRED-STATUS-UNAVAILABLE`; the token store refuses the acquisition `CRED-OUTCOME-NOT-VERIFIED` with that cause, and the resource is not reached | the status list's alert, `revocation-endpoint-alerts`, which `scripts/verify-observability/verify.sh` times when run on a cluster; no timed result in these records |

Its own answers are in the [record of 11 December 2026](evidences/verification-service-kind-2026-12-11/README.md),
on kind without a mesh; the status list's case and what the service's outages do to the token store
and the connector in the [scenario-hook record](evidences/scenario-hooks-kind-2026-12-11/README.md),
in the mesh. Without its pods, or out of Ready, the service has no endpoint in the mesh, and the store
sees it as unreachable. Its 503 and 500 carry no reason code. The refusal is of an acquisition: a
route that already holds a usable token keeps substituting it, without the verification service,
until the token expires (the connector's default lifetime is 5 minutes) or is retired
([Token store](token-store.md)); the scenario-hook record retired the live token before each outage.

`VerificationServiceDown` fires when the Deployment `verification-service` has no available replica;
on kind, with the real service and its chart, it fired 20 s after the scale to zero and resolved once
it was back ([record of 17 December 2026](evidences/zt-52-2026-12-17/README.md)).

## The connector

The connector issues the tokens (`client_credentials`, the verified-presentation grant) and registers
clients. Its `/readyz` checks PostgreSQL, OpenBao, its signing key and the registrar, among others.

| Dependency unreachable | A request is | Reported |
|---|---|---|
| PostgreSQL | a token request answered 401 `invalid_client`, no token (the client cannot be read); `connector register` refused at its registrar token; no token row and no client row written | `/readyz` 503, `postgres` unreachable; `/healthz` 200 |
| OpenBao (transit, which signs the tokens) | a token request answered 500 `server_error`, no token; `connector register` refused at its registrar token; nothing written | `/readyz` 503, `openbao` and `signing_key` unreachable; `/healthz` 200 |

Once the dependency is back the same pod is ready and issues a token, with no restart
([record of 11 December 2026](evidences/connector-kind-2026-12-11/README.md); the requests go to the
connector's pod itself, so the answers are its own, not the mesh's routing around a pod that is not
ready). The connector's log records each refused token request with its status and no reason code.
The connector away is the guard's `keyset-cold` case and the token store's issuer rows, above.

## TRAIN at the zone entry

The zone entry admits a counter-connector only when its certificate names an active service of the
trust list it retrieved from the TSPA and verified (`connector admit-peers`,
[Connector: TRAIN allow list](connector.md#train-allow-list-of-the-zone-entry-zt-18)). When no
verified list is held, every request is refused 503 `CHAN-TRUST-UNREACHABLE`; so is every request while
`admit-peers` itself does not answer (503 from the proxy). The list is read in the background, never on
a request's path, and a held list is used for at most its refresh interval and never past its VC's
expiry.

- With the TSPA stopped, the entry refused the peer 503 `CHAN-TRUST-UNREACHABLE` with its `denied`
  decision event, and no request reached the upstream; local Docker processes, no cluster
  ([BDD trust lists, 23 November 2026](evidences/bdd-trust-lists-2026-11-23/README.md)).
- On kind, with the attested channel that carries zone A's reads down, zone A's held list lapsed, the
  reader recorded the failure and its cause, and zone A's entry answered B → A 503
  `CHAN-TRUST-UNREACHABLE`; restored, the read and both directions recovered (`read-fails-channel-down`,
  [record of 8 December 2026](evidences/connector-channel-trust-list-read-kind-2026-12-08/README.md)).
  That run does not check the upstream for the refused request.

The attested gateways' own TRAIN check refuses the same way, inside the handshake: with zone B's
resolver at zero, `CHAN-TRUST-UNREACHABLE` at both roles, no channel established and no request at the
echo ([record of 3 December 2026](evidences/train-handshake-kind-2026-12-03/README.md)). A gateway keeps
a peer's TRAIN verdict for its cache window (`ttlSeconds`, 300 s by default; the record waited out 20 s),
so a handshake inside that window after the resolver goes away is still admitted from the cache; the
refusal of a new channel comes at most one window after the outage, and a channel admitted just
before it keeps carrying requests for its own lifetime, up to 15 minutes ([Attested gateway](atls-gateway.md)).

`TrainResolverDown` (`deployment/helm/values/prometheus.yaml`) fires when the zone's TRAIN resolver,
the Deployment `ztd-tcr` the gateways' check asks, has no available replica; `VerificationServiceDown`
the same for the Deployment `verification-service`. Both read the zone gateway's `k8s_cluster`
receiver (every 5 s), so the budget is that of a scrape target, counted from the moment Kubernetes
reports no available replica: 5 + 1 + 2 + 5 + 10 = 23 s. A replica that stays Ready while it cannot
serve, or a caller that cannot reach a Ready one, is not this signal; a resolver whose readiness probe
fails is reported only after the probe's three failures (10 s apart for `ztd-tcr`, 5 s for the
verification service), so the 30 s hold from the loss of the last replica, not from every fault. On kind, with the real resolver
(zone A's image) and the real verification service, both fired 20 s after the Deployment's scale to
zero and resolved once it was back
([record of 17 December 2026](evidences/zt-52-2026-12-17/README.md)).

## SPIRE

The mesh's mutual TLS uses the SPIRE SVIDs: each proxy takes its certificate over SDS from the SPIRE
agent's socket. With SPIRE away no SVID is issued or renewed. A proxy checks certificates only when a
connection is set up, so on its own a connection set up before an SVID expired kept serving after it
([SPIRE outage record of 17 December 2026](evidences/spire-outage-kind-2026-12-17/README.md)). On the
protected path the guard therefore checks the credentials on every request (`config.svid_freshness`,
[guard chart](../deployment/helm/guard/README.md)): the caller's certificate as its sidecar verified and
forwarded it (`X-Forwarded-Client-Cert`, `Cert`, zone-policy's `xfcc-sanitize-set`) and the guard's own
SVID (its sidecar's admin `/certs`, read every 5 s). Either expired, or its own not read for 15 s, the
request is refused `503 MESH-SVID-EXPIRED` before policy, and the decision event names both expiries.
Envoy's max_connection_duration of 30 s on the guard sidecar's inbound HTTP connections (`EnvoyFilter` `ztd-guard-connection-age`) starts draining each connection 30 s after it opened: Envoy closes it once its requests in flight are answered, or at the end of the drain period. It does not set when the caller reconnects: the caller's proxy sets up a new connection, with its current SVID, on its next request. The defined behaviour:

| Phase | A request on the protected path is | Reported |
|---|---|---|
| SPIRE away, SVIDs still valid (at most their lifetime: 4 h in the zones, renewed at half of it, so 2 to 4 h left at the outage; 5 min on kind) | served | `SpireServerDown`, `SpireAgentDown` within 30 s of the outage |
| from the first expiry of the caller's certificate (as its connection carries it) or the guard's own SVID | refused: by the guard `MESH-SVID-EXPIRED` on any connection that reaches it, whether reused or newly set up (the guard reads the certificate each request carries); a request on no established connection gets no answer from the guard | as above |
| a workload that needs a new SVID: a new or restarted pod | not served: its proxy gets no SVID and the pod never becomes ready | as above |
| SPIRE back | served again once the proxies hold renewed SVIDs and the caller's next request uses a connection set up after the old one was drained (measured on kind: 33 s after SPIRE's restore began; no fixed bound) | the alerts resolve |

On kind with a 5-minute lifetime the same caller, asking every 2 s over the connections its proxy
already held, was served until the first expiry and refused from it, within one request (the guard's first refusal 0.1 to 2.0 s after it),
in three runs: twice the caller's certificate lapsed first, once the guard's own. A session reset
inside that window was followed by refusals only: in two runs the guard's decisions named the
expired caller certificate on a new socket (consistent with a resumed TLS session), in the third the
requests got no guard decision (consistent with a failed handshake); the TLS behaviour itself was not
recorded; no refused request reached the protected resource; 152 to 254 requests across SVID
rotations, with the connection bound, were all served; access was back 33 s after SPIRE's restore
began ([record of 18 December 2026](evidences/zt-52-2026-12-17/spire-fresh/README.md)). The bound holds on
the guarded path only: other mesh paths still check certificates when a connection is set up.

## Not fail closed

Four behaviours keep something open while a dependency is away. The first two are accepted and
documented degradation. The third is recorded as found and the fourth read from the code; in both the
downstream refusal is the fail-closed result.

- **The warm guard's key set.** A guard that holds the connector's keys keeps verifying with them for
  up to five minutes (`MaxStale`, under [What the guard answers](#what-the-guard-answers)), so a key
  rotation is not interrupted by a short connector outage. Accepted.
- **The token store's replay record after a PostgreSQL crash.** The record is unlogged, so crash
  recovery empties it, and a proof may be accepted once more inside its acceptance window; the store
  logs it once, naming the window ([Token store](token-store.md); row 5 of the
  [failure catalogue record](evidences/token-store-failures-kind-2026-12-11/README.md)). Accepted.
- **The verification service stays Ready without OpenBao.** It cannot sign, answers 500 and records
  `signer-failed`, while its Ready condition stays True. Downstream the token store refuses the
  acquisition and the connector issues nothing ([record](evidences/scenario-hooks-kind-2026-12-11/README.md)).
  Recorded as found.
- **The policy evaluator stays Ready without the TSA.** The chart probes its `/healthz`, which in TSA
  mode answers without asking the TSA (`deployment/helm/guard/templates/workloads.yaml`,
  `services/policyevaluator/tsa.go`). The guard's own check asks the evaluator for a decision, so the
  guard reports `policy_engine` down and refuses `POL-PDP-UNAVAILABLE`
  ([record](evidences/guard-catalogue-tsa-kind-2026-12-11/README.md)). The evaluator's Ready condition was not
  recorded: that it stays Ready is read from the code, not observed.

Also found and recorded, not changed:

- The connector answers a token request without PostgreSQL 401 `invalid_client`, which its caller
  cannot tell from wrong credentials; no token is issued.
- The verification service's 503 and 500 are plain text with no reason code; the connector's log
  records a refused token request with its status and no reason code.

## Records

| Component | Taken away | Where | Record |
|---|---|---|---|
| Guard | policy evaluator, token store, the key set from a cold guard | kind, 11 Dec 2026 | [guard catalogue](evidences/guard-catalogue-kind-2026-12-11/README.md) |
| Guard | the TSA behind the evaluator | kind, 11 Dec 2026 | [guarding through the TSA](evidences/guard-catalogue-tsa-kind-2026-12-11/README.md) |
| Guard | policy engine, token store (all paths, substitution only), key set (warm and cold), the guard's metrics; the alerts | Go test, 11 Dec 2026 | [`TestGuardFailsClosedPerDependency`](evidences/guard-fail-closed-go-2026-12-11/README.md) |
| Token store | PostgreSQL (down, crash), OpenBao, the issuer (refusing, silent) | kind, 11 Dec 2026 | [failure catalogue](evidences/token-store-failures-kind-2026-12-11/README.md) |
| Token store, verification service | the verification service, its PostgreSQL, its OpenBao; the status list | kind, in the mesh, 11 Dec 2026 | [scenario hooks](evidences/scenario-hooks-kind-2026-12-11/README.md) |
| Verification service | OpenBao, PostgreSQL | kind, no mesh, 11 Dec 2026 | [verification service](evidences/verification-service-kind-2026-12-11/README.md) |
| Connector | PostgreSQL, OpenBao | kind, no mesh, 11 Dec 2026 | [connector](evidences/connector-kind-2026-12-11/README.md) |
| Zone entry (TRAIN) | the TSPA; the channel carrying the list's reads | local Docker, 23 Nov 2026; kind, 8 Dec 2026 | [BDD trust lists](evidences/bdd-trust-lists-2026-11-23/README.md); [trust-list read](evidences/connector-channel-trust-list-read-kind-2026-12-08/README.md) |
| Attested gateways (TRAIN in the handshake) | zone B's resolver | kind, 3 Dec 2026 | [TRAIN handshake](evidences/train-handshake-kind-2026-12-03/README.md) |
| Mesh (SPIRE) | SPIRE server and agents; a new pod during the outage | kind, 17 Dec 2026 | [SPIRE outage](evidences/spire-outage-kind-2026-12-17/README.md) |
| Guard (policy engine), TRAIN resolver, verification service: the deployed alerts | the policy evaluator; the two Deployments | kind, 17 Dec 2026 | [ZT-52](evidences/zt-52-2026-12-17/README.md) |

The kind runs and the Go test of 11 December are from commit `31ec265d` of the integration candidate.
The token store's catalogue is from `2da4ae41`, the branch commit merged onto the candidate as
`02b6f612`; of what this page relies on, it changes only one line of the catalogue's script. From
`31ec265d` to the commit these records were added on, the services, charts, policies, pins and these
proofs' scripts are unchanged except that line. Each record says what is known of its tree.

## Limits

- **No zone.** Every dependency-down case above ran on kind, in local processes or in a Go test; no
  dependency of a participant zone was stopped or cut off.
- **Alerts.** The guard's dependency alert is carried by the demonstrator's Prometheus as
  `ZtdGuardDependencyDown` (the zone gateway's scrape); its kind measurement is in the
  [record of 17 December 2026](evidences/zt-52-2026-12-17/README.md), and the guard's other rules
  stay in its Go test only. The SPIRE alerts are in the [SPIRE outage record](evidences/spire-outage-kind-2026-12-17/README.md).
  The status list's alert is timed by `scripts/verify-observability/verify.sh` when run on a cluster
  (`revocation-endpoint-alerts`), not in these records. TRAIN's resolver and the verification service:
  the limit below.
- **SPIRE.** Access is refused from the first SVID expiry on the guarded path, not when SPIRE stops:
  with the zones' 4-hour lifetime a running workload keeps a valid SVID for 2 to 4 hours after the
  outage ([SPIRE](#spire)). The kind records shortened the lifetime to 5 minutes. The per-request check
  is the guard's: other mesh paths (to the token store, the connector, PostgreSQL) still check
  certificates only when a connection is set up.
- **TRAIN and the verification service.** Their alerts read the Deployment's available replicas: a pod
  that stays Ready while it cannot serve is not seen until its readiness probe fails. On kind the
  resolver ran outside a gateway that asks it, and the verification service outside the mesh, beside
  a throwaway PostgreSQL and a dev OpenBao; the zone entry's own trust-list read (`connector
  admit-peers`) has no alert.
- **The connector's other endpoints.** During its outages only the token endpoint and `connector
  register` were called, and `connector register` stops at its registrar token: the registration
  endpoint with a registrar token obtained before the outage, and the challenge, were not called.
- **How a dependency goes away.** Scaled to zero or cut off from its Service, one at a time, not
  slowed down, not under load; also, for the token store, PostgreSQL crashed (row 5) and the issuer
  made silent by dropping its packets (row 8b). The Go test alone closes connections without an
  answer.
