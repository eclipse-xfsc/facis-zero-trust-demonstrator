# Verification service

The verification service is the other end of the token store's
[presentation hook](token-store.md#presentation-hook): it implements the two endpoints of the
[verification contract](contracts/verification.v1.openapi.yaml) and turns one connector challenge
into one signed IF-03 outcome, which the connector's verified-presentation grant consumes. The code
is `services/verification-service`, the image `deployment/docker/verification-service`, the chart
`deployment/helm/verification-service`.

```
token store (hook)                     verification service                         zone B connector
POST /v1/requests {challenge,…}  ──▶  row in PostgreSQL (challenge UNIQUE)
holder builds the presentation
POST /v1/responses/{id} vp_token ──▶  row consumed, presentation judged
                                       (internal/presentation), outcome signed in
                                 ◀──  OpenBao transit
grant with the outcome  ───────────────────────────────────────────────────────▶  if03.Verify, token
```

## What it reuses and what it adds

The judgement is #52's and is not changed: `internal/presentation` (issuer trust, issuer
signature, envelope, disclosures, holder binding, validity, status reference), `internal/sdjwt`,
`internal/statuslist` and `internal/oid4vp`. The client contract and the hook are #60's
(`internal/verificationclient`). The service adds what a deployment needs around them:

| Concern | How |
|---|---|
| Single use | One PostgreSQL table, `verification_request`. A request is consumed by one `UPDATE … WHERE consumed_at IS NULL AND expires_at > now AND caller = $caller` before the presentation is judged, so of any number of concurrent answers one is judged. `challenge` is `UNIQUE`: a connector challenge opens one request, ever, across restarts and replicas. Rows are deleted 24 h after they expire. |
| Outcome custody | The outcome key is a transit key (`--signing-key`, created non-exportable as `ecdsa-p256` if missing), the key-custody pattern of the token store and the connector (#45). The service pins the version current at start; its `kid` is `<key>-v<version>`. Only the public key ever enters the process. |
| Consumers' trust | `verification-service trust-set` prints `{"<issuer>": {"keys": [<JWK>]}}`, the format of the connector's `--vp-trusted-issuers-file` and the store's `trusted_issuers`. |
| Trust in credential issuers | The issuers and their keys come from a file (`--issuer-keys-file`, the same trust-set format); an issuer is trusted only while the trust source lists it. The set is rebuilt every `--trust-refresh` (5 min), asking the trust source again each time. It fails closed: an issuer whose listing cannot be read is dropped, and a keys file that cannot be read or parsed (or is empty) withdraws every issuer and makes the service not ready until a refresh succeeds. |
| Trust source | **TRAIN:** `--tcr-url` and `--trust-scheme-pointers`. The TCR's `POST /tcr/v1/resolve` ([TSPA page, §4](tspa-publish-api.md)) is used only for what it alone does: walking the DNS chain from the pointers to the trust-list issuers' DIDs and their VC locations (`vcUri`). Its `vcVerified` is not relied on, since it never checks the VC's `expirationDate`. The service fetches each VC itself and checks it ([Trust-list VC check](#trust-list-vc-check)); the issuer is trusted when a list so verified holds an active service whose `ServiceTypeIdentifier` is the issuer. **FIXTURE:** `--trust-list-file`, a trust list in the JSON form TSPA serves, read from a file and matched the same way. It checks no signature, no hash and no DNS, the service logs a warning at start, and it exists only where no TCR is reachable. Exactly one of the two is accepted. |
| Caller identity | Every request must carry exactly one `X-Forwarded-Client-Cert` element whose `URI` is one of `--callers` (`internal/meshcaller`, the guard's authenticator); anything else is 403. A request is answered only by the identity that opened it. |
| Readiness | `/readyz` on the ops port is 200 while PostgreSQL answers and at least one issuer is trusted. |

## Trust-list VC check

For each VC location the TCR resolves, in this order, failing closed at every step
(`internal/trustlist/trustlist.go`):

1. The VC's `@context` is exactly the three pinned documents (W3C credentials v1, Ed25519 2020,
   JWS 2020; embedded in `contexts/`, fetched once on 2026-11-21, never loaded from the network) and
   the trust-list terms our TSPA's template defines. JSON-LD runs in safe mode: no term is silently
   dropped from what the proof covers.
2. Its `issuer` is the DID the TCR resolved, a `did:web`.
3. Its validity window: `expirationDate` or `validUntil` required and not passed, `issuanceDate` or
   `validFrom` not in the future.
4. The `JsonWebSignature2020` proof (EdDSA, a detached unencoded JWS over the SHA-256 of the URDNA2015
   canonical proof options and document) verifies with the Ed25519 key that the issuer's DID document
   (did:web, fetched over HTTPS) names as the proof's `verificationMethod` and lists under
   `assertionMethod`.
5. The trust list at `credentialSubject.trustlistURI` has the multihash `credentialSubject.hash`.

A verified VC is cached by the SHA-256 of its bytes for at most 5 minutes and never past its expiry.
Canonicalisation uses `github.com/piprate/json-gold` (Apache-2.0, see
[Dependencies](dependencies.md)). The check runs against a VC signed by our patched TSPA image
(`testdata/tspa/`, produced by `scripts/verify-tspa-vc/run.sh`) and against VCs signed in the tests
to cover each refusal: expired, no validity end, not yet valid, expiry or subject changed after
signing, bad proof, unpinned or changed context, DID document naming another key, issuer not the
resolved DID, and the VC, DID document, list or TCR not answering.

The upstream TSPA cannot produce a VC that passes: it never sets `expirationDate` and signs with a
key published in its own source. Only our image does ([TSPA page, §11](tspa-publish-api.md)).
**Trust lists published by the upstream TSPA image, on zone B before this change included, were
signed with that public key and must not be trusted.**

## W-Stack second check

With `--wstack-url` (chart: `wstack.url`) a presentation the policy verified is sent to the OCM
W-Stack as well: `POST <wstack-url>/v1/presentation/verify` on the wallet's signer
(crypto-provider-service 2.3.9, header `x-format: dc+sd-jwt`, body `{presentation, disclosureFrame:
["role"], nonce, aud}` with the request's challenge and audience), which hands it to the W-Stack's
`sd-jwt-service` ([OCM wallet chart, Presentation verification](../deployment/helm/ocm-wallet/README.md#presentation-verification)).
The outcome is `verified` only when both accept it (`services/verification-service/wstack.go`).

It is a second check, never the only one: sd-jwt-service 1.2.14 trusts whichever key the
credential's header carries, and does not verify the key-binding JWT's signature, its `sd_hash` or
the requested claims. Those stay the policy's ([What it reuses](#what-it-reuses-and-what-it-adds)).
The W-Stack is asked only after the policy verified the presentation, so a presentation the policy
refuses never leaves the service. What the W-Stack needs of the credential:

- the issuer's public key as a `jwk` in the credential's JWT header, beside the `kid` (the seed Job
  writes it with `openbao.headerJWK: true`, [Seeded credential](seed-credential.md)), and the same
  in the status list's header (the status-list service's `openbao.headerJWK`,
  [Status-list service](status-list.md)). Without it sd-jwt-service would resolve the `kid` as a
  DID through a resolver the wallet chart does not set, and refuse. Set both at once with the zone
  file's `demonstrator.headerJWK`. The policy accepts a `jwk` beside the `kid` only when it is the
  key the `kid` resolves to; any other `jwk` is refused as a malformed presentation (detail
  `malformed-presentation`);
- a status list it can reach: the wallet chart's `presentationVerify.statusListEgress` opens the
  sd-jwt-service's egress to it, and the status list must admit it (`readers` under the mesh,
  `networkPolicy.ingressFrom` of the status-list release, [Status-list service](status-list.md)).

The answers, and the `detail` the service records for each (table column and log record):

| The W-Stack's answer | Outcome | Detail |
|---|---|---|
| 200 with `valid: true` | as the policy decided (`verified`) | — |
| the signer's error carrying sd-jwt-service's `{"error": …}` with a refusal of the presentation, the signer's own `<member>not valid`, or 200 with `valid: false` | `failed` / `CRED-INVALID` | `wstack-refused` |
| the same error carrying a failed fetch (the status list unreachable, answering an error, redirecting in a loop or with a certificate refused: `connect E…`, `getaddrinfo`, `Request failed with status code …`, …), no answer within `--wstack-timeout`, a redirect (never followed), or an answer of another shape (the answer must be one JSON object, with `valid` once, or `message` once and in it `error` once, each spelled in lower case; a member given twice, spelled `Valid` or `VALID`, or anything after the object is another shape) | `failed` / `CRED-INVALID` | `wstack-unavailable` |
| the caller left while the W-Stack answered | none: no outcome is signed, the request is consumed | `wstack-caller-gone` |

The log record (`the W-Stack did not accept a presentation the policy verified`) names the reason
when it is one sd-jwt-service 1.2.14 gives (`Status is not valid`, `Nonce not valid`, `Verify
Error: Invalid JWT Signature`, …), `other` for any other refusal text, which could quote the
presentation, and for no answer `timeout`, `no answer`, `status <code>`, `answer of another shape`,
`answer not read` or `the W-Stack could not fetch what it needs`. The presentation itself is never logged. As with a revoked credential, the failed
outcome carries the credential's role, read before the W-Stack was asked; only a verified outcome
reaches a grant.

The W-Stack call is bounded by `--wstack-timeout` (default 2 s), inside the caller's own budget for
the whole exchange (the token store's hook: 5 s by default, at most 10 s). An acceptance is used at
the time it arrives: a request that expired meanwhile is refused as expired, and the policy of that
time judges the presentation again (an issuer whose trust list expired meanwhile is out). The service's readiness does not
depend on the W-Stack: with the signer down every presentation the policy verifies fails
`wstack-unavailable`, and the pod stays Ready.

The signer prints every presentation it verifies; the wallet chart runs it under the log redactor
(`cmd/log-redact`), which passes only the records of the signer's zap log, and of each only the
fields `level`, `ts`, `logger`, `caller`, `msg`, `error` and `operation`, written anew, with every IP
address replaced by `<address>` and a text over 1024 bytes cut; no byte of the line read is passed on
as it came. A record is dropped when it is not valid UTF-8, or when one
of those fields is not a text, holds U+FFFD, or holds a part of a credential: base64url of a JSON
object with a member (a JWS's protected header or payload; the name in any script, empty or over
64 bytes included; the object of any length or depth, cut short or not valid JSON after the name) or
of an SD-JWT disclosure (its salt a text of any length or null, or a number, true, false, an empty
object or an array holding no array followed by the name), as it is or base64-encoded again up to
twice, wherever it starts, from 8 characters. 6 to 7 in 10,000 random base64url strings of 512
characters read as such a part, and their record goes too. A line over 1 MiB is skipped unread.
Every other line is dropped and counted: what the signer prints over one line or several goes whole,
and Go's own output goes too. A line of a printout made to look like a record passes as a record
does, with those fields only, so a claim written in one of them as plain text, or cut into pieces,
would pass. The sd-jwt-service logs counts and its error messages, not the presentation. The
signer's port also serves signing with the wallet's key: it is declared as plain TCP
(`appProtocol: tcp`, for the publisher's Host header), so the signer's sidecar cannot match a
request's method or path, and the verification service, once admitted, can reach all of it.

## Refusals

Every failure is told apart: by the signed outcome's status and IF-03 reason code where the
contract defines one, and by the `detail` the service records (table column and log record)
where two failures share a code. The caller sees only the contract's answer.

| Case | Answer | Outcome status / reason | Recorded detail |
|---|---|---|---|
| Issuer not trusted (no keys, or not listed by the trust source) | 200 | `failed` / `CRED-ISSUER-UNTRUSTED` | — |
| Credential revoked (status list entry set) | 200 | `revoked` / `CRED-REVOKED` | — |
| Status list unreadable | 200 | `failed` / `CRED-STATUS-UNAVAILABLE` | — |
| Key binding not by the credential's holder key | 200 | `failed` / `CRED-INVALID` | `holder-binding` |
| Credential expired | 200 | `failed` / `CRED-INVALID` | `credential-expired` |
| Not an SD-JWT VC presentation | 200 | `failed` / `CRED-INVALID` | `malformed-presentation` |
| Issuer signature, disclosure, type, missing role or status reference | 200 | `failed` / `CRED-INVALID` | `issuer-signature`, `disclosure`, `credential-type`, `credential-claims` |
| Verified by the policy, refused or not answered by the W-Stack ([W-Stack second check](#w-stack-second-check)) | 200 | `failed` / `CRED-INVALID` | `wstack-refused`, `wstack-unavailable` |
| Caller left while the W-Stack answered | none (the caller is gone) | none (request consumed) | `wstack-caller-gone` |
| Form or `vp_token` malformed | 400 `CRED-REQUEST-INVALID` | none (request consumed) | `malformed-form`, `malformed-vp-token` |
| Request answered before | 404 `CRED-REQUEST-UNKNOWN` | none | `replayed` |
| Request unknown, expired, or opened by another caller | 404 `CRED-REQUEST-UNKNOWN` | none | `unknown`, `expired`, `other-caller` |
| Request expired while its answer waited on the row | 404 `CRED-REQUEST-UNKNOWN` | none (request consumed; expiry re-checked with a fresh clock, which is also the time judged with) | `expired` |
| Challenge offered a second time | 400 `CRED-REQUEST-INVALID` | none | `challenge-replayed` |
| Request body malformed or expiry out of bounds | 400 `CRED-REQUEST-INVALID` | none | `malformed-request` |
| No, another or more than one forwarded identity | 403 | none | log record `caller refused` |

A revoked credential is seen once the status list the service holds expires: its `ttl`, never more
than 60 s (`internal/statuslist`).

## Mesh identity, both ways

The contract leaves authentication to the deployment and the hook delegates it to the mesh; the
chart declares both directions:

- **Inbound:** a `PeerAuthentication` in `STRICT` mode for the service's pods, so only mesh mutual
  TLS reaches the API port, and the service's own check of the forwarded identity above. The
  forwarded header is trustworthy only where the sidecar replaces any value a client sent
  (`SANITIZE_SET`). **Required integration:** the zone-policy EnvoyFilter `xfcc-sanitize-set` of
  the integrated M3 base (`feat/m3-closeout`,
  `deployment/helm/zone-policy/templates/envoyfilter-xfcc-sanitize.yaml`), which sets it on every
  inbound sidecar. This branch's base does not have it: the caller check is valid only in a zone
  where that filter is installed, and must not be relied on anywhere else. The service also refuses
  two elements, what Istio's default `APPEND_FORWARD` would produce from a forged client value.
- **Outbound, at the caller:** a `DestinationRule` for the service's host with `ISTIO_MUTUAL` and
  `subjectAltNames: [spiffe://<trust domain>/ns/<namespace>/sa/verification-service]`, so the token
  store's proxy refuses any server certificate but this service's.
- **Identity matrix:** the service runs in the management plane as ServiceAccount
  `verification-service` with the label `app.kubernetes.io/name: verification-service`, the
  destination of the existing `backend-to-verification-service` lane. The token store, also in the
  management plane, is a same-plane caller; its pair goes into the umbrella's `intraPlanePairs` on
  the integrated base:

  ```yaml
  - name: token-store-to-verification-service
    from: { plane: management, podSelector: { app.kubernetes.io/name: ztd-token-store }, serviceAccount: ztd-token-store }
    to: { plane: management, podSelector: { app.kubernetes.io/name: verification-service }, ports: [{ port: 8080, protocol: TCP }] }
  ```

  Egress the service needs: PostgreSQL and OpenBao in its namespace, the TCR (management plane),
  and the status-list hosts named by `--status-prefixes`, which are outside the zone and need a
  declared egress rule per host.

## Configuration

`verification-service serve` takes every flag also as `VERIFICATION_SERVICE_<NAME>`; the chart sets
them from its values (`deployment/helm/verification-service/values.yaml`). Required: `--public-url`,
`--database-url`, `--openbao-url`, `--signing-key`, `--issuer`, `--callers`,
`--issuer-keys-file`, `--accepted-vct`, `--status-prefixes`, one trust source, and one way to
authenticate to OpenBao. The database role needs `CREATE` on its schema: the service creates its one
table at start.

**W-Stack.** `--wstack-url` (an `http` or `https` URL with a host and no user, query, fragment or
dot segment;
empty, the default, asks no W-Stack; the chart refuses any other value that is not such a
URL, `false` or `0` included, a `wstack` that is not a map, and a null `wstack` or `wstack.url`,
which Helm drops and which would turn off a URL a lower values file set) and `--wstack-timeout`
(100ms to 8s, default 2s); the chart's
`wstack.url` and `wstack.timeout`. Redirects are not followed. The verification service's own
egress to the signer, and the wallet release's `presentationVerify.callers` entry that admits it,
are needed as well.

**OpenBao authentication.** Exactly one of `--openbao-token-file` (a file holding the token, read on
every call) and `--openbao-auth-role` (OpenBao's Kubernetes auth method: log in with the projected
service-account token, `--openbao-jwt-file`, default `/var/run/secrets/openbao/token`, reread at
every login, on `--openbao-auth-mount`, default `kubernetes`); both or neither are refused, for
`serve` and `trust-set` alike. The login is the token store's and the connector's
(`internal/transit.KubernetesAuth`, [Secrets: Kubernetes auth](secrets.md#kubernetes-auth)). In the
chart, `openbao.auth.method: token` (the default) mounts the token from `openbao.existingSecret`;
`kubernetes` with `openbao.auth.role` mounts a token for `openbao.auth.audience` (default `openbao`,
`openbao.auth.expirationSeconds` 600 to 86400) instead, and no Secret is needed or mounted. The chart
refuses `kubernetes` without a role, with a mount that is not a path of plain segments (no leading
slash, no `.` or `..`), or with an audience that is not 1 to 256 printable characters without a
space; `token` without `openbao.existingSecret`; and any other method.

**What the service asks of OpenBao.** Transit only, on the outcome key: at start (`serve` and
`trust-set`) it reads `transit/keys/<signing-key>`, and `trust-set` reads it again for the public
key; per outcome it signs with `transit/sign/<signing-key>`. Nothing else: no KV, no token
lookup or renewal, and readiness does not call OpenBao. The key is created only when that read
answers 404: an existing key is read, never written (`EnsureKey` in `internal/transit`). The service
creates it non-exportable as `ecdsa-p256`, the type the zone bootstrap creates, and the outcomes are
ES256 (`internal/jose`); a key of another type, or exportable, is refused. The Kubernetes auth role
is therefore read and sign on that one key, and the key is listed under the zone's
`openbaoKubernetesAuth.signingKeys` so the bootstrap creates it, since the role may not
([Secrets: Kubernetes auth](secrets.md#kubernetes-auth)). For the chart's default key name, the
zone file's entries are:

```yaml
openbaoKubernetesAuth:
  signingKeys: [verification-service-outcome]   # beside the zone's other signing keys
  roles:
    - name: verification-service
      namespace: <the release's namespace>
      serviceAccount: verification-service
      audience: openbao
      ttl: 1h
      policy: |
        path "transit/keys/verification-service-outcome" { capabilities = ["read"] }
        path "transit/sign/verification-service-outcome" { capabilities = ["update"] }
```

With this role a missing key stops the start: the read answers 404, the create is refused, and the
service exits 1. A refused login or read at start does the same; a refused signature fails that
request with 500 (`signer-failed` in the service's record) while the pod stays Ready.

## Verification

| What | Command | Real | Fixture |
|---|---|---|---|
| Handlers, refusals, single use under concurrency, callers | `go test ./services/verification-service/...` with `TOKEN_STORE_TEST_DATABASE_URL` | PostgreSQL | issuer, holder and status list generated per test (`verificationtest.Provision`); pinned trust list; outcomes signed with a process key |
| Trust sources | same package | json-gold, Ed25519, a VC signed by our TSPA image | TCR, DID document, VC and list served by a TLS test server; refusal VCs signed by the tests |
| End to end | `go test -run TestEndToEnd ./services/token-store/internal/renew/` with the database and `TRANSIT_TEST_*` variables; `VP_E2E_RECORD=<file>` keeps the transcript | the service binary, PostgreSQL, OpenBao transit, the token store's acquisition and renewal worker, the connector binary, a protected resource with `internal/tokenverify` | per-run issuer and holder, pinned trust list, status list from a test server; the mesh: the hook's transport sets the forwarded identity |
| Chart on kind | `scripts/verify-verification-service/verify.sh` | the image by digest, PostgreSQL and OpenBao in the cluster, readiness, `trust-set`, caller refusals, single use, PostgreSQL loss, OpenBao cut off | no mesh (Istio CRDs inert); the script sets the forwarded identity through the pod proxy |

The recorded run is in [evidences/verified-presentation](evidences/verified-presentation/local-2026-11-21.md). The chart on kind
without OpenBao and without PostgreSQL is recorded in
[verification-service-kind-2026-12-11](evidences/verification-service-kind-2026-12-11/README.md);
what each outage does to the token store and the connector is in
[Fail-closed behaviour](fail-closed.md#the-verification-service).

## Not yet shown

- A run under a live mesh: the DestinationRule refusing a wrong server certificate and the
  `STRICT` PeerAuthentication refusing plain text are Istio's, rendered and applied here but
  exercised only on a cluster with istiod and SPIRE.
- A run against a live TCR and our TSPA on zone B: it needs our TSPA image deployed there, its
  DID document served at `https://tspa.facis.cloud/.well-known/did.json`, and the trust list
  re-published with it.
- A run with Kubernetes auth on a real zone: the service ran with the chart's `kubernetes` mode on
  kind, under the mesh, with a role whose policy reads and signs only its outcome key
  ([the wallet presentation record](evidences/wallet-presentation-kind-2026-12-10/README.md)); zone
  A's file carries its role and its key, not installed yet ([Zone A](#zone-a)).
- The [W-Stack second check](#w-stack-second-check) on a zone: it ran on kind behind the token path,
  with the real signer 2.3.9 under `log-redact` and sd-jwt-service 1.2.14
  ([the W-Stack record](evidences/wallet-presentation-wstack-kind-2026-12-15/README.md)).
- Rotation of the outcome key: the service pins the version at start, so a rotation needs a
  restart and the consumers' trust sets must carry the new key first.

## Zone A

The live revocation hooks place one verification service on zone A
([scenario-hook runner](scenario-hooks.md)); the configuration is
`deployment/helm/verification-service/ci/zone-a-values.yaml`, installed in `ztd-mgmt`:

- **Placement.** The management plane, `ztd-mgmt`. Its two callers are in the data plane, the token store
  (the presentation hook of its route) and the scenario-hook runner (the revocation probe): data -> management
  paths, each a declared pair. The chart renders an AuthorizationPolicy admitting exactly the `callers` on the
  API port, the same list the service checks itself.
- **Database.** Its own PostgreSQL in `ztd-mgmt`, reached through `database.podSelector`; the connection URL
  comes from an existing Secret. The chart refuses `database.namespace` other than the release's: a database
  in the data plane would be a management -> data path, which the zone denies.
- **Trust: FIXTURE.** A pinned trust list (`trust.fixtureTrustListKey`) naming the demonstrator issuer, with
  the issuer's key in `issuer-keys.json`. Neither the list's signature nor its hash is checked: this is a
  limit of the demonstration, not TRAIN trust of record. With the FIXTURE the chart refuses any egress
  `ipBlock`: the service reaches only DNS, OpenBao, its PostgreSQL and the status-list service.
- **Status lists.** `statusPrefixes` is the status-list service's in-zone URL,
  `http://status-list.ztd-mgmt.svc.cluster.local:8080/lists/`: plain HTTP inside the mesh, which carries it
  as mutual TLS (`internal/statuslist` accepts an http or https prefix).
- **OpenBao.** Kubernetes auth with the role `ztd-verification-service` (`ztd-mgmt`, service account
  `verification-service`, audience `openbao`, ttl 1h), whose policy reads and signs with
  `verification-service-outcome` and nothing else; the key is among the zone file's `signingKeys`. No
  OpenBao token Secret. Zone A's store records the hash of its Kubernetes auth block, so the upgrade of
  `ztd-openbao` that adds this role (and the status list's and the seed Job's, added since) stops the bootstrap until an administrator has applied it.
- **Database selector.** `{app.kubernetes.io/name: ztd-postgres, app.kubernetes.io/instance:
  verification-postgres}`: the `ztd-postgres` release `verification-postgres` in `ztd-mgmt`. The chart
  reads it for the egress lane, rendered with `networkPolicy.enabled`.
- **Image.** The digest pinned in the zone file is the build of 1a9b7cd2, which has the service's
  Kubernetes-auth login.

Not installed on zone A yet.
