# The token path's positive slice on a zone, on kind

Run of 2026-12-07 on a workstation (Docker 28.5.1 on arm64), from 13:59 to 14:05 UTC:
`scripts/verify-token-path-zone/verify.sh`, from the working tree this record was committed with. 29
cases, all passed ([`verdict.txt`](verdict.txt), [`cases.md`](cases.md)).

A one-node kind cluster with Cilium 1.20.2, laid out by the zone installer from the kind zone file
with two additions ([`values/zone-additions.yaml`](values/zone-additions.yaml)): the two OpenBao roles
with their signing keys (`openbaoKubernetesAuth`) and the guard. SPIRE, Istio 1.31.4 in sidecar mode,
mutual TLS STRICT, the mesh default deny, OpenBao 2.5.4. The slice's images are built from the
working tree; versions and digests are in [`environment.json`](environment.json). The values each
release was installed with are in [`values/`](values/); none holds a secret.

## What it shows

Each case's sentence in [`cases.md`](cases.md) says what was read; this table is their summary.

| Group | Shown |
|---|---|
| 1 zone | The installer's eight releases are deployed. OpenBao is bootstrapped with Kubernetes auth on the new cluster: the bootstrap's log names both roles and both signing keys created and the root token revoked, and the bootstrap Secret records a configuration hash and no root token. No service token exists, and `system:auth-delegator` is bound to the server's account alone. |
| 2 database | `ztd-postgres` is ready from its chart, meshed, its data on a bound claim of the zone's storage class; the databases `issuer` and `requester` exist, each owned by its role. |
| 3 connector | Installed from its chart; the release ran its schema Job under an account of its own, and the database is at schema version 5. `/readyz` answers ready for the database, OpenBao, the signing key and the registrar. Its pod template logs in with Kubernetes auth: one service-account token source, projected for the audience `openbao`, no variable named like an OpenBao token, and a credentials Secret without one. |
| 4 clients | The registrar obtains a registration token bound to its DPoP key and registers the store's route client and the Participant's client. |
| 5 token store | Ready in runtime mode from its chart, its schema Job under its own account, logging in with Kubernetes auth as the connector does. The mesh rule `ztd-token-store-callers`, read from the cluster, admits the guard's identity alone, on the two internal paths and on its readiness call. `token-store keys ensure`, under the store's account with a token of the store's role, exits 0 on the key the bootstrap created ([`keys-ensure.txt`](keys-ensure.txt)). The two services' pod templates reference four Secrets, none with an OpenBao token; the store's own verification token is the bootstrap's. |
| 6 chain | The protected resource, then the guard and its policy evaluator by the zone installer (`install ztd-guard`), then the Participant: all ready under the mesh default deny. |
| 7 path | The Participant bootstraps by itself at the connector, and its request is answered 200 with the resource's data. The resource's record of that request id names the store's route client, not the Participant's: the request arrived with the token the store acquired. The guard logged one allowed decision for the Participant on that target ([`guard-decision.jsonl`](guard-decision.jsonl)) and the store one substitution answered 200 ([`token-store-substitute.jsonl`](token-store-substitute.jsonl)); those two are matched by time, caller and path, since neither service logs the caller's request id. |
| 8 refusals | The guard refuses a request without a token (401 `TOK-MISSING`). The Participant's identity calling the resource directly is refused by the resource's sidecar (403), the denial logged with the caller's SPIFFE ID. |
| 9 hops | The five hops of the path as the receivers' sidecars counted them, answered 200 over mutual TLS between the two workloads' identities ([`hops-before.jsonl`](hops-before.jsonl), [`hops.jsonl`](hops.jsonl)): for the hops every request makes, the count between a snapshot before the request and one after it. Guard to token store includes the guard's readiness probes. No series of the five pairs carries another connection security. |

## What it does not show

- A participant zone: the images are the working tree's, the resource serves its sample data (a
  zone's reads the cloud API with a token Secret), and one node stands for the zone's nodes.
- The network policy lists of the five values files: on this layout the plane's intra-plane lane
  admits every pod of the namespace, so only the mesh rules are exercised.
- The connector's exclusive audiences: the chart configures one registrar, which registers both
  roles' clients here, so `oauth.exclusiveAudiences` stays empty.
- `keys ensure` logging in by itself: the command takes a token file, so the proof's pod logs in
  with the role first and hands it the short-lived token. That the role cannot create a key is the
  zone file's policy, not read back from OpenBao here.
- The store started over on a zone that was bootstrapped earlier
  ([Secrets, Teardown](../../secrets.md#teardown)): the cluster is new, and OpenBao's first install is its only one.
- Mutual TLS on the TCP hops, to PostgreSQL and to OpenBao: the counters read are of HTTP requests.
- Rotation, renewal past a token's lifetime, or anything under load.

Earlier runs the same day are not recorded here. The first stopped at the database, which the script
still installed under the chart's earlier directory name. Two passed 25 cases each, before the
script's sentences were held to what it reads and cases 7d to 7f and 9f were added. One of 29 cases
failed two, 3a and 5a, which looked for the schema Jobs the charts delete once they succeed; the
account is now read from the release. This run is of the tree as committed.
