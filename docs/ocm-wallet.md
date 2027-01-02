# OCM wallet

The wallet is where an organisation keeps the verifiable credentials that prove who it is, and the
place an issuer hands them to. The demonstrator gives each organisation one **OCM W-Stack** wallet,
with its own `did:web` identity, in the management plane of its zone. This page is the design:
what runs, how the identity is served, where the keys and the credentials live, what survives a
restart, and how it is proven. The decision is [ADR-0014](adr/0014-ocm-wstack-packaged-by-the-demonstrator.md);
the charts are `deployment/helm/ocm-backbone` and `deployment/helm/ocm-wallet`, each with its README.

## What runs

The W-Stack is a set of Go services from Eclipse XFSC, run here from their published images by
digest (`scripts/tools/pins.env`), without the Argo CD, operator and gateway machinery of its
reference deployment. Per zone, in `ztd-mgmt`:

| Release | Workloads | Role |
|---|---|---|
| `ocm-backbone` (once) | Cassandra 5 (one node, keyspace `ocm`, claim kept across uninstalls), NATS 2 (core) | the stores the wallets share |
| `ocm-wallet` (one per tenant) | **signer** + its OpenBao **engine** (one pod), **storage**, **retrieval**, the **publisher** Job; the **edge** in its own namespace, `ztd-wallet` | the organisation's wallet |

- The **signer** (`crypto-provider-service`) builds the DID document and the JWKS from the keys of
  one OpenBao transit engine, signs and verifies credentials and presentations, and answers the
  lane's signing requests on NATS. Its **engine** (`crypto-provider-hashicorp-vault-plugin`) is
  the only long-running container that holds the OpenBao token (the key Job, the renewal CronJob
  and the publisher Job read it for their calls); under the mesh its requests, token header included, pass through
  the pod's `LIST` translator ([on a meshed zone](#on-a-meshed-zone)).
- The **storage** service keeps the organisation's credentials in Cassandra (tables it migrates
  itself into the backbone's keyspace), takes store requests from the wallet's NATS subject, and
  encrypts them per account with keys it keeps in an engine of its own beside the tenant's
  (`ocm/<tenant>-storage`), so the DID document, which lists every key of the tenant's engine,
  never shows them.
- The **retrieval** service is OID4VCI on the holder's side: given a credential offer it fetches
  the issuer's metadata, obtains the token, has the holder proof signed by the signer, asks the
  signer to verify what it receives, and stores it.
- The **edge** (nginx) terminates TLS for the organisation's host name and serves the two
  well-known documents as static files. It runs in a namespace of its own (`ztd-wallet`), outside
  the planes, the mesh and SPIRE: no token, no path into the zone, no egress.
- The **publisher** is a Job that runs after the key Job on every install and upgrade, the moments
  the document can change (host, key, engine). It asks the signer for the two documents with the
  identity headers the W-Stack's gateway would set, checks them against the public keys of the
  tenant's transit engine, and writes both into the edge's ConfigMap in one update
  ([The public documents](#the-public-documents)).
- With `presentationVerify.enabled`, the W-Stack's **sd-jwt-service** (`<release>-sdjwt`), which
  the signer's `POST /v1/presentation/verify` hands a `dc+sd-jwt` presentation to. The
  demonstrator's verification service calls that endpoint as a second check after its own policy
  ([W-Stack second check](verification-service.md#w-stack-second-check)). The signer prints every
  presentation it verifies, so with this on it runs under the demonstrator's log redactor
  (`cmd/log-redact`), which passes only the records of its log, with a fixed set of fields
  written anew and no part of a credential in them. What
  sd-jwt-service checks and what it does not is in the chart README's
  [Presentation verification](../deployment/helm/ocm-wallet/README.md#presentation-verification).

## Identity: one engine, one DID

The organisation's DID is `did:web:<tenant.host>`, resolved at
`https://<tenant.host>/.well-known/did.json`. The signer lists every key of the transit engine
named in the request as a verification method, so **one engine is one identity**: each wallet has
its own engine (`ocm/<tenant>`), created by the zone's OpenBao bootstrap for the wallet's service
token ([Secrets, service tokens](secrets.md#service-tokens)), and one key in it (`wallet-<tenant>`,
P-256, never exportable), created by the chart's key Job once the pods are up; the publisher Job
follows it and is the install's last step. The document's
`verificationMethod[0].publicKeyJwk` is that key; the proof checks its RFC 7638 thumbprint against
the public key read from transit. The document carries no `service` section: the W-Stack fills it
from a TSA policy the demonstrator does not run.

| Tenant | DID (kind proof) | DID (zone, interim) | Engine, key |
|---|---|---|---|
| organisation A (zone A) | `did:web:wallet-a.ztd.test` | `did:web:wallet.<zone A trust domain>` | `ocm/zone-a`, `wallet-zone-a` (data keys in `ocm/zone-a-storage`) |
| organisation B (zone B) | `did:web:wallet-b.ztd.test` | `did:web:wallet.<zone B trust domain>` | `ocm/zone-b`, `wallet-zone-b` (data keys in `ocm/zone-b-storage`) |

The zone hosts are interim until the delegated DNS zone exists; renaming a host is a values change
and a new certificate, the key and the credentials stay. The connector's `did:web` names in the
TRAIN payloads and the admission trust anchor are separate identities and are not touched here.

## Keys and credentials: what survives what

| Event | Keys and DID | Credentials |
|---|---|---|
| wallet pods restart, `helm upgrade` | unchanged (OpenBao) | unchanged (Cassandra) |
| Cassandra pod restarts | unchanged | unchanged (the claim) |
| OpenBao pod restarts | sealed: the signer cannot sign and nothing can be published, while the edge keeps serving the **published pair**, until `scripts/secrets/unseal.sh` runs; then unchanged | unchanged |
| `helm uninstall` of wallet and backbone, reinstall from the same values | unchanged (the engine and the key stay in OpenBao) | unchanged (the backbone keeps its claim) |
| `helm uninstall ztd` (zone teardown) | gone with the namespace: a new install is a new key under the same DID | gone with the claim |

Nothing in the lane is created by hand: the engines and tokens come from the zone file's
`openbaoServiceTokens` (the `ztd-openbao` bootstrap issues them), the keyspace from the backbone's hook, the key from the wallet's
hook, the tables from the services' migrations.

## The public documents

The edge is the lane's one entry from outside the zone, so it is built to hold nothing worth
reaching: two files, mounted from a ConfigMap, and the certificate.

- **Who writes them.** Only the publisher's ServiceAccount: a Role in `ztd-wallet` gives it `get`
  and `update` on that one ConfigMap, by name, and nothing else. It is the release's only identity
  with a way to the Kubernetes API. Helm creates the ConfigMap without data and never writes the
  two files, so an upgrade does not put a rendering over what is being served.
- **What is checked before a write.** The document's `id` is the DID and it names no other
  controller; every verification method is under that DID, states its key as a JWK and in no other
  form, and that key is a public key the tenant's transit engine holds (the publisher reads the
  engine itself, with the release's token); the tenant key's current version is among them; every
  relationship (`authentication`, `assertionMethod` and the others) points at one of those methods
  and embeds no key of its own; the JWKS lists the same keys; no private key material; no JSON that
  two readers could read differently (a key named twice). The files are written as the signer answered
  them, byte for byte, and both in one update, which the kubelet brings to the pod as one swap
  within its sync period (about a minute).
- **When it fails.** Nothing is written. The edge keeps serving the pair published before, the hook
  fails and Helm reports the upgrade as failed; on a first install there is no pair, and the
  install fails. A sealed OpenBao is such a case: the publisher cannot read the engine's keys, so
  it stops there, and the public document stays as it was.
- **When nothing changed.** The pair is compared with the published one and not written again.

The edge's namespace exists before the install (the chart does not create it) and carries no plane
label and no injection label. The release lays its own default deny over it and opens the edge's
TLS port, with no egress at all, not even to the resolver.

## Messaging and isolation

The wallets share the zone's NATS and Cassandra. Each wallet's subjects are prefixed with its
tenant (`<tenant>.offering`, `<tenant>.storage`, `<tenant>.signer`), and the W-Stack keeps the
tenant in every Cassandra row key. The chart's NetworkPolicies open, per pod, only what the lane
needs (signer to OpenBao and NATS; storage and retrieval to Cassandra, NATS and the signer; the
publisher Job to OpenBao, the signer and the Kubernetes API; the retrieval service to the issuers
it fetches from; in the edge's namespace, the world to the edge's TLS port and nothing out); under
the zone's mesh every workload of the management plane is STRICT, and the
charts bring the allow rules of the lane's pairs by identity ([on a meshed zone](#on-a-meshed-zone)). A
wallet's token signs with its own key and is refused the KV store, the shared engine, the other
wallet's key, key export and the per-key configuration. Where a zone's token store presents with
the wallet's key (its holder of kind `transit`), the store's token is also granted `read` and
`sign` on that one key, which makes the store a second signer for the organisation's DID: an
accepted limitation, described with its two ways out in
[the token store's presentation hook](token-store.md#presentation-hook). Two qualifications: inside the
management plane the umbrella's intra-plane lane (on by default) admits every pod of the namespace
to every port, so the charts' network policies narrow traffic only from outside the namespace and
in a zone that turns that lane off (the proof shows a data-plane pod refused, not a
management-plane one); and Cassandra runs without authentication inside the plane. Both are
documented gaps at the network layer; under the mesh the allow rules close them by identity (CQL
to the keyspace Job and each wallet's storage and retrieval services, NATS to each wallet's three
services). The W-Stack's
`did-configuration.json` is a signing request with a body, not a document that can be published; the
edge serves `did.json` and `jwks.json`. On a real zone one wallet runs per cluster.

## Installing on a zone

On zone B since 8 Dec 2026 ([record](evidences/ocm-wallet-zone-b-2026-12-08/README.md), values in
`deployment/helm/values/ocm-wallet/zone-b`); an install is done in a window agreed with the zone's
owner. The order follows from the certificate: the chart issues none, nginx does not start without
one, and a public certificate needs the name to resolve, which needs the edge's address.

1. In the zone file: an `openbaoServiceTokens` entry per wallet (`name`, `transitMount`), the plane's
   storage class, and the wallet's host. The wallet's values repeat the zone's API port
   (`networkPolicy.kubeApi.ports`, as the zone file's `networkPolicy.kubeApi.ports`: `[443]` on
   zone B), which the publisher's lane to the API server opens. On a zone that is already bootstrapped, the recovery in
   [Secrets](secrets.md#service-tokens) issues the new token once.
2. The zone installer (`scripts/install-zone/install.sh install`; the `ztd-openbao` bootstrap issues
   the tokens), then `ocm-backbone`, as in [Deployment](deployment.md#components-after-the-umbrella).
3. The edge's namespace and its Service, alone: `kubectl create namespace ztd-wallet` (no label),
   then the wallet's values with `--set edge.serviceOnly=true`. The release then holds the Service
   and the namespace's network policies and runs nothing.
4. The zone's owner points the public DNS record of `tenant.host` at the Service's LoadBalancer
   address and supplies the certificate for that name as a `kubernetes.io/tls` Secret in
   `ztd-wallet`, named as `edge.tls.existingSecret` says. A public certificate, not the zone's CA:
   the DID is resolved from outside the cluster. The edge admits its TLS port only, so a
   certificate challenge over HTTP on port 80 does not pass through it.
5. The wallet: the same values without `edge.serviceOnly`. The install returns after the key Job
   and the publisher Job; the documents answer at the public name about a minute later.

On kind the proofs stand in for the certificate (a test CA, given to the peers that resolve the DID
through the retrieval service's `trustedCAConfigMap`) and for the DNS record.

## On a meshed zone

On a zone whose `mesh.mode` is `sidecar`, the mesh denies every request by default and by
identity, so both charts are installed with `mesh.enabled=true` and
`trustDomain=<zone.trustDomain>` (the zone file carries neither key; they are set for the two
releases). Left off on such a zone, the lane's calls are refused. With them:

- Every pod of the lane in the management plane, the stores included, takes a sidecar and its
  SPIFFE identity, and is annotated for a native sidecar: the one-shot pods (the keyspace Job, the
  key Job, the publisher Job, the renewal CronJob) complete with theirs. OpenBao and the stores
  admit mesh identities only, so a pod without a sidecar reaches neither.
- Each chart brings the allow rules of its pairs, by identity and port: `ocm-backbone` the
  keyspace Job to the node; `ocm-wallet` the publisher Job and the retrieval service to the signer,
  the storage service to the engine, the signer, the key and renewal Jobs and the publisher Job to
  OpenBao, the three services to NATS, the storage and retrieval services to Cassandra. Three of the wallet's rules
  select pods of other releases (the zone's OpenBao server, the backbone's NATS and Cassandra),
  because the caller's account carries the wallet's release name. No rule admits the storage and
  retrieval HTTP APIs: the lane talks to them over NATS and nothing in the zone calls them.
- The edge is not in the mesh. Its namespace has no sidecar injection, its pod no identity, and no
  mesh rule names it: the world reaches it through the zone's load balancer and nginx ends the TLS
  itself. With Cilium its port takes the world and the nodes by entity and no pod; a pod of the
  zone that resolves the DID reaches the public address and arrives as a node. A zone that has not
  narrowed the world names no address. The publisher's update of the edge's ConfigMap goes to the
  Kubernetes API, which is not a mesh pair either: its Role decides.
- The signer reaches OpenBao through a translator in its own pod. The W-Stack's OpenBao engine
  lists keys with the HTTP method `LIST`, which a mesh sidecar answers with 400 before OpenBao sees
  it; nginx on the pod's loopback rewrites that method to `GET ?list=true` and passes everything
  else as it came, the token header included, with no size limit of its own and nothing buffered
  to a file.

Two port declarations hold with or without the mesh and matter only under it: the signer's HTTP
port and the NATS port are `appProtocol: tcp`, because the publisher sends the tenant's host name as
the `Host` header, which names no route of the mesh, and NATS speaks before its client does.

`scripts/verify-ocm-wallet/mesh.sh` runs the lane under the mesh on a kind zone installed by the
zone installer and shows:
the service token added to an already bootstrapped zone by the recovery in
[Secrets](secrets.md#service-tokens), the backbone, the edge's Service installed alone and then one
wallet, its document and JWKS published by the meshed publisher Job and fetched over TLS from the
node, the edge outside the mesh (no sidecar, no rule naming it), the renewal Job, a credential
stored through the storage subject into Cassandra, another identity of the lane refused by NATS's
sidecar, and `LIST` answered 400 by a sidecar
([record of 7 December 2026](evidences/ocm-wallet-mesh-kind-2026-12-07/README.md)). It is run by
hand: the meshed zone beside Cassandra needs more memory than the CI runner's kind cluster has.

## Proving it

`scripts/verify-ocm-wallet/verify.sh` runs the lane on a throwaway kind cluster laid out like a
zone (Cilium, the umbrella, `ztd-openbao` with two service tokens, the backbone, two wallets) and
checks the token boundaries, the edge's Service installed alone, both documents (id, one key,
thumbprint against transit, JWKS, 404 elsewhere), the edge's isolation (no sidecar, no token, no
way out) and who may write its documents, the in-cluster resolution of one wallet's DID by a
management-plane pod, a data-plane pod refused by the stores, a
credential stored through the storage subject, the restarts (every pod, Cassandra; with OpenBao
sealed the published pair still served and a publication refused without touching it) and the
reinstall from the same values, then the chart gate. The CI workflow
`OCM wallet lane` runs it on every change to the lane and publishes the records (`cases.md`,
`verdict.txt`, the documents, `environment.json`) as the artifact `ocm-wallet-lane`; the proof's
README under `scripts/verify-ocm-wallet/` lists what it stands in for. The run that followed the
edge's move is recorded: [record of 7 December 2026](evidences/ocm-wallet-kind-2026-12-07/README.md).

## Open points

- **Issuer.** The issuer side of the W-Stack (issuance service, well-known service,
  pre-authorization bridge, a content signer, PostgreSQL, Redis) is the next slice; until it
  lands the proof publishes a fixture credential on the storage subject. Which organisation
  issues in the demonstration, and the credential profile, are to be aligned with the client
  (ZT-46).
- **Revocation.** The W-Stack's status-list service (Token Status List) is not deployed; ZT-51
  stays pending.
- **The mesh in CI.** The lane under the mesh is proven by `scripts/verify-ocm-wallet/mesh.sh`,
  run by hand; CI renders the mesh variant and checks its rules, and does not run it.
- **The `LIST` translator** is a workaround for the sidecars refusing that method on a port the
  upstream OpenBao chart declares as HTTP. It goes when the engine lists with `GET ?list=true`, or
  when the zone's OpenBao port is declared as TCP in the mesh.
- **The public entry on a zone.** The edge runs in its own namespace, outside the planes and the
  mesh, and serves published copies of the two documents ([The public documents](#the-public-documents));
  the entry is in the list of paths into a zone ([Architecture](architecture.md)). It is proven on
  kind and serves zone B's wallet since 8 Dec 2026.
- **Key rotation and the published pair.** The publisher runs with an install or an upgrade. A key
  added to the engine outside one (the lane's policy denies rotation of the tenant key) reaches the
  public document only with the next upgrade.
- **Who signs as the organisation.** The token store's transit holder signs the key binding of a
  presentation with the tenant's wallet key, so the store is a second signer for the organisation's
  DID ([Token store: presentation hook](token-store.md#presentation-hook)). Accepted for the
  verified presentation; it goes with a holder key of the store's own or with presentations signed
  by the W-Stack itself.
- **Presentation verification.** The sd-jwt-service 1.2.14 does not check the key-binding JWT's
  signature, its `sd_hash` or the requested claims, and trusts the key the credential's header
  carries; the demonstrator's policy keeps those checks, and the W-Stack's answer only adds to it. A
  caller of the signer's port reaches signing as well, since neither the network policy nor the
  mesh narrows it by path (the port is plain TCP to the mesh, `appProtocol: tcp`). Run on kind
  behind the token path ([the W-Stack record](evidences/wallet-presentation-wstack-kind-2026-12-15/README.md));
  not on a zone yet.
- **Images.** Pulled from the client's Harbor by digest, unsigned; the management plane is not
  under admission today. When it is, mirror and sign them into the project's registry.
- **Names and certificates.** Zone B's wallet has its public name under the zone's trust domain and
  a public certificate, both supplied by the zone's owner, who also renews the certificate, by
  hand. The lane is not on zone A. The install on zone B came before the issuer slice, so its
  wallet holds a key and serves its documents and nothing else yet.
