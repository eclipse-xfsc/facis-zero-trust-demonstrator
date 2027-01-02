# ocm-wallet

One organisation's OCM W-Stack wallet, one release per tenant: the **signer** with its keys in the
zone's OpenBao transit engine, the **credential storage** and **credential retrieval** services on
the zone's Cassandra and NATS ([`ocm-backbone`](../ocm-backbone/README.md)), the **edge** that
serves the organisation's `did:web` document over TLS, and the **publisher** Job that gives the
edge its two files. The release is installed into the management-plane namespace the
[umbrella chart](../ztd/README.md) laid down, after the backbone; its edge goes into a namespace of
its own, outside the planes (`edge.namespace`, `ztd-wallet`), which exists before the install. The
design, the identity model and the proof are in [OCM wallet](../../../docs/ocm-wallet.md).

On zone B since 8 Dec 2026, with the values of `deployment/helm/values/ocm-wallet/zone-b`
([OCM wallet, installing on a zone](../../../docs/ocm-wallet.md#installing-on-a-zone)).

```bash
kubectl create namespace ztd-wallet              # no plane label, no injection label
helm upgrade --install ocm-wallet deployment/helm/ocm-wallet -n ztd-mgmt \
  -f <zone values> --set edge.serviceOnly=true --wait          # the edge's Service alone: its address
# the DNS record of tenant.host to that address, then the certificate Secret in ztd-wallet
helm upgrade --install ocm-wallet deployment/helm/ocm-wallet -n ztd-mgmt \
  -f <zone values> --wait --wait-for-jobs
```

## What it installs

| Object | Purpose |
|---|---|
| Job `<release>-key` (post-install and post-upgrade hook, platform band) | creates the tenant's key `tenant.key` in its transit engine with the release's own token once the pods are up (`--wait --wait-for-jobs` returns after it): `ecdsa-p256`, never exportable; a key that exists is checked, not replaced |
| Deployment and Service `<release>-signer` | the W-Stack signer (`crypto-provider-service`) on 8080, with its OpenBao engine (`crypto-provider-hashicorp-vault-plugin`) beside it on 50051; the engine is the only long-running container that holds the token (the key Job, the renewal CronJob and the publisher Job read it for their calls; under the mesh the engine's requests, token header included, pass through the pod's `LIST` translator) |
| Deployment and Service `<release>-storage` | the credential storage service on 8080; its tables in the backbone's `ocm` keyspace, its store requests on NATS; its keys (one symmetric key per account) in the engine `<transitMount>-storage` the umbrella's bootstrap created beside the tenant's, so the DID document never lists them |
| Deployment and Service `<release>-retrieval` | the credential retrieval service on 8080: OID4VCI on the holder's side, offers from NATS or its API (under the mesh no rule admits a caller to that API, or to the storage service's), results stored through the storage subject |
| Deployment, Service and ServiceAccount `<release>-sdjwt` (with `presentationVerify.enabled`) | the W-Stack's `sd-jwt-service` on 3000, which the signer's `POST /v1/presentation/verify` forwards a `dc+sd-jwt` presentation to (`SDJWT_SERVICE_URL` on the signer); no secret, no account token, read-only root filesystem. See [Presentation verification](#presentation-verification) |
| In `edge.namespace`: Deployment, ConfigMap, ServiceAccount and Service `<release>-edge`, ConfigMap `<release>-edge-documents` | nginx terminating TLS for `tenant.host` on 8443 (Service port 443) and serving exactly `/.well-known/did.json` and `/.well-known/jwks.json` as static files from the documents ConfigMap; everything else is 404, and so are the two until they are published. Outside the planes, the mesh and SPIRE: no sidecar, no identity label, no account token, no egress. The chart creates the documents ConfigMap without data and never writes the files |
| Job `<release>-publisher` (post-install and post-upgrade hook, one step after the key Job), its ConfigMap, and its Role and RoleBinding in `edge.namespace` | asks the signer for the DID document and the JWKS with the tenant's identity headers, checks them against the public keys of the tenant's transit engine (the id is the DID and no other controller is named; every listed key is one of the engine, stated as a JWK only; the tenant key's current version is listed; every relationship points at a listed method; both documents list the same keys), and writes both into the documents ConfigMap in one update. Its Role gives `get` and `update` on that ConfigMap by name and nothing else; it is the only pod of the release with an account token. When a check fails nothing is written, the edge keeps the pair published before, and the hook fails (on a first install, the install). An unchanged pair is not written again |
| In `edge.namespace`: NetworkPolicies `<release>-default-deny` and `<release>-edge` (with `networkPolicy.cilium` also a CiliumNetworkPolicy) | the namespace is not a plane namespace, so the release brings its default deny: nothing in or out for every pod. The edge's own policy opens its TLS port and no egress: with `networkPolicy.cilium` to the world and the node entities and to no pod; without it by a rule that names the port and no peer, which admits every source |
| NetworkPolicies in the release namespace, one per component | the signer to OpenBao and NATS, the services to Cassandra and NATS, the storage service to the engine, the publisher Job to OpenBao, the signer and (with `networkPolicy.cilium`, by a CiliumNetworkPolicy to the `kube-apiserver` entity; otherwise through the umbrella's `networkPolicy.kubeApi` lane) the Kubernetes API, the retrieval service to the issuers it fetches from. Inside the namespace they narrow nothing while the umbrella's intra-plane lane is on (the default); they bind for traffic from outside it and in a zone that turns that lane off |
| CronJob `<release>-renew` | renews the release's own OpenBao token once a day (`tokenRenewal.schedule`), so the wallet does not depend on umbrella upgrades to stay alive |
| PeerAuthentications (with `mesh.enabled`) | STRICT for the signer, the storage and the retrieval services (and the sd-jwt-service with `presentationVerify.enabled`); the edge is outside the mesh |
| AuthorizationPolicies `allow-<release>-…` (with `mesh.enabled`) | the release's pairs under the zone's mesh default deny, each caller by its SPIFFE identity and each rule by port: the publisher Job and the retrieval service to the signer, the storage service to the engine, the signer, the key and renewal Jobs and the publisher Job to OpenBao, the three services to NATS, the storage and retrieval services to Cassandra. Three of them select pods of other releases (the zone's OpenBao server, the backbone's NATS and Cassandra). No rule names the edge, and none admits the storage and retrieval APIs. With `presentationVerify.enabled` also the signer to the sd-jwt-service, and `presentationVerify.callers` to the signer |
| ConfigMap `<release>-signer-openbao` and the signer pod's `openbao-list` container (with `mesh.enabled`) | nginx on the pod's loopback between the engine and OpenBao: it rewrites the HTTP method `LIST`, which a mesh sidecar answers with 400, to `GET ?list=true`, which OpenBao answers the same way, and passes every other request as it came, with no size limit of its own and nothing buffered to a file |
| ServiceAccounts, one per component | the pods' identities in the release namespace (`spiffe://<trust domain>/ns/<namespace>/sa/<release>-<component>`); no token mounted, but by the publisher's pod. The edge's account is in `edge.namespace` and has no mesh identity |

## Values

| Key | Meaning | Default |
|---|---|---|
| `tenant.id` | the organisation's short name: the W-Stack tenant id and the `ztd.facis.io/tenant` label | required |
| `tenant.host` | the DNS name of the DID document: the DID is `did:web:<host>`, served at `https://<host>/.well-known/did.json` | required |
| `tenant.key` | the transit key the document lists | `wallet-<id>` |
| `tenant.transitMount` | the transit engine holding it: the one the umbrella's bootstrap created for this release's service token | `ocm/<id>` |
| `images.<signer\|vaultPlugin\|storage\|retrieval\|sdjwt\|logRedact\|edge\|hook\|publisher>.repository`, `.digest` | every image by digest only (`sdjwt` and `logRedact` only with `presentationVerify.enabled`); `edge` (nginx) also runs the signer's `LIST` translator under the mesh, whose probes need `sh` and `nc` in the image; `publisher` is a Python 3 (standard library only) | repositories set, digests empty |
| `openbao.address` | the zone's OpenBao; with `mesh.enabled` it must be `http://` and name the Service, not an address (the mesh carries the call as mutual TLS; an OpenBao outside the zone's mesh is not supported on a meshed zone) | `http://ztd-openbao.ztd-mgmt.svc:8200` |
| `openbao.existingSecret`, `openbao.secretKey` | the Secret the bootstrap wrote for the matching `serviceTokens` entry (`ztd-openbao-<name>`) and its key | required, `openbao-token` |
| `backbone.natsUrl`, `backbone.cassandraHosts`, `backbone.keyspace`, `backbone.credentialsSecret` | the zone's stores; the Secret (`username`, `password`) for a Cassandra with authentication on, empty for the backbone's default | `nats://ocm-nats:4222`, `ocm-cassandra:9042`, `ocm`, empty |
| `messaging.prefix` | the NATS subject prefix: `<prefix>.offering`, `<prefix>.storage`, `<prefix>.signer` | `tenant.id` |
| `edge.namespace` | the edge's namespace: not the release namespace or a system namespace, no plane, mesh or admission label (the chart refuses each); it exists before the install (the chart does not create it), and the release lays a default deny over every pod in it | `ztd-wallet` |
| `edge.serviceOnly` | render the edge's Service and its namespace's network policies and nothing else: the first step on a zone, which gives the address the DNS record and the certificate are made for. Refused on a wallet that is already installed, where it would remove everything else | `false` |
| `edge.service.type`, `.nodePort`, `.loadBalancerIP`, `.externalTrafficPolicy`, `.annotations` | how the world reaches the document: LoadBalancer where the zone has one, NodePort or ClusterIP on kind | `ClusterIP` |
| `edge.tls.existingSecret` | the `kubernetes.io/tls` Secret for `tenant.host`, in `edge.namespace`; the chart issues no certificate, and nginx does not start without it | required |
| `retrieval.trustedCAConfigMap` | a ConfigMap whose `ca.crt` the retrieval service trusts besides the system roots (the zone's CA while certificates are self-issued) | empty |
| `retrieval.country`, `retrieval.region`, `retrieval.disableTLS` | the W-Stack's locality fields; the upstream's development switch, off | `DE`, `EU`, `false` |
| `mesh.enabled` | for a zone whose `mesh.mode` is `sidecar`: render the PeerAuthentications, the allow rules and the signer's `LIST` translator, and annotate every pod of the release namespace for a native sidecar (the key, renewal and publisher Jobs complete with theirs). Left off on such a zone, the lane's calls are refused by the mesh default deny | `false` |
| `trustDomain` | the zone's SPIFFE trust domain (`zone.trustDomain`), which the allow rules name each caller under; required with `mesh.enabled` | empty |
| `identity.spireManagedIdentity` | the `spiffe.io/spire-managed-identity` label on every pod of the release namespace (never on the edge's); must stay on with `mesh.enabled` | `true` |
| `networkPolicy.kubeApi.ports` | the API server's port behind the `kubernetes` Service (the zone's `networkPolicy.kubeApi.ports`): with `cilium` the publisher's lane to the API server opens 443 and these ports only | `[6443]` (kind); `[443]` on zone B |
| `networkPolicy.enabled`, `.cilium`, `.openbaoSelector`, `.edgeIngress.{cidrs,inCluster}`, `.issuerEgress.{cidrs,port,peers}` | the lane's policies; `cilium` adds the node entities a LoadBalancer's traffic arrives from, renders a narrowed `edgeIngress.cidrs` as a CIDR set and opens the publisher's lane to the Kubernetes API; an empty `edgeIngress.cidrs`, the default, admits the world to the public TLS port without naming an address (a narrowed list is addresses in a policy, which the repository's address check refuses: a zone that sets it records why); `edgeIngress.inCluster` names pods admitted over the cluster network (kind, where a pod resolves the DID through the edge's Service); `peers` and `inCluster` are NetworkPolicyPeer objects; an empty `openbaoSelector` is refused | `true`, `false`, `{app.kubernetes.io/name: openbao, component: server}`, empty, none |
| `presentationVerify.enabled`, `.callers`, `.statusListEgress` | the signer's presentation verification and the sd-jwt-service behind it; the callers of the signer from outside the release, each `{namespace, serviceAccount, podLabels}`; the egress rules (`{to, ports}`) to the status lists credentials name. See [Presentation verification](#presentation-verification) | `false`, none, none |
| `tokenRenewal.schedule` | when the renewal CronJob runs | `17 3 * * *` |
| `hooks.weight` | the key Job's hook weight; the publisher Job runs one step later, both inside the platform band 40–59, so 40 to 58 | `45` |
| `logLevel`, `resources.*` | logging and sizing (`resources.edge` also sizes the `LIST` translator) | `info`, see `values.yaml` |

The pinned digests the proof installs are in `scripts/tools/pins.env` (`OCM_*_IMAGE`, and
`PYTHON_IMAGE` for the publisher); a zone file copies them.

## Presentation verification

Off by default. With `presentationVerify.enabled` the release runs the W-Stack's `sd-jwt-service`
1.2.14 as `<release>-sdjwt` (Service port 3000) and points the signer at it
(`SDJWT_SERVICE_URL=http://<release>-sdjwt.<namespace>.svc:3000`): the signer's
`POST /v1/presentation/verify` forwards a `dc+sd-jwt` presentation to its `/verify` and answers with
the result. Its pairs, each as a NetworkPolicy and, under the mesh, as an AuthorizationPolicy:

- **signer to sd-jwt-service** on 3000 (egress of the signer's pod, ingress of the service's; the
  allow rule `allow-<release>-signer-to-sdjwt` admits `<trustDomain>/ns/<namespace>/sa/<release>-signer`).
- **callers to the signer** on 8080: each entry of `presentationVerify.callers` is one peer of an
  extra ingress rule of the signer's policy (`namespaceSelector` on
  `kubernetes.io/metadata.name: <namespace>` and `podSelector` on its `podLabels`) and, under the
  mesh, one principal `<trustDomain>/ns/<namespace>/sa/<serviceAccount>` in
  `allow-<release>-to-signer`. The port also serves the signer's other endpoints, signing with the
  tenant's key included. It is declared as plain TCP (`appProtocol: tcp`, for the publisher's Host
  header), so the signer's sidecar cannot match a method or a path, and the NetworkPolicy works by
  port: a caller is trusted with all of them. The caller's own egress to the signer is its
  release's to open.

The sd-jwt-service fetches the status list a credential names (`status.status_list.uri`, an HTTP
GET with `Accept: application/statuslist+jwt`). `presentationVerify.statusListEgress` lists the
egress rules that allow it, each with its peers and its ports; empty, the default, the service
reaches only the cluster resolver, and every presentation whose credential names a status list
fails (the verification service records `wstack-unavailable`). The chart refuses a peer with an
empty selector, an `ipBlock` of `/0` and a port entry without a port. The status list's release
must admit the sd-jwt-service as well: its NetworkPolicy ingress (for the status-list chart,
`networkPolicy.ingressFrom` with the pod labels `app.kubernetes.io/name: ocm-wallet`,
`app.kubernetes.io/instance: <release>`, `app.kubernetes.io/component: sdjwt`) and, under the mesh,
an allow rule that admits `<trustDomain>/ns/<namespace>/sa/<release>-sdjwt` (the status-list
chart's `readers`). An `https` status list outside the mesh also needs the zone's egress route.
Neither the signer 2.3.9 nor sd-jwt-service 1.2.14 puts a timeout on its own fetch: a status list
that does not answer holds both until the connection gives up, after the verification service
stopped waiting.

What sd-jwt-service 1.2.14 checks, read from its code, and what it does not:

- It verifies the issuer's signature with the `jwk` the credential's JWT header carries (a `kid`
  naming a DID would be resolved through its `DID_RESOLVER`, which the chart leaves at the image's
  placeholder, so such a credential is refused). Any key is accepted: whether the issuer is one to
  trust is for the caller to check.
- It checks `exp` (and `iat`, `nbf`), and the status list: its JWT signature, verified the same way,
  and that the credential's entry in it is 0 (valid).
- With `verifyKeyBinding` it compares the key-binding JWT's `nonce` and `aud` with the request's.
- It does not verify the key-binding JWT's signature, its `sd_hash` or the requested claims: it
  calls `verify(sdjwt, requiredKeys, verifyKeyBinding)` on `@sd-jwt/core` 0.19, whose signature is
  `verify(sdjwt, {requiredClaimKeys, keyBindingNonce})`, so the library sees neither the claim keys
  nor a nonce and skips both checks. A caller that needs the holder's proof of possession checks it
  itself.

The signer 2.3.9 prints every presentation it verifies to its output (a `println` in
`verifySdJwt`). With `presentationVerify.enabled` the signer therefore runs under the demonstrator's
log redactor (`images.logRedact`, built from `cmd/log-redact`): an init container copies it into an
`emptyDir` volume, and the signer's container runs `/redact/log-redact run -- /opt/signer`, which
passes signals and the exit status through. Of the signer's output it passes on only the records of
its zap log (one JSON object a line, valid JSON and valid UTF-8, its `level` first, one of zap's
levels), and of each only the fields `level`, `ts`, `logger`, `caller`, `msg`, `error` and
`operation`, written anew in that order: no byte of the line read is passed on as it came, a field
written twice is passed on by the value a JSON reader takes, and every other field is left out. In
the fields passed on (all but `level`) every IP address is replaced by `<address>` and a text over
1024 bytes is cut and marked ` [cut]`. A record is dropped whole when one of those fields is not a text, holds U+FFFD (what a JSON reader
puts for half a surrogate pair), or holds a part of a credential: base64url of a JSON object with a
member (a JWS's protected header or payload) or of an SD-JWT disclosure (a JSON array that starts
with its salt: a text of any length or null, or a number, true, false, an empty object or an array
holding no array followed by the start of the name as a text; a salt that is an object with a member
counts as one). Either is found wherever it starts, glued to other characters or not, whole or cut
short (a compact JWS, the `protected` or `payload` member of one in JSON, a disclosure after its
`~`), or base64-encoded again (either alphabet, up to twice). A run of either alphabet is read from
8 characters: one of 7 or fewer, on its own, passes. A member is a name, empty or not, in any
script, with no raw control character, followed by its colon after a `{`; a name is read up to 64
bytes (JSON escapes included), and one that runs on past that counts unread. The object around it is
not read, so one of any length or depth, cut short or not valid JSON after the name, counts. In
samples of 200,000 random strings of each kind and length, 6 to 7 in 10,000 base64url strings and
about 2 in 10,000 base58 strings of 512 characters read as one, and their record is dropped; under 1
in 10,000 of 128 characters, at most 1 in 200,000 of 48, and no hexadecimal string of 48, 128 or 512
characters.
Every other line is dropped: what the signer prints of a presentation or a credential (its
credential verification prints what it is given as is, over several lines if it holds newlines), and
Go's own output (its standard log, a panic and its goroutine stacks). Each run of lines dropped is
counted by one line, `[log-redact: N line(s) removed]`, written as soon as no more output is waiting
(the signer logs nothing after a verification), so a run written in several writes may be counted in
parts. A record the signer writes at the same moment as a printout, landing inside one of its lines,
is dropped with it. A line of a printout made to look like a record passes as a record does: only
those fields, and only with no part of a credential in them, so a claim written there as plain text
(`"msg":"given_name: Erika"`) or cut into pieces would pass. The signer's other fields (`namespace`,
`group`, `key`, `version` and the like) are left out of its log. A line over 1 MiB is not read: it
is skipped up to its newline and counted as one line removed. Each line is judged in time linear in
its length. Its image is the demonstrator's own, built and signed with the release
(`deployment/docker/log-redact`); `images.logRedact.digest` is the
digest the release lists for it.
The sd-jwt-service logs counts and its error messages, not the presentation, and runs without the
redactor. The plain signer does not act on SIGTERM; it is killed at the end of the pod's grace
period, under the redactor as without it.

## How it behaves

- **The public document is a published copy.** The edge serves files, not the signer: the
  publisher Job writes them after every install and upgrade, once it has checked them against the
  engine's public keys, and the kubelet brings a new pair to the edge within its sync period (about
  a minute after the install returns). A publication that fails leaves the pair that was there.
  `kubectl -n ztd-mgmt logs job/<release>-publisher` says what was published or why not.
- **The DID document is the engine.** The signer lists every key of the transit engine named in
  the request headers as a verification method, so one engine is one identity. The umbrella's
  bootstrap creates the engine and the token per `serviceTokens` entry
  ([Secrets, service tokens](../../../docs/secrets.md#service-tokens)); the key Job creates the
  key. The document has no `service` section: the W-Stack fills it from a TSA policy the
  demonstrator does not run.
- **Keys never leave OpenBao.** The token's policy denies export and the per-key configuration,
  so the key the Job created cannot be made exportable later; the Job refuses an exportable key
  it finds.
- **Restarts.** Wallet pods and upgrades keep key, DID and credentials. A Cassandra restart keeps
  the credentials. An OpenBao restart seals the store: until `scripts/secrets/unseal.sh` runs the
  signer cannot sign and a publication is refused, while the edge keeps serving the published
  pair; afterwards the wallet recovers by itself. `helm uninstall` leaves the key in OpenBao and
  the credentials on the backbone's claim; a reinstall from the same values serves the same
  document.
- **A new token or certificate needs a pod restart.** The engine reads its token at start and nginx
  its certificate: after the token is re-issued (Secrets, recovery),
  `kubectl -n ztd-mgmt rollout restart deployment -l app.kubernetes.io/instance=<release>`; after
  the TLS Secret is replaced, the same in `ztd-wallet`.
- **TLS and names are the zone's.** The chart serves what it is given: the certificate Secret and,
  on a real zone, the public DNS record for `tenant.host`. The proof stands both in with a test CA
  and a CoreDNS rewrite.

## Proving it

Under a zone's mesh: `scripts/verify-ocm-wallet/mesh.sh`, on a kind zone installed by the zone
installer ([record](../../../docs/evidences/ocm-wallet-mesh-kind-2026-12-07/README.md)); it is run by
hand, not by CI. Without the mesh:

`scripts/verify-ocm-wallet/verify.sh` installs the umbrella with two service tokens, the backbone
and two wallets on a throwaway kind cluster and checks the token boundaries, the documents (id,
one key, the key's RFC 7638 thumbprint against the transit public key), the edge's Service installed alone, the
edge's isolation and who may write its documents, the resolution of the other wallet's DID by a
management-plane pod, a data-plane pod refused by the stores, a stored credential, the restarts (pods, Cassandra; OpenBao
sealed, with the published pair still served and a publication refused) and the reinstall.
`scripts/verify-ocm-wallet/publish_test.py` covers what the publisher checks before it writes. The CI
workflow `OCM wallet lane` runs it on every change to the lane and publishes the records.
