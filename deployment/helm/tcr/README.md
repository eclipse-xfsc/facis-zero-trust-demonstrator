# Trust Content Resolver (TCR)

The zone's TRAIN Trust Content Resolver: Eclipse XFSC
[train/trusted-content-resolver](https://gitlab.eclipse.org/eclipse/xfsc/train/trusted-content-resolver)
1.0.5, built in this repository from upstream source with its dependencies raised to fixed releases
([deployment/docker/tcr](../../../deployment/docker/tcr/Dockerfile)), by digest. It runs in the
management plane as release `ztd-tcr` and answers `POST /tcr/v1/resolve`: it walks each trust-scheme
pointer's `_scheme._trust` PTR and URI records in DNS, validating DNSSEC itself, to the framework's
DIDs, resolves each `did:web`, fetches and verifies the trust-list credential its document names, and
returns the entry published under the request's `issuer`. The attested-channel gateway's TRAIN check
([TRAIN resolution at the handshake](../../../docs/train-resolve.md)) asks it over the umbrella's lane
`atls-gateway-to-tcr` ([docs/umbrella-chart.md](../../../docs/umbrella-chart.md)), whose destination this
chart's pods are (label `app.kubernetes.io/name=tcr`, service account `tcr`, Service `tcr` on `port`,
ClusterIP only, no ingress). The API is plain HTTP on the pod, under mesh mutual TLS between the two
sidecars (`<name>` PeerAuthentication STRICT); the gateway's `train.tcr` is
`http://tcr.<namespace>.svc.cluster.local:<port>`.

One pod, one container, `tcr`, configured whole through `SPRING_APPLICATION_JSON` from the ConfigMap
`<name>` (upstream's own chart does the same). The chart sets what the TCR needs and closes what it
does not: Spring Cloud Kubernetes off (no API token in the pod), the actuator reduced to `health`
without details (upstream exposes every endpoint, the environment's values included), logs to stdout
only.

**DID resolution.** The TCR runs the Universal Resolver in process (`tcr.did.base-uri=local`) with one
driver: the Universal Resolver's own HTTP driver with a URL template, no driver service. A `did:web`
whose method-specific identifier is a bare host name (`did:web:tspa.facis.cloud`) is fetched by the
TCR itself as `https://<host>/.well-known/did.json`, under the JVM's CA bundle; the pattern admits host
name characters only, so a DID cannot steer the URL, and a redirect is refused, not followed (the
image's patch 0002), so the document comes from that URL or not at all. A `did:web` with a port or a path, and every other
method, matches no driver and is not resolved: the answer carries the DID's error and the gateway
refuses. The zone's TRAIN DID, `did:web:tspa.facis.cloud`, is a host-only `did:web`. A document
whose `id` is not the DID asked for is refused (patch 0002), so a host cannot pass off another DID's
document, and its keys, as its own.

Readiness is `/actuator/health`. The container runs as UID 65532 with a read-only root filesystem, no
capabilities, no privilege escalation and the runtime's seccomp profile; the TCR's scratch space is an
`emptyDir` on `/tmp`.

**DNSSEC.** The TCR validates every answer itself (dnsjava's `ValidatingResolver`) from
`dns.rootAnchors`, IANA's root DS records for KSK-2017 and KSK-2024. Its built-in fallback holds
KSK-2017 only, which no longer signs the root's key set: with it alone every lookup fails. The
resolvers it asks (`dns.hosts`, required) must return the signatures; kind's cluster DNS drops them.
A bogus answer is no answer; an answer from an unsigned zone is taken as insecure, not refused
(upstream behaviour): a trust-scheme pointer under an unsigned zone is therefore not authenticated,
and the deployment relies on `trust.facis.cloud` being signed. The API answers a pointer with no DIDs the same way whether the zone proved the
records absent or the answer did not validate: the gateway refuses both as `CHAN-ZONE-UNKNOWN`.

| Value | Meaning |
|---|---|
| `name` | the Deployment and ConfigMap name, `ztd-…` (the zone's naming rule) |
| `image.repository`, `image.digest` | the TCR image built here (`deployment/docker/tcr`), by digest only (required) |
| `port` | the API's port, the Service port |
| `dns.hosts` | the resolvers asked, by address (required); they must return DNSSEC records |
| `dns.timeoutMs` | per query; a cold resolution walks the chain from the root |
| `dns.rootAnchors` | the root zone's trust anchors, DS records in zone-file form |
| `cacheTimeout` | how long a DID document and a trust list are kept; keep it below the gateway's `train.ttlSeconds` |
| `logLevel` | the TCR's log level (`DEBUG` logs every DNS answer and the HTTP exchanges) |
| `podAnnotations`, `nodeSelector`, `resources` | as in the other workload charts |

## Egress

The TCR reaches outside the zone: the `dns.hosts` resolvers (UDP and TCP 53), and HTTPS to every
`did:web` host, every trust-list and credential URL a DID document names, and the JSON-LD contexts the
credential cites. With `egress.httpsHosts` set, the chart renders a CiliumNetworkPolicy that opens
HTTPS (443) to those names only (`toFQDNs` for the addresses; exact names, wildcards refused). Shared hosting serves other names at those addresses, so the TLS server name is held to the list by the mesh: a ServiceEntry for the hosts and a Sidecar in `REGISTRY_ONLY` mode, the sidecar being the L7 owner (Cilium L7 rules are refused in plane namespaces) and sends the pod's DNS
to `egress.dns` through Cilium's DNS proxy, which `toFQDNs` needs. A host served from the same
cluster is reached at its pods, not its name (Cilium translates the Service's public address at
connect): `egress.endpoints` opens those pods ({namespace, non-empty podSelector, one port}), and their namespace must admit the TCR. Empty
`httpsHosts` renders nothing and leaves the TCR to the namespace's egress.

On zone B (2 Dec 2026) the list is `tspa.facis.cloud` (in-cluster, `ztd-train/tspa-public:8443`) and the
context hosts the TSPA's credentials cite: `www.w3.org`, `w3id.org`, `w3c.github.io`,
`digitalbazaar.github.io` (where `w3id.org` redirects) and `identity.foundation`. The contexts are
fetched at run time; bundling them in the image would drop the last five.

## Not here yet

- **Scan.** The image is built here, so the CI image gate scans it like every image in
  `deployment/docker`. Upstream's published 1.0.5 image (13 CRITICAL, 77 HIGH on 2 Dec 2026, among
  them dnsjava 3.5.3's CVE-2024-25638 DNSSEC validation bypass) is no longer used:
  [docs/evidences/tcr-source-build-2026-12-02](../../../docs/evidences/tcr-source-build-2026-12-02/README.md).
- **Admission.** The management plane carries no admission label; an admission-labelled namespace
  would need the image's digest on the allow-list.
- **The pointer.** Live since 2 Dec 2026: `_scheme._trust.zone-{a,b}.trust.facis.cloud` PTR to
  `_scheme._trust.trust.facis.cloud`, whose URI record names `did:web:tspa.facis.cloud`; that DID
  document's `gx-trust-list-issuer` service names the credential, whose `trustlistURI` is public.
  A resolution through zone B's pointer returns the list with `didVerified` and `vcVerified` true
  (with the libsodium runtime, `deployment/docker/tcr`).

## From the zone file

The zone installer installs this chart as release `ztd-tcr` when the zone file sets `tcr.install`
(`scripts/install-zone/install.sh`; zone A's and zone B's files do), into `tcr.namespace`, which it
requires to be the management plane's namespace (the lane `atls-gateway-to-tcr` ends there), before the
attested gateway, with `tcr.values` as the values. Where `tcr.values` gives no `dns.hosts`, the installer
gives the cluster DNS Service's address (`kube-system/kube-dns`, read from the zone's cluster), so that no
cluster address is kept in the zone file. While it installs the resolver, a gateway whose `train` check is
on must ask it at `http://tcr.<tcr.namespace>.svc.cluster.local:<port>`; the installer refuses another
origin (`scripts/install-zone/tcr_test.sh`). `ci/values.yaml` is a
render-only placeholder (a zero digest, a documentation address as resolver); `ci/refused/` holds the values the chart
refuses.
