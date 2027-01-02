# Workload identity

Every workload of a zone proves who it is with an X.509 SVID that SPIRE issues, and the service
mesh uses that SVID, and nothing else, for its mutual TLS. The zones are the participant clusters
(and the local kind cluster); the IONOS demonstrator cluster runs no SPIRE, and its ambient mesh takes
its identities from istiod's CA ([ADR-0018](adr/0018-service-mesh-on-the-demonstrator-cluster.md),
"Another CNI" below). This page describes the identity path as
the repository installs it: where its parts live and why, how the zone's trust domain is named, how
a workload is registered, which network openings the two control planes need under the default
deny, the contract between the SPIRE agent and the mesh proxy, and how to check on a live cluster
that an identity is SPIRE's. [ADR-0009](adr/0009-service-mesh-mode-istio-sidecar-with-cilium.md)
records why the mesh runs in sidecar mode; `scripts/verify-mesh-identity/verify.sh` is the executed
proof, on the kind cluster or a participant cluster, and `scripts/verify-mesh-identity/README.md` says what a run
shows.

## The identity path

```
SPIRE server ◄── agent (DaemonSet, host network) ──► kubelet (localhost): attests the pod
(spire-system)        │ Workload API socket
     ▲                ▼
     │      SPIFFE CSI driver ── read-only volume csi.spiffe.io ──► istio-proxy of the pod
controller-manager                                                 (native sidecar)
  reconciles the ClusterSPIFFEID                                   │ SDS: "default", "ROOTCA"
  into entries on the server                                       ▼
                                                     mesh mTLS with the SPIRE SVID, STRICT
istiod (istio-system): configuration (xDS) and injection only, never a workload certificate
```

1. A pod that carries `spiffe.io/spire-managed-identity: "true"` in a plane namespace is selected by
   the zone's `ClusterSPIFFEID`; the SPIRE controller-manager writes a registration entry for it on
   the SPIRE server.
2. The injected proxy mounts the SPIFFE CSI driver's volume, which carries the SPIRE agent's
   Workload API socket. The agent attests the calling pod through the kubelet and, when an entry
   matches, serves its SVID and the trust bundle over the Envoy SDS API.
3. The proxy uses that certificate for every mesh connection. The mesh-wide `PeerAuthentication`
   is `STRICT`, so a proxy without a certificate can neither reach a peer nor be reached.

## Where the control planes live

Both control planes are management-plane namespaces of the umbrella chart, created through
`planes.extra` with `mesh: false`: `spire-system` holds the SPIRE server, the controller-manager,
the agents and the CSI driver; `istio-system` holds istiod and the Istio CNI node agent. They get
the plane label, the default deny and the baseline lanes, and no injection label, so no SPIRE or
mesh control-plane pod receives a sidecar; the umbrella's verification job fails the release if
either carries one.

The reason is the test the [architecture](architecture.md) uses for the management plane: whether
reaching a component grants the ability to alter what the system runs, trusts or holds. The SPIRE
server issues every identity of the zone, and istiod pushes the configuration of every proxy; both
pass that test. A separate namespace for each keeps the openings each one needs (below) scoped to
it, instead of applying them to every management component in `ztd-mgmt`. `istio-system` keeps its
name because Istio's mesh root namespace, and with it the mesh-wide `PeerAuthentication`, lives
there by convention.

## The trust domain

Each zone is its own SPIFFE trust domain; zones never federate. The **trust domain of a zone is a
name under the DNS zone delegated to the trust framework, one per zone** (`zone-a.<zone>`,
`zone-b.<zone>`): the delegated zone is the one the trust framework already requires as a
precondition, in which the trust-list pointers and the connector's `did:web` identifier are
published. One delegation, one owner, no second delegation requested for the trust domains. The
trust domain itself is never resolved; only the trust framework's records are.

| Zone | `zone.trustDomain` |
|---|---|
| kind (local proof) | `kind.facis-ztd.local`, the local fixture zone the trust-list verification uses; a `.local` name is acceptable here and nowhere else |
| zone A, zone B | `zone-a.trust.facis.cloud` and `zone-b.trust.facis.cloud`, under the delegated trust-framework zone `trust.facis.cloud`; both zones re-installed on these names on 2 December 2026 |
| zone A, zone B (until 2 December 2026) | `zone-a.trust.invalid` and `zone-b.trust.invalid`: interim names, so that SPIRE and the mesh could be installed and proven on the participant clusters before the delegation landed. `.invalid` is reserved and can never resolve or be delegated. Evidence recorded on these names is not acceptance evidence |
| IONOS | `ionos.trust.invalid`, interim: istiod's mesh trust domain, without SPIRE ([ADR-0018](adr/0018-service-mesh-on-the-demonstrator-cluster.md)); not federated with the zones, replaced when the final trust domains are decided |

`zone.trustDomain` is a zone fact with no default; the umbrella's schema requires it wherever
`mesh.mode` is not `none`. The zone installer passes the same value to SPIRE
(`global.spire.trustDomain`) and to the mesh (`meshConfig.trustDomain`), so the three cannot
disagree (on the IONOS cluster, which runs no SPIRE, to the mesh alone); a mismatch would otherwise fail only at the first mTLS handshake. **The name is fixed at
install:** it is baked into the SPIRE server's root CA, so changing it means reinstalling SPIRE and
reissuing every identity. That is why a zone installed on an interim name is re-installed (a new
SPIRE CA, new SVIDs) when the final name is confirmed. The `spiffe://zone-a…` examples in the attested
channel documentation and in test fixtures are illustrative.

## Registration

The `zone-policy` chart renders one `ClusterSPIFFEID`, `plane-workloads`:

| Field | Value |
|---|---|
| SPIFFE ID | `spiffe://<trust domain>/ns/<namespace>/sa/<service account>` |
| pod selector | `spiffe.io/spire-managed-identity: "true"` |
| namespace selector | the umbrella's plane label `ztd.facis.io/plane` exists |

The label, not the namespace alone, is the switch: a pod without it gets no entry, no SVID and,
under STRICT, no mesh connection, even in a meshed plane namespace. The demonstrator workloads'
charts set the label on their pods. The registration is a regular resource that the
controller-manager reconciles, never a hook job: a workload waiting for an entry that a hook
creates would make `helm install --wait` time out ([umbrella chart](umbrella-chart.md#the-hook-weight-scheme)).
The SPIRE chart's own registrations (one of which would give every pod an identity) are switched
off in its values file. No registration exists for an ingress gateway, because none is installed:
the edge of the demonstrator is the Zero Trust Connector.

### Declared workloads and the registration inventory

A **declared workload** is a workload that holds a SPIFFE certificate and runs in a plane namespace
(one with the label `ztd.facis.io/plane`). The **registration inventory** is the set of
registration entries on the SPIRE server. Nothing is declared by a written list or by what the
charts render: the declaration is the identity itself, where the registration rule allows it, and
both sides are read from the live zone, by SPIFFE ID.

The section `registration-inventory` of the proof (section 14 of a record, see
[what a run of the proof shows](#what-a-run-of-the-proof-shows)) compares the two in both
directions. It reads the entries once (`spire-server entry show`), then the pods once: every pod of
a plane namespace, and every pod of any other namespace that has an `istio-proxy` container or a
`csi.spiffe.io` volume, so that a certificate outside a plane cannot hide. The certificate in use is
read from a meshed pod's proxy (`istioctl proxy-config secret`, its `default` secret) and from an
unmeshed pod's Workload API client over the mounted socket (`spire-agent api fetch x509`). A reader
that ran and failed (the read errors or times out) is a failed check of its own, never taken for a
pod without a certificate, unless the pod, looked up again by name and uid, no longer exists: it
was deleted after the listing, and its entry reads "without a certificate in use, the pod is gone";
a pod that is terminating with the reader's container stopped since is recorded as not running. A
reader whose container is not running reads nothing, as nothing is in use; a terminating pod is
read like any other while its reader runs, since its containers keep running through the grace
period. No value a pod's author chooses, such as a mount path, can shift which pod or reader a
read is recorded against. There is no floor on how many entries are matched: a zone whose entries nothing holds, or that
has none, passes. Each
entry is set next to the pod its `k8s:pod-uid` selector names and the certificate read from that
pod, with one outcome:

| Outcome | Condition | Fails the run |
|---|---|---|
| matched | the pod runs in a plane namespace with the identity label, and its certificate in use carries the entry's SPIFFE ID and chains to the SPIRE CA | no |
| entry without a certificate in use | the pod is gone (also when it was deleted between the listing and its read, checked by name and uid), or runs without a certificate the proof can read (its proxy or client answers that it holds none or is not running, or it has neither: not observable from outside) | no; the record names the reason (a read that failed is its own failed check) |
| entry outside a plane namespace | the entry's namespace carries no plane label | yes |
| entry not created by the registration rule | no `k8s:pod-uid` selector or a selector the rule does not write, a field the rule leaves unset (admin, downstream, DNS names, federation, hint, store, TTLs, expiry), a pod without the identity label, a parent other than the SPIRE agent of the pod's node, a SPIFFE ID other than `/ns/<namespace>/sa/<service account>` of that pod, or a namespace that cannot be told (no pod, no `k8s:ns` selector, an ID not of the template's shape) | yes |

Then, the other way round, every certificate read from the pods: a **certificate without an
entry** (no entry of its own pod lists its SPIFFE ID), a **certificate outside a plane namespace**,
or one that does not chain to the SPIRE CA fails the run, with its issuer printed. Two pods that
share a service account share a SPIFFE ID but have an entry each, so a certificate is matched to
the entry of its own pod, not to any entry with the same ID. Last, the record lists the **plane pods
without an identity**: every pod of a plane namespace from which no certificate was read, with its
labels, so that the record says in one place which plane workloads are outside the mesh (the
control planes' own pods, in the namespaces without the injection label, on one line). That list
fails nothing; STRICT and the admission policy own it. The secret store is a declared workload: the
release `ztd-openbao` is installed after `zone-policy`, so its server pod `ztd-mgmt/ztd-openbao-0`
carries the identity label and a proxy from its first start, and the record lists it as matched with
its SPIFFE ID (`…/ns/ztd-mgmt/sa/ztd-openbao`); two checks fail the run if it is not matched or if
any pod of that release is a plane pod without an identity. Its finished job pods (bootstrap,
verification) are gone to the reader, their entries ones without a certificate in use.

**Provenance.** An entry was created by the registration rule when its selector is the
`k8s:pod-uid` of a pod of a plane namespace that carries the identity label, its parent is the
SPIRE agent of the node that pod runs on (`/spire/agent/k8s_psat/<cluster>/<node uid>`), and its
SPIFFE ID is the rule's template for that pod's namespace and service account. The
controller-manager writes exactly that shape: one `k8s:pod-uid` selector per entry, no `k8s:ns` or
`k8s:sa` (a `k8s:ns` or `k8s:sa` selector that names another namespace or service account than the
pod's is reported), and none of the fields the `ClusterSPIFFEID` of `zone-policy` leaves unset:
`admin`, `downstream`, `dns_names`, `federates_with`, `hint`, `store_svid`, the X.509 and JWT TTLs
and `expires_at`. An entry that sets one of them, a downstream or admin entry above all, is
reported whatever its selectors and ID; a change to the `ClusterSPIFFEID` that sets one changes
this rule with it. An entry whose pod is gone is still checked for the template's shape of its
ID and for a parent that is the SPIRE agent of a node of the cluster. A `spire-server entry create` by hand that matched it
would be indistinguishable and harmless; any other hand-made entry is reported and fails the run.
Entries are never created by hand: a missing one is a missing label.

The proof's own pods (the label `app.kubernetes.io/part-of: verify-mesh-identity` that every fixture
carries, or a pod of `fixtures/stand-ins.yaml`) appear as matched and are marked `fixture`; on a participant zone kept after the run, the record of what
remains shows no stand-in entry and no stand-in certificate.

## The identity-band checks

`zone-policy` carries three post-install and post-upgrade Jobs in the `identity` band of the
hook-weight scheme (through a copy of the umbrella's hook helper). They only read, through the
Kubernetes API, and a failure fails the release:

| Job | Weight | Asserts |
|---|---|---|
| `server-healthy` | 20 | the SPIRE server's StatefulSet is Ready (its readiness probe is the server's health endpoint) and every agent is Ready |
| `trust-bundle-published` | 25 | the server has published its trust bundle (`spire-bundle`), and the controller-manager and the mesh both run with the zone's trust domain |
| `registrations-reconciled` | 30 | the controller-manager has reconciled the `ClusterSPIFFEID` with no entry or render failure, and every labelled pod of the plane namespaces past Pending (running, or finished, as a completed job's pod is) is selected, so its entry exists on the server |

**What the Jobs read.** The Jobs hold no SPIRE credential and never call the SPIRE server, so they
read Kubernetes objects that stand for the server's state: `server-healthy` reads the readiness of
the server's StatefulSet, which the server's own health endpoint drives through the readiness
probe, not the endpoint itself; `registrations-reconciled` reads the counters the controller-manager
writes into the `ClusterSPIFFEID` status after it has set the entries on the server, not the entries
themselves. On a zone with no labelled pod past Pending (a fresh install, before any workload),
`registrations-reconciled` has nothing to compare and passes on the absence of failures alone. The
entries themselves are read on the server by each run of the mesh identity proof
(`spire-server entry show`, in the record a run writes; see `scripts/verify-mesh-identity/README.md`).

## Openings under the default deny

The control planes sit under the same default deny as every plane namespace. These openings are
added, each only when the zone file enables it, and nothing else opens toward `spire-system` or
`istio-system`. They are declared openings of the network baseline, entries of the
cluster-administration class of the connector bypass list, listed beside the DNS bypass in the
[architecture](architecture.md#declared-openings-of-the-network-baseline); they are not rows of the
allow matrix. The first is the one whose source is pods — every pod of every plane namespace with
the mesh label, `ztd-mgmt` among them — and so a path from the data plane into the management
plane the allow matrix does not yet dispose; the architecture declares it and what is left to a
follow-up.

| Opening | Source | Destination | Port | Rendered as |
|---|---|---|---|---|
| `meshControlPlane` | every pod of a plane namespace with the mesh label | istiod | 15012 (xDS) | `NetworkPolicy` egress in each meshed namespace, ingress in `istio-system` |
| `controlPlaneWebhooks` | the API server: entities `kube-apiserver`, `host`, `remote-node`; where the zone names it, the provider's pod that relays the API server's calls (`fromEndpoints`; Gardener's `vpn-shoot` on zone A and zone B) | istiod's webhook; the controller-manager's webhook (in the SPIRE server pod) | 15017; 9443 | `CiliumNetworkPolicy` ingress in `istio-system` and `spire-system` |
| `identityServer` | the SPIRE agents on the host network: entities `host`, `remote-node` | the SPIRE server | 8081 | `CiliumNetworkPolicy` ingress in `spire-system` |
| `kubeApi` | every pod of a management-plane namespace | the API server: entity `kube-apiserver` | the API server's port (6443 on kind) | `CiliumNetworkPolicy` egress; required wherever `mesh.mode` is not `none` |

**Why by entity.** The API server and the host-networked agents are not pods, so a Kubernetes
`NetworkPolicy` cannot name them: a `podSelector` does not match them, and an `ipBlock` matches
node addresses under Cilium only with `policy-cidr-match-mode=nodes`, a cluster setting the client
clusters may not offer. Cilium names them as identities (entities). The proof showed one more fact:
a self-hosted API server runs on the host network of a control-plane node, and its calls into a pod
on another node arrive with that node's identity (`remote-node`; `host` on its own node), not as
`kube-apiserver`, which matches only the API server's own address. The webhook opening therefore
names the three entities, on the webhook port of the webhook pod only. The price is that any
host-networked endpoint of any node may open a connection to those two ports; every other port of
both control planes stays closed. A zone whose API server is managed outside its nodes can narrow
`networkPolicy.controlPlaneWebhooks.fromEntities` to `[kube-apiserver]` in its zone file. The
participant clusters of zone A and zone B (Gardener) showed the other case: the API server runs
outside the cluster and reaches in-cluster webhooks through the provider's `vpn-shoot` pod in
`kube-system`, which is not on the host network. On the provider's VXLAN tunnel its call arrives
as the `vpn-shoot` pod, also from another node: read with Hubble on both zones on 26 October 2026,
with istiod and the SPIRE server on a node other than `vpn-shoot`'s, every call to the two webhook
ports carried that pod's identity, none `remote-node` or `host` (a call from the webhook pod's own
node was not read then). Under the earlier masquerading native routing a call from another node
arrived as that node, and one from the webhook pod's own node as the `vpn-shoot` pod. No entity
names that pod, so without an opening for it the webhook times out. Their zone files therefore add `networkPolicy.controlPlaneWebhooks.fromEndpoints`
with that pod's namespace and labels (`app: vpn-shoot`, `type: tunnel`): the same two webhook
ports, opened to that one pod by identity; no workload lane admits a pod by address, and the lanes
are not widened to node addresses (on Cilium, the one address the chart admits is the kubelet probe
address of the parked ambient mode, rendered only in that mode; under the IONOS cluster's derogation,
below, the chart admits that probe address and the API server's addresses). Every Cilium rule sets
`enableDefaultDeny` false: it adds its lane and leaves the deny to the baseline's `default-deny`.

**Nothing else.** The sidecar reaches its agent over the mounted socket and the agent reaches the
kubelet over the host's loopback (the chart's `hostNetwork: auto` with `kubeletAddress.mode: auto`),
so neither needs an opening. A stand-in pod in a plane namespace reaches neither control plane on
any port but istiod's xDS port.

**Another CNI.** With a mesh and without Cilium (`cni.cilium.enabled: false`) the umbrella refuses
to render: the control planes cannot be opened under the default deny. A zone on another CNI needs
a declared derogation of the preferred stack, written with the client before the zone is
installed, with its own way of expressing these openings. The one declared is `cni.derogation:
calico-ambient` ([ADR-0018](adr/0018-service-mesh-on-the-demonstrator-cluster.md)): the IONOS
cluster, on the provider's Calico, runs the mesh in ambient mode **without SPIRE**, so it has no
identity control plane to open. Its mesh openings are Kubernetes NetworkPolicies by pod selector
(the webhook source pods and ztunnel to istiod, the node's network namespace SNAT-ed to one address
for the kubelet's probes, the API lane by address;
[Umbrella chart](umbrella-chart.md#the-declared-cni-derogation)), and its identities come from
istiod's CA. That cluster is the exception to every statement on this page that a mesh's identities
are SPIRE's; ZT-24, SRS § 5.1.2 and ZT-60 are declared not met there
([Specification changes](specifications.md)).

## The SDS contract

Istio's proxy asks the agent's SDS endpoint for fixed resource names: `default` for its workload
certificate and `ROOTCA` for its validation context. The agent's own defaults serve its own bundle
under `ROOTCA` and every bundle, federated ones included, under `ALL`. The `spire` release's values
file fixes the names as the contract with the mesh, so that every bundle is served under the name
the proxy asks for and federation would later change nothing:

| Agent value | Set to | Why |
|---|---|---|
| `spire-agent.sds.enabled` | `true` | the SDS endpoint is off by default |
| `defaultSVIDName` | `default` | the name the proxy asks for its workload certificate |
| `defaultAllBundlesName` | `ROOTCA` | the name the proxy asks for its validation context; served with every bundle, so federation later changes nothing |
| `defaultBundleName` | `null` (the string) | disables the own-bundle resource, which defaults to `ROOTCA`, so that no two resources answer one name |

**What a wrong name produces.** If the agent serves nothing under `ROOTCA` (the name changed on
either side), the proxy holds an SVID and no root bundle, and every handshake fails
certificate validation, a failure that looks like a trust-domain or namespace mistake. If it served
nothing under `default`, the proxy would hold no certificate at all and never become ready.
`istioctl proxy-config secret <pod>` shows either at once: both `default` and `ROOTCA` must be
`ACTIVE` (see [Troubleshooting](troubleshooting.md)). The proof reads the root bundle back from the
proxy, so a missing bundle cannot pass unnoticed.

## The proxy

The `istiod` release configures the mesh for SPIRE:

- **SPIRE as the only certificate source.** The `spire` injection template, added to the default
  templates mesh-wide rather than chosen per pod (so a workload does not leave it out by leaving out
  an annotation), turns the proxy's `workload-socket` volume into the CSI driver's read-only volume
  at `/var/run/secrets/workload-spiffe-uds`. When the proxy finds the agent's socket there, it takes its
  certificate (`default`) and its trust bundle (`ROOTCA`) over SDS and never asks istiod's CA.
- **No mesh proxy without the socket in a plane namespace.** istiod's CA cannot be switched off: it
  also signs istiod's own serving certificates (xDS on 15012, the webhooks on 15017), and with
  `ENABLE_CA_SERVER=false` istiod starts without them and its webhooks fail. A pod that named its
  own injection templates (`inject.istio.io/templates: sidecar`), overrode the `istio-proxy`
  container, or ran Istio's agent itself (the `proxyv2` image, `proxy sidecar`) under another
  container name with its own `istio-token` volume would get an agent without the socket, and that
  agent would take a certificate from istiod's CA. The `zone-policy` release therefore installs the
  admission policy `proxy-takes-spire-socket`: in every namespace with the plane label, a pod may
  not carry `inject.istio.io/templates`, and every mesh proxy of a pod must mount the
  `csi.spiffe.io` volume at `/var/run/secrets/workload-spiffe-uds`. A mesh proxy is any container,
  init container or ephemeral container named `istio-proxy`, running a proxy image (`proxyv2`, or an
  image the zone file names in `mesh.namespaceProxyImages`; recognised by its name, at any registry,
  tag or digest), or naming `pilot-agent` in its command or arguments; the injector's
  `istio-validation` init container, which only checks the traffic redirection, is exempt. Pod
  creation, pod updates and ephemeral containers are all checked.
- **What the policy does not cover, and why it holds anyway.** Outside the plane namespaces the
  policy does not apply, and istiod still injects a pod labelled `sidecar.istio.io/inject: "true"`
  there with the templates it names, but such a proxy cannot reach istiod's CA: the
  `meshControlPlane` opening admits the plane namespaces only. Inside a plane namespace, a program
  that bears none of the policy's marks (Istio's agent copied into another image under another
  name, or any other client of the CA API) can still call istiod's CA on 15012 with its pod's
  service-account token and obtain a certificate under istiod's root. No peer trusts that root:
  every proxy's `ROOTCA` is SPIRE's bundle only, so such a certificate opens no mesh connection.
  The proof shows it: a certificate signed with istiod's CA key for an enrolled pod's own SPIFFE
  ID is refused by a meshed peer, while that pod's SPIRE SVID is accepted (check
  `mesh-identity-issued-by-spire` of the proof, `scripts/verify-mesh-identity/README.md`). Closing the CA itself needs istiod's serving
  certificates from another issuer, left to a later change.
- **STRICT.** The mesh-wide `PeerAuthentication` `default` in `istio-system` is `STRICT`. A workload
  without an entry gets no certificate, so its proxy never becomes ready and, being a native
  sidecar, holds the application container back; any plaintext connection from its network
  namespace is refused by the peer. In the default permissive mode a peer would accept plaintext.
  A future plaintext exception is a namespaced `PeerAuthentication`, recorded per path. Mesh mTLS
  runs at TLS 1.3 at least (`meshConfig.meshMTLS.minProtocolVersion: TLSV1_3` in the `istiod`
  release, the security baseline of ADR 005; Istio's default is TLS 1.2): the proof shows a peer's
  proxy accepting a TLS 1.3 handshake with a SPIRE SVID and refusing one capped at TLS 1.2 (check
  `mesh-identity-issued-by-spire` of the proof, `scripts/verify-mesh-identity/README.md`).
- **Native sidecars.** `ENABLE_NATIVE_SIDECARS=true` in istiod injects the proxy as an init
  container with `restartPolicy: Always`: it starts before the application and stops after it, and
  Jobs end. This needs Kubernetes 1.33 or later; the umbrella refuses to render sidecar mode for a
  zone whose recorded `zone.kubernetesVersion` is older, and the proof asserts the live version.
- **The CNI plugin, chained.** The `istio-cni` release appends the Istio plugin to the CNI
  configuration Cilium wrote (`cni.chained: true`; Cilium runs with `cni.exclusive=false`), so no
  `istio-init` container needs elevated privileges. The plugin redirects the pod's traffic through
  its proxy; Cilium keeps enforcing the network policies.

### The capture rule

STRICT protects only the traffic that goes through the proxy, and which traffic does is decided by
the pod's capture annotations, which the CNI plugin reads to build its redirect rules. A registered
pod annotated `traffic.sidecar.istio.io/excludeInboundPorts: "8080"` has that port delivered
straight to the application: the peer's proxy never sees the connection, and an unregistered pod of
the same namespace reaches it in plaintext through the intra-plane lane. A pod could get the same
effect by switching the capture off (`sidecar.istio.io/interceptionMode: NONE`), by moving the
proxy's status port onto an application port (`status.sidecar.istio.io/port`, since the status port
is the one inbound port the injector excludes), or by having no proxy at all
(`sidecar.istio.io/inject: "false"`).

The admission policy `proxy-takes-spire-socket` therefore holds a third rule in every namespace
with the plane label. It cannot refuse the capture annotations' presence: the injector writes four
of them onto **every** pod it injects (`sidecar.istio.io/interceptionMode`,
`traffic.sidecar.istio.io/includeInboundPorts`, `excludeInboundPorts` and
`includeOutboundIPRanges`), from the pod's own value when the pod sets one and from the chart default
otherwise, and the policy runs after the injector, so a requested value and a written one look the
same. The rule is an equality with the injector's defaults instead:

- each of the four that the pod carries must equal its default: `REDIRECT`, `*`, the status port
  alone (`15020`, the `zone-policy` value `proxySocketPolicy.statusPort`, which must equal the
  `istiod` release's `global.proxy.statusPort`), and `*`;
- none of the annotations the injector writes only on request may be present:
  `traffic.sidecar.istio.io/excludeOutboundIPRanges`, `includeOutboundPorts`,
  `excludeOutboundPorts`, `excludeInterfaces`, `kubevirtInterfaces` and
  `istio.io/reroute-virtual-interfaces`;
- nor those that move or replace the capture or the proxy: `status.sidecar.istio.io/port`;
  `proxy.istio.io/config`, which can point the proxy at another discovery server;
  `sidecar.istio.io/proxyImage`, which swaps the proxy's image; `sidecar.istio.io/bootstrapOverride`,
  which replaces Envoy's bootstrap; `sidecar.istio.io/userVolume` and `userVolumeMount`, which mount
  the pod's own volumes into the proxy; and `proxy.istio.io/overrides`, which the injector writes
  when the pod brings its own container named `istio-proxy` and merges it over the injected proxy,
  the pod's image, environment and mounts winning. The injector writes none of these on a pod that
  does not ask for them;
- nor, in a namespace with the injection label (`istio-injection` or `istio.io/rev`), the injection
  opt-out `sidecar.istio.io/inject`, as an annotation or a label and whatever its value: a pod
  without a proxy there is reachable in plaintext like an excluded port, and `"true"` is already the
  namespace default.

The opt-out is refused only in injected namespaces because the plane entries the zone file declares
`mesh: false` (`istio-system`, `spire-system`) carry the plane label but no injection label, and
Istio's own pods there, istiod and the `istio-cni` node agents, carry `sidecar.istio.io/inject:
"false"`: refusing it there would stop their controllers from recreating them, and without istiod
no plane pod could be injected at all. The umbrella writes the injection label from the plane
entry's `mesh` field, its verification hook fails the release when a `mesh: false` namespace
carries one or a meshed namespace lacks it, and relabelling a namespace is the privilege that
already removes the plane label the policy is bound on, so the scope adds no new trust. Every other
clause of the rule applies in those namespaces too.

A fourth rule of the same policy, the proxy rule, holds every mesh proxy to the injector's own. A
proxy of another image, or a second proxy container with its own `--templateFile`,
`PROXY_CONFIG` or bootstrap, that mounts the SPIRE socket would pass the socket rule and could
accept plaintext on the inbound capture port; and `proxy.istio.io/overrides` does not catch every
path, since a pod that arrives with `sidecar.istio.io/status` already set has its own `istio-proxy`
merged over the injected one without that annotation. A mesh proxy is therefore admitted only in a
namespace with the injection label, only under the name `istio-proxy` (no second proxy under
another name), with the image `proxySocketPolicy.proxyImage` (which must equal the `istiod`
release's `global.proxy.image`; the installer refuses a zone where they differ), no command, the
arguments the 1.31.5 injector writes (`proxy sidecar --domain $(POD_NAMESPACE).svc.<cluster
domain>` and the three log-level flags, with only `--stsPort`, `--log_as_json` or
`--outlierLogPath` besides), no `envFrom`, only the environment variables the injector writes, with
`PILOT_CERT_PROVIDER`, `CA_ADDR`, `ISTIO_META_INTERCEPTION_MODE` and `TRUST_DOMAIN` at the
injector's values and `PROXY_CONFIG` an empty object (the zone sets no per-pod proxy
configuration), and only the injector's volume mounts at the injector's paths, none with `subPath`,
`subPathExpr` or mount propagation, over volumes of the injector's kinds (the SPIRE socket a
`csi.spiffe.io` volume, `istio-podinfo` the downward API, `istio-token` a projected service-account
token only, the CA root and CRL their configMaps, the rest `emptyDir`). The socket rule itself
requires the socket mount whole: with a `subPath` the agent would find a file or a subdirectory of
the volume where it looks for the socket, no socket, and fall back to istiod's CA. The allowed
variables include the two the injector's code adds from pod annotations after the template,
`ISTIO_KUBE_APP_PROBERS` (rewritten application probes) and `ISTIO_PROMETHEUS_ANNOTATIONS` (a pod
annotated `prometheus.io/*`, since the mesh merges the application's metrics). The proxy's
lifecycle, probes and `securityContext` are pinned as well, so that no command of the pod runs in
the proxy container as UID 1337 and the proxy gains no capability: the lifecycle is none, or the
injector's `pilot-agent wait` (`postStart`) and `pilot-agent request … POST drain` (`preStop`); no
liveness probe, and startup and readiness probes only as `httpGet /healthz/ready` on `15021`; the
`securityContext` UID and GID 1337, non-root, without privilege escalation, read-only, every
capability dropped and none added. A pod annotated `sidecar.istio.io/capNetBindService: "true"`, for
which the injector runs the proxy as root, is refused by this rule.

The policy recognises an image by its name. A copy of a proxy image under another name that mounts the
SPIRE socket is therefore not seen as a proxy, and the proxy rule does not check its configuration.

The policy also runs on every pod update, and on every update of `pods/status`, which can change a
pod's annotations and labels too (the agent rereads its annotations from the downward-API file
`istio-podinfo` whenever the proxy restarts). The capture and proxy rules look only at what an
update changes: an annotation or label whose value is unchanged, and a container whose name and
image are unchanged (nothing else of an existing container can change), is not checked again. A pod
admitted before an Istio upgrade, whose proxy still runs the previous image, therefore keeps taking
labels, annotations and finalizer changes; an update that adds a refused annotation, changes an
image or adds an ephemeral proxy is checked in full. An update may not remove
`sidecar.istio.io/status` or a capture annotation the injector wrote, nor change
`sidecar.istio.io/status`: without the status annotation the CNI plugin sets up no redirect the
next time it runs for the pod, and the proxy would run with nothing captured. The template and
socket rules do not run on a status update, which cannot change the pod's spec, so the kubelet's and
the controllers' status updates of a running pod are never refused.

An ordinary pod satisfies both rules with exactly what the injector writes, and the proof shows it
admitted with the status-port exclusion and `REDIRECT`, next to the refusal of an excluded
application port, capture mode `NONE`, a moved status port, a proxy-config override, an opt-out, a
swapped proxy image and a pod-supplied `istio-proxy`, the proxy rule's refusal of an
`istio-proxy` with another image, of a second proxy, and of an `istio-proxy` of the injector's
image with a pod-supplied `postStart` hook or `NET_ADMIN`, the socket rule's refusal of a socket
mount with a `subPath`, the admission of a pod with
`prometheus.io/*` annotations, the admission of the istiod and
`istio-cni` pods in `istio-system` and their refusal in the data plane, and a label admitted on a
running pod while an added exclusion is refused, through `pods/status` as well, and the removal of
`sidecar.istio.io/status` from a running injected pod refused (check `mesh-identity-issued-by-spire` of the proof, `scripts/verify-mesh-identity/README.md`). A workload that needs a capture exception or a
proxy setting gets it mesh-wide through the charts (`meshConfig.defaultConfig`, or a value that
widens the rule) in its own change, never through a pod annotation. Interception mode `TPROXY`,
which also captures, is refused with the rest: the zone does not use it.

What the rule does not cover: capture is iptables inside the pod's network namespace, so a
host-networked pod or a container with `NET_ADMIN` steps around it without any annotation. And the
redirect rules let the proxy's own UID and GID, 1337, leave without capture (otherwise the proxy
would capture itself), so an application container that runs as UID or GID 1337, through its
`securityContext` or its image's `USER`, sends its outbound traffic past the proxy. The injector
also skips host-networked pods, so such a pod could bring its own `istio-proxy` with its own
environment. Those belong to a Pod Security Admission level on the plane namespaces, with a rule on
`runAsUser` and `runAsGroup` (an image's `USER` is not visible at admission, so that rule must
require an explicit non-1337 user), which the namespaces do not carry today and which is the next
change, not this policy. And with the mesh's `enablePrometheusMerge`, the proxy's agent fetches the
metrics path a pod names in its `prometheus.io/*` annotations from the application and serves it on
the status port, which is outside the capture, so that one path is readable in plaintext, as on any
Istio sidecar with the merge on. The probe rewrite (`ISTIO_KUBE_APP_PROBERS`, on by default, and
needed because the kubelet's plaintext probes would otherwise meet STRICT) does the same for every
`httpGet` probe path of an application container: the agent fetches it from the application and
serves it on the status port (`/app-health/<container>/readyz`, `livez`, `startupz`), readable in
plaintext by any pod of the namespace. The pod chooses its probe paths and the injector writes
whatever they are, so the variable is not pinned; a probe path must reveal nothing beyond health.
The proxy's other environment values (`ISTIO_META_CLUSTER_ID`, `ISTIO_META_NODE_NAME`,
`ISTIO_META_WORKLOAD_NAME`, `ISTIO_META_OWNER`, `OTEL_RESOURCE_ATTRIBUTES`, also through
`valueFrom`) are not pinned either: they change how istiod files and labels the proxy (registry
lookup, telemetry), not its certificate, which SPIRE issues for the pod's service account. And an
ephemeral container that targets `istio-proxy`, or `shareProcessNamespace`, lets another container
(as root, or as UID 1337) reach the proxy's process; refusing those belongs to the same Pod Security
follow-up.

## Mesh authorization

STRICT peer authentication makes every mesh connection carry a SPIRE identity; mesh authorization
decides which identity may reach which workload (ZT-25, ZT-49, ZT-62). It is the mesh layer of the
plane separation ([Architecture §6](architecture.md#allow-matrix-data-plane-management-plane)), on
top of the network layer's NetworkPolicies, and it names identities only: no path, method, host or
address (no L7 rule is set here).

**The default deny.** The `zone-policy` release renders the `AuthorizationPolicy` `default-deny`
with an empty spec in the mesh root namespace, `istio-system`. It is an ALLOW policy without rules:
it matches nothing, and a workload with an ALLOW policy in force refuses every request no ALLOW
policy matches, so every meshed workload of the zone refuses what no pair admits, with
`403 RBAC: access denied` (Istio's "allow-nothing"). It is not a DENY policy, because Istio
evaluates DENY before ALLOW and a DENY that matched everything would refuse the pairs as well. In
the root namespace it covers every namespace of the mesh, so a plane namespace a component task adds
is covered without a resource of its own. The SPIRE and Istio control planes and the Kubernetes API
are not meshed and are not concerned; neither are the identity-band checks, which call only the API.

**Declaring a pair.** A pair is admitted by one `AuthorizationPolicy` `allow-<name>` in the
destination's namespace that selects the destination by its pod labels and admits the caller by its
SPIFFE principal, `<trust domain>/ns/<namespace>/sa/<service account>` (the SPIFFE ID without its
scheme), or, for a source that is a whole plane, by its namespace, on the destination's ports when
the pair names any. Pairs are declared in four places:

| Where | For | Rendered by |
|---|---|---|
| a row of the umbrella's `allowMatrix`, with the caller's `from.serviceAccount` (none for a whole-plane source, `from.podSelector: {}`) | a data-plane workload → a management-plane destination | the same row renders the NetworkPolicy pair in the umbrella; `scripts/install-zone/install.sh` copies the rows into `zone-policy`'s `pairs`, and its one pair template renders the mesh rule |
| an entry of the umbrella's `intraPlanePairs` (same shape) | two components of different releases in one plane namespace, which the network layer already lets through (`allow-intra-plane`) | `zone-policy`, the same template, after the matrix rows; nothing at the network layer. One entry today, `cmcd-to-estserver` |
| the release's own chart | the pods of one release calling one another | that release: `ztd-openbao` admits its bootstrap Job (`…/sa/ztd-openbao-bootstrap`) and verification hook (`…/sa/ztd-verify-openbao`) to its server on port 8200 ([Secrets](secrets.md)) |
| the caller's own chart, when its service accounts carry the release name | the pods of that release calling pods of another release in the same plane namespace; a decision, not a limit of the umbrella: the entry would repeat in the zone values a release name chosen at install (one release per organization) | that release, by the caller's principal and the destination's port: `ocm-wallet` admits its signer and its key and renewal Jobs to the OpenBao server on 8200, its three services to NATS on 4222, its storage and retrieval services to Cassandra on 9042 ([OCM wallet](ocm-wallet.md#on-a-meshed-zone)). The rule lives in the caller's release and selects the destination by its pod labels; the coupling check below does not count it, as it does not count a release's own pairs |

A row is written once, in the zone values, and both layers render it. **The coupling check** keeps
them equal: once `zone-policy` is rendered, the installer refuses the zone unless its `allow-*`
rules are exactly one per `allowMatrix` row and `intraPlanePairs` entry, each with the row's
namespaces, selector, principal or source namespace and ports, and none besides
(`pairs_coupling`, next to the proxy coupling `mesh_coupling`); CI runs it with every render and
against a copy of the tree that drops a rule. A pod that carries a row's labels under another
service account passes the network lane and is refused here. A pod without a proxy inside a plane
namespace is not a way around the mesh: the admission policy refuses it in a namespace with the
injection label ([the capture rule](#the-capture-rule)), and STRICT refuses its plaintext.

**The denial log.** The `istiod` release defines an access-log provider, `denial-log`
(`meshConfig.extensionProviders`: an Envoy file access log to the proxy's stdout, one JSON object
per line), and `zone-policy` renders the mesh-wide `Telemetry` `mesh-default` in `istio-system`,
which enables it for refusals only: its filter is the authorization decision,
`response.code_details.startsWith("rbac_access_denied") || connection.termination_details.startsWith("rbac_access_denied") || response.code_details == "filter_chain_not_found"`
(the RBAC filter's detail for an HTTP request, the termination detail for a TCP connection, and the
listener's detail for a connection without mutual TLS, which no filter chain of a STRICT listener
takes), never the status code, so a served request and an application's own 403 are not logged. The destination's
proxy is the one place that holds both identities, its own certificate and the caller's, so the line
is read there:

```bash
kubectl -n <namespace> logs <pod> -c istio-proxy | grep rbac_access_denied
```

| Label | Envoy operator | Content |
|---|---|---|
| `source` | `%DOWNSTREAM_PEER_URI_SAN%` | the caller's SPIFFE ID |
| `destination` | `%DOWNSTREAM_LOCAL_URI_SAN%` | the refusing workload's SPIFFE ID |
| `authority` | `%REQ(:authority)%` | the host the caller asked for |
| `code` | `%RESPONSE_CODE%` | `403` for HTTP, `0` for a refused TCP connection |
| `detail` | `%RESPONSE_CODE_DETAILS%` | for an HTTP request, `rbac_access_denied_matched_policy[none]`: no ALLOW policy matched |
| `termination` | `%CONNECTION_TERMINATION_DETAILS%` | for a TCP connection (a port the pair does not name, served as TCP), the same decision; `detail` is then empty |
| `flags`, `time` | `%RESPONSE_FLAGS%`, `%START_TIME%` | Envoy's response flags and the request's start |
| `address` | `%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%` | the caller's address: all that is known of a caller without an identity |

No body and no other header is logged. A workload outside the mesh (one without a proxy, or
without a SPIRE entry, whose proxy has no certificate) presents no identity: STRICT closes its
connection before authorization, so no denial line names it. The listener writes a line for the
closed connection instead: `source` and `destination` empty, `detail` `filter_chain_not_found`,
`flags` `NR` and the caller's `address`
(`kubectl -n <namespace> logs <pod> -c istio-proxy | grep filter_chain_not_found`). The line is evidence in Envoy's format, not an
IF-01 event; its form as a security-state event is pending the observability work
([IF-04](api-docs.md#if-04-observability-and-evidence)).

**The reachability proof.** That the two layers hold together on a running zone is shown by
`scripts/verify-plane-separation/verify.sh`, the verifier the Annex scenario for ZT-55 runs
([BDD: Tags](bdd.md#tags)). It executes the allow matrix of
[Architecture §6](architecture.md#allow-matrix-data-plane-management-plane) from every data-plane
namespace and attributes each refusal to its layer. The denial line above is its evidence for the
mesh layer:

- a caller with a row's labels under another identity is refused by the destination's proxy;
- a denied destination with a proxy refuses a prober admitted only for the probe by a network
  opening that the verifier applies and removes.

**On the ambient mesh.** The IONOS demonstrator cluster
([ADR-0018](adr/0018-service-mesh-on-the-demonstrator-cluster.md)) adopts the same authorization:
the same `default-deny`, one `allow-<name>` per pair (by the principals istiod's CA issues in its
trust domain) and the same `Telemetry`, with the `denial-log` provider defined in
`deployment/helm/values/istiod-ambient.yaml` under the same name. ztunnel enforces them, on L4
only: no proxy is injected and no waypoint is deployed, so every allow rule there records the L7
owner `none`, as the umbrella's policies do under `mesh.mode: ambient`. A lane that names ports gets
a ztunnel-enforced DENY policy on top (`lane-ports-<lane>`, also owner `none`; lanes from one
namespace to the same destination with the same ports share one, named after the first), which holds its
source namespace to those ports: the pair's ALLOW and that DENY together give the lane's ports and
nothing else. A denial on this path is read in **ztunnel's own log** (`kubectl -n istio-system logs
-l app=ztunnel`): ztunnel writes one access line per connection (`connection complete`), naming
the source and destination workloads and identities (`src.workload=`, `src.identity=`,
`dst.workload=`), at level `info` for a served connection and `error` for a refused one. The
`denial-log` provider is an Envoy file access log, for proxies; that ztunnel's denials reach it is not
assumed. The cluster proof (`scripts/verify-ambient-mesh/verify.sh`, check 6) requires a default-deny
refusal's line in ztunnel's log, and check 7 a lane-port refusal's line naming its policy.

## Telemetry

The `spire` release switches on the Prometheus endpoint of the server and of the agents. The ports
are the contract with the observability collectors of the zone
([ADR-0017](adr/0017-central-observability-backends.md)), which scrape them every 5 s without widening
any endpoint:

- **The agents** run on the host network, where no network policy reaches them, so their endpoint is
  bound to the node's loopback rather than the chart's `0.0.0.0`: it answers only a collector that
  runs on the node's host network, never a pod or another host. The node collectors (release
  `otel-node`, a DaemonSet on the host network in `ztd-otel-node`) are that collector: each scrapes
  `127.0.0.1:9988` of its own node and labels the samples with the node. No path from another node or
  from a pod address is opened, and the observability proof checks that a pod asking a node address on
  9988 is refused (`agents-stay-on-loopback`).
- **The server and the controller-manager** are scraped by the zone gateway (release `otel-gateway`,
  meshed, in the management namespace) through the umbrella's declared lane `observabilityScrape`:
  `spire-system` opens 9988 and 8082 to the gateway's pods and nothing else, and the ClusterIP
  Service `spire-server-metrics` gives the scrape a stable address, so a stopped server shows as a
  failed scrape (`up == 0`), not as a vanished target. The registration port 8081 stays closed to the
  gateway (`spire-lane-is-narrow`).

A missing target, an agent whose series vanish with its node collector and a silent zone each raise
an alert within 30 seconds on the demonstrator cluster ([Troubleshooting](troubleshooting.md#observability-and-alerts)).

| Component | Endpoint |
|---|---|
| SPIRE server | pod port 9988, `/metrics` |
| SPIRE agents | `127.0.0.1:9988` on each node (host network, loopback only) |
| SPIRE controller-manager | pod port 8082 (the chart's default) |

## Installing it

The zone installer, `scripts/install-zone/install.sh`, installs the identity path with the rest of
the zone, from one zone file, as eight releases in order; see
[its README](https://github.com/eclipse-xfsc/facis-zero-trust-demonstrator/tree/main/scripts/install-zone)
and the [zone installation guide](environments/osc.md#3-workload-identity). The upstream charts and
their pins are in [OSS dependencies](dependencies.md#identity-and-service-mesh); every value the
repository sets on them is listed with its reason in `deployment/helm/values/README.md`.

## Checking an identity

Read a pod's SVID through the socket, with a Workload API client in a container that mounts the
`csi.spiffe.io` volume (the proof's stand-in uses SPIRE's agent image):

```bash
kubectl -n ztd-data exec <pod> -c <client> -- \
  /opt/spire/bin/spire-agent api fetch x509 -socketPath /run/spiffe/socket
```

It prints the SPIFFE ID, `spiffe://<trust domain>/ns/<namespace>/sa/<service account>`. Then read
what the proxy presents in the mesh and confirm it is SPIRE's:

```bash
istioctl proxy-config secret <pod> -n ztd-data            # "default" and "ROOTCA", both ACTIVE
istioctl proxy-config secret <pod> -n ztd-data -o json \
  | jq -r '.dynamicActiveSecrets[] | select(.name == "default")
           | .secret.tlsCertificate.certificateChain.inlineBytes' \
  | base64 -d | openssl x509 -noout -subject -issuer -ext subjectAltName
kubectl -n spire-system exec spire-server-0 -c spire-server -- \
  /opt/spire/bin/spire-server bundle show                 # the SPIRE CA the issuer must name
```

A SPIRE-issued certificate has `O = SPIRE` in its subject, the SPIRE server CA as its issuer, the
pod's SPIFFE ID as its URI SAN, and the `ROOTCA` bundle is the SPIRE server's CA, not istiod's
(`istio-ca-root-cert`).

## What a run of the proof shows

`scripts/verify-mesh-identity/verify.sh` installs the zone on the kind cluster (or a confirmed
participant cluster) from an empty cluster, twice, and writes its record to a run directory outside
the repository, printed as its last line; the repository holds no record of a run
(`scripts/verify-mesh-identity/README.md` describes the run directory and each section of a
record). A run shows:

| Check | Proves |
|---|---|
| routing check (preconditions) | the pod network keeps a pod's address between nodes: tunnel routing, or native routing with masquerading off or with every node's pod range inside `ipv4-native-routing-cidr`; when it fails, or `cilium-config` cannot be read, the run stops before anything is uninstalled or installed |
| `install-order-idempotent` | the eight releases install in order with no manual step, every pod is Ready, and a second run leaves every release's manifest identical; the pairs coupling held, and the secret store installs under the mesh default deny through its own pairs |
| `svid-over-csi-socket` | a labelled pod gets, over the mounted socket, the SVID of its service account in the zone's trust domain, chained to the SPIRE CA; an unlabelled pod gets no entry and no SVID |
| `native-sidecar-version` | the server is 1.33 or later and the proxy is an init container with `restartPolicy: Always` |
| `mesh-identity-issued-by-spire` | the proxy's certificate has `O = SPIRE`, the SPIRE CA as issuer and the SVID's URI SAN, and its `ROOTCA` bundle is the SPIRE CA; under the capture rule (`capture-at-injector-defaults`), a pod in a plane namespace with an excluded application port, capture mode `NONE`, a moved status port, a proxy-config override, an injection opt-out, a swapped proxy image or a pod-supplied `istio-proxy` is refused at admission, an ordinary pod is admitted carrying the injector's status-port exclusion and `REDIRECT`, and the istiod and `istio-cni` pods, which opt out of injection, are admitted in `istio-system` |
| `unregistered-workload-cut-off` | an unlabelled pod's proxy has no certificate, its application never starts, and the peer refuses a call from it, made from a node other than the peer's, while the labelled pod's call succeeds; the same call from a pod without a proxy is refused too, and the peer's proxy logs both refused connections with the caller's address (`out-of-mesh-call-blocked-and-logged`) |
| `traffic-through-the-proxies` | the peer sees the caller's own SPIFFE ID (`sa/caller`, its own service account) in `X-Forwarded-Client-Cert` and both proxies count the request as mTLS |
| `mesh-on-every-node` | on every node with a SPIRE agent, a meshed stand-in of its own is Ready and its proxy holds a SPIRE-issued certificate for that stand-in's own SPIFFE ID, one check per node |
| `cross-node-calls` | every node's meshed stand-in calls the next node's across a node boundary; the receiver sees the caller's own SPIFFE ID and both proxies count the request as mTLS, one check per call |
| `stand-in-identities` | every meshed stand-in runs in a service account of its own, named after the pod, and its proxy holds a SPIRE-issued certificate for `spiffe://<trust domain>/ns/<namespace>/sa/<pod>`; the matrix lane's caller `ztd-policy-evaluator` and the refused caller `data-plain` carry different SPIFFE IDs, and so do the management-plane stand-ins one from another |
| `default-deny-with-chained-cni` | the Istio plugin runs after Cilium, `cni-exclusive=false`, and the umbrella's cross-plane denial (from a node other than the peer's) and matrix lane hold with the proxies in place, the lane served through its mesh rule; every refusal is recorded with the layer that refused it (network, mesh or handshake) |
| `mesh-default-deny` | under the mesh default deny, an impostor with the matrix lane's pod labels but its own service account, and a registered neighbour in the peer's namespace without a pair, pass the network layer and are refused by the destination's proxy with `RBAC: access denied`, each refusal logged there as one line with both SPIFFE IDs; the lane's caller and the proof's own pair are served, and neither they nor an application's own 403 leave a line |
| `control-planes-under-default-deny` | only the declared openings exist in the two namespaces, the agents and the proxies are served, and a stand-in pod's probes on every other port are denied |
| `registration-inventory` | every entry on the SPIRE server, by SPIFFE ID, next to the pod that holds it and the certificate in use with that ID; no entry outside a plane namespace or not created by the registration rule, and every certificate in use has an entry of its own pod in a plane namespace ([declared workloads](#declared-workloads-and-the-registration-inventory)) |

It also shows the identity-band checks failing a release when a declared registration has no
entry, the render guards, and a teardown that leaves no namespace, no SPIRE or Istio CRD and no
webhook behind.
