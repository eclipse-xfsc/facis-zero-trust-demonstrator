# Architecture

## 6. Plane separation and staleness windows

### Trust boundaries (diagram 03)

Each trust zone is one cluster and its own SPIFFE trust domain (ZT-24, SRS 3.1.2). The two domains
meet only through the attested channel and a TRAIN verdict; they are never merged. The
management-plane components whose placement this section records, the SPIRE server, the zone's
OpenTelemetry collectors (the zone gateway and the node collectors) and the CMC daemon (cmcd), run
in the same cluster as the zone's data-plane workloads and therefore inside the zone's trust domain:
the separation between the planes is a namespace and policy boundary, not an identity boundary.
Data-plane calls into the management plane are denied by default at both the NetworkPolicy layer and
the mesh AuthorizationPolicy layer, and are permitted only along the paths the allow matrix below
lists, which are named mTLS pairs and the declared observability export under ZT-26 (SRS 3.1.2), with
one path the matrix does not yet dispose: the meshed namespaces' opening to istiod's xDS port,
declared under [Declared openings](#declared-openings-of-the-network-baseline). ZT-55 names the first
of those two layers the *Kubernetes network policy layer*, a layer and not a resource kind: in the
zones it is enforced by Cilium, through Kubernetes `NetworkPolicy` objects and, where a source is not
a pod, `CiliumNetworkPolicy` objects. In this section *NetworkPolicy* names that layer. The
management-plane components whose placement is not yet recorded, TRAIN (TCR and TSPA), the TSA
policy engine and OCM's verification service, are drawn outside both zones under the same rule until
their placement is decided; the four provisional rows of the allow matrix are theirs. OCM's wallet
lane (the organisation's signer, credential storage and credential retrieval, with its `did:web`
document) is placed: it runs in each zone's management plane, and the edge that serves the document
in a namespace of its own outside both planes ([OCM wallet](ocm-wallet.md),
ADR-0014), and the diagram will show it once the verification service is placed with it. A workload
without an SVID or running an unsigned image cannot join or start. The demonstrator cluster (IONOS) is drawn as its own
grouping outside both trust domains: it holds the observability backends, a recorded placement
([Observability placement](#observability-placement-zt-55-zt-26)), and each zone has one outward
edge to it, from its management plane: the ZT-26 observability export. No edge leads from it into a
zone.

![Diagram 03, trust boundaries: zone-a and zone-b are separate SPIFFE trust domains, each holding its data plane and the management-plane components placed in it (SPIRE server, the zone's OpenTelemetry collectors, cmcd), with data-plane calls into that management plane denied by default except along the allow-matrix paths and the declared xDS opening; each zone exports telemetry outward only to the observability backends on the demonstrator cluster (IONOS), drawn outside both trust domains; the zones meet only through the attested channel and a TRAIN verdict; TRAIN, the TSA policy engine and OCM are drawn outside both zones under the same rule; anything without an SVID or with an unsigned image is denied](diagrams/03-trust-boundaries.svg)

Source: [`diagrams/03-trust-boundaries.mmd`](diagrams/03-trust-boundaries.mmd). The diagram only
illustrates; every path it draws is listed in the [allow matrix](#allow-matrix-data-plane-management-plane) below.

### Management-plane roles (ZT-55)

ZT-55 (SRS 3.3) names five management-plane components that must be strictly separated from the data
plane network. In this demonstrator they are reachable from the data plane only through the paths
the allow matrix below permits explicitly at both layers; those paths are dedicated control channels
(named mTLS pairs), except the observability export path, which is a declared bypass under ZT-26.
The table binds each of them, in the order the requirement names them, to the service or services
that implement it in this demonstrator. The allow matrix below lists the permitted paths toward
these roles and refers to the roles by name, so coverage of the five components can be checked here
before the permitted paths are read.

The table also binds roles ZT-55 does not name. The first is attestation, implemented by CMC. ZT-55
characterises the management plane with parenthetical examples rather than enumerating it, and its
operative sentence is that compromise of the data plane must not grant any access to
management-plane components. CMC is placed in the management plane by that test: cmcd holds the
zone's attestation keys, enrolled through the estserver, and the pipeline-signed reference metadata
(ZT-71) that the peer zone's trust decision rests on, so a workload able to alter it could alter
what the system trusts. It is bound here because the data plane has a permitted path to it, which
the allow matrix names by role.

It binds a second: the secret store, OpenBao (ZT-11). It holds the zone's signing keys, which never
leave it, and the token store's upstream credentials, so it is management plane by the same test.
The connector and the token store reach it on its API port, each by its own identity, for transit,
KV and their Kubernetes auth login; the allow matrix names those two paths by role.

Every role in the table below is bound to at least one service; none is unimplemented.

The supply boundary records who provides the software, not who deploys or operates it.
*Project-built* means this project provides the software: it builds or packages it and owns its
configuration. *Client-supplied* means the software is provided to the demonstrator by the client
as part of the XFSC stack; a client-supplied role stays client-supplied when this project deploys
and operates it, as it does for all three below. The column is kept because client-supplied
software is the demonstrator's largest external dependency: its provenance, its versions and its
interfaces are fixed outside this project. It says nothing about enforcement. The layer that
enforces a path to a role follows network topology — where the destination runs relative to its
source — not who supplies the service; see the allow matrix below.

| ZT-55 role | Implementing service(s) | Supply boundary | Evidence |
|---|---|---|---|
| Policy Engine | TSA policy engine (Trust Services API) | XFSC component, deployed by the project at a pinned version | [TSA policy evaluation](tsa-policy.md); [External XFSC components](dependencies.md#external-xfsc-components) |
| TRAIN | TCR (trust-list resolution); TSPA (trust-list publication) | Client-supplied | [External XFSC components](dependencies.md#external-xfsc-components); [TSPA in the ZT-35 flow](tspa-publish-api.md#3-what-tspa-is-in-the-zt-35-flow) |
| SPIRE control plane | SPIRE server and its controller-manager | Project-built | [Workload identity](environments/osc.md#3-workload-identity) |
| OCM | OCM W-Stack: the wallet lane (signer, credential storage, credential retrieval, one release per organisation, in the zone's management plane; its public edge in the namespace `ztd-wallet`, outside the planes) is packaged and run by the project from the published XFSC images; the verification service the backend calls is the next slice | Client-supplied software, project-packaged | [OCM wallet](ocm-wallet.md); [External XFSC components](dependencies.md#external-xfsc-components) |
| Observability stack | the zone's OpenTelemetry collectors (the zone gateway and the node collectors); the backends on the demonstrator cluster: the receiving collector, Prometheus, Jaeger | Project-built | [Observability placement](#observability-placement-zt-55-zt-26); [ADR-0017](adr/0017-central-observability-backends.md); [Operations](environments/osc.md#operations) |
| Attestation | cmcd, the per-zone CMC daemon, and its enrolment server (estserver) | Project-built | [Specifications](specifications.md); [trust boundary between the zones](environments/osc.md#7-the-trust-boundary-between-the-zones) |
| Secret store | OpenBao, the release `ztd-openbao` (transit signing keys, KV, the Kubernetes auth method) | Project-built | [Secrets](secrets.md); [Kubernetes auth](secrets.md#kubernetes-auth) |

### Allow matrix (data plane → management plane)

Default DENY at both layers (NetworkPolicy and mesh AuthorizationPolicy). Each ALLOW row below is
permitted explicitly at both the NetworkPolicy layer and the mesh AuthorizationPolicy layer, and
nothing else reaches the management plane, with the one exception declared under
[Declared openings](#declared-openings-of-the-network-baseline): istiod's xDS port, which no row disposes yet. In this demonstrator, a *dedicated control channel* in
the ZT-55 sense is a named, mTLS-authenticated source → destination pair; the rows marked *named
pair* are such channels toward the roles they name. The observability export row is not a named
pair: it is permitted as a declared bypass under ZT-26, defined below the matrix. The ZT-55 role
column names the role from the table above that the destination serves. Any management-plane
destination without its own row is denied by the catch-all row.

At the mesh layer the default deny is the `AuthorizationPolicy` `default-deny` of the `zone-policy`
release, an ALLOW policy with an empty spec in the mesh root namespace `istio-system`: every meshed
workload refuses every request that no pair's allow rule admits, with `403 RBAC: access denied`, and
logs the refusal with both SPIFFE IDs. Each permitted row below is a row of the umbrella's
`allowMatrix`, rendered at both layers from that one entry: a NetworkPolicy pair selected by pod
labels (`allow-<row>-egress`, `allow-<row>-ingress`) and an `AuthorizationPolicy` `allow-<row>` that
admits the caller's SPIFFE identity, given in the Principal column.

ZT-55 (SRS 3.3) requires the separation to be enforced at both the Kubernetes network policy layer
and the service mesh layer, so every row states its disposition at both. The enforcement column
holds layers only: for each row it gives the NetworkPolicy disposition and the mesh
AuthorizationPolicy disposition, and nothing else. A permitted row is permitted explicitly at both
layers; a denied row is denied at both.

On the path of every permitted row the **mesh's L7 proxy** is the single L7 enforcement owner, and
the NetworkPolicy layer is held to L3/L4 for that path. Under sidecar mode, the current baseline
([ADR-0009](adr/0009-service-mesh-mode-istio-sidecar-with-cilium.md)), that proxy is the
destination's Envoy sidecar. Ambient mode is parked: the excursion that keeps it renderable deploys
no waypoint, so no proxy owns L7 there and the record reads `none`; a return to ambient brings its
waypoints and their owner value in its own change. A zone whose `mesh.mode` is `none` has no mesh
layer and so no L7 proxy; it does not meet ZT-55's rule that both layers enforce the separation, and
is outside this matrix. Two L7 decision points on one path would make the fail-closed behaviour
ZT-55 depends on non-deterministic (SRS 2.3.3, Table 4: L7 policies must not be enforced by Istio
and Cilium simultaneously), so each path has exactly one.

The place of record for the assignment is the mesh configuration, per path: the field `l7Owner` of
the path's row in the umbrella's `allowMatrix` (`sidecar` or `none`, required by the chart's schema;
`sidecar` on every row below). Both layers' policies of the row carry it as the annotation
`ztd.facis.io/l7-owner`: the NetworkPolicy pair the umbrella renders and the `AuthorizationPolicy`
`allow-<row>` the `zone-policy` release renders from the same row, which the installer's coupling
check keeps equal to the pair. The annotation reads `none` in a zone whose `mesh.mode` is `none` or
the parked `ambient`. The other layer is held to L3/L4 at admission: the `zone-policy` rule
`l7-owner-is-the-mesh` refuses any Cilium policy in a plane namespace, and any cluster-wide one,
that sends traffic to Cilium's L7 proxy (an HTTP, Kafka or generic L7 rule, a custom Envoy listener,
an SNI allow-list, TLS termination or origination), and any Cilium Envoy configuration in a plane
namespace or cluster-wide, whoever applies it; the pipeline fails on any such object in the charts'
own renderings and on any rendered allow-matrix policy without its owner
(`scripts/ci/check-policy-l7-owner.sh`). This matrix reflects that record and does not replace it:
`scripts/check-plane-separation.sh` fails when a row below names the mesh's proxy as owner and the
row of the same name records another owner, or does not exist. If the mesh configuration changes
the owner of a path, this column changes with it. The paths outside this matrix and their owners
are listed under [L7 owner of the paths outside the matrix](#l7-owner-of-the-paths-outside-the-matrix).

The test column names the scenario tag that proves each row, in the form the acceptance harness
requires: the requirement row and its acceptance test identifier
([Tags](bdd.md#tags)). Every row here is proved by the reachability scenario `@ZT-55 @BDD-ZT-055`,
which runs the verifier `scripts/verify-plane-separation/verify.sh` against an installed zone in the
cluster mode of the harness and executes this matrix from every data-plane namespace, and the
[management plane → data plane](#management-plane-data-plane) row from every management-plane namespace
([Tags](bdd.md#tags) states what it asserts per row kind).

| From data-plane workload → (row) | ZT-55 role | Allowed? | Enforcement (NetworkPolicy; mesh AuthorizationPolicy) | Principal admitted | Test |
|---|---|---|---|---|---|
| PDP adapter → TSA policy engine (`pdp-adapter-to-tsa`) | Policy Engine | ALLOW (mTLS, named pair) | NetworkPolicy: ALLOW, L3/L4 only, the pod pair (`allow-pdp-adapter-to-tsa-egress`, `allow-pdp-adapter-to-tsa-ingress`); mesh: ALLOW, L7 owner (mesh proxy: sidecar or waypoint, per `mesh.mode`), mTLS, `allow-pdp-adapter-to-tsa` | `<trust domain>/ns/ztd-data/sa/ztd-policy-evaluator` (the guard chart's policy evaluator) | `@ZT-55 @BDD-ZT-055` |
| aTLS gateway → TCR resolve (`atls-gateway-to-tcr`) | TRAIN (resolution) | ALLOW (named pair) | NetworkPolicy: ALLOW, L3/L4 only, the pod pair (`allow-atls-gateway-to-tcr-egress`, `allow-atls-gateway-to-tcr-ingress`); mesh: ALLOW, L7 owner (mesh proxy: sidecar or waypoint, per `mesh.mode`), mTLS, `allow-atls-gateway-to-tcr` | `<trust domain>/ns/<atlsGateway.namespace, default ztd-data>/sa/atls-gateway` | `@ZT-55 @BDD-ZT-055` |
| aTLS gateway → cmcd (`atls-gateway-to-cmcd`) | Attestation (CMC) | ALLOW (named pair) | NetworkPolicy: ALLOW, L3/L4 only, the pod pair (`allow-atls-gateway-to-cmcd-egress`, `allow-atls-gateway-to-cmcd-ingress`); mesh: ALLOW, L7 owner (mesh proxy: sidecar or waypoint, per `mesh.mode`), mTLS, `allow-atls-gateway-to-cmcd` | `<trust domain>/ns/<atlsGateway.namespace, default ztd-data>/sa/atls-gateway` | `@ZT-55 @BDD-ZT-055` |
| workloads → OTel collector (export only; `workloads-to-otel-collector`) | Observability stack | ALLOW (declared bypass, ZT-26) | NetworkPolicy: ALLOW, L3/L4 only, the pair (`allow-workloads-to-otel-collector-egress`, `allow-workloads-to-otel-collector-ingress`) from every data-plane pod, egress rule limiting the source to the collector's export ports 4317 and 4318 (ZT-26); mesh: ALLOW, L7 owner (mesh proxy: sidecar or waypoint, per `mesh.mode`), mTLS, `allow-workloads-to-otel-collector`, ports 4317 and 4318 | every identity of the namespace `ztd-data` (source namespace) | `@ZT-55 @BDD-ZT-055` |
| token store → verification service (`token-store-to-verification-service`) | OCM | ALLOW (named pair) | NetworkPolicy: ALLOW, L3/L4 only, the pod pair (`allow-token-store-to-verification-service-egress`, `allow-token-store-to-verification-service-ingress`), port 8080; mesh: ALLOW, L7 owner (mesh proxy: sidecar or waypoint, per `mesh.mode`), mTLS, `allow-token-store-to-verification-service`, port 8080 | `<trust domain>/ns/ztd-data/sa/ztd-token-store` | `@ZT-55 @BDD-ZT-055` |
| connector → OpenBao (`connector-to-openbao`) | Secret store | ALLOW (named pair) | NetworkPolicy: ALLOW, L3/L4 only, the pod pair (`allow-connector-to-openbao-egress`, `allow-connector-to-openbao-ingress`), port 8200; mesh: ALLOW, L7 owner (mesh proxy: sidecar or waypoint, per `mesh.mode`), mTLS, `allow-connector-to-openbao`, port 8200 | `<trust domain>/ns/ztd-data/sa/ztd-connector` | `@ZT-55 @BDD-ZT-055` |
| token store → OpenBao (`token-store-to-openbao`) | Secret store | ALLOW (named pair) | NetworkPolicy: ALLOW, L3/L4 only, the pod pair (`allow-token-store-to-openbao-egress`, `allow-token-store-to-openbao-ingress`), port 8200; mesh: ALLOW, L7 owner (mesh proxy: sidecar or waypoint, per `mesh.mode`), mTLS, `allow-token-store-to-openbao`, port 8200 | `<trust domain>/ns/ztd-data/sa/ztd-token-store` | `@ZT-55 @BDD-ZT-055` |
| any data-plane workload → TSPA (trust-list publication) | TRAIN (publication) | **DENY** | NetworkPolicy: DENY; mesh: DENY | none | `@ZT-55 @BDD-ZT-055` |
| any data-plane workload → SPIRE server | SPIRE control plane | **DENY** | NetworkPolicy: DENY; mesh: DENY | none | `@ZT-55 @BDD-ZT-055` |
| anything else data → management: any management-plane destination without its own row, including a bound service without a row of its own (estserver) and other management components (for example ArgoCD, Harbor, admin APIs, and OpenBao from anything but its two rows), except istiod's xDS port (a declared opening, no row yet) | any management-plane destination not listed above | **DENY** | NetworkPolicy: DENY; mesh: DENY | none | `@ZT-55 @BDD-ZT-055` |

Both layers hold every permitted row: the network layer admits a pod by its labels, the mesh layer
by its identity, so a pod that carries a row's labels under another service account passes the
network lane and is refused by the mesh. A denied row whose destination runs without a mesh proxy
(the SPIRE server, and istiod on its ports other than xDS) rests on the network layer alone: the
SPIRE and Istio control planes are not meshed
([Workload identity](workload-identity.md#mesh-authorization)). Inside a plane namespace the network layer is open
(`allow-intra-plane`) and the mesh layer decides alone: a same-plane pair between releases is an
entry of the umbrella's `intraPlanePairs` (none today), and a release whose own pods call one
another declares those pairs in its own chart (`ztd-openbao`: its bootstrap Job and verification
hook to its server). A release whose service accounts carry its release name also declares in
its own chart the pairs from its pods to another release's pods in the same plane, by identity and
port, so that the zone values need not repeat a name chosen at install (the OCM wallet lane,
`ocm-wallet`: to the OpenBao server, NATS and Cassandra;
[OCM wallet](ocm-wallet.md#on-a-meshed-zone)). No mesh policy at either layer names an address; CI renders every shipped zone and
component chart and fails on one (`scripts/ci/check-policy-addresses.sh`). The only addresses are the
Connector gateway's two hops that leave the mesh, the egress to the peer zone's entry and the entry's
public ingress, which the check declares in that chart's render and in their exact shape only.

**Mesh authorization** — the default deny, how a pair is declared, the coupling check that keeps
the two layers' rows equal, and how to read a denial — is described in
[Workload identity](workload-identity.md#mesh-authorization).

**Same-cluster assumption.** The layers named above assume that the destination runs in the same
cluster as the source workload, where both are policies between namespaces. The enforcing
mechanism follows network topology rather than who supplies a service: a destination in another
cluster is reached through an egress rule, and one outside the estate through a different control
again. Placement is recorded for the SPIRE control plane, the observability stack and attestation
only, so four rows are provisional: PDP adapter → TSA policy engine, aTLS gateway → TCR resolve, token
store → verification service, and the denied row any data-plane workload → TSPA. The denied row is
included because a denial across a cluster boundary rests on a different mechanism than one within
a cluster. Once their destinations are placed, these rows will also name their egress rule.

**Declared bypass.** A *declared bypass* is a path exempted from the Zero Trust Connector under
ZT-26 (SRS 3.1.2). ZT-26 exempts protocols and endpoints not related to inter-connector
communication, naming DNS and administrative or observability APIs as examples; the classes this
section declares from those examples are name resolution, observability export and cluster
administration. A declared bypass is listed with its reason and remains subject to its own ingress
and egress controls. It bypasses the Connector only — not the mesh and not the network layer — and
the term carries no other meaning in this section. Of the paths that start in the data plane, the
observability row above and the name-resolution row under
[Supporting services](#supporting-services-outside-the-management-plane) are the two rows of this
section that carry it. The declared bypasses that do not start in the data plane, the
cluster-administration openings and the telemetry export out of a zone, are listed under
[Declared openings](#declared-openings-of-the-network-baseline) and
[Observability placement](#observability-placement-zt-55-zt-26), and none of them is a row here.

This matrix is not the ZT-26 bypass list, which is a separate artefact
([Zero Trust Connector routing](#zero-trust-connector-routing-zt-26)); the rows here that
carry a declared bypass are entries in that list, not the list itself. Cluster administration is
a declared class with no row here. Three of its entries have sources that are not data-plane
workloads — the API server, the host-networked SPIRE agents, the management-plane namespaces — and
the domain of this matrix is paths from the data plane to the management plane. The fourth, the
opening from every pod of the meshed plane namespaces to istiod's xDS port, does originate in
data-plane pods: it is the one path into the management plane this matrix does not yet dispose,
and it is declared as such under [Declared openings](#declared-openings-of-the-network-baseline) and in
[Specifications](specifications.md). Any other administrative endpoint a data-plane workload
reaches remains denied by the catch-all row.

**The other direction.** This matrix holds the paths a data-plane workload initiates. The paths a
management-plane workload initiates toward the data plane are disposed under
[Management plane → data plane](#management-plane-data-plane) below: none is permitted.
The observability collectors' paths (their scrapes inside a zone and their export out of it) are
listed under [Observability placement](#observability-placement-zt-55-zt-26).

Each row of the matrix is justified below. A permitted row states the requirement that needs the
path, which end initiates it, and the surface it is limited to. A denied row states what reaching
the destination would give a compromised data-plane workload; the catch-all row states the role it
plays in the matrix.

- **PDP adapter → TSA policy engine — Policy Engine.** ZT-20 (SRS 3.1.1) requires the connector's
  guard to base its enforcement on Rego policies and the TSA policy engine, and ZT-52 (SRS 3.3)
  allows no access to a protected resource without a valid, verified policy decision. The engine
  runs as its own service, so the enforcement point obtains every decision over the network, and
  the PDP adapter is its route to the engine: without this path the enforcement point cannot obtain
  a decision, and every guarded request is denied. The PDP adapter initiates each call; the engine
  answers and never calls into the data plane over this path. The surface is policy evaluation
  only — a decision request out and its verdict back — not the administration of the policies the
  engine evaluates.
- **aTLS gateway → TCR resolve — TRAIN (resolution).** ZT-35 (SRS 3.1.3) requires any endpoint
  that establishes attested TLS connections to *resolve* its peers' trusted hashes from TRAIN, so
  the aTLS gateway needs a read path to TCR at run time. Resolution is needed when a channel is
  established: the gateway fetches the peer's hash from TRAIN and proceeds only if it matches the
  value in the peer's attestation report, so without this path no attested channel between the
  zones can be established. The gateway initiates; TCR answers and never calls into the data plane
  over this path. The surface is resolution — a peer's hash is looked up, never written.
  Publication, the write side of TRAIN, is a separate row and is denied.
- **aTLS gateway → cmcd — Attestation (CMC).** The attested channel between the zones requires both
  ends to present evidence of the software they run, bound to the TLS connection it is presented on
  ([trust boundary between the zones](environments/osc.md#7-the-trust-boundary-between-the-zones)).
  That evidence comes from CMC (ZT-31; [specifications](specifications.md)): the SRS grounds the
  bidirectional remote attestation feature (SRS 5.2) in the CMC aTLS protocol (SRS 2.6.1), and its
  appendix on attested TLS refers to the REQUIRED CMC daemon (SRS 6). The gateway reaches cmcd to
  have its own evidence produced and its peer's evidence verified, so without this path it cannot
  establish attested TLS as ZT-35 (SRS 3.1.3) requires. The gateway initiates; cmcd answers and
  never calls into the data plane over this path. The surface is attestation only — evidence
  produced for the gateway and a peer's evidence verified — not the provisioning of cmcd's keys or
  of the pipeline-signed reference metadata (ZT-71) it checks evidence against. That provisioning
  runs from the estserver to cmcd inside the management plane, and the estserver stays denied to
  the data plane by the catch-all row.
- **workloads → OTel collector — Observability stack.** ZT-27 (SRS 3.1.2) requires events to be
  exported from the cluster in a standard format and names the OpenTelemetry Collector as the
  primary aggregation and export tool, so data-plane workloads must be able to reach the collector.
  ZT-26 (SRS 3.1.2) places observability APIs among the endpoints that must bypass the Zero Trust
  Connector, and requires them to use their own appropriate ingress and egress configuration
  instead; that is the declared bypass this row carries. ZT-52 (SRS 3.3) requires control-plane
  failures to be detected within 30 seconds and alerted through the observability stack, and a
  failure the data plane observes, such as a policy engine that no longer answers, reaches that
  alerting only over this path. The row is therefore not a dedicated control channel, as the
  definition above the matrix says, and it is not an exception granted against ZT-55 (SRS 3.3)
  either: it is a path these requirements compel, and denying it would break ZT-27 and ZT-52
  without adding to the separation ZT-55 requires.

  What these requirements need is narrower than reaching the observability stack, and the row
  permits only that. The source is admitted by the workload identity it holds, its SVID (at the
  mesh layer, any identity of the data-plane namespace). The
  destination is the collector alone, not Prometheus, Jaeger or any other part of the stack. The
  surface is the collector's export ports, 4317 and 4318, to which the egress rule in the
  enforcement column limits the source. The workload initiates, and telemetry travels outward only:
  the path lets a workload hand its telemetry to the collector and opens no route back into the
  stack, to the data it holds or to its configuration. None of this depends on which component takes
  the L7 decision on the path, so a change of mesh mode leaves the justification standing.
- **token store → verification service — OCM.** ZT-40 (SRS 3.1.5) bases access on credentials from
  the OCM W-Stack, and ZT-51 (SRS 3.3) requires revocation status to be checked at every credential
  verification, failing closed when it cannot be. A verdict held from an earlier verification
  cannot stand in for a new one: it records the credential's status when that verification ran,
  so a credential revoked since would still pass. Each new verification therefore reaches the
  service, and the [staleness matrix](#staleness-matrix) bounds how long one verification's outcome
  is relied on. The token store's presentation hook initiates, for the participant backend; the
  verification service answers and never calls into the
  data plane over this path. The surface is credential verification — a presentation out and its
  verification result, revocation status included, back — not the issuance or revocation of
  credentials.
- **any data-plane workload → TSPA — TRAIN (publication).** The two TRAIN rows carry opposite
  verdicts on purpose. The resolution row above rests on ZT-35 (SRS 3.1.3). The same requirement
  assigns *publication* to the endpoint's CI/CD pipeline, which uploads the hash on deployment; no
  data-plane workload publishes. Publication writes the trust anchors that every peer relies on, so
  leaving it reachable from the data plane would let a compromised data-plane workload alter trust
  decisions, which ZT-55 forbids. Publication therefore stays denied from the data plane and is
  reached only through the pipeline's publication path.
- **any data-plane workload → SPIRE server — SPIRE control plane.** Under ZT-24 (SRS 3.1.2) the
  SPIRE server issues the SVIDs by which every other row names its source and destination, and
  holds the registration entries that decide which workload receives which identity. A compromised
  data-plane workload that reached it could seek identities it was never issued, or alter the
  registrations that assign them; every named pair in this matrix, and the identity that admits the
  observability row, would then rest on identities the attacker controls. That is the access to the
  management plane that ZT-55 (SRS 3.3) requires a compromise of the data plane never to grant. The
  denial does not cut a workload off from its own identity. A workload receives its SVID by the
  node-local path, from the SPIRE agent on its node through a mounted volume
  ([workload identity](environments/osc.md#3-workload-identity)), and the agent, which is part of
  the SPIRE deployment rather than a data-plane workload, is what talks to the server. The path
  this row denies is the one from a workload to the server itself.
- **anything else data → management — any management-plane destination not listed above.** The
  rows above do not name every management-plane destination: the estserver, bound to the
  attestation role, has no row of its own, and other management components such as ArgoCD, OpenBao,
  Harbor and administrative APIs are bound to no role at all. This row is what
  makes the matrix a closed statement about the management plane rather than a list of examples:
  every management-plane destination is either named by a row above or denied by this one, and
  none is denied merely by being left out. This row is also what the plane-separation test asserts
  for any management-plane destination it probes and does not find listed. The test is the
  reachability scenario, run by `scripts/verify-plane-separation/verify.sh`, which finds those
  destinations as the Services of the management-plane namespaces that no row names. Every port of
  each one is unreachable from the data plane at the network layer. A destination with a mesh proxy
  is refused by that proxy as well, behind a network opening scoped to the probe. A destination
  without one (the SPIRE and Istio control planes) is recorded as having no mesh layer. The closure
  has one declared gap, which that test records as open rather than denied:
  istiod's xDS port, reached under the opening described under
  [Declared openings](#declared-openings-of-the-network-baseline), which no row disposes yet.

### Management plane → data plane

The acceptance test of ZT-55 (Annex A, BDD-ZT-055) tests reachability from both planes. The allow
matrix above disposes the paths a data-plane workload initiates toward the management plane; this
table disposes the paths a management-plane workload initiates toward the data plane. A
management-plane workload is any pod of a namespace labelled management plane, the SPIRE and Istio
namespaces among them. No such path is permitted: the zone renders no rule at either layer that
admits one, so each is denied by the default deny alone.

| From management-plane workload → (row) | Allowed? | Enforcement (NetworkPolicy; mesh AuthorizationPolicy) | Principal admitted | Test |
|---|---|---|---|---|
| any management-plane workload → any data-plane workload (`management-to-data`) | **DENY** | NetworkPolicy: DENY; mesh: DENY | none | `@ZT-55 @BDD-ZT-055` |

The verdict is read from the zone's declared policy, not set here:

- **NetworkPolicy.** The umbrella renders `default-deny`, for ingress and egress, in every plane
  namespace. The only ingress it admits into a data-plane namespace from a pod is `allow-intra-plane`,
  which selects the namespace's own pods. Every row of the allow matrix renders its egress rule in the
  caller's namespace and its ingress rule in the destination's, and no row has a data-plane
  destination. The egress of a management-plane namespace is limited to name resolution, its own
  namespace, istiod's xDS port and the API server ([Declared openings](#declared-openings-of-the-network-baseline)).
- **Mesh.** The `default-deny` AuthorizationPolicy admits nothing. Every `allow-<row>` policy selects a
  destination in a management-plane namespace, and `intraPlanePairs` is empty, so a data-plane
  workload's proxy refuses every management-plane caller with `403 RBAC: access denied` and logs the
  refusal with both SPIFFE IDs. A caller without a proxy, such as a pod of the SPIRE or Istio
  namespace, has no identity: the destination's proxy resets its plain-text connection under the
  mesh-wide mutual TLS mode `STRICT` (`PeerAuthentication` `default` of `zone-policy`), and writes no
  denial line, because the denial log records authorization refusals only. No data-plane destination
  runs without a proxy: the admission policy's capture rule refuses a pod without one in an injected
  plane namespace, and the reachability scenario fails on a data-plane workload it finds without one.
- **Replies and collection.** The reply of a permitted row travels on the connection its data-plane
  caller opened, so it is not a path initiated from the management plane. No pulled collection, such
  as metrics scraped by the observability interfaces, is deployed. One would be a new row of this
  table with its own justification.

The reachability scenario `@ZT-55 @BDD-ZT-055` probes this row from every management-plane namespace
toward every Service of every data-plane namespace, at both layers. Before probing, it checks the rule
above against the rendered umbrella and against the policies the cluster holds, and it fails on a rule
that admits this direction, naming it as an opening this section does not dispose.

### L7 owner of the paths outside the matrix

The zone's other paths have an owner too, so that no path is left to two decision points. Only the
intra-plane lane is mesh traffic; the others reach a destination that runs without a mesh proxy, or
are not mTLS traffic, so nothing takes an L7 decision on them (`none`) and Cilium is held to L3/L4
there as everywhere in the plane namespaces.

| Path | L7 owner | Why |
|---|---|---|
| intra-plane lane: two meshed pods of one plane namespace (`allow-intra-plane`; the umbrella's `intraPlanePairs`, the secret store's own `allow-ztd-openbao-bootstrap-to-server` and `allow-ztd-verify-openbao-to-server`, and on a zone that runs the OCM wallet lane each wallet's `allow-<release>-…` rules to the signer, its engine, OpenBao, NATS and Cassandra and the stores' `allow-ocm-cassandra-keyspace-to-node`) | `sidecar` | mesh traffic under STRICT mTLS; the destination's sidecar decides alone, its rule carries `ztd.facis.io/l7-owner: sidecar` |
| control-plane openings: `meshControlPlane` (istiod xDS), `controlPlaneWebhooks`, `identityServer` ([Declared openings](#declared-openings-of-the-network-baseline)) | `none` | istiod and the SPIRE server run without a proxy, the webhook callers and the SPIRE agents are not meshed: the network layer imposes the restriction at L3/L4 |
| the API lane (`kubeApi`) | `none` | the API server is outside the mesh; a Cilium L3/L4 policy to the `kube-apiserver` entity |
| workloads → DNS ([Supporting services](#supporting-services-outside-the-management-plane)) | `none` | plaintext DNS to a resolver without a proxy; `allow-dns-egress` carries `ztd.facis.io/l7-owner: none`, and a DNS-aware Cilium rule stays admitted (ZT-26 bypass) |

### Supporting services (outside the management plane)

The allow matrix covers destinations in the management plane, so a permitted destination outside
it is recorded here; without a row, a reader would apply the catch-all denial to it. A destination
is outside the management plane when reaching it grants no ability to alter what the system runs,
trusts or holds, which is the test ZT-55 (SRS 3.3) states. Absence from the components ZT-55 lists
decides nothing either way: the same test places attestation in the management plane
([management-plane roles](#management-plane-roles-zt-55)) and drives the catch-all denial. Each
row is justified by its own requirement, is not an exception to ZT-55, and sits under the same
default DENY at both layers. A row need not be a named mTLS pair: a service whose traffic the mesh
cannot govern is permitted at the network layer and says so. These rows are proved by the
acceptance families of their own requirements ([scenario inventory](bdd.md#scenario-inventory)),
not by the plane-separation test, so the table has no test column.

| From data-plane workload → | Supporting service | Allowed? | Enforcement (NetworkPolicy; mesh AuthorizationPolicy) |
|---|---|---|---|
| workloads → DNS | name-resolution infrastructure | ALLOW (declared bypass, ZT-26) | NetworkPolicy: ALLOW, the resolver's port only (53; 8053 on the Gardener clusters); mesh: not applicable — DNS is not mTLS traffic and the resolver has no proxy, so the mesh cannot govern it |

- **workloads → DNS — name-resolution infrastructure.** Data-plane workloads reach every
  destination permitted above by service name, so none of those paths works without name
  resolution. DNS is cluster infrastructure and a declared bypass under ZT-26, in the sense defined
  above. The mesh cannot govern it because it is not mTLS traffic and the resolver runs without a
  proxy, so the NetworkPolicy rule limited to the resolver's port (53; 8053 on the Gardener
  clusters) imposes the restriction.

### Pairs and the interface contracts

The pair set reviewed against the interface registry ([API documentation](api-docs.md#interface-registry)):
each interface, the in-zone caller → callee it implies, and the pair that declares it. A pair for a
service that has not landed is not guessed: its change adds the row when it lands.

| Interface | In-zone caller → callee it implies | Declared by |
|---|---|---|
| [IF-01](api-docs.md#if-01-security-state-feed) security-state feed | components → collector (their events are IF-04 log lines); feed bridge → UI | no pair of its own: the events travel the IF-04 path (below); the UI is outside the zone's mesh, so the bridge → UI leg is no in-zone pair |
| [IF-02](api-docs.md#interface-registry) connector authorization surface | the Participant and the token store → the connector (registration, challenge, token); the guard and the protected resource → the connector's key set | the connector chart's `ztd-connector-callers` (`callers.oauth`, and `callers.keySet` for `GET /.well-known/jwks.json` only); a caller of another zone crosses the zone boundary through its entry (no in-zone pair) |
| [IF-03](api-docs.md#if-03-signed-verification-outcome) signed verification outcome | the token store's presentation hook → the verification service | `token-store-to-verification-service` |
| [IF-04](api-docs.md#if-04-observability-and-evidence) observability and evidence | every data-plane workload → the OTel collector, export only | `workloads-to-otel-collector` |
| [IF-05](api-docs.md#header-propagation-guard-to-gateway) policy decision | the guard's policy evaluator (the PDP adapter) → the policy engine; the guard → the protected resource (an allowed request) | `pdp-adapter-to-tsa` (and the tsa-policy chart's `tsa-policy-engine-caller`); the guard chart's `ztd-protected-resource-caller` |
| [IF-06](api-docs.md#interface-registry) governed configuration change | the UI → the governed pipeline (a pull request) | no in-zone pair: the change reaches the zone through the pipeline, never as a call into its mesh |
| [IF-07](api-docs.md#if-07-attested-channel-control) attested channel control | the aTLS gateway → cmcd (attestation evidence); the aTLS gateway → TCR (trust-list resolve) | `atls-gateway-to-cmcd`; `atls-gateway-to-tcr`: reserved lanes, the label and account a gateway chart takes on (v0, not frozen; no chart runs the gateway yet) |
| [IF-08](api-docs.md#if-08-deployment-lifecycle-command) deployment lifecycle command | the scenario driver or an operator → ORCE | no in-zone pair: the caller is outside the zone's mesh, and ORCE's calls go to the Kubernetes API, which is not meshed |

Every declared pair appears once above, apart from those that serve no interface: the secret
store's own `allow-ztd-openbao-bootstrap-to-server` and `allow-ztd-verify-openbao-to-server` (the
release's jobs to its server, `docs/secrets.md`), which are internal to that release; the guard →
token store (`ztd-token-store-callers`, the store's own API); the store's and the connector's
database (`ztd-token-store-database`); the OpenBao lanes `connector-to-openbao` and
`token-store-to-openbao`; and, on a
zone that runs the OCM wallet lane, the rules its two charts bring
([OCM wallet](ocm-wallet.md#on-a-meshed-zone)): `allow-<release>-to-signer`,
`-storage-to-engine`, `-to-openbao`, `-to-nats` and `-to-cassandra` of each wallet, and
`allow-ocm-cassandra-keyspace-to-node` of the stores (a fixed name). The wallet's public edge has
no mesh rule: it runs outside the mesh.

### Declared openings of the network baseline

Beside the DNS bypass, the network baseline of a meshed zone has five declared openings for the two
control planes: the identity control plane (`spire-system`) and the mesh control plane
(`istio-system`), both management-plane namespaces under the default deny. They are entries of the
**cluster-administration** class of the Zero Trust Connector bypass list (ZT-26: administrative
APIs), each listed with its reason, and none is a row of the allow matrix. Three have sources that
are not data-plane workloads. The fourth, `meshControlPlane`, does not: its egress rule selects
every pod of every plane namespace that carries the mesh label, the management-plane namespace
`ztd-mgmt` among them by default, so every process of every such pod reaches istiod's xDS port,
15012, and no other port of istiod. That is a path from
the data plane into the management plane which the allow matrix does not yet dispose, and this
section does not claim otherwise. The mesh's proxies cannot be configured without it
([Workload identity](workload-identity.md#the-proxy)); no AuthorizationPolicy can govern it,
because such a policy is enforced by the proxy of its destination and istiod runs without one; and
whether istiod serves only clients it has authenticated is Istio's default behaviour, neither pinned in the zone's values nor proven by
the evidence. It is declared in [Specifications](specifications.md) as a proposed reading of ZT-55,
with its approval pending; the row that disposes it, with istiod's client authentication pinned
and proven, is left to a follow-up. istiod's CA answers on the same port and cannot be switched
off; a certificate it issues is refused by every meshed peer, whose `ROOTCA` is SPIRE's bundle
alone, as every run of the mesh identity proof shows (see `scripts/verify-mesh-identity/README.md`). The other three openings keep
the catch-all denial whole: in particular a data-plane workload reaches the SPIRE server on no
port. Each opening is rendered by the umbrella chart only when the zone file enables it, and is
proven by the named check of the mesh identity proof, which every run records (see
`scripts/verify-mesh-identity/README.md`):

| Opening | Source | Destination | Port | Network policy layer | Proving check |
|---|---|---|---|---|---|
| `meshControlPlane` | every pod of every plane namespace with the mesh label (`ztd-mgmt` among them by default) | istiod (`istio-system`) | 15012 (xDS) | egress in the source namespaces, ingress in `istio-system` (Kubernetes `NetworkPolicy`) | `control-planes-under-default-deny` (proxies SYNCED; no other istiod port reachable) |
| `controlPlaneWebhooks` | the API server (entities `kube-apiserver`, `host`, `remote-node`); where the zone names it, the provider's pod that relays the API server's calls (`fromEndpoints`; Gardener's `vpn-shoot` on zone A and zone B) | istiod's webhook; the SPIRE controller-manager's webhook | 15017; 9443 | ingress in `istio-system` and `spire-system` (`CiliumNetworkPolicy`) | `control-planes-under-default-deny`, `install-order-idempotent` (injection and admission work) |
| `identityServer` | the SPIRE agents on the host network (entities `host`, `remote-node`) | the SPIRE server | 8081 | ingress in `spire-system` (`CiliumNetworkPolicy`) | `control-planes-under-default-deny` (every agent attested) |
| `kubeApi` | pods of the management-plane namespaces | the API server (entity `kube-apiserver`) | the API server's port | egress in each management-plane namespace (`CiliumNetworkPolicy`) | `install-order-idempotent` (the controllers reconcile) |
| `observabilityScrape` | the zone gateway's pods (management namespace) | the SPIRE server and the controller-manager (`spire-system`), through the Service `spire-server-metrics` | 9988; 8082 | egress in the management namespace, ingress in `spire-system` (Kubernetes `NetworkPolicy`) | `spire-lane-is-narrow`, `spire-server-scraped` of `scripts/verify-observability/verify.sh` (the registration port stays refused) |

The sources of the last three are not pods, so they are expressed as Cilium entities rather than
addresses ([Workload identity](workload-identity.md#openings-under-the-default-deny)). The sidecar
reaches its SPIRE agent over a mounted socket and the agent reaches the kubelet over the host's
loopback, so neither needs an opening.

### Observability placement (ZT-55, ZT-26)

The observability stack is one management-plane role with two placements
([ADR-0017](adr/0017-central-observability-backends.md)):

| Role | Placement | Services | Reached from the data plane |
|---|---|---|---|
| Observability stack | the collectors, in each participant zone's management plane | the node collectors (`ztd-otel-node`, host network, no mesh) and the zone gateway (the management namespace, meshed, with its own SVID) | through the zone gateway only, on 4317 and 4318, along the row workloads → OTel collector |
| Observability stack | the backends, on the demonstrator cluster, outside both trust domains | the receiving collector (the entry), which also writes the logs of every zone to files, Prometheus (its alert rules in the `firing` state are the alerts), Jaeger | never: a data-plane workload has no path to the demonstrator cluster, and the zone's egress policy refuses one |

**Declared bypasses of the observability export class (ZT-26).** ZT-26 lets observability APIs bypass
the Zero Trust Connector, each with its own ingress and egress configuration. Two paths carry this
class; each bypasses the Connector only, not the mesh and not the network layer:

- **workloads → zone gateway** (the allow-matrix row above): mesh mTLS by SVID, the network policy
  limited to the gateway's export ports.
- **zone → demonstrator cluster** (the telemetry export): starts in the management plane, so it is
  outside the allow matrix. Its controls: in the zone, an egress policy that lets the zone gateway reach
  the demonstrator cluster's entry address and port and no other external destination
  (`allow-telemetry-export-egress`); the node collectors, on the host network where no pod policy
  applies, name the entry as their only exporter; mutual TLS 1.3 with one client certificate per zone,
  the zone taken from the listener the certificate completes, never from the client's data; on the
  demonstrator cluster, a `LoadBalancer` restricted to the zones' egress addresses with the per-zone
  listeners only, and an ingress policy to the same. It carries telemetry outward only: nothing on the
  demonstrator cluster opens a connection into a zone. During the contingency period it runs over
  public transit; after the move, over the CUG interconnect ([Specifications](specifications.md)).

**Paths the collectors initiate.** These start in the management plane, so they are outside the
allow matrix ([Out of scope](#allow-matrix-data-plane-management-plane)); each has its own control:

- the zone gateway's scrapes of the SPIRE server and the controller-manager, the declared opening
  `observabilityScrape` above;
- the node collectors' scrape of their own node's SPIRE agent on `127.0.0.1:9988`, over the host's
  loopback;
- the zone gateway's read of node readiness and its probe of the revocation status list
  ([ADR-0017](adr/0017-central-observability-backends.md));
- the zone gateway's and the node collectors' export of telemetry out of the zone to the demonstrator
  cluster, the declared bypass above, with its own egress control.

Metrics are pushed from the zones, never pulled into them: the central Prometheus scrapes no target in
a zone.

### Zero Trust Connector routing (ZT-26)

ZT-26 (SRS 3.1.2) routes the ingress and egress of inter-service communication through the Zero
Trust Connector, and lets the protocols and endpoints not related to inter-connector communication
use their own controlled ingress and egress. This section names the component that forwards
application traffic in each direction, the path it takes with the identities, namespaces and ports
that admit it, and the reviewed list of what bypasses it.

**The forwarding components.** The Connector is a set of components, and only two of them forward
application traffic across the zone boundary; both are releases of the `connector-gateway` chart
(`deployment/helm/connector-gateway`), one role each:

- **egress, the zone gateway** (`ztd-connector-gateway`): an Envoy in the data-plane namespace that
  admits named in-zone callers over mesh mutual TLS and forwards their requests to the peer zone's
  entry over TLS it originates itself, verifying the entry's certificate against the peer's CA and
  its subject alternative name. Its service account is the one identity of the namespace with a
  network lane out of the cluster (`ztd-connector-gateway-peer`, a Cilium policy selecting the
  account, not a label another pod could carry): to the peer entry's address and port, nothing else.
- **ingress, the zone entry** (`ztd-edge`): an Envoy behind the zone's `LoadBalancer` that
  terminates TLS from outside and forwards every request to one upstream in the zone, the
  Participant backend, which reaches the protected resource only through the guard. With the TRAIN
  allow list enabled (ZT-18, off by default) it demands the counter-connector's client certificate
  and forwards only for a peer the trust list names
  ([TRAIN allow list of the zone entry](connector.md#train-allow-list-of-the-zone-entry-zt-18)).

The other Connector components do not forward: the Connector service (`ztd-connector`) serves the
OAuth endpoints (registration, challenge, token, JWKS); the guard (`ztd-guard`) is the policy
enforcement point in front of the protected resource, which forwards an allowed request to the
resource inside the zone; the policy evaluator and the token store answer the guard. A mesh pair
admits a caller to a port; it routes nothing.

**The path, both directions.** Zone A holds the egress role and zone B the ingress role: the
protected resource runs in zone B, and zone A runs no application that zone B calls, so zone A has
no entry and zone B no egress route. Each row is one hop; every in-zone hop is mesh mutual TLS
under the destination's AuthorizationPolicy, every hop is admitted by a NetworkPolicy lane.

| Hop | Source (identity) | Destination, port | Mesh rule (principal admitted) | Network lane |
|---|---|---|---|---|
| zone A caller → zone gateway | `spiffe://zone-a.trust.invalid/ns/ztd-data/sa/backend` | `ztd-connector-gateway.ztd-data`, 8080 (HTTP) | `ztd-connector-gateway-callers` (that principal, port 8080) | `ztd-connector-gateway-callers` ingress from the caller's pods (`app.kubernetes.io/name: backend`); `allow-intra-plane` |
| zone gateway → zone B entry | `ztd-connector-gateway` (TLS client; verifies the entry's CA and its address) | the zone B entry's address, 443 | none: outside the mesh | `ztd-connector-gateway-peer` (CiliumNetworkPolicy): the gateway's service account to that address and port only |
| outside → zone B entry | any client the entry's `sourceRanges` admit (TLS, server-authenticated) | `ztd-edge.ztd-m3-b`, 443 → 8443 | `ztd-edge-public` (port 8443; mutual TLS off on that port only, `ztd-edge-tls`) | `ztd-edge-entry` ingress from `sourceRanges` on 8443 |
| entry → Participant backend | `spiffe://zone-b.trust.invalid/ns/ztd-m3-b/sa/ztd-edge` | `ztd-participant.ztd-m3-b`, 8080 | zone B's own `ztd-participant-identities` (that principal); released from `deployment/helm/application-service` with `connectorRoute`, the `-entry` AuthorizationPolicy (`ztd-participant-entry`, that principal, port 8080) | `ztd-edge-upstream` egress; zone B's own `ztd-participant` ingress from the entry's pods, or, from the chart, the `-entry` NetworkPolicy (`ztd-participant-entry`, ingress from the entry's pods on 8080) |
| Participant backend → guard | `.../ns/ztd-m3-b/sa/ztd-participant` | `ztd-guard.ztd-m3-b`, 8080, `POST /demo` | `ztd-guard-caller` | `ztd-participant` egress, `ztd-guard-guard-path` ingress |
| guard → protected resource | `.../ns/ztd-m3-b/sa/ztd-guard` | `ztd-protected-resource.ztd-m3-b`, 8080, `POST /demo` | `ztd-protected-resource-caller` | `ztd-guard-guard-path` egress, `ztd-protected-resource-guard-path` ingress (the guard only) |

The guard's own calls (the policy evaluator's `POST /decision`, the token store's substitution and
replay check, the Connector's JWKS) and the Participant backend's token calls to the Connector stay
inside zone B and are listed with the guard chart (`deployment/helm/guard`).

**The direct paths, refused.** A data-plane workload of zone A that calls the peer entry itself,
around the gateway, is dropped by the network layer: the namespace's default deny has no egress out
of the cluster except the gateway's lane. A workload with the caller's labels and another identity is
refused by the gateway's proxy. In zone B the only Services reachable from outside are the entry and
the two declared TRAIN listeners below (DNS, the TSPA public entry), the protected resource admits the guard alone at both
layers, and a workload of the data-plane namespace reaches none of the M3 services. The proof is
`scripts/verify-connector-routing/verify.sh` (its README); `kind.sh` beside it rehearses both roles on
kind, with a peer entry outside the cluster.

**The address in the gateway's lane.** The peer entry is outside the cluster and holds no identity
in this mesh, so its lane names its address, as the telemetry export's does (ZT-25 governs the
policies between workloads of the mesh); the address is a zone fact given to the release at install,
never committed. The transport between the zones is TLS over public transit, authenticated by the
entry's certificate under a demonstration CA: it is neither the attested channel (ZT-31, ZT-35) nor
the CUG interconnect, declared in [Specifications](specifications.md).

#### Through the attested channel

The composition of the zone gateway with the attested-channel gateway
([Attested-channel gateway](atls-gateway.md#interface-for-the-routing)) is **TLS inside aTLS**: the zone
gateway keeps its own TLS to zone B's entry, end to end, with its client certificate and its checks of
the entry's name and CA, and the two attested gateways carry those bytes between the zones over a
mutually attested TLS 1.3 channel (ZT-28) without terminating or reading them. Both charts render it
as opt-in modes (`connector-gateway`: `egress.channel`, `ingress.behindChannel`); the direct modes
above stay the default until the rollout on the zones. As above, zone A has no entry, zone B no
egress: the A → B direction only, in six hops.

| # | Hop (`connector-hop`) | Source (identity) | Destination, port | Mesh rule | Network lane | L7 owner |
|---|---|---|---|---|---|---|
| 1 | zone A caller → zone gateway (`caller-to-gateway`) | `.../ns/ztd-data/sa/<caller>` | `ztd-connector-gateway.ztd-data`, 8080 (`http`) | `ztd-connector-gateway-callers` | `ztd-connector-gateway-callers` ingress | sidecar |
| 2 | zone gateway → attested egress (`gateway-to-channel`; `caller-to-gateway` on the attested side) | `spiffe://zone-a.trust.invalid/ns/ztd-data/sa/ztd-connector-gateway`; inside, its own TLS: SNI and DNS SAN `ztd-edge.ztd-m3-b.svc.cluster.local`, its client certificate | `ztd-atls-gateway-egress.ztd-data`, 8080 (`tcp-egress`) | `ztd-atls-gateway-callers` (that principal) | `ztd-connector-gateway-channel` egress, `ztd-atls-gateway-callers` ingress; `ztd-connector-gateway-dns` to the resolver | sidecar |
| 3 | attested egress → zone B's attested ingress (`gateway-to-peer`) | `spiffe://zone-a/gateway` (zone PKI certificate, mutual attestation through cmcd) | zone B's attested ingress address, 443 | none: outside the mesh | `ztd-atls-gateway-peer` (CiliumNetworkPolicy): the account `atls-gateway` and the egress role to that address and port only | none |
| 4 | outside → attested ingress (`outside-to-entry`) | the peer's attested egress, checked for `spiffe://zone-a/gateway` | `ztd-atls-gateway-ingress.ztd-m3-b`, 443 → 8443 (`tcp-atls`) | `ztd-atls-gateway-public` (mesh mutual TLS off on that port only, `ztd-atls-gateway-tls`) | `ztd-atls-gateway-entry` from `sourceRanges` | none |
| 5 | attested ingress → zone B entry (`entry-to-upstream` on the attested side, `channel-to-entry` on the entry's) | `spiffe://zone-b.trust.invalid/ns/ztd-m3-b/sa/atls-gateway`; the bytes, intact, are the zone gateway's TLS | `ztd-edge.ztd-m3-b`, 8443 (`https`, ClusterIP), mesh mutual TLS STRICT | `ztd-edge-channel` (that principal, no HTTP field) | `ztd-atls-gateway-upstream` egress, `ztd-edge-entry` ingress from the attested ingress's pods | sidecar |
| 6 | entry → Participant backend (`entry-to-upstream`) | `.../ns/ztd-m3-b/sa/ztd-edge` | `ztd-participant.ztd-m3-b`, 8080 | `ztd-participant-identities` (zone B's own, unchanged); from the chart, `ztd-participant-entry` AuthorizationPolicy | `ztd-edge-upstream` egress; from the chart, `ztd-participant-entry` NetworkPolicy ingress. The hop is carried by `ztd-edge-upstream` and, when the Participant is released from `deployment/helm/application-service` with `connectorRoute`, by its `<name>-entry` NetworkPolicy and AuthorizationPolicy | sidecar |

The entry decides on the zone gateway's client certificate as without the channel, the TRAIN allow
list (ZT-18) included ([TRAIN allow list](connector.md#train-allow-list-of-the-zone-entry-zt-18));
the attested gateways' checks come on top. Zone A's zone gateway has no lane out of the cluster: its
one lane is to the attested egress pods, and the attested egress's lane out selects its role, so the
ingress pods of the same account get none. Zone B's public address is the attested ingress's;
`ztd-edge` has none. Hops 2, 5 and 6 are each opened by two releases, and both name the same owner:
`scripts/ci/check-policy-l7-owner.sh` renders the releases of each zone together
(`deployment/helm/ztd/ci/composition/`; zone B's includes the Participant from
`deployment/helm/application-service`) and fails a path with two owners or a channel mode that
renders a hop out of the mesh. Two rules are one path when namespace and port are equal and, at each
end, one plain label selector contains the other, as the Participant's `-entry` (name and instance) and
`ztd-edge-upstream` (name) do; other selectors only when equal. Only the repository's chart carries
hop 6 on the Participant's side: zone B's own Participant policies (`ztd-participant-identities` and
its `ztd-participant` lane) are deployed by the zone, not rendered from this repository, and not
checked; the composition's Participant is a CI stand-in. `scripts/ci/check-policy-addresses.sh` excuses no address in a channel
mode. Each gateway leaves one record per request: the zone gateway's access record (`peer`, the
entry's server name), the two attested gateways' channel decisions, and the entry's record. The proof
on two kind zones is `scripts/verify-connector-channel/` (its README; record
[connector-channel-kind-2026-11-30](evidences/connector-channel-kind-2026-11-30/README.md)).

**L7 owner of the Connector paths** (extending [the paths outside the matrix](#l7-owner-of-the-paths-outside-the-matrix)):

| Path | L7 owner | Why |
|---|---|---|
| caller → zone gateway | `sidecar` | mesh traffic under STRICT mTLS; the gateway's sidecar decides on the caller's identity (`ztd-connector-gateway-callers`); the gateway's Envoy routes every path to the peer and decides nothing |
| zone gateway → peer entry | `none` | TLS out of the cluster; no proxy of this zone decides on it, Cilium holds it at L3/L4 |
| outside → zone entry | `none` | mutual TLS is off on the entry's port; its sidecar admits the port, and the entry's Envoy routes every path to its upstream |
| zone gateway → attested egress (channel mode) | `sidecar` | mesh traffic under STRICT mTLS; the attested egress's sidecar decides on the gateway's identity (`ztd-atls-gateway-callers`); the port is TCP, so it routes nothing by HTTP |
| attested ingress → zone entry (behind the channel) | `sidecar` | mesh traffic under STRICT mTLS; the entry's sidecar admits the attested ingress's identity (`ztd-edge-channel`); the port carries TLS, so no HTTP field applies |
| entry → Participant backend, backend → guard, guard → resource | `sidecar` | the destination's sidecar decides (the rules above); the guard's `ext_authz` decision is the policy decision of the protected call (IF-05), not a second mesh decision |

Each of the chart's policies covers one hop and carries the hop (`ztd.facis.io/connector-hop`) and its
owner (`ztd.facis.io/l7-owner`); `scripts/ci/check-policy-l7-owner.sh` fails a rendering whose owner
contradicts this table.

**The bypass list (ZT-26).** Every path that enters or leaves a zone without the Connector, with
its reason and the policies that control it. A path not listed here does not exist: the default
deny drops it. Checked against the live zones on 21 Nov 2026 (the NetworkPolicies and Cilium
policies of every namespace and every Service of type `LoadBalancer` or `NodePort`); no path out of a
zone is left unrestricted.

| Class | Path | Reason | Controlled by |
|---|---|---|---|
| Name resolution | plane workloads → the cluster resolver (`kube-dns`), 53 (8053 on the zones) | every path above is reached by name; DNS is not mTLS traffic, the mesh cannot govern it | `allow-dns-egress` (umbrella), `ztd-dns` (`ztd-m3-b`, `ztd-partner`, `ztd-train`); the resolver's own upstream is the provider's (`kube-system`, Gardener's policies) |
| Name resolution | outside → the TRAIN zone manager's authoritative DNS (`ztd-train/train-zone-manager-dns`, a `LoadBalancer` on 53) | publishes the trust framework's DNS zone (TRAIN, ZT-35); not application traffic; authoritative only (a query outside its zone is refused) | `train-zone-manager-dns-ingress` (a CiliumNetworkPolicy by entity under Cilium, a NetworkPolicy `ipBlock` elsewhere; zone B only); held to its scope by the routing proof |
| Public ingress (TRAIN publication) | outside → the TSPA public entry (`ztd-train/tspa-public`, a `LoadBalancer` on 443, zone B), and that entry → the public internet on 443 | publishes the zone's trust list, its verifiable credential and `/.well-known/did.json` under `did:web:tspa.facis.cloud` (TRAIN, ZT-35); approved by the project lead on 21 Nov 2026. Read-only: Caddy, TLS 1.3 only, passes `GET`/`HEAD` of `/tspa-service/tspa/v1/<framework>/trust-list` and `.../vc/trust-list` and serves `/.well-known/did.json`; every other path, writes, the actuator and the API documentation answer 404 (`POST` on the DID document 405). Its outward lane is the certificate's ACME issuance; it reaches no address inside the cluster | Service `tspa-public`; NetworkPolicy `tspa-public`: ingress from anywhere to 8443 only, egress to 443 outside the private and cluster ranges only (ACME); the TSPA API itself (`tspa-service`) stays behind `ztd-partner-to-train-apis`. Held to its scope by the routing proof (a write answers 404, TLS 1.2 is refused) |
| Observability export | data-plane workloads → the zone's collector, 4317/4318 | ZT-27, ZT-52 ([allow matrix](#allow-matrix-data-plane-management-plane)) | `allow-workloads-to-otel-collector-*`, `allow-workloads-to-otel-collector` |
| Observability export | the zone gateway and the node collectors → the demonstrator cluster's entry | the export out of the zone ([Observability placement](#observability-placement-zt-55-zt-26)) | `allow-telemetry-export-egress`; not yet installed on the zones (no collector runs there) |
| Cluster administration | the API server → the control planes' webhooks; the SPIRE agents → the SPIRE server; the meshed pods → istiod's xDS; the management plane → the API server; the zone gateway's scrapes | [Declared openings](#declared-openings-of-the-network-baseline) | `controlPlaneWebhooks`, `identityServer`, `meshControlPlane`, `kubeApi`, `observabilityScrape`; on zone B also `ztd-m3-b-to-istiod` and `ztd-partner-to-istiod` (the non-plane meshed namespaces' xDS) |
| Cluster administration | operators and the pipeline → the API server; Argo CD → its Git remote and the API server | administration of the cluster and of the admission policy objects (Argo CD) | the provider's API endpoint; `argocd` namespace: `argocd-default-deny`, `default-deny-egress`, `allow-git-egress`, `allow-kube-api-egress`, `allow-dns-egress` |
| Other: secrets | the M3 Connector service and token store → OpenBao (`ztd-mgmt`), 8200 | the token store's and the Connector's keys and credentials (ZT-11); in-zone, not inter-zone, so not a Connector bypass, listed because it reaches the management plane from outside the allow matrix | `ztd-m3-b-to-openbao` (NetworkPolicy and AuthorizationPolicy, zone B) |
| Other: node level | the kubelet's image pulls; the provider's `kube-system` agents (VPN to the seed, metrics) | node and provider operation, outside every plane namespace | the provider's policies (`gardener.cloud--*`) |

| Other: diagnostics | the `source-ip-check` pods of `ztd-network-check` (both zones, unmeshed) → one another, 8080 | the pod-to-pod source-address check of the network baseline (each pod answers with its caller's address); no other lane, and nothing in the repository uses them | `diagnostic-traffic`: ingress and egress between those pods on 8080 only; its unrestricted egress was narrowed on both zones on 21 Nov 2026 ([evidence](evidences/connector-routing/README.md)) |

One namespace of zone B is named so it is not mistaken for uncovered: `ztd-partner`, a partner's
integration space under default deny, with its own `ztd-dns` and xDS lanes, `ztd-partner-to-train-apis`
toward TRAIN, and no `LoadBalancer` or `NodePort` (its quota allows none).

### Staleness matrix

Maximum window in which a revoked or rotated artefact still authorises. The allow matrix governs
which management-plane decisions may travel to the data plane; the staleness matrix bounds how long
they take to arrive. The staleness matrix is deliberately broader than the allow matrix: a row is
in scope because its freshness bounds an authorisation, not because its producer is one of the five
components ZT-55 (SRS 3.3) names, so rows for artefacts outside those five are not to be removed
as inconsistencies. These values are what §6 commits to, and configuration has to meet them.

The test column names the scenario tag that proves each row's window, in the form the acceptance
harness requires: the requirement row and its acceptance test identifier ([Tags](bdd.md#tags)). A
tag is named here even where its scenario is not yet written — the matrix is the specification that
scenario is written from, and the traceability sheet reports the row as uncovered until it exists.

| Artefact | Rotation/lifetime | Cache or held outcome | Max stale-authorisation window | Enforced by | Test |
|---|---|---|---|---|---|
| SVID | 1 h TTL | in-process | ≤ 1 h | mesh | `@ZT-24 @BDD-ZT-024` |
| Connector issuer JWKS | rotate on demand | guard cache 5 min | ≤ 5 min | connector guard | `@ZT-22 @BDD-ZT-022` |
| Access token | 300 s lifetime | — | ≤ 300 s after revocation of its basis | guard and token store | `@ZT-22 @BDD-ZT-022` |
| Policy bundle | declared by pull request; bundle sidecar polls 10 s | TSA in-memory policy | kubelet ConfigMap refresh (about 1 min) + 10 s after the declaration is synced | TSA policy engine and its bundle sidecar ([TSA policy evaluation](tsa-policy.md)) | `@ZT-20 @BDD-ZT-020` |
| Trust list / measurement | TTL 300 s | TCR/gateway | ≤ 300 s + channel lifetime 15 min ⇒ ≤ ~20 min for an established channel (bounded by channel re-establishment) | aTLS gateway | `@ZT-35 @BDD-ZT-035` |
| Credential revocation | checked per verification | outcome relied on 120 s | ≤ token lifetime + outcome reliance period; in force ≤ 300 s + 120 s | backend and token store | `@ZT-51 @BDD-ZT-051` |

- **Trust list / measurement.** The window bounds the locally held copy from the moment the
  published list changes, not the time until it changes upstream: the trust list is not
  provisioned by this project.
- **Connector issuer JWKS.** The connector guard validates token signatures against the
  connector's own published key set, so that is the artefact this row bounds. No requirement
  governs that key set's freshness directly: the SRS names neither a key set nor its rotation. The
  row carries the tag of the requirement whose behaviour depends on it. ZT-22 (SRS 3.1.1) requires
  the access token a participant backend presents to be checked and, if valid, upstreamed; that
  check is made against this key set, so a key set stale past a rotation makes it fail. The key
  set itself is produced by the OAuth2 server that ZT-21 (SRS 3.1.1) mandates.
