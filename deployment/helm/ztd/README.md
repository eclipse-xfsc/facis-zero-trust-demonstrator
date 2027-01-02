# ztd — umbrella chart for one zone

Lays a zone down before any component is installed: the plane namespaces, the network-layer
baseline, the allow-matrix lanes and the hook-weight bands that order the jobs of everything
installed after it. The design is described in
[docs/umbrella-chart.md](../../../docs/umbrella-chart.md); this file documents the chart itself.

The chart is the first of the eight releases of a zone, installed with the others by
`scripts/install-zone/install.sh` (umbrella, `spire-crds`, `spire`, `istio-base`, `istiod`,
`istio-cni`, `zone-policy`, `ztd-openbao`). Alone, as the evidence script does:

```bash
helm dependency build deployment/helm/ztd   # Gatekeeper and the two admission charts
helm upgrade --install ztd deployment/helm/ztd -n ztd-system --create-namespace \
  -f deployment/helm/ztd/zones/<zone>.yaml --wait
```

A zone that sets `admission.install: true` gets one more release from the installer, the last: this chart
again, as release `gatekeeper` in `gatekeeper-system` (the admission release), rendering only the
admission stack - Gatekeeper, the image-verification provider, the admission policy and the
admission pool. Why a second release, its four install stages and the migration from
`scripts/admission/install.sh` are in
[docs/umbrella-chart.md](../../../docs/umbrella-chart.md#admission-in-the-umbrella).

## Release namespace

Helm cannot own or label the namespace it installs into, so the release lives in a namespace of
its own (`ztd-system` above) that carries no plane semantics: it holds the release record and the
hook jobs, nothing else. The plane namespaces are created and labelled by the chart, and removed
by `helm uninstall`.

## Cluster-scoped footprint

Installing the chart needs rights beyond one namespace: it creates the plane namespaces, a
ClusterRole and ClusterRoleBinding for the verification job (read-only on namespaces and network
policies, removed with the job by its hook policy) and, only in the parked ambient mode with Cilium
(`mesh.mode=ambient` with `cni.cilium.enabled=true`), one CiliumClusterwideNetworkPolicy. It ships
no CRD; its Cilium policies are instances of Cilium's own CRDs and are rendered only where Cilium is
enabled. In the sidecar baseline nothing cluster-wide beyond the namespaces and the verification
job's role is created. Everything else is namespaced and lives in the plane namespaces, the
control-plane namespaces included.

## Cilium requirement

With a mesh (`mesh.mode` other than `none`) the chart needs Cilium (`cni.cilium.enabled: true`) and
fails rendering otherwise: the openings of the control planes whose source is not a pod (the API
server, the host-networked SPIRE agents) and the API lane are `CiliumNetworkPolicy` objects by
entity, because a Kubernetes NetworkPolicy cannot name those sources. A zone on another CNI needs a
declared derogation of the preferred stack first (`docs/workload-identity.md`).

The one declared derogation is `cni.derogation: calico-ambient`
([ADR-0018](../../../docs/adr/0018-service-mesh-on-the-demonstrator-cluster.md)): the demonstrator
cluster (`zones/ionos.yaml`), whose CNI is its provider's Calico, runs the mesh in ambient mode
without SPIRE. The schema allows it only with `mesh.mode: ambient` and `cni.cilium.enabled: false`,
and then requires `networkPolicy.kubeApi.cidrs` (each a single `/32`) and `networkPolicy.controlPlaneWebhooks.fromPods`;
a sidecar zone without Cilium is refused even with it. Under the derogation the openings are plain
Kubernetes NetworkPolicies (`templates/networkpolicy-ambient-calico.yaml`, below) and no Cilium
object is rendered.

## Values

| Key | Default | Meaning |
|---|---|---|
| `zone.name` | none, required | Zone identifier (`zone-a`, `zone-b`, `ionos`, `kind`) |
| `zone.kubernetesVersion` | none, required | Server version recorded at stand-up; `scripts/verify-umbrella` asserts it |
| `zone.storageClass` | none, required | Storage class the zone provides to persistent components |
| `zone.loadBalancer.type` | none, required | `cloud`, `metallb` or `none` |
| `zone.role` | `participant` | `participant` (a zone: planes, mesh, collectors) or `demonstrator` (the demonstrator cluster: the backends' namespace, and with `mesh.mode: ambient` (IONOS, ADR-0018) also the planes of the ambient mesh; with `mesh.mode: none` (the kind demonstrator) the backends' namespace only; never sidecar mode); `scripts/install-zone/install.sh` chooses the releases by it. Any other value is refused |
| `zone.trustDomain` | none; required where `mesh.mode` is not `none` | The zone's SPIFFE trust domain: a name under the DNS zone delegated to the trust framework, one per zone (`kind.facis-ztd.local` on kind; `zone-a.trust.facis.cloud` and `zone-b.trust.facis.cloud` on the participant clusters). Read by the installer for SPIRE and the mesh; fixed at the first SPIRE install |
| `planes.management.namespace` | `ztd-mgmt` | Management-plane namespace |
| `planes.data.namespace` | `ztd-data` | Data-plane namespace |
| `planes.extra` | `[]` | Further `{name, plane, mesh}` namespaces: the control planes `spire-system` and `istio-system` (management, `mesh: false`) and any a component task adds. `mesh: false` leaves out the mesh label |
| `planes.namespaceLabels` | `{}` | Labels the cluster's provider asks of the namespaces it should leave alone, set on every namespace the umbrella creates (never the plane, mesh or admission label). On the Gardener clusters of zone A and zone B: `apiserver-proxy.networking.gardener.cloud/inject: disable`, so that the provider's webhook does not point the pods at the API server's public name, which the `kubeApi` lane (the `kube-apiserver` entity) does not admit |
| `admission.policy.managedBy` | `helm` | Who owns the policy objects: `helm`, the admission release renders them; `argocd`, an Argo CD on the cluster keeps them and the release renders none (zone A, zone B) |
| `admission.install` | `false` | The zone installer installs and upgrades the admission stack from this chart as release `gatekeeper` in `gatekeeper-system`, with the settings below. Off: nothing changes on a zone whose admission is installed by `scripts/admission/install.sh` |
| `gatekeeper.replicas`, `admissionProvider.*`, `admissionPool.*` | Gatekeeper chart, [admission](../admission/values.yaml) and [admission-pool](../admission-pool/values.yaml) defaults | The admission release's settings, read only there: Gatekeeper's webhook replicas; the provider's image digest, trust policy (`trust.repositories`, `trust.publicKeys`, `trust.allowedDigests`) and replicas - the constraints take the same repositories and allow-list; the pool's namespaces. Gatekeeper's other values come from `deployment/admission/gatekeeper-values.yaml` and its image pins from `scripts/tools/pins.env`, added by the installer |
| `gatekeeper.enabled`, `admissionProvider.enabled`, `admissionPool.enabled`, `admissionPolicy.templates`, `admissionPolicy.constraints` | `false` | The admission release's switches, set by the installer stage by stage; a zone file may not set them, and the chart refuses every admission part without `gatekeeper.enabled` (with it, it renders nothing of release `ztd`) |
| `admission.enforceDataPlane` | `false` | Labels the data-plane namespace (`planes.data.namespace`, that namespace only) `facis.ztd/admission-proof=true`, which puts its workloads under the Gatekeeper image policy ([deployment/admission](../../admission)). Management, extra plane and control-plane namespaces never get it; `planes.namespaceLabels` may not set it. Install Gatekeeper and the provider first, with the injected Istio proxy digest on the allow-list (`admissionProvider.trust.allowedDigests`, or `ALLOWED_DIGESTS` of `scripts/admission/install.sh`), and run `scripts/admission/preflight-data-plane.sh <namespace>` before turning it on; with the label, a Gatekeeper or provider outage denies admission there |
| `mesh.mode` | `sidecar` | `sidecar` (the ADR-0009 baseline of the zones), `ambient` (the demonstrator cluster under the derogation, ADR-0018; parked with Cilium) or `none`; sets the namespace label. In ambient mode the allow-matrix lanes that name ports also name the HBONE port 15008. Sidecar mode refuses a `zone.kubernetesVersion` below 1.33 (native sidecars) |
| `mesh.revision` | `""` | Sidecar mode: pin an Istio revision (`istio.io/rev`) instead of the default injector |
| `cni.cilium.enabled` | `true` | Render the Cilium-specific pieces: the entity openings and the API lane, and the host-probe exception of the parked ambient mode. Required with a mesh, unless `cni.derogation` is declared |
| `cni.cilium.version` | none; required where `cni.cilium.enabled` is true | The Cilium version the zone is verified against, bare `major.minor.patch` (the `cilium` DaemonSet's image tag without the leading `v`: `1.19.6` on the participant clusters, `1.20.2` on kind). `scripts/verify-mesh-identity` fails when the running Cilium differs |
| `cni.derogation` | `""` | The declared CNI derogation: `calico-ambient` (ADR-0018), allowed only with `mesh.mode: ambient` and Cilium off; requires `networkPolicy.kubeApi.cidrs` and `networkPolicy.controlPlaneWebhooks.fromPods`. Empty declares none |
| `networkPolicy.defaultDeny` | `true` | Default deny, ingress and egress, in every plane namespace |
| `networkPolicy.dns.*` | kube-dns in `kube-system`, port 53 | The declared DNS bypass, the resolver pods' port only (`ports`: the kube-dns Service's targetPort, 8053 on the Gardener clusters of zone A and zone B) |
| `networkPolicy.intraPlane` | `true` | Pods within one plane namespace may reach each other at L3/L4 |
| `networkPolicy.kubeApi.*` | off | Management-plane egress to the API server; required where `mesh.mode` is not `none`. With Cilium a policy to the `kube-apiserver` entity on the `kubernetes` Service port 443 and on `ports` (`cidrs` recorded only); without, an `ipBlock` to `cidrs` (required) on `ports`, a per-zone fact |
| `networkPolicy.meshControlPlane.*` | off; istiod (`app: istiod`) in `istio-system`, 15012 | Declared opening: every meshed plane namespace → istiod's xDS port (egress there, ingress in `istio-system`); under the derogation ztunnel (`app: ztunnel` in the same namespace) → istiod's xDS port instead |
| `networkPolicy.controlPlaneWebhooks.*` | off; entities `kube-apiserver`, `host`, `remote-node`; no `fromEndpoints`; istiod 15017, controller-manager 9443 | Declared opening: the API server → the admission webhooks of both control planes (Cilium, by entity) |
| `networkPolicy.controlPlaneWebhooks.fromPods` | `[]` | Under the derogation: `{namespace, podSelector}` of the provider's pods through which the API server reaches in-cluster webhooks (the demonstrator cluster: `kube-system`, `k8s-app: konnectivity-agent`); required there; a zone fact, never an address. Only targets in a plane namespace of the zone are opened |
| `networkPolicy.controlPlaneWebhooks.fromEndpoints` | `[]` | Cilium endpoint selectors of the provider's pod that relays the API server's calls to in-cluster webhooks (Gardener: `vpn-shoot` in `kube-system`), admitted on the same webhook ports; a zone fact, never an address |
| `networkPolicy.identityServer.*` | off; SPIRE server (`app.kubernetes.io/name: server`) in `spire-system`, 8081, entities `host`, `remote-node` | Declared opening: the host-networked SPIRE agents → the SPIRE server (Cilium, by entity) |
| `networkPolicy.observabilityScrape.*` | off; SPIRE server (`app.kubernetes.io/name: server`) in `spire-system`, Service `spire-server-metrics`, ports 9988 and 8082 | Declared opening: the zone gateway → the SPIRE server's and the controller-manager's metrics ports (NetworkPolicy pair), and a ClusterIP Service on them |
| `telemetryExport.entry.*` | no address; port 4317; server name `otel-entry.ztd-observability.svc`; transport `contingency-public-transit`; no `inCluster` | Participant role: the demonstrator cluster's entry (a /32 `address`, or `inCluster` on kind), this zone's listener `port`, the name in the entry's certificate, and the transport recorded in the export proof. Renders `allow-telemetry-export-egress` once an address is named |
| `telemetryExport.gateway.podSelector` | the release `otel-gateway`'s labels | The zone gateway's pods: source of the export egress and of the SPIRE metrics lane |
| `telemetryExport.revocationStatusListUrl` | `""` | The status list the zone gateway probes every 5 s; read by the installer, required with the telemetry releases |
| `telemetryExport.clientSecret` | `ztd-telemetry-client` | The Secret holding the zone's client certificate, in `ztd-otel-node` and the management namespace; read by the installer |
| `observabilityBackends.*` | `ztd-observability`; no zone; no source range; 30 d, 9 GB | Demonstrator role: the backends' namespace, the entry's per-zone listeners (`entry.zones`), its sources (`entry.sourceRanges`, IPv4 ranges of prefix `/16` to `/32`, or `entry.inClusterSources` on kind), Prometheus's retention, its size bound and the volume sizes |
| `allowMatrix` | the lanes of architecture §6 | Data-plane → management-plane lanes, as data, each with the caller's `serviceAccount` (see below) |
| `intraPlanePairs` | `cmcd-to-estserver` | Pairs inside one plane namespace between components of different releases, enforced at the mesh layer only (see below) |
| `verification.enabled` | `true` | Post-install job that reads the layout back and fails the release if it is wrong |
| `verification.image` | `curlimages/curl` by digest | Image of the verification job |
| `estserver.install`, `estserver.namespace`, `estserver.values` | `false`, `""`, `{}` | The zone installer installs the enrolment server release `ztd-estserver` ([deployment/helm/estserver](../estserver/README.md)) into `estserver.namespace`, which must be `cmcd.namespace`, before the attester; a zone that installs the attester installs it too. The umbrella renders nothing from it |
| `cmcd.install`, `cmcd.namespace`, `cmcd.values` | `false`, `""`, `{}` | The zone installer installs the attester release `ztd-cmcd` ([deployment/helm/cmcd](../cmcd/README.md)) into `cmcd.namespace` (the management plane) with `cmcd.values`; the umbrella renders nothing from the block |
| `atlsGateway.install`, `atlsGateway.namespace`, `atlsGateway.values` | `false`, `""`, `{}` | The zone installer installs the attested-channel gateway release `ztd-atls-gateway` ([deployment/helm/atls-gateway](../atls-gateway/README.md)) into `atlsGateway.namespace` (the data plane) with `atlsGateway.values`, `zone.trustDomain` and the zone's attestation configuration from Git; the umbrella renders nothing from the block |
| `openbao.*`, `openbaoBootstrap`, `openbaoExternal` | unset | Refused by the schema: the chart installs no OpenBao (below), and no zone file places the release `ztd-openbao` on a node |
| `openbaoKubernetesAuth` | off, no key, no role | Not rendered here: the installer passes it to `ztd-openbao` as `kubernetesAuth` and turns on that release's auth-delegator binding with `enabled`: the workloads that log in to OpenBao with their own service-account identity (`roles`) and the transit keys they sign with (`signingKeys`); applied at the store's first install; see [Secrets, Kubernetes auth](../../../docs/secrets.md#kubernetes-auth) |
| `openbaoServiceTokens[]` | `[]` | Not rendered here: the installer passes it to `ztd-openbao` as `bootstrap.serviceTokens`, the components that sign with OpenBao transit (`name`, `transitMount`, `period`); see [Secrets, service tokens](../../../docs/secrets.md#service-tokens) |

The chart installs no OpenBao. The secret store is the release `ztd-openbao`, the last of a zone,
from [deployment/helm/ztd-openbao](../ztd-openbao/README.md); its placement, bootstrap, manual unseal
after a restart and secrets baseline are described in [docs/secrets.md](../../../docs/secrets.md).

The zone record has no defaults on purpose and `values.schema.json` enforces it: the chart does
not render until a zone file states what the cluster is. `zones/` holds the zone files;
`ci/values.yaml` is the file the CI chart job and the local kind cluster render with; it enables the
control-plane namespaces and every opening. `ci/admission-values.yaml`, layered on it, is the
admission release without the constraints (their kinds exist only once Gatekeeper has generated
them); the chart check renders both, and CI renders the full admission release through the
installer.

## Declared openings

Beside the DNS bypass, a meshed zone enables four openings for the control planes, each rendered
only when enabled and each documented in `docs/architecture.md` (section 6) and
`docs/workload-identity.md`:

| Opening | Rendered as |
|---|---|
| `meshControlPlane` | `allow-mesh-control-plane-egress` (NetworkPolicy) in each meshed plane namespace; `allow-mesh-control-plane-ingress` in `istio-system` |
| `controlPlaneWebhooks`, `identityServer` | `allow-control-plane-openings` (CiliumNetworkPolicy) in `istio-system` and `spire-system`, one per pod selector |
| `kubeApi` | `allow-kube-api-egress` in each management-plane namespace: a CiliumNetworkPolicy with Cilium, a NetworkPolicy without |
| `observabilityScrape` | `allow-observability-scrape-egress` in the management namespace, `allow-observability-scrape-ingress` and the Service `spire-server-metrics` in `spire-system` |
| `telemetryExport.entry` | `allow-telemetry-export-egress` in the management namespace (the declared ZT-26 observability export) |
| demonstrator role | the backends' namespace with `default-deny`, `allow-dns-egress`, `allow-between-backends`, `allow-telemetry-entry-ingress`, and on kind `allow-telemetry-entry-from-nodes` (CiliumNetworkPolicy) |

Under the derogation `calico-ambient` (ADR-0018) every opening is a Kubernetes NetworkPolicy
labelled and annotated `ztd.facis.io/declared-opening`, and no Cilium object is rendered:

| Opening | Rendered as |
|---|---|
| `controlPlaneWebhooks` | `allow-control-plane-webhooks-<target>` in the target's namespace (`istio-system`: istiod, 15017), ingress from the `fromPods` pods |
| `meshControlPlane` | `allow-mesh-control-plane-ingress` in `istio-system`: ingress to istiod on 15012 from the ztunnel pods; no plane namespace gets egress to istiod |
| `ambientHostProbes` | `allow-ambient-hostprobes` in each meshed plane namespace: ingress from `169.254.7.127/32` on every port, the address Istio SNATs every connection from the node's network namespace to an ambient pod to (the kubelet's probes, and any host-network pod; zone-policy refuses host-network pods in the enrolled namespaces) |
| `kubeApi` | `allow-kube-api-egress` in each management-plane namespace (`istio-system` among them): egress to `cidrs` on `ports` (Calico enforces after kube-proxy's DNAT, so the endpoint port, not 443) |

The Cilium rules set `enableDefaultDeny` false: they add their lane and leave the deny to
`default-deny`. Nothing else opens toward the control planes.

## Allow matrix as data

Each `allowMatrix` entry names a source (`from`) and a destination (`to`), each a plane (or an
explicit namespace, or `namespaceOf: atlsGateway`: the attested gateway's `atlsGateway.namespace` when
the zone sets it, the plane's namespace otherwise) with a pod selector and optional ports, and renders
two NetworkPolicies: an
egress rule in the source namespace and an ingress rule in the destination namespace. The
selectors are the label contract with the component charts (`app.kubernetes.io/name`), so a
component that lands under another name changes the matrix, not the templates.

Every row is enforced at both layers. The source names the service account its pods run under,
`from.serviceAccount`, the last segment of its SPIFFE ID: required when `from.podSelector` names a
workload, refused when it is `{}` (the whole source plane). `scripts/install-zone/install.sh`
copies the rows to the `zone-policy` release, which renders for each an `AuthorizationPolicy`
`allow-<name>` in the destination namespace admitting
`<trust domain>/ns/<source namespace>/sa/<from.serviceAccount>` (or the source namespace for a
whole-plane source) on the row's ports, under a mesh-wide default deny
([zone-policy](../zone-policy/README.md#mesh-authorization)); the installer refuses a zone whose two
renders disagree. A pod with the row's labels but another service account passes the network lane
and is refused by the mesh. `to.serviceAccount` names the destination's account, documentation
only. `enforcedBy` records which layer the architecture holds responsible; both layers enforce the
row either way.

`l7Owner` (required) is the place of record of the row's single L7 enforcement owner, the one
component that may take an L7 decision on the path (SRS Table 4: never both the mesh and Cilium;
ADR-0009, point 2). It takes `sidecar` (the destination's Envoy sidecar, the value of every shipped
row) or `none` (no component decides at L7); the schema refuses a row without it and any other
value. `cilium` is not a value: every row joins two injected plane namespaces under the mesh-wide
STRICT `PeerAuthentication`, so Cilium sees only mTLS ciphertext on the path, and the `zone-policy`
release refuses, in plane namespaces, Cilium policies that send traffic to Cilium's L7 proxy and Cilium Envoy configurations
([zone-policy](../zone-policy/README.md#the-l7-owner-rule)). Both NetworkPolicies of a row carry the
owner as the annotation `ztd.facis.io/l7-owner`: the row's value under `mesh.mode: sidecar`, `none`
under `none` and the parked `ambient` (no per-pod proxy, and ambient deploys no waypoint). The
installer copies the field with the row, so the mesh rule `allow-<name>` carries the same annotation.
The DNS lane (`allow-dns-egress`, annotated `workloads-to-dns`) is plaintext to the cluster
resolver, outside the mesh, and carries `none`. A zone file that overrides `allowMatrix` must state
`l7Owner` on every row; no shipped zone file does.

`intraPlanePairs` has the same entry shape (no `enforcedBy`, no `l7Owner`: an intra-plane pair joins
two injected pods of one plane namespace, and its mesh rule records `sidecar`) for a pair inside one plane
namespace between components of different releases. The network layer is already open inside a
plane namespace (`allow-intra-plane`), so this chart renders nothing for it and only refuses an
entry whose two endpoints are not in one namespace; the installer copies the entries to
`zone-policy` after the matrix rows, where each becomes an allow rule by identity. One entry today,
`cmcd-to-estserver`: the attester fetching its metadata from the zone's enrolment server. A component
that brings another same-plane caller adds its pair here. A release whose own pods call
one another (the secret store's jobs and its server) declares those pairs in its own chart. So does
a release whose service accounts carry its release name, for the pairs from its pods to another
release's pods in the same plane, so that the zone values need not repeat a release name chosen
at install (the OCM wallet, `deployment/helm/ocm-wallet`, to the OpenBao server, NATS and
Cassandra).

## Hook-weight scheme

Six bands of twenty weights, addressed by name through the `ztd.hook.annotations` helper:

```yaml
metadata:
  annotations:
    {{ include "ztd.hook.annotations" (dict "phase" "post-install,post-upgrade" "band" "identity" "offset" 5) | nindent 4 }}
```

Hooks are for Jobs — waits and checks — never for long-lived components, which Helm would not
track as part of the release, and never for something a regular resource needs in order to become
ready, such as a registration: with `--wait`, Helm runs the post-install hooks only after every
regular resource is ready. The chart's own post-install verification job is the example, in the
`verification` band; it also fails the release if a control-plane namespace carries an injection
label. The `zone-policy` chart uses the `identity` band and the `ztd-openbao` chart the `platform`
band, each through a copy of the helper. The bands
order the jobs within a release; the installer orders the releases. Bands and rules are in the
design page.

## Verify locally

```bash
scripts/dev/kind-cilium-up.sh               # kind with Cilium chained, cni.exclusive=false
scripts/verify-umbrella/verify.sh           # installs, re-installs, probes the policies, tears down
scripts/verify-mesh-identity/verify.sh      # the zone with SPIRE and Istio: the eight releases
```

In CI, `helm lint` and `helm template` run with `ci/values.yaml` (sidecar, the ADR-0009 baseline);
the chart is verified with Helm v4.3.0, the version the pipeline pins. The evidence script installs
in sidecar mode and proves the parked ambient mode live, as an excursion and back; it also renders the
demonstrator cluster's zone file with `ci/ionos.overlay.yaml` and the derogation's refusals.
