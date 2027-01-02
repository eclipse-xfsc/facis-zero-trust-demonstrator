# Zone values files

One file per zone, created at stand-up from what the cluster baseline recorded, and
passed to every release of the zone by the zone installer:

```bash
ZONE_VALUES=deployment/helm/ztd/zones/<zone>.yaml KUBE_CONTEXT=<context> \
  scripts/install-zone/install.sh install
```

For a participant zone the installer runs the releases of the path the zone's `mesh.mode` selects,
in order: on the sidecar path (zone A, zone B, kind) ten (the umbrella, `spire-crds`, `spire`,
`istio-base`, `istiod`, `istio-cni`, `zone-policy`, `ztd-openbao`, `otel-node`, `otel-gateway`), on
the ambient path six (the umbrella, `istio-base`, `istiod`, `istio-cni`, `ztunnel`, `zone-policy`;
`scripts/install-zone/README.md`). `ionos.yaml` sets `zone.role: demonstrator`: it installs the
central observability backends (`observabilityBackends`), outside both trust domains
(`docs/adr/0017-central-observability-backends.md`), and, with its `mesh.mode: ambient`, the ambient
path's mesh releases between its umbrella and the backends
(`docs/adr/0018-service-mesh-on-the-demonstrator-cluster.md`). The participant files name their listener on the
demonstrator cluster's entry (`telemetryExport.entry.port`: zone A 4317, zone B 4417); the entry's
address and, for zone B, the revocation status-list URL are recorded once the demonstrator role is
installed (zone A's file states its URL, the status list's Service in the zone), and
until then the installer refuses the two telemetry releases and no other.
The umbrella reads the whole file; the SPIRE, Istio, `zone-policy` and `ztd-openbao` releases read
the zone facts they need from the umbrella's defaults with this file on top (the trust domain, the
storage class, the management namespace, the Cilium switch), so they cannot disagree.

The secret store is not an umbrella value: the umbrella's schema refuses `openbao.enabled` and the
other values it once took for OpenBao. Every sidecar zone the installer installs gets the release
`ztd-openbao` (`deployment/helm/ztd-openbao`), with the zone's `zone.storageClass`; the schema
refuses any key under `openbao`. What a zone file does state for the store is who uses it:
`openbaoServiceTokens` (the components that hold a token) and `openbaoKubernetesAuth` (the workloads
that log in with their own identity, and their signing keys), both read by the installer for that
release and rendered by nothing in the umbrella.

The chart has no defaults for the zone record on purpose. `zone.kubernetesVersion`,
`zone.storageClass` and `zone.loadBalancer.type` are facts about the cluster, and the chart
refuses to render until the file states them, so a zone is never installed on assumed values.
A zone that enables Cilium (`cni.cilium.enabled: true`, the chart's default) also states
`cni.cilium.version`, the Cilium version it is verified against: the tag of the `cilium`
DaemonSet's image without the leading `v` (`1.19.6`), bare `major.minor.patch` like
`zone.kubernetesVersion`; the schema refuses the file without it or with any other form (`v1.19.6`).
The mesh identity proof (`scripts/verify-mesh-identity`) compares it with the Cilium the cluster
runs and fails on a difference, so a provider upgrade of Cilium is detected at the proof's next run.
After such an upgrade, record the new version here and re-run the proof: its section
`default-deny-with-chained-cni` is the re-check of the CNI chain. The kind zone file
(`../ci/values.yaml`) records the version `scripts/dev/kind-cilium-up.sh` installs (`1.20.2`).
Where the mesh runs (`mesh.mode` other than `none`) the file must also state:

- `zone.trustDomain`: the zone's SPIFFE trust domain, a name under the DNS zone delegated to the
  trust framework, one per zone (`zone-a.<zone>`, `zone-b.<zone>`). It is never resolved, so no
  second delegation is requested for it; it is not read off the cluster, and the Technical Design
  Authority confirms it. It is fixed in the SPIRE root CA at install: a zone installed on one name is
  re-installed (a new SPIRE CA, new SVIDs) to move to another.
- `networkPolicy.kubeApi.enabled: true`, with the API server's port (and, without Cilium, its
  addresses): SPIRE and istiod call the API.
- `cni.cilium.enabled: true`: the control-plane openings are Cilium policies by entity; a zone on
  another CNI needs a declared derogation first. The one declared is `cni.derogation:
  calico-ambient` (ADR-0018), for `mesh.mode: ambient` without SPIRE on the provider's Calico: it
  also needs the API endpoint addresses (`networkPolicy.kubeApi.cidrs`, each a single `/32`) and
  the webhook source pods (`networkPolicy.controlPlaneWebhooks.fromPods`).
- `zone.kubernetesVersion` 1.33 or later in sidecar mode (native sidecar containers).
- `planes.extra` with `spire-system` and `istio-system` as management-plane namespaces with
  `mesh: false`, and the openings `meshControlPlane`, `controlPlaneWebhooks` and `identityServer`
  enabled (`docs/workload-identity.md`); the ambient zone without SPIRE lists `istio-system` alone
  and enables `meshControlPlane` and `controlPlaneWebhooks`.

`zone-a.example.yaml` shows the shape with the command that reads each fact off the cluster; the
local kind cluster uses `../ci/values.yaml` (trust domain `kind.facis-ztd.local`).

A zone file records a cluster; it does not mean the chart is installed there. `ionos.yaml` records
the IONOS demonstrator cluster: Istio in ambient mode on the provider's Calico, without SPIRE
([ADR-0018](../../../../docs/adr/0018-service-mesh-on-the-demonstrator-cluster.md)), with the
interim trust domain `ionos.trust.invalid`, the derogation `calico-ambient`, the API port 15700 and
the webhook source `kube-system`/`k8s-app: konnectivity-agent`. The API endpoint addresses stay out
of the repository: the file keeps `networkPolicy.kubeApi.cidrs: []` and does not render on its own.
The zones' egress addresses (`observabilityBackends.entry.sourceRanges`, IPv4 ranges of prefix `/16`
to `/32`, never `0.0.0.0/0`) stay out too, and the installer refuses the file while they are empty. The operator installs from a local, uncommitted copy
that holds both; CI renders the file with `../ci/ionos.overlay.yaml`, which holds documentation-range
addresses (RFC 5737: 192.0.2.0/24 for the API, 198.51.100.0/24 for the zones).
Its installation and proof are described in `docs/environments/ionos.md`.

`zone-a.yaml` and `zone-b.yaml` record the two participant clusters on the Open Sovereign Cloud
(contexts `zerotrust-a` and `zerotrust-b`): Kubernetes `v1.34.7`, StorageClass `default`,
`loadBalancer.type: cloud` (not yet exercised), Cilium 1.19.6 (`cni.cilium.version`) installed by the provider with
`cni-exclusive=false` and tunnel routing (VXLAN), the mesh in sidecar mode, the two control-plane namespaces and the three
openings, and the API lane on port 443 by entity, with no address in the file. Two facts of the
provider's platform are recorded with them: CoreDNS listens on 8053 (`networkPolicy.dns.ports`),
and the zone's namespaces carry Gardener's opt-out label
`apiserver-proxy.networking.gardener.cloud/inject: disable` (`planes.namespaceLabels`), so that the
provider's webhook leaves the pods on the `kubernetes` Service and they reach the API through the
`kubeApi` lane. No zone file places a release on a node: the scheduler places the OpenBao server
and its jobs as it places every other pod (`docs/environments/osc.md`, "The secret store", on the
zones as they were installed before). `ionos.yaml` carries no OpenBao value either: its ambient path
installs no OpenBao.

| Zone file | `zone.trustDomain` | Status |
|---|---|---|
| `zone-a.yaml` | `zone-a.trust.facis.cloud` | final, under the delegated zone `trust.facis.cloud`; installed 2026-12-02 |
| `zone-b.yaml` | `zone-b.trust.facis.cloud` | final, under the delegated zone `trust.facis.cloud`; installed 2026-12-02 |
| `ionos.yaml` | `ionos.trust.invalid` | interim, istiod's mesh trust domain (no SPIRE), not federated with the zones; replaced when the final trust domains are decided |

The interim names let SPIRE and the mesh go onto the clusters before the delegated zone is named.
`.invalid` is a reserved top-level domain that can never resolve or be delegated, so an interim
name cannot be taken for a real one, and the proof recognises it by its `.trust.invalid` suffix. The
mesh-identity proof may leave a zone installed on its interim name, behind its keep opt-in
(`ZTD_KEEP_ZONE`, [scripts/verify-mesh-identity](../../../../scripts/verify-mesh-identity/README.md));
because the name is fixed in the SPIRE root CA, that zone is re-installed with the final name once
it is confirmed. Every re-run of the proof with the keep opt-in also regenerates the SPIRE root CA
and reissues every SVID, which costs nothing while no other workload runs on the clusters.
