# T-Systems Open Sovereign Cloud — zone A and zone B

The two demonstration zones. Zone A holds the participant backend that makes the call; zone B holds
the protected resource it calls. Each is a separate cluster with its own workload identity,
admission control and policy enforcement, and the interesting part of the demonstrator is what
happens between them.

The two clusters were provided on 9 October 2026 and the facts on this page were read off them on
10 October 2026; the provider's Cilium was read again on 25 October 2026, after the provider moved it
to 1.19.6 and to a VXLAN overlay on 21 October. Steps 1 to 4 have been run on both: the proof on
every node has been run on the local kind cluster with the default kind zone file and on zone A and
zone B with their zone files and the keep opt-in, the release `ztd-openbao` included, and every check
passed; the runs on zone A and zone B, of 26 October 2026, left both zones installed on their interim
trust domains, and the zone files record that both were re-installed on their final names on
2 December 2026 (see [What has been run](#what-has-been-run)).
Steps 5 to 7 have not been run. For step 7, the attested gateways were installed on both zones on
15 December 2026 and the A → B channel was established on 15 and 16 December 2026; the record of
those runs holds neither of the step's two journeys
([Observed on the zones on 15 and 16 December 2026](#observed-on-the-zones-on-15-and-16-december-2026)).

## Before you start

You need:

- a kubeconfig for each of the two clusters, with rights to create namespaces and cluster-scoped
  resources. This guide uses the context names the delivered kubeconfigs carry: `zerotrust-a` for
  zone A and `zerotrust-b` for zone B; the mesh-identity proof accepts those two names only;
- network reachability from both clusters to the registries the pinned images are pulled from;
- the zone files `deployment/helm/ztd/zones/zone-a.yaml` and `zone-b.yaml`. Both leave the
  telemetry entry's address empty, and zone B's file also leaves the status-list URL empty, so an
  `install` that names no release is refused before anything is rendered or installed; name the
  releases instead ([The zone layout](#2-the-zone-layout)). Their trust domains
  are `zone-a.trust.facis.cloud` and `zone-b.trust.facis.cloud`, the names `zone-a.<zone>` and
  `zone-b.<zone>` under the DNS zone delegated to the trust framework, `trust.facis.cloud`; the zone
  files record that both zones were re-installed on these names on 2 December 2026, after the interim
  `zone-a.trust.invalid` and `zone-b.trust.invalid`, and the read of 9 December 2026 found `zone-a.trust.facis.cloud`
  and `zone-b.trust.facis.cloud` as the clusters' mesh trust domains ([record](../evidences/bdd-zt-003-2026-12-09/README.md)); a zone
  installed on another name is re-installed with this one
  ([Workload identity](../workload-identity.md#the-trust-domain));
- the DNS zone delegation for the trust framework in place before the trust-list steps (5 to 7),
  which resolve the trust framework's records;
- Helm v4.3.0, the version the pipeline pins, kubectl, `jq`, `curl`, `openssl` and `python3` with
  PyYAML (the zone installer and the proof), istioctl 1.31.5 and the `cilium` CLI;
- this repository checked out.

Check the version first — everything below assumes 1.29 or later, and the mesh needs 1.33 or later:

```bash
kubectl --context zerotrust-a version -o json | jq -r '.serverVersion.gitVersion'   # v1.34.7
```

## 1. CNI: verify the provider's Cilium

Cilium on these clusters is installed and upgraded by the provider (Gardener). It is **not**
installed by us and must not be re-installed, upgraded or reconfigured: the zone only verifies it.
The Istio CNI plugin chains behind it, which needs `cni-exclusive=false`, and the provider already
sets it. For each context:

```bash
kubectl --context zerotrust-a -n kube-system get ds cilium \
  -o jsonpath='{.spec.template.spec.containers[0].image}{"\n"}'          # .../cilium:v1.19.6
kubectl --context zerotrust-a -n kube-system get cm cilium-config \
  -o jsonpath='{.data.cni-exclusive} {.data.bpf-lb-sock-hostns-only}{"\n"}'   # false true
kubectl --context zerotrust-a -n kube-system get cm cilium-config \
  -o jsonpath='{.data.routing-mode} {.data.tunnel-protocol} {.data.ipv4-native-routing-cidr}{"\n"}'   # tunnel vxlan
kubectl --context zerotrust-a -n kube-system get ds cilium                 # 3 desired, 3 ready
```

**Verify:** the image tag is `v1.19.6`, `cni-exclusive` is `false`, `bpf-lb-sock-hostns-only` is
`true` (socket load-balancing stays in the host namespace, so the sidecars see service traffic),
the routing mode is `tunnel` with the `vxlan` protocol and no native-routing range, and every Cilium
pod is ready. In tunnel mode a pod's traffic to a pod on another node keeps the pod's address, so
the destination sees the source pod and its identity, and the policies that admit pods by namespace
or label match across nodes. In native routing with masquerading on, a node whose pod range lies
outside `ipv4-native-routing-cidr` would reach the other nodes' pods with the node's address
instead; the proof's routing check fails on that, naming the nodes. The proof reads the same values
and checks at its end that the DaemonSet and its ConfigMap are unchanged by the run.

**After a provider upgrade of Cilium.** ADR-0001 and ADR-0009 require the CNI chaining order to be
checked again after every Cilium upgrade. Nothing in the repository can observe or trigger the
provider's upgrades here, so each zone file records the Cilium version the zone is verified against
(`cni.cilium.version`, `1.19.6` in `zone-a.yaml` and `zone-b.yaml`), and the mesh identity proof
(`scripts/verify-mesh-identity/verify.sh`, see [the mesh-identity proof](#proving-steps-2-to-4-the-mesh-identity-proof))
compares it with the tag of the `cilium` DaemonSet's image in its preconditions: after a provider
upgrade the proof's next run fails, naming the recorded and the running version. Then update
`cni.cilium.version` in the zone file to the running version and re-run the proof: its section
`default-deny-with-chained-cni` is the re-check, reading every node's CNI configuration through the
Istio CNI agent and failing unless the Istio plugin comes after Cilium, with `cni-exclusive=false`.
The upgrade itself is proven on kind by `scripts/verify-cni-chaining-upgrade/verify.sh`, from this
zones' version to the repository's pin ([CI/CD](../ci-cd.md#cilium-upgrades)). Here the upgrade is
detected at the proof's next run, not at the moment it happens: a narrower reading of the ADRs'
"after every Cilium upgrade", for the reason above.

Facts read off both clusters on 10 October 2026:

| Fact | zone A (`zerotrust-a`) and zone B (`zerotrust-b`) | Read with |
|---|---|---|
| Kubernetes | `v1.34.7` | `kubectl version` |
| Nodes | three workers, Garden Linux 2150.7.0, containerd 2.2.6, provider IDs `onmetal://` | `kubectl get nodes -o wide` |
| Cilium (read on 25 October 2026) | 1.19.6, the provider's DaemonSet, `cni-exclusive=false`, `bpf-lb-sock-hostns-only=true`, kube-proxy replacement, `policy-cidr-match-mode=nodes`; tunnel routing (`routing-mode=tunnel`, `tunnel-protocol=vxlan`, no `ipv4-native-routing-cidr`), with iptables masquerading on (`enable-ipv4-masquerade=true`, `enable-bpf-masquerade=false`) for traffic that leaves the node outside the tunnel | `kubectl -n kube-system get ds cilium`, `get cm cilium-config`; `cilium-dbg status` in a Cilium pod (`Routing: Network: Tunnel [vxlan]`) |
| StorageClass | `default` (the default class, `csi.onmetal.de`) | `kubectl get storageclass` |
| CoreDNS | in `kube-system`, labelled `k8s-app=kube-dns` (the chart default), listening on 8053 behind the Service's port 53 | `kubectl -n kube-system get svc kube-dns` |
| Pod mutation by the provider | `kubernetes-service-host.resources.gardener.cloud` sets `KUBERNETES_SERVICE_HOST` to the API server's public name in every new pod, except in namespaces labelled `apiserver-proxy.networking.gardener.cloud/inject: disable` | `kubectl get mutatingwebhookconfiguration gardener-resource-manager-shoot` |
| API server | outside the cluster, reached through the provider's `apiserver-proxy` pods; the `kubernetes` Service's endpoint port is 443 | `kubectl get endpointslices -n default -l kubernetes.io/service-name=kubernetes` |
| inotify instances | 8192 on every node | through each node's Cilium agent (below) |
| Before the first install | empty: no namespace beyond `default`, `kube-system`, `kube-public`, `kube-node-lease` | `kubectl get ns` |

The inotify instance limit is read on every node through its Cilium agent, read-only:

```bash
for p in $(kubectl --context zerotrust-a -n kube-system get pod -l k8s-app=cilium -o name); do
  kubectl --context zerotrust-a -n kube-system exec "$p" -c cilium-agent -- cat /proc/sys/fs/inotify/max_user_instances
done
```

## 2. The zone layout

Steps 2 to 4 and the secret store are one command. The zone installer installs the zone from its
zone file as eight Helm releases, in this order, each through the deployment lifecycle step (`scripts/lifecycle.sh`: a
server-side dry run, then `helm upgrade --install --wait` with rollback on failure), each waiting on
the previous, and stops at the first release that fails, naming it:

| # | Release | Namespace | Chart | Step |
|---|---|---|---|---|
| 1 | `ztd` | `ztd-system` | `deployment/helm/ztd`, the umbrella | 2 |
| 2 | `spire-crds` | `spire-system` | `spire-crds` 0.6.1 | 3 |
| 3 | `spire` | `spire-system` | `spire` 0.30.4 (SPIRE v1.15.5) | 3 |
| 4 | `istio-base` | `istio-system` | Istio `base` 1.31.5 | 4 |
| 5 | `istiod` | `istio-system` | Istio `istiod` 1.31.5 | 4 |
| 6 | `istio-cni` | `istio-system` | Istio `cni` 1.31.5 | 4 |
| 7 | `zone-policy` | `istio-system` | `deployment/helm/zone-policy` | 3 and 4 |
| 8 | `ztd-openbao` | `ztd-mgmt` | `deployment/helm/ztd-openbao`, wrapping `openbao` 0.28.3 (OpenBao v2.5.4) | [the secret store](#the-secret-store) |

The zone files record each cluster: `deployment/helm/ztd/zones/zone-a.yaml` and `zone-b.yaml`
(`zones/zone-a.example.yaml` shows each fact with the command that reads it). Each states:

- `zone.name` `zone-a` or `zone-b`, `zone.kubernetesVersion: v1.34.7`, `zone.storageClass: default`,
  `zone.loadBalancer.type: cloud` (the provider provisions LoadBalancer Services; nothing in the
  zone exercises one yet);
- `zone.trustDomain`: the zone's SPIFFE trust domain, a name under the DNS zone delegated to the
  trust framework, one per zone, today `zone-a.trust.facis.cloud` / `zone-b.trust.facis.cloud`.
  It is fixed in the SPIRE root CA at install
  ([Workload identity](../workload-identity.md#the-trust-domain)); without it nothing renders;
- `mesh.mode: sidecar`, `cni.cilium.enabled: true`, the control-plane namespaces `spire-system`
  and `istio-system` in `planes.extra` with `mesh: false`, and the openings `meshControlPlane`,
  `controlPlaneWebhooks` and `identityServer` enabled;
- `networkPolicy.kubeApi` enabled with port 443 and no address: under Cilium the API lane and the
  openings are entity policies, and no IP-based rule is written;
- the DNS bypass to CoreDNS (`k8s-app=kube-dns`, the chart default) on port **8053**, the port its
  pods listen on behind the `kube-dns` Service's port 53 (a network policy matches the pod's port);
- `planes.namespaceLabels` with `apiserver-proxy.networking.gardener.cloud/inject: disable` on every
  namespace the umbrella creates. Without it the provider's webhook
  `kubernetes-service-host.resources.gardener.cloud` sets `KUBERNETES_SERVICE_HOST` in every new pod
  to the API server's public name, which Cilium sees as `world`: SPIRE and istiod could not reach
  the API through the `kubeApi` lane, which admits the `kube-apiserver` entity only. With the label
  the pods use the `kubernetes` Service, as on any other cluster.

The releases after the umbrella read the zone facts they need from the umbrella's defaults with the
zone file on top, so the management namespace (`ztd-mgmt`) and the Cilium switch reach `ztd-openbao`
without the zone file repeating them; `zone.storageClass` it states.

Then plan, and install:

```bash
ZONE_VALUES=deployment/helm/ztd/zones/zone-a.yaml KUBE_CONTEXT=zerotrust-a \
  scripts/install-zone/install.sh plan
ZONE_VALUES=deployment/helm/ztd/zones/zone-a.yaml KUBE_CONTEXT=zerotrust-a \
  scripts/install-zone/install.sh install
```

(zone B: `zone-b.yaml` and `zerotrust-b`). The installer itself has no cluster guard; the
mesh-identity proof below runs it behind an explicit opt-in. An `install` that names no release
includes `otel-node` and `otel-gateway`, and from either committed file it is refused before anything
is rendered or installed: both files leave `telemetryExport.entry.address` empty, and zone B's file also
leaves `telemetryExport.revocationStatusListUrl` empty ([Observability](#observability)). Once a file
states both, such an `install` goes release by release in `plan` order and stops, non-zero, at the first
release whose precondition is not in the zone: at `otel-node` (step 9) the zone's telemetry client
certificate, at `ztd-estserver` (zone A step 12, zone B step 11) the zone's signed attestation
material, which reaches the zone at S0 ([B → A on the zones](#b-a-on-the-zones)), as both files install
the enrolment server and the attester (`ztd-estserver`, `ztd-cmcd`). On zone A it then reaches
`ztd-status-list`, `ztd-verification-service` and `ztd-seed-credential` (steps 15 to 17), which need their
provisioned Secrets and ConfigMaps ([Live revocation and reset](#live-revocation-and-reset-on-zone-a)); on
a provisioned zone each such run also runs the seed Job again. The releases before the stop stay
deployed, the later ones are not reached. Before either stop comes the upgrade of `ztd-openbao`
(step 8), which restarts the OpenBao server on a zone that still carries the old placement: zone B
may, zone A no longer does; the store keeps its data ([the secret store](#the-secret-store)). Name
the releases to install (`install.sh install <release>…`); a run that names neither `otel-node` nor
`otel-gateway` skips the telemetry check.

The installer exits 0 only when every release is deployed and every pod of the plane and
control-plane namespaces is Ready; run again, it changes nothing. Its
[README](https://github.com/eclipse-xfsc/facis-zero-trust-demonstrator/tree/main/scripts/install-zone)
lists the tools it needs.

The first release, the umbrella, lays the zone down before any component is installed: the
management and data-plane namespaces and the two control-plane namespaces, default-deny network
policies in both directions, the declared openings, the allow-matrix lanes from the data plane
into the management plane, and the hook-weight bands the jobs of the components plug into. It
creates the plane namespaces the later releases install into; they create none. A namespace the zone
owns, such as zone B's `ztd-m3-b` (its entry's, with its own proxy runtime, and the attested gateway's
`atlsGateway.namespace`), is created by the zone's operator before the install, with the zone's mesh
label (`istio-injection: enabled` for zone B's `mesh.mode: sidecar`, or `istio.io/rev` with
`mesh.revision`) and a plane label `ztd.facis.io/plane` (zone-policy's ClusterSPIFFEID registers
labelled pods only in namespaces carrying it): the entry's upstream admits the entry by identity (its
`-entry` AuthorizationPolicy), which holds only for pods with a sidecar and an SVID under the zone's
mesh-wide STRICT mutual TLS. The installer checks the namespace's existence, not its labels. The umbrella renders
the attested gateway's lanes there even with `atlsGateway.install: false`, and the installer stops
before it changes anything, naming the namespace and the release, when a namespace of the run neither
exists nor is created by the umbrella in the same run.

The zone's operator creates one namespace more, once, before the first install of the attested gateway: the one where
the lifecycle step marks each TRAIN publication a deployment has used
([one publication, one deployment](../train-publish.md#one-publication-one-deployment)). It takes no label, holds no
pod and belongs to no release; without it the gateway is not installed, and deleting it forgets the marks:

```bash
kubectl --context <context> create namespace ztd-publications
```

**Verify:** `ztd-mgmt` and `ztd-data` exist with their `ztd.facis.io/plane` label and the mesh
label for the zone's mode, `spire-system` and `istio-system` with the plane label and without the
mesh label, each holds a `default-deny` NetworkPolicy, and the release's post-install verification
job completed; the release fails on its own if the layout is not what the chart declared. The
design, the bands and the evidence script are in [Umbrella chart](../umbrella-chart.md).

## 3. Workload identity

Releases 2 and 3 install SPIRE into `spire-system`, in this order: `spire-crds` (its CRDs), then
`spire` (the server, the agents on every node, the SPIFFE CSI driver and the controller-manager), so
that SVIDs reach workloads through a mounted volume rather than through a secret. Release 7,
`zone-policy`, registers the workloads by
selector: every pod with `spiffe.io/spire-managed-identity: "true"` in a plane namespace gets
`spiffe://<trust domain>/ns/<namespace>/sa/<service account>`. The registration is a regular
resource that the controller-manager reconciles into entries, never a hook job; the jobs that check
the server, the trust bundle and the entries sit in the `identity` band of the hook-weight scheme
and fail the release when identity is not there. The same release puts the mesh default deny in
place, with one allow rule by SPIFFE identity per allow-matrix row and the denial log; the installer
fills the rows from the zone values ([Mesh authorization](../workload-identity.md#mesh-authorization)).
Details: [Workload identity](../workload-identity.md).

The zone facts this step needs, in the zone file `deployment/helm/ztd/zones/<zone>.yaml`:

- `zone.trustDomain`: the zone's SPIFFE trust domain, a name under the DNS zone delegated to the
  trust framework (`zone-a.trust.facis.cloud` / `zone-b.trust.facis.cloud`; interim
  `zone-a.trust.invalid` / `zone-b.trust.invalid` until 2 December 2026), fixed in the SPIRE root CA at install;
- `spire-system` in `planes.extra` with `mesh: false`, and the openings `identityServer` and
  `controlPlaneWebhooks` enabled;
- `networkPolicy.kubeApi` enabled with the API server's port, which the agents and the
  controller-manager need.

The same installer command as step 2 installs these releases, after `ztd`:

```bash
ZONE_VALUES=deployment/helm/ztd/zones/<zone>.yaml KUBE_CONTEXT=<context> \
  scripts/install-zone/install.sh install
```

**Verify:** the installer reports `spire-crds`, `spire` and `zone-policy` deployed (the identity checks passed);
`kubectl -n spire-system exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server agent
list` shows one attested agent per node that runs workloads; a labelled test pod receives, over the
mounted socket, an SVID whose SPIFFE ID matches its service account
([Checking an identity](../workload-identity.md#checking-an-identity)). The record of the mesh-identity
proof now carries the registration inventory too (section 14, `registration-inventory`): every
entry on the server next to the pod that holds it and its certificate in use, by SPIFFE ID
([declared workloads](../workload-identity.md#declared-workloads-and-the-registration-inventory)).

## 4. Mesh

Releases 4 to 6 install Istio in sidecar mode, with the default, unrevisioned istiod (sidecar under
[ADR-0009](../adr/0009-service-mesh-mode-istio-sidecar-with-cilium.md), which superseded the ambient
baseline of ADR-0001; ambient is the parked alternative) into `istio-system`: its CRDs, istiod, and
the Istio CNI plugin chained behind Cilium. Sidecar mode is the only mode the installer installs:
it refuses, before it renders or installs anything, a zone file whose `mesh.mode` is not `sidecar`
(absent counts as sidecar) or whose `mesh.revision` is set, and names the setting. The plane namespaces already carry the matching label,
`istio-injection=enabled`. Sidecars are injected as native sidecar containers, which is why the
cluster's Kubernetes version is recorded in the zone file against that requirement. The sidecar
takes its certificate and its trust bundle from the SPIRE agent over SDS, never from istiod, and
release 7 makes mutual TLS `STRICT` mesh-wide, so a workload without a SPIRE entry has no mesh
identity and no mesh connection. Exactly one component enforces L7 policy on any given traffic
path — where the sidecar does it, Cilium is held to L3/L4 for that path, and the assignment is
recorded in the mesh configuration.

**Verify:** every pod in a plane namespace carries the injected proxy as a native sidecar
(`istio-proxy` among its init containers with `restartPolicy: Always`); `istioctl proxy-config
secret <pod>` shows `default` and `ROOTCA` issued by the SPIRE CA; a request between two meshed
workloads carries a SPIRE-issued identity. The mesh identity proof shows all of it, on kind and on
these clusters: the next section.

### The secret store

Release 8, `ztd-openbao`, installs OpenBao into the management plane after `zone-policy`, so its
server, its bootstrap Job and its verification hook are created with a sidecar, a SPIRE entry and an
SVID ([Secrets](../secrets.md)). The bootstrap initialises and unseals the server and keeps the unseal
key in the Secret `ztd-openbao-bootstrap`; the verification hook fails the release unless the store is
unsealed with KV version 2 and transit.

**Verify:** the installer reports `ztd-openbao` deployed (the verification hook passed);
`kubectl -n ztd-mgmt logs job/ztd-verify-openbao -c verify` ends with `OpenBao verified`; the
mesh-identity proof lists `ztd-mgmt/ztd-openbao-0` as a matched declared workload. After a restart
the installer did not cause, the server is sealed until `scripts/secrets/unseal.sh` is run against
the zone's cluster (the script uses the current kube context).

**Placement.** No release of the zone is held to a node: the OpenBao server and both of its jobs
carry no node affinity or node selector, and the scheduler places them. The server's volume
(StorageClass `default`, `csi.onmetal.de`, `WaitForFirstConsumer`) has no node affinity, and the
three nodes of a zone share one availability zone, so a server that lands on another node finds its
volume there.

Earlier the zone files of zone A and zone B held the server and its jobs on istiod's node, a
temporary pin set while the provider's pod network masqueraded pod traffic between nodes (a meshed
pod on another node than istiod could not reach istiod on 15012 and stayed in `Init:1/2`). The pin
went once the proof on every node had passed on both zones (26 October 2026, with the pin in place),
and a zone file that still sets it is refused by the umbrella's schema. The zones as installed by
those runs carry it: their OpenBao pods stay on istiod's node until the release is installed
again. The next `scripts/install-zone/install.sh install` of a zone, an upgrade of the release,
drops the placement: the server restarts wherever the scheduler places it, its volume attaches
there, and the bootstrap unseals it with the stored key, so the store keeps its data. Only an
uninstall of the release with its volume and bootstrap Secret deleted resets the store: a proof
run, whose clean slate uninstalls the zone, or the store's own teardown
([Secrets, Teardown](../secrets.md#teardown)). Zone A's `ztd-openbao` was uninstalled, its claim and
bootstrap Secret deleted, and installed again by the zone installer from `zone-a.yaml` on
7 December 2026, without the pin: zone A no longer carries the placement, and its store started
over then. For zone B no record in the repository states that `ztd-openbao` was installed or
upgraded after those runs ([What has been run](#what-has-been-run)).

### Observability

The zone runs collectors only; the backends are on the demonstrator cluster
([ADR-0017](../adr/0017-central-observability-backends.md)). Two releases, steps 9 and 10 of the
zone's order, after `ztd-openbao`:

- `otel-node`, the node collectors: a host-network DaemonSet in `ztd-otel-node` (no mesh) that reads
  every pod's log lines from `/var/log/pods` (read-only) and scrapes its node's SPIRE agent on the
  loopback. It is not pinned: it runs on every node the SPIRE agents run on, and a node that joins the
  zone gets one without any change to the zone file. It reaches the demonstrator cluster from the
  host.
- `otel-gateway`, the zone gateway, in the management namespace, meshed: OTLP from the workloads and
  the proxies, the SPIRE server and controller-manager scrapes, node readiness, the probe of the
  revocation status list. It is not pinned: the scheduler places it, like every pod of the zone, and
  the workloads and the proxies reach it under mTLS from any node.

Both export to the demonstrator cluster's entry, whose address is a zone-file value
(`telemetryExport.entry`): during the contingency period the public address of its `LoadBalancer`,
reached over the zone's public egress; after the move, the CUG address. The zone's client certificate
is copied in by the demonstrator side (`install.sh telemetry-client-certs`). Until the demonstrator
role is installed, the entry's address is empty in both zone files and the status-list URL in zone
B's file only, and the installer refuses a run that includes either release, an `install` that names no release among them,
as a whole, before anything is rendered or installed; a run that names other releases only is
unaffected. The proof is
`scripts/verify-observability/verify.sh` with `ZONE_CONTEXT` and `DEMONSTRATOR_CONTEXT`; its record
names the transport in use.

## Proving steps 2 to 4: the mesh-identity proof

`scripts/verify-mesh-identity/verify.sh` installs the zone from the empty cluster with the zone
installer, twice, and proves every verification of steps 2 to 4 with stand-in pods: the SVID over
the CSI socket, the proxy's certificate from SPIRE, the trust domain shared by SPIRE, the SVID and
the mesh, the Istio plugin chained behind the provider's Cilium, the default deny with both
control planes inside it, the server version against the native-sidecar floor, and the provider's
CNI unchanged. It places a meshed stand-in on every node and shows each one Ready with a
SPIRE-issued certificate, a call from every node to the next one across a node boundary, and the
refused paths with the caller on another node than the peer; no pod is held to istiod's node. Its
routing check fails the run when the pod network would masquerade pod traffic between nodes, and
stops it among the preconditions, before anything is uninstalled or installed. It refuses these
clusters unless the run is confirmed: the context is `zerotrust-a`
or `zerotrust-b`, `ZTD_CONFIRM_CLUSTER` equals it, the API server host begins with
`api.<context>.`, and every node is an `onmetal://` node named for that cluster
([verify-mesh-identity](https://github.com/eclipse-xfsc/facis-zero-trust-demonstrator/tree/main/scripts/verify-mesh-identity)).

Run and torn down, leaving the cluster as it was found (empty):

```bash
KUBE_CONTEXT=zerotrust-a ZTD_CONFIRM_CLUSTER=zerotrust-a \
  ZONE_VALUES=deployment/helm/ztd/zones/zone-a.yaml scripts/verify-mesh-identity/verify.sh
```

Run and left installed, when every check passed:

```bash
KUBE_CONTEXT=zerotrust-a ZTD_CONFIRM_CLUSTER=zerotrust-a ZTD_KEEP_ZONE=zerotrust-a \
  ZONE_VALUES=deployment/helm/ztd/zones/zone-a.yaml scripts/verify-mesh-identity/verify.sh
```

With `ZTD_KEEP_ZONE`, a run whose every check passed leaves the eight releases installed in
`ztd-system`, `spire-system`, `istio-system` and `ztd-mgmt` with the two plane namespaces, removes its
stand-in pods, and ends its evidence with "What remains installed": the releases `deployed`, the
OpenBao server ready, the SPIRE
server and controller-manager ready, one agent and one CSI driver pod ready per node, one attested
agent per node, and the trust domain in use. A run that stops before its clean slate (a failed
routing check, or an error or interrupt among the preconditions) uninstalls and installs nothing:
the cluster is left as found, a zone it already runs included. Past the clean slate, a failed check
or an interrupted run tears the zone down whatever the opt-in; without it the run always does. The
zones kept by the runs of 26 October 2026 ran on their **interim trust domains** until the re-install
with the final names that the zone files record on 2 December 2026, and were not acceptance evidence
on those interim names. A
re-run of the proof on a kept zone starts from its clean slate, which uninstalls the zone first
(and so regenerates the SPIRE root CA and every SVID).

SPIRE's metrics endpoints are exposed on fixed ports (the server and the agents on 9988, the
agents' bound to the node's loopback; the controller-manager on 8082). The zone's telemetry releases
scrape them ([Observability](#observability), below).

Each run writes its record (`evidence.md`, `environment.json`) to a run directory outside the
repository, `ZTD_EVIDENCE_DIR` when set, else a new directory under
`${XDG_STATE_HOME:-$HOME/.local/state}/ztd/verify-mesh-identity/<context>/`, and prints that
directory as its last line; every IPv4 and IPv6 address of the cluster is written as `<address>` in it. The
repository holds no record of a run: a record is proof of a state at a time and goes with the task
that asked for it. What a run shows, section by section, is in
`scripts/verify-mesh-identity/README.md`.

### What has been run

The runs of the proof on every node on zone A and zone B below, of 26 October 2026, **left** both
zones **installed** on their interim trust domains. The zone files record that both were re-installed
on their final names on 2 December 2026 (a new SPIRE CA, new SVIDs), and the read of 9 December 2026
found those names as the clusters' mesh trust domains
([record](../evidences/bdd-zt-003-2026-12-09/README.md)). The provider's Cilium routes in tunnel
mode (VXLAN), read off both clusters on 25 October 2026 and again by the routing check of those runs.

The proof on every node, with none of its own pods pinned, has been run on the local kind cluster (two workers, a
fresh cluster from `scripts/dev/kind-cilium-up.sh`) with the default kind zone file
(`deployment/helm/ztd/ci/values.yaml`), and on 26 October 2026 on zone A and zone B (three nodes
each) with `zones/zone-a.yaml` and `zones/zone-b.yaml` and the keep opt-in, each time with the eight
releases, `ztd-openbao` included, from a clean tree, and every check passed. In each run the routing
check passed in tunnel mode, the store's bootstrap reached `configured` and its verification hook
passed, a meshed stand-in ran Ready on every node with a SPIRE-issued certificate, each node's
stand-in called the next node's across the node boundary (three calls on each zone) with the
caller's SPIFFE ID seen by the receiver and both proxies counting mutual TLS, and the cross-plane call
and the unregistered workload's call were refused from a node other than the peer's. On both zones
the OpenBao server and its jobs ran on istiod's node, where the zone files and the installer of that
date still pinned them, and the record of what remains found the eight releases deployed and none of
the proof's fixtures left; the zones were kept. A run on a zone resets its secret store: the clean
slate uninstalls the zone, and the reinstall bootstraps a new, empty store. What a run shows, section
by section, is in `scripts/verify-mesh-identity/README.md`.

That pin has since been removed ([the secret store](#the-secret-store)): no release of a zone is held
to a node, and the proof checks on every cluster that no pod of `ztd-openbao` carries a node
affinity. After the removal the proof was run again on a fresh kind cluster with the default kind
zone file from a clean tree, and every check passed, that one included. The runs of 26 October 2026
left the OpenBao pods of zone A and zone B on istiod's node. On zone A the release was uninstalled
and installed again from `zone-a.yaml` on 7 December 2026, its store started over
([record](../evidences/token-path-zone-a-2026-12-07/README.md)), so its pods are no longer held
there. For zone B the zone files record the re-install on its final name on 2 December 2026, but no
record in the repository states that `ztd-openbao` was installed or upgraded then or since
(`zone-b.yaml` states that the release has not been upgraded with the wallet's entry), so whether
its pods still run on istiod's node is read on the zone. An install of the release frees them from
istiod's node without resetting the store, and a proof run frees them and resets it. The proof's
own placement is in the proof alone, and the charts and the policies carry none of it.

The lanes admit no workload by address and are not widened to node addresses, which would admit
every pod on every node (on these zones, the one address the chart admits is the kubelet probe
address of the parked ambient mode, rendered only in that mode). They need the pod network to keep a pod's address between
nodes, as the tunnel does; should the provider's routing change to masquerade pod traffic between
nodes, the proof's routing check fails and [troubleshooting](../troubleshooting.md) gives the
diagnosis. The re-install on the final trust-domain names is not one of these runs: the zone files
record it on 2 December 2026.

## 5. Admission control

OPA Gatekeeper is installed together with the signature-verification external-data provider. From
this point an image whose Cosign signature does not verify against the client key material cannot
start.

**Verify:** deploy an unsigned image and confirm it is refused, and that the refusal names the
reason code rather than a generic admission error. A cluster where that image starts is not
configured.

The policy catalogue is then handed to the zone's Argo CD, whose API and repo servers accept TLS 1.3 only
(one installed earlier takes the minimum when the installer below is run again), and which keeps it equal to Git from there on
([deployment/argocd](https://github.com/eclipse-xfsc/facis-zero-trust-demonstrator/blob/main/deployment/argocd/README.md)). The two OSC clusters are Gardener shoots
with Cilium, so the installer gets the Cilium lane to the API server and the namespace label that
keeps the platform's API proxy out of it:

```bash
BIN=<dir> TRUST_REPOSITORY=<the zone's trusted repository prefix> CILIUM=1 \
NAMESPACE_LABELS=apiserver-proxy.networking.gardener.cloud/inject=disable \
scripts/argocd/install.sh
```

On a zone that reads the policy from the registry, the installer refuses this command as it stands:
it would remove the puller. Such a zone is re-installed with the package's inputs as well
([Policy from the registry](https://github.com/eclipse-xfsc/facis-zero-trust-demonstrator/blob/main/deployment/argocd/README.md#policy-from-the-registry)).

**Verify:** the installer ends with every Application `Synced/Healthy` and one `argocd_app_info`
series with `sync_status="Synced"` per Application; `scripts/argocd/drift-check.sh` then reports
the seconds until a hand-edited constraint is put back.

## 6. The demonstrator workloads

The demonstrator services install into the data plane as regular resources; the jobs they bring
sit in the `workloads` band of the hook-weight scheme. A workload cannot become READY before its
identity exists: its container does not start until the SPIFFE CSI driver has mounted the socket
directory, and it holds no SVID until the agent answers on that socket with a matching
registration.

**Verify:** the management and data-plane namespaces both reconcile, no pod is in `CrashLoopBackOff`,
and the demonstrator UI answers.

## 7. The trust boundary between the zones

With both zones up, the attested channel between them is exercised. Both ends present evidence of
the software they are running, and that evidence is bound to the TLS connection it was presented on.

**Verify:** run the successful journey end to end from zone A, then the tampered-measurement
journey, and confirm the second one aborts the handshake before any application traffic flows.

### Observed on the zones on 15 and 16 December 2026

The two subsections after this one, [The attested channel between the zones](#the-attested-channel-between-the-zones)
and [B → A on the zones](#b-a-on-the-zones), are the plan: the steps, their order, their decisions
and the dated facts they rest on, kept as the order to follow for what is left. This passage is what
was observed on the zones on those two days. It marks no step of the plan as passed and claims no
requirement as met.

**Installed on 15 December 2026.** The release `ztd-atls-gateway` (chart `atls-gateway-0.1.0`) on both
zones, each from the zone's committed file with an install-time values file over it (below, "How the
values given at install reach the installer"):

- zone B, in `ztd-m3-b`: the ingress role only, three pods; the egress role disabled. The release was
  at revision 2, of 15 December 2026: a second pass pinned the address of its ingress Service;
- zone A, in `ztd-data`: one egress pod and three ingress pods, the release at revision 1. The second
  pass, which pins the address of zone A's ingress Service (below, "The addresses"), was not made: on
  15 and 16 December 2026 that Service had no address assigned.

**The A → B channel, on 15 and 16 December 2026.** Four runs: zone A's attested gateway (egress) opened
channels to zone B's attested gateway (ingress), and each run reached all three of zone B's ingress
pods. In each try of runs 1 to 3 both ends recorded the channel as `established` after
`mutual_attestation`, over TLS 1.3, with the same channel binding; of run 4 the record keeps only, per
try, the same binding at zone A and at a zone B pod. The runs, how they were collected and their limits
are in the record
[attested-channel-zones-a-to-b-2026-12-16](../evidences/attested-channel-zones-a-to-b-2026-12-16/README.md).

**Not shown.** The four points the record lists under
[Not demonstrated in the zones](../evidences/attested-channel-zones-a-to-b-2026-12-16/README.md#not-demonstrated-in-the-zones): application data through the channel,
delivery to `ztd-edge` in zone B, the B to A direction, and the refusal of a tampered binding. The
A → B cutover (S6) and the B → A direction (zone B's egress role, S10) had not been done on those two
days: the direct path between the zones was still the one in use.

**`atlsGateway.install: false` is the committed default.** The chart's values
(`deployment/helm/ztd/values.yaml`) and the committed zone files (`zone-a.yaml` and `zone-b.yaml` under
`deployment/helm/ztd/zones/`) all hold `atlsGateway.install: false`. The installs of 15 December 2026
set it to `true` through their install-time values file. The committed value is therefore the files'
default and does not describe what was installed on the zones.

### The attested channel between the zones

The composition of the Connector's zone gateway with the attested-channel gateway
([Through the attested channel](../architecture.md#through-the-attested-channel)) is rendered by the
charts and proven on two kind zones, in both directions (`scripts/verify-connector-channel/`, record
[connector-channel-kind-2026-11-30](../evidences/connector-channel-kind-2026-11-30/README.md) for A → B,
[connector-channel-kind-2026-12-07](../evidences/connector-channel-kind-2026-12-07/README.md) for both directions with the allow list, zone A's entry then reading the list by an address lane, since withdrawn;
[connector-channel-trust-list-read-kind-2026-12-08](../evidences/connector-channel-trust-list-read-kind-2026-12-08/README.md) with zone A's read through the channel), not yet in place here: the attested gateways were installed on the zones on 15 December 2026, and the cutover (step 5) had not been made on 16 December 2026 ([observed](#observed-on-the-zones-on-15-and-16-december-2026)); B → A is
[below](#b-a-on-the-zones). The zone files hold the attested gateway's block
with `install: false` (the committed default, which the installs of 15 December 2026 set to `true` at install), its image and the values of its roles, and its namespace: zone A `ztd-data`, beside the zone gateway; zone B `ztd-m3-b`,
beside its entry `ztd-edge`. The attester and the enrolment server the gateway's startup check asks
(`cmcd`, `estserver`) are `install: true` in both files, with the names of the objects their signed
material is delivered into, and are installed from the committed files at S0
([below](#b-a-on-the-zones), "S0's command"). At the rollout
the gateway's values move, each given at install (below, "How the values given at install reach the
installer"); the addresses
follow [the rule below](#b-a-on-the-zones) ("The addresses"): a peer's outbound address in
`ingress.sourceRanges` is committed once recorded, every other address never:

| Zone | Today | After the rollout |
|---|---|---|
| B | the zone's public address is `ztd-edge`'s Service (`LoadBalancer`, kept on uninstall); `ztd-edge-tls` carries an IP subject alternative name only | the attested ingress's Service (`ztd-atls-gateway-ingress`) has its own public address, fixed with `ingress.service.loadBalancerIP` (never committed), and `ingress.sourceRanges` = zone A's egress address (committed once recorded); `externalTrafficPolicy: Local` with one ingress pod on every node (`ingress.perNode`); `ztd-edge-tls` also carries the DNS name `ztd-edge.ztd-m3-b.svc.cluster.local`, which the zone gateway then checks; `ztd-edge` takes `ingress.behindChannel` and a `ClusterIP` Service, and its old address is released (the IP subject alternative name of that address is dropped at the certificate's next reissue) |
| A | `egress.peer.address` of the zone gateway's release (`ztd-connector-gateway`) is zone B's entry address | `egress.peer.address` of the attested gateway's egress is zone B's attested ingress address; the zone gateway takes `egress.channel.enabled` and `egress.peer.serverName` (the entry's name, `ztd-edge.ztd-m3-b.svc.cluster.local`) instead |

**How the values given at install reach the installer.** `scripts/install-zone/install.sh` reads one
zone file, `ZONE_VALUES`, and the attestation paths from its environment and, when `ZONE_VALUES_EXTRA`
names one, an install-time values file, which it merges over the zone file once, before anything reads
it, as Helm merges two `-f` files: a map over a map merges key by key, any other value (a list, a
scalar, `null`) replaces; every step then reads the merged document (`scripts/install-zone/README.md`,
"Install-time values"). The zone window's runbook ([step 5](zone-window.md#5-the-gateways-s0-to-s6))
uses an install-time values file over the zone's committed file for the attested gateway's values
given at install, at every install of the gateway (S2 on zone B, S3 on zone A, the upgrade that pins
zone A's ingress address right after S3, and S10); the committed files keep
`atlsGateway.install: false`, and the file sets `atlsGateway.install: true` and the keys below.
The file is kept outside the repository; as the installer reads it once, it may be a process
substitution, which leaves the day's values on no disk:
`ZONE_VALUES_EXTRA=<(<command that prints them>)` (the README). A substitution is read by the one run
it is given to, so each command takes its own, printing the same values. The run prints on stderr the
file it layered and the key paths it set; `keys set: none` means it read an empty file, and the
installer then refuses `ztd-atls-gateway` as an unknown release. The file holds no private key: it
names the gateway's certificate Secret and carries certificates and addresses. Every later install of
the release, each upgrade included, is made with the same values again (the release takes no earlier
values) and is installed alone, after `render` with the same values has rendered it (at this commit's
chart, 10 objects for zone B's ingress alone and 16 for zone A's two roles):

```bash
ZONE_VALUES=deployment/helm/ztd/zones/<zone>.yaml ZONE_VALUES_EXTRA=<(<command that prints them>) \
KUBE_CONTEXT=<context> ATTESTATION_CA=<the metadata CA> scripts/install-zone/install.sh render ztd-atls-gateway
ZONE_VALUES=deployment/helm/ztd/zones/<zone>.yaml ZONE_VALUES_EXTRA=<(<command that prints them>) \
LIFECYCLE_VERIFY_RECORD=deployment/train/measurements/trust.facis.cloud/<zone>/atls-gateway.json \
TSPA_URL=https://tspa.facis.cloud/tspa-service TSPA_FRAMEWORK=trust.facis.cloud \
KUBE_CONTEXT=<context> ATTESTATION_CA=<the metadata CA> scripts/install-zone/install.sh install ztd-atls-gateway
```

The gateway is an attested endpoint: every install of it, each upgrade included, names its measurement
record, or the installer refuses it before it changes anything (ZT-35,
[TRAIN publication step](../train-publish.md#the-gate-in-the-lifecycle-step)). On these zones one writer
keeps the list, from the records committed under `deployment/train/measurements/`, so the install
publishes nothing: it proves, with no token, that the list already holds the measurement of the image and
the configuration it is about to run. A new image or configuration therefore goes in this order: the
record is committed, the writer publishes it, and only then does the install go ahead.

Each install and each upgrade needs a record of its own, with a new `publication`, also when the image and the
configuration are the same ([one publication, one deployment](../train-publish.md#one-publication-one-deployment)):
`attestation-provision record` writes one, and it is committed and published as above. A retry needs one too: an
install that failed once it had begun to write has used its publication. The records committed here today carry none, so the
install above is refused with them. The order is the writer's image first, one whose publisher knows the field (an
earlier one refuses such a record, and nothing is published; the ORCE image carries the publisher too), then the
namespace `ztd-publications` where the zone does not have it yet
([the zone layout](#2-the-zone-layout)), then the record, then the install.

The fallback, only if the run with the install-time values file fails, is a copy of the zone's
committed file made for the window and kept outside the repository (never under
`deployment/helm/ztd/zones/`, whose files CI renders, all but the example), which sets
`atlsGateway.install: true` and the same keys, given without `ZONE_VALUES_EXTRA`:
`ZONE_VALUES=<the copy> KUBE_CONTEXT=<context> ATTESTATION_CA=<the metadata CA> scripts/install-zone/install.sh install ztd-atls-gateway`,
with the same record and TRAIN variables as above, after `install.sh render ztd-atls-gateway` from the same copy; every later install of the release is
then made from the copy again. The comment on `atlsGateway` in both zone files still calls the choice
between the copy and the install-time values file "not decided yet".

| Set in the install-time values file (in the fallback, the copy) | S2, zone B (`ztd-m3-b`, the ingress) | S3, zone A (`ztd-data`, both roles) | Where the value comes from |
|---|---|---|---|
| `atlsGateway.install` | `true` | `true` | the window |
| `atlsGateway.values.tlsSecret` | yes | yes | the name of the zone's gateway certificate Secret (`kubernetes.io/tls`, URI SAN `spiffe://<zone>.trust.facis.cloud/gateway`, issued by the zone PKI), applied in the gateway's namespace before the install ([Channel certificates](../channel-certificates.md)) |
| `atlsGateway.values.trustCaCert` | yes | yes | the PEM of the CA certificate(s) that issued both zones' gateway certificates |
| `atlsGateway.values.ingress.sourceRanges` | yes | no: committed | zone B: zone A's egress address as a `/32`, until it is committed in zone B's file; zone A's file commits zone B's `160.44.14.15/32` |
| `atlsGateway.values.ingress.service.loadBalancerIP` | yes | not at S3 | zone B: the attested ingress's own fixed address (step 2 below); zone A: the address the balancer assigns at S3, set in the install-time values file right after S3 and given by the upgrade that pins it ("The addresses") |
| `atlsGateway.values.egress.peer.address` | no | yes | zone B's attested ingress address, its `loadBalancerIP` of S2 |
| `atlsGateway.values.egress.enabled` | no: committed `false` | no: committed `true` | zone B's install-time values file sets `true` at S10, with `egress.peer.address` zone A's ingress address |
| environment `ATTESTATION_CA` | yes | yes | the metadata CA certificate the zone's material was signed under, the file given at S0; the installer gives it to the gateway as `attestation.metadataCaCert` (default `docs/contracts/keys/interim-metadata-ca.crt`) |
| environment `ATTESTATION_MATERIAL` | empty | empty | read only for `ztd-estserver` and `ztd-cmcd`, at S0; an install of `ztd-atls-gateway` alone does not read it |

Each zone's gateway checks the peer against TRAIN inside the handshake: both zone files turn its
`train` check on, asking the zone's own TRAIN resolver, release `ztd-tcr` in `ztd-mgmt`
([deployment/helm/tcr](../../deployment/helm/tcr/README.md)), which both zone files install
(`scripts/install-zone/install.sh install ztd-tcr`). Zone B runs it since 2 Dec 2026 and zone A since
8 Dec 2026, before step 2, because the proof of both resolvers comes before that step: each zone's
resolver was asked for the other zone's gateway, through the gateway's own verifier, and accepted the
published measurement and refused an unpublished identity and an unknown zone
([docs/train-resolve.md](../train-resolve.md), "On the zones").

The gateway's two lanes into the management plane admit it only where the zone's `zone-policy` release
follows the zone file. Until 7 Dec 2026 zone B's mesh rules `allow-atls-gateway-to-tcr` and
`allow-atls-gateway-to-cmcd` admitted the gateway's identity in `ztd-data`, while the zone file places
the gateway in `ztd-m3-b`, which the lanes' NetworkPolicies already named
([dependency record of 3 Dec 2026](../evidences/dependencies-zones-2026-12-03/README.md), "Limits").
`zone-policy` was installed again from the zone files on both zones on 7 Dec 2026
(`scripts/install-zone/install.sh install zone-policy`): zone B's two rules now name `ztd-m3-b`, zone
A's name `ztd-data`, where its gateway goes, and both zones gained `allow-cmcd-to-estserver`. It must
hold before step 2 on zone B and before step 3 on zone A: where the mesh rule names another namespace than
the gateway's, the mesh refuses the gateway's calls to the resolver, and the gateway's verifier turns a
resolver it cannot ask into `CHAN-TRUST-UNREACHABLE` for every peer.

The order, agreed with the attested gateway's owner:

1. Zone B reissues `ztd-edge-tls` with the DNS subject alternative name
   `ztd-edge.ztd-m3-b.svc.cluster.local`, keeping its IP subject alternative name, which the zone gateway
   checks until the cutover (step 5).
2. Zone B installs the attested gateway (ingress) in `ztd-m3-b` with its own fixed address
   (`ingress.service.loadBalancerIP`, given at install) and `ingress.sourceRanges` set to zone A's egress
   address (committed once recorded, see "The addresses" below), never `0.0.0.0/0`: the ingress has 8 handshake slots, and each silent connection holds one for up to 10 s, so
   an open entry is delayed or refused by anyone who connects and sends nothing (the chart refuses a range
   wider than /16, a range with host bits set and one in a range no peer's address is in). The Service
   carries the same ranges as `loadBalancerSourceRanges`, applied to the peer's own address; the pod's
   network lane (`ztd-atls-gateway-entry`) applies them again to the address the pod sees. The Service keeps `externalTrafficPolicy: Local`, so the pod sees zone A's egress
   address, and the release sets `ingress.perNode`: zone B's balancer sends connections to every node,
   and under `Local` a node without a ready ingress pod drops them, so the ingress runs as a DaemonSet with
   one pod on every node, its update starting a node's new pod before it stops the old one. The attested
   gateway's owner tested both on the zone before choosing `Local` with one pod per node; the chart refuses
   `Cluster` for the ingress, which rewrites the source of a connection that crossed nodes to the node's
   address. Before step 3, a ready ingress pod runs on every zone B node.
3. Zone A installs the attested gateway (egress) in `ztd-data` with that address. The zone gateway stays
   in its direct mode: it is not switched yet. While `ztd-edge` is direct, its Service has only port 443
   and its `ztd-edge-entry` lane admits only an address range; the port 8443 and the lane for the attested
   ingress exist only with `ingress.behindChannel`, so a zone gateway switched now would get no answer.
4. The channel is proven without the entry, with the zone gateway and `ztd-edge` still direct. A
   connection from an admitted caller (`egress.callers`) to the attested egress must record `established`
   with `mutual_attestation` on both ends, zone A's egress and zone B's ingress, with the same binding:
   that is the pass condition. The caller gets no answer, and the connection closes after 10 s; that is
   expected at this step, not a failure: the ingress pod's sidecar (`ztd-m3-b` is meshed) accepts the
   ingress's connection to its upstream, has no route to `ztd-edge:8443` while the entry is direct, and
   gives up at its 10 s connect timeout (the sidecar's counters show connections to `PassthroughCluster`
   with the flags `UF,URX` and 0 bytes). Without a sidecar in the path the ingress would record `refused`
   with `upstream_unavailable` instead, which is not zone B's case. This was observed on kind with the mesh
   (an upstream Service shaped as zone B's direct `ztd-edge`: an empty answer after 10.0 s, twice; 200
   again once the Service was restored), not yet on the zones. Repeat until every ingress pod has its
   record, check that a connection from outside `ingress.sourceRanges` gets no answer (it times out: the
   balancer and the node drop it, and no ingress pod records it), and measure the handshake time on the
   zones.
5. The cutover, in an agreed window: zone B moves `ztd-edge` to `ingress.behindChannel` (`ClusterIP`, its
   old address released), and zone A switches the zone gateway to its channel mode
   (`egress.channel.enabled`, `egress.peer.serverName` set), one right after the other.
6. A → B is proven end to end on the zones: a call through every zone B node is answered. On failure,
   both are reverted.

From step 5 there is no direct path to fall back on: the rollback is reverting both releases' values, in
this order. Zone B reverts `ztd-edge` to its direct mode; its `LoadBalancer` Service gets a new public
address, since the old one was released at step 5 and the chart has no value that fixes the entry's
address. Zone B then reissues `ztd-edge-tls` with the IP subject alternative name of that new address. Only
then does zone A revert the zone gateway, with `egress.peer.address` set to the new address: in its direct
mode with `egress.peer.serverName` unset, as in its values before the cutover, the zone gateway accepts the
entry's certificate only with an IP subject alternative name equal to `egress.peer.address`, so against a
certificate that names the released address it refuses every call.
After a successful cutover nothing checks the old IP subject alternative name any more; it is dropped at the
certificate's next reissue. Steps 1 to 4 leave the direct path as it is.

A transition mode, in which the entry keeps its public address and also admits the attested ingress on
8443 so that the direct path stays during the proof, was considered and set aside: it needs a new mode of
the `connector-gateway` chart and its own proof.

### B → A on the zones

The second direction ([Through the attested channel](../architecture.md#through-the-attested-channel),
B → A) adds to each zone the role of the attested gateway it does not run yet (the plan's
wording: zone A's install of 15 December 2026 brought its three ingress pods too, their Service with
no address assigned on 15 and 16 December 2026, and zone B's egress role was disabled,
[observed](#observed-on-the-zones-on-15-and-16-december-2026)): zone A the ingress, in
`ztd-data`, in front of its own entry `ztd-edge` behind the channel; zone B the egress, in `ztd-m3-b`,
behind its own zone gateway `ztd-connector-gateway` in the channel mode. Both roles run under the one
account `atls-gateway`, so the roles of one namespace are told apart by pod label at the network layer, not
by mesh identity ([the limit](../atls-gateway.md#the-two-roles-of-one-namespace)). B → A is proven on kind first (`scripts/verify-connector-channel/`,
`--direction b-a`). Both entries run the TRAIN allow list (ZT-18): zone B's entry from S8, after the
A → B cutover and the upgrade of zone A's zone gateway (S7), and zone A's entry from its first install (S9), so that it takes no cross-zone traffic before
the list is on. Zone A's entry reads the list through the A → B channel and zone B's entry, so zone B's
entry ends that read (S8) before zone A's entry is installed (below). The values: the zone files' `atlsGateway` blocks
(`deployment/helm/ztd/zones/zone-a.yaml`, `zone-b.yaml`), and one file per new release under the chart's
`zones/` folder: `deployment/helm/connector-gateway/zones/zone-a.ztd-edge.yaml`,
`deployment/helm/application-service/zones/zone-a.ztd-participant.yaml` (the record of 7 December
2026 shows a release of that name on zone A, see S9) and
`deployment/helm/connector-gateway/zones/zone-b.ztd-connector-gateway.yaml`; and one file per release this
direction changes: `deployment/helm/connector-gateway/zones/zone-b.ztd-edge.yaml` (the allow list and the
tunnel's end at zone B's entry) and `zone-a.ztd-connector-gateway.yaml` (the tunnel port of zone A's zone
gateway). Given at install and never
committed: zone A's ingress address, each egress's `peer.address`, the digest of the Participant image, and
zone A's entry certificate (`ztd-edge-tls`, the DNS name `ztd-edge.ztd-data.svc.cluster.local`, minted
outside the repository) with its CA as `peer.caCert` of zone B's zone gateway.

**The allow list's values, given at install.** Both entries read the trust list `trust.facis.cloud` from
TRAIN's public read-only entry: `ingress.peerAllowList` with `tspaUrl`
`https://tspa.facis.cloud/tspa-service/tspa/v1`, `issuerDid` `did:web:tspa.facis.cloud`, `caCert` empty
(the entry serves a certificate of a public CA), the candidate's connector digest as `image.digest`, and
as `clientCaCert` the CA of the zone gateways' client certificates. Zone B's entry (`zone: b`) reaches the
public entry inside its own cluster, where the name resolves to zone B's balancer, by a selector to the pods
of `ztd-train/tspa-public`, with the labels and port read on the zone before the window. Zone A's entry has
them in its file (`zone: a`) and has no lane out of the cluster: every fetch is a `CONNECT` for
`tspa.facis.cloud:443` to its zone gateway's tunnel port (`ingress.peerAllowList.proxy`
`http://ztd-connector-gateway:8081`, its one lane), which sends it into the attested channel to zone B's
entry; zone B's entry admits the zone gateway by the allow list and ends the tunnel at the Service
`ztd-train/tspa-public` whatever the client asked for (`ingress.tunnel`). The reader's TLS runs inside, end
to end to the public entry's certificate, TLS 1.3 only ([The proxy](../connector.md#train-allow-list-of-the-zone-entry-zt-18)).
The tunnel reaches only `tspa-public`, which answers only `GET` and `HEAD` of five public documents (the
DID document `did.json`, the DID configuration `did-configuration.json`, each framework's list and
credential, and the release signing keys' DID document `ztd/release-keys/did.json`) and 404 or 405 to
anything else. The reader requests three of them (the list, its credential and the DID document
`did.json`), but the tunnel lets the five be read, since neither gateway can tell the documents apart (the
fourth, the DID configuration, approved by the project lead on 8 December 2026, and the fifth, the release
signing keys' document, on 9 December 2026). Each zone gateway
presents its client certificate, minted outside the repository: zone A's `ztd-connector-gateway` the name
`did:web:connector-a.trust.facis.cloud`, zone B's `did:web:connector-b.trust.facis.cloud`
(`egress.peer.clientTlsSecret`, a `kubernetes.io/tls` Secret applied beside the release). Both names
must be active services of the list before S5: zone B's because zone A's entry admits by the list from its
first install (S9), zone A's because zone B's entry does from S8, its tunnelled reads included. Zone A's name ships with this direction's charts, as the entry
`connector-a` of `deployment/train/trust-lists/trust.facis.cloud.json`; zone B's trust-list writer
(`train-writer`) applies it after the merge, from the branch the writer follows. Confirm it before S5 in two
places: the writer's log, where the receipt of that commit (`RECEIPT_JSON=`) reads `"outcome":"success"` with
no `apply-failed` event before it, and the public list
(`https://tspa.facis.cloud/tspa-service/tspa/v1/trust.facis.cloud/trust-list`), which then names
`did:web:connector-a.trust.facis.cloud` as an active service. Zone B's name is not in that file: confirm on the public list, before S5, that it names
`did:web:connector-b.trust.facis.cloud` as an active service. Zone A's entry is installed with the allow
list on and never runs without it: without the list the entry asks for no client certificate, and in
`ztd-data` a pod with the gateways' shared account and the egress role's labels is answered there without
one (measured on kind, [the limit](../atls-gateway.md#the-two-roles-of-one-namespace)). Zone B's entry
keeps its current values until S8.

**How long zone A admits without a read.** Zone A's entry admits from the list it holds for at most one
refresh interval after that list's last verification, 5 minutes on the zones (`refresh`, the chart's
default), or until the list's credential expires if that comes first; a failed or slow read never extends
it. Every read is a full verification: the credential, the issuer's DID document and the list are each
fetched and checked again, also while the credential's bytes have not changed, and a read that cannot
fetch one of the three fails. A loss of the read anywhere on its path (zone A's zone gateway, the channel, zone B's entry, its tunnel
route or the public entry), or zone B's allow list being switched off (the chart renders the tunnel route
only with it), therefore turns into 503 `CHAN-TRUST-UNREACHABLE` on every B → A call at zone A's
entry at most 5 minutes after zone A's last verified read. The reader starts each read 110 s before the
held list ends (its 100 s read deadline plus 10 s) and, after a failed read, tries again after 5 s, doubled
up to 60 s; a list whose credential ends inside those 110 s is read again after half of what is left, never
sooner than 5 s ([Refresh](../connector.md#train-allow-list-of-the-zone-entry-zt-18)).

**Prerequisites of the trust-list read** (S5), each recorded before the window:

1. The kind record of this composition with every refusal proven
   ([connector-channel-trust-list-read-kind-2026-12-08](../evidences/connector-channel-trust-list-read-kind-2026-12-08/README.md):
   another authority at zone A's tunnel port and at zone B's entry, an `http://` list location, a public
   entry capped at TLS 1.2, another path and a `POST` through the tunnel, a `CONNECT` with a certificate
   the list does not name at zone B's entry, and another pod of the namespace at the tunnel port, at the
   network layer and at the mesh layer, on kind's Cilium 1.20.2, not the zones' 1.19.6).
2. The signed connector digest from the candidate (the reader is signed only from `main`, `candidate/*` or
   a `v*` tag), the same for both entries, in one window.
3. The CA swap below, done: the entry CA and the attested-gateway CA of
   [The channel's certificates](../channel-certificates.md), by its profiles, and the certificates issued
   by its list. Who creates the CAs and how their keys reach the project lead
   is arranged with him and recorded here as done, never as a key.
4. Zone A's `ztd-connector-gateway` presents its client certificate, and both zone gateways' names are
   active services of the public list (above).
5. The operator's read of zone B's `tspa-public`: its Service port (`ingress.tunnel.port`), the labels and
   port of its pods (the lane file of `zone-b.ztd-edge.yaml`), and that its NetworkPolicy admits zone B's
   `ztd-edge` pods of `ztd-m3-b`. Which pods the lane's labels select is read here and enforced nowhere
   else (the chart and the route check hold the lane's shape only), so the operator confirms that they
   select the public entry's pods and no other pod of `ztd-train`, the TSPA's among those excluded:
   `kubectl --context zerotrust-b -n ztd-train get pods -l <the lane's labels> -o name | sort`, compared
   with the pods behind the Service,
   `kubectl --context zerotrust-b -n ztd-train get endpointslices -l kubernetes.io/service-name=tspa-public -o jsonpath='{range .items[*].endpoints[*]}pod/{.targetRef.name}{"\n"}{end}' | sort`.
   It passes when the two lists are the same and not empty: every pod the labels select is a pod behind
   the Service `tspa-public`. Stop when the first list holds any other pod (a TSPA pod, or any pod that
   is not behind that Service): choose a label that only the public entry's pods carry, or have one
   added to them, and read again; the lane file is not written before this read passes.
6. TRAIN's public entry negotiates TLS 1.3, which both readers require (zone B's from S8, zone A's from
   S9): from a host outside the zones,
   `openssl s_client -connect tspa.facis.cloud:443 -servername tspa.facis.cloud -verify_hostname tspa.facis.cloud -tls1_3 -brief < /dev/null`
   (the name is the balancer of `ztd-train/tspa-public`, whose pods end the TLS of both readers). It passes
   when the answer holds `Protocol version: TLSv1.3` and `Verification: OK`; a `tlsv1 alert protocol
   version` or a failed verification stops B → A before S6, and A → B stays direct, as any missing
   prerequisite does.

**The CA swap** (part of S5), in one window for both zones, before the cutover (S6). Every value takes one
CA's certificate alone, never a bundle of the old and the new one, given at install and never committed
([The channel's certificates](../channel-certificates.md): the certificates, the values, the CA each takes).
Both CAs are valid for 1 year and no certificate outlives its CA: each leaf ends no later than its CA does,
so the CAs and their leaves are renewed together within the year, by these same steps.
New Secrets are applied under new names beside the old ones, and each release is pointed at them by its
value, so the old Secrets and the release revisions before the swap are the way back; they are deleted
only after the last step's checks pass. Values not installed yet take the new CA at their own step: zone B's
entry's `clientCaCert` at S8, zone A's entry (its certificate and `clientCaCert`) at S9, zone B's zone
gateway (`egress.peer.caCert`, its client certificate) at S10 and S11.
For the December window [The zone window](zone-window.md#the-channel-cas-swap) records a different
placement: the attested gateways take the new CAs at their first install, and the swap is not in S5.

| Step | What | Passes when |
|---|---|---|
| Before the window | each new leaf checked against its CA: `openssl verify -x509_strict -CAfile <its CA> -purpose sslserver` (an entry; with `-verify_hostname` its DNS name) or `-purpose sslclient` (a zone gateway's client certificate) or both (an attested gateway); `openssl x509 -noout -ext subjectAltName` of each; `openssl x509 -noout -enddate` of each leaf and of its CA; the same `openssl verify` against the other CA; the revisions of `ztd-atls-gateway` in both zones and of zone A's `ztd-connector-gateway` and zone B's `ztd-edge` recorded | each leaf `OK` for its name and usage, its subject alternative names exactly the page's (zone B's entry also keeps the IP subject alternative name of its address while zone A's zone gateway is direct, until S6); each CA's end 1 year after its start, and no leaf's end after its CA's; each refused by the other CA; every revision recorded |
| Attested gateways | the attested gateways of both zones: the new certificate's Secret applied beside each release, then one upgrade per zone with `tlsSecret` its name and `trustCaCert` the attested-gateway CA, zone B first | every pod of both roles ready, its startup check `ok: true`; the A → B channel of step 4 again: `established` with `mutual_attestation` at zone A's egress and zone B's ingress, the same binding |
| Entry pair | the A → B entry pair: zone A's `ztd-connector-gateway` given the entry CA as `egress.peer.caCert` and its new client certificate (`egress.peer.clientTlsSecret`), then zone B's `ztd-edge` pointed at its new certificate (`ingress.tlsSecret`), one right after the other. A → B fails between the two upgrades, in either order, because each value holds one CA alone: the zone gateway that trusts only the new entry CA refuses the entry's old certificate until the entry presents the new one, and in the reverse order the zone gateway, still on the old CA, would refuse the new certificate. No temporary bundle of the old and the new CA is used: the design, one CA per value, is kept, so this short interruption is part of the agreed window. The zone gateway goes first, this page's one order, zone gateway before entry (S7 before S8, stop rule 3), and TLS requires it here too: this chart's entry accepts TLS 1.3 only, also while A → B is direct, and a zone gateway from an earlier chart offers TLS 1.2 at most | after both upgrades: A → B answered through every zone B node, the zone gateway's record 200 |
| Checks after | the deployed values read back (`peer-ca.crt` of zone A's ConfigMap `ztd-connector-gateway`, `ca.pem` of each zone's `ztd-atls-gateway-trust`) and an old certificate checked against each: `openssl verify -CAfile <the value read back> <a certificate of the old CA>`; the trust-list reader's own `caCert` (`ingress.peerAllowList.caCert`) takes neither CA and is no part of the swap: it stays empty in both zones' entry files (`zones/zone-a.ztd-edge.yaml`, `zones/zone-b.ztd-edge.yaml`), at this step and at S8 and S9 | each value holds the new CA alone (its fingerprint the new CA's); each old certificate refused; the reader's `caCert` still empty in both entry files; the A → B call and the channel record of the two steps before still pass |

The way back, while the checks after have not passed: `helm rollback` of each release to the revision recorded before the window,
in the reverse order of the upgrades: zone B's entry first, then zone A's zone gateway, then the attested
gateways; the old Secrets are still there. Between the entry's rollback and the zone gateway's A → B fails
again, as between the two upgrades and for the same reason (one CA per value, no bundle). The entry goes back
first for TLS too: the earlier zone gateway cannot reach an entry that accepts TLS 1.3 only. Once all are back,
A → B direct answers again and the channel of step 4 records `established`. After the checks after pass, the old
Secrets are deleted, and the old CAs are no longer trusted anywhere.

The attested gateways are the exception to `helm rollback`: it neither asks TRAIN nor marks a publication. Their
upgrade and their way back are both deployments by the zone installer, the way back with the values from before,
and each needs the measurement record of its version published in TRAIN under an id of its own first
([one publication, one deployment](../train-publish.md#one-publication-one-deployment)).

Zone B's `ztd-edge` is upgraded at S8, and the last upgrade of that release (4 Dec,
[rc2-zone-rollout-2026-12-04](../evidences/rc2-zone-rollout-2026-12-04/README.md)) failed on a
field-ownership conflict: the manager `kubectl-create` owns `.spec.template.spec.containers[name="envoy"].image`
of the Deployment, and Helm's server-side apply stops on it. Read the managers before the window
(`kubectl -n ztd-m3-b get deploy ztd-edge --show-managed-fields -o yaml`); while `kubectl-create` still
owns that field, S8 needs `--force-conflicts`, which hands the field to Helm. That was not approved on
4 Dec: run it only with the operator's go-ahead, else S8 and every step after it stop. Zone A's zone
gateway then keeps what S7 gave it, the tunnel port with no end at zone B and no caller (zone A's entry is
not installed), and A → B answers as at S7.

The zones install the atls-gateway image whose digest the zone files pin. The first installation takes the
signed image built with the fix of the dialer's close: its digest is committed in both zone files, with the
measurements generated from that image (the rootfs digest in `deployment/attestation/`, the records in
`deployment/train/measurements/`). Each zone's attestation material is signed before S0, which delivers it,
from a commit that carries those values ([Attestation provisioning](../attestation-provisioning.md)), and the
records are published in TRAIN before S1. Material signed for the earlier values is refused at delivery. An
earlier image is not to be installed.

Every step runs with the operator's go-ahead, from the candidate commit that carries this direction's charts
and zone values. Before the window: a read-only
look at both zones (releases, `ztd-m3-b`'s policies, admission constraints, node taints, the Cilium
configuration, each zone's gateway certificate) and a server-side dry run of every new zone B object, which
`ztd-m3-b`'s admission must admit (signed images of the project's registry, names `ztd-…`).

**S0's command.** On each zone, after `zone-policy`, the enrolment server and the attester are installed
from the zone's committed file, by name, the signed material verified and delivered first:

```bash
ZONE_VALUES=deployment/helm/ztd/zones/zone-a.yaml KUBE_CONTEXT=zerotrust-a \
  ATTESTATION_MATERIAL=<the directory holding the material of each zone, under its zone name> ATTESTATION_CA=<the metadata CA> \
  scripts/install-zone/install.sh install ztd-estserver ztd-cmcd
```

(zone B: `zone-b.yaml` and `zerotrust-b`). The committed files do not install the attested gateway
(`atlsGateway.install: false`), so this command does not name it, unlike the delivery command of
[Attestation provisioning](../attestation-provisioning.md#delivery-to-a-zone): the zone window's runbook
installs the gateway at S2 and S3 with an install-time values file over the committed file, the window
copy of the zone file being the fallback if that run fails
([above](#the-attested-channel-between-the-zones), "How the values given at install reach the
installer"). An `install` that names no release is refused while the file
leaves a telemetry fact empty, and naming these two releases skips that check
([The zone layout](#2-the-zone-layout)).

| Step | What | Passes when |
|---|---|---|
| S0 | on each zone, before its attester: `zone-policy` from this commit, which carries the mesh rule `allow-cmcd-to-estserver` of the pair `cmcd-to-estserver`; then `ztd-estserver` and `ztd-cmcd` through `scripts/install-zone`, the signed material verified and delivered first (above, "S0's command"; [Attestation provisioning](../attestation-provisioning.md)); then the umbrella's lanes `atls-gateway-to-cmcd` and `atls-gateway-to-tcr` | `allow-cmcd-to-estserver` present; the enrolment server and cmcd ready (cmcd waits for the server's metadata); each lane present in both planes and pushed by the mesh (a wait and a check, not command order only: the gateway's startup check exits without its lane) |
| S1-S2 | zone B's attested ingress, as for A → B (steps 1 and 2 above) | as above |
| S3 | zone A's `ztd-atls-gateway`, both roles, a first install (if a zone fact is missing on the day: the egress only, and S3b adds the ingress later by an upgrade that touches `ingress.*` only, from the same commit) | Gate 1 |
| S4 | the A → B channel (step 4 above) | as above |
| S5 | the prerequisites of the trust-list read (above) | each one recorded; any missing stops B → A before S6, and A → B stays direct |
| S6 | the A → B cutover (step 5 above) | step 6 above |
| S7 | zone A's `ztd-connector-gateway`: the tunnel port, its one caller zone A's entry, and TLS 1.3 only toward zone B's entry, by one upgrade that keeps the release's values (`--reset-then-reuse-values -f zones/zone-a.ztd-connector-gateway.yaml`); this comes before S8, never after (stop rule 3). A zone gateway upgraded from this commit's chart at the CA swap or at S6, as every step here is, is on TLS 1.3 only since then, and this upgrade adds the tunnel port alone; one still on an earlier chart offers TLS 1.2 at most until this upgrade. The tunnel port has no end at zone B before S8 and no caller before S9, and the chart ties it to this release's own channel mode only, so it installs now; then A → B | the release ready; A → B answered as at S6, the zone gateway's record with `tls` `TLSv1.3` (a zone gateway on TLS 1.3 only negotiates it with zone B's entry as S6 left it, whichever chart rendered that entry). Rollback, only while S8 is not made or after S8's own rollback: `helm -n ztd-data rollback ztd-connector-gateway <revision before S7>` |
| S8 | zone B's `ztd-edge`: the allow list on and the tunnel's end, by one upgrade that keeps the release's values (`--reset-then-reuse-values -f zones/zone-b.ztd-edge.yaml`, the connector digest, `clientCaCert`, `tspa-public`'s Service port and the lane file given at install, as the file's header shows; `--force-conflicts` only as stated above); the new chart's render also makes the entry accept TLS 1.3 only (an entry upgraded from this commit's chart at the CA swap or at S6 already does since then), so this comes after S7, never before; then A → B, and one call presenting a certificate of the same CA whose name is not on the list | zone B's entry records an `allowed` decision naming zone A's zone gateway and the request with `tls` `TLSv1.3`; A → B answered as at S7; the unlisted certificate refused **403** `CHAN-ZONE-UNKNOWN` with a `denied` decision. Rollback, before any rollback of S7: `helm -n ztd-m3-b rollback ztd-edge <revision before S8>` (a 503 `CHAN-TRUST-UNREACHABLE` on every call means the entry cannot read or verify the list) |
| S9 | zone A's `ztd-edge`, its first install on the zone, with the allow list on and `ingress.peerAllowList.proxy` (the connector digest of S8 and `clientCaCert` given at install, as the file's header shows), and `ztd-participant` from `zones/zone-a.ztd-participant.yaml` (`http-sample` mode, its caller `ztd-edge`). That is not a first install: the record of 7 December 2026 shows a release `ztd-participant` in `ztd-data`, chart `application-service-0.2.0`, revision 1, installed by the token path's slice in `token` mode with its own values (`deployment/helm/values/token-path/zone-a/ztd-participant.yaml`, its caller `operator`) ([record](../evidences/token-path-zone-a-2026-12-07/README.md)). The file's header command, `helm -n ztd-data upgrade --install ztd-participant` with `-f` that file and `--set image.digest=`, is an upgrade of the release that record shows, with neither `--reuse-values` nor `--reset-then-reuse-values` (the flags under which `helm upgrade --help`, Helm v4.3.0, merges the last release's values): as written, the release gets the chart's defaults, S9's file and the digest, and nothing of the slice's values, so the Participant leaves `token` mode, admits `ztd-edge` and no longer `operator`, and mounts no client Secret (`helm template` of the chart with each file), and `scripts/install-token-path/install.sh prove` no longer passes: its cases A1 and A2 call the Participant from the Pod `operator` and want `token` mode, and A3 to A7 read what that call leaves (read from the code). Decided on 10 December 2026 by the project lead: S9 replaces the slice's Participant so; the token path's proof runs once, in [the zone window](zone-window.md#the-token-paths-proof-on-zone-a-after-the-tamper), and is not run again after S9 (as the owner of the token path stated it on 11 December 2026). Nothing of zone B's B → A releases is touched before this passes | the reader's record `trust-list refresh` with `outcome` `verified`; a tunnel record at zone A's zone gateway (`role` `tunnel:zone-b`, `authority` `tspa.facis.cloud:443`, 200, `tls` `TLSv1.3`) and one at zone B's entry (`CONNECT`, the same authority, 200, `tls` `TLSv1.3`); an `established` record at zone A's egress whose binding matches one of zone B's ingress in the read's window; zone A's egress pods and zone B's ingress pods unchanged (same UIDs, same generation), A → B still answered. Rollback: uninstall zone A's `ztd-edge` (no B → A traffic reaches it yet); the rollback of `ztd-participant`, the slice's release before S9: `helm rollback ztd-participant 1` (decided on 10 December 2026 by the project lead; this page's form, not the decision's, adds zone A's context and the release's namespace: `helm --kube-context zerotrust-a -n ztd-data rollback ztd-participant 1`; revision 1 as the record of 7 December 2026 and the read of 10 December 2026 show it, read again on the day; [the zone window](zone-window.md#not-stated-in-the-repository)) |
| S10 | zone B's egress role, its one caller `ztd-connector-gateway`, by an upgrade from its committed file with the install-time values file (the one the zone window's runbook uses; zone B's window copy of its file is the fallback if that run fails; above, "How the values given at install reach the installer"), which keeps the A → B ingress block (the release takes no earlier values: a file without it would remove the ingress), with every install-time value of the release given again: the material, `ingress.sourceRanges` while not committed, zone B's own `ingress.service.loadBalancerIP`. The install-time values file turns the egress on explicitly, since the committed file keeps it off: `egress.enabled: true`, and as `egress.peer.address` zone A's ingress address recorded at S3; nothing else changes | zone A's egress pods and zone B's ingress pods unchanged (same UIDs, same generation), zone B's ingress Service the same object with the same `status.loadBalancer.ingress` address, A → B still answered; the release ready |
| S11 | zone B's `ztd-connector-gateway` in the channel mode, after its attested egress, never before (touches no live path) | the release ready |
| S12 | the B → A channel, from zone B's stand-in caller `ztd-backend` through `ztd-connector-gateway` to its attested egress (the stand-in has no lane of its own into the channel) | for each zone A ingress pod, an `established` record whose binding matches one of zone B's egress, both `mutual_attestation`, TLS 1.3; then Gate 2 |
| S13 | A → B end to end; B → A from `ztd-backend`, through `ztd-connector-gateway`, through every zone A node; A → B again; then, at zone A's entry, one call presenting a certificate of the same CA whose name is not on the list | each B → A call answered **502** by `ztd-participant`, with zone A's guard recording the same request as `denied` / `TOK-MISSING` (the Participant of S9's file runs in `http-sample` mode, which asks no connector for a token, so the call carries none; the record of 7 December 2026 shows the token path's `ztd-connector` in zone A's `ztd-data` all the same, [record](../evidences/token-path-zone-a-2026-12-07/README.md)), and zone A's entry recording an `allowed` decision naming zone B's zone gateway, the zone gateway's record with `tls` `TLSv1.3`; a 503 `TOKEN_SESSION_NOT_READY`, a 503 `CHAN-TRUST-UNREACHABLE` (the entry cannot read or verify the list), or no guard decision, fails it; the unlisted certificate is refused **403** `CHAN-ZONE-UNKNOWN` with a `denied` decision. Zone A's allow list is not switched off while B → A traffic can reach its entry: to stop the direction, disable zone B's egress role by an upgrade |

**Rollback of the A → B cutover after S7.** The chart refuses the zone gateway's direct mode while its tunnel
is set, so reverting the cutover first removes zone A's tunnel values (`egress.tunnel.enabled=false`), which
from S9 on stops zone A's reads: within 5 minutes zone A's entry refuses every B → A call with 503
`CHAN-TRUST-UNREACHABLE`. From S8 on the chart also refuses zone B's entry's direct mode while it ends the
tunnel (`ingress.tunnel` needs `ingress.behindChannel`), so its revert sets `ingress.tunnel.enabled=false`
too. Disable zone B's egress role first, which stops B → A, then revert the cutover as stated above.

**Gate 1** (after S3 or S3b): node taints read before; the pods and their logs watched during; after the
ingress's startup check reports `ok: true`, the DaemonSet's ready count equals the node count, one ready pod
on every node, the Service `Local`, its address pinned (below), `sourceRanges` exactly zone B's outbound
address (`160.44.14.15/32`), the `-entry` lane's address block equal to those ranges, and the egress untouched.

**Gate 2** (after S12): from a host outside both zones, connections to zone A's ingress time out (the node
drops them: a dropped SYN is seen in Hubble or `cilium-dbg monitor`), and no ingress pod records `refused`
for them. Nothing refuses them actively, so no answer is the pass.

**The addresses.** One rule for both zones: the peer's outbound address in `ingress.sourceRanges`, an allow
list, is committed in the zone file once recorded (zone B's outbound address `160.44.14.15/32` in zone A's;
zone A's in zone B's once recorded, given at install until then); the zone's own ingress address
(`ingress.service.loadBalancerIP`) and the peer's ingress address (`egress.peer.address`) are given at
install, kept by every later upgrade, recorded in the zone evidence record, and never committed in the zone
files. Zone A's entry names no address: it reads the trust list through its zone gateway's tunnel port.
Zone A has no reserved address, and a `LoadBalancer` address does not survive an
uninstall on this cloud. The address the balancer assigns at S3 is written at once as
`ingress.service.loadBalancerIP` of zone A by an upgrade, and recorded; `status.loadBalancer.ingress` must
equal it afterwards. Zone B receives it as `egress.peer.address` at S10, the upgrade that adds its egress
role, never before (zone B's committed file keeps the egress off, `egress.enabled: false`, and only S10's upgrade sets it `true`, with this address, so no earlier zone B install or upgrade adds the role). From then on every step is an upgrade: the ingress
Service is kept on uninstall (`helm.sh/resource-policy: keep`), and a role is rolled back by an upgrade that
disables it, which leaves the Service and its address.

**Stop rules.**

1. Never uninstall `ztd-atls-gateway` or delete `ztd-atls-gateway-ingress` in zone A. If the first install
   fails and Helm removes the release, the Service stays; the re-run must adopt it (the label
   `app.kubernetes.io/managed-by: Helm` and the annotations `meta.helm.sh/release-name` and
   `meta.helm.sh/release-namespace` on it, its address unchanged) rather than create a new one.
2. A failed gate, a measurement that does not match, or a tainted node stops B → A on the zones before S7:
   the chart refuses `Cluster` and has no tolerations, so there is no workaround in the window. A → B
   continues alone, and kind stays B → A's proof.
3. S11 never before zone B's attested egress (S10): the zone gateway in the channel mode has no other way
   out. S8 never before S7: from S8 at the latest zone B's entry accepts TLS 1.3 only (earlier when
   the CA swap or S6 was made from this commit's chart, which pins the hop in every mode), and a zone gateway not yet on this
   commit's chart offers it TLS 1.2 at most (its hop sets a 1.2 minimum and no maximum, and Envoy's upstream
   maximum is 1.2 unless set), so every A → B call would fail at the handshake with a protocol-version
   alert, 503 at zone A; a zone gateway on TLS 1.3 only negotiates it with an entry that still accepts 1.2.
   The rollbacks run in the reverse order for the same reason, S8's before S7's.

After S13 the stand-in `ztd-backend` is removed, in a window, unless it is kept for the next milestone. It is
never an `egress.callers` row of the attested egress: zone B's traffic reaches the channel through the
Connector's zone gateway only (ZT-26).

### Live revocation and reset on zone A

The scenario hooks' backend on zone A ([Scenario-hook runner](../scenario-hooks.md)) is four optional
releases of the zone file, installed after the zone's OpenBao, in this order: `statusList` (its init Job
creates the demonstrator issuer's key and the list), `verificationService`, `seedCredential` (signs the
one `participant-reader` credential and writes it into the token store's holder Secret) and
`scenarioHooks` (the runner, in `ztd-data`, behind its own entry). The zone file's `demonstrator` block
holds the issuer, its key and the list once; the installer derives the canonical status-list URI from it
and gives it to the three releases that need it (`scripts/install-zone/revocation_test.sh` checks they
agree). In zone A's file the first three are `install: true`, so they are in its plan; install each by
name, after the phase of `scripts/install-zone/provision-revocation.sh` it depends on (the script's header
gives the order): the verification service needs its database in `ztd-mgmt`. The phases provision the
runner too: `databases` also creates its role and database in `ztd-data`'s `ztd-postgres` and upgrades that
release, and `secrets` needs the runner's certificate and key (`HOOKS_TLS_CERT`, `HOOKS_TLS_KEY`) unless
the Secret `scenario-hooks-tls` exists. Without them it stops non-zero; with
`--apply`, the OpenBao token Secrets and the runner's bearer are already written by then. `scenarioHooks` stays
`install: false` until the Participant chain runs there, the runner has its database, the entry has its DNS
name and certificate, and ORCE's egress range is known; the range is given at install
(`ZONE_VALUES_EXTRA`), never committed. Out of band, before the install: the OpenBao token Secrets, the
verifier's trust ConfigMap (issuer keys and the FIXTURE trust list), the runner's trust ConfigMap (issuer
keys and the verifier's outcome key) and its database, bearer and TLS Secrets. The commit that sets
`scenarioHooks.install` to true also adds the runner's entry to
`scripts/verify-tls-endpoints/endpoints.yaml`, where it stands as a comment: the TLS run on zone A fails on
a `LoadBalancer` Service that the list does not name.

The four releases do not change the token path's slice. The live revoke and reset need its store to
present the seeded credential and the runner to reach the store and the two services:
`scripts/install-token-path/install.sh revocation-route` does that after the provisioning, from
`slice.json`'s `revocation_route` and the overlay values in
`deployment/helm/values/token-path/zone-a/revocation-route`. Before it, the token path's slice reads
these preconditions (its preflight): the five releases and the four revocation releases deployed, the
Secret `seeded-credential` written by the seed Job, the outcome key in `scenario-hooks-trust`, and the
umbrella's lane `token-store-to-verification-service`. It keeps the store's acquisition and the
connector's trust as they were in two copies (`ztd-token-store-acquisition-base`,
`ztd-connector-verification-base`), from which `revocation-route --rollback` restores them; the route's
client stays registered at the connector after a rollback.

## Teardown

Components uninstall in the reverse order of their installation; the layout goes last. The
installer does it for the eight releases, `ztd-openbao` first, which destroys the store (its volume
and its bootstrap Secret go with the management namespace). Helm removes the SPIRE CRDs with
`spire-crds`; Istio's `base` chart marks its CRDs to be kept by Helm, so the installer deletes the
CRDs that release owned:

```bash
ZONE_VALUES=deployment/helm/ztd/zones/<zone>.yaml KUBE_CONTEXT=<context> \
  scripts/install-zone/install.sh uninstall
```

The umbrella's release namespace `ztd-system` remains: the installer creates it before the first
release and no release owns it. It holds nothing once the umbrella is uninstalled; delete it last
(this is also how a zone kept by the proof is removed by hand; the proof's own teardown does both). The namespace of the
used publications remains too, on purpose, since an uninstall must not make one usable again. Delete it only where
the zone is not installed again:

```bash
kubectl --context <context> delete namespace ztd-system
kubectl --context <context> delete namespace ztd-publications   # forgets which publications were used
```

**Verify:** no namespace, CRD or secret belonging to the demonstrator survives. This is asserted by
an acceptance scenario, not by eye.

## Operations

- **A maintenance window on both zones** (SPIRE, Istio, Argo CD's TLS 1.3 floor, TRAIN, then the
  gateways' S0 to S6) follows [The zone window](zone-window.md), which orders the steps, gives for
  each the command, check and rollback the repository states, and lists what it leaves open.
- **A stop of the zones** (the provider powering the clusters down, then up again) follows
  [Stopping and starting the zones](restart.md): what lapses during a stop, what to renew before it,
  and the unseal and the checks after the start.
- **Logs, metrics and traces** are collected in the zone by the OpenTelemetry Collector and sent to
  the demonstrator cluster. Metrics and traces are read through the Prometheus and Jaeger interfaces;
  the logs are written to one file per zone (`/var/lib/ztd-logs/<zone>.jsonl` on the volume
  `otel-entry-logs`) and read from a pod that mounts the volume read-only
  ([Troubleshooting](../troubleshooting.md)). There is no Grafana and no log query service in this
  deployment, and [why](../specifications.md#readings-and-additions) is recorded.
- **A refusal is diagnosed by its reason code**, not by grepping for stack traces — see
  [Troubleshooting](../troubleshooting.md).
- **Certificate and key material** lives in OpenBao and is never written into a chart value or a
  container image.
