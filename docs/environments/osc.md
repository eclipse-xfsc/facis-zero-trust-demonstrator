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
passed; both zones are left installed on their interim trust domains (see
[What has been run](#what-has-been-run)).
Steps 5 to 7 have not been run.

## Before you start

You need:

- a kubeconfig for each of the two clusters, with rights to create namespaces and cluster-scoped
  resources. This guide uses the context names the delivered kubeconfigs carry: `zerotrust-a` for
  zone A and `zerotrust-b` for zone B; the mesh-identity proof accepts those two names only;
- network reachability from both clusters to the registries the pinned images are pulled from;
- the zone files `deployment/helm/ztd/zones/zone-a.yaml` and `zone-b.yaml`. Their trust domains
  are **interim**, `zone-a.trust.invalid` and `zone-b.trust.invalid`, until the DNS zone delegated
  to the trust framework is named and the Technical Design Authority confirms the final names
  `zone-a.<zone>` and `zone-b.<zone>`; a zone installed on an interim name is re-installed with the
  final one ([Workload identity](../workload-identity.md#the-trust-domain));
- the DNS zone delegation for the trust framework in place before the trust-list steps (5 to 7),
  which resolve the trust framework's records;
- Helm v4.3.0, the version the pipeline pins, kubectl, `jq`, `curl`, `openssl` and `python3` with
  PyYAML (the zone installer and the proof), istioctl 1.31.1 and the `cilium` CLI;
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
| 3 | `spire` | `spire-system` | `spire` 0.30.2 (SPIRE v1.15.3) | 3 |
| 4 | `istio-base` | `istio-system` | Istio `base` 1.31.1 | 4 |
| 5 | `istiod` | `istio-system` | Istio `istiod` 1.31.1 | 4 |
| 6 | `istio-cni` | `istio-system` | Istio `cni` 1.31.1 | 4 |
| 7 | `zone-policy` | `istio-system` | `deployment/helm/zone-policy` | 3 and 4 |
| 8 | `ztd-openbao` | `ztd-mgmt` | `deployment/helm/ztd-openbao`, wrapping `openbao` 0.28.3 (OpenBao v2.5.4) | [the secret store](#the-secret-store) |

The zone files record each cluster: `deployment/helm/ztd/zones/zone-a.yaml` and `zone-b.yaml`
(`zones/zone-a.example.yaml` shows each fact with the command that reads it). Each states:

- `zone.name` `zone-a` or `zone-b`, `zone.kubernetesVersion: v1.34.7`, `zone.storageClass: default`,
  `zone.loadBalancer.type: cloud` (the provider provisions LoadBalancer Services; nothing in the
  zone exercises one yet);
- `zone.trustDomain`: the zone's SPIFFE trust domain, a name under the DNS zone delegated to the
  trust framework, one per zone, today the interim `zone-a.trust.invalid` / `zone-b.trust.invalid`.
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
mesh-identity proof below runs it behind an explicit opt-in.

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
  trust framework (interim `zone-a.trust.invalid` / `zone-b.trust.invalid` until the Technical Design
  Authority confirms the final names), fixed in the SPIRE root CA at install;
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
those runs still carry it: their OpenBao pods stay on istiod's node until the zone is installed
again. The next `scripts/install-zone/install.sh install` of a zone, an upgrade of the release,
drops the placement: the server restarts wherever the scheduler places it, its volume attaches
there, and the bootstrap unseals it with the stored key, so the store keeps its data. Only a proof
run, whose clean slate uninstalls the zone, resets the store. Neither has been run on the zones
since ([What has been run](#what-has-been-run)).

### Observability

The zone runs collectors only; the backends are on the demonstrator cluster
([ADR-0017](../adr/0017-central-observability-backends.md)). Two releases, last in the zone's order:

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
role is installed, the entry's address and the status-list URL are empty in the zone files and the
installer refuses these two releases; the zone's other releases are unaffected. The proof is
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
or an interrupted run tears the zone down whatever the opt-in; without it the run always does. A kept zone runs on its **interim trust
domain** until the re-install with the final name; it is not acceptance evidence until then. A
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

Both zones are **left installed** on their interim trust domains by the runs of the proof on every
node below. The provider's Cilium routes in tunnel mode (VXLAN), read off both clusters on 25 October
2026 and again by the routing check of those runs.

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
zone file from a clean tree, and every check passed, that one included. Zone A and zone B have not been installed again since, so
their OpenBao pods still run on istiod's node as those runs left them. An install of a zone frees
them from istiod's node without resetting the store, and a proof run frees them and resets it; neither has
been made yet. The proof's own placement is in the proof alone, and the charts
and the policies carry none of it.

The lanes admit no workload by address and are not widened to node addresses, which would admit
every pod on every node (the one address the chart admits is the kubelet probe address of the parked
ambient mode, rendered only in that mode). They need the pod network to keep a pod's address between
nodes, as the tunnel does; should the provider's routing change to masquerade pod traffic between
nodes, the proof's routing check fails and [troubleshooting](../troubleshooting.md) gives the
diagnosis. The re-install on the final trust-domain names is a run of its own.

## 5. Admission control

OPA Gatekeeper is installed together with the signature-verification external-data provider. From
this point an image whose Cosign signature does not verify against the client key material cannot
start.

**Verify:** deploy an unsigned image and confirm it is refused, and that the refusal names the
reason code rather than a generic admission error. A cluster where that image starts is not
configured.

The policy catalogue is then handed to the zone's Argo CD, which keeps it equal to Git from there on
([deployment/argocd](../../deployment/argocd/README.md)). The two OSC clusters are Gardener shoots
with Cilium, so the installer gets the Cilium lane to the API server and the namespace label that
keeps the platform's API proxy out of it:

```bash
BIN=<dir> TRUST_REPOSITORY=<the zone's trusted repository prefix> CILIUM=1 \
NAMESPACE_LABELS=apiserver-proxy.networking.gardener.cloud/inject=disable \
scripts/argocd/install.sh
```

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

### The attested channel between the zones

The composition of the Connector's zone gateway with the attested-channel gateway
([Through the attested channel](../architecture.md#through-the-attested-channel)) is rendered by the
charts and proven on two kind zones (`scripts/verify-connector-channel/`, record
[connector-channel-kind-2026-11-30](../evidences/connector-channel-kind-2026-11-30/README.md)), not yet installed here. The zone files hold the attested gateway's block
with `install: false` and its namespace: zone A `ztd-data`, beside the zone gateway; zone B `ztd-m3-b`,
beside its entry `ztd-edge`. At the rollout these values move, each given at install and never
committed:

| Zone | Today | After the rollout |
|---|---|---|
| B | the zone's public address is `ztd-edge`'s Service (`LoadBalancer`, kept on uninstall); `ztd-edge-tls` carries an IP subject alternative name only | the attested ingress's Service (`ztd-atls-gateway-ingress`) has its own public address, fixed with `ingress.service.loadBalancerIP`, and `ingress.sourceRanges` = zone A's egress address; `externalTrafficPolicy: Local` with one ingress pod on every node (`ingress.perNode`); `ztd-edge-tls` also carries the DNS name `ztd-edge.ztd-m3-b.svc.cluster.local`, which the zone gateway then checks; `ztd-edge` takes `ingress.behindChannel` and a `ClusterIP` Service, and its old address is released (the IP subject alternative name of that address is dropped at the certificate's next reissue) |
| A | `egress.peer.address` of the zone gateway's release (`ztd-connector-gateway`) is zone B's entry address | `egress.peer.address` of the attested gateway's egress is zone B's attested ingress address; the zone gateway takes `egress.channel.enabled` and `egress.peer.serverName` (the entry's name, `ztd-edge.ztd-m3-b.svc.cluster.local`) instead |

The order, agreed with the attested gateway's owner:

1. Zone B reissues `ztd-edge-tls` with the DNS subject alternative name
   `ztd-edge.ztd-m3-b.svc.cluster.local`, keeping its IP subject alternative name, which the zone gateway
   checks until the cutover (step 5).
2. Zone B installs the attested gateway (ingress) in `ztd-m3-b` with its own fixed address
   (`ingress.service.loadBalancerIP`) and `ingress.sourceRanges` set to zone A's egress address, never
   `0.0.0.0/0`: the ingress has 8 handshake slots, and each silent connection holds one for up to 10 s, so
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
   record, check that a connection from outside `ingress.sourceRanges` is refused at the balancer, and
   measure the handshake time on the zones.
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
(this is also how a zone kept by the proof is removed by hand; the proof's own teardown does both):

```bash
kubectl --context <context> delete namespace ztd-system
```

**Verify:** no namespace, CRD or secret belonging to the demonstrator survives. This is asserted by
an acceptance scenario, not by eye.

## Operations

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
