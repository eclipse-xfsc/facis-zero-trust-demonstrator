# Deployment and teardown

How a zone is installed and removed, whichever cluster it is on. For the step-by-step setup of a
specific cluster, with the check that proves each stage, see [Environments](environments/index.md).

## Preconditions

- Kubernetes **1.29 or later** on each target cluster.
- A CNI that supports the mesh baseline recorded in
  [ADR-0009](adr/0009-service-mesh-mode-istio-sidecar-with-cilium.md): Cilium with
  `cni.exclusive=false`, Istio in sidecar mode chained behind it.
- Kubernetes **1.33 or later** on a cluster that runs the mesh, for the native sidecar containers
  that record decides on; 1.29 stays the floor for a cluster without the mesh.
- A container registry reachable from the clusters, with credentials available to the cluster.
- DNS delegation for the trust-framework zone, as described in [TRAIN DNS zone](train-dns.md).

## Installing a zone

A zone installs as eight Helm releases, in a fixed order, from one zone file, with one command:

```bash
ZONE_VALUES=deployment/helm/ztd/zones/<zone>.yaml KUBE_CONTEXT=<context> \
  scripts/install-zone/install.sh install
```

| # | Release | Namespace | What it installs |
|---|---|---|---|
| 1 | `ztd` | `ztd-system` | the umbrella chart: the plane namespaces and the control-plane namespaces, default deny, declared openings, allow-matrix lanes, hook-weight bands |
| 2 | `spire-crds` | `spire-system` | the SPIRE controller-manager's CRDs (upstream chart) |
| 3 | `spire` | `spire-system` | SPIRE server, agents, CSI driver, controller-manager (upstream chart) |
| 4 | `istio-base` | `istio-system` | Istio's CRDs (upstream chart) |
| 5 | `istiod` | `istio-system` | the mesh control plane, sidecar mode, SPIRE as the certificate source (upstream chart) |
| 6 | `istio-cni` | `istio-system` | the Istio CNI plugin, chained behind Cilium (upstream chart) |
| 7 | `zone-policy` | `istio-system` | the workload registration, mesh-wide STRICT mTLS, the mesh default deny and the allow rules of the declared pairs by identity, the denial log, the identity-band checks |
| 8 | `ztd-openbao` | `ztd-mgmt` | OpenBao, its bootstrap Job and its verification hook (project chart wrapping the upstream chart); last, so its pods are created with a sidecar and an SVID ([Secrets](secrets.md)) |

The umbrella lays the zone down first: the management and data planes as distinct namespaces,
default-deny network policies in both directions, the allow-matrix lanes between the planes, and
the hook-weight bands that order the jobs within each release; the installer orders the releases.
Every release runs through the deployment lifecycle step (`scripts/lifecycle.sh`), the same step the
ORCE workflow below runs, and the installer stops at the first release that fails and names it. A
second run changes nothing. That workload identity exists before any workload becomes ready is a
property of the identity path, not of an install order, as the
[hook-weight scheme](umbrella-chart.md#the-hook-weight-scheme) explains.

The upstream charts are installed as they ship, pinned by version, each owning, upgrading and
removing its own CRDs ([OSS dependencies](dependencies.md#identity-and-service-mesh)); the values
the repository sets on them live in `deployment/helm/values/`. The upstream OpenBao chart is the one
exception: it is a dependency of the project chart `deployment/helm/ztd-openbao`, built from that
chart's `Chart.lock` and checked against the archive digest committed beside it. Every release after the umbrella reads the zone facts it needs from the
umbrella's defaults with the zone file on top. The release namespace of the
umbrella holds its release and its hook jobs and is not a plane namespace. The zone file is written
from what the cluster baseline recorded; the charts have no defaults for it. The design, the
hook-weight scheme and the evidence are in [Umbrella chart](umbrella-chart.md) and
[Workload identity](workload-identity.md), and chart values are documented with each chart under
`deployment/helm/`.

### Components after the umbrella

Each component installs into the plane the layout gives it, with its own chart and its own README
under `deployment/helm/`. The first is the TRAIN DNS zone manager, into the management plane:

```bash
helm upgrade --install train-zone-manager deployment/helm/train-zone-manager -n ztd-mgmt \
  -f <zone values> --wait --wait-for-jobs
```

It needs the plane's egress lane to the Kubernetes API (`networkPolicy.kubeApi` in the zone file)
for the hook that records the zone's DS, and a zone with a load balancer for its public address;
what it installs, how its keys survive a reinstall and how the delegation records are derived are in
the chart's README under `deployment/helm/train-zone-manager/` and in [TRAIN DNS zone](train-dns.md).

The OCM W-Stack wallet lane also installs into the management plane: the
zone's stores once, then one wallet per organisation of the zone. The wallet's public edge goes
into a namespace of its own, `ztd-wallet`, outside the planes: created by hand without a label,
never by the umbrella. The zone file must already name
the wallet's service token (`openbaoServiceTokens`, which the installer passes to `ztd-openbao`;
[Secrets](secrets.md#service-tokens)). The wallet is installed in two steps, because its
certificate needs the edge's address first ([OCM wallet](ocm-wallet.md#installing-on-a-zone)).
The lane has been on zone B since 8 Dec 2026 (values in `deployment/helm/values/ocm-wallet/zone-b`,
[record](evidences/ocm-wallet-zone-b-2026-12-08/README.md)). The commands:

```bash
helm upgrade --install ocm-backbone deployment/helm/ocm-backbone -n ztd-mgmt \
  -f <zone values> --wait --wait-for-jobs
kubectl create namespace ztd-wallet
helm upgrade --install ocm-wallet deployment/helm/ocm-wallet -n ztd-mgmt \
  -f <zone values> --set edge.serviceOnly=true --wait
# the DNS record to the Service's address, then the certificate Secret in ztd-wallet
helm upgrade --install ocm-wallet deployment/helm/ocm-wallet -n ztd-mgmt \
  -f <zone values> --wait --wait-for-jobs
```

On a zone whose `mesh.mode` is `sidecar` both take `mesh.enabled=true` and
`trustDomain=<zone.trustDomain>`, set on the command line or in a values file of the lane (the zone
file carries neither key): the charts then bring the allow rules of the lane's pairs
([OCM wallet](ocm-wallet.md#on-a-meshed-zone)).

They uninstall in the reverse order; the backbone keeps its Cassandra claim across uninstalls by
design. What the lane is, how the DID document is served and what survives a restart are in
[OCM wallet](ocm-wallet.md) and the charts' READMEs under `deployment/helm/ocm-*/`.

### Admission policy from Git

Gatekeeper, the provider and the policy catalogue install with `scripts/admission/install.sh`
([deployment/admission](https://github.com/eclipse-xfsc/facis-zero-trust-demonstrator/blob/main/deployment/admission/README.md)). From then on the catalogue is kept equal
to Git by an Argo CD in the zone, installed after it:

```bash
BIN=<dir with the Argo CD chart> TRUST_REPOSITORY=<the zone's trusted repository prefix> CILIUM=1 \
NAMESPACE_LABELS=apiserver-proxy.networking.gardener.cloud/inject=disable \
scripts/argocd/install.sh
```

A change merged to `deployment/admission/` on the revision the zone follows reaches the cluster on the
next reconciliation, a constraint edited in the cluster is put back, and the sync status is exported
as metrics. The layout, the lanes it needs and how it is operated are in
[deployment/argocd/README.md](https://github.com/eclipse-xfsc/facis-zero-trust-demonstrator/blob/main/deployment/argocd/README.md).

To read the policy from the registry instead (ZT-12), where the publication workflow pushes it as a
signed package, add `POLICY_REPOSITORY=<registry host>/<path of the package>` and
`PULLER_IMAGE=<policy-puller image>@sha256:<digest>`: the installer adds the puller that verifies
each package's signature before Argo CD reads it by digest, with a lane to the registry only (by its
name under `CILIUM=1`)
([Policy from the registry](https://github.com/eclipse-xfsc/facis-zero-trust-demonstrator/blob/main/deployment/argocd/README.md#policy-from-the-registry)). A zone on the
package gets the two inputs again at every re-run: a re-run without them is refused before it
changes anything, and `BACK_TO_GIT=1` is how a zone is sent back to Git.

### Through the ORCE workflow

The same install, redeploy and uninstall run through ORCE with zero manual steps: a
`POST /lifecycle` command ([IF-08](api-docs.md)) that the `ztd-lifecycle` node validates, checks
with a server-side dry-run and applies with Helm, reporting a machine-readable result in the ORCE
context. The `helm` commands on this page are the engine-level equivalent.

## Teardown

Components uninstall in the reverse order of their installation, `ztd-openbao` first; the layout goes
last:

```bash
ZONE_VALUES=deployment/helm/ztd/zones/<zone>.yaml KUBE_CONTEXT=<context> \
  scripts/install-zone/install.sh uninstall
```

Teardown must leave no orphaned namespaces, CRDs or secrets. Every CRD leaves with the release that
brought it; the installer removes the ones Istio's `base` chart marks to be kept by Helm. This is
verified by the teardown section of every run of the mesh identity proof (`scripts/verify-mesh-identity/README.md`) and by an acceptance scenario rather than by inspection.

## Reproducibility

Every environment is reproducible from this repository plus its values files. No step is performed
by hand against a cluster; anything that cannot be expressed in a chart or a script belongs in
`scripts/`.
