# train-writer — the single writer of a framework's trust list

The release that makes `scripts/train-writer/writer.py` the only component writing one framework's
TRAIN trust list ([TRAIN trust lists](../../../docs/train-trust-lists.md), D1 to D9; the loop and its
receipts in [scripts/train-writer](../../../scripts/train-writer/README.md)). Image:
`deployment/docker/train-writer`, deployed by digest only.

- **One writer.** A Deployment of one replica, strategy `Recreate`: a new pod starts only once the old
  one is gone, so two writers never run. No autoscaler, no disruption budget: the writer may be
  absent for a while, never doubled.
- **The checkpoint.** The ConfigMap `train-writer-<framework>`, rendered without data and kept on
  uninstall (`helm.sh/resource-policy: keep`); the writer bootstraps it and keeps it. The
  ServiceAccount `train-writer` may `get` and `update` that ConfigMap and nothing else.
- **Bootstrap refusal.** Without the framework file at the upstream head, without the trust list in
  the TSPA, or when `reconcile.sh verify` finds the list does not follow the file, the writer exits 2
  before writing anything; the pod is never ready, so `helm install --wait` fails.
- **Credentials.** OpenBao's Kubernetes auth role `train-writer` (an administrator adds it:
  `scripts/train-writer/openbao`), logged in with a projected token of audience `openbao`
  (10 minutes); the receipt App's key and the TSPA client are read from OpenBao on every pass and held
  in memory only. The chart creates no Secret.
- **Network (D8).** No ingress. Egress to the TSPA, the token endpoint and OpenBao by namespace and pod
  labels (a `NetworkPolicy`), and, in a `CiliumNetworkPolicy`, DNS through Cilium's DNS proxy, the
  Kubernetes API (entity `kube-apiserver`) and GitHub's `api.github.com`, `github.com` and
  `codeload.github.com` by name on 443. Nothing else: a cluster without Cilium cannot install it.
  Under a mesh, the writer reaches OpenBao through the umbrella's allow-matrix row
  `train-writer-to-openbao` (`deployment/helm/ztd/values.yaml`; a NetworkPolicy pair and the
  `zone-policy` rule admitting `<trust domain>/ns/ztd-train-writer/sa/train-writer` on port 8200).

**The namespace (prerequisites).** The writer runs in its own namespace, `ztd-train-writer`, not in
`ztd-train`, which stays unmeshed (the TSPA, Keycloak, the zone manager). Before the install, the
zone file must:

1. declare `ztd-train-writer` under `planes.extra` as a management-plane namespace with the mesh
   (`{name: ztd-train-writer, plane: management}`, `mesh` left at its default `true`), so the umbrella
   creates it with the plane label, the injection label, the default deny and the baseline lanes
   (the sidecar's to istiod among them);
2. set `trainWriter.namespace: ztd-train-writer`, so the umbrella renders the lane
   `train-writer-to-openbao` and `zone-policy` its allow rule; a zone without it renders neither;
3. have the OpenBao role bound to that namespace (`scripts/train-writer/openbao/role.sh`, default
   `WRITER_NAMESPACE=ztd-train-writer`).

The chart then gives the pod the SPIRE identity label (`spiffe.io/spire-managed-identity: "true"`), so
the zone's registration gives its injected sidecar the SPIFFE ID above, and sets no injection or
capture annotation, which `zone-policy` (`proxy-takes-spire-socket`) refuses in a plane namespace.
Its own policy opens the egress from `ztd-train-writer` to the TSPA and Keycloak in `ztd-train`
(`networkPolicy.tspa`, `networkPolicy.keycloak`, namespace `ztd-train` by default), to OpenBao, to
DNS, to the Kubernetes API and to GitHub. The image must pass the zone's admission (signed, by
digest) like any other.

| Value | Meaning |
|---|---|
| `framework` | the framework; its file is `deployment/train/trust-lists/<framework>.json` upstream |
| `upstream.repo`, `upstream.branch` | owner/name and branch whose commits are applied (default `main`) |
| `mirrorRepo` | owner/name of the submission repository the receipts are posted to |
| `githubApi` | default `https://api.github.com` |
| `tspa.url`, `tspa.tokenUrl` | the TSPA up to its context path; the token endpoint of the realm it trusts |
| `openbao.address`, `openbao.role` | OpenBao's address; the role (default `train-writer`) |
| `pollSeconds` | seconds between passes (default 60) |
| `resign.enabled`, `resign.afterSeconds` | re-sign the list once its VC is older than this (default off, 518400 s); see below |
| `image.repository`, `image.digest` | the writer's image, by digest |
| `networkPolicy.{tspa,keycloak,openbao}` | namespace, pod labels and port of each in-cluster destination; the TSPA's and Keycloak's pod labels are required (an empty selector, every pod of `ztd-train`, is refused) |
| `networkPolicy.kubeApi.ports` | the Kubernetes API server's ports the writer may reach (default 443 and 6443) |
| `networkPolicy.dns` | the cluster DNS's namespace and pod labels |
| `githubHosts` | the GitHub names the writer may reach |

**Re-signing (D4).** With `resign.enabled` the writer re-publishes the list when its VC is older
than `resign.afterSeconds`, adding a placeholder entry and removing it (the TSPA signs only on a
publication and has no call that re-publishes a list as it is), and passes only when every entry
reads back as before and the VC's `expirationDate` moved later; an empty list included. It replaces
the weekly `tspa-republish` CronJob, by a migration that never runs both: suspend the CronJob, wait
for its Jobs, `helm upgrade --set resign.enabled=true`, see one `resigned` event in the writer's
log, then uninstall the old release. Rollback: `resign.enabled=false` first, then resume the
CronJob. The old chart's `tspaUrl` includes `/tspa/v1`; this chart's `tspa.url` does not.

`ci/values.yaml` carries documentation names and a placeholder digest for rendering only.

`scripts/train-writer/chart_test.sh` installs it on kind with Cilium, our patched TSPA and OpenBao in
dev mode with the administrator procedure applied, the image built and installed by digest, reading
an upstream branch on the real GitHub anonymously: the install refused without the file, without the
list and on drift; then installed, bootstrapped and ready; one replica, `Recreate`; the account's
permissions; each allowed destination reached and other names, another port of an allowed pod and a
pod of another namespace refused; no ingress.
