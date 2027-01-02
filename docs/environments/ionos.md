# IONOS Cloud — CI/CD and visualization

The third cluster. It is meant to run the delivery machinery and the visualization surface, and
holds no demonstration workload: nothing that participates in a zone-to-zone call runs here, so a
failure in the pipeline cannot be mistaken for a failure in the demonstrator. The TRAIN DNS zone
manager's chart (`deployment/helm/train-zone-manager`) is not installed here: the TRAIN DNS runs on
zone B.

!!! note "Status"
    The cluster was provided on 23 September 2026. Of what this guide installs, ORCE, the BDD pool
    and the service mesh are there today; stages 1 to 5 below describe the first two and were
    checked against the cluster, except where a stage says otherwise. The service mesh (stage 7) was
    installed and proven on 15 November 2026. The runner, registry access and visualization stages
    are planned and marked so. ORCE runs from its chart since 3 December 2026, deployed by the
    pipeline from each release (stage 3 and [Deploying from the pipeline](#deploying-from-the-pipeline)),
    with an Ingress of its own. The cluster also serves a
    Keycloak and the demonstrator UI on two public hosts that this guide does not install
    ([TLS 1.3 on the public ingress](#tls-13-on-the-public-ingress)).

## Before you start

You need:

- a kubeconfig for the IONOS cluster with rights to create namespaces, cluster roles and bindings
  (kept outside the repository, never committed);
- Docker with `linux/amd64` support, Helm v4.3.0 and kubectl;
- OpenSSL 3 or later, for the IF-01 feed's CA check (macOS's `/usr/bin/openssl` is LibreSSL, which
  has no `-ext`), and, only to renew that CA, `cmctl` (cert-manager's CLI; `kubectl cert-manager` is
  the same command);
- Node.js 22 and `npm ci` in this repository, for the acceptance run;
- this repository checked out.

```bash
export KUBECONFIG=/path/to/ionos-admin.kubeconfig
kubectl version -o json | jq -r '.serverVersion.gitVersion'
```

**Verify:** the server reports v1.29 or later (v1.35.6 at the time of writing).

## 1. The cluster as provided

IONOS Managed Kubernetes, one node pool. The provider installs and operates the CNI (Calico), the
IONOS CSI driver with its storage classes, CoreDNS and its own policy validator; none of them is
replaced.

```bash
kubectl get nodes -o wide
kubectl -n kube-system get daemonset calico-node csi-ionoscloud
kubectl get storageclass
```

**Verify:** every node is `Ready`, and both daemonsets report as many ready pods as desired.

The common baseline ([Environments](index.md)) names Cilium with `cni.exclusive=false`, for the
service mesh of the participant zones
([ADR-0009](../adr/0009-service-mesh-mode-istio-sidecar-with-cilium.md)). This cluster keeps its
provider CNI, and its mesh is Istio in **ambient mode on Calico, without SPIRE**
([ADR-0018](../adr/0018-service-mesh-on-the-demonstrator-cluster.md), stage 7). This cluster runs
no SPIRE: upstream ambient mode does not support it, and the cluster hosts tooling, not
demonstration workloads. ZT-24, SRS § 5.1.2 and ZT-60 are declared not met here; what is met on
which cluster is stated in [the mesh and SPIRE on each
cluster](../specifications.md#the-mesh-and-spire-on-each-cluster).

## 2. The ORCE image

ORCE runs the first-party image built from `deployment/docker/orce` (see
[Packaging](../packaging.md)): upstream ORCE with Helm and kubectl pinned, the lifecycle Builder
Node and flow, credentials from the environment, JSON logging, non-root. It is `linux/amd64` only.
The pipeline builds and scans it on every pull request; to build it by hand:

```bash
docker build --platform linux/amd64 -f deployment/docker/orce/Dockerfile -t "$REGISTRY/facis-ztd-orce:$(git rev-parse --short HEAD)" .
docker push "$REGISTRY/facis-ztd-orce:$(git rev-parse --short HEAD)"
```

**Verify:** the push prints the image digest. Everything below references the image by that
digest (`IMAGE=<registry>/facis-ztd-orce@sha256:…`), never by tag.

## 3. ORCE

The namespace and identities come from `deployment/orce-minimal/base.yaml`, ORCE itself from the
chart [deployment/helm/orce](../../deployment/helm/orce/README.md). After the first install,
[the pipeline](#deploying-from-the-pipeline) deploys every release.

```bash
kubectl apply -f deployment/orce-minimal/base.yaml

# Credentials: generate them, store only bcrypt hashes (and the read token) in the cluster, and
# keep the plaintext in the team's password manager (see below).
hash() { docker run --rm --platform linux/amd64 --entrypoint node "$IMAGE" \
  -e "console.log(require('/opt/maestro/MBE/node_modules/bcryptjs').hashSync(process.argv[1], 10))" "$1"; }
admin_pass=$(openssl rand -hex 16); http_pass=$(openssl rand -hex 16); read_token=$(openssl rand -hex 32)
kubectl -n ztd-orce create secret generic orce-credentials \
  --from-literal=ORCE_ADMIN_USER=admin --from-literal=ORCE_ADMIN_PASSWORD_HASH="$(hash "$admin_pass")" \
  --from-literal=ORCE_HTTP_USER=bdd --from-literal=ORCE_HTTP_PASSWORD_HASH="$(hash "$http_pass")" \
  --from-literal=ORCE_READ_TOKEN="$read_token"

HELM_DRIVER=configmap helm upgrade --install orce deployment/helm/orce --namespace ztd-orce \
  --rollback-on-failure --wait --set-string image.repository="${IMAGE%@*}" --set-string image.digest="${IMAGE#*@}"
```

`HELM_DRIVER=configmap` keeps the release where the pipeline's deployer, which may not read
Secrets, finds it. A private registry needs a docker-registry Secret in `ztd-orce`, named in
`--set imagePullSecrets={<name>}`.

Before closing the shell, copy `$admin_pass`, `$http_pass` and `$read_token` into the password
manager one at a time through the clipboard (for example `printf %s "$admin_pass" | pbcopy` on
macOS), rather than echoing them to the terminal; they exist nowhere else.

**Verify:**

```bash
kubectl -n ztd-orce rollout status deployment/orce --timeout=5m
kubectl -n ztd-orce get deployment orce -o jsonpath='{.spec.template.spec.containers[0].image}'   # the digest
kubectl -n ztd-orce logs deployment/orce --tail=5          # one JSON object per line
kubectl -n ztd-orce get networkpolicy orce-ingress
kubectl -n ztd-orce get certificate orce-public-tls                   # READY True
curl -sS -o /dev/null -w '%{http_code}\n' https://orce.85-215-131-155.sslip.io/   # 200
```

The rollout completes, the image is the digest you pushed, and the log lines are JSON objects with
`time`, `level`, `type`, `name`, `id` and `msg` ([ORCE logging](../flows.md#orce-logging)); an
image built before JSON logging was added prints prefixed lines instead, and must be replaced. The
host answers over HTTPS with a Let's Encrypt certificate from the ClusterIssuer `ztd-public-acme`; its
TLS 1.3 minimum is the controller's default TLSOption
(`deployment/ingress/traefik-tls-options.yaml`), not the chart's.

The host `orce.85-215-131-155.sslip.io` is **interim**: the sslip.io name of the load balancer, until
the client's DNS name for the demonstrator exists. Then an A record for that name points at the
load balancer (`kubectl -n ztd-edge get service ztd-edge-traefik -o jsonpath='{.status.loadBalancer.ingress[0].ip}'`)
and the release sets `ingress.host` to it. The interim host also routes `/dev` and `/dev/fscloud` to
another ORCE in `xfsc-orce-dev`; those paths stay there.

**Adopting the hand-installed ORCE.** A cluster installed before the chart runs ORCE from the
former `orce.yaml` manifest, and a `NetworkPolicy/orce-allow-edge` applied by hand. The chart keeps
the names and the selector; the first install adopts them with `--take-ownership --force-conflicts` (or the
`take_ownership` input of the deploy workflow, which passes both: the hand-applied fields belong to
`kubectl`, and server-side apply refuses to move them to Helm without force), after which
`kubectl -n ztd-orce delete networkpolicy orce-allow-edge` removes the opening the chart's
`orce-ingress` now carries.

## 4. The BDD pool

The namespaces and least-privilege identities of the cluster acceptance scenarios, bound to ORCE's
ServiceAccount as deployer (the chart's README, `deployment/helm/bdd-pool/README.md`, lists what it
installs). First the namespace where the lifecycle step marks the TRAIN publications a deployment has used, made once and
owned by no release, so that no uninstall forgets them
([one publication, one deployment](../train-publish.md#one-publication-one-deployment)); the chart puts ORCE's role on it
there, and does not install without it:

```bash
kubectl create namespace ztd-publications
helm upgrade --install bdd-pool deployment/helm/bdd-pool --namespace ztd-orce \
  --set deployer.serviceAccount.create=false --set deployer.serviceAccount.name=orce \
  --set observer.serviceAccount.create=false --wait
```

**Verify:**

```bash
kubectl get namespaces -l app.kubernetes.io/name=bdd-pool
kubectl auth can-i create namespaces --as=system:serviceaccount:ztd-orce:orce                          # no
kubectl auth can-i create deployments -n ztd-bdd-tdr-001 --as=system:serviceaccount:ztd-orce:orce      # yes
kubectl auth can-i create deployments -n default --as=system:serviceaccount:ztd-orce:orce              # no
kubectl auth can-i create configmaps -n ztd-publications --as=system:serviceaccount:ztd-orce:orce      # yes
kubectl auth can-i delete configmaps -n ztd-publications --as=system:serviceaccount:ztd-orce:orce      # no
kubectl auth can-i get secrets -n ztd-orce --as=system:serviceaccount:ztd-orce:ztd-bdd-observer        # no
kubectl auth can-i delete pods -n ztd-bdd-tdr-001 --as=system:serviceaccount:ztd-orce:ztd-bdd-observer # no
```

The pool namespaces are listed: `ztd-bdd-tdr-001` … `004`, and `006` for TDR-BDD-06 once the
pool runs this chart version. Each answer is the one in the comment: ORCE deploys only inside the pool, and the observer can neither read ORCE's credentials
nor change anything.

## 5. The acceptance run

The cluster rows (TDR-BDD-01..04 and TDR-BDD-06) run against this cluster with the read-only
observer identity; ORCE does the deploying. In CI this is the `bdd-cluster` job, once
`BDD_CLUSTER_ENABLED` is set and ORCE is reachable from the pipeline ([CI/CD](../ci-cd.md)). By
hand, from an administrator's machine, with the credentials from stage 3:

```bash
# A short-lived observer kubeconfig.
umask 077
kubectl config view --minify --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > ca.crt
kubectl config set-cluster ionos --server="$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')" \
  --certificate-authority=ca.crt --embed-certs --kubeconfig=observer.kubeconfig
kubectl config set-credentials observer --kubeconfig=observer.kubeconfig \
  --token="$(kubectl -n ztd-orce create token ztd-bdd-observer --duration=12h)"
kubectl config set-context observer --cluster=ionos --user=observer --kubeconfig=observer.kubeconfig
kubectl config use-context observer --kubeconfig=observer.kubeconfig

kubectl -n ztd-orce port-forward service/orce 18801:1880 &

KUBECONFIG=$PWD/observer.kubeconfig BDD_ORCE_URL=http://127.0.0.1:18801 BDD_TARGET=ionos \
BDD_ORCE_ADMIN_TOKEN="$read_token" BDD_ORCE_HTTP_USER=bdd BDD_ORCE_HTTP_PASS="$http_pass" \
BDD_ORCE_LOGS_CMD="kubectl --kubeconfig=$PWD/observer.kubeconfig -n ztd-orce logs deployment/orce --tail=-1" \
npm run bdd:cluster
```

**Verify:** the run reports every scenario passed; every `scenario.json` under
`bundles/bdd/evidence/` carries the cluster's `kube-system` UID
(`kubectl get namespace kube-system -o jsonpath='{.metadata.uid}'`); and every pool namespace is
back to its baseline (`kubectl -n ztd-bdd-tdr-001 get all` shows nothing). Stop the port-forward and
delete `observer.kubeconfig` and `ca.crt` afterwards; the token expires on its own.

## 6. Admission proof (interim key)

An early admission proof on this cluster: Gatekeeper and the image-verification provider, with the
constraints in `deployment/admission/`, enforcing only in the namespaces
labelled `facis.ztd/admission-proof=true` (`ztd-adm-001`, `ztd-adm-002`; a zone's data-plane
namespace only when its umbrella sets `admission.enforceDataPlane`,
[Umbrella chart](../umbrella-chart.md#admission-in-the-data-plane-is-an-opt-in-label)). The images it verifies are
signed with the **interim key** ([docs/contracts/keys/interim-cosign.pub](../contracts/keys/interim-cosign.pub)),
not the client trust chain, so it is not acceptance evidence for the admission requirements.
The fault-injection run marks its evidence that way, in its own words: "interim signing key; not
the client trust chain".

```bash
# Gatekeeper, the provider (by digest, from the release candidate job), the policy and the pool.
BIN=<dir with the pinned Gatekeeper chart, scripts/tools/install.sh gatekeeper-chart> \
PROVIDER_IMAGE=ghcr.io/<owner>/facis-zero-trust-demonstrator/admission-provider@sha256:<digest> \
TRUST_REPOSITORY=ghcr.io/<owner>/facis-zero-trust-demonstrator \
TRUST_KEY=docs/contracts/keys/interim-cosign.pub \
scripts/admission/install.sh
```

**Verify:** the script ends with the two admission namespaces; it has already checked that both
webhooks select only the admission label, that Gatekeeper's response cache is off, and that every
constraint is enforced by every webhook replica.

The acceptance run uses the namespaced tester identity (a kubeconfig built as in stage 5, with
`kubectl -n ztd-adm-001 create token ztd-adm-tester`) and the fixture list the `admission-fixtures`
workflow publishes:

```bash
KUBECONFIG=$PWD/tester.kubeconfig BDD_ADM_FIXTURES=fixtures.txt BDD_TARGET=ionos \
BDD_MODE=cluster GODOG_CUCUMBER_OUT=bundles/bdd/go-cluster-report-ionos.json go test ./internal/bdd
```

**Verify:** ZT-72 passes: the signed pod runs, and the unsigned, untrusted-key, mutable-tag,
missing-SBOM and missing-mock-attestation pods are refused with their reason codes before any pod
exists; `bundles/bdd/evidence/bdd-zt-072/` holds the record.

The fault cases are run by the administrator, with the tester for every admission attempt:

```bash
ADMIN_KUBECONFIG=<administrator> TESTER_KUBECONFIG=$PWD/tester.kubeconfig FIXTURES=fixtures.txt \
EVIDENCE=<dir> BIN=... PROVIDER_IMAGE=... TRUST_REPOSITORY=... TRUST_KEY=... \
scripts/admission/fault-injection.sh
```

It proves, and restores after each step: a non-Linux and an image-index fixture refused (ZT-13
mechanism only; that row stays pending); the provider down and Gatekeeper down each deny in the
admission namespaces while `ztd-orce`, `kube-system` and the lifecycle pool admit; a trusted key
removed while the provider cache is warm denies the next admission once every replica has loaded
the change; break-glass (the webhook removed, then restored by `install.sh`); and the admission
latency from Gatekeeper's own request histogram (p99 below 1.5 s).

**Break-glass:** `kubectl delete validatingwebhookconfiguration gatekeeper-validating-webhook-configuration`,
then `helm uninstall gatekeeper -n gatekeeper-system`. **Teardown:** `kubectl delete -k
deployment/admission/constraints`, then `kubectl delete -f deployment/admission/templates/`, then `helm uninstall
admission-pool admission gatekeeper -n gatekeeper-system`.

## 7. The service mesh (ambient, no SPIRE)

Istio in ambient mode, installed by `scripts/install-zone/install.sh` on its ambient path from the
zone file `deployment/helm/ztd/zones/ionos.yaml`
([ADR-0018](../adr/0018-service-mesh-on-the-demonstrator-cluster.md)): the umbrella, `istio-base`,
`istiod` (ambient profile, istiod's own CA, trust domain `ionos.trust.invalid`, interim), `istio-cni`
(ambient on, chained behind Calico), `ztunnel`, and `zone-policy` (the mesh-wide STRICT
`PeerAuthentication`, the lane-port policies and the no-sidecar admission policy). Istio comes from
its own pin, 1.31.4. Installed on 2026-11-15 and proven the same day; the proof ran again on 2026-11-23 and every check
passed ([evidence](../evidences/ambient-mesh-demonstrator/2026-11-23.md)). The record names the
commit it ran on, which a later rebase left off this history; a note in the record names the same
change here, and the record has not been rerun since.

Since the observability backends joined this cluster's zone file (`zone.role: demonstrator`, below),
one installer run installs both: the six releases above, the umbrella still named `ztd` (the release
the cluster holds, so the next install upgrades it in place) and now also holding the backends'
namespace, then the backends' releases. `zone-policy` also renders the zones' mesh authorization
there: the mesh default deny, enforced by ztunnel, one allow rule per allow-matrix row (L7 owner
`none`: no sidecar, no waypoint) and the denial-log `Telemetry`, whose provider
`deployment/helm/values/istiod-ambient.yaml` defines. The install and the proof above predate that;
they are rerun with it.

The cluster facts that shaped it (read-only, 2026-11-14):

- One node, Kubernetes v1.35.6. Calico v3.30.7 managed by IONOS (iptables dataplane on the nft
  backend, IPIP, WireGuard, MTU 1440), its CNI in `/opt/cni/bin` and `/etc/cni/net.d`;
  kube-proxy in iptables mode.
- The provider's admission accepts the Istio CNI agent's and ztunnel's DaemonSets (host
  paths, `NET_ADMIN`, `SYS_ADMIN`, `NET_RAW`, root) at `system-node-critical` (server-side dry runs).
  Gatekeeper enforces only in namespaces labelled `facis.ztd/admission-proof=true`; `istio-system`
  never carries that label.
- The managed API server listens on 15700 behind the `kubernetes` Service (443) and reaches the pods
  through the `konnectivity-agent` pods in `kube-system`. The webhook calls to istiod are therefore
  expected from those pods: inferred from that layout. The proof's webhook check passed on
  2026-11-15 with that opening in place (the only one onto istiod's 15017 from outside
  `istio-system`).

The umbrella renders this zone only under its declared CNI derogation, `cni.derogation:
calico-ambient`: the openings are Kubernetes NetworkPolicies (the webhook source pods to istiod 15017,
ztunnel to istiod 15012, the node's network namespace (SNAT-ed by Istio to 169.254.7.127: the
kubelet's probes, and any host-network pod) on every port into every meshed plane
namespace, the API lane by address on 15700), and the allow-matrix lanes that name ports also name
the HBONE port 15008 ([Umbrella chart](../umbrella-chart.md)). Through 15008 ztunnel would deliver a
connection to any port of the destination pod, so `zone-policy` holds those lanes to their ports at
the mesh layer: one DENY `AuthorizationPolicy` per destination, enforced by ztunnel, refuses every
other port from the lane's source namespace. It also refuses, in the plane namespaces, a pod that
chooses its injection templates, asks for an injected proxy, or carries one, whatever asked for it (a
pod or namespace label among them; `no-sidecar-in-planes`), and, in `ztd-mgmt` and `ztd-data`
(enrolled in the mesh), a pod that opts out of the mesh (`istio.io/dataplane-mode` other than
`ambient`), bypasses ztunnel's inbound capture (`ambient.istio.io/bypass-inbound-capture`), uses
the host network (`hostNetwork`, `hostPort`), or could reach the node's network or its own capture
rules another way, which are the other controls of the Pod Security Standards `baseline` profile:
a privileged container, `hostPID`, `hostIPC`, a `hostPath` volume, an added capability outside
`baseline`'s list (`AUDIT_WRITE`, `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `FSETID`, `KILL`, `MKNOD`,
`NET_BIND_SERVICE`, `SETFCAP`, `SETGID`, `SETPCAP`, `SETUID`, `SYS_CHROOT`, in any case, with or
without `CAP_`), seccomp or AppArmor `Unconfined`, a `procMount` other than `Default`, a Windows
`hostProcess`, an SELinux type outside `baseline`'s or an SELinux user or role, a sysctl outside
`baseline`'s safe set, or a host in a probe or a lifecycle hook, in any container, init container or
ephemeral container (and at pod level where the field exists there), whether written at creation,
in an update, through `pods/status` or by `kubectl debug` (so `kubectl debug --profile=general`,
which adds `SYS_PTRACE`, is refused there). A host-network pod, or a privileged `hostPID` pod
through `nsenter`, would reach every ambient pod in plaintext through the 169.254.7.127 opening, a
pod with `NET_ADMIN` could delete its own capture rules, and `SYS_ADMIN`, `SYS_MODULE`,
`DAC_READ_SEARCH` or `SYS_RAWIO` reach the node. These refusals hold while the namespace carries
`istio.io/dataplane-mode=ambient` (the proof checks it). What they leave open, held only by the
cluster's access control, is listed in ADR-0018 (Consequences): what `baseline` admits and only
`restricted` would refuse (root containers, privilege escalation, `baseline`'s own capabilities,
volume types other than `hostPath`), a `hostPath`-backed PersistentVolume and a kernel or runtime
escape in those namespaces, and host-network or privileged pods in any other namespace, changes to
`istio-system` (where istio-cni and ztunnel add `NET_ADMIN` and `SYS_ADMIN` and mount `hostPath`
volumes) and access to the node.

**The local zone copy.** The API endpoint addresses are kept out of the repository; the committed
zone file has `networkPolicy.kubeApi.cidrs: []` and the umbrella refuses it as it stands. Copy it
to `.dev/` (git-ignored, so it is never committed) and add the two addresses as `/32` entries, read
from the cluster, and the zones' egress addresses as `observabilityBackends.entry.sourceRanges`, of
prefix `/16` to `/32` (the schema refuses a wider range; the installer refuses the file while they are empty; see the observability backends below). In the commands below `<ionos-context>` is the kubectl context of the IONOS kubeconfig:

```bash
mkdir -p .dev && cp deployment/helm/ztd/zones/ionos.yaml .dev/ionos.local.yaml
# put each address into networkPolicy.kubeApi.cidrs as <address>/32
kubectl --context <ionos-context> get endpointslices -n default \
  -l kubernetes.io/service-name=kubernetes \
  -o jsonpath='{.items[*].endpoints[*].addresses[*]}'
```

**Install** (idempotent). The umbrella renders only with its dependencies built, the admission charts
included, which are off here until the admission stack moves into the umbrella (stage 6):

```bash
helm repo add gatekeeper https://open-policy-agent.github.io/gatekeeper/charts
helm dependency build deployment/helm/ztd
# the six releases of the ambient path, then the four backends' releases
ZONE_VALUES=.dev/ionos.local.yaml KUBE_CONTEXT=<ionos-context> \
  scripts/install-zone/install.sh plan
ZONE_VALUES=.dev/ionos.local.yaml KUBE_CONTEXT=<ionos-context> \
  scripts/install-zone/install.sh install
```

**Verify** with the proof, which places stand-ins in `ztd-mgmt`, `ztd-data` and a throwaway
namespace and removes them on exit (`scripts/verify-ambient-mesh/README.md`):

```bash
ZONE_VALUES=.dev/ionos.local.yaml KUBE_CONTEXT=<ionos-context> ZTD_CONFIRM_CLUSTER=<ionos-context> \
  scripts/verify-ambient-mesh/verify.sh
```

It checks the control plane on every node, the stand-ins' probes under the default deny, their
enrolment by ztunnel, an allowed call between istiod-issued identities in `ionos.trust.invalid` (the
client stand-in under the ServiceAccount `ztd-policy-evaluator` that the mesh rule of the lane names), a
plaintext call to that lane's destination refused by the mesh while the allowed call succeeds, lanes
outside the allow matrix refused, the mesh's default-deny refusal among them with its line in
ztunnel's log (where the ambient path's denials are read), a port outside a lane that names ports
refused, a webhook call that reaches istiod, a plane pod that would carry an
injected proxy refused, and a plane pod that would leave the mesh, use the host network or reach the
node's network another way refused, also through `pods/status` and ephemeral containers, while the
mesh's own pods in `istio-system` are admitted. A passing run writes its dated record under
`docs/evidences/ambient-mesh-demonstrator/`, which is committed; then the ZT-23 row of this cluster in
[Specification changes](../specifications.md#the-mesh-and-spire-on-each-cluster) changes with it.
If the webhook check fails, the webhook source (`controlPlaneWebhooks.fromPods`) is corrected in the
zone file; if the probe check fails, the probe lane is; then install and run the proof again.

**Maintenance outage.** The cluster has one node. When the provider's maintenance replaces it, the
mesh is down until istio-cni and ztunnel start on the new node; the DaemonSets bring them back
without intervention. This is accepted for a tooling cluster.

**Teardown** with the same zone copy: `scripts/install-zone/install.sh uninstall` removes the
releases in reverse order (the backends' releases, then the six of the mesh). To return to the earlier state, the zone file then sets `mesh.mode: none`
and drops the derogation.

## Deploying from the pipeline

`.github/workflows/deploy-ionos.yml` deploys ORCE after every successful release of a tag `v*`, or by
hand for a given release tag. It verifies the release manifest's signature with the key the manifest
names - accepted only from the allow-list of keys committed in `docs/contracts/keys/` (interim,
client, OpenBao transit; a manifest without `publicKey` predates it and is verified with the interim
key) - and the ORCE image's signature with the same key (`scripts/supplychain/verify-image.sh`, whose
refusals CI proves, see [Pipeline gates](../ci-cd.md#pipeline-gates)), takes the chart
package and the image digest from the manifest, runs `helm upgrade --install --rollback-on-failure`
with a deployer identity that holds rights in `ztd-orce` only, one run at a time, and then checks the
rollout, the running digest and HTTPS on the host. Until it is switched on, a run deploys nothing and
says so in a notice.

To switch it on:

1. Stage 3 is done once by hand, so the namespace, ORCE's ServiceAccount and `orce-credentials`
   exist.
2. A cluster administrator applies the deployer identity and checks it:

    ```bash
    kubectl apply -f deployment/ci/ionos-deployer.yaml
    D=system:serviceaccount:ztd-orce:ztd-ionos-deployer
    kubectl auth can-i patch deployments -n ztd-orce --as=$D   # yes
    kubectl auth can-i get secrets -n ztd-orce --as=$D         # no
    kubectl auth can-i create deployments -n default --as=$D   # no
    ```

3. The administrator builds a kubeconfig from the token in `ztd-orce/ztd-ionos-deployer-token` (as
   in stage 5, with that token instead of a short-lived one) and hands it to a maintainer.
4. A maintainer creates the GitHub environment `ionos` (the deployment branch `main`, since
   `workflow_run` runs on the default branch, and no required reviewers), stores the kubeconfig as its
   secret `IONOS_DEPLOY_KUBECONFIG`, and sets the repository variable `IONOS_DEPLOY_ENABLED` to `true`.
5. If the release's GHCR package is private, a docker-registry Secret in `ztd-orce` and
   `imagePullSecrets` in the chart's values, or the package made public.
6. With Harbor selected (`HARBOR_HOST` and `HARBOR_PROJECT` in the environment `release`, not on the
   repository), the environment `ionos` also holds its own variable `HARBOR_HOST` and the Harbor read
   robot account as the secrets `HARBOR_READ_USER` and
   `HARBOR_READ_PASSWORD`: the workflow logs in to the registry the release's image is on, with that
   registry's read credentials only (the job token for GHCR), so an image in a private Harbor project
   can be verified; the cluster pulls it with an `imagePullSecrets` Secret as in step 5.

The first run on a cluster that still holds the hand-installed ORCE is started by hand with
`take_ownership` set (see stage 3). The token does not expire; deleting the Secret
`ztd-orce/ztd-ionos-deployer-token` revokes it.

The first deploy that followed a release without a dispatch (`v0.1.0-rc.2`, 4 Dec 2026) is recorded,
with the release's manifest and the ORCE image verified again and the cluster read back; the record
also gives the deciding log lines of the adoption (`v0.1.0-rc.1`, 3 Dec 2026):
[evidence](../evidences/rc2-ionos-deploy-2026-12-04/README.md). A release run that fails and is
started again deploys when the new attempt succeeds, as that one did. The environment `ionos` holds
the deployment branch policy only, by decision: no reviewers are required on it, so a release tag
deploys without a person approving the run.

## Planned: runner, registry access and visualization

Not installed on this cluster yet. Each gets its stage and its check when it is.

- **Build and signing runner.** The AMD64 Linux runner that builds and signs project images by
  digest, with the key restricted to protected workflows.
- **Registry access.** Pushing images and signatures to the client's registry, and pulling from it
  on the OSC clusters, with a robot account rather than a personal one.
- **Visualization.** The demonstrator UI. The observability interfaces are a stage of their own,
  below. There is no Grafana; the reason is recorded in
  [specification changes](../specifications.md#readings-and-additions).

## The observability backends

The cluster is the demonstrator cluster of the observability stack
([ADR-0017](../adr/0017-central-observability-backends.md)): its zone file sets `zone.role:
demonstrator`, and `scripts/install-zone/install.sh` installs, into `ztd-observability`, the
receiving collector (the entry), Prometheus with the alert rules, and Jaeger, with the telemetry CA as
cert-manager resources (cert-manager runs here already, v1.21.2). The backends' namespace takes no
plane and no mesh label: it sits outside the mesh and outside both participant trust domains, beside
the plane namespaces of the ambient mesh (section 7), which the same umbrella release `ztd` renders.
The installer installs the mesh's releases first, then the backends'. The Prometheus and Jaeger interfaces are
ClusterIP Services, reached with cluster access only (`kubectl port-forward`), until the demonstrator
UI defines its own access; they are the visualization of the observability data on IONOS (ZT-15).

The entry is the cluster's first `LoadBalancer`: per-zone mutual-TLS listeners only (zone A 4317,
zone B 4417), with the zones' egress addresses as source ranges. The installer refuses the zone file
while those addresses are empty, so they are recorded first, then the entry's public address goes
into both zone files (`telemetryExport.entry.address`). Not installed yet: the install and the zone
evidence wait for the go-ahead on the shared clusters.

```bash
ZONE_VALUES=deployment/helm/ztd/zones/ionos.yaml KUBE_CONTEXT=cluster-admin@ZeroTrustDemonstrator \
  scripts/install-zone/install.sh plan
```

## The IF-01 feed

The ORCE reads the IF-01 v2 security feed (`/v2/snapshot`, `/v2/events`) over HTTPS: it verifies the
server certificate and sends no client credential. The backends' namespace `ztd-observability` is
outside the cluster's ambient mesh (section 7 enrols only the plane namespaces), so the feed bridge
runs in the `tls-proxy` exposure of its chart (`deployment/helm/feed-bridge`, README), in
`ztd-observability`, beside the entry. The route of an event:

1. A producer in a zone writes its IF-01 line to stdout; the zone's node collector reads it from the
   pod's log file, keeps the line verbatim as the record's body, takes the namespace, pod and
   container from the file's path and stamps the record `ztd.source=collector`.
2. The collector exports it over mutual TLS to the entry's listener of its zone (zone A 4317, zone B
   4417). The entry sets the record's `zone` from the listener and writes it to
   `/var/lib/ztd-logs/<zone>.jsonl` on the volume `otel-entry-logs`.
3. The forwarder, a container of the bridge's pod, reads those files (backups oldest first, then the
   current file), keeps each event of a stamped record whose `source` is approved for the zone of its
   file and, where the approval names one, for the record's namespace (`forwarder.zones`,
   `source@namespace`), and posts it to the bridge's `/ingest` on the pod's loopback. An event from an
   unstamped record, claiming another zone's producer, from another namespace, or from a source
   approved nowhere, is refused and counted, and so is one longer than the 64 KiB line the bridge
   reads or written over several lines.
4. Envoy in the same pod terminates TLS 1.3 with a certificate from the chart's own cert-manager CA
   and passes only `GET` of the feed's paths to the bridge. The NetworkPolicy admits the ORCE's pods
   (`tlsProxy.readers`: namespace `ztd-orce` and the pod labels of the release `orce`,
   `app.kubernetes.io/name: orce` and `app.kubernetes.io/instance: orce`) to port 8443, and no
   egress.
5. The ORCE reads `https://ztd-feed-bridge.ztd-observability.svc:8443`, which its chart gives the
   flows as `FACIS_IF01_BASE_URL` (`feed.baseUrl`), with a copy of the CA's `ca.crt`, never its key,
   among the CAs Node.js trusts (`feed.caSecret`, mounted and named in `NODE_EXTRA_CA_CERTS`). Once,
   after the bridge is installed and a release whose ORCE chart has `feed` is deployed, with that
   release's chart (`orce-<version>.tgz`) and the pipeline's driver and flags; its later deploys keep
   the values (`--reset-then-reuse-values`):

   ```bash
   kubectl -n ztd-observability get secret ztd-feed-bridge-ca -o jsonpath='{.data.ca\.crt}' | base64 -d > feed-ca.crt
   openssl x509 -in feed-ca.crt -noout -subject -ext nameConstraints
   kubectl -n ztd-orce create secret generic if01-feed-ca --from-file=ca.crt=feed-ca.crt
   HELM_DRIVER=configmap helm upgrade orce orce-<version>.tgz -n ztd-orce \
     --reset-then-reuse-values --rollback-on-failure --wait --timeout 10m \
     --set-string feed.baseUrl=https://ztd-feed-bridge.ztd-observability.svc:8443 \
     --set-string feed.caSecret=if01-feed-ca
   ```

   The `openssl` line shows `subject=CN=ztd-feed-bridge-ca` and, under `X509v3 Name Constraints:
   critical`, `Permitted:` the two names `DNS:ztd-feed-bridge.ztd-observability.svc` and
   `DNS:ztd-feed-bridge.ztd-observability.svc.cluster.local`, and `Excluded:` `IP:0.0.0.0/0.0.0.0` and
   `IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0`. A copy without them comes from a bridge installed by a chart
   without them: cert-manager does not issue the CA certificate again when only its name constraints
   change, so an upgrade of the bridge leaves it as it was. Renew it, which keeps its key
   (`rotationPolicy: Never`), wait until the new certificate is issued (`cmctl renew` only asks for
   it), check the new copy, then replace ORCE's copy and restart ORCE:

   ```bash
   rev=$(kubectl -n ztd-observability get certificate ztd-feed-bridge-ca -o jsonpath='{.status.revision}')
   cmctl renew -n ztd-observability ztd-feed-bridge-ca
   kubectl -n ztd-observability wait certificate/ztd-feed-bridge-ca \
     --for=jsonpath='{.status.revision}'=$((rev + 1)) --timeout=2m
   kubectl -n ztd-observability get secret ztd-feed-bridge-ca -o jsonpath='{.data.ca\.crt}' | base64 -d > feed-ca.crt
   openssl x509 -in feed-ca.crt -noout -ext nameConstraints     # the constraints above, or stop here
   kubectl -n ztd-orce create secret generic if01-feed-ca --from-file=ca.crt=feed-ca.crt \
     --dry-run=client -o yaml | kubectl replace -f -
   kubectl -n ztd-orce rollout restart deploy/orce
   kubectl -n ztd-orce rollout status deploy/orce --timeout=10m
   ```

   **Verify:** ORCE's own Node.js reads the feed with nothing but what the chart gave it:

   ```bash
   kubectl -n ztd-orce exec deploy/orce -c orce -- node -e '
   const q = require("https").get(process.env.FACIS_IF01_BASE_URL + "/v2/events?run_id=verify", {timeout: 20000}, (r) => {
     const tls = r.socket.getProtocol(); let b = "";
     r.on("data", (d) => { b += d; }).on("end", () => console.log(r.statusCode, tls, b.trim()));
   });
   q.on("timeout", () => q.destroy(new Error("timeout"))).on("error", (e) => console.log(e.code || e.message));'
   ```

   `400 TLSv1.3 from_seq required` is the feed reached and trusted: only the bridge answers this
   (the request names no `from_seq`); Envoy's own answer to a path it does not route, such as one under
   a wrong path in `feed.baseUrl`, is a bare `404`. Otherwise:

   - `UNABLE_TO_VERIFY_LEAF_SIGNATURE` or another certificate error: `if01-feed-ca` does not hold the
     bridge's CA. Node.js starts without `NODE_EXTRA_CA_CERTS` when the file holds no certificate, so
     a wrong CA shows here, not as a pod that fails.
   - `ERR_TLS_CERT_ALTNAME_INVALID`: `feed.baseUrl` names the bridge by another name than the two its
     certificate carries, such as `ztd-feed-bridge.ztd-observability`; use the `.svc` name above.
   - `timeout`: the bridge's NetworkPolicy does not admit this pod (`tlsProxy.readers`).
   - a `TypeError: Invalid URL` stack trace and exit code 1: the pod has no `FACIS_IF01_BASE_URL`; the
     release was deployed without `feed`.

   The Verify starts a new Node.js process, which reads the mounted `ca.crt` as it is now. ORCE's own
   process read it when it started, and the kubelet updates the mounted file about a minute after the
   Secret changes, so after replacing `if01-feed-ca` the Verify passes before ORCE trusts the new CA:
   restart ORCE and wait for the rollout, as above, before relying on it. A new CA (the chart's lasts
   ten years; the server certificate it renews keeps the same CA) takes the Secret replaced and ORCE
   restarted. The CA's name constraints permit the bridge's two
   Service names and the names under them, and exclude every IP address. Node.js applies a trust
   anchor's name constraints (through OpenSSL), so the CA ORCE now trusts for its whole process
   vouches for no other host there.

The zone gateway's OTLP receiver is open to every data-plane workload, and its logs reach the same
file as the node collector's. So the gateway's logs pipeline removes every `ztd.source` a client
sent (a key sent twice included) and sets `workload`, and the forwarder refuses a record that does not
carry `ztd.source=collector` exactly once, or carries `zone` or `k8s.namespace.name` more than once
(`unstamped`). A workload therefore cannot push a record that claims another component's namespace
and passes; the namespace the forwarder checks is the one of the log file the node collector read.
What this does not cover: any pod of an approved namespace can write a line claiming a source
approved for that namespace (the binding is the namespace, not the pod or container), and an approval
without `@namespace` takes the source from any namespace of its zone. Whoever holds a zone's client
certificate (the node collectors and the gateway) can write stamped records to the entry; the stamp
is only as strong as that certificate and the nodes.

The bridge keeps its state in memory. A restart of the pod starts it empty, and the forwarder fills it
again from the oldest file the entry still retains. A run older than the retained files is gone, and
a run beyond the bridge's budget is answered 410.

Proved on kind (`scripts/verify-if01-central-feed/kind.sh`,
[evidence](../evidences/if01-central-feed-kind-2026-12-03/README.md); with the stamp, and the stamp
itself with the pinned collector (`stamp.sh`):
[evidence](../evidences/if01-central-feed-kind-2026-12-03-stamp/README.md); with the reader below, and
a pod carrying one of its two labels refused:
[evidence](../evidences/if01-central-feed-kind-2026-12-04/README.md); with the ORCE itself from its
chart, its Node.js reading the feed with the values of step 5, the JavaScript of step 5's Verify as written, in the chart's pod,
refused without the CA, and trusting the CA for the bridge's names only, no IP address included:
[evidence](../evidences/if01-central-feed-kind-2026-12-09/README.md)). Not installed on this cluster
yet. It waits for the entry. The reader is the ORCE this repository deploys, release `orce` in
`ztd-orce` (the pod labels are those the chart sets, read from the running pod on 4 Dec 2026); its
chart carries the feed's address and CA (step 5), and no flow of the image reads the feed yet.

## Teardown

```bash
HELM_DRIVER=configmap helm uninstall orce --namespace ztd-orce
kubectl delete -f deployment/ci/ionos-deployer.yaml --ignore-not-found
helm uninstall bdd-pool --namespace ztd-orce
kubectl delete namespace ztd-publications   # forgets which publications were used: only where nothing is installed again
kubectl delete -f deployment/orce-minimal/base.yaml --ignore-not-found
```

**Verify:** `kubectl get namespaces | grep ztd-` prints nothing, and
`kubectl get clusterrole,clusterrolebinding | grep ztd-` prints nothing.

## TLS 1.3 on the public ingress

The ORCE of stage 3 has an Ingress of its own, on the same edge. The cluster also serves two public
hosts that the stages above do not install: the Keycloak whose realm `deployment/helm/facis-ztd-keycloak` manages, and
the demonstrator UI that realm names as its origin. Both come in through the ingress class
`ztd-public`, a Traefik that this repository does not install. As its chart ships it, Traefik
accepts TLS 1.2, and on 18 Nov 2026 both hosts did. One object in the controller's namespace sets
TLS 1.3 as the minimum for every host it terminates through a router that names no TLSOption of
its own:

```bash
kubectl -n <traefik namespace> apply -f deployment/ingress/traefik-tls-options.yaml
```

There must be no other TLSOption named `default` in a namespace the controller watches, and a
router that names its own TLSOption keeps that one.

**Verify:** the public-ingress scenario against the cluster's hosts, which fails while either
accepts a version older than TLS 1.3:

```bash
BDD_MODE=cluster BDD_TLS_ENDPOINTS=<keycloak host>:443,<orce host>:443 \
  go test ./internal/bdd -count=1 -godog.tags=@tls-ingress
```

Not yet applied to this cluster.

## TLS versions of the cluster's endpoints

`scripts/verify-tls-endpoints/verify.sh` probes the endpoints that
`scripts/verify-tls-endpoints/endpoints.yaml` names for `ionos`: the API server, istiod, the admission
webhook and its provider, cert-manager's webhook, the telemetry entry's two listeners and the public
ingress's load balancer. It creates,
changes and deletes nothing, and sends no request and no credential; it takes this cluster under its
context name once that name is typed again for the run, and the zone file of the demonstrator role:

```bash
KUBE_CONTEXT=<context> ZTD_CONFIRM_CLUSTER=<context> scripts/verify-tls-endpoints/verify.sh
```

**Verify:** the run ends with `verdict: all checks passed` once every listed endpoint is installed
and accepts TLS 1.3 alone, the API server excepted under its
[declared deviation](../specifications.md#tls-1-2-endpoints); before that it fails and names the
endpoint. A LoadBalancer Service or a webhook's Service outside `kube-system` that the list does not
name fails it too. The public ingress refuses TLS 1.2 only once the TLSOption of
[TLS 1.3 on the public ingress](#tls-13-on-the-public-ingress) is applied, and cert-manager's webhook
only when that installation sets its minimum: this repository configures neither.

## Operations

- **The pipeline is the record.** Every image that reaches a cluster was built by the pipeline and
  is referenced by digest.
- **Credentials never enter the repository.** The administrator kubeconfig, the ORCE credentials
  and the observer tokens live outside it; the cluster stores only hashes and the read token.
- **Key material never leaves the runner**, is never printed into a log, and is never baked into an
  image layer.
