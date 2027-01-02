# ztd-openbao — the secret store of one zone

OpenBao (ZT-11, [ADR-0004](../../../docs/adr/0004-openbao-as-x509-key-value-store.md)) as a release
of its own: `ztd-openbao`, the eighth and last release of a zone (`scripts/install-zone/install.sh`),
installed into the management-plane namespace after `zone-policy`. Being last is the point: the
injector, the registration rule and SPIRE exist when its pods are created, so the server, the
bootstrap Job and the verification hook each start with a sidecar, a SPIRE entry and an SVID, and
the server's traffic inside the management plane is mesh mTLS. The design is in
[docs/secrets.md](../../../docs/secrets.md).

The chart wraps the upstream `openbao` chart 0.28.3 (OpenBao v2.5.4), a dependency locked in
`Chart.lock`, its archive pinned by the sha256 in `dependencies.sha256`
(`scripts/ci/verify-chart-dependencies.sh` checks it after every `helm dependency build`), and adds:

- **the bootstrap Job** `ztd-openbao-bootstrap-<hash>`, a regular Job (not a hook: a sealed server is
  not ready, and with `--wait` Helm runs post-install hooks only once every regular resource is
  ready), with its ServiceAccount, Role and RoleBinding, and under Cilium a `CiliumNetworkPolicy` to
  the `kube-apiserver` entity for its pods, on port 443 and the zone's API port
  (`cilium.kubeApi.ports`). It initialises the server once, keeps the unseal key in
  the Secret `ztd-openbao-bootstrap`, unseals, enables KV version 2 at `secret/` and transit at
  `transit/`, issues a narrow periodic verification token and revokes the root token. It first
  waits until the server pod runs the StatefulSet's update revision, read once the StatefulSet's
  controller has seen the current spec (its Role reads that one StatefulSet and that one pod), so
  on an upgrade it unseals the new pod, not the one being replaced; a sealed pod of the previous
  revision, which the StatefulSet would not replace, it unseals first. Its name
  hashes the script and the whole of the values: an upgrade that changes a value (and so may
  restart the server sealed) runs it again and unseals the server; an unchanged upgrade renders the
  same name;
- **the verification hook** `ztd-verify-openbao`, with a ServiceAccount of its own of the same name
  (no role, no API token; a hook too, weight 49, so it is created just before the Job and even an
  external-mode release holds hooks only), post-install and post-upgrade, `platform` band
  offset 10 (weight 50; `templates/_hooks.tpl` is a copy of the umbrella's helper), which fails the
  release unless the server is initialised and unsealed with both engines, and with the bundled
  server reads the fixture value (a hash, never the value) and round-trips the fixture transit key;
- **the identity label** `spiffe.io/spire-managed-identity: "true"` on the server pods
  (`openbao.server.extraLabels`) and on both jobs' pods;
- **its own pairs at the mesh layer**: the `zone-policy` release denies every mesh request by
  default, so under a mesh (`mesh.mode` not `none`) the release renders two `AuthorizationPolicy`
  resources in the management namespace, `allow-ztd-openbao-bootstrap-to-server` and
  `allow-ztd-verify-openbao-to-server`, which select the server pods (`app.kubernetes.io/name:
  openbao`, this release's instance, `component: server`) and admit
  `<trustDomain>/ns/<management namespace>/sa/ztd-openbao-bootstrap` and
  `…/sa/ztd-verify-openbao` on the API port 8200 only. This release admits no other identity to
  the server: other callers are admitted by the zone's rules (`zone-policy`, from the umbrella's
  rows `connector-to-openbao`, `token-store-to-openbao` and `train-writer-to-openbao`) or by the
  caller's own chart (the OCM wallet, `deployment/helm/ocm-wallet`: its signer, its key and
  renewal Jobs and its publisher Job). The release needs no rule written elsewhere to install under the default deny (its
  `--wait-for-jobs` waits for both jobs). Without a mesh (the chart's default `mesh.mode: none`,
  the secrets baseline on kind's own CNI) nothing is rendered: there is no `AuthorizationPolicy`
  CRD there. Nor with an external OpenBao, which is not in the zone's mesh;
- **no node placement**: no pod of the release carries a node affinity or a node selector (below).

Install it with `--wait --wait-for-jobs` into the management namespace the umbrella created. The
installer does, and fills the zone facts:

```bash
scripts/install-zone/install.sh render ztd-openbao      # with the zone file's facts, no cluster
```

By hand, as the secrets baseline does on a cluster without a mesh:

```bash
helm dependency build deployment/helm/ztd-openbao
scripts/ci/verify-chart-dependencies.sh deployment/helm/ztd-openbao
helm upgrade --install ztd-openbao deployment/helm/ztd-openbao -n ztd-mgmt \
  -f deployment/helm/ztd-openbao/ci/values.yaml --set cilium.enabled=false --wait --wait-for-jobs
```

## Values

| Value | Default | Meaning |
|---|---|---|
| `managementNamespace` | `ztd-mgmt` | The management-plane namespace (zone fact `planes.management.namespace`); the bootstrap and the hook go there |
| `cilium.enabled` | `true` | Open the bootstrap Job's API lane with a `CiliumNetworkPolicy` (zone fact `cni.cilium.enabled`); without Cilium the umbrella's `networkPolicy.kubeApi` lane must be open |
| `mesh.mode` | `none` | The zone's mesh mode (zone fact `mesh.mode`); with any mode but `none` and the bundled server the release renders the allow rules of its own pairs |
| `trustDomain` | `""` | The zone's trust domain (zone fact `zone.trustDomain`), the first segment of the principals its own pairs admit; required when `mesh.mode` is not `none` |
| `openbao.global.enabled` | `false` | Every upstream piece off unless turned on by name, so external mode renders nothing upstream |
| `openbao.global.namespace` | `ztd-mgmt` | Zone fact `planes.management.namespace`; must equal `managementNamespace`, the chart refuses to render otherwise |
| `openbao.server.enabled` | `true` | The bundled server; `false` to verify an external OpenBao. Exclusive with `external.address` |
| `openbao.server.dataStorage.storageClass` | `null` | Zone fact `zone.storageClass`; required with the bundled server |
| `openbao.server.extraLabels` | the identity label | Labels of the server pods; the identity label makes them declared workloads under `zone-policy` |
| `openbao.server.affinity` | the upstream anti-affinity | Not set by this chart: the upstream default, a pod anti-affinity between server replicas; no node affinity |
| `openbao.server.updateStrategyType` | `RollingUpdate` | Not the upstream `OnDelete`: an upgrade that changes the pod template restarts the server, and the rerun bootstrap unseals it |
| `openbao.server.authDelegator.enabled` | `false` | The server's ClusterRoleBinding to `system:auth-delegator`, for TokenReviews; must equal `kubernetesAuth.enabled` |
| `openbao.*` | see `values.yaml` | Passed to the upstream chart: standalone, file storage, one replica, image pinned by digest, no injector |
| `kubernetesAuth.enabled` | `false` | Zone fact `openbaoKubernetesAuth.enabled`, which also sets `openbao.server.authDelegator.enabled`. The bootstrap enables `auth/kubernetes/` against the in-cluster API server and writes the roles; under Cilium the server's API lane is opened ([Secrets: Kubernetes auth](../../../docs/secrets.md#kubernetes-auth)) |
| `kubernetesAuth.signingKeys` | `[]` | Zone fact `openbaoKubernetesAuth.signingKeys`. Transit signing keys the roles' policies name: the bootstrap creates each one that is missing (ECDSA P-256, not exportable) with the roles; a role signs with its key and may not create it. One that exists is kept only when the store states it as ECDSA P-256, not exportable and not imported (`imported_key` false, not absent); `ztd-fixture` is refused |
| `kubernetesAuth.roles` | `[]` | Zone fact `openbaoKubernetesAuth.roles`. Names `default`, `root`, `ztd-verify` and `ztd-svc-*` are refused, and so is a name given twice: a role's policy is written under its name. Per entry (`name`, `namespace`, `serviceAccount`, or `serviceAccounts` for a program whose pods run as more than one, `audience`, `ttl`, `policy`): a policy and a role admitting only that ServiceAccount, or those, of that namespace with a token for that audience; applied only while the bootstrap holds the root token, an upgrade that changes them on a configured store fails |
| `bootstrap.image` | `curlimages/curl` by digest | Image of the bootstrap Job and the verification hook |
| `bootstrap.serviceTokens[]` | `[]` | Zone fact `openbaoServiceTokens`: the components that sign with OpenBao transit, `name`, `transitMount`, `period` (default `768h`); the bootstrap creates `<transitMount>` and `<transitMount>-storage`, the policy `ztd-svc-<name>` and a periodic token in Secret `ztd-openbao-<name>`; bundled server only; see [Secrets, service tokens](../../../docs/secrets.md#service-tokens) |
| `external.address` | `""` | An OpenBao the zone does not own, `https://` only (the hook sends its token there); exclusive with `openbao.server.enabled` |
| `external.verifyTokenSecret` | `""` | Secret in the management namespace with its `verify-token`; required with `external.address` |

`values.schema.json` refuses unknown top-level keys and both modes at once: rendering with the
bundled server and `external.address` fails naming `openbao.server.enabled and external.address are
exclusive`.

## The two modes

- **Bundled** (the default): the upstream server, the bootstrap Job and the verification hook.
- **External**: `openbao.server.enabled: false`, `external.address` and
  `external.verifyTokenSecret` set. Nothing is installed or initialised; only the verification hook
  runs against that address (health, unseal state, the two engines).

## Placement

No pod of the release is held to a node: the server, the bootstrap Job and the verification hook
carry no node affinity or node selector, and the scheduler places them. `values.schema.json` refuses
a `global` key, so a stale value that once placed the release on a node does not render.

## The manual unseal

OpenBao seals itself on every restart. The bootstrap unseals it on install and on an upgrade that
changes a value; after a restart the lifecycle did not cause (an eviction, a node reboot), the server
stays sealed and not ready until `scripts/secrets/unseal.sh` is run. This is declared in
`docs/specifications.md` as a reading of the TDR's "zero manual intervention" rule.

Uninstalling the zone removes this release first; the umbrella's uninstall then deletes the
management namespace with the volume and the bootstrap Secret, a destructive reset of the store.
