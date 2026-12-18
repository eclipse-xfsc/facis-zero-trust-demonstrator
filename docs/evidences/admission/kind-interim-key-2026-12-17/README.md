# ZT-72 with the interim key: each namespace under the policy, on kind

Run of 17 December 2026, from 16:43:27 to 16:55:26 UTC, at commit
`3d71b7f240a449a42065d4e4ef0e5e0196818f71` with a clean tree, on a macOS arm64 workstation, on a throwaway kind
cluster (Kubernetes v1.35.8, one node). Verdict: **PASS**, 211 checks, none failed ([verdict.txt](verdict.txt)).

The [earlier record of the same day](../kind-2026-12-17/README.md) ran the row's scenario with bare pods, in the
admission pool, with a key made for the run. This one answers what that left open: the settings of the zone file
and the project's **interim key**, unchanged, in every namespace that the repository puts or records under the
policy, with the ordinary kinds of workload. It is a technical proof with the interim key, not with the client's trust chain.

## Where the policy applies

The webhook and the four constraints select namespaces by one label, `facis.ztd/admission-proof=true`. Three
places of the repository set it or record it:

| Namespaces | What puts them under the policy | On the zones |
|---|---|---|
| `ztd-adm-001`, `ztd-adm-002`: the admission pool | the admission release itself | in force on both zones, read on 10 December 2026 ([the read](../../../environments/zone-window.md)) |
| `ztd-m3-b`: zone B's data-plane workloads | a label set on the zone, in no zone file | in force on zone B, same read |
| `ztd-data`, and zone A's `tenant-a` and `tenant-b`: the data plane | the zone file's switch `admission.enforceDataPlane` | **not in force**: neither zone file sets the switch, and its default is off |

The run took the namespaces and labels of the first and third rows from the charts, rendered from zone A's file,
and made `ztd-m3-b` by hand, with the policy's label and the mesh and plane labels. The management plane (`ztd-mgmt`) is outside by design.

## What was submitted

Three images, all public and read without a login, each by digest:

| Image | What it is |
|---|---|
| release | `protected-resource` of release `v0.1.0-rc.5`, one of the zones' own data-plane workloads, started as its image starts |
| control | the test image `fixtures/app`, signed with the interim key |
| unsigned | `fixtures/unsigned`: **the same digest as the control**, in a repository where nothing is signed or attested |

The control and the unsigned image are the same bytes, and the workloads that use them differ in the name, a label and
the repository. That one runs and the other is refused therefore comes from what is signed beside the image, not from
the image or from the workload.

## What was observed

In each of the six namespaces, for each kind ([results.tsv](results.tsv)):

| Kind | release and control | unsigned |
|---|---|---|
| Pod, Deployment, StatefulSet, DaemonSet, Job | admitted; the pod `Running` and `Ready` on the submitted digest, and still running, never restarted, at the end of the namespace's turn | refused by the API server with `ADM-UNSIGNED` and no other code; neither the object nor a pod exists |
| CronJob | admitted; the Job it made ran, its pod `Running` and `Ready` | the schedule itself is stored, because the policy covers Jobs and not CronJobs; **the Job it makes is refused** with `ADM-UNSIGNED`, so there is no Job and no pod |

That is 72 workloads with a signed image running ([pods.json](pods.json)) and 36 with the unsigned one refused, 30 at
once and 6 at the Job of a CronJob. One answer, whole, to a Deployment in `ztd-m3-b` (all of them are in
[refusals.txt](refusals.txt)):

```text
Error from server (Forbidden): error when creating "STDIN": admission webhook "validation.gatekeeper.sh" denied the request: [ztd-verified-images] ADM-UNSIGNED: no valid signature by a trusted key for ghcr.io/fune5tiatlas/facis-zero-trust-demonstrator/fixtures/unsigned@sha256:3e9b4b680bfc9fb5269227cffbd6d42be39fbf7c0b908123913864aa4447e764
```

Beside it:

- **Outside the policy the unsigned image runs.** With the zone file as committed, it ran in `ztd-data` and in
  `ztd-mgmt`; with the policy in force everywhere else, it ran again in `ztd-mgmt`. The image can therefore be
  pulled and started, and the refusals are the policy's.
- **No unsigned pod at any moment.** A watch on the pods of unsigned workloads, open from before the first to after the
  last, saw the three above and none in a namespace under the policy ([unsigned-pods.json](unsigned-pods.json)).
- **The switch does not stop what already runs.** The unsigned pod that was in `ztd-data` went on running when the
  namespace came under the policy. Once it was deleted, its replacement was refused.
- **The whole release would be admitted.** Each of the 28 images of `v0.1.0-rc.5` was admitted in a server-side dry run
  ([images.tsv](images.tsv)): signature, SBOM attestation and mock attestation verify against the interim key.

## What it found

- **Turning the switch on is not enough for the data plane of a zone.** The mesh adds its proxy to every pod there, and
  that is the mesh's own image, which the project does not sign. The zone files allow-list no digest, so such a pod is
  refused: `ADM-REGISTRY-DENIED` in a dry run. [The design](../../../umbrella-chart.md#admission-in-the-data-plane-is-an-opt-in-label)
  asks for the proxy's digest on both allow-lists first. In `ztd-m3-b` this does not arise: its proxy is the project's
  own signed runtime, and a pod with it was admitted.
- **Two images that zone A's file pins have no signature**: the guard and the policy evaluator of the tenants
  (`tenants.guard.values`). They are not installed (`guard.install` is false there), and the file already says their
  digests are to be replaced before that. With the switch on they would be refused.
- **A first request is often refused for time.** The provider answers within one second, and reading an image's signatures
  for the first time takes longer, so the answer is `ADM-PROVIDER-DOWN` and a later request gets the verdict. From this
  workstation most images took 3 or 4 requests the first time ([images.tsv](images.tsv)). The run asked again and
  recorded how often; it never counted that code as the refusal it looked for.

## What was changed for kind

| Setting | On the zones | Here | Why |
|---|---|---|---|
| `admission.install` | `false` until the stack moves into this release | `true` | it is the install |
| `admission.policy.managedBy` | `argocd` | `helm` | no Argo CD here; the release renders the same files of `deployment/admission`, and the run compares the live constraints with them |
| the label of the data plane | off | off, then on (`admission.enforceDataPlane=true`) | to show both |
| release `ztd`, Cilium and Istio | installed | only its namespaces | admission reads a namespace's labels; there is no sidecar, no identity and no network policy |
| Kubernetes | v1.34 | v1.35.8 | the repository's pinned kind image |

The first two are [kind-values.yaml](kind-values.yaml), layered over `zone-a.yaml`; zone B's file has the same admission
settings, which the run checks. Everything else is the zone file's own and was read back from the cluster
([policy.json](policy.json), [verdict.txt](verdict.txt)): the trusted key, the trusted repository, the empty allow-list,
the provider's image by digest and its two replicas.

## How to repeat it

```bash
helm dependency build deployment/helm/ztd
. scripts/tools/pins.env
kind create cluster --name ztd-admission-interim --image "$KIND_NODE_IMAGE" --kubeconfig <file>
python3 docs/evidences/admission/kind-interim-key-2026-12-17/prove.py <file> <new output directory>
kind delete cluster --name ztd-admission-interim
```

## What it does not show

- Nothing here ran on the zones, and nothing was read from them.
- The trust is the interim key's. The client's key and registry are not part of it.
- The policy admits linux/amd64 images only; the node is arm64, and they ran under emulation.
- The workloads were started by themselves, not by their charts, and without the mesh.
- Only creations were tried. Changing the image of a workload that already runs, and adding a container to a running pod,
  were not.
- The policy's other refusals (another key, no SBOM, no mock attestation, a tag) are in the
  [earlier record of the same day](../kind-2026-12-17/README.md), not here.
