# ZT-72, secure pod startup: the admission policy on kind

Run `20261217T151201Z` of 17 December 2026, from 15:07:03 to 15:16:12 UTC, at commit
`714b48ca56ff7aadd723f8ecb8ff44ba6b405c32` with a clean tree, on a macOS arm64 workstation, on a throwaway kind
cluster (Kubernetes v1.35.8). The row asks that Gatekeeper, with the approved admission policy, lets a correctly
signed image start and denies an unsigned or non-compliant one before any pod starts.

| Part | Result | Record |
|---|---|---|
| The row's scenario, `features/go/admission.feature` | passed | [admission.json](admission.json) |
| The fault cases | 25 of 25 passed | [faults.txt](faults.txt) |
| The admission catalogue of `scripts/admission/kind-e2e.sh`, on the same cluster, before the two | 36 passed, none failed, one left out (below) | [catalogue.txt](catalogue.txt) |

## What the scenario showed

The policy was installed as on a zone, by the umbrella chart. The same image, byte for byte (one digest), was
submitted from repositories that differ only in what is signed beside it:

| Submitted | Answer of the cluster |
|---|---|
| signed by the trusted key, with the SBOM and the mock attestations | admitted; the pod reached `Running`, its container ready, on the digest that was submitted |
| not signed | denied, `ADM-UNSIGNED` |
| signed by another key | denied, `ADM-UNSIGNED` |
| signed, without the SBOM attestation | denied, `ADM-SBOM-MISSING` |
| signed, without the mock attestation | denied, `ADM-NO-ATTESTATION` |
| a reference by tag in the signed image's repository, without a digest | denied, `ADM-NOT-DIGEST` (the form is refused; that tag was not pushed) |

Each denial is the API server's answer to the creation of the pod, by the webhook `validation.gatekeeper.sh`, so
no pod object existed and none started. `admission.json` keeps the answers whole, the admitted pod's state, and a
digest of each of the repository's policy sources and their tests at that commit. The registry, the allowed digests and
the trusted key in force were this run's own, and are not in that list.

## What the fault cases showed

- With the signature provider down, and with Gatekeeper down, the signed image is denied in the admission
  namespace, and pods of other namespaces are admitted: the policy closes where it applies and nowhere else.
- With the trusted key removed while the provider still had the image's verdict in its cache, the next admission
  was denied. The provider had read the new trust 66 seconds after the verdict was cached.
- Removing the webhook, the documented break-glass, admits the unsigned image; after the restore it is denied again.
- 99 of 100 validation requests were answered within 4 ms, against a limit of 1.5 s, for one signed image whose
  verdict was already in the cache.

## How to repeat it

```bash
KEEP=1 LAYOUT=umbrella scripts/admission/kind-e2e.sh      # prints the kept cluster's kubeconfig
export KUBECONFIG=<that file>
kubectl -n gatekeeper-system rollout restart deploy/ztd-admission-provider
kubectl -n gatekeeper-system rollout status deploy/ztd-admission-provider
kubectl create namespace ztd-orce; kubectl create namespace ztd-bdd-tdr-001
ADMIN_KUBECONFIG=$KUBECONFIG FIXTURES=<name and image by digest, one per line> CLUSTER_KIND=non-target \
  scripts/admission/evidence-pack.sh kind-rehearsal
```

The restart is there because the catalogue swaps the trusted key near its end and puts it back, and a running
provider takes over a minute to read it again. The two namespaces are ones the fault cases use on a zone. An earlier
run on the same day had neither step and did not pass: the scenario found the signed image denied and the one
signed by the other key admitted, which is what the trust in force at that moment says, and 9 of the 25 fault cases
failed, 6 of them for the missing namespaces.

## What it does not show

- The images were signed with a key made for this run, not with the project's interim key nor with the client's. The
  words "interim signing key" in `admission.json` and `faults.txt` are fixed text of the scripts, not a reading. The
  zones' own runs of the same scripts, with the interim key, are the
  [pack of zone A](../zone-a-2026-11-21.md) and its neighbour of the same date.
- The catalogue leaves out "signed image Running" on an arm64 node, since the test image is for amd64; in the
  scenario that followed the same image did run on it.
- Nothing here ran on the zones.
