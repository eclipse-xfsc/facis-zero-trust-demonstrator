# Release v0.1.0-rc.2 onto the IONOS cluster: ORCE, 4 Dec 2026

Release `v0.1.0-rc.2` (Fune5tiAtlas fork, revision `005164e5`, 23 images) put its ORCE image and chart
on the IONOS visualization cluster at 09:38:36 UTC, as Helm release `orce` revision 2 in namespace
`ztd-orce`. The `Deploy to IONOS` workflow (`.github/workflows/deploy-ionos.yml`) did it without a
dispatch of its own: it started when the release run for the tag ended in success, verified the
release's signed manifest and the ORCE image, and upgraded the release with the namespaced deployer
identity. This record adds what the zones' record of the same release
([`../rc2-zone-rollout-2026-12-04/`](../rc2-zone-rollout-2026-12-04/README.md)) left out: that record
neither touched nor read the IONOS cluster, and its image table lists `orce` as not running on any
cluster read.

Nothing on the cluster was changed for this record. The cluster was read with `get` and `list` only,
at 23:33 UTC on 4 Dec, fourteen hours after the deploy.

| File | What it holds |
|---|---|
| [`runs.txt`](runs.txt) | the runs' facts from the GitHub API: attempts, times, steps, the environment's protection, and the deciding log lines of the adoption on 3 Dec |
| [`deploy-run.log`](deploy-run.log) | the output of the deploy run's verify, deploy and smoke-test steps |
| [`verify/cosign.txt`](verify/cosign.txt) | the manifest and image verification repeated for this record |
| [`verify/readback.txt`](verify/readback.txt) | the cluster read back: the unedited standard output of [`verify/readback.sh`](verify/readback.sh) (its standard error held one line, kubectl's warning that client 1.37 and server 1.35 are more than one minor version apart), which calls [`verify/live-objects.py`](verify/live-objects.py) |

## Release and image trust

The same checks twice: by the pipeline before it deployed, and again for this record from a
workstation at 22:02 UTC, with cosign v2.6.2 from `scripts/tools/pins.env` (binary checked against
its pinned SHA-256) and the committed key `docs/contracts/keys/interim-cosign.pub`.

| Check | Pipeline, 09:38 UTC | Repeated, 22:02 UTC (the manifest's fields read at 22:41 from the file hashed at 22:02) |
|---|---|---|
| `release-manifest.json.sig` verifies for `release-manifest.json` (`cosign verify-blob`) | `Verified OK` | `Verified OK` |
| The manifest is for tag `v0.1.0-rc.2`, and its revision is the commit the release run built | passed (the step fails otherwise) | tag `v0.1.0-rc.2`, key `docs/contracts/keys/interim-cosign.pub`, and revision `005164e5faa8969de9e1d0e4297e39a91bf49de1`, the commit of the release run in `runs.txt` |
| Chart `orce-0.1.0-rc.2.tgz` has the SHA-256 the manifest lists (`6b15cd6c…24eb06`) | `OK` | the file's hash and the manifest's entry are equal |
| ORCE image `ghcr.io/fune5tiatlas/facis-zero-trust-demonstrator/orce@sha256:340a1d55…69a4b9`, the digest the manifest lists, is signed by the key (`cosign verify`) | verified | verified |
| The image's SBOM and mock-attestation attestations are signed by the key (`cosign verify-attestation`) | not part of the deploy workflow | both verified |

Both runs skip the transparency log (`--insecure-ignore-tlog=true`), as every check with the interim
key does.

## The deploy

| | |
|---|---|
| Trigger | `workflow_run`: the `Release` run for the pushed tag `v0.1.0-rc.2` ended in success at 09:38:11, and the deploy run started at 09:38:15. That release run was its second attempt: the first, started when the tag was pushed at 00:06, failed at 00:51, and the run was started again by hand at 09:37:57. A re-run of a release run that then succeeds deploys, as a first attempt does |
| Run | `Deploy to IONOS` 47308377013, from the fork's `main` at `3b3f03df`; job `Deploy ORCE to IONOS` 09:38:25 to 09:39:19, every step passed |
| Identity | the deployer kubeconfig of the GitHub environment `ionos` (`deployment/ci/ionos-deployer.yaml`). The environment's only protection is its deployment branch policy (`main`); it has no required reviewers, so no person approved this deploy. |
| Tools | Helm 4.3.0, release storage in ConfigMaps |
| Command | `helm upgrade --install orce orce-0.1.0-rc.2.tgz --namespace ztd-orce --rollback-on-failure --wait --timeout 10m --reset-then-reuse-values --set-string image.repository=… --set-string image.digest=…`, repository and digest taken from the verified manifest. No `--take-ownership`, no `--force-conflicts` |
| Result | `Release "orce" has been upgraded`, revision 1 (`orce-0.1.0-rc.1`) → 2 (`orce-0.1.0-rc.2`), `deployed`, 38 s |
| Image | `sha256:d365173a…` (rc.1) → `sha256:340a1d55…` (rc.2) |
| Smoke test | the step passed. It prints only the rollout line; its other checks (the Deployment's image and the running pod's image ID are the release's digest, the public host answers 2xx over HTTPS with a certificate curl accepts) fail the step when they do not hold |

Rollback target: revision 1. It was not needed.

## Read-back, 23:33 UTC

| | Result |
|---|---|
| Release history | 1 `superseded` (`orce-0.1.0-rc.1`, 3 Dec 17:52:01), 2 `deployed` (`orce-0.1.0-rc.2`, 4 Dec 09:38:36) |
| Stored manifest | four objects (Deployment, Service, Ingress, NetworkPolicy), no hook, no Secret; equal to what the verified chart renders with the release's stored values (`image.repository` and `image.digest`, nothing else) |
| Live objects | for all four, what the chart renders (`spec`, `metadata.labels`, `metadata.annotations`) is on the live object with the same value. This is a subset check: a field only the live object has is not compared, so it does not show that the hand-applied objects of before the adoption left nothing behind |
| Field ownership | on the Deployment, Helm's server-side-apply entry holds the image field (last applied 09:38:39); the entry `before-first-apply`, left by the adoption, does not |
| Objects of the namespace | `NetworkPolicy/orce-ingress`, `Ingress/orce`, `Service/orce`. The hand-applied `NetworkPolicy/orce-allow-edge` that the guide says to delete after the adoption is gone |
| Deployment | generation 6, observed; 1/1 ready; image `…/orce@sha256:340a1d55f367ba9b9388029cf2fe165be63f8fcaa3a0b25db094c4f78869a4b9` |
| Pod | `Running`, ready, 0 restarts, image ID the same digest |
| Public host | HTTP 200 over HTTPS, certificate accepted. A client limited to TLS 1.2 is served too: the TLS 1.3 minimum the guide describes is not in force on this host |

The zones' table lists 12 distinct images of the release running by digest on zones A and B (its
last line says 13: it counts `envoy-runtime` once more for a second release that runs it). With ORCE
that is 13 of the 23 on the three clusters. The other 22 images were not looked for on this
cluster.

## Not part of the deploy: the node was not ready until 11:49 UTC

The pod that runs now is not the one the deploy started. It belongs to the same ReplicaSet (Deployment
revision 6, created 09:38:39) but was created at 11:38:20, was scheduled at 11:49:08, the second at
which the cluster's only node became `Ready`, and was ready itself at 11:49:25. 14 of the cluster's
25 pods, in seven namespaces, started in that minute. So ORCE was not served for at least eleven
minutes (11:38 to 11:49), two hours after the deploy and for a reason outside the release. What
happened to the node (the object is the one created on 21 Nov, so it was not replaced) and when the
earlier pod stopped answering were not read: the namespace's 24 events at the read-back are all of
22:35, when cert-manager issued a certificate for the public host again, which nothing in this record
started. The replacement pod runs the same digest.

## The release before it

Revision 1 is the first deploy from a tag, `v0.1.0-rc.1` on 3 Dec, which adopted the ORCE objects
applied by hand (the Deployment and the NetworkPolicy date from 23 September); the deciding lines of
its four runs are in [`runs.txt`](runs.txt). The run that followed the release (17:46) deployed nothing: the `ionos`
environment had no deployer kubeconfig yet. Two dispatches by hand with adoption (17:47, 17:49)
failed and removed their own release again: server-side apply reported conflicts with the field
managers of the hand-applied objects (`kubectl-client-side-apply`, then `before-first-apply`) on the
NetworkPolicy's `.spec.ingress` and on the Deployment's image, and `--take-ownership` alone does not
take a field from another manager. The objects were also changed by hand between the dispatches,
which the runs do not show: the conflicting manager's name differs from the first failure to the
second, and `Service/orce` was created at 17:50:53, after the second failure and with `kubectl
create`; a failed run's rollback removing the Service fits that, and is not shown. The workflow then gained `--force-conflicts` for the adoption
(`3b3f03df`), and the third dispatch (17:51, run 47167173788) installed revision 1 after the same
manifest and image verification. Revision 2 above needed neither flag.

## What this record does not show

- An admission decision on the cluster. The namespace `ztd-orce` carries no
  `facis.ztd/admission-proof` label, and no admission check was read; the signature was checked by
  the pipeline before the deploy and again here, not by the cluster.
- Whether fields the chart does not render remain on the adopted objects (see "Live objects").
- What was done by hand on the cluster on 3 Dec between the dispatches, beyond what the objects'
  creation times and field managers show.
- The second ORCE of the cluster (`xfsc-orce-dev`), which is not part of the release.
- Anything about the telemetry feed: ORCE reads no feed on this cluster yet, and its chart has no
  value for the feed's address or its CA.

The addresses of the cluster in this record are replaced by documentation addresses (RFC 5737,
`203.0.113.0/24`), the same address always by the same one, also where an address is written with hyphens
inside a name (`orce.<address>.sslip.io`). The name of the cluster's one node is replaced by `ionos-node-1`,
to keep it apart from the zones' `node-1`. Nothing else is changed.
