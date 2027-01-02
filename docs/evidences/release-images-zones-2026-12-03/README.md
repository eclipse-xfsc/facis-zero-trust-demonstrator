# ZT-13 Linux-based Docker Images: the release v0.1.0-rc.1 against the clusters (2026-12-03)

`scripts/verify-release-images/verify.sh` (commit `87a41f94`),
read 2026-12-03T22:24:37Z against zone A, zone B and the IONOS cluster, with the
[release manifest](release-manifest.json) of `v0.1.0-rc.1` on the Fune5tiAtlas fork (revision
`73d16617`, 23 images by digest). Read only: the admission checks are server-side dry runs, nothing
was stored. [`evidence.md`](evidence.md) is the table; [`images.tsv`](images.tsv),
[`running.tsv`](running.tsv) and [`admission.txt`](admission.txt) are the raw lines.

```bash
FIXTURE_WINDOWS=ghcr.io/fune5tiatlas/facis-zero-trust-demonstrator/fixtures/windows@sha256:0d6b4a6b863b614d5f2e6fb68b3714ee6cad7a5b7974de98de7ae1f88e9f3887 \
FIXTURE_APP=ghcr.io/fune5tiatlas/facis-zero-trust-demonstrator/fixtures/app@sha256:3e9b4b680bfc9fb5269227cffbd6d42be39fbf7c0b908123913864aa4447e764 \
  scripts/verify-release-images/verify.sh release-manifest.json <out> zone-a=<kubeconfig> zone-b=<kubeconfig> ionos=<kubeconfig>
```

## Result: ZT-13 stays pending

| Clause | Shown | Evidence |
|---|---|---|
| every image is Linux-based | **yes**: each of the 23 images is a single-platform image manifest whose configuration declares `linux/amd64` | `images.tsv` |
| every image reaches Running state | **no**: one image of the 23 runs by its release digest, `orce` on IONOS (`ztd-orce`). The other 22 run on no cluster read. The zones run earlier builds of the same components under other digests, installed before the release | `running.tsv` |
| an image that is not Linux-based is rejected before deployment | **yes**: on zone A and zone B, the admission fixture `windows` (signed and attested, configuration `os: windows`) is refused by Gatekeeper with `[ztd-verified-images] ADM-NOT-LINUX ... image configuration declares os "windows"`; the control fixture `app` (`linux/amd64`) in the same pod spec is admitted | `admission.txt` |

Not running by release digest anywhere: `access-runner`, `admission-provider`, `atls-gateway`, `cmcd`,
`connector`, `envoy-runtime`, `estserver`, `feed-bridge`, `guard`, `participant`, `policy-evaluator`,
`postgres-runtime`, `protected-resource`, `proxy-runtime`, `tcr`, `token-store`, `trace-echo`,
`train-writer`, `tsa-bundle`, `tsa-git`, `tspa`, `verification-service`.

The rejection mechanism is the admission provider's platform check (`internal/cosignverify`,
`verifyPlatform`, reason code `ADM-NOT-LINUX`), enforced by the constraint `ztd-verified-images` in the
namespaces labelled `facis.ztd/admission-proof=true` (`ztd-adm-001`, `ztd-adm-002`, `ztd-m3-b`). The
same check runs in the release before publication (`cmd/imageverify`) and CI builds every image for
`linux/amd64` and fails on another platform (`.github/workflows/ci.yml`). Namespaces without the label
(`ztd-mgmt`, `ztd-data`, the TRAIN namespaces) are not under this constraint.

## What closes the row

Deploying the release image set by digest to a target (the zones, with the components that are not
installed yet: the attested-channel gateway and its `cmcd`/`estserver`, the proof-only images where
they apply) and reading this view again, so that every image of the set is Running by its release
digest. Images that are not meant to run as workloads (for example `access-runner`, `trace-echo`) need
either a run on the target or a declared reading of "the release image set" that leaves them out.
