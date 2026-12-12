# Release v0.1.0-rc.5 verified again from its published set, with a control

Run of 2026-12-11, from 22:05:32 to 22:16:29 UTC, from a workstation. Release `v0.1.0-rc.5`
(revision `0aac0975`, published on 2026-12-11 at 18:56:32 UTC as a prerelease) was downloaded as it
is published and given to the release's own last gate, `scripts/supplychain/verify-release.sh`, on
the tree of the tag's commit. The gate passed. It was then run on a copy of the set with one byte
added to `sbom.json`, and refused it.

The release job runs this gate before it creates the release
([Release](../../ci-cd.md#release), step 6), on the set it has just built in its own workspace. That
run cannot say two things, and they are the question here: is what a reader downloads afterwards
still the signed set, and does the gate refuse a set that is not?

Reproduce on linux/amd64, from a checkout of the tag's commit, with the pinned cosign
(`scripts/tools/install.sh .tools/bin cosign`), jq and Go, and `<repository>` the repository the
release is published in:

```
gh release download v0.1.0-rc.5 -R <repository> -D rel/assets
mv rel/assets/release-manifest.json rel/assets/release-manifest.json.sig rel/
COSIGN=.tools/bin/cosign SIGNING_PUBLIC_KEY=docs/contracts/keys/interim-cosign.pub \
  METADATA_CA_CERT=docs/contracts/keys/interim-metadata-ca.crt \
  scripts/supplychain/verify-release.sh rel
```

## How it was run

| What | Value |
|---|---|
| The tree | `git archive` of the tag's commit, `0aac09753050bd7f6e28d3b3888f985638c278cd`; nothing of another branch |
| The set | `gh release download` of the release's 82 assets: the manifest, its signature and the 80 assets the manifest lists ([inputs.txt](inputs.txt)) |
| The gate's host | an `ubuntu:24.04` container for linux/amd64, with `jq` and `ca-certificates` from the distribution; the workstation is arm64 (Docker 29.10.1), so the container ran under emulation |
| cosign | v2.6.2, the binary whose sha256 is the one `scripts/tools/pins.env` of the tag's tree pins (`d437b8f0…ee409`) |
| The verifier of the attestation material | `cmd/attestation-provision` of the tag's tree, built for linux/amd64 with Go 1.27.0 and given to the gate as `ATTESTATION_PROVISION` |
| Keys | `SIGNING_PUBLIC_KEY=docs/contracts/keys/interim-cosign.pub` and `METADATA_CA_CERT=docs/contracts/keys/interim-metadata-ca.crt`, both from the tag's tree |
| Registry credentials | none: `VERIFY_DOCKER_CONFIG` was not set, and the images were read anonymously |

## What the gate verified

Its output, whole ([run.txt](run.txt)):

```
verify-release: the manifest, the repository SBOM and 28 image(s) verify against docs/contracts/keys/interim-cosign.pub
verify-release: the attestation material of 2 zone(s) (zone-a zone-b) verifies against docs/contracts/keys/interim-metadata-ca.crt and the zones' configuration
exit status 0
```

The gate stops at the first thing that does not hold, so reaching its last line says that each of
these held:

| Check | On this release |
|---|---|
| The manifest names the selected public key, and its signature verifies | [release-manifest.json](release-manifest.json) (sha256 `461c6dc545290106c7f630b08249cc8b037ae4efb9f07dc29108501a1da0f196`) names `docs/contracts/keys/interim-cosign.pub`; [release-manifest.json.sig](release-manifest.json.sig) verifies for it |
| The upload set is the signed list, byte for byte, and nothing else | 80 assets downloaded, 80 in the manifest, each with the SHA-256 the manifest gives; no asset the manifest does not list |
| The repository SBOM's signature verifies | `sbom.json.sig` for `sbom.json` |
| Every image of the manifest, by digest, carries a signature and both attestations that verify against the key | 28 images, three verifications each: the cosign signature, the attestation of type `https://cyclonedx.org/bom` and the one of type `https://facis.eu/ztd/mock-attestation/v1` |
| Every zone's attestation archive is an asset of the signed list, holds that zone's four files and nothing else, is signed under the selected metadata CA, is valid now and is what the zone's configuration at this commit renders | `attestation-zone-a.tar.gz` and `attestation-zone-b.tar.gz`, for the two zone files of `deployment/attestation` |

## The control

The downloaded set was copied, and one byte (a space) was appended to `assets/sbom.json` in the copy.
The same gate, with the same inputs, on the copy ([control.txt](control.txt)):

```
::error::verify-release: sbom.json does not match its signed SHA-256 - the release is not published
exit status 1
```

The refusal comes from the signed list: the gate compares every asset with the SHA-256 of the
manifest before it reads the SBOM's own signature, so a changed `sbom.json` is refused there. The
control therefore shows the list refusing a changed asset; it does not show `sbom.json.sig` refusing.

## The release job's own run of the gate

The release was created by run 48844733939 of the release workflow, started on 2026-12-11 at
18:12:29 UTC for this tag. In its job "Release", the step "Verify every signature of the release"
passed and "Create the release" followed. All seven jobs of that run ran on GitHub-hosted
`ubuntu-latest` runners.

## Not shown here

- The client's key material. The release is signed with the interim key, and its manifest says so.
  A release signed from another key source is verified the same way, with `SIGNING_PUBLIC_KEY` and
  `METADATA_CA_CERT` naming that source's committed public material.
- The client's registry. The images and what is attached to them were read from the registry the
  manifest names ([inputs.txt](inputs.txt)), which is not the client's.
- A transparency log. The gate verifies with `--insecure-ignore-tlog=true`, as the release job does.
- The rows of the acceptance sheet. The release's own sheet, `bdd-traceability.csv`, an asset of the
  signed list, gives ZT-10, ZT-38, ZT-54, ZT-56 and ZT-71 as covered and `not run`. This record adds
  no decider and decides none of them.
- What runs on a zone. This verifies the release; that a zone runs these digests is read on the
  zone.
- The gate natively on amd64 from outside. Here it ran under emulation; the release job ran it
  natively, before the upload.
- The gate's other refusals. `scripts/supplychain/verify-release_test.sh` holds the gate to them;
  this record has one control.

## Files

| File | What |
|---|---|
| `inputs.txt` | the tag and where it is published, the commit, the start time, cosign's sha256, the keys given and the keys the manifest names, the manifest's sha256, and the counts of assets and images |
| `run.txt` | the gate's output on the downloaded set, then its exit status |
| `control.txt` | the gate's output on the copy with the changed `sbom.json`, then its exit status |
| `verdict.txt` | one line: the two times, and that the control was refused |
| `release-manifest.json`, `release-manifest.json.sig` | the manifest and its signature, as downloaded |
