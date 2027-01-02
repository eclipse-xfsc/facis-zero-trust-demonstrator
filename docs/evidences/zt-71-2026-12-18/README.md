# ZT-71: images signed in CI, signatures and mock attestations in the client's registry, the gate

On 2026-12-18 the release workflow built the project's 29 images, pushed them to the client's registry,
then signed and attested each one by digest. Every image, its signature and its attestations were then read
back from the registry with the read-only robot account and verified separately from the release job. A
throwaway cluster ran the secure-execution gate (Gatekeeper and the image-verification provider, the
provider's image itself taken from the registry). It admitted every image of the release and refused the
controls that lack a signature or an attestation, each with its own reason code.

`<registry>` below is `node-654e3bca7fbeeed18f81d7c7.ps-xaas.io`. The project there is `zt`.

## The defined image set, the key and the mock profile

Decisions of the project lead for this demonstration:

| What | Value |
|---|---|
| Image set | the 29 images under `deployment/docker/`, as built by the release workflow from the candidate commit `a14eef1a6199bc461fca726772c2973fe6ca84d2`, tag `candidate-a14eef1a6199`. List: [images.txt](images.txt) |
| Signing key | the interim key: a secret of the `release` environment, public key `docs/contracts/keys/interim-cosign.pub`. The client's key has not been delivered; its delivery is tracked separately |
| Mock profile | the release attaches the `sw` profile. All eight profiles (`sw`, `tpm`, `snp`, `sgx`, `tdx`, `azure-tpm`, `azure-snp`, `azure-tdx`) are generated as JSON and validated against the schema admission enforces ([read-verify/samples](read-verify/samples)) |
| Transparency log | none: signatures and attestations are verified against the key with `--insecure-ignore-tlog` |

## CI/CD: sign and upload

Release run [50228929591](https://github.com/Fune5tiAtlas/facis-zero-trust-demonstrator/actions/runs/50228929591),
`candidate/dec-integration` at `a14eef1a`, attempt 2. Attempt 1 failed while building one image because
Maven Central answered HTTP 429; that attempt signed nothing. In attempt 2 the job "Candidate images"
succeeded. Its step "Sign, attest and verify every image by digest" signed every image, attached the
CycloneDX SBOM and the mock attestation, and verified each one with the read-only robot account, with the
provider's own code and with cosign. The log shows 29 `verified` lines from the provider's code and 29 `cosign verified` lines ([release-verify-lines.txt](release-verify-lines.txt)).

## Read back from the registry, apart from the release

Workflow [zt-harbor-evidence.yml](zt-harbor-evidence.yml), job "ZT-71 read back and verify", run 50238392100.
The workflow ran from `.github/workflows` on the branch of this record, and on that branch only. It is kept here as
it ran, where GitHub does not run it: it reads the registry's read-only account outside the environment `release`,
which `scripts/supplychain/signing-workflows_test.py` refuses in a workflow of this repository. The job logged in
with the read-only robot account ([read-verify/verify.txt](read-verify/verify.txt)):

- The provider's code (`cmd/imageverify`) reports `verified` for all 29 digests: signature by the trusted
  key, SBOM attestation, mock attestation and platform.
- For each image cosign verified the signature, the SBOM attestation and the mock attestation. The mock
  statement's subject is the image digest, its type is `https://facis.eu/ztd/mock-attestation/v1`, and
  its predicate is identical to the published `sw` sample. Result: 29 `PASS`, `failures: 0`.
- `cosign tree` shows, for each digest in the registry, the `.sig` and the `.att` (two attestations)
  ([read-verify/predicates](read-verify/predicates), `*.tree.txt`). The statements are in
  `*.mock.statement.json`.

## The gate refuses what lacks a signature or an attestation

Job "ZT-71 admission gate on kind", run 50238392100 ([gate/gate.txt](gate/gate.txt), [gate/denials.txt](gate/denials.txt)).
Script: [harbor-gate-kind.sh](harbor-gate-kind.sh). Admission was installed with `scripts/admission/install.sh`. The provider
image was `<registry>/zt/admission-provider@sha256:b55bfcb0…`, from this release. It trusted `<registry>/zt`
with the interim key, plus a local registry holding the controls under an ephemeral key. The checks are
server-side dry runs in the labelled namespace `ztd-adm-001`.

| Request | Result |
|---|---|
| each of the 29 release images, by digest from the registry | admitted |
| an unsigned image in the client's registry (`<registry>/zt/push-probe@sha256:57816d95…`) | denied `ADM-UNSIGNED` |
| control: unsigned | denied `ADM-UNSIGNED` |
| control: signed by an untrusted key | denied `ADM-UNSIGNED` |
| control: signed, mock attestation only (no SBOM attestation) | denied `ADM-SBOM-MISSING` |
| control: signed, SBOM attestation only (no mock attestation) | denied `ADM-NO-ATTESTATION` |
| control: signed and both attestations | admitted |

The first run of this job, 50235922256, refused the first image (`ADM-REGISTRY-DENIED`) and admitted the
other 28 and all the controls as expected. The provider had not yet taken up the widened trust when the
first request came. The script now waits until the provider admits one release image (`ztd-warmup`) before
it runs the cases. Runs 50236874643 and 50238392100 (which adds the image-set and profile checks) then passed every case.

The controls without an attestation are not in the client's registry. Making them there would need the
signing key, which only the release environment holds. They carry a valid signature from a key the gate
trusts, so each refusal comes from the missing attestation alone.

## Limits

- Interim key, not the client's. No transparency log.
- The mock attestation is the `sw` profile for every image; the other profiles are generated and
  validated, not attached.
- The gate ran on a throwaway cluster. Zone A's provider still trusts only the GitHub registry prefix, and
  its images still run from there. Moving the zones to these registry images is not part of this record.
