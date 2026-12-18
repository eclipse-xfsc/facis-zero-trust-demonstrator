# The image-signing key held in OpenBao

Run of 2026-12-16, 22:25:23 to 22:25:54 UTC, on a workstation with Docker alone: no cluster, nothing
outside the machine written. OpenBao v2.5.4, the server image of `deployment/helm/ztd-openbao`
([openbao-image.txt](openbao-image.txt), [openbao-version.txt](openbao-version.txt)), and the tools in
[tools.txt](tools.txt). 45 checks, none failed ([verdict.txt](verdict.txt)).

The question is ZT-11's custody half: the key the releases are signed with is held in OpenBao and
never leaves it ([Key source](../../ci-cd.md#key-source)). This run proves the `openbao-transit` key
source with the release's own scripts against the OpenBao the zones run. It does not prove the
release workflow on its runner against a deployed OpenBao: see [Not shown here](#not-shown-here).

Reproduce:

```
scripts/verify-key-custody/verify.sh --out .dev/key-custody-evidence
```

## What ran

| Part | What it does |
|---|---|
| OpenBao | the zones' image in server mode, file storage, initialised with one share and unsealed, a file audit device declared in its configuration, on loopback; the root token and the unseal key kept in a scratch directory removed at the end, never in this record |
| key | the transit key `release-signing`, `ecdsa-p256`, created not exportable and without plaintext backup ([key.json](key.json)); a second key and a KV secret beside it, for the signer not to reach |
| token | the policy [release-signer.hcl](release-signer.hcl) and an orphan token with that policy alone, no default policy, not renewable, an hour ([signer-token.json](signer-token.json)) |
| release | `key-source.sh` with `SIGNING_KEY_SOURCE=openbao-transit` ([key-source.txt](key-source.txt)), `check-key.sh` ([check-key.txt](check-key.txt)) and `sign-verify.sh` ([sign-verify.txt](sign-verify.txt)) with only the OpenBao address, that token and `hashivault://release-signing` in their environment; the image is the pinned test base image pushed to a local registry ([images.txt](images.txt)) |
| refusals | the signing token, a token with a narrower policy and the root token, each asked what they must not do, through OpenBao's API; each refusal counts only with its own reason (OpenBao's error, or the message of `check-key.sh`, `cmd/imageverify` and cosign), and nothing of a response but its HTTP code and error strings is ever written |
| audit | the signatures and the export attempts read from the audit log ([audit-signatures.jsonl](audit-signatures.jsonl), [audit-export-attempts.jsonl](audit-export-attempts.jsonl)) |
| anchor | `cmd/didweb` on the public key cosign read through OpenBao ([openbao-transit-cosign.pub](openbao-transit-cosign.pub), [did.json](did.json)) |

## Result

| Shown | Result |
|---|---|
| The key reads back `ecdsa-p256`, not exportable, no plaintext backup, not deletable, version 1 | PASS |
| The signing token holds the policy `release-signer` alone: no default policy, not renewable, an orphan, an hour at most | PASS |
| `key-source.sh` selects `hashivault://release-signing` and names the source's public key `docs/contracts/keys/openbao-transit-cosign.pub` | PASS |
| The public key cosign reads through OpenBao is the transit key's version 1 public key | PASS |
| `check-key.sh` accepts the key in OpenBao for its own public key, refuses it against the interim key's, and refuses to start without `VAULT_TOKEN` | PASS (3) |
| `sign-verify.sh` makes the SBOM, the signature and both attestations through OpenBao, then `cmd/imageverify` (the admission provider's code) and `cosign verify` / `verify-attestation` accept the image | PASS |
| `cmd/imageverify` refuses an unsigned image and an image signed and attested by another key (`ADM-UNSIGNED`, [refused-images.txt](refused-images.txt)), the latter first verified by cosign under that other key, so it does carry a signature; the image signed in OpenBao does not verify under the interim key | PASS (4) |
| The signing token signs with its key, and is refused (403) export, backup, making the key exportable, rotation, deletion, a new key, the import wrapping key, signing with the other key, reading the secret, changing its own policy, creating a token, looking itself up and reading the audit configuration | PASS (14) |
| A token whose policy has `transit/sign/release-signing` without `/*` cannot sign where cosign signs, `transit/sign/release-signing/sha2-256` (403) | PASS |
| The root token cannot export the key (400, not exportable), back it up (500, exporting disallowed on the key) or delete it (400, deletion not allowed), and the key reads back unchanged at the end | PASS (4) |
| The audit log holds the four signatures of the run (three by cosign, one by the API check), each by a token of the policy `release-signer` alone, the token only as an HMAC; each of the four export and backup attempts is there, refused, none answered with key material | PASS (2) |
| No private key in this record, the signed artefacts, the signing log or the audit log; neither the root token, the unseal key nor the signing token in this record | PASS (3) |
| The did:web document of `did:web:tspa.facis.cloud:ztd:release-keys` carries the transit key's public point and nothing private | PASS |

The other eight rows of [verdict.txt](verdict.txt) are the set-up being what it claims: the audit
device, the engines, the two keys, the secret and the two policies written.

## Found

The key source's documentation said the signing token needs `update` on `<mount>/sign/<key>`. cosign
signs at `<mount>/sign/<key>/sha2-256`, which that path alone does not cover: the run's policy also
grants `<mount>/sign/<key>/*`, and [Key source](../../ci-cd.md#key-source) now says so.

## Stand-ins

OpenBao runs from the zones' image, but not as the zones deploy it: file storage, one unseal share,
no TLS on loopback, the root token kept for the set-up. The registry is the pinned `registry:2.8.3` on
loopback, and the image is the pinned test base image (`TEST_BASE_IMAGE`) under three names. The
public key is the run's own, made by OpenBao for this run and discarded with it; it is not the key a
release would commit.

## Not shown here

- The release workflow on its runner against a deployed OpenBao: the variables `SIGNING_TRANSIT_KEY`
  and `SIGNING_VAULT_ADDR`, the secret `SIGNING_VAULT_TOKEN`, the runner's reach to that address, and
  the public key committed as `docs/contracts/keys/openbao-transit-cosign.pub` (the
  [activation](../../ci-cd.md#key-source)). That run, a release signed by the deployed OpenBao's key,
  and its document served and linked over TRAIN ([Trust anchor](../../ci-cd.md#trust-anchor-didweb))
  decide ZT-11.
- An administrator: the root token is not bound by the signer's policy. OpenBao lets a token with
  rights on the key's configuration make a key exportable (a one-way change), so on a deployment
  custody also rests on who holds such tokens, and on the audit log that records each such request.
