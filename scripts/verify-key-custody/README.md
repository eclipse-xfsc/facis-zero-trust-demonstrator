# The image-signing key held in OpenBao, proven locally

`verify.sh` proves the `openbao-transit` [key source](../../docs/ci-cd.md#key-source) with the
release's own scripts, against the OpenBao server image the zones run
([`deployment/helm/ztd-openbao`](../../deployment/helm/ztd-openbao/values.yaml), read from the values so
the run follows the pin): the private key is made inside OpenBao's transit engine and never leaves it,
the release signs with a token that can do nothing else, and every image it signs verifies with the
admission provider's own code.

```bash
scripts/verify-key-custody/verify.sh --out <dir>   # KEEP=1 keeps the containers and the scratch directory
```

It needs docker, curl, jq, openssl, go, and cosign, syft and grype at the versions of
`scripts/tools/pins.env` (`COSIGN`, `SYFT` and `GRYPE` name them when they are not on `PATH`). It reads
Docker Hub (the pinned test base image, anonymously) and Grype's vulnerability database; it writes
nothing outside this machine. OpenBao and a registry run as containers published on 127.0.0.1 only and
are removed at the end; a container of either name that exists already stops the run before anything
is started. The root token and the unseal key stay in a scratch directory readable by the user alone,
removed at the end, and are never written to the record.

In `--out` only the record's own files, by name, are replaced, and nothing else there is touched. The
script writes `key-custody-proof.txt` into every record first; a directory without that marker holds no
record of this proof, so a file of one of the record's names there (another proof's `checks.txt` or
`verdict.txt`) stops the run before anything is replaced. A refusal counts
only with its own reason (the expected error or message), and of an OpenBao response only the HTTP
code and its error strings are written, never the rest of a body.

## What it shows

| Part | Shown |
|---|---|
| set-up | OpenBao in server mode (file storage, initialised with one share, unsealed) with a file audit device; the transit engine; the signing key `release-signing`, `ecdsa-p256`, not exportable, no plaintext backup, read back with deletion not allowed; a second key and a KV secret the signer must not reach |
| token | the policy `release-signer` of the key source (read on the key, update on its sign path and the paths under it, where cosign signs, nothing else); a policy without the paths under it cannot sign where cosign does and an orphan token with that policy alone, no default policy, not renewable, an hour at most |
| key source | `key-source.sh` with `SIGNING_KEY_SOURCE=openbao-transit` selects `hashivault://release-signing`; the public key cosign reads through OpenBao is the transit key's version 1; `check-key.sh` accepts it, refuses it against the interim public key and refuses to start without `VAULT_TOKEN` |
| release | `sign-verify.sh` with only the OpenBao address, the signing token and the key reference: the SBOM (Syft, Grype), the signature and both attestations made through OpenBao, then `cmd/imageverify` and `cosign verify` / `verify-attestation` against the public key; an unsigned image and an image signed by another key are refused by `cmd/imageverify`, and the image signed in OpenBao does not verify under the interim key |
| custody | the signing token is refused (403) export, backup, making the key exportable, rotation, deletion, a new key, the import wrapping key, signing with the other key, reading the secret, changing its own policy, creating a token, looking itself up and reading the audit configuration; the root token cannot export, back up or delete the key either (400, and 500 for the backup), and the key reads back unchanged at the end |
| audit | every signature with the key is in the audit log, by a token of the policy `release-signer` alone, the token itself only as an HMAC; every attempt to export or back up the key is there, refused |
| no key | no private key in the record, the signed artefacts, the signing log or the audit log; none of the run's tokens or its unseal key in the record |
| anchor | `cmd/didweb` writes the document of `did:web:tspa.facis.cloud:ztd:release-keys` from the public key OpenBao holds; its JWK is that key's point, with no private member |

## Not shown here

- The release workflow on its runner against a deployed OpenBao: the variables `SIGNING_TRANSIT_KEY`,
  `SIGNING_VAULT_ADDR`, the secret `SIGNING_VAULT_TOKEN`, the runner's reach to that address, and the
  public key committed as `docs/contracts/keys/openbao-transit-cosign.pub`
  ([activation](../../docs/ci-cd.md#key-source)).
- How the deployed OpenBao keeps its keys: the zones' instance stores and unseals as its chart says,
  not with this run's file storage and single share. An administrator is not bound by the signer's
  policy: OpenBao lets a token with rights on the key's configuration make it exportable (one way), so
  on a deployment custody also rests on who holds such tokens and on the audit log.
