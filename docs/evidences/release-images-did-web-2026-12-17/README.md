# A release's images verified with the key its did:web document gives

Run of 2026-12-17, from 11:45:35 to 11:51:11 UTC, from a workstation, with read-only public requests.
The 28 images of release `v0.1.0-rc.5` verify with the public key read from the document that
`did:web:tspa.facis.cloud:ztd:release-keys` resolves to. No key of this repository was given to the
run.

ZT-11 asks for the trust anchor of the image signatures to be provided via did:web
([Trust anchor](../../ci-cd.md#trust-anchor-didweb)). Until now the release's images had been verified
with the key file committed here ([record of 11 December](../release-verified-2026-12-11/README.md)).
That shows the images are signed, and leaves open whether someone who has the DID and the published
release, and no key, reaches the same answer. This record is that path. The row stays `pending`: see
[Not shown here](#not-shown-here).

## What ran

From the repository's root, on the commit [`environment.json`](environment.json) names, with the
script of this folder, [`verify.sh`](verify.sh):

```bash
docs/evidences/release-images-did-web-2026-12-17/verify.sh did:web:tspa.facis.cloud:ztd:release-keys \
  docs/evidences/release-verified-2026-12-11/release-manifest.json \
  docs/evidences/release-verified-2026-12-11/release-manifest.json.sig <out dir>
```

The script wants a clean tree and makes the out dir itself, so no file of another run stands beside its
verdict. What it runs is built from the commit it records and not from the tree, and it refuses to start
unless it is that commit's own copy. `verdict.txt` says `FAIL` until the last act of the run. The
registry token is asked of the registry itself, and the files are read from it or from GHCR's storage
host, nowhere else: a hop from https back to http, or to an address that carries user information, is
refused. Where an image cannot be read, the verdict names the registry and the reason and never an
address it was sent. The manifest and its signature are the copies
committed with the record of 11 December. Right after the run the published release gave the same
SHA-256 for both files ([published.txt](published.txt)).

The run was made on macOS and repeated from 11:54:30 to 12:00:44 UTC, on the same commit, on
`Linux x86_64`, in a `golang:1.27.5` container emulated on the same workstation: the same six lines, and
the same `served.json`, `resolved-key.pub`, `images.txt` and `control-other-key.txt`, byte for byte. Their
checksums as Linux wrote them are in [linux/SHA256SUMS](linux/SHA256SUMS): `shasum -a 256 -c
linux/SHA256SUMS`, from this folder, compares them with the files of the macOS run kept here. Each
`environment.json` names its machine ([linux/environment.json](linux/environment.json),
[linux/verdict.txt](linux/verdict.txt)).

## What it found

The verdict, whole, is in [`verdict.txt`](verdict.txt):

| Stage | Result |
|---|---|
| `resolve` | `https://tspa.facis.cloud/ztd/release-keys/did.json` answers with the document of that DID: 721 bytes ([served.json](served.json)) |
| `key` | the document holds one assertion key, EC P-256 ([resolved-key.pub](resolved-key.pub)). `cmd/didweb`, given that key back, writes the same document byte for byte |
| `manifest` | the manifest's signature verifies under that key. The signed manifest names this DID as its trust anchor and this document's SHA-256 as its `did.json` |
| `images` | 28 of 28, by digest, pass `cmd/imageverify` with that key ([images.txt](images.txt)) |
| `control` | each image's signature and the payload it signs, read once: on those same bytes the resolved key is accepted and a key made for the run is refused, 28 of 28 ([signatures.jsonl](signatures.jsonl), [other-key.pub](other-key.pub)) |
| `control` | `cmd/imageverify`, given that other key, answers `ADM-UNSIGNED` for 28 of 28 and exits with status 1, the status of a refusal; the control wants both ([control-other-key.txt](control-other-key.txt)) |

`cmd/imageverify` runs the admission provider's own code (`internal/cosignverify`). For each image it
wants a signature by the key, an SBOM and a mock attestation signed by the same key and bound to the
digest, and a single-platform `linux/amd64` image. The images were read without registry credentials.

The first half of the control is the one that decides. `ADM-UNSIGNED` is also the answer for an image
whose signature, or the payload it signs, is not in the registry, so on its own the second half would
not say that the key was the reason. The first half reads each signature once, stops if it or its
payload is missing, and changes nothing but the key between the two checks, which `openssl` makes. The
bytes are kept, so both checks can be repeated without the registry:

```bash
while read -r line; do
  jq -r .payload <<<"$line" | openssl base64 -d -A >payload
  jq -r .signature <<<"$line" | openssl base64 -d -A >signature
  for key in resolved-key.pub other-key.pub; do
    openssl dgst -sha256 -verify "$key" -signature signature payload
  done
done <signatures.jsonl
```

The key read is the same file, byte for byte, as `docs/contracts/keys/interim-cosign.pub`. The
comparison was made after the run and is no part of it.

## What it refuses

Right after the run, the script was given three inputs it must not accept
([refusals.txt](refusals.txt)):

| Input | Where it stops |
|---|---|
| TSPA's own DID, on the same host | `key`: its key is not the EC P-256 an image signature is verified with |
| a DID of the same host with no document behind it | `resolve`: 404 |
| the manifest with one space added at its end | `manifest`: the signature does not verify |

## Not shown here

- **The client's key.** The document holds the interim key's public half. When a release is signed
  with the client's key and its document is served, the same command with that release's manifest and
  signature answers for it.
- **The DID over TRAIN.** The framework's trust list does not name this DID yet, so the DID was given
  to the run by hand; nothing here says that TRAIN vouches for it.
- **The other signatures under another key.** The control stops at the image's signature, the first
  thing `cmd/imageverify` checks. The SBOM's and the mock attestation's were verified with the resolved
  key and not tried with another.
- **The refusal at pod creation.** `cmd/imageverify` is the code the admission provider runs, but here
  it ran on a workstation. No cluster was asked.
- **How a zone gets its key.** The admission provider reads its key from its own configuration, not
  from this document.
- **Images that run.** This verifies what was published; which digests run on a zone is read on the
  zone.
- **A transparency log.** None is read.

## Files

| File | What |
|---|---|
| `verify.sh` | the script that ran |
| `verdict.txt`, `environment.json` | its result lines; the DID, the URL, the release, the commit, the times, the machine and the tools |
| `linux/` | the same two files of the repeat on Linux, and `SHA256SUMS`, the checksums of the four files that must be the same on both |
| `served.json`, `resolved-key.pub` | the document as received, and the key read from it |
| `images.txt` | one line per image with the resolved key |
| `signatures.jsonl`, `other-key.pub` | one line per image: the signature, the payload it signs and what each key answers; the public half of the key made for the run |
| `control-other-key.txt` | one line per image with another key, from `cmd/imageverify` |
| `refusals.txt` | the three inputs refused |
| `published.txt` | the SHA-256 the published release gives for the manifest, its signature and `did.json` |
