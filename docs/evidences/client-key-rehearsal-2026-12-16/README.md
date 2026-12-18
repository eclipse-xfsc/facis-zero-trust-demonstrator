# The signing chain with the client's key, rehearsed with a key made for the run

Run of 2026-12-16, on the tree of `a0f18824`, for ZT-10, ZT-38 and ZT-54. The scripts that the signing
runner will run were run with `SIGNING_KEY_SOURCE=client`, in the workflows' order, against a registry
started for the run. The key in the client's place was made by the run and thrown away with it.
**24 of 24 cases passed** ([result.txt](result.txt)).

It shows that the repository is ready for the key: which switch selects it, what is refused while
something is missing, and that the zones can trust both keys during the change. It is not evidence of
the client's key, runner or registry, so the three rows stay `pending`.

## What it shows

| Question | Answer of the run |
|---|---|
| What happens while the key is incomplete? | Without the private key, without `client-cosign.pub` in the repository, or with a public key that is not its pair, the check refuses before anything is built |
| Are an image, its SBOM and its attestation signed and verified? | Yes, by `sign-verify.sh`, with the code of the admission provider and with cosign |
| Who refuses what? | The admission provider's code refuses that image with the interim key alone, and refuses an unsigned image |
| Can the zones change key without stopping an image? | Yes. With both public keys trusted, the images of both keys are admitted; with the old one taken out, its image is refused |
| Is an altered SBOM refused? | Yes: one byte added to the repository SBOM, and its signature no longer verifies. The unaltered one verifies from the public key alone |
| Is the policy package signed with the same key? | Yes, and the interim key does not verify it |
| And the TSA bundle? | Yes, and the interim key does not verify it. A revision that is published already is refused, so the change needs a commit that has not published one |

## What it found

Two workflows that sign did not follow the switch: `policy-publish.yml` (the admission policy package)
and `tsa-policy.yml` (the TSA bundle) named the interim key and GitHub's hosted runner, and did not
audit their own logs. With the client's key selected, the policy package would still have been signed
with the interim one. `c50aad82` makes both follow `SIGNING_KEY_SOURCE` and `SIGNING_RUNNER`, and gives
both the signing log audit. While the two variables are unset they sign as before.

As a control, the publishing script from before that commit was given the same key: it stopped with
`no matching signatures`, because it verified against the interim public key. That output was not kept.

A review of the same change found more, corrected in `d0897e3e` and `9b45f7ee`:

- A value of `SIGNING_RUNNER` that the check refuses did not fail the job `Signing runner`: the refusal
  was lost inside an `echo`, and the signing job would have been left to stop on an empty label list.
- With `POLICY_REGISTRY` set and its robot account's secret missing, `policy-publish.yml` would have
  offered GitHub's job token to that registry. It now stops before it sends anything.
- With one cluster's kubeconfig missing, `admission-evidence.yml` would have used the one of IONOS, and
  recorded the result under the other cluster's name. It now stops with a notice.
- The signing jobs left their registry login on the machine, which matters once a runner outlives its job.

A second review, by the project lead, found one more that matters on the client's runner, corrected in
`14f70bb5`: whoever started `tsa-policy.yml` could name any file of the runner as the zone's data, and its
fields went into the signed, public bundle. With a made-up registry login as that file, the password could
be read back from the bundle. The workflow now takes a zone's name, which selects a reviewed file of the
commit. The scripts that the run above used are the same before and after that commit.

## What it does not show

- The workflows themselves: GitHub ran none of this. Their steps were run by hand, in a container.
- The client's runner. The run was on linux/amd64 under emulation, on an arm64 workstation.
- The TSA loading that bundle. The run publishes it and verifies its signature, and no TSA reads it.
- `openbao-transit`, the third key source.
- Who may start a signing run. That is the
  [signing environment audit](../../ci-cd.md#signing-environment-audit).

The order of the real change is in
[Moving to the client's runner and key](../../ci-cd.md#moving-to-the-clients-runner-and-key).

## Reproduce

From the repository's root, with Docker:

```
mkdir -p rehearsal && git archive HEAD | gzip > rehearsal/src.tgz
docker run -d --rm --name rehearsal-registry registry:2
docker run --rm --platform linux/amd64 --network container:rehearsal-registry \
  -e REVISION="$(git rev-parse --short=12 HEAD)" -v "$PWD/rehearsal":/in:ro golang:1.27.5 bash -c '
    apt-get -qq update && apt-get -qq install -y jq openssl
    mkdir /w && tar -xzf /in/src.tgz -C /w && cd /w &&
    bash docs/evidences/client-key-rehearsal-2026-12-16/rehearse.sh'
docker stop rehearsal-registry
```

The container downloads the repository's Go modules, which takes long on a slow network. The recorded
run read them from the workstation's module cache, with two more options:
`-e GOPROXY=file:///proxy,https://proxy.golang.org` and
`-v "$(go env GOMODCACHE)/cache/download":/proxy:ro`. Go checks them against `go.sum` either way. Remove
`rehearsal/` afterwards.

[rehearse.sh](rehearse.sh) writes `client-cosign.pub` into the copy in the container, never into the
checkout.
