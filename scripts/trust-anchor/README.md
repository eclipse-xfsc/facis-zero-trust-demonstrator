# The image-signing trust anchor: serving it and checking it

ZT-11 asks for the trust anchor of the image signatures to be provided via did:web and linked over
TRAIN ([Trust anchor](../../docs/ci-cd.md#trust-anchor-didweb)). Two things have to be true, and they
are true in different places:

| | What it means | Where it is made true | What proves it |
|---|---|---|---|
| served | the DID's document, at the URL a did:web resolver reads, is the release's `did.json` | TRAIN's public entry ([`deployment/helm/tspa-public`](../../deployment/helm/tspa-public/README.md)), by `serve.sh` | `check.sh`, stage `served` |
| linked | the trust framework names the DID | the framework's trust-list file (`deployment/train/trust-lists/`), applied by the writer | `check.sh`, stage `linked` |

**The order matters.** Nothing reads the document of a DID the list names: the reconciler and the
writer write entries to the TSPA and fetch no issuer's document, and the resolver verifies the
framework's DID and the list's credential, not the DIDs inside the list. An entry merged before the
document is served is published all the same, and resolves as verified, with nothing behind it. So:
serve, check `served`, and only then let the entry into the trust-list file; check `linked` after the
writer's next pass.

## `serve.sh`

```bash
KUBE_CONTEXT=<context> scripts/trust-anchor/serve.sh --did-json <the release's did.json> \
    --values deployment/helm/tspa-public/zones/zone-b.yaml [--namespace ztd-train] [--dry-run]
```

One Helm release, `tspa-public`, holds the entry's Caddyfile, its Deployment and the document. The
step reads the zone before it writes and stops, with nothing changed, when

- a read fails: an object that could not be read is not taken for an object that is not there;
- the TSPA's own DID document, the certificate's claim or the Service is missing, or the DID document
  is another host's (the release creates none of the three);
- the Caddyfile the entry runs is not one the chart rendered: neither what it renders without a
  release document, nor what it renders with this one, nor, once the release exists, what one of its
  revisions held. It was changed by hand, and the difference is printed;
- at the first run, the adoption, the entry's image is not the chart's, or its Deployment differs from
  the chart's in a field the release would overwrite: the fields are printed. The adoption changes
  three things on the Deployment and no other: the argument `--watch`, the document's volume and its
  mount;
- the chart refuses the document, and the chart's own reason is printed (another DID's, a member
  beyond public keys, not JSON).

Then two dry runs. The API server is given the release's objects with `dryRun` set: it validates and
admits them as it would in the release, and stores nothing. Helm's own `--dry-run=server` follows; it
renders the release against the cluster and sends no object, so on its own it would not show a
refusal by the API server. `--dry-run` stops after the two. Then the release, waited for. After it the
Service and the claim are read again and must be the objects they were, with the same addresses. A
failed run is not rolled back (rolling an adoption back would delete the adopted objects): read the
error and run the step again.

The step was rehearsed on zone B with `--dry-run` and the document of release `v0.1.0-rc.4`
([record of 9 December 2026](../../docs/evidences/trust-anchor-zone-b-dry-run-2026-12-09/README.md)).

After the adoption the chart is what the entry is: a later run applies a changed image, a changed
value or a changed Caddyfile of the chart, and says which.

`KUBE_CONTEXT` is read from the kubeconfig in use, which must be one file: the step does not start
with several files in `KUBECONFIG`. kubectl merges their users and clusters by name, and two files
that name a user alike give one zone the other's credential.

What to expect on a zone: at the first run one new pod (the document's mount), with the entry away
for the seconds it takes to start; at a later run, a new document or Caddyfile on the same pod, about
a minute after the step returns.

## `check.sh`

```bash
scripts/trust-anchor/check.sh --did-json <the release's did.json> [--key <PEM public key>]...
    [--manifest <release-manifest.json>]
    [--tcr <resolver URL> --pointer <domain>... [--service-name <name>] [--require-did-verified]]
    [--out <dir>]
```

| Stage | Passes when |
|---|---|
| `served` | the URL the DID resolves to answers 200 as JSON; the same request offered TLS 1.2 at most is refused by the entry itself, with its protocol-version alert (a connection that is lost or cut is not a refusal); the body is the release's `did.json` byte for byte |
| `key` (`--key`) | the release's `did.json` is exactly what `cmd/didweb` writes for that public key at that place |
| `release` (`--manifest`) | the release manifest names the DID as `trustAnchor` and the file's sha256 as its `did.json` asset |
| `linked` (`--tcr`) | every `--pointer` asked is answered and leads to a trust framework; for every framework they lead to, the resolver reports no error, verified the list's credential, and the list names the DID as an active service (with `--service-name`, under that service name; with `--require-did-verified`, under a DID configuration it verified too); every active entry for the DID, whatever its service name, carries the document's URL as its `ServiceSupplyPoint`; and each trust-list credential, read at the `vcUri` the answer names, carries an `expirationDate` that has not passed |

The `linked` stage judges the whole answer, as the project's own reader of a resolver's answer does
(`internal/trainresolve`): one error, one credential the resolver did not verify or one pointer it
did not follow fails the link, wherever else the DID is found.

Two things the resolver's answer does not settle are checked beside it. The resolver verifies a
trust-list credential's proof and the list's hash and does not look at its dates, so `vcVerified` is
true for a list whose credential has expired: the check reads each credential itself, at the `vcUri`
of every endpoint in the answer, and fails the link when one cannot be read, carries no
`expirationDate`, carries one that is not an RFC 3339 date of the calendar, or has passed it; an
answer that leads to no credential read at all fails too. And an entry is the anchor's only when it
points at the document the `served` stage read: an active entry for the DID whose
`ServiceSupplyPoint` is `n/a`, or still an earlier document's URL, fails the link, under whatever
service name it stands. The check does not verify a credential's proof itself; that stays the
resolver's `vcVerified`.

The exit status is the number of failed checks. `WAIT=<seconds>` keeps asking for the served document
(a new one reaches the pod with the kubelet's next sync, not at once). `CACERT` and `CONNECT_TO` are
for an entry that is not on public DNS under a public certificate (kind), and apply to the reads of
the credentials as well; a credential is read over the scheme its `vcUri` names, http or https, and
no redirect is followed.

On the zones, from the repository's root at the release's tag, with the release's assets downloaded
into it. The public key is the one the manifest names (`publicKey`, a path of the repository):

```bash
# after serve.sh
WAIT=180 scripts/trust-anchor/check.sh --did-json did.json \
  --key "$(jq -r .publicKey release-manifest.json)" --manifest release-manifest.json

# after the trust-list entry was merged and the writer applied it: the zone's resolver, by port-forward
kubectl -n ztd-mgmt port-forward deployment/ztd-tcr 8087:8087 &
scripts/trust-anchor/check.sh --did-json did.json --tcr http://127.0.0.1:8087 \
  --pointer zone-a.trust.facis.cloud --pointer zone-b.trust.facis.cloud \
  --service-name release-signing --require-did-verified
```

`check_test.sh` holds the check's own cases: 56 of them against two loopback stand-ins, an HTTPS
server and a resolver that also serves the credentials its answers name, one for each way the
document or the link can be wrong and for each wrong answer the check must not take for a right one
(an entry that accepts TLS 1.2, a TLS 1.2 probe that failed for another reason, an answer that is
right for one pointer and wrong for another, a verified list whose credential has expired, an entry
whose supply point is not the document's URL). It needs
no cluster, and a python3 whose `ssl` module speaks TLS 1.3 (`PYTHON` names one). The
`TRAIN trust lists` job of the CI workflow runs it on every pull request.

## What the link does and does not say

The trust list has one namespace of service identifiers, and the lookup the connector's admission
uses (`internal/trustlist`, `ListsActive`) matches an identifier and its status, not the service's
name. Once listed, the anchor's DID is an active service of the list like a connector's. The entry
carries its own service name, `release-signing`, so that a consumer can tell the two apart; a consumer
that must not take a release key for a peer has to match the service it means. The link also says
nothing about the key being the one the images are signed with: that is the `key` stage, and the
signatures themselves ([Image signing](../../docs/ci-cd.md#image-signing)). The key never leaves its
[key source](../../docs/ci-cd.md#key-source): the document holds public keys only, and the chart
serves only what `cmd/didweb` writes, refusing by name every member beyond it.

The proof of both scripts on kind is [`scripts/verify-trust-anchor`](../verify-trust-anchor/README.md).
