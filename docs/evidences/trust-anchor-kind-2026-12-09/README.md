# The image-signing trust anchor served and linked, on kind

Run of 2026-12-09, 14:39 to 14:44 UTC, on a workstation: one kind cluster (`kindest/node` v1.37.0,
one node, kind v0.33.0) created by the run and deleted at its end, Helm v4.3.2. Commit `e5ba6d92`
(tree clean). 64 checks, none failed ([verdict.txt](verdict.txt)).

The question is ZT-11's: the trust anchor of the image signatures provided via did:web and linked over
TRAIN ([Trust anchor](../../ci-cd.md#trust-anchor-didweb)). This run proves the mechanism that makes
both true, with a document generated for the run. It does not prove them on the zones: no release
carries a `did.json` yet, and what is left is in [Not shown here](#not-shown-here).

Reproduce:

```
scripts/verify-trust-anchor/verify.sh --out .dev/verify-trust-anchor
```

## What ran

| Part | What it does |
|---|---|
| check | the cases of `scripts/trust-anchor/check.sh` itself, `scripts/trust-anchor/check_test.sh`: 31 against two loopback stand-ins ([check-cases.txt](check-cases.txt)) |
| chart | `deployment/helm/tspa-public` rendered without a cluster: against the entry as found, against zone B's Caddyfile, with a document, and with thirteen inputs it must refuse |
| as found | TRAIN's public entry as it was read from zone B that morning (`scripts/verify-trust-anchor/as-found.yaml`), applied with `kubectl apply`, its Caddyfile then changed with `kubectl patch` and its pod restarted with `kubectl rollout restart`, as the zone's was; a TSPA stand-in behind it, its trust list written by the reconciler from the repository's file under kind names |
| before | every public document and every refusal of the entry, recorded ([documents-before.txt](documents-before.txt)) |
| serve | `scripts/trust-anchor/serve.sh` six times where it must not write, then the adoption ([serve.txt](serve.txt)) |
| after | the same reads again ([documents-after.txt](documents-after.txt)), the objects beside the release, the document as served ([did.json](did.json), [served.headers](served.headers)) |
| linked | the DID entered in the trust list as an entry of the file, `scripts/trust-anchor/check.sh` through the resolver stand-in ([resolve.json](resolve.json)), and seven ways the check must fail |
| later | a second key's document, an edit by hand followed by a Helm run the API server refuses, an uninstall, a change of the chart's Caddyfile |

## Result

| Shown | Result |
|---|---|
| The check's own cases pass: each way the document or the link can be wrong fails its stage, and no wrong answer is taken for a right one (an entry that accepts TLS 1.2, a TLS 1.2 probe that failed for another reason, an answer right for one pointer and wrong for another) | PASS (31 cases, one check) |
| The chart is the entry: without a document it renders the Caddyfile of the entry as found, and with zone B's values the Caddyfile zone B ran that morning (sha256 `c6ac0a20c421f56a…`, 782 bytes) | PASS (2) |
| With a document it adds one route and nothing is taken out; the ConfigMap holds the file byte for byte (713 bytes) | PASS (2) |
| It refuses another DID's document; a private key in four places (a private member of the JWK, `privateKeyJwk` beside the public key, a method embedded in a relationship, a member the release's document does not have) and a key that is not a public key; a file that is not JSON; a document without a verification method; values without a host; a path under the TSPA's own; a path with a dot segment; `tls.acme` given as a string; an image repository given with its tag | PASS (13) |
| Before: the anchor's URL answers 404 and the check fails on it, while the document is still found to be the key's | PASS (2) |
| The install step writes nothing over a Caddyfile changed by hand (the difference is printed), over a Deployment changed by hand (a memory limit raised: that one field is named), when the read of the Deployment fails (it is not taken for a first install), with several kubeconfig files, for another DID's document (the chart's reason is printed), and in its dry run, which the API server accepts | PASS (6) |
| The adoption: one Helm release, revision 1, over objects created with `kubectl`; one new pod, never restarted; the Caddyfile's field passes from `kubectl patch` to Helm | PASS (3) |
| The Service, the claim, the Deployment and the TSPA's DID document are the same objects; the Service keeps its addresses; the TSPA's document was not written; the certificate served is the same | PASS (4) |
| Every public document answers as before, byte for byte, and every refusal is the same: the two files differ in nothing | PASS |
| The release's document is served at the URL its DID resolves to, byte for byte, as `application/json`, on an entry that refuses TLS 1.2; `HEAD` answers, `POST` is refused (405); eight neighbouring paths answer 404 | PASS (3) |
| Served but not listed: the check fails on the link alone | PASS |
| Listed through the reconciler: the whole check passes, the service `release-signing` asked for by name, and the resolver's entry names the DID, that service and the document's URL | PASS (3) |
| The check fails when another service name is asked for, with the framework's DID check required (the stand-in verifies none), with an unverified credential, with the entry suspended, with another key, with a document one byte off and with a manifest that names no trust anchor | PASS (7) |
| A new key's document is revision 2 and is served by the same pod, not restarted, 80 s later; the old document then fails the check | PASS (3) |
| A Caddyfile written in place is loaded by the running pod; Helm without `--force-conflicts` is refused on the field `kubectl patch` owns; the step run after it ends with the document served, on the same pod | PASS (4) |
| After `helm uninstall` the entry still serves both documents from the same pod, and the step installs the release again over the kept objects | PASS (2) |
| A Caddyfile the chart renders differently (the document's path moved in the values) is applied by the step, which finds the running one in the release's last revision and does not take it for an edit by hand; the document is served at the new place and the old path answers 404 | PASS (2) |

The other five rows of [verdict.txt](verdict.txt) are the set-up being what it claims: the entry as
found with the zone's field managers, what it answers before, and three of the reconciler's writes.

## Stand-ins

The TSPA is `scripts/train-publish/fake_tspa.py`, run as a pod behind the entry; it has no DID
configuration, so `/.well-known/did-configuration.json` answers 404 through the entry before and after
(on the zone it answers 200). The resolver is `scripts/train-resolve/fake_tcr.py`: it reads that
TSPA's list, takes the zones' pointers from its arguments and verifies nothing, so `didVerified` is
false in [resolve.json](resolve.json) and the check with `--require-did-verified` fails, as recorded.
The signing key was generated for the run and discarded; the document is what `cmd/didweb` writes for
it, as the release job writes the real one. The certificate is from Caddy's own CA, and the entry is
reached through a port-forward under its own name. The check's own cases run against two stand-ins
`check_test.sh` writes for itself, on 127.0.0.1: an HTTPS server with one document and a resolver
that answers with stored answers.

## Not shown here

- The document of a real release served on the zone, and the zones' resolver finding the DID under a
  verified framework DID and credential: steps 2 to 5 of the
  [activation](../../ci-cd.md#trust-anchor-didweb). Their record is the output of
  `scripts/trust-anchor/check.sh --out` with `--key`, `--manifest`, `--tcr`, `--service-name` and
  `--require-did-verified` on the zones; that record, not this one, decides ZT-11.
- The adoption on the zone itself. What this run holds for it: the fixture is the zone's entry as
  read that morning, the chart renders the zone's Caddyfile byte for byte, and the step compares the
  Caddyfile and the Deployment again on the zone before it writes.
- A real resolver's wrong answers. The ways the link can be wrong beyond the stand-in's (an error for
  one pointer, a second framework that does not list the DID, a result that is missing) are stored
  answers of `check_test.sh`, shaped as `internal/trainresolve` reads the resolver's API.
- The certificate's issuance over ACME and the public address: the release leaves the claim and the
  Service that hold them alone.

## Files

| File | What |
|---|---|
| `verdict.txt` | one line per check |
| `environment.json` | times, commit, versions, images, the DID and the document's sha256 |
| `check-cases.txt` | the output of `check_test.sh`: one line per case of the check |
| `documents-before.txt`, `documents-after.txt` | status and sha256 of each public document, status of each refusal, before and after the adoption |
| `serve.txt` | the install step's output at the adoption |
| `did.json`, `served.headers` | the release's document, and the headers it was served with |
| `resolve.json` | the resolver's answer for the linked DID, from both zones' pointers |
