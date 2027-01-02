# The image-signing trust anchor, proven on kind

`verify.sh` proves the mechanism of [Trust anchor](../../docs/ci-cd.md#trust-anchor-didweb) end to
end on a kind cluster it makes: TRAIN's public entry, set up as it was found on zone B, is taken
over by the chart [`deployment/helm/tspa-public`](../../deployment/helm/tspa-public/README.md) and
serves a release's `did.json`; [`scripts/trust-anchor/check.sh`](../trust-anchor/README.md) finds the
document served and the DID linked, and fails for each way either can be wrong.

```bash
scripts/verify-trust-anchor/verify.sh --out <dir>     # CLUSTER=<name> to name the cluster, KEEP=1 to keep it
```

A cluster of that name that exists already is not touched: the run stops, unless `REUSE=1` says to run
in it (its namespace `ztd-train` is then made anew). A cluster the run did not make is never deleted:
the cluster is made before anything else, the run counts it as its own only once kind has created
it, and it stops when kind cannot list the clusters. `cluster_test.sh` holds these cases against a
kind stand-in that records what the run asks of it; it makes no cluster.

It needs kind, kubectl, helm (v4), jq, curl, openssl, go and python3, and for the check's own cases
a python3 whose `ssl` module speaks TLS 1.3 (`PYTHON` names one). It takes about five minutes, a good
part of them waiting for the kubelet to hand a changed ConfigMap to the running pod.

## What it shows

| Part | Shown |
|---|---|
| check | the cases of `check.sh` itself, `scripts/trust-anchor/check_test.sh`, on loopback stand-ins; their output is kept in the record |
| chart | without a document the chart renders the Caddyfile of the entry as found; with zone B's values, the Caddyfile zone B ran on 9 December 2026 (by its sha256); with a document, one more route and nothing taken out; the document in the ConfigMap is the file byte for byte; thirteen refusals (another DID's document, a private key member, a private key beside the public one, a method embedded in a relationship, a member the release's document does not have, a key that is not a public key, not JSON, no verification method, no host, a path under the TSPA's, a dot segment, `tls.acme` as a string, an image repository with its tag) |
| as found | `as-found.yaml` applied with `kubectl apply`, its Caddyfile then written with `kubectl patch` and its pod restarted with `kubectl rollout restart`: the same field managers the zone's entry has |
| before | what the entry answers and refuses, recorded; the anchor's URL answers 404 and the check fails |
| serve | `serve.sh` stops, with nothing written, over a Caddyfile changed by hand, over a Deployment changed by hand (a memory limit raised: the field is named), over a read of the Deployment that fails (not taken for a first install), over another DID's document (with the chart's reason) and over several kubeconfig files; its dry run is accepted by the API server and writes nothing; the adoption reaches revision 1 |
| after | the Service, the claim, the Deployment and the TSPA's DID document are the same objects, with the same addresses; the certificate is the same; every public document answers as before, byte for byte, and every refusal is the same; the release's document is served byte for byte as JSON, and eight neighbouring paths answer 404 |
| linked | served but not listed fails on the link alone; after the reconciler wrote the entry the whole check passes, the service asked for by name; it fails when another service name is asked for, with the framework's DID check required (the stand-in verifies none), with an unverified credential, with the entry suspended, with another key, with a document one byte off and with a manifest that names no trust anchor |
| later | a new key's document is a second revision served by the same pod, not restarted; a Caddyfile written in place is loaded by the running pod; Helm without `--force-conflicts` is refused on the field `kubectl patch` owns, and the step run after it ends with the document served; `helm uninstall` leaves the entry serving, and the step installs the release again over the kept objects; the document's path moved in the values, which changes the chart's Caddyfile, is applied by the step and served at the new place |

## What stands in for what

| On the zone | On kind |
|---|---|
| the TSPA | `scripts/train-publish/fake_tspa.py` as a pod behind the entry; it has no DID configuration, so that path answers 404 before and after |
| the framework's trust-list file and the writer | the repository's file under kind names, applied with `scripts/train-trust-list/reconcile.sh` |
| the resolver | `scripts/train-resolve/fake_tcr.py`, which reads that TSPA's list, resolves the pointers from its arguments and verifies nothing (`didVerified` is always false) |
| the release's signing key and `did.json` | a P-256 key generated for the run, and the document `cmd/didweb` writes for it, as the release job does |
| the public certificate (ACME) | Caddy's own CA; the entry is reached through a port-forward under its own name |
| the load balancer's public address | a pending `LoadBalancer` Service with a documentation address |

## What it does not show

- The real resolver verifying the framework's DID and the list's credential for this entry: that is
  step 5 of the activation, on the zones.
- The certificate's issuance over ACME and the reachability of the public address: the entry on the
  zone has both already, and the release does not touch the Service or the claim that hold them.
- The release job writing `did.json` (`SIGNING_DID_WEB` set): the proof runs `cmd/didweb` itself.
- That the image signatures verify under the key in the document: the `key` stage ties the document to
  a public key, and [Image signing](../../docs/ci-cd.md#image-signing) ties the signatures to it.

`as-found.yaml` is the entry as it was read from zone B on 9 December 2026, changed for kind (the
host name, no ACME issuer, a documentation address); it is the fixture the chart is compared with,
and the only description in the repository of the objects that stay beside the release.

The record of the run of 9 December 2026 is in
[`docs/evidences/trust-anchor-kind-2026-12-09`](../../docs/evidences/trust-anchor-kind-2026-12-09/README.md).
