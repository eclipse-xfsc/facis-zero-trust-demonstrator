# TRAIN's public entry

The one door from outside to a zone's TRAIN instance: a Caddy in front of the TSPA, TLS 1.3 only, that
answers a fixed set of public documents and 404 to everything else. This chart holds its
configuration and, when a release document is given, serves the did:web document of the release
signing key ([Trust anchor](../../../docs/ci-cd.md#trust-anchor-didweb)).

| Path | What answers | Source |
|---|---|---|
| `/.well-known/did.json` | the TSPA's own DID document, `did:web:<host>` | the ConfigMap `rootDid.configMap`, served as a file |
| `/tspa-service/tspa/v1/<framework>/trust-list`, `.../vc/trust-list` | a framework's trust list and its credential, `GET` and `HEAD` only | the TSPA, by reverse proxy |
| `/.well-known/did-configuration.json` | the TSPA's DID configuration, `GET` and `HEAD` only | the TSPA, by reverse proxy |
| `/<releaseKeys.path>/did.json` | the release's `did.json`, the document of `did:web:<host>:<path segments>`; only when `releaseKeys.document` is given | the ConfigMap `tspa-public-release-keys`, served as a file |
| anything else, any write | 404 (405 for a write on a served file) | |

## Why a chart

The entry existed before this chart, on zone B only: created with `kubectl apply` on 21 November 2026
and edited in place since. Serving one more document means one more route in its Caddyfile, and the
Caddyfile had no source to change. The chart is that source. With zone B's values and no release
document it renders the Caddyfile the zone ran on 9 December 2026 byte for byte, and with a release
document it adds one `handle` block and nothing else; both are checks of
[`scripts/verify-trust-anchor/verify.sh`](../../../scripts/verify-trust-anchor/README.md).

## What the release holds, and what it leaves alone

| Object | In the release | Why |
|---|---|---|
| ConfigMap `tspa-public` (the Caddyfile) | yes | the routes are the chart's to state |
| Deployment `tspa-public` | yes | it mounts the documents |
| ConfigMap `tspa-public-release-keys` | yes, when a document is given | the release's `did.json`, unchanged |
| Service `tspa-public` | no | it holds the public address; a release that owned it could lose the address |
| PersistentVolumeClaim `persistence.existingClaim` | no | it holds the certificate and the ACME account |
| ConfigMap `rootDid.configMap` | no | the TSPA's DID document, written when the TSPA's key is |
| the entry's NetworkPolicies | no | the zone's network policy, unchanged by a new path on the same port |

The three objects of the release carry `helm.sh/resource-policy: keep`: `helm uninstall` leaves the
entry serving, and no Helm operation deletes it.

## Values

| Value | Meaning |
|---|---|
| `host` | the public host name the entry answers for; the TSPA's did:web host. Required |
| `tspa.service`, `tspa.port` | the TSPA's Service in the release's namespace and its port |
| `tls.acme` | `true`: the certificate comes from ACME (TLS-ALPN challenge on the entry's own port), Caddy's own CA until it does. `false`: Caddy's own CA only (kind). A boolean: the string `"false"`, which a template reads as true, is refused |
| `rootDid.configMap` | the existing ConfigMap with the TSPA's `did.json` |
| `releaseKeys.path` | where the release document is served, `/<path>/did.json`; `ztd/release-keys` |
| `releaseKeys.document` | the release's `did.json`, given with `--set-file`; empty, no such route |
| `persistence.existingClaim` | the existing claim for Caddy's storage |
| `image.repository`, `image.tag`, `image.digest` | Caddy, pulled by digest; the tag names the version for the reader. The repository is given without tag or digest |
| `resources` | the container's requests and limits |

Zone B's values are in `zones/zone-b.yaml`. The release document is never kept in a values file: it
is a release asset, and the copy that is served must be that file.

The image is Docker Hub's Caddy, pulled by digest: the one zone B's entry ran before the chart, kept
so that taking the entry over changes nothing but the route. It is not built in this repository, so
the image scan of the pipeline ([CI/CD](../../../docs/ci-cd.md#the-service-pipeline)) does not cover it.

## The release document

The chart serves only what the release job's `cmd/didweb` writes: the context, the DID, verification
methods that hold `id`, `type`, `controller` and a `publicKeyJwk`, and relationships
(`assertionMethod`, `authentication`, `capabilityInvocation`, `capabilityDelegation`) that name those
methods. Everything else is refused, by name: a document that is not a JSON object, the document of
another DID than `did:web:<host>:<releaseKeys.path>` (a did:web resolver would never read it here), a
document without a verification method, and any member beyond those above, wherever it sits. That is
how a private key cannot be published with the document in any of its forms: a private member of a JWK
(`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`), a `privateKeyJwk`, `privateKeyMultibase` or
`privateKeyPem` beside the public key, a method embedded in a relationship, a symmetric key
(`kty: oct`). A public key without its own value is refused too, since a verifier would find the
method and could check nothing with it: an EC key needs `crv`, `x` and `y`, an OKP key `crv` and `x`,
an RSA key `n` and `e`, each value in base64url (the cases under `ci/refused/`).

What the chart accepts is served as the file it was given: the ConfigMap holds it as given, and Caddy
serves it as a file. That the bytes served are the release's is the `served` stage of
[`scripts/trust-anchor/check.sh`](../../../scripts/trust-anchor/README.md), which compares them.
`releaseKeys.path` cannot lie under `tspa-service` (those paths are the TSPA's) and cannot hold a dot
segment.

Caddy runs with `--watch`: it loads a changed Caddyfile itself and keeps the running configuration
when the new one is not valid. A later document (a new signing key) and a later Caddyfile therefore
reach the running pod without a restart, when the kubelet next syncs the ConfigMap (about a minute).
The pod is replaced only when the Deployment itself changes, as at the first document (its mount):
one replica, `Recreate`, because the certificate's claim is `ReadWriteOnce`, so the entry is away for
the seconds the new pod takes to start.

## Installing

Through [`scripts/trust-anchor/serve.sh`](../../../scripts/trust-anchor/README.md), not with `helm`
by hand and not through `scripts/lifecycle.sh`:

```bash
KUBE_CONTEXT=<zone B's context> scripts/trust-anchor/serve.sh --did-json did.json \
  --values deployment/helm/tspa-public/zones/zone-b.yaml --dry-run
```

The first run on a zone is an adoption of objects that exist. The step reads the zone first and stops,
with nothing written, when a read fails (an object it could not read is not taken for one that is not
there); when the Caddyfile the entry runs is not one the chart rendered (it was changed by hand since:
bring the change into the chart first); when the image is another, or the Deployment differs from the
chart's in a field the release would overwrite (the fields are printed); or when the Service, the
claim or the TSPA's DID document is missing. It then asks the API server for a dry run of the
release's objects, which validates and admits them and stores nothing, and runs Helm with
`--take-ownership` and `--force-conflicts`: the Caddyfile's field belongs to `kubectl patch` on the
zone, and Helm's server-side apply is refused on it otherwise. That refusal is not a clean stop (the
objects without a conflict are written all the same, and a failed revision is left), which is why the
lifecycle step, which has no such flag, is not used here.

After the adoption the chart is what the entry is. A later run applies a changed image, a changed
value or a changed Caddyfile of the chart and says which; it still stops over a Caddyfile that no
revision of the release held, which is an edit by hand.

A namespace with no entry at all needs the Service, the claim and the TSPA's DID document first; the
chart creates none of them, and the step says which is missing.
[`scripts/verify-trust-anchor/as-found.yaml`](../../../scripts/verify-trust-anchor/as-found.yaml)
is the entry as it was found, with the objects beside the release.
