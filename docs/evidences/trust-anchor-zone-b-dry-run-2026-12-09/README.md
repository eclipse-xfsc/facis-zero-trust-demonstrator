# The trust anchor's install step rehearsed on zone B with the document of v0.1.0-rc.4

Dry run of 2026-12-09 on zone B (context `zerotrust-b`, namespace `ztd-train`), between two reads of
the namespace that ended at 22:50:23 and 22:54:14 UTC. The step was run by hand by the zone's
operator from a workstation, with the `did.json` of release `v0.1.0-rc.4` (revision `2e072240`),
and took 66 seconds. Nothing on the zone was created, changed or deleted: the step says so in its
last line, and the two reads are the same line for line.

The question is one the
[kind record](../trust-anchor-kind-2026-12-09/README.md#not-shown-here) left open, "the adoption on
the zone itself": does the real zone accept the install step, `scripts/trust-anchor/serve.sh`, with
the real document? This run answers it for everything short of the write. The document is not served
yet, and ZT-11 is not decided here: what is left is in [Not shown here](#not-shown-here).

Reproduce, with the release's `did.json` downloaded into `<dir>` and `KUBECONFIG` naming zone B's
file alone:

```
KUBE_CONTEXT=zerotrust-b scripts/trust-anchor/serve.sh --did-json <dir>/did.json \
  --values deployment/helm/tspa-public/zones/zone-b.yaml --dry-run
```

## The document

| Shown | Result |
|---|---|
| The file given to the step is the release's | [did.json](did.json): 721 bytes, sha256 `6bebb58e45e62d2e9c1f71ef14cd1a3095106c9974c412227efad0ccd131e41b`, the digest the release records for its `did.json` asset (uploaded 22:48:04 UTC) |
| The release run wrote it | the step "Generate the trust anchor" of the release workflow passed in this release's run, the first release run to reach it |
| It is the document of the key admission enforces | `go run ./cmd/didweb -did tspa.facis.cloud/ztd/release-keys -key <key>`, with the public key zone B's admission provider is given to verify image signatures (`admissionProvider.trust.publicKeys` of `deployment/helm/ztd/zones/zone-b.yaml`), writes the same 721 bytes on the workstation |
| It holds public material only | one verification method (`JsonWebKey2020`, EC P-256), named in `assertionMethod`; no other member |

## What the step found and would do

Its output, whole ([serve.txt](serve.txt)):

```
serve: the entry runs the chart's Caddyfile without a release document; the route /ztd/release-keys/did.json is added
serve: the adoption changes three things on the Deployment and no other: the argument --watch, the document's volume and its mount
serve: release tspa-public in ztd-train of context zerotrust-b; document of did:web:tspa.facis.cloud:ztd:release-keys (721 bytes) at https://tspa.facis.cloud/ztd/release-keys/did.json; adopting the entry created with kubectl
serve: dry runs: the API server accepted 3 objects (2 ConfigMap, 1 Deployment) and stored nothing; Helm rendered the release against the cluster
serve: --dry-run: stopping here; nothing was changed
```

The step stops at the first thing that does not hold, so each line also says that everything before
it held.

| Line | What it shows on zone B |
|---|---|
| reached line 1 | The step's reads passed: the namespace is there; ConfigMap `tspa-did` holds the document of `did:web:tspa.facis.cloud`; the claim that keeps the entry's certificate, `tspa-public-data`, is bound; Service `tspa-public` is there and selects the entry's pods; none of the objects belongs to another Helm release; the entry runs the image the chart would run |
| 1 | The Caddyfile the entry runs is, character for character, what the chart renders from zone B's values without a document; the release adds one route to it |
| 2 | The Deployment the API server would store for the release was compared, value by value, with the one that runs: they differ in the argument `--watch`, the document's volume and its mount, and in nothing else. No field set by hand would be overwritten |
| 3 | The Deployment carries no Helm release's name, so the real run is the adoption of an entry created with `kubectl apply` |
| 4 | Zone B's API server validated and admitted the release's three objects with `dryRun` set, applied server-side under Helm's manager name with conflicts forced, as Helm applies them; Helm's own server-side dry run then rendered the release against the cluster |
| 5 | `--dry-run` stopped the step before the release |

## Nothing was changed

The namespace was read before and after the run with `kubectl get` alone (`deployments`,
`configmaps`, `services`, `ingresses`, `httproutes`, `pods`, and the names of the Helm release
records), printing names, resource versions, generations, pod UIDs and start times.

| Read | Before (22:50:23 UTC) | After (22:54:14 UTC) |
|---|---|---|
| The whole listing, 36 lines | [zone-before.txt](zone-before.txt) | [zone-after.txt](zone-after.txt): no line differs (`diff`) |
| Deployment `tspa-public` | resource version 34936439, generation 4 | the same |
| ConfigMap `tspa-public` (the Caddyfile) | resource version 34936346 | the same |
| ConfigMap `tspa-did` (the root DID document) | resource version 34936023 | the same |
| Service `tspa-public` (the public address) | resource version 27929287 | the same |
| The entry's pod | `tspa-public-7454765894-dmk2t`, started 2 Dec 22:53:55 UTC | the same pod, same UID |
| An object named `release-keys` | none | none |
| A Helm release record of `tspa-public` | none | none |
| `https://tspa.facis.cloud/ztd/release-keys/did.json` from outside | 404 | 404 |

After the run the Deployment's field managers were still the three it had
([deployment-managers-after.txt](deployment-managers-after.txt)): `kubectl-client-side-apply` of
21 Nov, `kubectl-rollout` and `kube-controller-manager` of 2 Dec. No manager `helm` was added, which
is what "stored nothing" means for the server-side apply of line 4. The root document,
`https://tspa.facis.cloud/.well-known/did.json`, answered 200 after the run (it was not read
before).

## Not shown here

- The release itself. The step was stopped before `helm upgrade --install`; the document is not on
  the zone and its URL answers 404. The real run belongs to the zone's change window.
- What only the real run shows: the new pod coming up with the document mounted, and the Service and
  the claim being the objects they were after it. The step reads both itself. The route answering
  from outside is read by `scripts/trust-anchor/check.sh`.
- Steps 2 to 5 of the [activation](../../ci-cd.md#trust-anchor-didweb): the document served, found
  to be the key's and the release's, entered in the trust list and resolved by the zones' resolver.
  Their record decides ZT-11.
- Zone A. The chart has a zone file for zone B alone (`deployment/helm/tspa-public/zones`).
- Another client. The run used kubectl v1.37.2 and Helm v4.3.2 against an API server v1.34.7.
  kubectl and the API server are three minor versions apart, where kubectl supports one; the API
  server accepted every call of the step from this pair, and a run from another pair is not covered.

## Files

| File | What |
|---|---|
| `environment.json` | times, the release and its revision, the document's sha256, versions, the entry's image |
| `did.json` | the release's document, as given to the step |
| `serve.txt` | the step's output |
| `zone-before.txt`, `zone-after.txt` | the namespace's objects before and after: kind, name, resource version, generation and owning Helm release; pods with UID and start time; the names of the Helm release records |
| `deployment-managers-after.txt` | the field managers of Deployment `tspa-public` after the run: manager, operation, time |
