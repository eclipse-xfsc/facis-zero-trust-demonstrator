# TSA policy evaluation

The guard's decisions are taken by Rego policy bundles evaluated in the XFSC TSA policy service. The
guard's IF-05 adapter (the policy evaluator) asks the TSA, the TSA evaluates the bundle that is
active, and every decision names the rule that took it and the bundle revision it was taken under.
Bundles are published as signed OCI artefacts, declared active by pull request, verified against a
pinned trust root before they are loaded, and swapped without restarting anything. A rollback is
the pull request that declares the previous bundle again.

## The component

| | |
|---|---|
| Upstream | [eclipse-xfsc/custom-policy-agent](https://github.com/eclipse-xfsc/custom-policy-agent) ("XFSC Policy Service", the TSA policy service), Apache-2.0 |
| Version | v1.1.4, commit `6c2ed6673ef860e79d027f8b41ebaca932e9d686` (5 November 2026); OPA v0.58.0 inside |
| Image | `node-654e3bca7fbeeed18f81d7c7.ps-xaas.io/tsa/policy:1.1.4@sha256:0275b144e1bb03ded111cdd12e185930fc53d4e8a4f65168feb56a6cc8c25862` (multi-arch index, XFSC's Harbor), pinned in `scripts/tools/pins.env` |
| API used | `POST /policy/{repository}/{group}/{name}/{version}/evaluation` (input in the body, the policy's package object back) and `POST /v1/policy/import` (a signed bundle) |
| Chart | [`deployment/helm/tsa-policy`](https://github.com/eclipse-xfsc/facis-zero-trust-demonstrator/tree/main/deployment/helm/tsa-policy); the upstream chart (`tsa/policy:1.1.4-helm`) assumes MongoDB, the XFSC cache, signer and OCM services, runs as root and pins no digest, so it is not used |

It is the only XFSC component that evaluates Rego for the TSA; `rego-policies` holds example
policies and `trusted-info-hub` exports policy data, neither evaluates.

## How it runs

One pod, `tsa-policy-engine`, one replica (the TSA's in-memory storage is per instance):

| Container | Image | Role |
|---|---|---|
| `nats` (native sidecar) | `nats:2.15.3`, pinned | the TSA's change-event client connects to NATS at start-up; loopback only |
| `git` (native sidecar) | `deployment/docker/tsa-git` (Alpine 3.22, `git-daemon` 2.49.1) | the TSA's in-memory storage clones a Git repository at start-up; this serves it an empty one, on loopback |
| `tsa` | the pinned TSA image | evaluates; listens on `127.0.0.1:8081` only, so import, lock, export and admin are unreachable from outside the pod |
| `bundle` | `deployment/docker/tsa-bundle` (`cmd/tsa-bundle serve`) | verifies and activates bundles, serves the trust root to the TSA, and is the pod's only port: it forwards `POST` of the one evaluation path and nothing else |

The TSA starts with no policy, so until a verified bundle is active every evaluation fails, the
evaluator answers 503 `POL-PDP-UNAVAILABLE` and the guard refuses the request. The pod is ready once
the TSA evaluates a verified revision.

```text
guard ── IF-05 /decision ──▶ policy evaluator ── POST …/evaluation ──▶ tsa-policy-engine:8080 (bundle sidecar)
                             (TSA adapter)                                   │ loopback
                                                                             ▼
                                         registry ◀── fetch + verify ── bundle sidecar ── import ──▶ TSA
```

## The IF-05 adapter

`services/policyevaluator/tsa.go`. With `tsa` in its configuration (guard chart value
`tsa.evaluationURL`), the evaluator keeps its `/decision` interface and caller authentication and
takes the decision from the TSA instead of its built-in rules. It sends the IF-05 input unchanged,
reads the `decision` member of the result and acts on it only if it validates against the IF-05
decision schema itself (a copy embedded in the evaluator, kept identical to
`docs/contracts/if05-policy-decision.v1.schema.json` by a test: member presence, `null`, unique
obligations, lengths and the link's URI format included) and names a rule. Anything else — no answer
within `tsa.timeoutMS` (default 500 ms, refused at 1 s or more since the guard's own bound on the
policy call is 1 s), a TSA error, a result without a decision, a decision outside the schema, no
`rule_id` — is 503 `POL-PDP-UNAVAILABLE`. The adapter logs every decision as
one JSON line: `correlation_id`, `allow`, `rule_id`, `bundle_revision`, `reason_code`; and every
failure with its `correlation_id` and the reason.

## The policy

`policies/tsa/facis/guard/1.0/`: `policy.rego` (package `facis.guard`, the TSA's naming convention
`{group}/{name}/{version}`) and `data.json`, the zone's configuration (`data.config`: audience, host,
Participant callers, scope tenants, withdrawn scopes and, for a tenant's guard, `tenant_members`: each
tenant's member SPIFFE IDs; optionally `grpc_methods`, the gRPC methods the guard serves beside the
REST route, and `presentation`, the scopes that need a credential presentation first and the OID4VP
link the caller is answered with). It is the rule set of the built-in evaluator in Rego:
`m3-report-read` and `m3-report-summary` allow with the substitution obligation,
`m3-tenant-membership` denies a caller that is not a member of the tenant the guard's route names
(`target_tenant`), and any target tenant where no members are configured,
`m3-presentation-required` denies a token carrying a presentation scope with
`POL-PRESENTATION-REQUIRED` and the link, `m3-scope-withdrawn`
denies a scope the zone has withdrawn, `m3-default-deny` denies everything else, a gRPC method
the data does not list included. `policy_test.rego`
holds the membership cases of the built-in evaluator's tests, run in OPA at the TSA's version by the
`TSA policy` workflow (`docker run … "$OPA_IMAGE" test policies/tsa/facis/guard/1.0`); it is not
packed into a bundle.
`decision` is the IF-05 decision; its `bundle_revision` is `data.bundle.revision`, which only the
publisher writes.

## Bundles

A bundle is the TSA's own import format, so the TSA imports it unchanged: a zip of
`policy_bundle.zip` (`metadata.json`, `policy.rego`, `data.json`) and `signature.raw`, an ECDSA P-256
signature over the SHA-256 of `policy_bundle.zip`. It is pushed as an OCI artefact with one layer of
type `application/vnd.facis.tsa.bundle.v1+zip`, and the artefact is signed with cosign. Both
signatures use the repository's signing profile and key ([CI/CD](ci-cd.md#image-signing)): cosign,
key-based, no transparency log, today the interim key `docs/contracts/keys/interim-cosign.pub`. The
workflow signs with the key `SIGNING_KEY_SOURCE` selects ([Key source](ci-cd.md#key-source)).

### Publishing

```sh
COSIGN_KEY=env://COSIGN_INTERIM_KEY COSIGN_PASSWORD=... \
  scripts/supplychain/publish-tsa-bundle.sh policies/tsa/facis/guard/1.0 <revision> \
  ghcr.io/eclipse-xfsc/facis-zero-trust-demonstrator/tsa-policy-bundles docs/contracts/keys/interim-cosign.pub [zone-data.json]
```

It packs the directory (with the zone's `data.json` when given) and writes the revision into the
data, signs it with `cosign sign-blob`, checks that signature against the public key, pushes the
artefact under the tag `<revision>`, signs the artefact by digest, and prints the digest reference.
Use a revision that names the source, such as `git-<commit>`; it appears in every decision. A
revision names one bundle for good: the script refuses to publish under a revision whose tag already
exists in the repository (the CI job uses `git-<commit>`, suffixed with the zone's name).

The workflow takes a zone's name, not a path. `zone-a` and `zone-b` select
`policies/tsa/zones/<zone>.json` as the run's commit holds it, which on `main` has been reviewed,
and `none` keeps the policy directory's own data. Every field of that file is published with the
bundle, so a path chosen by whoever starts the run could have published a file of the runner.
`scripts/supplychain/tsa-zone-data.sh` reads the file from the commit, before the registry login,
and refuses any other name, a file that is not committed, and one that holds anything beside
`config`. No zone's file is committed yet, so until one is, only `none` publishes.

### Activating, governed by Git

The active bundle is a value of the zone's `tsa-policy` release:

```yaml
bundle:
  ref: ghcr.io/eclipse-xfsc/facis-zero-trust-demonstrator/tsa-policy-bundles@sha256:…
  revision: git-1a2b3c4d5e6f
```

A policy change is therefore two reviewed changes: the pull request that changes `policies/tsa/`,
and, once the bundle is published, the pull request that declares its reference for the zone.
Syncing the values (the zone's install, or GitOps) changes only the `tsa-policy-bundle` ConfigMap;
the chart puts no checksum of it on the pod, and the chart gate fails if declaring another bundle
would change anything in the pod template. The kubelet refreshes the mounted declaration (within
about a minute), and the sidecar, polling every `bundle.pollSeconds`:

1. does nothing if the declared reference and revision are the active pair;
2. refuses a revision the ledger records under another reference (a revision names one bundle for
   good), and a declaration that failed after import in the last 5 minutes;
3. fetches the declared reference — only a digest reference under `bundle.repository` — and
   verifies its cosign signature by the trust root (the admission verifier's code,
   `internal/cosignverify`), then reads the manifest and its single bundle layer by digest;
4. verifies the bundle (`internal/tsabundle`): exactly the two entries the TSA imports, the bundle
   signature by the trust root, `metadata.json` first and naming the pod-local trust-root URL, the
   configured policy and the declared revision as its version, nothing beside `policy.rego` and
   `data.json` (no `data-config.json`, which would make the TSA fetch data from wherever it names),
   and `data.bundle.revision` equal to the declared revision;
5. only then imports it into the TSA, which checks the bundle signature again with the key it
   fetches from the sidecar (`http://127.0.0.1:8080/trust-root.json`, the trust root as a JWK set);
6. evaluates an empty input under the new revision's key; if the answer names the declared
   revision, it switches the key it forwards evaluations to — the activation, one atomic step — and
   logs `bundle activated` with the reference, the revision and the previous revision.

Each revision is stored in the TSA under its own key, `/policy/policies/facis/guard/<revision>`,
beside the active one; the adapters keep calling the configured path (`…/guard/1.0/evaluation`) and
the sidecar forwards it to the active revision's key. Replacing a policy in place is avoided on
purpose: the TSA (v1.1.4) drops its policy cache through a change notification that is lost when the
import request ends first, so a replaced policy can keep answering indefinitely. The proof on kind
showed it: with in-place replacement a refused candidate kept answering after the previous bundle
had been imported again. With one key per revision a new key has no cache entry, and nothing that
was not switched to is ever forwarded to.

Independently of the declaration — also while it cannot be read, or a fetch is slow — the sidecar
checks every poll that the active revision still answers under its key; after three unanswered
probes in a row (the TSA restarted empty) it imports the active bundle again from its state
directory. Readiness is that check's result.

The sidecar's ledger (`/var/lib/tsa-bundle`, an emptyDir that survives a restart of the sidecar
container) records every revision ever imported with its reference, the declarations that failed
and when, and the bundles of the revisions it keeps. A sidecar that starts without a ledger records
every key the TSA already holds as taken. The TSA has no delete: beyond the active, the previous and
the two most recent other revisions, older keys are locked in the TSA (no longer evaluable) and stay
in the ledger, so their revisions remain taken; a TSA restart frees them, after which only the
active revision is imported again.

The gate passes an answer on only if its decision names the active revision: a policy that answers
the probe correctly but real input under another revision is refused with 503, never forwarded.

Any failure is logged as `bundle refused` with the reason and the revision still active, and the
active revision keeps serving throughout: a bundle refused before import never reaches the TSA, one
refused after import (a correctly signed bundle whose Rego does not answer with its own revision)
stays under its own key and is never forwarded to. Each decision is taken entirely under one
revision, and says which.

### Rolling back

Declare the previous reference and revision again (revert the declaring pull request) and sync. The
previous bundle is verified like any other, imported under its key again and switched to, without a
restart. Bundles are never
deleted from the registry, so every revision ever declared can be restored and audited. Which
revision was active when is in Git (what was declared) and in the sidecar's and evaluator's logs
(what was activated and used).

If the TSA container restarts it comes back empty; the health check notices it within three polls
and imports the active bundle again, and decisions fail closed in between.

### Trust root

`trustRoot` in the chart values, by default the interim key (the chart gate checks the default is
`docs/contracts/keys/interim-cosign.pub`). One key: the TSA verifies with the first key it is served.
Rotation is a new trust root and re-signed bundles; replacing the interim key with the client's key
follows the rest of the signing chain.

The TSA's own import check is not a trust root: it fetches the key from the URL inside the bundle,
from any host. That is why nothing but the sidecar can reach the import endpoint, and why the sidecar
accepts only bundles that name its own loopback URL.

## Gatekeeper

OPA Gatekeeper enforces a Rego policy at admission: when somebody creates a pod, the API server asks
Gatekeeper, and Gatekeeper runs the policy. This section is how that policy comes from the TSA.

```text
signed bundle ──▶ bundle sidecar ── verify, import ──▶ TSA        (release tsa-admission, policy facis/admission)
                        ▲                               │ GET /v1/policies (loopback)
                        └─ source, as the TSA holds it ─┘
                        │ GET …/source
                  tsa-policy-gatekeeper (the loader) ── ConstraintTemplate + constraint ──▶ Gatekeeper
```

The policy is `policies/tsa/facis/admission/1.0`: no privileged container, no namespace or path of the
node, and, where the zone's data asks for it (`config.require_run_as_non_root`), no container that may
run as root. It is published, signed, declared, verified and rolled back like the guard's, by a second
release of the chart with `policy.name: admission` and `gatekeeper.enabled: true`, in a namespace of its
own.

It comes on top of the image and naming policies of [`deployment/admission`](../deployment/admission/README.md)
and changes none of them: those are installed with Gatekeeper itself, before a zone has a TSA, and stay in
force without one.

What is new is the loader (`tsa-bundle gatekeeper`, the same image). Every `gatekeeper.pollSeconds` it:

1. asks the TSA pod for the active policy. The sidecar reads the Rego and the data from the TSA, and
   hands them out only while they are what the signed bundle holds;
2. makes one ConstraintTemplate of them. Gatekeeper lets a template read no data document, so the
   bundle's data goes into the module as the rule `tsa_data`, and `data.bundle` and `data.config` read
   that rule instead; nothing else of the policy changes, and a policy that reads `data` in any other
   way is refused. Policy and data therefore change in Gatekeeper in one step;
3. tries a policy it has not loaded yet as a candidate, the same template under the kind
   `<Kind>Candidate`, which has no constraint and so decides nothing. Only when Gatekeeper's webhook
   pods report no error on it does it go on;
4. writes the template and one constraint (`gatekeeper.constraint`: which objects, and what a
   violation does, `deny` in the chart), each with the whole of its specification, so a field changed or
   added by hand is taken back;
5. waits until `gatekeeper.webhooks` webhook pods report that they enforce exactly that. Only then is
   the loader ready, and the revision logged as `policy loaded`.

The loader keeps the policy it loaded in its own memory and nowhere else. It reads nothing back from the
cluster: what a template there says of itself, whoever may write templates can have written. A policy
is the TSA's only when this loader read it from the TSA.

The template is annotated with the bundle and the revision, and every refusal names the revision:

```text
admission webhook "validation.gatekeeper.sh" denied the request: [tsa-facis-admission]
ADM-PRIVILEGED: container "app" is privileged (policy facis/admission, revision git-1a2b3c4d5e6f)
```

**While the loader knows of no policy of the TSA that Gatekeeper confirmed, it blocks.** It writes a
template of its own under the policy's kind, with nothing of a bundle in it, and the same constraint
with the action `deny`: every object the constraint selects is refused, and no other object is touched.
The block is the first thing a loader writes when it starts, before it asks the TSA, over whatever
template the cluster holds then. The one thing it writes over its block is the policy the TSA has
active, once Gatekeeper has taken that policy as a candidate. The block refuses through the constraint,
as a policy does, and always with the action `deny`: `gatekeeper.constraint.enforcementAction` says
what a violation of the TSA's policy does, and the block is no policy to try out. With `dryrun`, `warn`
or `scoped` there the policy does what that action says, and the block still refuses, without the
actions per enforcement point of `scoped`, at every start of the loader and whenever no verified policy
is in force. The loader writes the block's template first and its constraint next: under such an action
the block refuses from the second write on, and a block of which only the template is written reports,
as the policy did. A policy's constraint is written only once the API has taken that policy's template,
so the loader never writes an action that only reports over its block: a block that refuses goes on
refusing until a policy's template has taken its place.

To try a policy out, name in the constraint's `match` only namespaces where a refusal does no harm.
`match` is also all the block covers: a namespace taken out of it is decided by neither the policy nor
the block. There is one constraint per cluster and policy, so a policy cannot be tried in some
namespaces while it is enforced in others.

```text
admission webhook "validation.gatekeeper.sh" denied the request: [tsa-facis-admission]
ADM-NO-POLICY: no verified policy of the TSA policy service is in force (policy facis/admission, revision none)
```

The template then names `none` as its revision and the loader is not ready. It logs `started blocking`
at its start, and `admissions blocked` once, with the reason, when a policy fails to come into force. The
loader stops blocking when the policy the TSA has active is confirmed in force; the block's template is
gone earlier, when that policy is written over it.

**When something fails:**

| What | Effect |
|---|---|
| the bundle is not signed by the trust root | neither the TSA nor Gatekeeper gets it; the TSA keeps the revision before active, and the loader stays ready on it |
| the TSA does not answer, or answers with no policy or with another policy's, and this loader has loaded a policy | Gatekeeper keeps enforcing that policy, the last one the TSA was known to have active; the loader is not ready, and goes on writing it, so a change made by hand is still taken back |
| the same, and this loader has loaded none: at its start, whatever the cluster holds, or while it blocks | it blocks |
| a loader is started, with the TSA there | it writes the block first, over the template the cluster holds, whoever wrote it, and then asks the TSA. It gives Gatekeeper the TSA's policy as a candidate, and writes it over the block once Gatekeeper has taken it. Until then the block decides, however long that takes: after a minute without Gatekeeper's answer the loader says why it goes on blocking, and tries again |
| the loader can make no template of the policy the TSA has active, for example because it reads `data` in another way | nothing of it is written; the loader blocks, and tries again at every poll |
| Gatekeeper refuses a policy the TSA accepted (a function it does not allow) | only the candidate was it; the loader blocks, and that bundle is tried again after five minutes |
| Gatekeeper takes the candidate and then does not confirm the policy in force within a minute, or the Kubernetes API fails on it | the block is written over it, and that bundle is tried again after five minutes. The revision before is not written back: it is no longer what the TSA has active |
| the loader is stopped in that minute | the new policy stays, unconfirmed, until a loader runs again: nothing else changes it. That loader writes its block first, asks the TSA, and loads its policy or goes on blocking |
| Gatekeeper or the Kubernetes API gives no answer on a candidate | not a refusal: the loader blocks, and tries again at the next poll |
| Gatekeeper stops confirming the policy this loader loaded while the TSA still has it active, for example because a webhook pod is being replaced | the policy stays; after a minute without the reports the loader is not ready, until it is confirmed again |
| Gatekeeper reports an error on the policy this loader loaded, for example after an upgrade that no longer compiles it | Gatekeeper enforces nothing of it then: the loader blocks, whether the TSA names that policy or does not say which it has active |
| the Kubernetes API does not take the block, or Gatekeeper does not confirm it | of the block's two objects, the one the API did not take stays as it was, and a webhook pod that has not taken the block yet decides by what it had; the loader is not ready, says `the block is not confirmed in force`, and writes the block again at every poll. At its start it says `the block of the loader's start is not written`, and asks the TSA nothing until the block is written. A constraint whose kind Gatekeeper has not made yet is no such failure: nothing is enforced without it, and the loader writes it a moment later. The two writes of a block are made whatever the other answered. Where the constraint in the cluster does not deny, a block of which the API took only the template refuses nothing until the constraint is written too; one of which it took only the constraint leaves the template of before, which denies from then on |

What blocking costs: a TSA that does not answer a loader that has just started, or a published policy
that Gatekeeper cannot take, stops every admission the constraint selects until the TSA answers or the
revision before is declared again. So does an error Gatekeeper reports on the loaded policy while the
TSA does not answer: the loader holds no policy after it, and blocks until the TSA answers, even when
Gatekeeper is well again. Pods that already run are not affected. The loader is one pod, and every
start of it costs a block as well: from its first write until the TSA's policy is in force again. That
is a moment when Gatekeeper already knows that policy as a candidate and `gatekeeper.webhooks` of its
webhook pods report it. It lasts for as long as the TSA is away, or as one of those pods is: a loader
replaced in the same node drain as a webhook pod blocks until that pod is back. If the candidate still
counts the report of the pod that left, the policy is written over the block. Unless `gatekeeper.webhooks`
webhook pods report it within a minute, it is not confirmed in force and the block is back: that loader
tries the policy again five minutes later.

The TSA answers on the same objects for anyone who may ask it (`callers`): `decision.allow`, and the
same `violations` as Gatekeeper's refusal.

Before the loader has started for the first time nothing of this is in force, the block included:
install it before the workloads it is for. Gatekeeper's webhook pods take what the loader writes one
by one, a moment after it is written, the block as well: for those seconds a pod still decides by what
it had before, which at a first install is nothing. That delay is Gatekeeper's own, and the loader
cannot close it.

The loader's account can create and change its own three objects, by name; it can read none of them,
and nothing else. Whoever may write templates can change the template in force, the policy and the
block alike; the loader writes its own back at the next poll, and takes nothing from what it finds.

A new policy is written over the one before, in the same template, so in the minute it waits to be confirmed
a webhook pod may already enforce it: by then it is signed, active in the TSA and accepted as a candidate.
Written over a block, the policy takes the block's place when its template is written, not when it is
confirmed. From then on the policy refuses: with the block's `deny` until its own constraint is written
a moment later, and after that it does what the configured action says, which with `dryrun` or `warn` is
to refuse nothing, also in the minute before the policy is confirmed.

What the loader does not see: Gatekeeper compiles a candidate and does not run it, so a policy that
compiles and then fails on an object is loaded, and denies that object; the loader trusts the TSA pod it asks, and checks no signature again, so that
answer is as good as the network policy and the mesh in front of the pod; and Gatekeeper's own
configuration (the webhook, its excluded namespaces) is not the loader's to keep.

The workflow's publish job publishes the guard's bundle only; the admission policy's is published with
the script above.

## Proof

`scripts/verify-tsa-policy/verify.sh` runs it on a throwaway kind cluster — the TSA pod from this
chart with the pinned TSA and NATS images, the guard chart's evaluator in TSA mode, a local registry,
bundles published with `publish-tsa-bundle.sh` and an ephemeral key:

1. under v1 an entitled summary request is allowed (`m3-report-summary`, v1);
2. v2, which withdraws the summary scope, is declared: the same request is denied
   (`m3-scope-withdrawn`, v2) and no pod was replaced or restarted;
3. an unsigned bundle, one signed by another key, v2 with its policy altered after signing (with a
   valid artefact signature) and a correctly signed v4 whose Rego answers with revision v2 are each
   refused, and v2 keeps serving;
4. v1 is declared again: allowed under v1, still without a restart;
5. every decision the evaluator answered is in its log with the same `rule_id` and
   `bundle_revision`.

Requests are sent to the evaluator as the guard sends them, with the guard's identity in the
`X-Forwarded-Client-Cert` header its mesh sidecar would set. No mesh, token store or connector is
installed, so the guard's own token path, mTLS and the TSA pod's AuthorizationPolicy are not part of
this proof. `go test ./internal/tsabundle ./services/policyevaluator` covers the refusals one by one
and the adapter's fail-closed answers, including a TSA slower than the bound.

The records of the last run are in [`evidences/tsa-policy/`](evidences/tsa-policy/README.md).

`scripts/verify-tsa-policy/admission.sh` is the proof of the Gatekeeper part, on a kind cluster of its
own: workloads really submitted to the API server before the policy is loaded, under two revisions,
after a rollback and after most of the failures above, each with the TSA's own decision on the same
object. It runs with the chart's `deny`. Under another action, what the loader writes is shown by
`go test ./internal/gatekeeperload`; what Gatekeeper then does with it is not part of this proof. Its
record, which names what the run does not show, is
[`evidences/gatekeeper-tsa-policy-kind-2026-12-30/`](evidences/gatekeeper-tsa-policy-kind-2026-12-30/README.md),
and the Annex row ZT-36 is decided from it.

```sh
BIN=<dir with a linux cosign and istio-crds/> scripts/verify-tsa-policy/verify.sh   # writes .dev/tsa-policy-evidence/
BIN=<the same, and the Gatekeeper chart> scripts/verify-tsa-policy/admission.sh     # writes .dev/tsa-admission-evidence/
```

## Not here yet

- The TSA, NATS and git images must be mirrored (TSA and NATS, unchanged digests) or built (git,
  bundle) and signed by the release pipeline before an admission-labelled namespace admits them; the
  upstream TSA image is built with Go 1.24.2 on Alpine 3.19 and its scan result is not yet known.
- A zone's `data.json` and the first bundle are published and declared in the live rollout.
- One replica: two would each hold their own active revision.
