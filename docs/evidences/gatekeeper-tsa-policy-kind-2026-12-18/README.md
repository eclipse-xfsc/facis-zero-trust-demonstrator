# Gatekeeper enforcing the policy the TSA policy service holds

Run of 2026-12-18, 00:45:58 to 00:57:42 UTC, of `scripts/verify-tsa-policy/admission.sh` on a throwaway kind
cluster (one node, arm64), on commit `dd46e1710f7f510c302c2fd08024207b7e317744` with a clean tree. The files are the
script's output, unchanged.

```bash
BIN=<a linux cosign, istio-crds/ and the Gatekeeper chart> scripts/verify-tsa-policy/admission.sh --out <dir>
```

## What ZT-36 asks

Gatekeeper loads a Rego policy package through the XFSC TSA policy service and enforces it, and a workload
that violates the policy is denied at admission. The run uses the pinned TSA and Gatekeeper images, and policy
packages signed and published with the repository's own script to a local registry.

A **denial** counts only when it is Gatekeeper's, by this policy's constraint, under the revision in force, and
for exactly the violations the TSA names when it is asked about the same object. An **admission** counts
only when the API server created the object. Every attempt, with both answers, is one line of
[attempts.jsonl](attempts.jsonl).

That the policy came **through the TSA** rests on four things in the record, read together: the sidecar's log of each
package it verified and activated, the loader's log of what it loaded, the policy the TSA served beside the
template on the cluster, and the API server's note of the name under which that template and the constraint were
written (`managedFields`): the loader's alone. A client chooses that name itself, so it is no proof by itself.

The row is decided from this record:

```bash
BDD_MODE=cluster BDD_TARGET=kind-records BDD_RUN_ID=<run> \
  BDD_GATEKEEPER_TSA_RECORD="$PWD/docs/evidences/gatekeeper-tsa-policy-kind-2026-12-18" \
  go test -count=1 ./internal/bdd -run TestFeatures -godog.tags='@ZT-36'
```

## Result

All 53 checks passed ([verdict.txt](verdict.txt)).

| Stage | What was seen |
|---|---|
| before the policy is loaded | a privileged pod is admitted: nothing else on the cluster refuses it |
| v1 loaded from the TSA | the privileged pod and Deployment, the pod on the node's network and the one with a path of the node are denied; the compliant pod is admitted, and so is one that may run as root, which v1 allows |
| the same privileged pod in a namespace without the admission label | admitted: Gatekeeper is not asked there |
| v2 published and declared | the pod that may run as root is now denied too, and no pod of the TSA, the loader or Gatekeeper was replaced or restarted |
| a package signed by another key | refused before the TSA; Gatekeeper stays on v2 |
| the TSA stopped | Gatekeeper goes on enforcing v2, and the loader says it is no longer current; an exclusion of every namespace, added to the constraint by hand, is taken out again all the same |
| v5 declared, which Gatekeeper takes as a candidate; then no pod of Gatekeeper can report the template in force with it (the API server refuses those reports), and the loader is stopped while it waits | v5 is in the template, unconfirmed, and the template names v2 as the last one confirmed; no loader runs |
| the TSA stopped as well, and only then a loader started | it finds v2 on the cluster as the last one confirmed and writes it back in the same second, while the TSA has no pod and does not answer it: both webhook pods report v2's template, and the pod that v5 would admit is denied under v2; the loader is not ready |
| the TSA started again, with v5 active | the same loader tries v5, which is not confirmed within the minute this time either; v2 is written back and is in force: a pod that the TSA, on v5, allows is denied under v2; the loader is not ready until v2 is declared again |
| a package the TSA accepts and Gatekeeper refuses (it calls `http.send`) | it stays a candidate, a template without a constraint: the template in force is not written to, v2 stays in force, and the loader is not ready; the same for a loader started anew, and after both Gatekeeper webhook pods were replaced |
| v1 declared again | v1 is in force again |
| the constraint changed by hand to `dryrun`, and then given an exclusion of every namespace | both taken back |
| the loader's account | may change its own two templates and its constraint, and nothing else |

The transition, by the times in the record (UTC): the first loader wrote v5 at 00:52:42
(`template-unconfirmed.json`); it was stopped, and then the TSA, of which the API server listed no pod right before the
next loader was started (`tsa-pods-gone.json`); that loader found v2 at 00:52:47.862 and the template was v2's again at
00:52:47 (`template-without-tsa.json`, `loader.log`); once Gatekeeper had reported that to it, at 00:52:47.883, it
logged that the TSA had not answered. The TSA's next pod was made at 00:52:52 (`tsa-pods-back.json`), and with v5
active again the loader gave it up at 00:53:57.

That the TSA was not there when v2 was written back rests on three things: the run scaled it to no pod, waited for
none, and recorded that none was listed, not even one on its way out, right before it started the loader (the file has
no time of its own: that order is the script's); the loader's own line; and the only TSA pod there was afterwards, made
five seconds after the template was v2's again. Why the loader's request failed is not in the record beyond its own
line. That the loader writes before it asks, and so does not wait for a TSA that is silent rather than gone, is not
shown by this run: that loader's first request failed 21 ms after it found the policy. Other requests in the same log,
to a TSA that was not serving, stayed open for the ten seconds the loader waits (lines 1 to 4 and 7 to 8 of
`loader.log`, twelve seconds apart), so a failure at once is not a property of the cluster. The loader's own test, with
a TSA that holds the request, shows the order (`internal/gatekeeperload`).

## Not shown here

- **A zone.** Nothing was installed on one.
- **The mesh.** None is installed, so mTLS and the authorization policy in front of the TSA are not part of this run.
- **The client's registry and signing key.** The packages come from a registry of the run, signed with a key made for
  it and thrown away with the cluster.
- **The minute in which a new policy waits to be confirmed.** It is written over the one before, in the same template,
  so a Gatekeeper pod may enforce it before it has reported it. By then it is signed, active in the TSA and accepted as
  a candidate.
- **How long an unconfirmed policy stays while no loader runs.** Nothing takes it back then. Here v5 was in the
  template for five seconds in all, from its write by the first loader to its replacement by the next; the record has
  no time for the first loader's stop. A loader that starts takes it back at its first pass.
- **A record on the cluster that is not the loader's policy, or not whole.** The run has only the record the loader
  itself wrote. That a loader does not go back to a record, or a template, that names another policy or none, or to a
  record without a revision, a bundle or the Rego, or one larger than a policy the loader loads, is in the loader's
  own tests (`internal/gatekeeperload`); the loader of this run did not check that yet. That the Rego in the record
  is the signed bundle's no loader can tell without the TSA.
- **A write of the last confirmed policy that the Kubernetes API does not take.** Here it took every one. That the TSA
  is then not asked, and the write tried again at every pass until the template and the constraint were both taken, is
  in the loader's own tests (`internal/gatekeeperload`); the loader of this run did not do that yet.
- **A TSA that answers the loader started anew, but not with the policy.** In the run it had no pod. An answer without
  a policy, and another policy's, are in the loader's own tests (`internal/gatekeeperload`).
- **A policy the loader cannot load itself**, for what it reads or for its size: that it writes nothing of it and goes
  back to the last confirmed one is shown by the loader's own tests (`internal/gatekeeperload`).
- **A change by hand between two polls.** The loader writes every two seconds here (ten by default); until its next
  write a cluster administrator's change counts. That account can also remove Gatekeeper itself.
- **The image signature policy.** It is another constraint, which this cluster does not have
  ([admission record](../admission/kind-2026-12-17/README.md)).

## Files

| File | What |
|---|---|
| `verdict.txt`, `environment.json` | the checks, and the commit, the times and the images by digest |
| `attempts.jsonl` | each workload submitted: the stage, the namespace, the API server's answer and the TSA's decision on the same object |
| `bundles.txt` | the packages: v1, v2, v3 (signed by another key), v4 (with a function Gatekeeper does not allow) and v5 (the data of v1) |
| `template-unconfirmed.json`, `template-without-tsa.json`, `template-given-back.json` | the template with v5 when the loader was stopped, one change after v2 and reported by no pod; v2's policy again, two changes after v2, written by the loader started without the TSA and reported by both webhook pods; and at the end v2's policy still, four changes after v2: v5 and v2 written by that loader once the TSA was back |
| `tsa-pods-gone.json`, `tsa-pods-back.json` | the TSA's pods as the API server listed them right before the loader was started without it: none; and its pod once it was started again, with the time it was made |
| `source-v1.json`, `source-v2.json` | the policy and data the TSA had active under each revision |
| `template-v1.json`, `template-v2.json`, `constraint-v1.json`, `constraint-v2.json` | what Gatekeeper was given under each revision, who wrote it and what each Gatekeeper pod reported; v1 as it was declared the second time |
| `constraint.json` | the constraint at the end of the run |
| `candidate-v4.json` | the package Gatekeeper refused, with its error |
| `pods-v1.json`, `pods-v2.json` | the pods and their restarts before and after the change to v2 |
| `loader.log`, `bundle-sidecar.log` | what was loaded and what was refused, with the reason, of every pod the run had |
| `loader-permissions.json` | the rules of the loader's account |
