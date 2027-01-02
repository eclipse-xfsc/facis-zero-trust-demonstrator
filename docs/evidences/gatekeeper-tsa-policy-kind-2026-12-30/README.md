# Gatekeeper enforcing the policy the TSA policy service holds, and blocking without one

Run of 2026-12-30, 21:24:23 to 21:40:09 UTC, of `scripts/verify-tsa-policy/admission.sh` on a throwaway kind
cluster (one node, amd64), on commit `178d699daab851959936aa209d7aadf3add216bf`, with nothing changed in the
working tree (`dirty: false` in the record). The files are the script's output, unchanged.

```bash
BIN=<a linux cosign, istio-crds/ and the Gatekeeper chart> scripts/verify-tsa-policy/admission.sh --out <dir>
```

It replaces the run of 18 December, whose loader went back to the policy a record on the cluster named. This
loader takes no policy from the cluster. It blocks from its start, and while it knows of no policy of the TSA
that Gatekeeper confirmed
([TSA policy service, Gatekeeper](../../tsa-policy.md#gatekeeper)).

## What ZT-36 asks

Gatekeeper loads a Rego policy package through the XFSC TSA policy service and enforces it, and a workload
that violates the policy is denied at admission. The run uses the pinned TSA and Gatekeeper images, and policy
packages signed and published with the repository's own script to a local registry.

A **denial** by a policy of the TSA counts only when it is Gatekeeper's, by this policy's constraint, under the
revision in force, and, where the TSA was there to ask, for exactly the violations the TSA names on the same
object. A denial by the block counts under the revision `none`, whatever the TSA says of the object: where the
run asked the TSA about a pod the block refused, the TSA allows it. An **admission** counts only when the API
server created the object. Every attempt, with both answers, is one line of [attempts.jsonl](attempts.jsonl).

That the policy came **through the TSA** rests on four things in the record, read together: the sidecar's log of
each package it verified and activated, the loader's log of what it loaded, the policy the TSA served beside the
template on the cluster, and the API server's note of the name under which that template and the constraint were
written (`managedFields`). A client chooses that name itself, so it is no proof by itself.

## Result

All 73 checks passed ([verdict.txt](verdict.txt)).

| Stage | What was seen |
|---|---|
| before the loader is installed | a privileged pod is admitted: nothing else on the cluster refuses it |
| the loader started, and a package the TSA does not verify declared (v0, signed by another key) | the loader says first that it started blocking. The TSA holds no policy, and the loader has none of it (what it logged next is that the TSA did not answer; that v0 was refused is not in the sidecar's record, only that it was never active): both webhook pods enforce its block, a compliant pod and a privileged one are refused with `ADM-NO-POLICY`, and the privileged pod in a namespace without the admission label is admitted |
| v1 loaded from the TSA | the privileged pod and Deployment, the pod on the node's network and the one with a path of the node are denied; the compliant pod is admitted, and so is one that may run as root |
| v2 declared | the pod that may run as root is now denied too, and no pod of the TSA, the loader or Gatekeeper was replaced or restarted |
| a package signed by another key (v3) | refused before the TSA; Gatekeeper stays on v2 |
| the TSA stopped | Gatekeeper goes on enforcing v2, which this loader loaded, and the loader says it is no longer current; an exclusion of every namespace, added to the constraint by hand, is taken out again |
| v5 declared, which Gatekeeper takes as a candidate; then no pod of Gatekeeper can report the template in force with it (the API server refuses those reports) | after a minute the loader does not go back to v2: it blocks. A compliant pod and one that may run as root, both of which the TSA allows on v5, and a privileged pod are refused with `ADM-NO-POLICY` |
| the loader and the TSA stopped, and a policy that refuses nothing put in the template by hand, with annotations that name v2 and the record the loader of 18 December would have gone back to | both webhook pods take it, and the privileged pod is admitted: the change does open admission |
| a loader started then, with no TSA pod | it takes no policy from that template: it writes its block over it, says that it started blocking and then that the TSA did not answer, and loads no policy. The privileged pod and the compliant one are refused |
| the TSA started again, with v5 active | v5 is loaded and the block is gone: the pod that may run as root is admitted, the privileged one denied under v5 |
| a package the TSA accepts and Gatekeeper refuses (v4 calls `http.send`) | it stays a candidate, a template without a constraint, and the loader does not stay on v2: it blocks. So does a loader started meanwhile, and so do webhook pods started meanwhile |
| v1 declared again | v1 is in force again |
| the constraint changed by hand to `dryrun`, and then given an exclusion of every namespace | both taken back |
| the loader stopped with the TSA there on v1, and the policy that refuses nothing put by hand in the template in force, named v1; the same put in the candidate, so that v1 written to it is a change Gatekeeper has to report | both webhook pods take them, and the privileged pod, which the TSA refuses on v1, is admitted: the change does open admission with the TSA there too |
| a loader started then, while the API server refuses Gatekeeper's reports on that change of the candidate | it says first that it started blocking, and its block is the one change of the template after the planted policy, written no later, by the second, than v1 is written to the candidate. While Gatekeeper has not taken v1 as a candidate, a compliant pod, which the TSA allows on v1, and a privileged pod are refused with `ADM-NO-POLICY`. After a minute the loader says why it goes on blocking, and the compliant pod is still refused |
| those reports let through | v1 is loaded over the block, two changes after the planted policy: the pod that may run as root is admitted, and the privileged one denied under v1 |
| the loader's account | may write its own two templates and its constraint, may read none of them, and nothing else |

## Not shown here

- **A zone.** Nothing was installed on one.
- **The mesh.** None is installed, so mTLS and the authorization policy in front of the TSA are not part of this run.
- **The client's registry and signing key.** The packages come from a registry of the run, signed with a key made
  for it and thrown away with the cluster.
- **The time before a loader runs.** Until the loader has started for the first time nothing is in force, the block
  included: the first line of the table. With the loader stopped, the planted policy was in force until the next
  loader wrote its block, the one change of the template after the plant: both times a policy was planted.
- **The minute in which a new policy waits to be confirmed.** It is written over the one before, in the same
  template, so a Gatekeeper pod may enforce it before it has reported it. By then it is signed, active in the TSA
  and accepted as a candidate. Here v5 stayed so for that minute, and then the block replaced it.
- **That the block of a start comes before the TSA is asked.** No file here says when the TSA was asked. The record
  has the block written at 21:38:41 and v1 to the candidate at 21:38:42, by the API server's time, which it keeps
  by the second, and not how long the loader's pod had run by its first write. That the block comes before the
  request of the TSA is in the loader's own tests (`internal/gatekeeperload`): a new loader has written its block
  while the TSA has answered nothing.
- **A start with the TSA there, as it goes when nothing holds Gatekeeper's answer.** Here the run held that answer:
  the candidate was changed by hand, and the API server refused the reports on v1 written to it, for more than a
  minute. Where Gatekeeper already knows the TSA's policy as a candidate, the block of a start lasts from the
  loader's first write until the webhook pods have taken the policy written over it. How long that is was not
  measured here; a workload submitted meanwhile can be refused with `ADM-NO-POLICY`.
- **A start while a webhook pod of Gatekeeper is away.** Both reported here. The loader waits for as many as it is
  told to expect (`gatekeeper.webhooks`), so the block of a start lasts until that many report the candidate.
- **A start over a constraint changed by hand.** Both times the run planted a policy it left the constraint as it
  was. That a loader's start writes the constraint as well, and that it asks the TSA nothing while either write
  fails (a constraint whose kind is not there yet is no failure), is in the loader's own tests.
- **Another action than `deny`.** The run uses the chart's `enforcementAction: deny`. That the block refuses
  with `dryrun`, `warn`, `scoped` or no action configured, and that the policy written over it has the
  configured action again, is in the loader's own tests; what Gatekeeper does under those actions is not here.
- **A TSA that answers, but not with the policy**, and **a policy the loader cannot make a template of**: both are
  in the loader's own tests.
- **Gatekeeper's error on the policy this loader loaded.** This record has none. That the loader
  blocks then, whether the TSA names that policy or does not say which it has active, is in the loader's own
  tests.
- **A block the Kubernetes API does not take.** Here it took every one. Of the block's two objects, the one the API
  did not take stays as it was, at a loader's start too: that loader asks the TSA nothing until its block is
  written. The loader's own tests have both cases.
- **A change by hand between two polls.** The loader writes every two seconds here (ten by default); until its next
  write a cluster administrator's change counts. That account can also remove Gatekeeper itself, or change how its
  webhook fails.
- **The annotations somebody else put on the template.** The loader writes its own and removes no other: the
  record planted by hand (`ztd.facis.io/tsa-confirmed`) is still on the template in the later files. The loader
  reads none of them, and the policy in force is its own.
- **The image signature policy.** It is another constraint, which this cluster does not have.

## Files

| File | What |
|---|---|
| `verdict.txt`, `environment.json` | the checks, and the commit, the times and the images by digest |
| `attempts.jsonl` | each workload submitted: the stage, the namespace, the API server's answer and, where it was asked, the TSA's decision on the same object |
| `bundles.txt` | the packages: v0 and v3 (signed by another key), v1, v2, v4 (with a function Gatekeeper does not allow) and v5 (the data of v1) |
| `template-no-policy.json`, `template-not-confirmed.json`, `template-without-tsa.json`, `template-refused.json`, `template-started-with-tsa.json` | the template in force while the loader blocked: before the first policy, after v5 was not confirmed, after the loader was started without the TSA over the planted policy, after v4 was refused, and after the loader was started with the TSA there over the planted policy |
| `template-unconfirmed.json` | the template with v5, one change after v2 and reported by no pod |
| `template-planted.json`, `template-planted-with-tsa.json`, `candidate-planted.json` | the template as changed by hand, without the TSA and with the TSA there, and the candidate as changed by hand, each with both webhook pods' reports of it |
| `candidate-pending.json`, `template-taken-with-tsa.json` | the candidate with v1 written by the loader started with the TSA there, reported by no pod, and the template once v1 was in force again |
| `tsa-pods-gone.json` | the TSA's pods as the API server listed them right before the loader was started without it: none |
| `source-v*.json`, `template-v*.json`, `constraint-v*.json`, `constraint.json` | what the TSA served under each revision, and the template and the constraint on the cluster beside it |
| `candidate-v4.json` | the candidate Gatekeeper refused, with its error |
| `pods-v1.json`, `pods-v2.json` | the pods of the TSA, the loader and Gatekeeper before and after v2: the same |
| `loader.log`, `bundle-sidecar.log`, `loader-permissions.json` | what the loader and the sidecar said, and the rules of the loader's account |
