# TDR-BDD-03, idempotent redeployment: the release deployed twice on kind

Runs of 17 December 2026 on a macOS arm64 workstation, on throwaway kind clusters. The row asks that an
unchanged release can be deployed again without anyone stepping in, and without inconsistent duplicates.
It was shown twice, at two sizes:

| What was deployed twice | How | Result |
|---|---|---|
| The zone's own releases: the umbrella, SPIRE, Istio, the zone policy and OpenBao | [`redeploy.sh`](redeploy.sh): the zone installer, run twice with the same versions and values | passed, every check |
| The row's fixture release, through the deployment flows in ORCE | the Cucumber.js scenario of the [catalogue](../../bdd-catalogue.md#tdr-bdd-03) | passed |

## The zone's releases

From 14:58:50 to 15:07:01 UTC, at commit `4feafa196f2e736226cde178ee50a22b64673449`, with a clean tree, on
two nodes of Kubernetes v1.35.8 with Cilium ([environment.json](environment.json)).

```bash
helm dependency build deployment/helm/ztd
docs/evidences/bdd-tdr-003-kind-2026-12-17/redeploy.sh <kubeconfig of an empty cluster with Cilium> <out dir>
```

After each of the two runs of the installer the script lists the objects of the cluster by kind,
namespace, name and UID, with a digest of its content, and compares the two lists. A UID is given once: an
object deleted and made again under the same name has another. The digest is keyed with a value made for the
run and not kept, so it says nothing of a Secret's content.

| Check | Observed |
|---|---|
| First deploy, on the empty cluster | 8 releases deployed |
| Second deploy, same versions and values, no input | exit 0; each of the 8 one revision further, from 1 to 2, with the same chart, values and manifest |
| Duplicates | none: the same 500 objects by kind, namespace, name and UID; none gone, new or made again |
| Content | the same for the 500; no pod restarted |
| State after it | 24 pods: 22 ready, and the 2 of completed jobs |
| Helm hooks | the job a hook leaves behind, OpenBao's check, is there once after each deploy |

Three controls on the same cluster show that the comparison can fail. A ConfigMap was added, then deleted and
created again under its name, then given other content. Each time the script reported that object, with what had
happened to it, and nothing else.

Left out of the comparison of the 500, and why:

- Helm's own history, one Secret per release and revision, which grows by one for each release by design;
- the objects of Helm's hooks, which every deploy makes again, and the pods of jobs: four objects. In both lists they
  are the same four (a job, its service account, its pod, and the pod of OpenBao's bootstrap job, which is the
  same pod by UID);
- an object's status, the counters of the API server (resource version, generation, managed fields) and the
  leader-election annotation, which change on a cluster at rest;
- kinds that are the cluster's and not a release's: nodes, events, leases, endpoints, metrics, Cilium's records of
  endpoints, identities and nodes, API services, priority classes, and the API server's flow control and address records.
  The eight releases render none of these.

The script compares the state after the first deploy with the state after the second, not what happened between the two.
Three objects hold the same content and a higher generation, so they were written again: two network policies of the
umbrella (from 1 to 2) and the webhook configuration of SPIRE's controller manager (from 3 to 5). For the two policies
the cause was reproduced on the same cluster afterwards ([selector.txt](selector.txt)): their selector is written
`podSelector: {matchLabels: {}}`, the API server stores it as `podSelector: {}`, and each server-side apply counts
the difference in spelling as a new generation. The webhook configuration's was not looked into.

The two lists are [objects-1.jsonl](objects-1.jsonl) and [objects-2.jsonl](objects-2.jsonl), the releases
[releases-1.jsonl](releases-1.jsonl) and [releases-2.jsonl](releases-2.jsonl), the installer's output
[install-1.txt](install-1.txt) and [install-2.txt](install-2.txt), the checks [verdict.txt](verdict.txt).

Three earlier runs gave no result or did not pass; the script was corrected, not the charts. In the first the
umbrella's chart dependencies had not been fetched, so nothing was deployed, and the script still compared the
empty cluster with itself: it now stops at a first deploy that fails. In the second the cluster was not created.
The third compared generations in place of content and reported the three objects above as changed.

## The row's own scenario

At 15:17 UTC, at commit `714b48ca56ff7aadd723f8ecb8ff44ba6b405c32`, with the ORCE image built from that commit, on a
throwaway kind cluster. The scenario deploys the fixture chart by a command to ORCE's deployment flow, sends the
same command again, and compares what the cluster holds. All its steps passed:

- the second command was accepted ([commands.json](row/commands.json)) and succeeded, as revision 2
  ([second-deploy.json](row/second-deploy.json));
- the ConfigMap, the Service and the Deployment are the same objects, by UID, and so are the ReplicaSet and
  the pod: no new rollout ([after the first](row/inventory-2-present.json),
  [after the second](row/inventory-3-present.json));
- nothing is left after the uninstall that ends it: the first look came before the uninstall had finished
  ([inventory-4-absent.json](row/inventory-4-absent.json)), the second found nothing
  ([inventory-5-absent.json](row/inventory-5-absent.json)).

It ran with the other six cluster scenarios of the pack ([scenarios.txt](row/scenarios.txt)). One of them, TDR-BDD-06,
failed, for a reason that does not touch this row: that image's ORCE log holds three lines that are not JSON,
deprecation warnings Node.js 24 prints at start. In an earlier run of the pack three scenarios failed, this one again not
among them, because the harness read ORCE's log through a shared file that lagged behind it.

## What it does not show

- Nothing here ran on the zones; their releases carry the zones' own values and the parts installed from outside
  this chart set.
- The zone's releases for telemetry, the attested channel and admission were not part of the eight.
- An unchanged release only: an upgrade to another version is not this row.
