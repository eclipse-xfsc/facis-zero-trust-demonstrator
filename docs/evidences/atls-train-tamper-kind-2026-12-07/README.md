# The tampered-measurement scenario on kept runs with and without a resolver of their own, and what it refuses, on kind

Runs of 2026-12-07, 13:19 to 14:03 UTC, on a workstation (Apple silicon; `kindest/node` v1.35.8,
Cilium 1.20.2, CMC v0.9.15, Go 1.27.0, Helm 4.3.2, kind v0.33.0, kubectl 1.37.2, images built from the
working tree for `linux/arm64`). `scripts/verify-atls-gateway/train-tamper.sh` ran at commit `276a7473`
(tree clean) on the kept clusters of two runs of the two-zone proof, one after the other:

| Kept run | The two-zone proof that left it | Resolver it leaves in each zone | Guard | Scenario |
|---|---|---|---|---|
| `without-resolver/` | `verify.sh` as it was before it carried the `train` block, commit `20383fbd` (tree clean): 27 checks passed, 13:19:48 to 13:38:24 UTC | none | 5 cases refused, 13:38:50 to 13:38:53 UTC | 8 checks passed, 13:39:01 to 13:40:43 UTC |
| `with-resolver/` | `verify.sh` with the `train` block on in both zones, commit `276a7473` (tree clean): 45 checks passed, 13:41:15 to 14:01:27 UTC | `ztd-mgmt/ztd-tcr`, the proof's stand-in, applied by kubectl | 7 cases refused, 14:01:27 to 14:01:30 UTC | 8 checks passed, 14:01:30 to 14:03:00 UTC |

The clusters and the registry of each run were removed before the next one.

Reproduce:

```
# a kept run without a resolver of its own: the two-zone proof before the `train` block
git worktree add --detach <tree> 20383fbd
(cd <tree> && KEEP=1 scripts/verify-atls-gateway/verify.sh --kind --out <dir>)
docs/evidences/atls-train-tamper-kind-2026-12-07/guard-cases.sh . <dir> <transcript>
scripts/verify-atls-gateway/train-tamper.sh --out <dir>
kind delete cluster --name ztd-atls-a; kind delete cluster --name ztd-atls-b; docker rm -f kind-registry-atls

# a kept run with one
KEEP=1 scripts/verify-atls-gateway/verify.sh --kind --out <dir>
docs/evidences/atls-train-tamper-kind-2026-12-07/guard-cases.sh . <dir> <transcript>
scripts/verify-atls-gateway/train-tamper.sh --out <dir>
kind delete cluster --name ztd-atls-a; kind delete cluster --name ztd-atls-b; docker rm -f kind-registry-atls
```

## Why two kept runs

The scenario brings its own resolver to zone A, a pod `ztd-mgmt/tcr` under the label
`app.kubernetes.io/name: tcr`, behind the Service `tcr`. A kept run of the two-zone proof with the
`train` block already has a resolver in each zone, `ztd-mgmt/ztd-tcr`, under the same label and behind
the same Service. With both in zone A the Service has two endpoints and a port-forward by Deployment
picks either pod, so the scenario removes zone A's `ztd-tcr` before it brings its own. A kept run of the
proof before the block has nothing to remove. The scenario has to pass on both.

| Kept run | Zone A before | What the scenario did | Zone A after | Zone B after |
|---|---|---|---|---|
| without a resolver | no Deployment under the label | nothing to remove | `tcr` (created 13:39:19 UTC), the only endpoint of the Service `tcr` | no Deployment under the label |
| with a resolver | `ztd-tcr` (`guard-with-resolver.txt`, first lines) | removed it: its pod was stopped at 14:01:36 UTC | `tcr` (created 14:01:38 UTC), the only endpoint of the Service `tcr` | `ztd-tcr` (created 13:54:48 UTC) untouched, the only endpoint of its Service |

The "after" columns are `resolvers-after.txt` in each folder, read from the clusters when the scenario
had ended.

## Result of the scenario

Eight checks in each run, all passed (`verdict.txt`, exit status 0, `environment.json`): zone B's
gateway accepted by both of zone A's roles with its `TemplateHash` published
(`227cbcb7807d7f2088d20b8f4e7e8a6b45c17814431951d3a693e262c1b5f556`, entry `4989e45c-…`,
`expectedCount` 1); the published set replaced by a digest outside it (`b59c6f6b903c…` in the first
run, `bfce0413046b…` in the second) and read back; after the 10 s window the A → B call and the B → A
call unanswered (curl exit 56), zone A's egress and ingress recording `refused`,
`CHAN-MEASUREMENT-MISMATCH` for `spiffe://zone-b/gateway` with the presented and the expected digest
in the detail, and neither echo logging the calls; zone B's ingress and egress, the ends zone A refused,
recording `refused` (`atls: peer not attested`) and no channel; the baseline restored and the next
A → B call answered 200 over a channel recorded with the TRAIN entry.

## What the script refuses

Before it writes or changes anything the script now checks that it is on a kept run of the two-zone
proof, and exits 125 otherwise: `environment.json` must be that proof's; each kubeconfig must have the
context `kind-ztd-atls-<zone>`; every node its API server lists must carry a provider ID of that kind
cluster (`kind://<provider>/ztd-atls-<zone>/…`); no `ztd-mgmt/ztd-tcr` may carry Helm's `managed-by`
label or release annotation, and no Helm release named `ztd-tcr` may exist in any namespace; and what
cannot be read is refused. A participant zone has a resolver `ztd-tcr` of its own under the same label,
installed by Helm (`deployment/helm/tcr`): without these checks
a kubeconfig of such a zone in the directory would have had it removed.

[`guard-cases.sh`](guard-cases.sh) made each case from a copy of the kept run's directory with one thing
altered (for the Helm cases, a mark put on an object of the kept run and taken away again), ran the
script, and recorded its exit status, its message, whether the records directory was made, and a
digest of the kind, name, UID and generation of the Deployments, Services, ConfigMaps, Secrets and
ServiceAccounts of `ztd-mgmt` and the Deployments, Services and ConfigMaps of `ztd-data` in both zones,
before and after. The transcripts are `guard-without-resolver.txt` and `guard-with-resolver.txt`.

| Case | What was altered | The script's message | Both runs |
|---|---|---|---|
| `not-a-run` | `environment.json` names another proof | `…/environment.json is not a verify-atls-gateway run's` | refused, digest equal |
| `wrong-context` | `kubeconfig-a`'s context renamed | `kubeconfig-a has the context 'kind-elsewhere', not kind-ztd-atls-a` | refused, digest equal |
| `wrong-cluster` | `kubeconfig-a` is zone B's with the context named `kind-ztd-atls-a` | `kubeconfig-a reaches the node ztd-atls-b-control-plane (provider ID 'kind://docker/ztd-atls-b/ztd-atls-b-control-plane'), not one of kind cluster ztd-atls-a` | refused, digest equal |
| `unreachable` | `kubeconfig-b`'s API server set to a port nothing listens on | `zone b's nodes could not be read through kubeconfig-b` | refused, digest equal |
| `helm-resolver` | zone A's `ztd-tcr` labelled `app.kubernetes.io/managed-by=Helm` | `zone a's ztd-mgmt/ztd-tcr is managed by Helm (Helm)` | refused, digest equal (run with a resolver only) |
| `helm-resolver-annotation` | zone A's `ztd-tcr` annotated `meta.helm.sh/release-name=ztd-tcr` | `zone a's ztd-mgmt/ztd-tcr is managed by Helm (ztd-tcr)` | refused, digest equal (run with a resolver only) |
| `helm-release` | a Secret with Helm's release labels for `ztd-tcr` in zone B's `default` namespace | `zone b has a Helm release named ztd-tcr` | refused, digest equal |

Every case: exit status 125, no `train-tamper` directory made, the digest equal before and after
(the three things the transcripts' line `nothing changed: yes` stands for). The
digest differs between some cases of the second run because the annotation case's own mark, put on and
taken off around the case, raises the Deployment's generation; inside each case it does not move.

## What it does not show

- That a refused run left the content of every object as it was. The digest covers the kind, name, UID
  and generation of the objects listed above: it shows an object made, removed or recreated, and a
  Deployment whose spec or annotations were edited; it does not show an edit that leaves those four as
  they are, such as the data of a ConfigMap or a Secret edited in place, or a label changed. What keeps
  the objects as they were is that the script exits at its guard, before its first write; the digest is
  a second look at that, not the proof of it.
- A cluster that is not kind. None was at hand to refuse: the `wrong-cluster` case reached the other
  kind zone under the right context name, which shows the comparison of the nodes' provider IDs with the
  cluster's name. A participant zone's nodes carry their own provider's IDs; that refusal was not run.
- A resolver installed by the TCR's chart. The Helm cases put Helm's label, Helm's annotation and a
  release record by hand on the kept run's objects.
- The scenario on the participant zones: this script is for the kept kind clusters and refuses anything
  else.
- What the [record of 4 Dec](../atls-train-tamper-kind-2026-12-04/README.md) lists under the same
  heading holds here too: the resolver and the list are the repository's stand-ins, the cache window is
  10 s, the evidence is CMC's software driver over a measurement log rendered from Git, and the images
  were built for `linux/arm64`.

The records in each folder: `verdict.txt`, `environment.json`, `calls.txt`, the two measurement records,
`publications.jsonl`, `tcr.jsonl`, the four `decisions-*.jsonl`, `established-*.json` and
`refused-*.json`, `echo-a.log` and `echo-b.log`, `resolvers-after.txt`, and the two-zone proof's
`atls-gateway-verdict.txt` and `atls-gateway-environment.json`. No secret is in any of them: the
publisher's client secret was generated for each run and handed to the stand-in through a Secret.
