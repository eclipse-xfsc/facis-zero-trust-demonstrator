# The policy puller's lane to the registry: by name under Cilium, by address elsewhere, on kind

Runs of 2026-12-07, 18:39 to 18:50 UTC, on a workstation (Apple silicon; `kindest/node` v1.35.8,
Cilium 1.20.2 and 1.19.6, Helm 4.3.2, kind v0.33.0, kubectl 1.37.2), at commit `873731fa` (tree
clean). They replace the runs of 16:46 to 16:57 UTC recorded here before, which left three things
unshown: the puller itself under Cilium, the DNS port a zone has, and a request the by-address lane
must not answer.

Until commit `3779e09a` the chart of the policy puller (`deployment/helm/policy-puller`) opened the
puller's egress to every address on the registry's port (`ipBlock 0.0.0.0/0`). The lane now reaches
the registry and nothing else, in one of two forms, and the chart refuses to render one to every
address:

| Form of the lane | Where | What the chart renders | Proof | Result |
|---|---|---|---|---|
| by name, `egress.cilium` | a zone, installed with `CILIUM=1` | a CiliumNetworkPolicy to the host of `package.repository` (`toFQDNs`), with the pod's DNS through Cilium's DNS proxy; no address | [`lane-cases.sh`](lane-cases.sh), records in `by-name/` | 8 cases passed, 18:39:34 to 18:42:30 UTC |
| | | | the same cases on Cilium 1.19.6, the version the zones run, records in `by-name-cilium-1.19.6/` | 8 cases passed, 18:44:37 to 18:47:33 UTC |
| | | | `CNI=cilium scripts/argocd/kind-e2e.sh`: the whole install and the puller itself, verdict in `by-name-argocd/` | 55 checks passed, 18:44:37 to 18:50:10 UTC |
| by address, `egress.registryCIDRs` | a CNI that is not Cilium: kind's, with a test registry | a NetworkPolicy to the registry's addresses, one `/32` each | `scripts/argocd/kind-e2e.sh`, verdict in `by-address/` | 55 checks passed, 18:39:01 to 18:44:20 UTC |

Reproduce:

```
[CILIUM_VERSION=1.19.6] docs/evidences/policy-puller-registry-lane-kind-2026-12-07/lane-cases.sh . <dir>
BIN=<dir with kind kubectl oras cosign and the two charts> REPO_URL=<git url> REVISION=<commit> [CNI=cilium] scripts/argocd/kind-e2e.sh
scripts/ci/check-policy-addresses.sh
scripts/ci/check-charts.sh deployment/helm/policy-puller
```

## Why by name on a zone

`scripts/ci/check-policy-addresses.sh` (ZT-25: no address in a policy) scans the chart as CI renders
it, and failed on the lane twice, on the key and on the address
(`check-policy-addresses-before.txt`, the tree before `3779e09a`, exit status 1):

```
FAIL deployment/helm/policy-puller: chart-policy-puller-values NetworkPolicy default/ztd-policy-puller-registry-egress: key ipBlock at spec.egress.0.to.0.ipBlock
FAIL deployment/helm/policy-puller: chart-policy-puller-values NetworkPolicy default/ztd-policy-puller-registry-egress: address 0.0.0.0/0 at spec.egress.0.to.0.ipBlock.cidr
```

The registry's own address in place of `0.0.0.0/0` would fail on the same key. By name the lane
writes no address, and the check passes (`check-policy-addresses-after.txt`, exit status 0):

```
deployment/helm/policy-puller: 1 policies, no undeclared address
```

The by-address form stays in the template for a CNI that selects a destination outside the cluster
by address only. `ci/values.yaml` renders the by-name form, so the renders the check scans carry no
address.

## Cilium as a zone has it

Read on both participant zones on 2026-12-07 (18:07 and 18:19 UTC, read only), and what the kind
clusters of the by-name proofs were given to match:

| | A zone | The kind clusters here |
|---|---|---|
| kube-proxy | none: Cilium replaces it (`kube-proxy-replacement=true`) | none (`kubeProxyMode: none`), `kubeProxyReplacement=true` |
| where a pod's packet to a Service is translated | on its way out of the pod (`bpf-lb-sock=false`, `bpf-lb-sock-hostns-only=true`) | the same two values (`socketLB.hostNamespaceOnly=true`) |
| `routing-mode`, `enable-l7-proxy`, `enable-policy` | `tunnel`, `true`, `default` | the same (`by-name/cilium-config.txt`) |
| cluster DNS | Service port 53, the pods listen on 8053 | the same over UDP: CoreDNS moved to 8053 behind the Service's 53. Over TCP the Service still pointed at the pods' 53 in these runs, found and corrected afterwards ([lane cases record](../policy-puller-lane-cases-kind-2026-12-07/README.md#found-on-the-way)) |
| Cilium | 1.19.6, the provider's build | the upstream chart: 1.20.2 (the repository's pin) and 1.19.6 |

The DNS port matters to the lane. Cilium translates the Service's address to a DNS pod before it
applies the policy, so the rule that sends the puller's lookups through the DNS proxy has to name the
port the pods listen on: 8053 on a zone, not 53. The first case below shows what a rule that misses
it does.

## By name, case by case

[`lane-cases.sh`](lane-cases.sh) creates such a cluster and two registries on kind's network, each
under a DNS name of its own: the registry (port 5000, and its debug listener on 5001 as "another
port") and another host (port 5000). A namespace `argocd` gets the three namespace policies of
`deployment/argocd/argocd-values.yaml` a puller pod lives under (default deny, the lane within the
namespace, the DNS lane; `by-name/namespace-policies.yaml`) and the lane as the chart renders it for
that registry (`by-name/lane.yaml`: it names `registry.puller-lane.test` and holds no address). One
pod per case then asks for one URL with curl as soon as it starts, 10 s to connect:

| Case | The pod | Asks for | Wanted | Got |
|---|---|---|---|---|
| `dns-port-missed` | the puller's labels, in `argocd`, under a lane whose DNS rule names 53 only (`by-name/lane-dns-53-only.yaml`) | the registry by name, port 5000 | no answer | no connection after 10 s (curl exit 28) |
| `registry` | the puller's labels, in `argocd`, under the chart's lane (DNS rule: 53 and 8053), as every case from here on | the registry by name, port 5000 | an answer | HTTP 200 |
| `other-host` | the puller's labels, in `argocd` | the other host, port 5000 | no answer | no connection after 10 s (curl exit 28) |
| `other-port` | the puller's labels, in `argocd` | the registry by name, port 5001 | no answer | no connection after 10 s (curl exit 28) |
| `not-the-puller` | other labels, in `argocd` | the registry by name, port 5000 | no answer | no connection after 10 s (curl exit 28) |
| `control-host` | no policy, in `default` | the other host, port 5000 | an answer | HTTP 200 |
| `control-port` | no policy, in `default` | the registry, port 5001 | an answer | HTTP 200 |
| `registry-again` | the puller's labels, in `argocd` | the registry by name, port 5000 | an answer | HTTP 200 |

The two controls show that what the puller's pod could not reach was there to be reached. Each
request without an answer failed at the connection, not at the lookup (curl: `Failed to connect to
<name> port <port> after 10002 ms`): the lookup is answered, and the connection is held.

`dns-port-missed` runs first, before any lookup of the registry's name has passed the DNS proxy. Its
lane differs from the chart's in one value, `egress.dns.ports` without 8053. The pod's lookup then
reaches a DNS pod on 8053 through the namespace's DNS lane, which opens that port; the lane's own
rule, on 53, never sees it; Cilium learns no address for the registry's name; and the connection to
the registry is held like any other. With the chart's lane in place of it, the next pod reaches the
registry. The runs recorded here before were on a cluster whose DNS pods listen on 53: they did not
exercise 8053, the port that counts on a zone.

The cases gave the same eight verdicts on Cilium 1.19.6 (`by-name-cilium-1.19.6/`; its lane and
policy files are byte for byte those of `by-name/`). `transcript.txt` has each case with curl's own
words, `environment.json` the commit and the versions.

## By name, the puller itself

`CNI=cilium scripts/argocd/kind-e2e.sh` runs the Argo CD proof on the same kind of cluster, and hands
the installer `CILIUM=1` as on a zone. The installer then wrote the two lanes a zone gets
(`by-name-argocd/verdict.txt`):

```
kube API lane: CiliumNetworkPolicy to the kube-apiserver entity, ports 443,6443
registry lane of the puller: CiliumNetworkPolicy to ztd-gitops-registry by name, port 5000
```

and ran the puller once: release A was read from the registry, verified and applied through that
lane (`the parent follows release A`). The proof read the lane in the cluster (`the puller's lane
goes to the registry's name and port only, and holds no address`) and went on as it does on kind's
CNI: the tampered package refused, release B applied, the rollback refused, a stopped registry
reported. Three checks are new, in both runs of the proof: pods with the labels of the puller's own
pods ask the registry and then another registry on the same network and port, eight times each, a
second apart, and a pod outside the namespace asks the other one.

```
(the labels are left out here)
PASS  a pod with the puller's labels (...) reaches the registry: 200 200 200 200 200 200 200 200 (every answer counts)
PASS  a pod with the puller's labels does not reach another host on the registry's port: 000 000 000 000 000 000 000 000 (every answer counts)
PASS  the other host answers a pod outside the namespace: 200 200 200 200 200 200 200 200 (every answer counts)
```

## By address, in the Argo CD proof

Without `CNI`, the proof runs on kind's own CNI, which selects the registry by address: the installer
is handed the registry's address on kind's network (`POLICY_REGISTRY_CIDRS`), and the proof reads the
lane in the cluster (`the puller's lane goes to the registry's address and port only`: one `/32`,
port 5000/TCP). Through that lane the puller does what the proof asks of it
(`by-address/verdict.txt`: 55 passed, none failed).

The three new checks found something about kind's CNI, not about the lane:

```
PASS  a pod with the puller's labels (...) reaches the registry: 200 200 200 200 200 200 200 200 (the last three count)
PASS  a pod with the puller's labels does not reach another host on the registry's port: 200 000 000 000 000 000 000 000 (the last three count)
PASS  the other host answers a pod outside the namespace: 200 200 200 200 200 200 200 200 (the last three count)
```

The first request of a new pod reached the other host. kind's CNI starts to hold a pod a moment
after the pod starts, and until then the pod's packets pass whatever the policies say:
`by-address/kind-cni-start-window.txt` has one pod per line asking every second on a cluster with
nothing but the namespace's policies and the lane, and a pod with other labels reaches the registry
the same way with its first request. From the second or third request on the lane holds. The proof
therefore judges kind's CNI on the last three of the eight answers, and Cilium, which let no first
request through in any run here, on all eight. A first version of the check, one request per pod as
soon as it started, failed on kind's CNI for this reason (`reached another host on the registry's
port: '200'`).

## What differed from the CI job

On this machine the puller image was built for `linux/arm64` (the kind node's architecture; CI builds
`linux/amd64`), the host's cosign and oras stood in for the pinned Linux ones outside the publishing
container, the package's `tar` ran in an `ubuntu:24.04` container, and `sed -i` and `paste` were
given the arguments their BSD forms want. Argo CD fetched the integration candidate the commits sit
on (`ba0181ae`), since they were on no remote: `deployment/admission` and
`deployment/helm/admission-gitops`, the two paths the cluster reads from Git and the proof compares
with the checkout, are the same in both
(`git diff --quiet ba0181ae 873731fa -- deployment/admission deployment/helm/admission-gitops`).
In the two verdicts the repository URL is written `<REPO_URL>`, an address on kind's network
`<address>` and the run's temporary directory `<work>`.

`REVISION` was the full commit, as CI gives it, and the proof needs it so. Given the commit as eight
characters, it fails two checks of its last step, on Cilium and on kind's CNI alike (53 of 55, at
18:19 and at 20:35 UTC), and the lane has no part in it: the step wants each child's revision as the
forty-character commit, and Argo CD reports an abbreviated revision in full only when its repo server
has just checked the commit out. When the repo server answers from its manifest cache, whose key holds
the revision as it was given, the Application reports it as given. Which one a child shows depends on
which came last. [`argocd-revision-form.txt`](argocd-revision-form.txt) has every run of the day with
what it was given and what it printed, and a hard and a normal refresh of each child beside the repo
server's log.

## The chart gate

`scripts/ci/check-charts.sh --server-dry-run deployment/helm/policy-puller`, against the API server of
a kind cluster with Cilium's CRDs, as CI's gate cluster has them (16:52:08 UTC, at `3779e09a`; the
chart's templates, values and `ci/` have not changed since):

```
policy-puller 0.1.0 (deployment/helm/policy-puller)
  ok    helm lint
  ok    helm template
  ok    helm install --dry-run=server
  ok    runtime chart boundaries
  ok    refuses lane-to-every-address
  ok    refuses no-lane
  ok    refuses port-zero
  ok    refuses registry-by-address
  ok    refuses two-forms
  ok    refuses wider-block
every chart passed
```

The six refusals are `deployment/helm/policy-puller/ci/refused/`: a lane to `0.0.0.0/0`, a block wider
than one address, neither form, both forms, a registry given by address where the lane is by name,
and port 0.

## What it does not show

- A zone. Neither participant zone runs the puller (both read the policy from Git), and nothing was
  installed on one. The zones run their provider's build of Cilium 1.19.6; the cases ran on the
  upstream chart of that version.
- A registry on a public host: HTTPS on 443, a name that may resolve to several addresses, or to
  another one while a run lasts. Here each registry has one name and one address, speaks plain HTTP
  on 5000, and a request lasts a few seconds.
- The TLS server name. By name the lane opens the addresses the registry's name resolves to, and the
  namespace has no sidecar to hold the server name: another name served at those addresses is
  reachable on that port. Not exercised: each name here has an address of its own.
- How long kind's CNI takes to hold a new pod on another machine. Here it was one to two seconds, and
  the proof judges the answers from about the fifth second on; a runner was not tried.
- The repo server's lanes, which this change leaves as they were: HTTPS to any address (Git on a
  public host, and the package), and a test registry's port from the installer.
- CI: the branch has no pull request, so no workflow ran on it. The `admission-gitops` job runs the
  proof on kind's CNI; `CNI=cilium` is not in a workflow and ran on this workstation only.

The records: `by-name/` and `by-name-cilium-1.19.6/` (`transcript.txt`, `verdict.txt`,
`cilium-config.txt`, `environment.json`; in `by-name/` also `lane.yaml`, `lane-dns-53-only.yaml`,
`namespace-policies.yaml` and `policies-in-cluster.txt`); `by-name-argocd/verdict.txt`;
`by-address/verdict.txt` and `kind-cni-start-window.txt`; `argocd-revision-form.txt`; and the two
outputs of `scripts/ci/check-policy-addresses.sh`, before and after. No secret is in any of them: the Argo CD
proof signs with keys generated for the run.
