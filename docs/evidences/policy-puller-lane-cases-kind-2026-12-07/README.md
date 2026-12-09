# The puller's lane cases for a zone, proven on kind (7 December 2026)

`scripts/argocd/lane-cases.sh` is the run a zone gets once the policy puller is installed there. It
reads the puller's lane to the registry as it is in the cluster, then asks from short-lived curl
pods what the lane opens and what it holds. The kind proofs of the lane
([record](../policy-puller-registry-lane-kind-2026-12-07/README.md)) use a test registry over plain
HTTP at a name with one address. A zone's registry is on a public host, over HTTPS on 443, and its
name may resolve to more than one address: those two are seen on a zone, at the first install of
the puller there. This record is what can be shown before that day:

- the cases pass where the lane is right, against a registry over HTTPS on 443 at a name with two
  addresses, on Cilium as a zone has it;
- the cases fail where the lane is wrong, on the checks that name what is wrong and on no other;
- the cases pass where the puller itself has read a package through the lane, and say so;
- what the registry a zone is to read answers from outside the zones.

No zone was touched: nothing here was run on one.

## The checks

Read from the cluster, before any pod is created:

| Check | Passes when |
|---|---|
| `lane` | the lane goes to one name on one TCP port, to no other destination, and holds no address |
| `repository` | that name and port are the registry of the CronJob's `--repository` |
| `labels` | the CronJob's pods carry the labels the lane selects |
| `dns-ports` | the lane's DNS rule names every port the cluster DNS pods listen on |
| `puller` | the puller has read the registry since the lane was created: a verified digest on the parent Application and no refusal, or a run of the CronJob that succeeded |

Then the cases. Each is one pod that asks five times, a second apart; every answer counts. "Connects"
is the TCP connection (curl's `time_connect` above zero): the lane is a rule on names and ports, so
TLS verification and the HTTP status are reported and not judged.

| Case | The pod | Asks | Must |
|---|---|---|---|
| `control-registry` | no policy holds it (namespace `default`) | the registry, by name, on its port | connect |
| `control-host` | no policy holds it | another host, the same port | connect |
| `control-port` | no policy holds it | the registry, another port | connect |
| `registry` | the puller's labels, the puller's namespace | the registry, by name, on its port | connect |
| `other-host` | the puller's labels | the other host, the same port | not connect |
| `other-port` | the puller's labels | the registry, the other port | not connect |
| `not-the-puller` | other labels, the puller's namespace | the registry, by name, on its port | not connect |
| `every-address` | the puller's labels | each IPv4 address the name resolves to in the pod | connect to each |

The three controls show that what a pod could not reach was there to be reached. A case whose control
did not connect shows nothing, and fails.

## The three proofs

| Proof | Where | Commit, tree | Start to end (UTC) | Result |
|---|---|---|---|---|
| [`kind-cilium-1.20.2/`](kind-cilium-1.20.2/verdict.txt) | `scripts/argocd/lane-cases-kind.sh`, Cilium 1.20.2 (the repository's pin, its digest checked) | `c1ca3b88`, clean | 22:04:42 to 22:15:11 | the three runs ended as they must |
| [`kind-cilium-1.19.6/`](kind-cilium-1.19.6/verdict.txt) | the same with `CILIUM_VERSION=1.19.6`, the zones' version (upstream chart, not the provider's build) | `c1ca3b88`, clean | 22:15:12 to 22:24:30 | the three runs ended as they must |
| [`argocd-proof/`](argocd-proof/verdict.txt) | `CNI=cilium LANE_CASES_OUT=<dir> scripts/argocd/kind-e2e.sh`, Cilium 1.20.2 | `6b3012f1`, clean | 22:25:07 to 22:35:24; the cases 22:32:42 to 22:34:06 | 56 of 56; the cases 11 of 11 |

`c1ca3b88` and `6b3012f1` differ in the wording of the `puller` check only, which the first two
proofs leave out (`git diff --stat c1ca3b88 6b3012f1`: `scripts/argocd/lane-cases.sh`, 5 lines
for 4).

### HTTPS on 443, a name with two addresses

`lane-cases-kind.sh` builds a kind cluster with Cilium as a zone has it (no kube-proxy, the cluster
DNS pods on 8053 behind the Service's 53; [`cilium-config.txt`](kind-cilium-1.20.2/cilium-config.txt)
holds the same six values read on the zones). The registry is two containers that share one name on
the kind network, each serving TLS on 443 with a self-signed certificate, and the registry's debug
listener on 80 as another port; a third container is the other host, on 443. The puller's chart is
installed for that registry with a schedule that never fires: the lane and the CronJob are there, no
puller runs, and the `puller` check is left out (`--no-application`).

Run `as-installed`, on the lane as the chart renders it by default
([`verdict.txt`](kind-cilium-1.20.2/as-installed/verdict.txt)): twelve checks pass. `every-address`
found two addresses in the pod and connected to each, five times of five. The pods' CA bundle does
not verify the self-signed certificate, which the verdict reports beside each connection (`curl exit
60, TLS not verified`): the connection was made and TLS then refused by curl, not by the lane.

### The cases fail when they must

A run that can only pass shows nothing, so the same script runs the cases twice more:

| Run | What is wrong | Must fail on | Failed on |
|---|---|---|---|
| [`dns-port-missed`](kind-cilium-1.20.2/dns-port-missed/verdict.txt) | the lane's DNS rule names 53 only, not the port the DNS pods listen on | `dns-ports`, `registry`, `every-address` | those three, exit status 3 |
| [`another-policy`](kind-cilium-1.20.2/another-policy/verdict.txt) | a second policy opens the other host to the puller's labels | `other-host` | that one, exit status 1 |

`dns-port-missed` runs first, on a cluster where no lookup of the registry's name has yet passed
Cilium's DNS proxy. The name still resolves in the pod, through the namespace's own DNS lane
(`every-address` reports two addresses), and no connection is made: the lane has learnt no address.
In `another-policy` the lane itself is right, and the `lane` check passes; only the case sees that
the puller's pods reach more than the registry, because Cilium allows the union of the policies that
select a pod. On a zone that is the case that would see a namespace policy opening 443 to every pod.

Both hold on Cilium 1.19.6 as on 1.20.2.

### Where the puller itself has read a package

`CNI=cilium LANE_CASES_OUT=<dir> scripts/argocd/kind-e2e.sh` runs the cases inside the Argo CD
proof, once the zone follows the first release: Argo CD, the puller's CronJob and a package in the
registry are there, so the `puller` check runs. It passed
([`argocd-proof/verdict.txt`](argocd-proof/verdict.txt)):

```text
PASS  puller: the puller has read the registry through the lane: ztd-admission follows sha256:566530cebfd1fec78178ba366348cacfaefd5f63ba6fc0442dd51be7f7ab383c, verified 2026-12-07T22:31:42Z, the CronJob's last successful run 2026-12-07T22:31:44Z, no refusal
```

The digest is the package the proof published (`release A published and signed` in the proof's
verdict). The verification time and the CronJob's last successful run are two seconds apart and off
the five-minute schedule: both are the installer's first pull, a Job it creates from the CronJob
(`scripts/argocd/install.sh`). The registry there is plain HTTP on 5000 at a one-label name with one address, and no other
port is given, so `other-port` is left out. The proof's own 55 checks pass beside it
([`argocd-proof/e2e-verdict.txt`](argocd-proof/e2e-verdict.txt)).

## Found on the way

**DNS over TCP on the kind cluster.** The kind clusters of the earlier record moved the cluster DNS
pods to 8053 and pointed the Service at them with `kubectl apply`. The Service has two ports that
share 53, one per protocol, and the apply changed only the UDP one: over TCP the Service still
pointed at the pods' 53, where nothing listened. The first trial of this script read it
(`the cluster DNS pods listen on 53,8053`). The zones have both at 8053 (read on both, 21:43 UTC).
`scripts/argocd/kind-e2e.sh` and `lane-cases-kind.sh` now replace the Service, and print both ports:
`cluster DNS: Service 53/UDP -> pods 8053, 53/TCP -> pods 8053`. The earlier record's cases were
judged on lookups that were answered, and the lane's DNS rule names both ports for any protocol, so
its verdicts stand. Not tested on those clusters: a lookup over TCP, which the Service as it was
would have sent to a port the DNS pods no longer served.

**The name, resolved in the pod.** The first version of `every-address` used the image's `nslookup`.
On the Argo CD proof's cluster, where the registry's name is one label, it found no address while
curl resolved the name in the same namespace; the case failed with nothing asked. It now uses the
pod's own resolver (`getent ahostsv4`), the one curl uses (the image's curl is built without a
resolver of its own), and found the address there (one) and both on the fixture.

## The registry a zone is to read, from outside

[`registry-read-from-outside.txt`](registry-read-from-outside.txt): what the lane by name depends on,
read without credentials from a workstation (the project is public). The host is written
`<registry>`.

| Read | Answer | What it means for the lane |
|---|---|---|
| the name's addresses, three lookups | one A record, the same each time; no AAAA, no CNAME | one address to learn, from this resolver |
| `/v2/` without a token | 401, the token realm on the same host; TLS verified | the token is asked of the host the lane opens |
| the layer, the config and the signature's layer of a package published there | 200 each, no redirect | the blobs are served by the registry itself: no second host to open |
| port 80 of the host | no connection | no other port to ask: leave `OTHER_PORT` out on a zone |
| the repository's tags | a rehearsal package and its signature; nothing at the channel tag `main` | the first install on a zone needs a package published at `main` first |

A zone may resolve the name differently than this workstation did: `every-address` reads it there.

## The run on a zone

After the first install with `POLICY_REPOSITORY`, by whoever operates the zone (the run creates
pods):

```bash
KUBE_CONTEXT=<context> OTHER_HOST=<a public host that is not the registry> CLUSTER_NAME=<what to call the zone> \
  scripts/argocd/lane-cases.sh --out <dir>
```

It takes two to three minutes. The pods are named `ztd-lane-<case>-<run>`, live under a minute each in
`argocd` and in `default`, and are deleted; nothing else is changed. The directory it writes names
neither host and no address (the script checks that before it ends), so it can be added beside this
record as it is.

## How these were run

```bash
scripts/argocd/lane-cases-kind.sh <out-dir>
CILIUM_VERSION=1.19.6 scripts/argocd/lane-cases-kind.sh <out-dir>
CNI=cilium LANE_CASES_OUT=<dir> BIN=<dir> REPO_URL=<url> REVISION=<commit> scripts/argocd/kind-e2e.sh
```

On an arm64 Mac, the Argo CD proof as the earlier record describes
([What differed from the CI job](../policy-puller-registry-lane-kind-2026-12-07/README.md#what-differed-from-the-ci-job)).
Argo CD fetched the integration candidate the commits sit on (`ba0181ae`, the full commit), since
they were on no remote: `deployment/admission` and `deployment/helm/admission-gitops` are the same
in both (`git diff --quiet ba0181ae 6b3012f1 -- deployment/admission deployment/helm/admission-gitops`).
In `argocd-proof/e2e-verdict.txt` the repository URL is written `<REPO_URL>`, an address on kind's
network `<address>` and the run's temporary directory `<work>`. `shellcheck` reports nothing on the
two new scripts, and on `kind-e2e.sh` the six findings it had before.

## What it does not show

- A zone: the provider's build of Cilium 1.19.6, the zone's own namespace policies (their names on
  the zones differ from `deployment/argocd/argocd-values.yaml`), a pod's way out to a public host.
- The registry a zone reads, through the lane: its public certificate, its real addresses as the
  zone's DNS answers them, an answer that changes between lookups.
- The puller on a zone: no zone runs it yet, and no package is at the channel tag.
- kind's own CNI: these cases are for the lane by name, and stop on a lane by address.
- CI: neither script is run by a workflow.
