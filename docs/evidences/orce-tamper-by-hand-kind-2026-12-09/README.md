# The tamper hook's worker run by hand on two kind zones

Run of 2026-12-09, 22:16 to 22:50 UTC, on a workstation (Apple silicon, macOS;
`kindest/node` v1.35.8, kind v0.33.0, Helm 4.3.2, kubectl 1.37.2, Go 1.27.0, Docker 29.10.1, bash 5.3),
from a clean checkout of commit `b3a841f5`. `scripts/verify-atls-gateway/train-tamper-by-hand.sh` ran
on the kept clusters of a run of the two-zone proof: 26 checks, all passed (`verdict.txt`, exit
status 0, `environment.json`). It replaces the two records made earlier the same day: one of commit
`4503278b` (21 checks), in which the publisher's client was given to `by-hand.sh` as a file, and one
of this change made from the working tree before it was committed.

The hook is built into the ORCE image, and the
[record of the same day](../orce-tamper-hook-kind-2026-12-09/README.md) shows it called through ORCE,
with ORCE in the cluster that also holds the trust list's write API. Where ORCE runs on another
cluster than the TSPA, the worker is run by hand: an operator starts the same
`scripts/scenario-tamper/tamper.sh` from a workstation that holds the kubeconfigs of both zones,
through `scripts/scenario-tamper/by-hand.sh`, while ORCE drives the journey
([scripts/scenario-tamper](../../../scripts/scenario-tamper/README.md#by-hand-from-a-workstation)).
This record is that path: nothing of ORCE is installed, and every write of the scenario is made from
the workstation.

The client the worker writes with is the trust-list writer's own. It stays in the zone's secret
store: the worker reads it from there each time it calls the publisher, only while it holds the
writer's Lease, and keeps it nowhere. This run shows that with a secret store of its own
([The client under the Lease](#the-client-under-the-lease)).

| Step | What ran | Result |
|---|---|---|
| The two-zone proof, kept | `KEEP=1 scripts/verify-atls-gateway/verify.sh --kind` at commit `b3a841f5` (tree clean), its second start ([Found on the way](#found-on-the-way)) | 49 checks passed, 22:16:52 to 22:41:06 UTC (`atls-gateway-verdict.txt`, `atls-gateway-environment.json`) |
| The run by hand on that kept run | `train-tamper-by-hand.sh` at the same commit (tree clean) | 26 checks passed, 22:41:12 to 22:46:28 UTC |
| The same kept run prepared for a journey, and one journey by hand | `train-tamper-by-hand.sh --prepare`, then the commands it prints, from the same checkout | prepared 22:46:48 to 22:48:10 UTC; the journey 22:48:47 to 22:49:30 UTC (`prepared/`) |

The clusters and the registry were removed afterwards.

Reproduce:

```
KEEP=1 scripts/verify-atls-gateway/verify.sh --kind --out <dir>
scripts/verify-atls-gateway/train-tamper-by-hand.sh --out <dir>
scripts/verify-atls-gateway/train-tamper-by-hand.sh --out <dir> --prepare    # then the commands it prints
kind delete cluster --name ztd-atls-a; kind delete cluster --name ztd-atls-b; docker rm -f kind-registry-atls
```

## What ran where

| Part | In this run | Where it differs from the participant zones |
|---|---|---|
| Worker | `tamper.sh` on the workstation (macOS, bash 5.3), started by `by-hand.sh` with zone A's and zone B's kubeconfigs, a record, a token of the secret store and a state directory, and nothing else | the same |
| Secret store | OpenBao 2.7.0 in dev mode as the pod `ztd-mgmt/ztd-openbao-0` of zone B (the zone's names), in memory, listening inside the pod only, its audit log declared in its configuration and written to the container's output. It holds the client at `secret/train/tspa-client`. The operator's token has one policy, which may read that path and nothing else | the zone's own OpenBao, where the writer reads the same path. An operator's token there is not arranged ([below](#what-the-run-does-not-show)) |
| Way into the store | `client-openbao.sh`: one `bao kv get` inside the store's pod through `kubectl exec`, the token on standard input | the same |
| TSPA and resolver | the repository's stand-ins as one pod `ztd-mgmt/tcr` of zone A; the TSPA's write port is a mesh port, authorised for the writer's identity alone, which no workload of the run has | the trust framework's TSPA, in zone B. Here the forwards are pointed at zone A's cluster (`TAMPER_TSPA_KUBECONFIG`); on the zones that setting is left out |
| Path to the TSPA and the token issuer | `by-hand.sh` opens a `kubectl port-forward` to the Service each address names and tells curl to connect to it; the URLs stay the in-cluster ones | the same, to two Services of zone B |
| Token issuer | the stand-in's own token endpoint | the realm the TSPA trusts |
| Trust-list writer | in zone B: its Deployment as the chart names it, scaled to no pod (what `by-hand.sh` reads the framework and the addresses from), its Lease and checkpoint, and `scripts/train-writer/writer.py once` run from the workstation against zone B's API server | the writer's own pod |
| Public trust list | the TSPA's own read endpoint, through the forward | its public address (`TAMPER_LIST_URL`) |
| Probe | `probe-kubectl.sh` through zone A's kubeconfig: one request from zone A's caller, then the decision record zone A's egress gateway wrote for it. The caller is made from `scripts/scenario-tamper/probe-caller.yaml`, in place of the kept run's own | the zones have no caller yet; the same file is the one to apply ([below](#what-the-run-does-not-show)) |
| Cache window | the gateway's `ttlSeconds` is 10 and the worker waits 12 s | 300 s |
| Quiet period after taking the Lease from a live holder | 90 s | the same |

## Result

Baseline and channel. With zone B's gateway measurement published (`bd01a285e5fc…`), the A → B call
from the caller of `probe-caller.yaml` was answered 200 and zone A's egress recorded `established`
through that entry with `expectedCount` 1 (`established-accepted.json`). A mesh workload's request to
the TSPA's port got no answer: the worker's way in is the forward.

The preflight (`by-hand-preflight.txt`). `by-hand.sh preflight` read the framework and the two
addresses from the writer's Deployment in zone B, its Lease (no holder yet), the record, the list
through its own forwards, zone A's gateway and caller, and the state directory, and ended
`preflight: a tamper could start`. The list, its count of writes, the Lease and the lock were the
same before and after, and no forward was left open. The preflight does not read the client.

Stopped by `by-hand.sh` before the worker ran (the same four things compared before and after each):

| Call | What it said | File |
|---|---|---|
| `preflight` with zone A's kubeconfig given as zone B's | no writer there; `a tamper would not start` | `by-hand-preflight-exchanged.txt` |
| `tamper`, the question answered with another word than the framework's name | `not confirmed: nothing was written`, exit 2 | `by-hand-not-confirmed.txt` |
| `tamper` with no token of the store and no command | `the publisher's client has no source`, exit 2 | `by-hand-no-client.txt` |
| `tamper` with the client's secret given as a file, beside the store's token | `the publisher's client is given as a value or a file`, exit 2 | `by-hand-client-as-a-file.txt` |
| `tamper` while this machine holds one | `this machine already holds a tamper: restore it first`, exit 2 | `by-hand-second-tamper.txt` |

Refused by the store (`by-hand-refused-by-the-store.txt`). A tamper was started with a token the
store does not know. The worker took the Lease first, ran the command, got no client, called no
publisher and answered `503 HOOK-STEP-UNAVAILABLE`. The list and its count of writes were as before,
the lock was free and the Lease had no holder again.

An interrupt before the write (`by-hand-interrupted-before-the-write.txt`). With the writer the live
holder of the Lease, a tamper was started in a process group of its own and sent the interrupt signal,
as Ctrl-C does, two seconds after it took the Lease, inside the 90 s it waits before it first asks the
publisher. It left the list as it was with no write, the Lease without a holder, no lock on the
workstation and no forward. The writer's next pass took the Lease again (`writer-retaken.jsonl`).

The tamper (`by-hand-tamper.txt`, `job-tamper.json`). The operator typed the framework's name. The
worker took the Lease from the live writer in zone B by compare-and-swap and waited 90 s. Only then
did it hold the baseline to the record, with the client read from the store, and to the verifier's own
record of a new channel. It replaced the whole set through the publisher over the forward, with the
client read again, read the tampered value back alone, waited the cache window and read it again.
Afterwards the list held the tampered value alone after exactly one write (`tspa-writes.jsonl`), the
Lease named `scenario-tamper:tamper-1`, the lock was held on the workstation and no forward was left.
During the scenario a pass of the real writer ended with `not-leader`, naming the scenario, and wrote
nothing (`writer-during.jsonl`).

The run. The next A → B call got no answer. Zone A's egress recorded `refused`,
`CHAN-MEASUREMENT-MISMATCH`, for `spiffe://zone-b/gateway` and no channel (`refused-tampered.json`);
zone B's ingress recorded `refused` and no channel, and zone B's echo logged nothing of the call
(`refused-tampered-b-ingress.json`, `echo-b.log`).

The restore, by another operator (`by-hand-restore.txt`, `job-restore.json`). The baseline went back
through the same publisher with one write, the client read a third time, and was read back alone;
after the cache window the worker's probe opened a channel through zone A's kubeconfig, and zone A's
egress recorded `established` under it. The run's record names both operators and marks the takeover
(`hook-run-tamper-1.json`). The Lease had no holder, the lock was free, no forward was left, and the
next A → B call was answered 200 (`established-restored.json`).

An interrupt after the write (`by-hand-interrupted-after-the-write.txt`,
`by-hand-restore-after-the-interrupt.txt`). A second tamper was interrupted the same way two seconds
into its cache window. It left the tampered value published, the Lease naming the scenario and the
tamper recorded on the workstation with the status `tampered`, and no forward. A restore put the
baseline back with one write, its probe was recorded `established`, and the Lease and the lock were
free again (`hook-run-tamper-3.json`).

Last, the writer's next pass took the Lease again (`writer-after.jsonl`, `lease-after.json`).

### The client under the Lease

Two records that the worker does not write say when the client was read.

- A witness (`client-reads.jsonl`). `by-hand.sh` was given a `kubectl` that, before each call into
  the store's pod, reads the holder of the writer's Lease from zone B and notes it, and then passes
  the call on unchanged. It noted 7 calls: one for the tamper the store refused, three for each of
  the two tampers that wrote (the baseline's check, the write, and the restore's write). At each, the
  Lease named the scenario that made the call. None was made before a Lease was taken or after it was
  released.
- The store's own audit log (`store-audit.jsonl`, reduced to the client's path). It holds 6 answered
  reads of `secret/train/tspa-client`, each with the operator's policy, and the one write that put
  the client there. The refused token read nothing.

Neither the client's secret nor a token of the store is in a file of the worker's state directory, of
the script's working directory or of this record.

### Prepared, and a journey by hand

`train-tamper-by-hand.sh --prepare` was then run on the same kept run. It set the rehearsal's records
aside, made the stand-ins, the caller, the store and the writer's objects again, kept the operator's
token in a Secret of zone B, wrote the settings for the operator's terminal (`prepared/by-hand.env`:
paths and one command that fetches the token; no token and no secret) and ended with the preflight
(`prepared/preflight.txt`). No writer runs in that state and the Lease has no holder. That it starts
again on a kept run it has used is what lets a `--prepare` that stopped half way be repeated.

The commands it prints were then run from a shell (zsh) that had sourced those settings, the
framework's name given on standard input at each question (`prepared/journey-*`):

| Step | Result | File |
|---|---|---|
| The store asked what the operator's token may do on the client's path (`bao token capabilities secret/data/train/tspa-client` in the store's pod) | `read`; a token the store does not know: `permission denied` | `journey-0-token-capabilities.txt`, `journey-0-token-capabilities-unknown-token.txt` |
| `by-hand.sh preflight` | `preflight: a tamper could start` | `journey-1-preflight.txt` |
| `probe-kubectl.sh` | zone A's egress: `established` | `journey-2-probe-before.json` |
| `by-hand.sh tamper --measurement "$TAMPER_MEASUREMENT" --operator operator-1` | `ok` after 17 s; the Lease had no holder, so no wait after taking it | `journey-3-tamper.txt` |
| `probe-kubectl.sh`, and one request from the caller | zone A's egress: `refused`, `CHAN-MEASUREMENT-MISMATCH`; the request got no answer | `journey-4-probe-tampered.json`, `journey-5-call-tampered.txt` |
| `by-hand.sh restore --operator operator-1` | `ok`, `restored`, after 17 s | `journey-6-restore.txt` |
| `probe-kubectl.sh`, and one request from the caller | zone A's egress: `established`; the request was answered 200 | `journey-7-probe-restored.json`, `journey-8-call-restored.txt` |

The store's audit lines for that journey (`journey-9-store-audit.jsonl`) hold the two questions about
the token, which read nothing, and three reads of the client, all after the tamper had taken the
Lease: for its check of the baseline, for its write, and for the restore's write. Asking the store
what a token may do is therefore a way to try a token before a tamper without reading the client
outside the Lease.

## What the run does not show

- A write to the trust framework's TSPA through a forward, with a token of its realm. The TSPA and the
  token issuer here are stand-ins.
- The zone's own OpenBao. The store here is a dev-mode one that the run fills; `client-openbao.sh`
  was not run against a zone. An operator's token there, with a policy that may read
  `secret/data/train/tspa-client`, is not arranged: the writer's own role is bound to the writer's
  account.
- The participant zones. `by-hand.sh preflight`, which only reads, was run against them on
  9 December 2026: both API servers, the writer and its live Lease, the record, the TSPA and the token
  issuer through the forwards, and the public list holding the record's value alone for the gateway
  all held. Two points did not: neither zone had the attested gateway installed, and the verifying
  zone had no caller for the probe. A tamper would not start there, and `by-hand.sh` says so.
- The caller on the zones. `probe-caller.yaml` was applied on the kind zone only. Read on the
  verifying zone the same day, without a change: its data plane has the same two admission policies
  as the kind zone's, the workload already there carries the same mesh label, annotation and user,
  and the image runs there under the same digest. That read says the pod would be admitted into the
  namespace, and no more: this record first left the entry in the gateway's `egress.callers` to the
  zone's rollout, which a zone file may not carry (corrected on 10 December 2026). A zone's attested
  egress admits the Connector's zone gateway alone (ZT-26, held by
  `scripts/ci/check-policy-l7-owner.sh`), so on a zone the file is not applied and the probe's
  request goes through the zone gateway, a path that no run here shows
  ([scripts/scenario-tamper](../../../scripts/scenario-tamper/README.md), "Not done here").
- The zones' times: a 300 s cache window on each side, and a Lease written for an hour. One forward
  to the zones' TSPA Service, left without traffic for 330 s, still carried a read afterwards (the
  same day, read only).
- A workstation that sleeps or loses its network in the middle of a run. The forwards are started
  again when they end; that was not exercised.
- `by-hand.sh` on Linux. The worker's own tests ran on both ([below](#found-on-the-way)).

## Found on the way

- The client was used outside the Lease. Until this change the worker asked the publisher for the
  baseline before it took the Lease, and a restore with no record on the machine asked it for each
  gateway's entry with no Lease at all; each of those calls takes a token with the client. The worker
  now takes the Lease first when its client comes from a command, and a restore with no record reads
  no entry. With the new cases, the worker of the commit before the change fails 16 of 90
  (`worker-tests.txt`); the changed worker passes all 90 on macOS and all 90 inside the ORCE image.
- A plane namespace admits no pod outside the mesh. While the rehearsal was being written, the
  store's first pod was refused by the zone's admission policy for the proxy's settings, since it
  asked not to be injected. It is now a member of the mesh with an account of its own, as every pod
  of the plane is, and the caller of `probe-caller.yaml` is written the same way.
- OpenBao 2.7.0 takes no audit device through its API. The store's audit log is declared in its
  configuration instead.
- The workstation's network. The two-zone proof pulls every image anew into each new pair of
  clusters and allows the CNI's install ten minutes per zone; the CNI's images came to about 700 MB
  for a zone. From a clean checkout it stopped there twice that evening before any check: at 21:27
  UTC, with the workstation downloading at 20 to 160 kB/s from four unrelated servers, and at 22:15
  UTC, one image short on one node, after the link had been changed. The start right after it,
  with the link at several MB/s, is this record's. The two zones for a journey are therefore to be
  built ahead of the day, on a working link.
- A recorded process number that belongs to another process (the earlier run). The worker keeps the
  number of the process that tampered, and a restore waits while that process is alive. It told the
  worker from another process by `/proc`, which a macOS workstation does not have; it asks `ps`
  there.
- A command a script starts in the background has the interrupt signal ignored, and so has everything
  it starts (the earlier run). The rehearsal's interrupted runs set the signal back to its default
  before they start `by-hand.sh`, as a terminal does.

## Files

`verdict.txt`, `environment.json`: the 26 checks and the run's settings; `atls-gateway-verdict.txt`,
`atls-gateway-environment.json`: the kept two-zone proof. `by-hand-*.txt`: each call of `by-hand.sh`
as the operator saw it, local paths replaced. `client-reads.jsonl`, `store-audit.jsonl`: the witness's
notes and the store's audit lines for the client's path. `job-tamper.json`, `job-restore.json`: the
worker's events and result. `hook-calls.jsonl`, `hook-run-tamper-1.json`, `hook-run-tamper-3.json`:
the worker's own records on the workstation. `record-b-baseline.json`: the gateway's measurement
record. `tspa-writes.jsonl`, `publish-outside-the-hook.txt`: every write the stand-in TSPA received,
and the baseline's publication. `writer-before.jsonl`, `writer-retaken.jsonl`, `writer-during.jsonl`,
`writer-after.jsonl`, `lease-after.json`: the real writer's passes and the Lease at the end.
`calls.txt`, `established-accepted.json`, `refused-tampered.json`, `refused-tampered-b-ingress.json`,
`established-restored.json`, `decisions-a-egress.jsonl`, `decisions-b-ingress.jsonl`, `echo-b.log`:
the three A → B calls and what the gateways recorded; `decisions-a-ingress.jsonl` holds the start
record of zone A's ingress, which the set-up rolls out. `prepared/`: the settings the prepare mode
wrote (`by-hand.env`, `environment.json`), its preflight and the journey run after it. `worker-tests.txt`: the worker's tests on macOS
and inside the ORCE image, and the earlier worker against the same tests, from the files of commit
`6d7d57c1`; the worker, its tests and the publisher are the same files in `b3a841f5`.
