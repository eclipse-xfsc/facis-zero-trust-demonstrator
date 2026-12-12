# The tamper probe through the zone gateway, and the pooled channel: kind

Run of 2026-12-10, 11:44 to 13:31 UTC, on a Linux host (x86_64, 6 CPUs, 11 GiB memory; kind v0.33.0,
`kindest/node` v1.35.8, kubectl 1.37.1, Helm 4.3.0, Docker 29.8.2, cilium-cli 0.20.1; Go 1.27.0 in the
`golang:1.27.0` container, called through a `go` wrapper on `PATH` that runs it offline with the
module cache read-only, since Go is not installed on the host), from a clean checkout of commit
`b65e45fe` (`git status --porcelain` empty). Setup, steps, retry and mcd each say so in their first
line (`commit b65e45fe0e3274f820cec53f0d73bfeae100853d, dirty: 0 path(s)`); the output of preflight and
of teardown carries no such line.

`b65e45fe` is that commit as it was before this branch was rebased onto a later integration
candidate, and it is no longer on the branch; the raw files keep the hash the run printed. The
rebased commit that carries it is `a4429bcc` ("Document the tamper probe's caller at zone A's zone
gateway from S6"). Outside `docs/` the two trees differ in three files only, each in its comments or
prose: `scripts/scenario-tamper/README.md`, the comment at the head of
`scripts/scenario-tamper/probe-caller.yaml` and the comment at the head of
`scripts/verify-atls-gateway/train-tamper-by-hand.sh`. The objects of `probe-caller.yaml`, which the
prepare mode of `train-tamper-by-hand.sh` applies as zone A's caller, and that script's commands are
the same at both. Every other path outside `docs/` is identical, among them `scripts/scenario-tamper/gateway-pool-kind.sh`,
`tamper.sh`, `by-hand.sh`, `probe-kubectl.sh` and `client-openbao.sh` beside it,
`scripts/verify-connector-channel/`, the rest of `scripts/verify-atls-gateway/`, and the charts and
code the composition built and installed (`deployment/`, `cmd/`, `internal/`).

`scripts/scenario-tamper/gateway-pool-kind.sh` measures what the zone window's runbook writes for the
tamper scenario's probe from S6 on ([The zone window](../../environments/zone-window.md#the-tamper-probes-caller-from-s6)):
the probe sent from `ztd-caller` through zone A's zone gateway
(`TAMPER_PROBE_URL=http://ztd-connector-gateway:8080/echo`), and a restart of that zone gateway at
three moments, each against the same moment without the restart; then what a restart costs, what
each probe leaves on zone B, and the two alternatives to the restart. It is a measurement, not a
check: it records what happened and passes or fails nothing.

| Step | Command | UTC | Result |
|---|---|---|---|
| The composition and the tamper's stand-ins | `gateway-pool-kind.sh setup` | 11:44:16 to 12:57:27 | `scripts/verify-connector-channel/kind.sh` (`KEEP=1`) exit 0: 49, 8 and 23 checks passed and the role rows passed (`setup/composition-verdict-*.txt`); `train-tamper-by-hand.sh --prepare` exit 0 |
| Pre-flight | `gateway-pool-kind.sh preflight` | 12:57:40 | `preflight: a tamper could start` (`preflight.txt`) |
| Cycles 1 to 3, steps 4b and 4a | `gateway-pool-kind.sh steps` | 12:57:51 to 13:11:56 | exit 0 (`steps/`) |
| Step 5: the probe retried with a cap | `gateway-pool-kind.sh retry` | 13:12:20 to 13:19:33 | exit 0 (`steps/5-retry/`) |
| Step 4c: `egress.peer.maxConnectionDuration` 1m | `gateway-pool-kind.sh mcd` | 13:20:33 to 13:29:36 | exit 0; the release's values given back, rendered `840s` as before (`steps/4c-max-connection-duration/`) |
| Teardown | `gateway-pool-kind.sh teardown` | the time after it: 13:30:49 (its start is not in the raw output) | exit 0: `terminal-teardown.txt` holds five container IDs (the IDs `docker rm` printed; by the script, the node containers of the two clusters and the registry, which the file does not name), `teardown exit 0` and the time. Which images were removed is not in the raw output (`docker rmi`'s output went to `/dev/null`) |

Reproduce (a fresh `--out` outside the repository, from a shell without `GATEWAY_POOL_KIND_CLEARED`,
exported functions, `DOCKER_HOST`, `DOCKER_CONTEXT` or proxy variables):

```
MIN_FREE_GB=20 DISK_FLOOR_GB=10 scripts/scenario-tamper/gateway-pool-kind.sh setup --out <run>
scripts/scenario-tamper/gateway-pool-kind.sh preflight --out <run>
scripts/scenario-tamper/gateway-pool-kind.sh steps --out <run>
scripts/scenario-tamper/gateway-pool-kind.sh retry --out <run>
scripts/scenario-tamper/gateway-pool-kind.sh mcd --out <run>
scripts/scenario-tamper/gateway-pool-kind.sh teardown --out <run>
```

## What ran where

| Part | In this run | On the zones |
|---|---|---|
| Zones | two kind clusters, `ztd-atls-a` and `ztd-atls-b`, each one control plane and one worker, Cilium 1.20.2 (`scripts/verify-atls-gateway/verify.sh` at `b65e45fe` installs the chart with a literal `--version 1.20.2`, line 211; not in the raw output), the composition of `scripts/verify-connector-channel` | the participant zones |
| Caller | `ztd-caller` from `probe-caller.yaml`, in the mesh, named in the zone gateways' `egress.callers` by the composition | the same manifest, named in zone A's zone gateway's list at S6 |
| Zone gateway | `ztd-connector-gateway` in the channel mode, one replica, Envoy `--concurrency 2`, `max_connection_duration: 840s` (`setup/ztd-connector-gateway-envoy.yaml`) | the same chart |
| Zone B's answer | the stand-in Participant behind zone B's entry, on the path `/echo` | the Participant; its answer to `/echo` is not stated |
| Cache window | the egress's resolved list kept 10 s (`ttlSeconds`), the worker waits 12 s; 60 s for the restore of cycle 2 (`RESTORE_TTL`) | 300 s |
| Zone A's entry and its reader | scaled to no pod during each step, so its tunnel reads open no channel there; started again for step 4a | the tunnel comes at S7, the entry at S9 |

## Result

Times are UTC. Each quoted line is from the files named, as the run wrote them (addresses are
written `<cluster-address>`, the run's directory `<run>`).

### Cycle 1: no restart where the runbook restarts (`steps/1-no-restart/`)

- Warm-up through the zone gateway: `warm: 5 calls, 1 channel(s) established at zone A's egress`
  (12:58:14; the channel's `established` record at 12:58:08).
- **A0**, the tamper with its baseline probe through that warm pool: `by-hand A0-tamper-warm exit 1:
  {"status":409,"code":"TAMPER-BASELINE-NOT-REPORTED"}`, "the verifier did not accept the running
  gateway under the published value"; nothing was published. The probe found no record: no
  decision was written at zone A's egress between the warm-up's channel and the restart that
  followed.
- **A1**, the zone gateway restarted, then the tamper: exit 0, status 200. Its probe opened a channel,
  `established` at 12:58:45.987, binding `2b453b8c…`, under the published value.
- **B0**, after the tamper's result, ten calls through the warm gateway: ten `200`, and `B0-journey-warm:
  egress decisions since the first call: []`. A call's record at the zone gateway:
  `{"flags":"-","method":"GET","path":"/echo?msg=B0-journey-warm-1",…,"status":200,"time":"2026-12-10T12:59:03.021Z","tls":"TLSv1.3",…}`.
  Three more probes: `<no record>` each.
- **C0**, the restore without a restart: `by-hand C0-restore-warm exit 1:
  {"status":502,"code":"TAMPER-RESTORE-NOT-PROVEN"}`, "the baseline is published, but the verifier did
  not accept the running gateway under it". After a restart, the restore again: exit 0, its probe's
  channel `established` at 13:00:53.

As read from the code: through a pool that holds a channel accepted before the change, the
journey's calls are answered and no decision is written, and the worker's baseline and restore
probes find no record.

### Cycle 2: the runbook as written (`steps/2-runbook/`)

- **A1**: restart, then the tamper: exit 0; baseline channel `established` at 13:01:41.
- **B1**: restart after the tamper's result, then ten calls: ten `503`, each with two `refused`
  records at zone A's egress, 20 in all, each `"reason":"atls: peer rejected by verifier",
  "code":"CHAN-MEASUREMENT-MISMATCH"`. The zone gateway's record of the first:
  `{"flags":"URX,UF",…,"path":"/echo?msg=B1-journey-after-restart-1",…,"status":503,"time":"2026-12-10T13:02:16.103Z","tls":null,…}`
  (`URX`: the route's one retry on a connect failure was used, hence two channels per call). The
  probe after them: `{"role":"egress","decision":"refused","reason":"atls: peer rejected by verifier","peer":"spiffe://zone-b/gateway","code":"CHAN-MEASUREMENT-MISMATCH","detail":"the peer presented 1 measurement(s) [bd01a285e5fc...], TRAIN expects 1 value(s) [77e2e7310f19...]"}`.
- **C1**: `by-hand.sh restore` with a 60 s cache window; when it printed its `cache-expiry` event as
  `running` (13:02:40), the zone gateway was restarted from a second process: 13:02:41.7 to
  13:02:53.9, one pod left, inside the window. The restore's probe (13:03:41 to 13:03:44) opened a
  channel, `established` at 13:03:42.5: exit 0, status 200. Three calls after it: `200`.

### Cycle 3: moment C without its restart (`steps/3-c-control/`)

A1 and B1 as in cycle 2 (exit 0; ten `503`, 20 `refused` records), then the restore with no restart:
exit 0, status 200, its probe's channel `established` at 13:05:46.7. After B1 the pool held no
accepted channel (every channel since the restart had been refused), so the restore's probe opened
one without the restart, as the runbook says of that case.

### Step 4b: what a probe through the zone gateway leaves on zone B (`steps/4b-zone-b/summary.txt`)

Each of three probes: `ingress-b decisions 0, entry-b requests 1, allow-list-b decisions 1,
participant lines 1`; 20 s without a probe: `ingress-b decisions 0, entry-b requests 0, allow-list-b
decisions 0, participant lines 0`. These three probes rode the pooled channel of cycle 3's restore
(`<no record>` each), so zone B's attested ingress wrote no decision; one request reached zone B's
entry, its allow list decided once, and the stand-in Participant wrote one line, per probe. A probe
that opens a channel adds one decision at zone B's attested ingress per channel (cycles 1 to 3: one
`ingress-b` record per `established` or `refused` record at zone A's egress); a refused request opens
two, the route's retry.

### Step 4a: what a restart costs (`steps/4a-restart-side-effects/`)

Zone A's entry started again with its reader; the zone gateway restarted at 13:08:58.7 (ready, one
pod, at 13:09:17.1) while calls ran one after another with a half-second pause, 182 calls from
13:08:04 to 13:10:27 (one every 0.8 s):
`calls in flight: 182 answered 200, 0 not; first and last not 200: ; longest call: 0.138679 s`.
The longest call, at 13:09:10.214, is the first through the new pod: it waited for the channel
`established` at 13:09:10.58; the others took 0.011 to 0.079 s, median 0.018 s (`inflight.txt`). The reader read every
30 s, not every minute (`refresh` 1m; it reads ahead of the held list's end by half the refresh,
`services/connector/admit.go`, `nextRead`), and every read was `verified`, the one at 13:09:04.1
included, during the restart: its channel was `established` at 13:09:03.96, and its tunnel record is
in neither pod's kept log. That is consistent with the replaced pod serving it while it drained, its
log after 13:08:58 having gone with it; which pod served it was not read. No read was cut in this
run.

Restart durations of the zone gateway in this run, `rollout restart` to one pod left: 11.8 to 35.0 s
(13 restarts of `ztd-connector-gateway`).

### Step 5: the probe retried with a cap, no restart (`steps/5-retry/`)

`RETRY_TRIES=20`, `RETRY_SECONDS=300`, on a warm pool (one channel, 13:12:34):

- **R1**, the tamper's baseline probe retried: `R1-baseline: {"tries":20,"seconds":249,"decision":null,"capReached":true}`,
  then `409 TAMPER-BASELINE-NOT-REPORTED`. No try opened a channel: no decision at zone A's egress
  between 13:12:34 and the restart that followed.
- **R2**, after the tamper's result (the tamper made after a restart), the retried probe alone:
  `R2-tampered: {"tries":2,"seconds":17,"decision":"refused","capReached":false}`; then five calls:
  `200, 200, 503, 503, 200`, two `refused` records for each `503`.
- **R3**, the restore's probe retried: `R3-restore: {"tries":4,"seconds":40,"decision":"established","capReached":false}`,
  the restore exit 0, status 200.

R1 and R2 differ from what one pool would give. What was read: the zone gateway runs two Envoy
workers (`--concurrency 2`), each with a pool of its own, and Envoy hands a request to the worker of
the downstream connection it arrives on. After the step (13:20:24), for the pod started at 13:17:28,
the zone gateway's sidecar held 2 connections to the zone gateway's Envoy, opened since that start and
carrying 15 requests, and `ztd-caller`'s sidecar 2 connections to the zone gateway carrying the same 15
(`steps/5-retry/sidecar-connections.txt`, read by hand after the step, not by the script). No
per-worker count was read, and nothing was read for the pod that served R1. The results are
consistent with this: requests carried over a few long-lived sidecar connections, so in R1 every try
landed where the pool held the accepted channel and none opened one, and in R2 and R3 some requests
landed on a worker whose pool held no channel and opened one, refused under the tampered value (the
`503`s of R2, and its second try) or accepted under the restored one (R3's fourth try). The probe
does not choose where a try lands.

### Step 4c: `egress.peer.maxConnectionDuration` 1m, no restart of the listed zone gateway while the setting was in force but the upgrade's own (`steps/4c-max-connection-duration/`)

- The release upgraded over its own values with the setting: `rendered max_connection_duration: 60s`
  (before: `840s`), the zone gateway restarted once to take it.
- Idle, 180 s with no call: `0 channel(s) established at zone A's egress`.
- One call every 2 s for 180 s (79 calls): `3 channel(s) established`, at 13:24:41.5, 13:25:42.7 and
  13:26:43.1, one every 61 s.
- The tamper, its probes through the unlisted zone gateway (restarted first), so the listed pool was
  not touched: exit 0, status 200, result at 13:28:16.48. The first call through the listed zone
  gateway after it, at 13:28:16.5: `503`, two `refused` records `CHAN-MEASUREMENT-MISMATCH`, zone
  gateway record `{"flags":"URX,UF",…,"path":"/echo?msg=after-tamper-1",…,"status":503,…}`. The
  summary line prints it as `0 s (call 1)0`: the trailing `0` is a defect of that message, not a
  value (`calls.txt` holds the call). The listed pool's last channel had been opened at 13:26:43, 93 s
  before the result, and the connection was closed once idle after 60 s, so the first call after the
  result opened a channel. The time from the result to the first refusal was 0 s here because the
  tamper itself (13:27:56 to 13:28:16) and the unlisted zone gateway's restart before it took longer
  than the 60 s.
- The restore, its probes through the unlisted zone gateway: exit 0; the release's values given back,
  then the listed zone gateway restarted once more so that the old value is in force (13:29:21.389 to
  13:29:35.822): `rendered max_connection_duration: 840s; the same as before: yes`.

### Against what the code reading expected

| Expected from the code reading | Measured | |
|---|---|---|
| without a restart, a call after the tamper through a warm pool: `200`, no new decision | cycle 1, B0: ten `200`, no decision | as expected |
| | step 5, R2: `200, 200, 503, 503, 200` | not as expected; consistent with two worker pools, one empty (above) |
| with a restart before it: `503`, a `refused` record `CHAN-MEASUREMENT-MISMATCH` | cycles 2 and 3: ten `503` each, 20 `refused` records each | as expected; two records per call, the route's retry |
| the baseline probe without a restart: no record, `409 TAMPER-BASELINE-NOT-REPORTED` | A0, and R1 over 20 tries in 249 s | as expected |
| the restore probe without a restart: no record, `502 TAMPER-RESTORE-NOT-PROVEN` | cycle 1, C0 | as expected |
| | cycle 3 (after B1's restart and refusals) and R3 | the probe opened a channel: the pool held none (cycle 3); in R3 a try opened one, consistent with it landing on an empty pool |

### Setup's negative control

`ztd-caller directly at ztd-atls-gateway-egress:8080: status 000command terminated with exit code 52;
egress records since: 1` (`setup/summary.txt`): no HTTP answer (curl's exit 52, an empty reply). The
count is of the JSON lines in the attested egress's log since the call, decisions or not; the line
was not examined before the clusters were removed, and what it was is not known.

## What it proves

On kind, with this composition and these stand-ins, on the path `/echo`:

- A pooled connection of the zone gateway carries calls and probes on a channel accepted before the
  tamper, with no new decision: the probe's baseline and restore fail (`409`, `502`) and the journey's
  calls are answered (cycle 1).
- The runbook's restarts make the next request through the zone gateway open a channel at each of the
  three moments: the baseline and the restore were proven in every cycle that restarted, and every
  call after B's restart was refused with `CHAN-MEASUREMENT-MISMATCH` (cycles 2 and 3).
- A restart of the zone gateway lost no call of 182 in flight, the first call through the new pod took
  0.14 s against 0.011 to 0.079 s (median 0.018 s) for the others, and a tunnel read during the restart
  was verified (step 4a, once).
- The probe retried with a cap of 20 tries did not get a record in 249 s at moment A (R1), and got one
  after 2 and 4 tries at the other two moments (R2, R3); the results are consistent with it depending
  on which Envoy worker's pool a try lands on, which was not read directly.
- With `maxConnectionDuration` 1m, no channel was opened while idle, one every 61 s under one call
  every 2 s, and the first call after the tamper's result was refused (step 4c, once).

## What it does not prove

- Anything on the zones. Nothing here ran on zone A or zone B; the zones' cache window is 300 s, not
  10 or 60 s, their traffic through the zone gateway is not this run's, and their Participant's answer
  to `/echo` is not stated.
- One composition, two kind clusters on one host, one run of each step. The results are
  timing-dependent: which worker takes a request, whether a restart falls on a read in flight, how
  long a tamper takes against `maxConnectionDuration`. A cost of 0 failed calls is one run's, not a
  bound.
- Stand-in workloads: the caller, the Participant behind zone B's entry, the TSPA and resolver, the
  secret store.
- `maxConnectionDuration` at moment A or C: step 4c sent the tamper's probes through the unlisted
  zone gateway, so how the setting acts on the probe through the listed one is not measured; nor does
  the setting make a probe open a channel within less than its duration.
- A restart of the zone gateway that cuts a tunnel read in flight, or zone A's entry admitting from its
  held list meanwhile.

## Found on the way

- The step 4c message `first call ... after the tamper's result` appends the value twice when it is 0
  (`0 s (call 1)0`); the measured value is in `calls.txt` and the zone gateway's record. The message is
  left as it ran.
- The reader of zone A's entry reads every 30 s with `refresh` 1m (above), where the script's header
  at `b65e45fe` says one channel a minute (corrected in a later commit); step 4a's restart, timed one
  minute after the first read less 5 s, fell 5 s before a read.
- The script's header at `b65e45fe` says step 4c makes no restart of the listed zone gateway after
  its upgrade (corrected in a later commit); it restarts it once, right after the upgrade, so that the
  new value is in force, and not again while the setting is in force; once more after the values are
  given back (13:29:21.389 to 13:29:35.822, `steps/4c-max-connection-duration/summary.txt`).
- The script at the head of the branch differs from `b65e45fe` in its comments and, since this run, in
  three pieces of code: teardown's proof of what the run made (now the registry bounded by the run's
  logs on both sides; images matched by the exact references the run makes, and an image whose ownership
  is not proven left and printed rather than removed), the name of the file teardown writes
  (`removed-<time>` in the script at `b65e45fe`, its line 463; `teardown-<time>` now; the record holds
  neither), and `with_ts`, which now counts and reports the log lines it cannot parse. In this run
  teardown's proof ran in its `b65e45fe` form, and so did `with_ts`, which formatted every step's
  records and left out a line it could not parse without saying so. Whether any line was left out is not
  in the raw output. What the raw files do show: in each step that kept both files the decision records
  of zone A's attested egress and of zone B's attested ingress, read from the two clusters' logs, are
  equal in number (4, 25, 22, 9, 7 and 9 in `steps/1-no-restart`, `2-runbook`, `3-c-control`,
  `4a-restart-side-effects`, `4c-max-connection-duration` and `5-retry`), as step 4b above says of
  cycles 1 to 3; both went through `with_ts`, so the match does not rule out a line left out of each. In
  step 4b the stand-in Participant's lines, counted without `with_ts`, equal the entry's requests,
  counted with it (1 per probe, 0 in the control). Seven calls of `calls.txt` answered `200`, `warm-2`
  to `warm-4` of cycle 2 and `warm-1` to `warm-4` of cycle 3, have no record in the zone gateway's log,
  read right before the restart that followed them 1.5 to 5.8 s later. The zone gateway's Envoy writes
  its access log in batches: the chart passes it no flush flag (its arguments are `-c`, `--log-level`
  and `--concurrency`, `deployment/helm/connector-gateway/templates/workload.yaml`, line 54), so
  Envoy's default interval applies, and the log's `ts` values, the time each line reached the pod's log,
  come in batches 10 s apart: in `steps/4a-restart-side-effects/gateway-a-listed.jsonl` the record of
  `"time":"2026-12-10T13:09:11.371Z"` has `"ts":"2026-12-10T13:09:19.539430926Z"`, the ten after it up
  to `"time":"2026-12-10T13:09:19.239Z"` the same second, and the next, of
  `"time":"2026-12-10T13:09:19.958Z"`, `"ts":"2026-12-10T13:09:29.540292659Z"` (the script waits 12 s
  for it, its comment in `collect`). The raw files do not tell a record not yet written from a line
  left out.

## Files

| File | What |
|---|---|
| `environment.txt` | the commit, the host and the tool versions; the two-zone proof's `environment.json` |
| `setup/setup.txt`, `setup/summary.txt` | setup's lines; the negative control |
| `setup/composition-verdict-*.txt` | the verdicts of the composition's own checks |
| `setup/egress-config.json`, `setup/egress-callers.jsonl` | zone A's attested egress: its TRAIN settings and its callers' policies |
| `setup/ztd-connector-gateway-envoy.yaml`, `setup/ztd-unlisted-gateway-envoy.yaml` | the zone gateways' rendered Envoy configuration |
| `preflight.txt` | `by-hand.sh preflight` |
| `steps/<step>/summary.txt` | each step's timeline |
| `steps/<step>/by-hand-*.txt`, `probe-*.txt`, `calls.txt`, `inflight.txt`, `retry-*.jsonl` | `by-hand.sh`'s output, the probes, every call's status and duration, the retried tries |
| `steps/<step>/egress-a*.jsonl`, `egress-a-decisions.txt`, `ingress-b.jsonl`, `gateway-a-*.jsonl`, `entry-b.jsonl`, `allow-list-b.jsonl`, `reader-a.jsonl` | the decision records of zone A's attested egress and zone B's attested ingress, the zone gateways' access records (a replaced pod's kept before its restart), zone B's entry and allow list, zone A's reader |
| `steps/5-retry/sidecar-connections.txt` | the sidecars' connections to the zone gateway, read after step 5 |
| `steps/4c-max-connection-duration/helm-upgrade.txt` | the two upgrades of step 4c (Helm prints the host's local time, UTC-1) |
| `terminal-*.txt` | each command's terminal output |

The release values step 4c kept to give back are not included: they hold the run's certificates.
