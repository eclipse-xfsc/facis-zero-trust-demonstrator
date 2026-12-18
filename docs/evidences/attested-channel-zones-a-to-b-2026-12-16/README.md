# The attested channel from zone A to zone B on the zones: 15 and 16 December 2026

Four runs on the two live zones. In each try of runs 1 to 3, zone A's attested gateway (egress) opened
one channel to zone B's attested gateway (ingress), and both ends recorded it as `established` after
`mutual_attestation`, over TLS 1.3 (`tlsVersion` 772), with the same channel binding. Of run 4 only
this is kept: per try, the same binding at zone A and at a zone B pod.

| Run | When (UTC) | Tries | Zone B ingress pods reached | What this folder holds |
|---|---|---|---|---|
| 1 | 15 Dec, 16:53 to 16:55 | 7, all established | 3 of 3 | the decision line of each end, per try |
| 2 | 16 Dec, 12:48 to 12:50 | 7, all established | 3 of 3 | the decision line of each end, per try |
| 3 | 16 Dec, 21:04 to 21:05 | 5, all established | 3 of 3 | summary and bindings only |
| 4 | 16 Dec, 21:09 to 21:10 | 7, each with the same binding at both ends | 3 of 3 | summary and bindings only |

26 tries, 26 different bindings, no refusal recorded. This record claims no requirement as met; what
the runs did not show is listed under [Not demonstrated in the zones](#not-demonstrated-in-the-zones).

## Between which workloads

- Zone A, namespace `ztd-data`: the Deployment `ztd-atls-gateway-egress` (one pod), role `egress`. It
  names its peer as `spiffe://zone-b.trust.facis.cloud/gateway`, vouched for by the TRAIN entry
  `4989e45c-b9d1-56bd-8794-1a77faaba939`.
- Zone B, namespace `ztd-m3-b`: the DaemonSet `ztd-atls-gateway-ingress` (three pods), role `ingress`.
  It names its peer as `spiffe://zone-a.trust.facis.cloud/gateway`, vouched for by the TRAIN entry
  `3724e47e-2289-597c-83c3-d7762614cc2a`.
- Zone B's pods were replaced on 16 December between run 1 and run 2, so the pod names of run 1 differ
  from those of runs 2 to 4.

The gateway and its decision records are described in [the attested-channel gateway](../../atls-gateway.md)
and [the attested channel control](../../attested-channel.md).

## Image

| Run | Image of the attested gateway | Basis |
|---|---|---|
| 1 | `atls-gateway@sha256:f012deeab39d12bfa721594bd2cc0c34681a2814fd78a874d1f8e7d6d3468ce2` at both ends | `zone-record-2026-12-15/environment.json` and `verdict.txt`, read from the pods one minute after the last try |
| 2 | the same digest, not recorded by the run itself | collector's notes, not in this folder: zone A's egress pod had the same name as in run 1, and a listing of zone B's new pods taken earlier that day shows this digest |
| 3, 4 | not recorded | the same zone B pod names as run 2; nothing else |

## How it was collected

Each try of runs 1 and 2, from a workstation with access to both clusters:

1. a TCP connection was opened from inside zone A's connector gateway pod (`ztd-connector-gateway`,
   container `envoy`) to port 8080 of the Service `ztd-atls-gateway-egress`, and read until it closed
   (`bash`, `/dev/tcp`, under a 25 second limit). Nothing was sent;
2. three seconds later the decision lines written since the start of the try were read from the
   `atls-gateway` container of zone A's egress pod and of each of zone B's ingress pods
   (`kubectl logs --timestamps --since-time`);
3. the try passed when zone A had exactly one new `established` line and exactly one zone B pod had a
   line with the same binding.

Runs 1 and 2 saved those lines. Run 3 was a health check made with a shorter collector: the same
connection and the same reads, a try passing when zone A had exactly one new `established` line and a
zone B pod had a line with that binding, both after `mutual_attestation` and with `tlsVersion` 772. It
saved only its result. Run 4's collector is not among the material this record was made from; its
summary has the same form.

Clocks: in runs 1 and 2 the `ts` of a line is the timestamp its own cluster's container runtime gave
it. Zone A and zone B are different clusters with different clocks, so the two times of a try cannot be
ordered against each other: in run 2, zone B's time is earlier than zone A's in 5 of the 7 tries. In
runs 3 and 4 the times are those of the collecting workstation, written after the reads of each try.

## Run 1: 15 December, 16:53 to 16:55 UTC

| Try | Zone B pod | Time at zone A | Time at zone B | Zone A decision / reason | Zone B decision / reason | TLS version, A / B | Same binding |
|---|---|---|---|---|---|---|---|
| 1 | `ztd-atls-gateway-ingress-dht4v` | 2026-12-15T16:53:28.853878905Z | 2026-12-15T16:53:28.856244442Z | `established` / `mutual_attestation` | `established` / `mutual_attestation` | 772 / 772 | yes, `a4da3d638a73…` |
| 2 | `ztd-atls-gateway-ingress-k2q7t` | 2026-12-15T16:53:48.691630156Z | 2026-12-15T16:53:48.691820179Z | `established` / `mutual_attestation` | `established` / `mutual_attestation` | 772 / 772 | yes, `ef3a7219df95…` |
| 3 | `ztd-atls-gateway-ingress-dht4v` | 2026-12-15T16:54:09.009714526Z | 2026-12-15T16:54:09.011425530Z | `established` / `mutual_attestation` | `established` / `mutual_attestation` | 772 / 772 | yes, `6850058b8980…` |
| 4 | `ztd-atls-gateway-ingress-dht4v` | 2026-12-15T16:54:28.794948908Z | 2026-12-15T16:54:28.796553124Z | `established` / `mutual_attestation` | `established` / `mutual_attestation` | 772 / 772 | yes, `e572e80d1dfb…` |
| 5 | `ztd-atls-gateway-ingress-k2q7t` | 2026-12-15T16:54:48.735344987Z | 2026-12-15T16:54:48.736809506Z | `established` / `mutual_attestation` | `established` / `mutual_attestation` | 772 / 772 | yes, `26ec4a879820…` |
| 6 | `ztd-atls-gateway-ingress-k2q7t` | 2026-12-15T16:55:09.545002061Z | 2026-12-15T16:55:09.545636739Z | `established` / `mutual_attestation` | `established` / `mutual_attestation` | 772 / 772 | yes, `646609c81bc8…` |
| 7 | `ztd-atls-gateway-ingress-vbbd2` | 2026-12-15T16:55:30.793817046Z | 2026-12-15T16:55:30.794328056Z | `established` / `mutual_attestation` | `established` / `mutual_attestation` | 772 / 772 | yes, `e0f8b3b92e0f…` |

Pods of zone B: `dht4v` tries 1, 3 and 4; `k2q7t` tries 2, 5 and 6; `vbbd2` try 7.

After the last try, `scripts/verify-atls-gateway/zone-record.sh` read both ends once more
(`zone-record-2026-12-15/`): 8 decision lines at zone A's egress and 10 at zone B's ingress, 7
`established` at each, with the same 7 bindings as the tries. The others are `started` lines, one per
pod. The version of the script that was used is not recorded.

## Run 2: 16 December, 12:48 to 12:50 UTC

| Try | Zone B pod | Time at zone A | Time at zone B | Zone A decision / reason | Zone B decision / reason | TLS version, A / B | Same binding |
|---|---|---|---|---|---|---|---|
| 1 | `ztd-atls-gateway-ingress-kcpp7` | 2026-12-16T12:48:49.920577698Z | 2026-12-16T12:48:49.920724524Z | `established` / `mutual_attestation` | `established` / `mutual_attestation` | 772 / 772 | yes, `7775b71f30ba…` |
| 2 | `ztd-atls-gateway-ingress-zlbnl` | 2026-12-16T12:49:09.593267276Z | 2026-12-16T12:49:09.591857148Z | `established` / `mutual_attestation` | `established` / `mutual_attestation` | 772 / 772 | yes, `92ed5202469d…` |
| 3 | `ztd-atls-gateway-ingress-zlbnl` | 2026-12-16T12:49:29.011628334Z | 2026-12-16T12:49:29.010889441Z | `established` / `mutual_attestation` | `established` / `mutual_attestation` | 772 / 772 | yes, `5a87b27d9c53…` |
| 4 | `ztd-atls-gateway-ingress-zlbnl` | 2026-12-16T12:49:48.411814650Z | 2026-12-16T12:49:48.411457534Z | `established` / `mutual_attestation` | `established` / `mutual_attestation` | 772 / 772 | yes, `f1c46322617e…` |
| 5 | `ztd-atls-gateway-ingress-kcpp7` | 2026-12-16T12:50:09.712779717Z | 2026-12-16T12:50:09.713937331Z | `established` / `mutual_attestation` | `established` / `mutual_attestation` | 772 / 772 | yes, `9143586a1146…` |
| 6 | `ztd-atls-gateway-ingress-zlbnl` | 2026-12-16T12:50:29.163924998Z | 2026-12-16T12:50:29.163625488Z | `established` / `mutual_attestation` | `established` / `mutual_attestation` | 772 / 772 | yes, `1a492e46f60e…` |
| 7 | `ztd-atls-gateway-ingress-jgc7w` | 2026-12-16T12:50:49.515303613Z | 2026-12-16T12:50:49.511247195Z | `established` / `mutual_attestation` | `established` / `mutual_attestation` | 772 / 772 | yes, `bb7c8e9eb8d2…` |

Pods of zone B: `zlbnl` tries 2, 3, 4 and 6; `kcpp7` tries 1 and 5; `jgc7w` try 7.

## Runs 3 and 4: 16 December, 21:04 and 21:09 UTC, summary only

For each try the collector wrote one line: established, mutual attestation, TLS 1.3, the same binding
at zone A and at the named zone B pod (run 3; run 4's line says only "same binding at zone A and" the
pod). The match at zone B is the collector's statement: no line of zone B is in this folder for these
two runs. The bindings listed are those read at zone A.

| Run 3, try | Zone B pod | Result written at (workstation clock) |
|---|---|---|
| 1 | `ztd-atls-gateway-ingress-zlbnl` | 2026-12-16T21:04:32Z |
| 2 | `ztd-atls-gateway-ingress-zlbnl` | 2026-12-16T21:04:46Z |
| 3 | `ztd-atls-gateway-ingress-zlbnl` | 2026-12-16T21:05:01Z |
| 4 | `ztd-atls-gateway-ingress-jgc7w` | 2026-12-16T21:05:15Z |
| 5 | `ztd-atls-gateway-ingress-kcpp7` | 2026-12-16T21:05:29Z |

| Run 4, try | Zone B pod | Result written at (workstation clock) |
|---|---|---|
| 1 | `ztd-atls-gateway-ingress-zlbnl` | 2026-12-16T21:09:13Z |
| 2 | `ztd-atls-gateway-ingress-kcpp7` | 2026-12-16T21:09:27Z |
| 3 | `ztd-atls-gateway-ingress-kcpp7` | 2026-12-16T21:09:42Z |
| 4 | `ztd-atls-gateway-ingress-kcpp7` | 2026-12-16T21:09:56Z |
| 5 | `ztd-atls-gateway-ingress-zlbnl` | 2026-12-16T21:10:11Z |
| 6 | `ztd-atls-gateway-ingress-zlbnl` | 2026-12-16T21:10:25Z |
| 7 | `ztd-atls-gateway-ingress-jgc7w` | 2026-12-16T21:10:39Z |

Why there is only a summary:

- the collector of these two runs did not save the decision lines. For run 4 it saved a part of them
  (4 `established` lines of zone A and 2 of zone B, with 2 bindings present at both ends); that part is
  not complete and is not in this folder;
- the lines cannot be read again. On 17 December the `atls-gateway` containers of both zones returned
  no line from before 00:00 UTC of that day (collector's note). The cause was not established: a daily
  rotation of the container logs is an inference, not a finding.

## Files

| File | Content |
|---|---|
| `run-1-2026-12-15-a-egress.jsonl`, `run-1-2026-12-15-b-ingress.jsonl` | run 1, one line per try and end |
| `run-2-2026-12-16-a-egress.jsonl`, `run-2-2026-12-16-b-ingress.jsonl` | run 2, one line per try and end |
| `zone-record-2026-12-15/` | run 1, the output of `zone-record.sh` as written: `environment.json`, `verdict.txt`, and the decision lines of each end as the gateway wrote them (`decisions-*.jsonl`) |
| `run-3-2026-12-16-2104-summary.json`, `run-4-2026-12-16-2109-summary.json` | runs 3 and 4: per try the zone B pod and the time, the collector's result line, the bindings read at zone A |

The lines of the four `run-*.jsonl` files are the collector's, not the gateway's raw lines:

- the collector kept `role`, `decision`, `reason`, `peer`, `binding`, `tlsVersion` and, of `train`,
  `entryUUID`, `expectedCount` and `fromCache`. It dropped `train.trustList`;
- it added `ts`, the timestamp of the log line, and at zone B `pod`;
- this record added `try` and changed nothing else.

For run 1 the gateway's own lines, with `train.trustList` and without `ts`, `pod` and `try`, are in
`zone-record-2026-12-15/`. For run 2 they were not saved.

In run 3 the list of bindings has one entry per try, in the order of the tries. For run 4 the
collector's script is not among the material this record was made from, so the list is given in its
own order and is not tied to the tries.

Masking: no file here holds an IP address or a node name. The saved lines held none to replace; pod
names, SPIFFE identities and TRAIN entry identifiers are kept.

## Checking the record

From this folder, with `jq`:

```bash
for r in run-1-2026-12-15 run-2-2026-12-16; do
  jq -r -s --arg r "$r" --slurpfile b "$r-b-ingress.jsonl" '
    . as $a
    | [ $a[] as $x | $b[] | select(.try == $x.try and .binding == $x.binding)
        | select(([., $x] | all(.decision == "established" and .reason == "mutual_attestation" and .tlsVersion == 772))) ] as $ok
    | "\($r): \($a | length) lines at A, \($b | length) at B, \($ok | length) matching pairs, \([$b[].pod] | unique | length) zone B pods, \([$a[].binding] | unique | length) bindings"
  ' "$r-a-egress.jsonl"
done
{ jq -r .binding run-*-a-egress.jsonl; jq -r '.bindingsAtZoneA[]' run-*-summary.json; } | sort -u | wc -l
```

Output on 17 December 2026:

```
run-1-2026-12-15: 7 lines at A, 7 at B, 7 matching pairs, 3 zone B pods, 7 bindings
run-2-2026-12-16: 7 lines at A, 7 at B, 7 matching pairs, 3 zone B pods, 7 bindings
26
```

## Not demonstrated in the zones

- **Application data through the channel.** The caller sent nothing and received 0 bytes. The count
  was taken at every try of runs 1 and 2 and after the last try of run 3 (collector's notes); run 4
  did not record it. The runs show the handshake and the attestation of both ends, not a request and
  its answer.
- **Delivery to `ztd-edge` in zone B.** No run shows a stream leaving zone B's ingress gateway and
  reaching `ztd-edge`. The collector of run 3 also made one request to zone B's edge after the tries;
  it went to the edge directly, not through the channel, and is not part of this record. Run 4's
  summary has such a request too, with no record of its path.
- **The B to A direction.** Every try was dialled by zone A's egress to zone B's ingress.
- **Refusal of a tampered binding.** No refusal was induced on the zones. A report bound to another
  TLS session is refused as a binding mismatch only in local runs, none of them on a cluster:
    - `TestRelayedReportRefused` in `internal/atls/behaviour_test.go` (with its control, a report bound
      to its own session, accepted). Run for this record on 17 December 2026 at commit `9e19995a`, Go
      1.27.0 in a container: passed;
    - the relay proof of 23 November 2026,
      [`tampered-binding/verdict.txt`](../cmc-atls-channel-binding/tampered-binding/verdict.txt), a
      local run: both ends refused with `ErrBindingMismatch` and no application data crossed. It was
      not run again for this record.
