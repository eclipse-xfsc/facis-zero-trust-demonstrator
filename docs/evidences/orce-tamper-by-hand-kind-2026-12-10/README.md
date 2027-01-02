# The tamper journey by hand on two kind zones, from the integration candidate

Run of 2026-12-10, 11:43 to 13:21 UTC, on a workstation (Apple silicon, macOS; from the
environment files: `kindest/node` v1.35.8, Go 1.27.1; read on the workstation, in no file of this
record: kind v0.33.0, Helm 4.3.1, kubectl 1.37.2, Docker 28.5.1, bash 5.3), from a clean checkout of commit `933965af` of the integration candidate (`"dirty": false` in
[`atls-gateway-environment.json`](atls-gateway-environment.json) and
[`environment.json`](environment.json)). It is the
[record of 9 December](../orce-tamper-by-hand-kind-2026-12-09/README.md) made again on that commit:
the two-zone proof kept, the worker run by hand on it (26 checks), then the same kept run prepared
for a journey and one journey by hand. `b3a841f5`, the commit of the 9 December record, is an
ancestor of `933965af`. Of the files this run uses, in `scripts/scenario-tamper`,
`scripts/verify-atls-gateway` and `scripts/train-writer`, only comments of
`scripts/verify-atls-gateway/train-tamper-by-hand.sh` and `scripts/scenario-tamper/probe-caller.yaml`
and the text of `scripts/scenario-tamper/README.md` changed between the two commits; the worker and
its tests (`tamper.sh`, `by-hand.sh`, `client-openbao.sh`, `probe-kubectl.sh`, `tamper_test.sh`),
`verify.sh` and `writer.py` are the same files. Other parts of the repository changed between them.
The gateway, attester and enrolment server images were built again from the working tree, so their
digests in [`atls-gateway-environment.json`](atls-gateway-environment.json) differ from the
9 December record's.

| Step | What ran | Result |
|---|---|---|
| The two-zone proof, kept | `KEEP=1 scripts/verify-atls-gateway/verify.sh --kind` at commit `933965af` (tree clean) | 49 checks passed, 11:43:08 to 12:01:31 UTC ([`atls-gateway-verdict.txt`](atls-gateway-verdict.txt)) |
| The run by hand on that kept run | `train-tamper-by-hand.sh` at the same commit (tree clean) | 26 checks passed, 12:01:37 to 12:07:17 UTC ([`verdict.txt`](verdict.txt)) |
| The kept run prepared, and looked at | `train-tamper-by-hand.sh --prepare`; its preflight again, and the probe and the token's capabilities, by hand at 13:03 UTC | prepared at 12:09:30 UTC; at 13:03 `a tamper could start`, `established`, `read`, read on the console and not saved. Set aside by the next step; not kept here |
| Prepared again, and one journey by hand | `train-tamper-by-hand.sh --prepare`, then the commands it prints, from the same checkout (its tree checked clean before the prepare) | prepared 13:18:01 to 13:19:53 UTC; the journey 13:19:55 to 13:20:58 UTC (`prepared/`, the times in [`journey-steps.txt`](prepared/journey-steps.txt)) |

The second prepare made the secret store again, so its audit log holds the prepare's write of
the client and the journey, and nothing before them. The clusters and the registry were kept after the run.

Reproduce:

```
KEEP=1 scripts/verify-atls-gateway/verify.sh --kind --out <dir>
scripts/verify-atls-gateway/train-tamper-by-hand.sh --out <dir>
scripts/verify-atls-gateway/train-tamper-by-hand.sh --out <dir> --prepare    # then the commands it prints
kind delete cluster --name ztd-atls-a; kind delete cluster --name ztd-atls-b; docker rm -f kind-registry-atls
```

## What ran where

As in the [record of 9 December](../orce-tamper-by-hand-kind-2026-12-09/README.md#what-ran-where):
the worker on the workstation, started by `by-hand.sh` with the two zones' kubeconfigs, a record, a
token of the secret store and a state directory; the store an OpenBao 2.7.0 in dev mode as
`ztd-mgmt/ztd-openbao-0` of zone B (`secret_store_image` in [`environment.json`](environment.json)),
in memory, its audit log written to the container's output; the TSPA and the token issuer the
repository's stand-ins in zone A; the writer's Deployment in zone B scaled to no pod, with
`scripts/train-writer/writer.py once` run from the workstation; a cache window of 10 s, which the
worker waits 12 s for; a quiet period of 90 s after taking the Lease from a live holder.

## Result

The 26 checks of [`verdict.txt`](verdict.txt) are the 9 December record's and passed the same way.
In short:

- With zone B's gateway measurement published (`bd01a285e5fc…`,
  [`record-b-baseline.json`](record-b-baseline.json)), the A → B call was answered 200 and zone A's
  egress recorded `established` through the TRAIN entry
  ([`established-accepted.json`](established-accepted.json)).
- The preflight said a tamper could start and changed nothing
  ([`by-hand-preflight.txt`](by-hand-preflight.txt)). Five calls were stopped by `by-hand.sh` before
  the worker ran: kubeconfigs exchanged, the question not confirmed, no client, the client as a file,
  a second tamper (`by-hand-*.txt`). A token the store does not know ended `503
  HOOK-STEP-UNAVAILABLE` with nothing written
  ([`by-hand-refused-by-the-store.txt`](by-hand-refused-by-the-store.txt)).
- The tamper took the Lease from the live writer, waited 90 s, and replaced the gateway's value with
  one write ([`by-hand-tamper.txt`](by-hand-tamper.txt), [`job-tamper.json`](job-tamper.json),
  [`tspa-writes.jsonl`](tspa-writes.jsonl)); a pass of the writer during the scenario ended
  `not-leader` and wrote nothing ([`writer-during.jsonl`](writer-during.jsonl)). The next A → B call
  got no answer: zone A's egress recorded `refused`, `CHAN-MEASUREMENT-MISMATCH`
  ([`refused-tampered.json`](refused-tampered.json)), zone B's ingress `refused`, and zone B's echo
  logged nothing ([`refused-tampered-b-ingress.json`](refused-tampered-b-ingress.json),
  [`echo-b.log`](echo-b.log)).
- Another operator's restore put the baseline back with one write and marked the takeover
  ([`by-hand-restore.txt`](by-hand-restore.txt), [`hook-run-tamper-1.json`](hook-run-tamper-1.json));
  the next A → B call was answered 200 ([`established-restored.json`](established-restored.json)).
- A tamper interrupted before its write left the list as it was; one interrupted after its write was
  restored with one write ([`by-hand-interrupted-before-the-write.txt`](by-hand-interrupted-before-the-write.txt),
  [`by-hand-interrupted-after-the-write.txt`](by-hand-interrupted-after-the-write.txt),
  [`by-hand-restore-after-the-interrupt.txt`](by-hand-restore-after-the-interrupt.txt)). The
  writer's next pass took the Lease again ([`writer-after.jsonl`](writer-after.jsonl),
  [`lease-after.json`](lease-after.json)).
- The client under the Lease: each of the 7 calls into the store was made while the writer's Lease
  named the scenario that made it ([`client-reads.jsonl`](client-reads.jsonl)), and the store's audit
  log holds 6 answered reads of the client's path, all with the operator's policy
  ([`store-audit.jsonl`](store-audit.jsonl)). Neither the client's secret nor a token of the store is
  in a file of this record.

### Prepared, and a journey by hand

The second `train-tamper-by-hand.sh --prepare` set the earlier records aside, made the stand-ins, the
caller, the store and the writer's objects again, kept the operator's token in a Secret of zone B,
wrote the settings for the operator's terminal ([`prepared/by-hand.env`](prepared/by-hand.env): paths
and one command that fetches the token; no token and no secret) and ended with the preflight
([`prepared/preflight.txt`](prepared/preflight.txt)).

The journey was then run by a script, in a shell (zsh) that first cleared any `TAMPER_*`, `TSPA_*`,
`OIDC_*`, `BAO_*` and `ZONE_*` setting and `TRAIN_FRAMEWORK` and then sourced those settings. It ran
the commands the prepare prints, with the framework's name given on standard input at each question,
and three more: the token's capabilities (step 0) and one request from zone A's caller after each
probe of a changed list (steps 5 and 8):
`kubectl -n ztd-data exec deploy/ztd-caller -c caller -- curl -s -m 20 -w '\nHTTP %{http_code}\n' http://ztd-atls-gateway-egress:8080/echo?msg=<word>`
through zone A's kubeconfig. It kept each command's output, local paths replaced, and the time and
exit status of each step ([`journey-steps.txt`](prepared/journey-steps.txt)). It ran the probe up to
three times, 3 s apart, until it printed something; each probe printed on its first run (a probe that
prints nothing takes at least about 11 s, and the three took 8, 4 and 3 s):

| Step | Result | File |
|---|---|---|
| The store asked what the operator's token may do on the client's path (`bao token capabilities secret/data/train/tspa-client` in the store's pod) | `read`; a token the store does not know: `permission denied` | [`journey-0-token-capabilities.txt`](prepared/journey-0-token-capabilities.txt), [`journey-0-token-capabilities-unknown-token.txt`](prepared/journey-0-token-capabilities-unknown-token.txt) |
| `by-hand.sh preflight` | `preflight: a tamper could start` | [`journey-1-preflight.txt`](prepared/journey-1-preflight.txt) |
| `probe-kubectl.sh` | zone A's egress: `established` | [`journey-2-probe-before.json`](prepared/journey-2-probe-before.json) |
| `by-hand.sh tamper --measurement "$TAMPER_MEASUREMENT" --operator operator-1` | `"ok":true`, 13:20:11 to 13:20:30 UTC; the Lease had no holder, so no wait after taking it | [`journey-3-tamper.txt`](prepared/journey-3-tamper.txt) |
| `probe-kubectl.sh`, and one request from the caller | zone A's egress: `refused`, `CHAN-MEASUREMENT-MISMATCH` (the peer presented `bd01a285e5fc…`, TRAIN expected `6bad336a7aea…`); the request got no answer (`HTTP 000`) | [`journey-4-probe-tampered.json`](prepared/journey-4-probe-tampered.json), [`journey-5-call-tampered.txt`](prepared/journey-5-call-tampered.txt) |
| `by-hand.sh restore --operator operator-1` | `"ok":true`, `"restored":true`, `"takenOver":false`, 13:20:34 to 13:20:54 UTC | [`journey-6-restore.txt`](prepared/journey-6-restore.txt) |
| `probe-kubectl.sh`, and one request from the caller | zone A's egress: `established`, from the gateway's cached list, which the restore's own probe had read anew at 13:20:53 UTC (`"fromCache":false` in `journey-6-restore.txt`); the request was answered 200 | [`journey-7-probe-restored.json`](prepared/journey-7-probe-restored.json), [`journey-8-call-restored.txt`](prepared/journey-8-call-restored.txt) |

The store's audit lines ([`journey-9-store-audit.jsonl`](prepared/journey-9-store-audit.jsonl)) hold
the client's write by the prepare (13:19:49 UTC), the two questions about the token, which read
nothing, and three reads of the client with the operator's policy, each after a Lease had been taken
for it: the tamper's check of the baseline and its write (13:20:13 and 13:20:17, the Lease taken at
13:20:12) and the restore's write (13:20:37, the Lease taken at 13:20:36).

## What the run does not show

The [list of 9 December](../orce-tamper-by-hand-kind-2026-12-09/README.md#what-the-run-does-not-show)
holds for this run too: the TSPA and the token issuer are stand-ins, the store is a dev-mode one that
the run fills, the zones' times (a 300 s cache window, a Lease written for an hour) are not the run's,
and on a participant zone the probe's request goes through the zone gateway, a path that no run here
shows ([scripts/scenario-tamper](../../../scripts/scenario-tamper/README.md), "Not done here"). The
read-only preflight against the participant zones that the 9 December record reports was not run
again for this record. The worker's tests were not run again: they and the worker are the files the
9 December record tested.

## Files

As in the [record of 9 December](../orce-tamper-by-hand-kind-2026-12-09/README.md#files), without
`worker-tests.txt`. `verdict.txt`, `environment.json`: the 26 checks and the run's settings;
`atls-gateway-verdict.txt`, `atls-gateway-environment.json`: the kept two-zone proof. `by-hand-*.txt`:
each call of `by-hand.sh` as the operator saw it, local paths replaced. `prepared/`: the settings the
second prepare wrote (`by-hand.env`, `environment.json`), its preflight, the journey run after it,
local paths replaced, and the time and exit status of each step (`journey-steps.txt`).
