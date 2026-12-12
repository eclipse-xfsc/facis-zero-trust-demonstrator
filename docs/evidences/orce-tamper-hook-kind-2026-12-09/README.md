# The tamper hook through ORCE on two kind zones

Run of 2026-12-09, 15:21 to 15:58 UTC, on a workstation (Apple silicon; `kindest/node` v1.35.8,
kind v0.33.0, Helm 4.3.2, kubectl 1.37.2, Go 1.27.0, Docker 29.10.1), from a clean checkout of commit
`7a66c744`. `scripts/verify-atls-gateway/train-tamper-hook.sh` ran on the kept clusters of a run of the
two-zone proof: 28 checks, all passed (`verdict.txt`, exit status 0, `environment.json`).

This record replaces one of the same day, 14:14 to 14:35 UTC, made at commit `36b8e41a` with the same
49 and 28 checks passed. A review of the hook between the two changed the worker and the node
([The review](#the-review)); the run was repeated on the changed code and only its record is kept.

The hook is called the way the UI backend will call it: `POST /scenario/tamper` on ORCE, with the
endpoint's own credential and the viewer's access token. ORCE checks the viewer's role and only then
runs the worker ([scripts/scenario-tamper](../../../scripts/scenario-tamper/README.md)). The earlier
[record of 7 December](../atls-train-tamper-kind-2026-12-07/README.md) wrote to the trust list
directly, from the workstation; here every write of the scenario is the hook's.

| Step | What ran | Result |
|---|---|---|
| The two-zone proof, kept | `KEEP=1 scripts/verify-atls-gateway/verify.sh --kind` at commit `7a66c744` (tree clean) | 49 checks passed, 15:21:44 to 15:40:20 UTC (`atls-gateway-verdict.txt`, `atls-gateway-environment.json`) |
| The hook's proof on that kept run | `train-tamper-hook.sh` at the same commit (tree clean), with the ORCE image built from the commit's files (`linux/amd64`, image `sha256:6cb37f43c79f…`) | 28 checks passed, 15:54:09 to 15:57:55 UTC |

The clusters and the registry were removed afterwards.

Reproduce:

```
git archive HEAD | docker build --provenance=false --platform linux/amd64 -f deployment/docker/orce/Dockerfile -t <image> -
KEEP=1 scripts/verify-atls-gateway/verify.sh --kind --out <dir>
ORCE_IMAGE=<image> scripts/verify-atls-gateway/train-tamper-hook.sh --out <dir>
kind delete cluster --name ztd-atls-a; kind delete cluster --name ztd-atls-b; docker rm -f kind-registry-atls
```

`--provenance=false` matters on a workstation whose kind nodes are `linux/arm64`: with a provenance
attestation the image is stored as an index that names `linux/amd64` alone, and the node finds no
platform of its own in it ([Found on the way](#found-on-the-way)).

## What ran where

| Part | In this run | Where it differs from the participant zones |
|---|---|---|
| ORCE | the first-party image, as the pod `ztd-mgmt/orce` of zone A with a mesh identity of its own; `linux/amd64`, emulated on the `linux/arm64` nodes | not installed on the zones |
| Caller of the hook | curl with the endpoint's Basic credential and a token in `X-Forwarded-Access-Token` | the UI backend |
| Viewer realm | an RSA key made for the run; its public half is the key set the node reads; one `ztd-operator` and one `ztd-observer` token signed with it, and one forged token signed with another key | the realm's own keys and users |
| TSPA and resolver | the repository's stand-ins as one pod `ztd-mgmt/tcr` of zone A; the TSPA's write port is a mesh port, authorised for ORCE's identity alone | the trust framework's TSPA and resolver, in another zone than the verifying gateway |
| Trust-list writer | `scripts/train-writer/writer.py once`, run from the workstation against zone A's API server, on the Lease and checkpoint its chart creates | the writer's own workload |
| Probe | `probe-kubectl.sh`: one request from zone A's caller, then the decision record zone A's egress gateway wrote for it | the hook's account needs the same two rights on the verifying zone |
| Cache window | the gateway's `ttlSeconds` is 10 and the hook waits 12 s | 300 s |
| Quiet period after taking the Lease from a live holder | 90 s | the same |

## Result

Baseline and channel. With zone B's gateway measurement published (`bd01a285e5fc…`, entry
`4989e45c-…`), the A → B call was answered 200 and zone A's egress recorded `established` through that
entry with `expectedCount` 1 (`established-accepted.json`).

Refused before anything changed (`hook-calls.txt`; the list, its count of writes and the scenario lock
were compared before and after each call):

| Call | Answer |
|---|---|
| measurement in uppercase; `gateway-a`; a measurement already published | `400` `HOOK-REQUEST-INVALID` |
| a body that is not JSON | `400` with the same JSON result, from the flow |
| no viewer token; an operator's claims under a signature the realm's key did not make | `401` `HOOK-UNAUTHENTICATED` |
| an operator's token without the endpoint's own credential | `401`, before the flow |
| an observer's tamper, and later an observer's restore | `403` `UI-NOT-AUTHORISED`: ORCE forwarded nothing |
| two published values (a rollout in progress) | `409` `TAMPER-BASELINE-NOT-SINGLE` |
| one published value that is not the gateway's measurement record | `409` `TAMPER-BASELINE-MISMATCH` |
| no published value | `409` `TAMPER-BASELINE-NOT-SINGLE` |
| a second tamper while the first holds the scenario | `409` `TAMPER-SCENARIO-LOCKED`, naming the first |

The three baselines of the `409` cases were put there by the pipeline's publisher from the
workstation (`publish-outside-the-hook.txt`), and the baseline was published again before the scenario.
The calls ORCE refused before the worker are in `hook-refused-before-the-script.json` (the flow
context) and `orce-node.jsonl` (the node's log records).

The tamper (`job-tamper.json`, `hook-run-tamper-1.json`, `tspa-writes.jsonl`):

| Time (UTC) | What happened |
|---|---|
| 15:55:35 | the writer took its Lease (`writer-before.jsonl`); the operator's call arrived |
| 15:55:41 | the baseline held: one value, the record's, and the probe's channel recorded `established` through the entry. Answer `202` |
| 15:55:41 | the hook took the Lease from the live writer by compare-and-swap, as `scenario-tamper:tamper-1`, and waited 90 s |
| 15:57:12 | one write through the publisher replaced the set with `caad5d56f379…`; read back alone from the public list |
| 15:57:25 | after the 12 s window the list still held it: `ready` |
| 15:57:26 | a pass of the writer ended with `not-leader`, naming the scenario as the holder; it wrote nothing (`writer-during.jsonl`) |

Then the next A → B call got no answer (`calls.txt`: curl exit 56). Zone A's egress recorded `refused`,
`CHAN-MEASUREMENT-MISMATCH`, for `spiffe://zone-b/gateway`, with the presented and the expected value in
the detail (`refused-tampered.json`). No application traffic passed: zone B's echo logged nothing of
that call (`echo-b.log` holds the first and the last call only), and zone B's ingress recorded
`refused`, `atls: peer not attested`, and no channel (`refused-tampered-b-ingress.json`).

The restore (`job-restore.json`):

| Time (UTC) | What happened |
|---|---|
| 15:57:31 | the operator's call, answered `202` |
| 15:57:32 | one write through the same publisher put the baseline back; read back alone |
| 15:57:45 | after the window the list still held it |
| 15:57:49 | the probe's channel was recorded `established` through the entry, `expectedCount` 1: the restore check passed |
| 15:57:50 | the Lease was released and the scenario lock removed; the archived run names the operator who restored and says it was the holder (`takenOver: false`) |
| 15:57:52 | the next A → B call was answered 200 (`established-restored.json`) |
| 15:57:55 | the next pass of the writer took its Lease again (`writer-after.jsonl`, `lease-after.json`) |

The worker's own record of the run (`hook-calls.jsonl`) is seven lines: the six tampers that reached
it (four refused, the accepted one, the second one refused) and the restore. Reads of the lock are
not in it.

## What the run does not show

- Two answers of the worker, shown only by its own tests against stand-ins (`worker-tests.txt`): `409`
  `TAMPER-BASELINE-NOT-REPORTED`, when the verifier refuses the running gateway under the published
  value or records nothing, and `503` when the probe could not run. So are a restore over an entry
  someone else changed, a restore the verifier does not confirm, a restore beside a tamper still at
  work, and a Lease swap lost to another writer.
- What the review added, also shown only by the tests: `409` `TAMPER-STATE-LOST` for a restore with
  no record over an entry a tamper left, or under a Lease that still names a scenario; a restore by
  another operator recorded as a takeover; a list that stops answering after the write, reported as
  not read; a recorded process number that now belongs to another process (`worker-tests.txt`); and,
  in the node, a `requestId` that is a whole number or the name of a property every object has
  (`node-tests.txt`).
- A restart of ORCE during a scenario. The state directory of the run was the pod's own filesystem,
  and nothing restarted the pod.
- The participant zones. There the TSPA, the writer's Lease and the verifying gateway are not in one
  cluster with ORCE, and the hook is not installed. Nothing here says how ORCE reaches them.
- The viewer realm, the UI backend and the UI: a key of the run and curl stood in for them.
- The TSPA's own behaviour: the stand-in accepts the publisher's writes and serves the list.
- The 300 s window of the zones, and the journey's own evidence (`guard-b` silent in the window).
- What the [record of 7 December](../atls-train-tamper-kind-2026-12-07/README.md) lists under the same
  heading holds here too: the evidence is CMC's software driver over a measurement log rendered from
  Git, and the gateway images were built for `linux/arm64`.

## The image

| Check | Result |
|---|---|
| Build from commit `7a66c744` (`linux/amd64`, no provenance attestation) | built, image `sha256:6cb37f43c79f…`, the one the run used |
| Trivy 0.74.0, CI's own line (`--exit-code 1 --severity HIGH,CRITICAL`, the skips of `scan-exception.json`) | exit 0, no finding in any of the six targets (`image-scan.txt`, 15:54 UTC) |
| `node --test ui/nodes/*/test/*.test.mjs` | 32 passed, 0 failed (`node-tests.txt`) |
| `scripts/scenario-tamper/tamper_test.sh`, inside that image | 70 passed, 0 failed (`worker-tests.txt`) |
| The same on the workstation (macOS) | 69 passed, 0 failed, 1 skipped: the case that needs `/proc` |
| `scripts/verify-orce-errors/verify.sh`, from the clean checkout with that image | 6 of 7, as at `b62bf490` (`orce-errors-check.txt`) |
| shellcheck 0.12.0 on the hook's scripts and the proof | no finding |

## Found on the way

Before this run the proof was tried on an earlier kept run, made at 12:40 UTC from the commit the
branch starts from. Three attempts stopped there, and what the script had created was removed by hand
before the next:

1. *The stand-in's port.* The proof first took the stand-in TSPA's port out of the sidecar's capture.
   The zone's admission policy refuses such a pod, so the port became a mesh port with one authorised
   identity.
2. *Basic authentication in the image.* Every endpoint behind the image's `httpNodeAuth` answered
   `500`, the lifecycle command included: the ORCE 2.0.15 base ships `basic-auth` 3, which no longer
   exports the function Node-RED's middleware calls. Commit `b62bf490` adapts that one call.
   `scripts/verify-orce-errors/verify.sh` went from 1 of 7 checks to 6 of 7 (`orce-errors-check.txt`).
   The seventh still fails: Node.js 24 prints two deprecation warnings, three lines that are not
   JSON log records. It is not part of this change.
3. *kubectl in the pod.* With `--request-timeout`, kubectl stops using the pod's own account and calls
   `localhost:8080`. The probe then found nothing and the hook answered `409` as if the verifier had
   refused the gateway (17 checks passed, 11 failed). The worker and the probe now hand kubectl the
   account as a kubeconfig, and a probe that could not run is answered `503`.

The fourth attempt passed all 28 checks at 13:43 to 13:47 UTC, on the working tree just before it was
committed; its record is not kept here. A first run from the clean checkout, at 13:50 UTC, stopped in
the two-zone proof at zone A's SPIRE install: the registry of the SPIRE agent's init image answered
`403 Forbidden` for the image's layer, and for a layer of its current `latest`, until about 14:13 UTC.
The first record started when the registry served the image again (14:14 UTC).

The run recorded here had one false start of its own. Its two-zone proof passed at 15:40 UTC; the
hook's proof then stopped before any call, because the ORCE pod could not pull its image: built from a
directory, the image had been stored with a provenance attestation, as an index naming `linux/amd64`
alone, and the `linux/arm64` node found `no match for platform in manifest`. Nothing of the hook had
run. What the script had created on the kept run was removed by hand (the stand-in pod, ORCE's
objects, the Lease and its checkpoint), the image was built again from the same commit without the
attestation, and the hook's proof ran from its start at 15:54 UTC.

## The review

After the first record the hook's code was read again, line by line, against the contract. Ten points
came out of it; nine were changed in commit `7a66c744`. Seven of them have a test that fails on the
code before it; the lock file's rename and the directory's permissions have none:

| Point | Before | Now |
|---|---|---|
| A restore with no record | answered `200`, nothing recorded, whatever the list held. The record is a file in the pod; after a restart of ORCE the tampered value would stay published under that answer | reads each gateway's entry and the Lease first; `409` `TAMPER-STATE-LOST` when a tamper's mark is still there |
| Jobs the node keeps | the oldest were dropped by the order of the keys, which puts a `requestId` that is a whole number first: the newest job could be the one dropped | dropped by the order they started in |
| A `requestId` such as `constructor` | refused as already used | a `requestId` like any other |
| The worker's record of calls | one line for every read of the lock (78 of the 85 lines of the first record) | tampers and restores only |
| The lock file | rewritten through the temporary directory: a copy, when the state is on a volume | rewritten by a rename inside the state directory |
| A recorded process number | alive if any process had it | alive if that process is the hook's worker, and not the one asking |
| A list that cannot be read after a write | reported with the entry of an earlier read | reported as not read |
| Who restored | only the name | the name, and whether the lock was taken over from its holder |
| The state directory | created before the worker narrowed its permissions | created private |

Not changed: the node asks the realm for its keys again for every token whose key it does not know,
with no pause between two such reads. Only a caller that holds the endpoint's own credential can
make it do so.

The review also found what the image cannot settle alone: `deployment/helm/orce` mounts no volume
for the state directory. Until it does, a restart of ORCE during a scenario loses the baseline and
the lock, and the restore answers `409` `TAMPER-STATE-LOST` with the recovery by hand.

## Files

`verdict.txt`, `environment.json`, `calls.txt`; the hook's calls and answers (`hook-calls.txt`), the
worker's own record of every call (`hook-calls.jsonl`), its archive of the scenario
(`hook-run-tamper-1.json`), the two jobs as the flow context holds them (`job-tamper.json`,
`job-restore.json`), `hook-refused-before-the-script.json`, `orce-node.jsonl`; the stand-in TSPA's
request log (`tspa-writes.jsonl`) and `publish-outside-the-hook.txt`; the writer's three passes and
`lease-after.json`; the gateways' decision records (`decisions-a-egress.jsonl`,
`decisions-b-ingress.jsonl`, `established-*.json`, `refused-*.json`), `echo-b.log`,
`record-b-baseline.json`; the two-zone proof's `atls-gateway-verdict.txt` and
`atls-gateway-environment.json`; `image-scan.txt`, `node-tests.txt`, `worker-tests.txt`,
`orce-errors-check.txt`.

Left out: the zone file and the installer's output of the run, which carry the addresses of the local
container network and a local path. No secret is in any file: the endpoint's password, the publisher's
client secret and the realm's key were made for the run, and the record holds no token.
