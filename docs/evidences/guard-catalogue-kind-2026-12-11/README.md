# The guard's catalogue with each of its dependencies away, on kind

Run of 2026-12-11, 14:38:55 to 14:47:12 UTC, on a workstation (Darwin arm64):
`scripts/verify-guard-catalogue/verify.sh` from commit `31ec265d` of the integration candidate, with
no uncommitted change (`"tree": "clean"` in [`environment.json`](environment.json), read by the
script at the end of the run). The start and end times are known from the workstation's run log, not
from this record's files. From `31ec265d` to `0aac0975`, the commit this record was added on, the services, charts, policies, pins and this proof's script are unchanged. A disposable kind cluster (`kindest/node` v1.35.8, Istio 1.31.5 with
istiod's own CA, trust domain `cluster.local`, `kube-system` UID
`c18599ee-11bb-45eb-a035-7fbf53507847`), deleted after the run. 46 checks, all passed
([`verdict.txt`](verdict.txt)).

The cases are those of the [run of 22 November](../guard-catalogue-kind-2026-11-22-r2/README.md),
which recorded the answers to `pdp-down` and `store-down` only. Since then each outage case also
checks that nothing reached the resource, what the guard's readiness says, and that the guard recovers
without a restart, and the case `keyset-cold` was added. `scripts/verify-guard-catalogue/README.md`
says what each case does and names every file; the files are kept here as the run wrote them.

```
scripts/verify-guard-catalogue/verify.sh --out <dir>
```

## The guard's dependencies away

Each case scales one Deployment to zero and sends the request as soon as its pods are gone, so the
answer is the guard's own and not the mesh's routing around a guard that is not ready.

| Case | Taken away | Answer | The resource | The guard's `/readyz` | Recovery |
|---|---|---|---|---|---|
| `pdp-down` | the policy evaluator | 503 `POL-PDP-UNAVAILABLE`, the guard's event under `55ce23ba…` ([`pdp-down.http`](pdp-down.http)) | 2 request records before and after, none under that id ([`pdp-down-resource.log`](pdp-down-resource.log)) | 503, `{"down":["policy_engine"],"ready":false}`, seen 22 s after the scale to zero ([`pdp-down-readyz.json`](pdp-down-readyz.json)) | evaluator back: `/readyz` 200 with nothing down, the allowed request served (200), the same pod with the same UID and no container restart |
| `store-down` | the token store | 503 `TOK-STORE-UNAVAILABLE`, under `107e2cf8…` ([`store-down.http`](store-down.http)) | 3 before and after, none under that id ([`store-down-resource.log`](store-down-resource.log)) | 503, `token_store` down, seen 7 s after ([`store-down-readyz.json`](store-down-readyz.json)) | as above |
| `keyset-cold` | the connector, from a guard pod replaced just before, ready with nothing down and having answered no request ([`keyset-cold-start-readyz.json`](keyset-cold-start-readyz.json)) | 503 `TOK-KEYSET-UNAVAILABLE`, under `fae3f23d…` ([`keyset-cold.http`](keyset-cold.http)) | 4 before and after, none under that id ([`keyset-cold-resource.log`](keyset-cold-resource.log)) | 503, `key_set` down, seen 3 s after ([`keyset-cold-readyz.json`](keyset-cold-readyz.json)) | as above, for the replaced pod |

"Seen" is the script's first read of `/readyz` that showed the dependency down, not the moment the
guard noticed it. Each recovery is `<case>-recovered-readyz.json` and `<case>-recovered.http`; the
pod's UID and restart count before and after are in `verdict.txt`. Each read of the resource's log holds the allowed request's
id `21a6b2da…`, so a log that could not be read would have failed the check.

## The rest of the catalogue

As on 22 November, each with its status, reason code and decision events
([`catalogue.tsv`](catalogue.tsv)): allowed (200, one correlation id in the guard's and the policy's
events and the resource's record, [`resource-record.json`](resource-record.json)); no token, missing
proof, wrong proof key, replayed proof and expired token refused by the guard; insufficient scope,
policy-only denial and presentation required (with the OID4VP link) refused by the policy; a wrong
mesh caller refused by the guard's sidecar before the hook; the wrong audience refused a challenge at
the connector. The feed bridge accepted 278 lines from the producer identity
([`feed-ingest.json`](feed-ingest.json)), the UI's identity read the allowed request's events on `/v2/events` (`/v1` carries the guard's
events only), and the Participant's identity and a non-producer were refused by the bridge's sidecar.

Latency, 100 sequential samples each, curl in the participant's pod, single-node kind on a workstation
([`latency.tsv`](latency.tsv)): the guarded presentation-required denial p50 4.4 ms, p99 5.8 ms; a mesh
round trip without the guard p50 1.3 ms, p99 5.0 ms. Indicative only.

## What it does not show

- An alert: no Prometheus runs here. The alert within 30 seconds is shown by
  `TestGuardFailsClosedPerDependency` ([record](../guard-fail-closed-go-2026-12-11/README.md)).
- The warm guard during a key-set outage, which keeps verifying with the keys it holds for up to five
  minutes (`MaxStale`, [Fail-closed behaviour](../../fail-closed.md)): only the Go test runs it.
- A dependency that hangs: each one here is stopped, so the caller's sidecar answers for it at once.
  The Go test closes new connections without an answer instead.
- The TSA as the policy engine: the [guarding record of the same day](../guard-catalogue-tsa-kind-2026-12-11/README.md).
- A zone: one kind node, istiod's own CA, the chain installed by the script with its own policy rules.

The `LAST DEPLOYED` times in the `*-install.txt` files are the workstation's local time, one hour behind
UTC; the times above are UTC.
