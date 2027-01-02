# Zone B: why the image verifier times out

Read on 17 December 2026 (UTC), with reads only (`get`, `describe`, `logs`, `top`, events, Helm history).
Nothing was written to the zone, no `exec` and no port-forward was used.

## Conclusion

**The time-outs are most likely structural, not a passing fault, and they also refuse real admissions.** The
verifier gives a request 1 s. An image it has not verified in the last 5 minutes needs about 16 registry
requests, one after the other. In the zone this takes more than 1 s nearly every time; that the length of the
chain is the reason, and not a slow path to the registry, is inferred from the code and from the timings
below. The first request for such an image is therefore nearly always refused with `ADM-PROVIDER-DOWN`; the
verification goes on in the background and its result is cached, so a later request to the same replica is
answered at once.

- **It fails closed.** A time-out refuses the object; it never admits an image that was not verified. In an
  audit it means that the object was not checked that time, neither good nor bad.
- It is not load: the audit asks for one object at a time, and the provider uses 1m of CPU.
- It is not limited to the audit: an isolated admission of an image that is not cached meets the same limit.
- It will happen again until the limits or the verifier change. Repeating the request is the only remedy
  available without a change to the zone.

## Which time-out

Three limits apply to one admission, from the inside out:

| Limit | Value | What it answers when it expires | Seen |
|---|---|---|---|
| Verifier, per request (`--request-timeout`) | 1 s | `ADM-PROVIDER-DOWN: verification did not finish within 1s` | **All 576 time-outs** of the two intervals, and every refusal on file |
| Gatekeeper's call to the provider (`ztd-image-verifier`) | 2 s | `ADM-PROVIDER-DOWN: failed to send external data request …` | 0 |
| API server's call to the webhook | 3 s | `failed calling webhook "validation.gatekeeper.sh"` | None on file |

The inner limit always expires first, so the two outer ones do not come into play.

## The audits

Gatekeeper's audit runs every 60 s and checks the 92 objects of `ztd-m3-b`, which name 23 distinct images
(22, and the sidecar). Per audit: [verifier-timeouts-audits.tsv](verifier-timeouts-audits.tsv).

| Interval (UTC) | Audits | With time-outs | Time-outs |
|---|---|---|---|
| 00:00 to 00:32 | 33 | 12 | 197 |
| 00:33 to 01:32 | 60 | 25 | 379 |

- An audit with everything cached takes 3.5 to 3.9 s for all 92 objects. A cold one takes 21 to 29 s.
- In a cold audit the time-outs come one by one, at least 1.0 s apart: one request in flight at a time.
- 26 audits were cold (16 to 24 time-outs) and 11 partly cold. In a cold audit nearly every image times out
  **once**, at most three of them more than once, and the next objects with the same image pass. Practically
  every verification that is not cached takes more than 1 s.

## The cache, in the code

`internal/cosignverify/cosignverify.go`: a positive verdict is kept for **5 minutes**, a negative one for
**30 seconds**; a time-out is not kept. A verification runs for up to 30 s, detached from the request that
started it. The cache is in memory, **one per replica**, and empty after a restart or a change of the trust
policy. Gatekeeper's own cache of provider answers is off (`--external-data-provider-response-cache-ttl=0s`).

Two replicas mean two caches: a warm-up that reaches one does not warm the other. This fits the pairs of
consecutive refusals below.

The audit keeps the images of existing objects warm part of the time. From the number of cold audits, a
replica holds a given image about 70% of the time, so roughly **three in ten** first requests for an image
already in use can still be refused. This is an estimate, not a measurement. An image new to the zone is
never warm; the two fixtures of the proof are in that case.

## The registry

The same chain of requests, repeated from a host outside the zone against the public registry, two runs per
image, on 17 December 2026:

| Image | Requests | Time |
|---|---|---|
| `fixtures/app` (signed) | 16 | 2.7 and 4.5 s |
| `fixtures/unsigned` (no signature: the chain ends at the first answer) | 3 | 0.5 and 0.6 s |
| Eight service images | 16 | 2.0 to 4.4 s, and one of 17.5 s |

These times are **not** the zone's; they show the length of the chain. From the zone only the lower bound is
known: more than 1 s.

## Real admissions

No object was created in `ztd-m3-b` during the two intervals (the newest pod is of 16 December, 11:37), and
the namespace holds no event. There is therefore no real refusal to match with these audits. On file:

| Date | What was refused, always by the verifier's 1 s limit |
|---|---|
| 27 October to 3 December | **15 Helm revisions** of six releases (`ztd-resource` 4, `ztd-token-store` 4, `ztd-participant` 3, `ztd-connector` 2, `ztd-edge` 1, `ztd-guard` 1). Four times two revisions in a row were refused |
| 24 November | Four `rollout restart` calls, two server dry-runs, and one ReplicaSet (7 `FailedCreate` in 6 s) |
| 4 December | One ReplicaSet and one Job, after a warm-up; their controllers tried again and passed. The failed `ztd-edge` upgrade of that day had another cause, a field-ownership conflict |
| 14 and 16 December | Restarts and pod creation, two of them in a row on 16 December |

Every one of them passed later without a change to the admission.

## Each replica

| | `…-4895d` | `…-87cgb` |
|---|---|---|
| Ready; endpoint ready | Yes; yes | Yes; yes |
| Restarts | 0 | 1, on 16 December at 10:11 (exit 255, reason `Unknown`) |
| Out of memory | No | No. A Gatekeeper pod on the same node restarted in the same minute, which points to the node |
| Memory (limit 256 MiB) | 34 MiB | 43 MiB |
| CPU | 1m | 1m |
| CPU throttling | Not possible by quota: no CPU limit is set. Node use is 4 to 7% | The same |
| Log since 00:00 | Empty | Empty |

The provider logs only start-up, reloads and their errors, never a verification. The logs of both Gatekeeper
webhook pods are empty too: `--log-denies=false`. No log of these pods reaches back before 00:00.

## Not measured

- Latency and cache misses **per replica**. The provider counts both on its metrics port
  (`ztd_admission_request_duration_seconds`, `ztd_admission_cache_misses_total`), which needs a port-forward,
  a proxy through the API server or an `exec`. None was used.
- The latency from the zone to the registry.
- Which replica answered a given audit or admission.

## What it means for the next steps

- **A redeployment of releases** sends `UPDATE` for each Deployment, and Helm does not repeat a refused
  request: the release ends as `failed`. The running pods go on, but Helm may already have applied other objects
  of the release, so it has to be compared before it is repeated. Server dry-runs just before it
  warm the cache, but may reach only one replica. Two refusals in a row are possible, so a plan that allows
  one repeat in the whole run can stop on this alone.
- **A pod that has to be recreated**, for example after the loss of a node, can be refused in the same way until
  its controller tries again.
- **The proof** repeats each create up to six times, 5 s apart. Both replicas start cold for `fixtures/app` and
  either may answer, so one or two time-outs at the start are expected. A time-out never counts as the refusal.
- **After the demonstration** the fix is in the limits or in the verifier: for example a longer webhook,
  provider and verifier limit (in that order, each larger than the next), requests in parallel, or a cache
  that is renewed before it expires. Within the present 3 s and 2 s there is little room: the chain took 2 s
  or more outside the zone.
