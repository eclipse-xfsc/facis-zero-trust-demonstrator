# SPIRE unavailable under a protected request, on kind

Runs of 2026-12-17, 12:07 to 12:44 UTC, on a Linux host, on one
disposable kind cluster built from commit `714b48ca` of the integration candidate:

1. the token path's slice by `scripts/verify-token-path-zone/verify.sh` with `KEEP=1`, kind cluster
   `ztd`, no uncommitted change (`"tree": "clean"` in [`slice/environment.json`](slice/environment.json),
   which also holds the images' digests): all cases passed at 12:02:24 UTC
   ([`slice/verdict.txt`](slice/verdict.txt));
2. on the same cluster, the observability stack as CI's job `Observability proof (kind)` installs it:
   cert-manager (`scripts/dev/kind-cert-manager-up.sh`), the demonstrator role
   (`ZONE_VALUES=deployment/helm/ztd/ci/demonstrator-values.yaml TELEMETRY_ZONES=kind=kind-ztd
   scripts/install-zone/install.sh install`), then `otel-node` and `otel-gateway` with the slice's
   zone file. Prometheus loads the repository's rules (`deployment/helm/values/prometheus.yaml`);
3. `scripts/verify-spire-outage/verify.sh` three times (`run-1`, `run-2`, `run-3`), then the commands
   of `scripts/verify-spire-outage/new-pod.sh` once (`new-pod`).

```
KUBE_CONTEXT=kind-ztd SVID_TTL=5m scripts/verify-spire-outage/verify.sh --out <dir>
KUBE_CONTEXT=kind-ztd scripts/verify-spire-outage/new-pod.sh <dir>
```

`run-3` is from the script as committed, except its step 5, removed since (below). `run-1` and
`run-2` are from earlier versions of it: in `run-1` every request id ends in `-1` (a counter kept in a
subshell); in `run-2` step 5 deleted the slice's probe pod `participant-probe`, which carries the
Participant's `app.kubernetes.io/name`, and not the Participant's pod, so its step 5 (and the run's
`FAIL` verdict) says nothing about the Participant. Neither defect changes a time or an answer
recorded in steps 1 to 4 and 6. `new-pod` ran the commands of `new-pod.sh` with fixed paths, without
its exit trap and without the check, added since, that the deleted pod was a running one; nothing
else differs.

The SPIRE server's default X.509 SVID lifetime was set to 5 minutes for these runs (`helm upgrade` of
the release `spire` with `spire-server.defaultX509SvidTTL=5m`, every other value reused;
`run-*/server.conf`). The zones keep the chart's 4 hours. The Participant's and the caller's
proxies held an SVID of that lifetime before each run (their expiry in `run-*/timeline.md`).

## What was measured

| | run-1 | run-2 | run-3 |
|---|---|---|---|
| SPIRE stopped (server to 0, agents off) | 12:08:44 | 12:19:36 | 12:32:41 |
| `SpireAgentDown` firing, after | 16 s | 19 s | 20 s |
| `SpireServerDown` firing, after | 21 s | 19 s | 20 s |
| SVIDs held expire | 12:12:59 | 12:23:38 | 12:36:56 |
| Requests served after the expiry | 4 | 16 | 16 |
| First refusal | 12:13:49, 503 | none until 12:26:38 (end of step 4) | none until 12:39:56 (end of step 4) |
| Served again after the restore began | 67 s | 38 s | 51 s |
| Both alerts resolved | yes | yes | yes |

Times are UTC. Each alert is counted only when it became active after SPIRE stopped, firing in
Prometheus's alerts API and present in `ALERTS{alertstate="firing",ztd_source="collector"}`
(`run-*/alert-*.json`, `run-*/alerts-series.json`). Every request and its answer is in
`run-*/attempts.jsonl`; a served answer's data is not kept. No refused answer carried the resource's
data. `run-*/resource-log.jsonl` and `run-*/guard-decisions.jsonl` hold the last hour of those logs,
so a later run's file also holds an earlier run's requests; each request id carries its time.

**The refusal in run-1** came from the protected resource. The guard allowed the request
(`run-1/guard-decisions.jsonl`, correlation id `24bd105bb051e8959e0c3e00d74febe9`); the resource
refused it 503 `APP-KEY-SET-UNAVAILABLE`, access not evaluated (`run-1/resource-log.jsonl`, request
`spire-outage-121349-1` under that same id), and the Participant answered 503
`TOKEN_RESOURCE_UNAVAILABLE`. The two requests after it were refused the same way.

**The new Participant pod** (`new-pod/timeline.txt`). SPIRE stopped at 12:41:15; the Participant's pod
deleted and gone at 12:41:38. Its replacement stayed `Pending`, not ready, for the 2 minutes 13
seconds until SPIRE was restored: its proxy's startup probe failed and its SDS stream to the SPIRE
agent's socket stayed closed (`new-pod/new-pod-events.txt`, `new-pod/new-pod-proxy.log`). All twelve
requests in that time were answered 503: the Participant had no ready pod. SPIRE restored
at 12:43:51, the request was served at 12:44:28. Step 5 of `run-3` is not this check, and its `PASS`
is not counted: it sent its one request 1 s after the deletion, while the old pod was still
terminating, and a restart of a one-replica Deployment leaves the same gap with SPIRE up. The step
was removed from `verify.sh` for that reason; `new-pod.sh` is the check.

## Why the established path keeps serving

- The mesh's mutual TLS uses the SPIRE SVIDs: the proxies take their certificates over SDS from the
  SPIRE agent's socket (`./var/run/secrets/workload-spiffe-uds/socket`), and their expiry follows the
  SPIRE server's lifetime (`run-*/timeline.md`). The new pod's stream to that socket stayed closed
  while SPIRE was down (`new-pod/new-pod-proxy.log`).
- A certificate is checked when a TLS connection is set up. A connection the proxies set up before the
  expiry is used after it; only a new connection needs a valid SVID.
- The protected resource verifies tokens against the connector's key set, fetched over the mesh
  (`PROTECTED_RESOURCE_JWKS_URL`), refreshed after 5 minutes and refused once the last successful
  fetch is older than 5 minutes (`internal/tokenverify`: `CacheTTL` and `MaxStale`, 5 min by default;
  `services/protectedresource/config.go` sets neither). In run-1 the refresh at 12:13:49 could not
  reach the connector and the key set was past `MaxStale`: every request was refused from then on. In
  run-2 the resource served until 12:29:32, more than 5 minutes after the expiry at 12:23:38, so a
  refresh after the expiry succeeded, over a connection set up before it. Step 4 of run-3 ended 3
  minutes after the expiry, inside `MaxStale`. Which of the proxies' connections each refresh used was
  not recorded, so whether and when the refusal comes is not determined by the outage alone.

## Limits

- One kind cluster, one node, one SPIRE agent; no zone, no attested channel.
- The SVID lifetime was shortened to 5 minutes; with the zones' 4 hours an outage reaches the expiry
  only after up to 4 hours (the agents renew at half the lifetime).
- A refusal of the established path is not guaranteed within any bound measured here; it depends on
  a new connection being needed (run-1) or a new pod (`new-pod`).
- Two alerts unrelated to SPIRE fired throughout on this cluster: `RevocationEndpointDown` for the
  observability proof's status list (`status-list-probe`, not installed here) and `ZoneSilent` for
  `kind-other`, a second zone the demonstrator values name and no cluster runs.
- `run.log` of each run is not kept: it holds the Helm and kubectl output and the checksum line of the
  SPIRE chart, verified against the pin in `scripts/install-zone/install.sh`.
