# ZT-52 SPIRE: fresh protected requests on an established session, on kind

Runs of 2026-12-17, 23:14 to 23:49 UTC (18 December, 00:14 to 00:49 CET), on a macOS workstation, on
one disposable kind cluster `ztd-zt52` (Docker Desktop runtime), deleted after the runs. Branch
`dec/zt52-spire-expiry`.

## What changed

- **Guard** (`services/guard/svid.go`, `runtime.go`; image built at `26036716`,
  `sha256:71f2e24b85f472aa5a19d04e57128da9c966cde798555a04f92be6f6205bdb58`): with
  `config.svid_freshness` it refuses a request `503 MESH-SVID-EXPIRED` once the caller's certificate,
  as the guard's sidecar verified and forwarded it, or the guard's own SVID (its sidecar's admin
  `/certs`, read every 5 s) has expired; the decision event names both expiries.
- **zone-policy** `xfcc-sanitize-set`: `set_current_client_cert_details.cert: true` (mesh-wide).
- **guard chart**: `config.svid_freshness` (on by default at `0ba809a7`, the chart these runs used;
  since `ef75a9f5`'s successor off by default and paired with the guard image digest,
  `svidFreshness`); `EnvoyFilter` `ztd-guard-connection-age` (the guard's pods only): Envoy starts
  draining each inbound HTTP connection 30 s after it opened (max_connection_duration) and closes it
  once its requests are answered or the drain period ends. It sets no reconnect deadline: the caller's
  proxy sets up a new connection on its next request.

The slice (`scripts/verify-token-path-zone`, 30 PASS) was installed from `1abaa5e7`; its tree was dirty
by one uncommitted line, `GOPROXY=http://host.docker.internal:8099,off` in the protected resource's
Dockerfile: the build fetched the same `go.sum`-verified modules from the host's module cache instead of
proxy.golang.org, which timed out. The guard was then reinstalled with the image above and the chart at
`0ba809a7` (the connection bound), and the observability stack installed as in
[the alerts record](../README.md). The runs used `scripts/verify-spire-outage/fresh-requests.sh` at
`002ec6c0` (A, B) and `263e1f53` (C, which adds `GUARD_FIRST`); their "uncommitted changes" were
documentation only (`docs/fail-closed.md`, `docs/bdd.md`).

```
HEALTHY_S=300 KUBE_CONTEXT=kind-ztd-zt52 scripts/verify-spire-outage/fresh-requests.sh --out run-A
CALLER_FIRST=1 KUBE_CONTEXT=kind-ztd-zt52 scripts/verify-spire-outage/fresh-requests.sh --out run-B
GUARD_FIRST=1  KUBE_CONTEXT=kind-ztd-zt52 scripts/verify-spire-outage/fresh-requests.sh --out run-C
```

SVID lifetime 5 minutes (zones: 4 hours). The same caller (`operator` → the Participant → the guard →
the protected resource) asks every 2 s over the connections its proxy already holds; every request is
identified and kept (`attempts.jsonl`, `requests.tsv` with the resource's record count and the guard's
decision per request).

## Observed

| | run-A | run-B (guard replaced before the outage) | run-C (Participant replaced before the outage) |
|---|---|---|---|
| healthy traffic before the outage, across an SVID rotation | 254/254 served over 300 s | 152/152 over 180 s | 154/154 over 180 s |
| `SpireServerDown`, `SpireAgentDown` firing after SPIRE stopped | 17 s, 22 s | 20 s, 20 s | 17 s, 22 s |
| first credential to expire (from the guard's refusal) | caller's certificate on the connection, 23:24:54 (the guard's own 23:25:05) | caller's, 23:34:10 (own 23:35:45) | the guard's own, 23:45:07 (caller's 23:46:39) |
| requests before it / served | 119 / 119 (last 0.3 s before) | 99 / 99 (0.6 s before) | 101 / 101 (2.2 s before) |
| requests from it on / served | 29 / 0 | 68 / 0 | 66 / 0 |
| first refused request after the expiry: sent / guard's decision | +1.9 s / +2.0 s, `MESH-SVID-EXPIRED` `caller_svid_expired` | +1.6 s / +1.6 s, `caller_svid_expired` | +0.0 s / +0.1 s, `own_svid_expired` |
| refusals by the guard / before the guard | 22 / 13 | 52 / 22 | 4 / 68 |
| session reset 8 s after the expiry | the reset request and the next 5 refused; a new socket (port 48136) listed beside the old one, and the guard's decisions name the expired caller certificate, `caller_svid_expired`: consistent with a resumed TLS session (not recorded per request) | the same (port 56594) | the reset request and the next 5 refused with no guard decision and no new socket: consistent with a failed handshake on the guard's expired certificate |
| refused requests with a record at the protected resource | 0 | 0 | 0 |
| served again after SPIRE's restore began | 33 s | 33 s | 33 s |

"Before the guard" is a request refused without a guard decision: no guard decision was recorded within
1.5 s of it, which is what a connection that could not be set up (a full handshake with an expired
certificate) gives; the handshake failure itself is not recorded. Every refused answer carried no resource
data. Every served request is in the protected resource's record (374, 253, 257), and no refused one.

Found and kept (`found-without-connection-age/`): with the guard check and without the connection
bound, after SPIRE's restore the caller was still refused for more than 4 minutes, because its proxy
kept the connection set up with the expired certificate (the guard's refusal is an answer, not a
close). That is why the chart drains the guard's inbound connections after 30 s; with it, the caller
was served again 33 s after SPIRE's restore began in each run. That is a measurement, not a bound.

## Limits

- kind, one node; SVID lifetime 5 minutes. In the zones refusal comes at the first SVID expiry, 2 to 4
  hours after SPIRE stops, not at the outage.
- The per-request check is the guard's, on the protected path. Other mesh paths (token store,
  connector, PostgreSQL) still check certificates only when a connection is set up.
- The connection behind each request is inferred, not recorded: requests are matched to the guard's
  decisions by time (within 1.5 s), and resumption is inferred from a new TCP connection, established
  after the expiry, delivering the expired certificate to the guard, which a full handshake would have
  refused. A refusal "before the guard" has no guard decision; its handshake failure is not recorded.
- The guard's own expiry is the earliest SPIFFE certificate its sidecar holds, not the leaf of each
  session. With SPIRE away nothing rotates; a session set up with an earlier leaf before a rotation
  lives at most about 30 s after it (the connection bound starts a drain, it does not cut a request in
  flight), and rotations happen at half the lifetime, hours before the expiry in the zones.
- The script was tightened after these runs (an unanswered request after the expiry, an incomplete
  resource record and unresolved alerts now fail); the recorded runs meet those checks: no unanswered
  request, every served request in the resource's record, the alerts resolved.
- The proof needs the guard image and chart and the zone-policy change together: without the forwarded
  `Cert`, the guard refuses every request `MESH-PAIR-DENIED`.
