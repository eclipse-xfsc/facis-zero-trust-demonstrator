# The token path's slice on zone A

Run of 2026-12-07 on zone A (context `zerotrust-a`, Kubernetes v1.34.7), from a workstation:
`scripts/install-token-path/install.sh` with the values of
`deployment/helm/values/token-path/zone-a`. `prove` decided the row ZT-73, authorized upstreaming:
14 cases, all passed ([`verdict.txt`](verdict.txt), [`cases.md`](cases.md), from 17:06 to 17:09
UTC).

The run was not made from a clean commit of this repository. It started from commit `1bb09a4c` with
uncommitted changes ([`environment.json`](environment.json): `"tree": "dirty"`), and the record does
not list those changes. That commit is not in this repository's history: the record came in with a
later commit, whose tree differs from the run's. What the record itself shows of the changes is
case R3: its sentence is written only by the install script's branch for a readiness probe other
than `/readyz` (last paragraph below). The commit that brought the record into this history,
`9fb3e96d`, holds the install script and the slice's values as they were first committed with
the record, R3's branch included; both have changed since. The zone file
`deployment/helm/ztd/zones/zone-a.yaml`, from which the store was installed again, has changed
since as well: a signing key and a role in the store's block, the guard's Envoy image, and further
releases among other changes. A run from a clean commit of this repository has not been made yet.

## What was done on the zone

| Time (UTC) | Step |
|---|---|
| 16:53 | The Secret `ztd-openbao-bootstrap` copied outside the cluster. |
| 16:54 to 16:57 | The zone's store started over ([Secrets, Teardown, "The store alone"](../../secrets.md#teardown)): release `ztd-openbao` uninstalled, its claim and its bootstrap Secret deleted, the release installed again by the zone installer from `zone-a.yaml`. The bootstrap created the signing keys `connector-at` and `ztd-token-store`, wrote the roles `ztd-connector` and `ztd-token-store`, and revoked the root token. Nothing on the zone used the store. |
| 16:57 | `preflight`: every line ready. |
| 16:57 to 17:01 | `install`: `ztd-postgres`, `ztd-connector`, the three client registrations, `ztd-token-store`, `ztd-resource`, `ztd-participant`, each at its first attempt. The guard, release `ztd-guard` of the zone, was waited for and not restarted ([`guard.txt`](guard.txt)). |
| 17:06 to 17:09 | `prove`. |

Images are the release v0.1.0-rc.2 digests zone B runs; versions, revisions and digests as deployed
are in [`environment.json`](environment.json).

## What it shows

| Decision of the row | Shown |
|---|---|
| The authorized call | The Participant, a token-mode backend that presented and acquired its token by itself, is answered 200 with the resource's data, read from the cloud API (A1, A2). The resource's record of that request names the token store's client of the route `report-read`, not the Participant's (A3). The guard logged one allowed decision under the rule `m3-report-read` ([`guard-decision.jsonl`](guard-decision.jsonl), A4) and the store one substitution answered 200 ([`token-store-substitute.jsonl`](token-store-substitute.jsonl), A5). The two hops every request makes were counted by the receivers' sidecars as mutual TLS between the two identities, between a snapshot before the call and one after it (A6, A7). |
| The tokenless call | Refused by the guard: 401 `TOK-MISSING`, no resource data, and the guard's denied event under the correlation id the caller received ([`tokenless-guard-record.jsonl`](tokenless-guard-record.jsonl), T1). |
| The direct call | Refused by the resource's sidecar: 403, the denial logged for the Participant's identity (D1). Neither refused call reached the resource application (N1). |

## What it does not show

- The guard's and the store's records joined to the call by its request id: neither service logs
  it, so A4 and A5 are matched by time, caller and path.
- The readiness bodies of the three services: on this zone they cannot be read through the API
  server's pod proxy, so R1 to R3 state the replicas and the probe as deployed. The guard's release
  as it stood on the zone that day, rendered by an earlier revision of its chart, probed `/healthz`
  for readiness, which does not ask the guard's dependencies: that they answer is shown by A2 to A5
  only. The same zone file renders `/readyz` from the chart as it is, with the same image.
- The route `report-summary`: the cloud resource serves `report:read` alone.
- The network policy lists of the slice's values: the plane's intra-plane lane admits every pod of
  the namespace, so only the mesh rules are exercised.
- A verifier other than the fixture one, the connector's exclusive audiences (one registrar), or
  the row's BDD scenario, which needs a public route to the Participant that zone A does not have.

A first `prove`, at 17:02, passed 13 cases and failed R3: the script took a readiness probe other
than `/readyz` for a failure. It now states the probe as deployed, as above; nothing on the zone
changed between the two runs.
