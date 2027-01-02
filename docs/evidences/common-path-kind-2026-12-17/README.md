# The common path across two zones, one request id, on kind

Runs of 2026-12-17, 14:21 to 15:36 UTC, on a Linux host (x86_64, 6 CPUs, 11 GiB memory; Docker
29.7.2, kind v0.33.0, Helm 4.3.1, Go 1.27.1: [`kind-run/host.txt`](kind-run/host.txt); node image
`kindest/node:v1.35.8`, Cilium 1.20.2, Envoy 1.36.10: `kind-run/*/environment.json`), from commit `8bb23e88` with no uncommitted change (`"tree": "clean"` in
[`common-path/environment.json`](common-path/environment.json), `"dirty": false` in
[`kind-run/b-a/environment.json`](kind-run/b-a/environment.json)):

1. `KEEP=1 STEP_TIMEOUT=30m scripts/verify-connector-channel/kind.sh`, 14:21:15 to 15:24:31 UTC,
   exit 0: the two zones of `scripts/verify-atls-gateway` (49 checks passed,
   [`kind-run/atls-gateway/verdict.txt`](kind-run/atls-gateway/verdict.txt)), then the zone
   gateways and the entries behind the attested channel, A to B (8 checks,
   [`kind-run/a-b/verdict.txt`](kind-run/a-b/verdict.txt)) and B to A (23 checks,
   [`kind-run/b-a/verdict.txt`](kind-run/b-a/verdict.txt)), every check passed. Its output is
   [`kind-run/kind-run.log`](kind-run/kind-run.log); the role rows of the plane separation are
   `NOT RUN` (no `istioctl` on the host).
2. On the two zones it kept, `scripts/verify-common-path/common-path.sh --run <run> --out <out>`,
   15:24:35 to 15:36:34 UTC: 20 cases, all passed ([`common-path/verdict.txt`](common-path/verdict.txt),
   every step in [`common-path/cases.md`](common-path/cases.md)).

```
KEEP=1 STEP_TIMEOUT=30m ZTD_EVIDENCE_DIR=<run> scripts/verify-connector-channel/kind.sh
scripts/verify-common-path/common-path.sh --run <run> --out <out>
```

## What the second script sets up

On the two kind zones, B to A: the caller is zone B's stand-in backend (`ztd-backend` in
`ztd-m3-b`); it calls its zone gateway, which sends the request over the attested channel (zone B's
attested egress, zone A's attested ingress) to zone A's entry `ztd-edge`, behind the channel and
with the TRAIN allow list. On zone A, the script:

- scales to 0 what this path does not use ([`scaled-down.txt`](common-path/scaled-down.txt)): the
  stand-ins of the A to B direction, zone B's refusal stand-ins and its Keycloak, used only to
  publish the trust list, which `kind.sh` did before (its step "a trust list ... published by the
  run's TSPA"). Not scaled: what zone A's entry reads the list through, zone B's entry in `ztd-m3-b`
  (the far end of the trust-list tunnel), the TSPA and its public entry;
- installs `ztd-openbao` with the token path's Kubernetes auth roles and signing keys, and the guard
  (release `ztd-guard`) from the zone file ([`values/zone-a.yaml`](common-path/values/zone-a.yaml));
- replaces the stand-in Participant with the token path's slice, installed by
  `scripts/install-token-path/install.sh` from the values of
  `scripts/verify-token-path-zone/verify.sh` ([`values/`](common-path/values/)), the Participant
  also admitting the entry as a caller; then runs its `prove` ([`slice/`](common-path/slice/));
- points the entry at the Participant's port, and waits for the entry's first verified trust-list
  refresh after that change.

The images were built from the commit and pushed to the run's registry by digest
([`images.txt`](common-path/images.txt)); the releases and the image of every Deployment of
`ztd-data` are in [`environment.json`](common-path/environment.json).

## The served request: `cp-4fd4cc25a81a48ef`

Zone B's caller sent `POST /demo` with `X-Request-ID` and `X-Correlation-ID`
`cp-4fd4cc25a81a48ef`, and the same id as `requestId` and `correlationId` in the body. Before it,
zone B's attested egress was replaced, so the request's channel is a new one. Every hop, in time
order (UTC; files under [`common-path/hops/served/`](common-path/hops/served/)):

| Time | Hop | Record | Linked by |
|---|---|---|---|
| 15:35:22.938 | zone B's zone gateway `ztd-connector-gateway` | `POST /demo`, 200, role `egress:zone-a`, TLS 1.3 to zone A's entry | the id (`request_id`) |
| 15:35:23.297 | zone B's attested egress | channel `established`, `mutual_attestation`, binding `534b8b05…2f4988` | the binding and the time: the one channel the new egress established |
| 15:35:23.311 | zone A's attested ingress | channel `established`, `mutual_attestation`, the same binding | the binding |
| 15:35:23.345 | zone A's entry `ztd-edge` | `POST /demo`, 200, role `ingress`, TLS 1.3, its own id `87990a31-…` | the time: the one `POST /demo` it served in the window |
| 15:35:23.423 | zone A's entry, allow list | `allowed`: `did:web:connector-b.facis-ztd.local` listed active in the trust list of `facis-ztd.local` | the time |
| 15:35:24.267 | zone A's token store | `upstream token substituted`, audience the resource | the time |
| 15:35:24.270 | zone A's guard | `allowed`, rule `m3-report-summary`, caller `spiffe://kind.facis-ztd.local/ns/ztd-data/sa/ztd-participant`, token subject `GTCQhmcG…` | the time and the caller: the one allowed decision since the request was sent |
| 15:35:24.280 | zone A's protected resource | `outcome: success`, client `UJT51E4i…` (the token store's route client), `requestId` and `correlationId` the id | the id |
| 15:35:24.298 | zone A's Participant | `participant demo request completed`, `outcome: success`, `RESOURCE_SUMMARY_RETURNED` | the id |
| | zone B's caller | 200, `outcome: success`, the resource's data `FACIS-SAMPLE-REPORT-001` under the id ([`served.http`](common-path/served.http)) | the id |

**The Participant's authorization** is its token session, set up once at its start, not per request
([`participant-state.json`](common-path/participant-state.json), read before the request, and
[`participant-state-after.json`](common-path/participant-state-after.json), the same after it):
`registering` at 15:31:05.430, `registered`, `presenting`, `acquiring_token` at 15:31:05.632,
`ready` at 15:31:06.309. In that interval the connector answered a token request 400 at 15:31:05.853
and the next one 200 at 15:31:06.304 (its log names no client: linked by time). It had registered the
client `GTCQhmcG…` at 15:29:04.956, in the install's registration step
(`hops/served/zone-a-connector.jsonl`).
The guard's decision for the request names that client as the token's subject: the request was
authorized with the token the Participant acquired.

## The same request refused

| Variant | Id | Answer | At zone A |
|---|---|---|---|
| Through zone B's other zone gateway, `ztd-unlisted-gateway`, whose certificate the trust list does not name | `cp-4fd4cc25a81a48ef-unlisted` | 403 `CHAN-ZONE-UNKNOWN`, no data | the entry's allow list: `denied`, `did:web:connector-x.facis-ztd.local` not an active service of the trust list; no record at the Participant, the guard or the resource ([`hops/refused/`](common-path/hops/refused/)) |
| From the Participant's own pod (an ephemeral container: the mesh gives it the Participant's identity), to the guard's route, without `Authorization` and `DPoP` | `cp-4fd4cc25a81a48ef-no-token` | 401 `TOK-MISSING`, no data | the guard's decision `b90cccaa…`, named by its answer's `x-request-id`: `denied`, `TOK-MISSING`, caller the Participant's identity; no record at the resource ([`hops/no-token/`](common-path/hops/no-token/)) |

The three requests and their answers are one JSON line each in
[`requests.jsonl`](common-path/requests.jsonl). Every hop's log of each window was read
(`fetch-errors.txt` empty in each), so "no record" is a read with no record in it.

## Limits

- Kind, two clusters on one host; no participant zone. The caller is a stand-in (`curl` in zone B's
  `ztd-backend`), not ORCE's journey.
- The direction is zone B to zone A: zone A holds the token path's slice, whose releases and OpenBao
  lanes are zone A's data plane in `ztd-data`, and whose entry's upstream must be in that namespace.
- Three hops cannot carry the request id, and are linked otherwise:
  - the attested gateways carry the zone gateway's TLS without reading it: the link is the channel's
    binding, the same at both ends, and the time (the one channel the replaced egress established);
  - zone A's entry, as an edge, gives a request from outside its mesh an id of its own (Envoy
    replaces `X-Request-ID` there): the link is the time, the one `POST /demo` it served in the window;
  - the guard names a decision by an id of its own: the link is the time and the caller, the one
    allowed decision since the request was sent, for the Participant's identity, with the token
    subject of the Participant's client. The token store's substitution is linked by time.
- The Participant's token request is linked by time (between its `acquiring_token` and `ready`); the
  connector's request log names no client.
- The resource sees the token store's route client (`store-route`), not the Participant's: the guard
  exchanges the Participant's token for an upstream one.
- `install-token-path prove` passed 13 of its 14 cases. E1, its record of the zone's facts, failed: it
  passes the namespace's Deployments to `jq` as one argument, and with the channel's gateways in
  `ztd-data` that is over Linux's limit for one argument (128 KiB): `Argument list too long` in
  [`slice-prove.txt`](common-path/slice-prove.txt). The same facts are read
  from files in `environment.json`, and case 2b counts `prove` passed only when E1 is its one failure.
- ZT-74's visualization (the status pushed to it) is not part of this run.

The addresses of the cluster and the zone in this record are replaced by documentation addresses (RFC 5737,
`203.0.113.0/24`), the same address always by the same one; nothing else is changed. The `/16` prefixes are
kept, as written, so two networks can look like one: in `common-path/values/zone-a.yaml` the ranges on
lines 31 and 145 were two different networks, and the address on line 157 belongs to the second.
