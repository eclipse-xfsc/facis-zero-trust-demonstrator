# The TRAIN check inside the handshake between two zones, on kind

Run of 2026-12-03, 10:38 to 11:07 UTC, on a workstation: two kind clusters (`kindest/node` v1.35.8,
one control-plane and one worker each, Cilium 1.20.2 with `cni.exclusive=false`), both installed as
participant zones through `scripts/install-zone` (umbrella, SPIRE, Istio sidecar mode, zone-policy),
each with the enrolment server, the attester and the gateway from its zone file, the gateway's `train`
block set; CMC v0.9.15; images built from the working tree for `linux/arm64`, the platform of these
nodes. Commit `aa4b95ff` (tree clean). Twenty-eight minutes from two empty clusters to the verdict,
most of them image pulls; the same checks took thirteen to fifteen minutes earlier that day.

Three earlier runs on the same day. One on the commit before the last change to this proof passed
its 45 checks; that change made the checks stricter (the entry an end records must be the one the
publisher wrote in that end's list, a refused caller's status must be `000`, the entry deleted must be
the publisher's) and opens the forward to the list before the cache window starts. One with that
change in the working tree passed all 45. One on this commit ended before any check: the Cilium
install on zone B was not ready within its ten minutes, its images still being pulled.

Reproduce:

```
scripts/verify-atls-gateway/verify.sh --kind --out .dev/verify-atls-gateway
```

## What the TRAIN steps call

The steps before them are those of
[attestation-provisioning-kind-2026-11-30](../attestation-provisioning-kind-2026-11-30/README.md).

| Step | What it does | Decided from |
|---|---|---|
| resolver | per zone, one pod in the management plane under the label and service account of the lane `atls-gateway-to-tcr`, meshed: the resolver stand-in (`scripts/train-resolve/fake_tcr.py`, port 8087) over the publisher's TSPA stand-in on the pod's loopback; the peer zone's pointer given to it as `zone-<peer>=train.test` | the pod Ready |
| publish | `scripts/train-publish/publish.sh publish` writes the peer gateway's measurement under `spiffe://zone-<peer>/gateway`, the record made from the material the signing step rendered of the zone file | the publisher's read-back (`train-publish-<zone>.txt`) |
| accepted | the A → B and B → A calls of the channel checks | both ends' `established` records carry the UUID the publisher wrote in that end's list and `expectedCount` 1; each resolver's log holds the request for the peer's identity behind the peer's pointer (`tcr-<zone>.jsonl`) |
| refused | zone B's resolver changed, then a call each way; before every case the cache window (20 s here) is waited out | at zone B's role (ingress for A → B, egress for B → A): one more `refused` record with the code, the reason `atls: peer rejected by verifier` and the peer; no more `established` records; the caller's status `000`; the echo's log without the request |
| cache | zone A's entry deleted in zone B's list right after zone B's egress resolved it, a call at once | the call's status; the `established` record's `train.fromCache` |
| restored | zone B's resolver back with the pointer, the measurement published again, a call each way | the status and body |

## Result

| Check | Result |
|---|---|
| zone A, zone B: the publisher wrote and read back the peer gateway's measurement (`227cbcb7807d…` for zone B's gateway, `c410ce59e294…` for zone A's) | PASS |
| A → B and B → A: both ends recorded the entry that vouched for their peer (`4989e45c…` for zone B's gateway, `3724e47e…` for zone A's) | PASS |
| zone A, zone B: the resolver was asked for `spiffe://zone-<peer>/gateway` behind the pointer `zone-<peer>` | PASS |
| the echo logs show the accepted calls' requests, so a request absent below is one that never came | PASS |
| another value in zone B's list: `CHAN-MEASUREMENT-MISMATCH` at zone B's ingress (A → B) and egress (B → A); "the peer presented 1 measurement(s) [c410ce59e294...], TRAIN expects 1 value(s) [2d61bed17729...]" | PASS |
| the entry deleted, a call inside the window: 200, body `inside-window`, `fromCache` true | PASS |
| the entry deleted, after the window: `CHAN-MEASUREMENT-UNPUBLISHED` at both roles; "no TEEM-sha256 value is published under the key" of zone A's gateway | PASS |
| no trust list behind zone A's pointer: `CHAN-ZONE-UNKNOWN` at both roles; "no trust list is anchored behind the pointer(s) [zone-a]" | PASS |
| zone B's resolver scaled to zero: `CHAN-TRUST-UNREACHABLE` at both roles; "the resolver answered 503", the mesh proxy's answer for a service without endpoints | PASS |
| in each of the eight refusals: no new `established` record at the refusing role, the caller's status `000` (the connection closed without an answer), no request at the echo | PASS |
| restored: 200 each way, bodies `train-restored-a` and `train-restored-b` | PASS |

`verdict.txt`: `verdict: all checks passed`, 45 checks: the 27 of the run of 2026-11-30 and the 18 of
the TRAIN check.

The records here: `verdict.txt`, `environment.json` (commit, dirty flag, versions, image digests),
`calls.txt` (each call's status and body), `decisions-<zone>-<role>.jsonl` (every decision each
gateway role recorded, from every pod of the role), `train-refusals.jsonl` (the eight refusal records
the checks read, in order), `tcr-<zone>.jsonl` (each resolver's request log as read after the accepted
calls) and `train-publish-<zone>.txt` (the publisher's events: zone B's shows the other value written,
the published value restored before the deletion, and the last publication). The two
`atls: handshake timed out` records of zone B's ingress are the two steps in which zone A's attester
was away: zone A's egress opened the connection and gave up, and the ingress waited the handshake
out. The installer, Cilium, signing and attester logs and the plane listings stay in the run
directory (`--out`).

## Limits

- The resolver is a stand-in. It copies the resolve API of a Trust Content Resolver over a stand-in
  list; DNSSEC, DID resolution and the credential's signature are a real resolver's and are not
  exercised. What is held is the gateway's use of a resolver's answer.
- The refusals are induced in zone B's resolver only. Zone B's ingress and egress are the refusing
  roles, so both directions are refused; zone A's roles run the accepted side.
- The cache window is 20 s in this run. The documented 300 s is measured against the real TSPA by
  `scripts/verify-train-resolve/verify.sh`.
- The refusing end is the one asserted. Each end runs its own check after the handshake both ends
  completed, so in all eight refusals zone A's role, whose check of zone B passed, recorded
  `established` before zone B closed the connection: four records in `decisions-a-egress.jsonl` and
  four in `decisions-a-ingress.jsonl` carry a binding no record of zone B has. No application answer
  crossed those channels and no request reached an echo.
- The measurement is the one the signing step renders from Git; nothing measures a running container.
