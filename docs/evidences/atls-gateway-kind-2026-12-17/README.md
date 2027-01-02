# The two-zone attested channel on kind, the record ZT-31 is decided from

Run of 2026-12-17, 14:21:18 to 14:42:49 UTC, on a Linux amd64 workstation: two kind clusters
(`kindest/node` v1.35.8, one control-plane and one worker each, Cilium 1.20.2), each installed as a
participant zone with the enrolment server, the attester and the gateway, CMC v0.9.15 with its
software driver (mock evidence, no TEE), images built from the working tree for `linux/amd64`. Go
1.27.1. Commit `8bb23e88` (tree clean).

```
scripts/verify-atls-gateway/verify.sh --kind --out .dev/verify-atls-gateway
```

**This is a local record.** The two zones are kind clusters on one workstation, not the participant
zones: the attested channel does not run on the participant zones yet. Its TRAIN path is the
repository's TCR and TSPA stand-ins inside the run (the trust list at a loopback address in the
decision records).

## The commit

`8bb23e88` is not in the integration candidate. It is the candidate-era commit `714b48ca` plus test
scripts only: `git diff --stat 714b48ca 8bb23e88` lists `scripts/verify-common-path/common-path.sh`
(new) and, in `scripts/verify-connector-channel/kind.sh` and `verify.sh`, the reads of the public
entry from outside the clusters made with `curl` from a container on kind's network;
`scripts/verify-atls-gateway/verify.sh` calls none of them. Between `714b48ca` and the candidate
`9e19995a`, `git diff 714b48ca 9e19995a` is empty for `internal/atls`, `internal/connectorgateway`,
`cmd/connector-gateway`, `internal/bdd` and `features`, and also for the gateway's other Go packages
(`go list -deps ./cmd/connector-gateway`), `go.mod`, `go.sum`, `deployment` (the Dockerfiles the proof
builds its three images from, the charts and the zone files) and `scripts/verify-atls-gateway`.

## Result

All 49 checks passed (`verdict.txt`), the same checks as the
[run of 8 December](../atls-gateway-kind-2026-12-08/README.md). For ZT-31:

| Direction | Both ends recorded | Binding at both ends | TRAIN entries (dialler's, accepter's) |
|---|---|---|---|
| zone A → zone B, answered 200 `from-zone-a` | `established`, `mutual_attestation`, TLS 1.3 (772), zone A's egress naming `spiffe://zone-b/gateway`, zone B's ingress naming `spiffe://zone-a/gateway` | `e5424755084b72d9…` | `4989e45c…`, `3724e47e…` |
| zone B → zone A, answered 200 `from-zone-b` | the same, zone B's egress and zone A's ingress | `04caf742706f04c7…` | `3724e47e…`, `4989e45c…` |

The other checks: each gateway role started on its zone's evidence verified against Git; the stranger
without a zone identity, zone A with its attester away, and the attester started without its
enrolment server refused, with no answer; zone A's ingress refused to start on a configuration its
evidence does not match; a measurement that does not match, is not published, or has no trust list or
resolver behind it refused at zone B (`CHAN-MEASUREMENT-MISMATCH`, `CHAN-MEASUREMENT-UNPUBLISHED`,
`CHAN-ZONE-UNKNOWN`, `CHAN-TRUST-UNREACHABLE`), each with no channel, no answer and no request at the
echo; after each refusal the next call went through.

## How ZT-31 is decided from it

The row runs in the cluster mode, target `kind-records`, with this record alone (it refuses a run
that also names `BDD_ATLS_ZONE_RECORD`, the record of the participant zones):

```bash
BDD_ATLS_GATEWAY_RECORD=docs/evidences/atls-gateway-kind-2026-12-17 \
BDD_TARGET=kind-records BDD_RUN_ID=<run> BDD_MODE=cluster \
  go test -count=1 ./internal/bdd -godog.tags='@ZT-31'
```

Its steps (`internal/bdd/attested_channel_rows_test.go`) run the wire tests of the report
(`TestMutualHandshake`, `TestHandshakeInEachMode`, `TestRelayedReportRefused`,
`TestReportWithInvalidSignatureRefused`, `TestReportSignaturesVerifyWithOpenSSL`,
`TestReportVerifiesFromBoundedInputs`), then accept this record only as a clean passed run of
`verify-atls-gateway` in which, in each direction, the dialling zone's egress and the accepting
zone's ingress each recorded a channel established after mutual attestation, over TLS 1.3, with the
other kind zone's gateway as peer, a 32-byte binding and the TRAIN entry that vouched for the peer,
with one binding at both ends. `environment.json` must name the full commit and the `atls-gateway`
image's `sha256` digest. Every accepted channel's TRAIN entry must be a UUID with one expected value,
one entry must have vouched for each zone's gateway in both directions (`4989e45c…` for zone B's,
`3724e47e…` for zone A's), and the two must differ. The verdict must hold the PASS lines of each
gateway's measurement published and read back (`bd01a285e5fc…` for both) and of the calls after the
measurements were published again, in both directions. The decision states that the record is local
and names the revision and each pair's measurements and entries.

A limit of the check: a run in which a zone's TRAIN entry was republished under a new UUID is refused,
although each of its channels had an entry; this run kept one entry per zone throughout. `TestReportFormatDecider` accepts this record and
refuses a copy with one fact changed. The trust
root that anchors the report's metadata comes from the receiver's configuration, not TRAIN or the
response: the declared departure in the [specification changes](../../specifications.md).

## Files

`verdict.txt` and `environment.json` (commit, image digests, node image) as written by the proof;
`calls.txt`; the four gateway roles' decision records (`decisions-*.jsonl`) and each role's first
established channel (`established-*.json`); `tampered-ingress-a.log`, the refused start of zone A's
ingress on the changed configuration. The installation outputs, the zone files, the pod and service
listings and the component logs of the run are not committed: most hold the clusters' addresses, and
no decision reads them.
