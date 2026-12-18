# Attested-channel rows as executable BDD (2026-12-03)

Eight G4 rows of the family *attested channel* run as Go scenarios (steps in
`internal/bdd/attested_channel_rows_test.go`). Commit `8ea68233` (tree clean), run id
`atls-rows-20261203T215302Z`, a workstation (Darwin arm64, Go 1.27.0, CMC v0.9.15). No cluster was
created or touched for this run.

| Rows | Mode | Decided from |
|---|---|---|
| ZT-29, ZT-30, ZT-31 (ZT-31 since put back to pending, then decided in the cluster mode, see below) | strict (every pull request) | the wire tests of `internal/atls`, run by the steps with `go test -json`: CMC v0.9.15 through a stand-in `cmcd` over gRPC, and a hand-made peer that reads and writes the attestation messages itself |
| ZT-63, ZT-65, ZT-66, ZT-69, ZT-70 | `cluster`, target `kind-records` | the records of the two-zone runs on kind, named by `BDD_ATLS_GATEWAY_RECORD` and `BDD_ATLS_TAMPER_RECORD`, and the same wire tests where a record cannot show a message |

```bash
GODOG_CUCUMBER_OUT=bundles/bdd/attested-channel-strict.json go test -count=1 ./internal/bdd -godog.tags='@ZT-29,@ZT-30,@ZT-31'
BDD_ATLS_GATEWAY_RECORD=docs/evidences/attestation-provisioning-kind-2026-11-30 \
BDD_ATLS_TAMPER_RECORD=docs/evidences/atls-train-tamper-kind-2026-12-04 \
BDD_TARGET=kind-records BDD_RUN_ID=<run> BDD_MODE=cluster GODOG_CUCUMBER_OUT=bundles/bdd/attested-channel-cluster.json \
  go test -count=1 ./internal/bdd -godog.tags='@ZT-63,@ZT-65,@ZT-66,@ZT-69,@ZT-70'
```

These are the commands of this run. ZT-31 runs today in the cluster mode with one record, named by
`BDD_ATLS_GATEWAY_RECORD` (a two-zone kind run) or `BDD_ATLS_ZONE_RECORD` (the participant zones):
`BDD_TARGET=<target> BDD_RUN_ID=<run> BDD_MODE=cluster go test -count=1 ./internal/bdd -godog.tags='@ZT-31'`
([attested channel](../../attested-channel.md)).

The gateway record is the `--out` directory of `scripts/verify-atls-gateway/verify.sh --kind`, the
tamper record that of `scripts/verify-atls-gateway/train-tamper.sh`. Each is accepted only when its
`verdict.txt` ends in `verdict: all checks passed` with no `FAIL` line and its `environment.json`
names that proof, a clean tree and no failure. The cluster rows were also run against the earlier
gateway record, [atls-gateway-kind-2026-11-25](../atls-gateway-kind-2026-11-25/README.md): passed.
`TestGatewayRecordDecider` and `TestTamperRecordDecider` (strict) hold the decision: each accepts the
committed records and refuses a copy with one fact taken out (a failed check, a dirty tree, no
verified start, differing bindings, TLS 1.2, a call not answered, the stranger answered, a refusal
missing, a tampered call in an echo log, a channel without its TRAIN entry).

## Rows

| Row | Steps run | Decided from | Result |
|---|---|---|---|
| ZT-29 Attestation Request | `TestClientModeOnTheWire`, `TestModeOnTheWire`, `TestModesMustMatch`, `TestMalformedRequestDoesNotAdvance` | the dialler's and the listener's request is JSON and states the mode (`"attest"`: 0 mutual, 1 client-side, 2 server-side) in each of the three modes; each of the six pairs of different modes refused at both ends `ErrAttestModeMismatch`; a request that is not JSON, of another version, of mode 7, or asking for no attestation (3): no report, a handshake-complete message with `success` false and an error, no channel, the listener's `cmcd` asked for nothing | passed |
| ZT-30 Attestation Response | `TestModeOnTheWire`, `TestClientModeOnTheWire`, `TestMalformedResponseRejected` | a report exactly where the mode asks for one, an empty response (version only, at most 64 bytes) where it does not; everything besides the report smaller than the report; a response that is not JSON or of another version is refused before verification, one without the required report or with bytes that are not a report after one verification; each with `success` false and no channel | passed |
| ZT-31 Attestation Report Format | `TestMutualHandshake`, `TestHandshakeInEachMode`, `TestRelayedReportRefused`, `TestReportWithInvalidSignatureRefused` | the report verifies through the peer zone's `cmcd` and both ends hold the same 32-byte RFC 9266 exporter binding; a report bound to another TLS session refused `ErrBindingMismatch`; a report bound to this session with its evidence signature changed in one bit refused `ErrNotAttested`, the same report with the bit restored accepted. The nonce is `sha256(exporter ‖ prover's leaf)`, the declared reading of [specifications](../../specifications.md) | passed |
| ZT-63 TEE Mock Setup | gateway record | the four gateway roles recorded `started`/`evidence_verified` (the zone's mock evidence verified against Git); channels both ways, `mutual_attestation`, TLS 1.3, one binding at both ends; evidence no longer matching the configuration: zone A's new ingress pod refused `evidence_rejected` (its log); attester away: `refused` / `atls: local attester unavailable`, the call unanswered | passed |
| ZT-65 Connection Start | `TestClientModeOnTheWire`; gateway record | the dialler's request on the wire as for ZT-29; in the two-zone run each dialling gateway (Connector 1) completed the mutual attestation flow with the peer it expected, recorded at both ends | passed |
| ZT-66 Remote Attestation | `TestModeOnTheWire`, `TestHandshakeInEachMode`; gateway record | the accepting end's response carries its report in mutual and server-side mode, produced by its own `cmcd` (one report, one verification counted at each `cmcd`); in the two-zone run each dialling gateway verified the accepting one's report | passed |
| ZT-69 Established Connection | gateway record, tamper record | A → B and B → A answered 200 by the peer zone's echo over one recorded channel; the calls answered around the tamper are the lines of zone B's echo log, and the two calls offered while the handshake was refused after attestation (tampered measurement) got no answer and appear in no echo log | passed |
| ZT-70 Refused Connection | `TestRelayedReportRefused`, `TestReportWithInvalidSignatureRefused`, `TestMalformedResponseRejected`; tamper record, gateway record | tampered measurement: zone A's egress and ingress refused zone B's gateway `CHAN-MEASUREMENT-MISMATCH`, both calls `000`, nothing in either echo log; stranger without a zone identity refused, `status=000`; evidence no longer matching: refused start; relayed report, broken signature and malformed responses: no channel | passed |

## Left pending

| Row | Why |
|---|---|
| ZT-31 Attestation Report Format (implemented since: decided in the cluster mode from the two-zone run on kind of 17 December 2026, a local record, [record](../atls-gateway-kind-2026-12-17/README.md)) | Its wire tests passed in this run (row table above) and stay in `internal/atls`, but [specification changes](../../specifications.md) lists ZT-31 under "the zones joined by the attested channel", closed only once that composition runs on the zones, which it does not yet. The row's step bindings were removed and the row put back to `@pending`. On 17 December 2026 the project lead accepted a two-zone kind record for the row, identified as local; it now runs in the cluster mode from exactly one record, the participant zones' (`BDD_ATLS_ZONE_RECORD`, `zone-record.sh`) or a two-zone kind run's (`BDD_ATLS_GATEWAY_RECORD`, target `kind-records`, as ZT-63 to ZT-70), its wire tests now including `TestReportSignaturesVerifyWithOpenSSL` and `TestReportVerifiesFromBoundedInputs`. The trust root from the receiver's configuration stays a declared departure awaiting the client's decision |
| ZT-32 Verification Result Message, ZT-68 Verification Result (implemented since: the wrapper now decides before CMC sends the message, [record](../atls-verdict-on-wire-kind-2026-12-03/README.md)) | CMC's handshake-complete message is the only verification-result message on the wire: `{"version":"1.2.0","success":…,"error":…}`, JSON. CMC sets `success` from its own exchange and verification (`attestedtls/attestation.go`, `aTlsHandshakeComplete`), and counts a `warn` verdict as success (`grpc.go`, `verifyAR`). The wrapper's refusals of a `warn` verdict, of evidence past its validity and of the `PeerVerifier` (the TRAIN measurement check) come after the message is sent. A hand-made peer refused by a `PeerVerifier` received `{"version":"1.2.0","success":true}` (a probe run for this record, not committed); `TestPeerVerifierRejects` shows the listener's `Accept` returning a channel the dialler refused. So "a failed verification never produces an affirmative result" does not hold for those three failures. Closing the rows needs CMC to send the message after the caller's decision (upstream), or a declared reading that the message covers CMC's report verification only |

## Limits

- The two-zone records are kind on one workstation, mock evidence (CMC's software driver), images
  built for `linux/arm64`; the TRAIN path in the tamper record is the repository's TCR and TSPA
  stand-ins. Their own limits are in their READMEs. No zone runs the attested channel yet.
- The cluster rows decide from records of earlier runs; they rerun nothing on a cluster. A cluster
  job reruns them by pointing the two variables at the directories of a fresh run.
- ZT-31 was pending again, and is since decided from a local kind record: see [Left pending](#left-pending).
- G4 asks for the zones. Whether these kind runs are accepted for G4, as ZT-19 was accepted on the
  component for M3, is open.
- Five full runs of `go test ./internal/atls` on this busy workstation: three passed, one failed
  `TestSlowVerifierTimesOut` (`internal/atls/bounds_test.go`, a timing test these rows do not use),
  and one failed without the failing test being kept. The tests these rows run passed in every run
  and in three repeated runs of the new ones.

The cucumber reports (`bundles/bdd/attested-channel-strict.json`, `bundles/bdd/attested-channel-cluster.json`)
and each row's `decision.txt` and `go test -json` log (`bundles/bdd/evidence/bdd-zt-0xx/`) are git-ignored.
