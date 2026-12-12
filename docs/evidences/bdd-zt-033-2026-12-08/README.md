# The ZT-33 row as executable BDD (2026-12-08)

**The row was put back to `pending` afterwards**, as ZT-31 was: the error message swapped with
the end's own response, read without it, or interleaved with it (N5) was found after the approval of 8 December 2026 and is to
be confirmed with the deviation text, and a row with a departure not yet confirmed stays `pending`. Its steps were
removed with it; the tests stay in `internal/atls`. This record is the strict run while the row was
implemented.

The Annex A row ZT-33, Error Message, runs as a Go scenario in the strict mode (steps in
`internal/bdd/attested_channel_error_rows_test.go`), like ZT-29, ZT-30 and ZT-32. The earlier form of commit `a053c0ee`, before the rebase (tree clean), run id `bdd-zt033-20261208T151245Z`, a Linux amd64 workstation, Go in Docker
(`golang:1.27.0`), CMC v0.9.15 through each zone's stand-in `cmcd` over gRPC, from
2026-12-08T15:12:45Z to 15:13:33Z. No cluster was created or touched. An earlier run on `13ed8350`, before the dialer's expectation in
`TestErrorMessageOwnAttesterDown` was widened for the one-sided mode, also passed.

**Rebase.** This run was made before the branch was rebased onto its final base, on the earlier forms of commits `a053c0ee` and `13ed8350` (same subjects and patches, then different hashes). The files the run depends on, `go.mod`, `go.sum`, `internal/bdd` and the packages its tests import (`internal/atls`, `internal/connectorgateway`, `internal/trainresolve`, `internal/jose`, `internal/policyhook`, `internal/trustlist`), `features` and `cmd/bddpack`, are identical in each commit's two forms: `git diff` of those paths between them prints nothing.

```bash
GODOG_CUCUMBER_OUT=bundles/bdd/attested-channel-zt33.json go test -count=1 ./internal/bdd -godog.tags='@ZT-33'
```

| Row | Steps run | Decided from | Result |
|---|---|---|---|
| ZT-33 Error Message | `TestErrorMessageFromListener`, `TestErrorMessageFromDialer`, `TestErrorMessageListenerSilentPeer`, `TestErrorMessageDialerSilentPeer`, `TestErrorMessageDialerClosesOnSilentPeer`, `TestDialerClosesAfterRefusal`, `TestErrorMessageReceived`, `TestErrorMessageOwnAttesterDown`, `TestErrorMessageRelaysPeerText`, `TestCMCFindingN6ErrorBeforeRequest`, `TestErrorMessageSilentCloses`, `TestDialerWireUnchanged` | at both ends, every error case of the exchange: a JSON handshake-complete message with `success` false and a human-readable error, received as an error and refused with a typed refusal; no channel and nothing back for application bytes after it; the message smaller than the report of its handshake or within 512 bytes; the connection closed by the end itself, at once on an error and at the handshake timeout (default 10 s) against a silent peer. The three declared departures are pinned by their tests | passed, 12 of 12 tests |

The decision the run wrote (`bundles/bdd/evidence/bdd-zt-033/local/<run>/decision.txt`, git-ignored; the log path is given relative to the repository, the run wrote it under its container's mount point):

```text
bdd-zt-033 passed
close: met at both ends by the tests (at once on an error; at the handshake timeout, default 10 s, against a silent peer)
declared deviation, approved by the project lead on 8 December 2026: an error before the request is not received as an error (N6); a handshake timeout and a listener's connection whose validity ends after success true close with no message; text relayed from the peer is repeated without a bound
test logs: bundles/bdd/evidence/bdd-zt-033/local/bdd-zt033-20261208T151245Z/internal_atls.jsonl
```

The departures and their reason are in [specification changes](../../specifications.md); the
cases, the bounds and the measured times in
[The error message on the wire](../../attested-channel.md#the-error-message-on-the-wire) and the
[record of the wire tests](../atls-error-message-close-2026-12-08/README.md).
