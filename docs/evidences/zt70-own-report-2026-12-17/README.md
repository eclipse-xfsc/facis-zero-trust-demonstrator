# No channel when this end's own attestation report cannot be produced

Run of 2026-12-17, 14:18 to 14:24 UTC. Go tests on one Linux amd64 machine, in a `golang:1.27.0`
container limited to 4 CPUs (load average 0.8 to 2.9), on loopback, with the tests' stand-in for
`cmcd`. No cluster and no zone took part.

## The requirement and the case

ZT-70, Refused Connection: "An error occurred during the handshake or verification of the
attestation report failed. It MUST be proven that no application layer communication can take place".

The case here is an error in the handshake at the end's own side: its attester answers, but cannot
produce the end's attestation report. CMC v0.9.15 then writes the error only into its response to
the peer (`attestedtls/attestation.go:159-162`) and still completes when the peer says success
(limitation N11 of the [attested channel](../../attested-channel.md#known-cmc-v0915-limitations)).
A peer that follows the protocol refuses. A peer that ignores the error and says `success: true`
got a channel, and application data passed through a gateway.

## What changed

The wrapper (`internal/atls`) gives CMC the serializer of the handshake messages. It now sees its
own response as CMC marshals it, and returns no channel unless that response carried a report:

- in the mutual mode, the only one a gateway uses, it refuses in CMC's result callback, before CMC
  sends its handshake-complete message, which then says `success: false`; no `PeerVerifier` is asked;
- in every mode it refuses again before a connection is returned, and closes the connection;
- the refusal is `ErrAttesterUnavailable` (`atls: local attester unavailable`), which a gateway
  records as the reason of its one `refused` decision.

CMC, its messages and the wrapper's frozen API are unchanged.

## Before and after

The same test files and the same command ran on two trees:

- **before**: the candidate `f2b2be42aeb17fc81c9254fd873ba632daa57062` with only the tests and the
  stand-in's switch added. `git diff` against the corrected commit names four files, all production
  code: `internal/atls/classify.go`, `config.go`, `conn.go`, `peer.go`;
- **after**: the corrected commit `83d4837a06ff1bd154f2329bf85614deb322a532`, clean tree.

A later commit moves one misplaced comment in `internal/atls/config.go`; no statement changes.

```
go test -count=1 -v -run 'TestOwnReportFailure|TestOneSidedModeLimitations/own_attester_down|TestErrorMessageOwnAttesterDown' ./internal/atls/
```

Outputs: [before](before.txt) (exit 1) and [after](after.txt) (exit 0), with the `=== RUN` lines
removed and every loopback address and port replaced by `ADDR`.

In each case below the end's stand-in attester fails only the report (it returns an error, or an
empty report: both gave the same result), in mutual mode, and the peer is hand-made: a valid zone
certificate, a valid report of its own bound to the session, `success: true` whatever it is told.

| End under test | Before | After |
|---|---|---|
| listener (`atls.Listen`) | **channel returned**; told the peer `success: true`; connection left open | no channel, `ErrAttesterUnavailable`; told the peer `success: false` with an error; 0 bytes after it; closed in 0.1 to 0.2 ms |
| dialer (`atls.Dial`) | **channel returned**; told the peer `success: true`; connection left open | no channel, `ErrAttesterUnavailable`; `success: false` with an error; 0 bytes after it; closed in 0.1 to 0.2 ms |
| gateway ingress (server of the channel); the peer sends a 55-byte request | decision `established`; **the upstream received the 55 bytes** and the peer read the 69-byte reply | one decision, `refused`, `atls: local attester unavailable`; no connection to the upstream, 0 bytes; the peer read 0 bytes; closed in 0.1 to 0.9 ms |
| gateway egress (client of the channel); the local caller sends a 55-byte request | decision `established`; **the peer, the destination, read the 55 bytes** and the caller read the 69-byte reply | one decision, `refused`, same reason; the destination read 0 bytes after the attestation messages; the caller read 0 bytes and was closed; closed in 0.1 ms |
| controls: the same code, working attester, all four ends | pass: channel; request and reply delivered, compared byte for byte | pass, the same |

Counts: before, 5 tests failed (16 subtests failed, the 4 controls passed); after, 5 tests and 20
subtests passed. The close is asserted within 3 s of the peer's last message; the times are
observations of one run. On the dialer and the egress garbage collection was off, so the close is
the end's own.

Not every failure before shows a channel, and these do not count as proof of the correction:

- the four cases against an honest real end (`.../honest_peer`) fail before only on the refusal's
  kind: neither end kept a channel before either, since the honest end refuses;
- `TestErrorMessageOwnAttesterDown` (3 subtests) and `TestOneSidedModeLimitations/own_attester_down`
  are one-sided modes and fail before on the refusal's kind, at a peer that refuses. The second
  stops there before, so its peer that claims success is exercised in the after run only.

`TestOwnReportFailureAsksNoVerifier` failed before (channel, and the verifier was asked) and passes.

## Other runs on the corrected commit

| Command | Result |
|---|---|
| the command above with `-race -count=20` instead of `-count=1 -v` | ok, 63.5 s |
| `go test -race -count=1 ./internal/atls/... ./internal/connectorgateway/... ./cmd/connector-gateway/...` | ok, 5 packages |
| `go test -count=1 ./internal/...` | ok, 34 packages, none failed |
| `gofmt -l .`, `go vet ./...`, `go run ./cmd/bddpack -check` | nothing listed, exit 0, exit 0 |
| golangci-lint v2.13.2 built with go1.27.0: `config verify`, `run ./...` | exit 0; 0 issues |

## Limits

- Go tests on loopback with the stand-in attester (sw driver, mock evidence): not a two-zone kind
  run and not a run on a zone. The project lead accepted local Go tests as the method for this case;
  that is an acceptance of the method, not an approval of N11 or of N5, and whether the requirement
  is met is the project lead's decision.
- The gateway's binary changes with this code, so its image digest changes; the kind and zone
  records made from earlier binaries do not cover the new one.
- N11 remains in CMC v0.9.15, mitigated in the wrapper. In the one-sided modes, which no gateway
  uses, the failing end still sends `success: true` and then closes; tested for the `ModeServer`
  listener only.
- A handshake that fails before the end's response is made keeps its earlier refusal: an attester
  that cannot be reached at all fails before the request in mutual mode (N6).
- The in-process attestation backend, which only tests can select, cannot be observed this way and
  is not covered.
