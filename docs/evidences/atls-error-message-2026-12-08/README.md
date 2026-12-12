# The attestation error message on the wire (2026-12-08)

What each end of the attested channel tells its peer when the attestation exchange fails (ZT-33), that
nothing passes after it, how long each end takes to close the connection, and the cases in which CMC
v0.9.15 sends no message, sends one the peer does not read as an error, or leaves the connection open.
**This record is the state at commit `74bee18d`, before the dialer's fix (`e43f29e2`).** Its dialer
columns, `TestErrorMessageDialerUnforcedClose` (removed with the fix) and the bounds below describe CMC's
own `Dial`, which the mutual mode no longer uses; the page
[The error message on the wire](../../attested-channel.md#the-error-message-on-the-wire) now describes
the fixed dialer, and the run after the fix is the
[later record](../atls-error-message-close-2026-12-08/README.md). The tests were then in
`internal/atls/error_message_test.go`.

The earlier form of commit `74bee18d`, before the rebase (tree clean), a Linux amd64 workstation, Go in Docker (`golang:1.27.0`,
`go1.27.0 linux/amd64`, image
`golang@sha256:4013ae0f9e7994f8535c58c811f8f863fbed38b72e0d51e6592156f758d66146`), limited to 2 CPUs,
CMC v0.9.15 through each zone's stand-in `cmcd` over gRPC, loopback addresses. The host was heavily
loaded by other work: load average 53.9 when the run started, 60.7 when it ended, on 6 CPUs. No cluster
was created or touched.

**Rebase.** This run was made before the branch was rebased onto its final base, on the earlier form of commit `74bee18d` (same subject and patch, then a different hash). The files the run depends on, `go.mod`, `go.sum` and `internal/atls` (its tests import no other package of the repository), are identical in the two forms: `git diff` of those paths between them prints nothing.

```bash
ATLS_OBSERVE_UNFORCED_CLOSE=1 go test -p 2 -count=1 -v -run 'TestErrorMessage|TestCMCFindingN6|TestCMCFindingN8' ./internal/atls
go test -p 2 -count=1 ./internal/atls/...
```

## Result

| Test | Shows | Result |
|---|---|---|
| `TestErrorMessageFromListener`, `TestErrorMessageFromDialer` | thirteen error cases at each end: a JSON handshake-complete message with `success` false and an error, a typed refusal, no channel; the peer's application bytes get nothing back; the listener closes the connection, the dialer's is closed by a garbage collection | passed |
| `TestErrorMessageListenerSilentPeer` | the same thirteen cases with a client that stays silent after the error message: the listener closes at its `HandshakeTimeout` and refuses `ErrHandshakeTimeout` | passed |
| `TestErrorMessageDialerSilentPeer` | the same thirteen cases with a server that stays silent after the error message: `Dial` refuses `ErrHandshakeTimeout`, and five forced collections do not close the connection | passed (pins a departure) |
| `TestErrorMessageReceived` | an end told `success: false` after an exchange it accepted refuses `ErrNotAttested`; the listener closes, the dialer's connection closes at a collection | passed |
| `TestErrorMessageOwnAttesterDown` | an end whose attester is down states it in its response (error, no report); a peer refusing on it leaves no channel at either end | passed |
| `TestErrorMessageRelaysPeerText` | an `error` in the peer's response, and the version string of its request, come back in full in the handshake-complete message, past the 512-byte bound | passed (pins a departure) |
| `TestCMCFindingN6ErrorBeforeRequest` | a dialer whose attester is unreachable sends its handshake-complete message first; a real listener reads it as a request of mutual mode, produces a report for it and closes at its `HandshakeTimeout` | passed (pins N6) |
| `TestCMCFindingN8DialerKeepsConnection` | with garbage collection off, the server sees no close after `Dial` refused; a forced collection closes the connection | passed (pins N8) |
| `TestErrorMessageSilentCloses` | a handshake timeout, and a lifetime that ends before `Accept` after `success: true`: the connection closes with no message | passed (pins a departure) |
| `TestErrorMessageDialerUnforcedClose` | the dialer's close without a forced collection | passed, closed after 2 min 2.6 s |

## Time to close

Observations on this loaded host, from the peer's last message (for a silent peer, from the end's error
message) to the end of the stream at the peer; not guarantees. What bounded each column at `74bee18d`:
the close in the listener's error path (listener, peer answers); `HandshakeTimeout`, with CMC's 10 s
deadline as the outer bound (listener, peer silent); nothing fixed, a garbage collection, which the
runtime starts after two minutes without one (dialer, CMC's `Dial`); nothing at the dialer, only the
peer (dialer, peer silent). The two dialer columns no longer hold for the mutual mode since `e43f29e2`:
the dialer closes at once on an error and at `HandshakeTimeout` against a silent peer.

**Not the current dialer.** The two dialer columns below are CMC's own `Dial` before the dialer's fix
(`e43f29e2`). The current dialer closes at once on an error and at `HandshakeTimeout` against a silent
peer: see the [later record](../atls-error-message-close-2026-12-08/README.md).

| Case | Listener, peer answers | Listener, peer silent (`HandshakeTimeout` 1 s) | Dialer before the fix (CMC's `Dial`, not current), after a forced collection | Dialer before the fix (CMC's `Dial`, not current), peer silent |
|---|---|---|---|---|
| request not JSON | 100µs | 993.3ms | 6.2ms | not closed after 5 forced collections |
| request of another version | 0s | 988.2ms | 4.7ms | not closed after 5 forced collections |
| request of an unknown mode | 200µs | 978.2ms | 2.9ms | not closed after 5 forced collections |
| request of another mode | 300µs | 992.4ms | 11.8ms | not closed after 5 forced collections |
| response not JSON | 200µs | 991.9ms | 5.3ms | not closed after 5 forced collections |
| response of another version | 100µs | 988.3ms | 9.8ms | not closed after 5 forced collections |
| response without the report | 100µs | 972.4ms | 5.8ms | not closed after 5 forced collections |
| report that is not a report | 100µs | 984.9ms | 18.4ms | not closed after 5 forced collections |
| report relayed from another session | 100µs | 976.5ms | 11ms | not closed after 5 forced collections |
| report with a broken signature | 200µs | 983.4ms | 7.8ms | not closed after 5 forced collections |
| warn verdict | 200µs | 978.9ms | 8.1ms | not closed after 5 forced collections |
| expired evidence | 100µs | 986.5ms | 7.8ms | not closed after 5 forced collections |
| TRAIN measurement mismatch | 100µs | 987.5ms | 6.2ms | not closed after 5 forced collections |
| TestErrorMessageReceived: listener | 100µs | n/a | n/a | n/a |
| TestErrorMessageReceived: dialer | n/a | n/a | 8.3ms | n/a |
| TestErrorMessageOwnAttesterDown: listener, hand-made client | 200µs | n/a | n/a | n/a |
| TestErrorMessageOwnAttesterDown: dialer, hand-made server | n/a | n/a | 11.2ms | n/a |
| TestErrorMessageRelaysPeerText: error in the response, listener | 200µs | n/a | n/a | n/a |
| TestErrorMessageRelaysPeerText: error in the response, dialer | n/a | n/a | 4.7ms | n/a |
| TestErrorMessageRelaysPeerText: version of the request, listener | 100µs | n/a | n/a | n/a |
| TestErrorMessageRelaysPeerText: version of the request, dialer | n/a | n/a | 15.6ms | n/a |
| TestCMCFindingN6ErrorBeforeRequest: hand-made server | n/a | n/a | 29.8ms | n/a |
| TestCMCFindingN6ErrorBeforeRequest: hand-made client in the failed dialer's place | n/a | 972.1ms | n/a | n/a |

Other cases:

| Case | End, variant | Time to close |
|---|---|---|
| TestErrorMessageSilentCloses: handshake timeout | listener, peer silent, from TLS | 1.0001s |
| TestErrorMessageSilentCloses: validity ended before Accept | listener, lifetime 1s, not accepted | 1.0002s |
| TestErrorMessageDialerUnforcedClose (removed with the fix) | dialer before the fix, no forced collection | 2m2.6203s |

n/a: the variant does not apply to that test. The dialer's close without a forced collection was also
observed in an earlier run of the same test the same day, at 11.0 s: a collection the test process's
own allocations started before the two-minute one.

## Size

Every error message measured was shorter than the report of its handshake, or within 512 bytes where
the handshake had none: 166 to 207 bytes for the refusal of a request, 144 to 197 bytes after the
responses against reports of 4,705 to 8,245 bytes, 267 bytes for the response of an end whose attester
is down.

## Checks of the tests

Run once and not kept: a hand-made peer that writes a second frame after its error message fails the
nothing-follows check ("61 bytes followed the error message"), and `TestErrorMessageRelaysPeerText` with
its expectation inverted fails at all four subtests.

## Output

```text
go version go1.27.0 linux/amd64
    error_message_test.go:408: error message 207 bytes, no report 0 bytes
    error_message_test.go:409: CLOSE listener | peer answers | TestErrorMessageFromListener/request_not_JSON | 100µs
    error_message_test.go:408: error message 206 bytes, no report 0 bytes
    error_message_test.go:409: CLOSE listener | peer answers | TestErrorMessageFromListener/request_of_another_version | 0s
    error_message_test.go:408: error message 167 bytes, no report 0 bytes
    error_message_test.go:409: CLOSE listener | peer answers | TestErrorMessageFromListener/request_of_an_unknown_mode | 200µs
    error_message_test.go:408: error message 166 bytes, no report 0 bytes
    error_message_test.go:409: CLOSE listener | peer answers | TestErrorMessageFromListener/request_of_another_mode | 300µs
    error_message_test.go:408: error message 197 bytes, the end's own report 4705 bytes
    error_message_test.go:409: CLOSE listener | peer answers | TestErrorMessageFromListener/response_not_JSON | 200µs
    error_message_test.go:408: error message 197 bytes, the end's own report 4715 bytes
    error_message_test.go:409: CLOSE listener | peer answers | TestErrorMessageFromListener/response_of_another_version | 100µs
    error_message_test.go:408: error message 144 bytes, the end's own report 4705 bytes
    error_message_test.go:409: CLOSE listener | peer answers | TestErrorMessageFromListener/response_without_the_report | 100µs
    error_message_test.go:408: error message 144 bytes, the end's own report 4705 bytes
    error_message_test.go:409: CLOSE listener | peer answers | TestErrorMessageFromListener/report_that_is_not_a_report | 100µs
    error_message_test.go:408: error message 144 bytes, the peer's report 8229 bytes
    error_message_test.go:409: CLOSE listener | peer answers | TestErrorMessageFromListener/report_relayed_from_another_session | 100µs
    error_message_test.go:408: error message 144 bytes, the peer's report 8229 bytes
    error_message_test.go:409: CLOSE listener | peer answers | TestErrorMessageFromListener/report_with_a_broken_signature | 200µs
    error_message_test.go:408: error message 144 bytes, the peer's report 8229 bytes
    error_message_test.go:409: CLOSE listener | peer answers | TestErrorMessageFromListener/warn_verdict | 200µs
    error_message_test.go:408: error message 144 bytes, the peer's report 8229 bytes
    error_message_test.go:409: CLOSE listener | peer answers | TestErrorMessageFromListener/expired_evidence | 100µs
    error_message_test.go:408: error message 144 bytes, the peer's report 8229 bytes
    error_message_test.go:409: CLOSE listener | peer answers | TestErrorMessageFromListener/TRAIN_measurement_mismatch | 100µs
--- PASS: TestErrorMessageFromListener (1.62s)
    --- PASS: TestErrorMessageFromListener/request_not_JSON (1.32s)
    --- PASS: TestErrorMessageFromListener/request_of_another_version (0.01s)
    --- PASS: TestErrorMessageFromListener/request_of_an_unknown_mode (0.02s)
    --- PASS: TestErrorMessageFromListener/request_of_another_mode (0.02s)
    --- PASS: TestErrorMessageFromListener/response_not_JSON (0.04s)
    --- PASS: TestErrorMessageFromListener/response_of_another_version (0.01s)
    --- PASS: TestErrorMessageFromListener/response_without_the_report (0.02s)
    --- PASS: TestErrorMessageFromListener/report_that_is_not_a_report (0.02s)
    --- PASS: TestErrorMessageFromListener/report_relayed_from_another_session (0.03s)
    --- PASS: TestErrorMessageFromListener/report_with_a_broken_signature (0.03s)
    --- PASS: TestErrorMessageFromListener/warn_verdict (0.02s)
    --- PASS: TestErrorMessageFromListener/expired_evidence (0.05s)
    --- PASS: TestErrorMessageFromListener/TRAIN_measurement_mismatch (0.03s)
    error_message_test.go:433: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/request_not_JSON | 993.3ms
    error_message_test.go:433: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/request_of_another_version | 988.2ms
    error_message_test.go:433: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/request_of_an_unknown_mode | 978.2ms
    error_message_test.go:433: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/request_of_another_mode | 992.4ms
    error_message_test.go:433: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/response_not_JSON | 991.9ms
    error_message_test.go:433: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/response_of_another_version | 988.3ms
    error_message_test.go:433: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/response_without_the_report | 972.4ms
    error_message_test.go:433: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/report_that_is_not_a_report | 984.9ms
    error_message_test.go:433: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/report_relayed_from_another_session | 976.5ms
    error_message_test.go:433: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/report_with_a_broken_signature | 983.4ms
    error_message_test.go:433: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/warn_verdict | 978.9ms
    error_message_test.go:433: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/expired_evidence | 986.5ms
    error_message_test.go:433: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/TRAIN_measurement_mismatch | 987.5ms
--- PASS: TestErrorMessageListenerSilentPeer (13.33s)
    --- PASS: TestErrorMessageListenerSilentPeer/request_not_JSON (1.02s)
    --- PASS: TestErrorMessageListenerSilentPeer/request_of_another_version (1.03s)
    --- PASS: TestErrorMessageListenerSilentPeer/request_of_an_unknown_mode (1.03s)
    --- PASS: TestErrorMessageListenerSilentPeer/request_of_another_mode (1.02s)
    --- PASS: TestErrorMessageListenerSilentPeer/response_not_JSON (1.02s)
    --- PASS: TestErrorMessageListenerSilentPeer/response_of_another_version (1.02s)
    --- PASS: TestErrorMessageListenerSilentPeer/response_without_the_report (1.03s)
    --- PASS: TestErrorMessageListenerSilentPeer/report_that_is_not_a_report (1.03s)
    --- PASS: TestErrorMessageListenerSilentPeer/report_relayed_from_another_session (1.02s)
    --- PASS: TestErrorMessageListenerSilentPeer/report_with_a_broken_signature (1.03s)
    --- PASS: TestErrorMessageListenerSilentPeer/warn_verdict (1.03s)
    --- PASS: TestErrorMessageListenerSilentPeer/expired_evidence (1.01s)
    --- PASS: TestErrorMessageListenerSilentPeer/TRAIN_measurement_mismatch (1.02s)
    error_message_test.go:454: error message 207 bytes, no report 0 bytes
    error_message_test.go:455: CLOSE dialer | after a forced collection | TestErrorMessageFromDialer/request_not_JSON | 6.2ms
    error_message_test.go:454: error message 206 bytes, no report 0 bytes
    error_message_test.go:455: CLOSE dialer | after a forced collection | TestErrorMessageFromDialer/request_of_another_version | 4.7ms
    error_message_test.go:454: error message 167 bytes, no report 0 bytes
    error_message_test.go:455: CLOSE dialer | after a forced collection | TestErrorMessageFromDialer/request_of_an_unknown_mode | 2.9ms
    error_message_test.go:454: error message 166 bytes, no report 0 bytes
    error_message_test.go:455: CLOSE dialer | after a forced collection | TestErrorMessageFromDialer/request_of_another_mode | 11.8ms
    error_message_test.go:454: error message 197 bytes, the end's own report 4705 bytes
    error_message_test.go:455: CLOSE dialer | after a forced collection | TestErrorMessageFromDialer/response_not_JSON | 5.3ms
    error_message_test.go:454: error message 197 bytes, the end's own report 4705 bytes
    error_message_test.go:455: CLOSE dialer | after a forced collection | TestErrorMessageFromDialer/response_of_another_version | 9.8ms
    error_message_test.go:454: error message 144 bytes, the end's own report 4705 bytes
    error_message_test.go:455: CLOSE dialer | after a forced collection | TestErrorMessageFromDialer/response_without_the_report | 5.8ms
    error_message_test.go:454: error message 144 bytes, the end's own report 4705 bytes
    error_message_test.go:455: CLOSE dialer | after a forced collection | TestErrorMessageFromDialer/report_that_is_not_a_report | 18.4ms
    error_message_test.go:454: error message 144 bytes, the peer's report 8229 bytes
    error_message_test.go:455: CLOSE dialer | after a forced collection | TestErrorMessageFromDialer/report_relayed_from_another_session | 11ms
    error_message_test.go:454: error message 144 bytes, the peer's report 8229 bytes
    error_message_test.go:455: CLOSE dialer | after a forced collection | TestErrorMessageFromDialer/report_with_a_broken_signature | 7.8ms
    error_message_test.go:454: error message 144 bytes, the peer's report 8245 bytes
    error_message_test.go:455: CLOSE dialer | after a forced collection | TestErrorMessageFromDialer/warn_verdict | 8.1ms
    error_message_test.go:454: error message 144 bytes, the peer's report 8229 bytes
    error_message_test.go:455: CLOSE dialer | after a forced collection | TestErrorMessageFromDialer/expired_evidence | 7.8ms
    error_message_test.go:454: error message 144 bytes, the peer's report 8229 bytes
    error_message_test.go:455: CLOSE dialer | after a forced collection | TestErrorMessageFromDialer/TRAIN_measurement_mismatch | 6.2ms
--- PASS: TestErrorMessageFromDialer (4.55s)
    --- PASS: TestErrorMessageFromDialer/request_not_JSON (0.33s)
    --- PASS: TestErrorMessageFromDialer/request_of_another_version (0.34s)
    --- PASS: TestErrorMessageFromDialer/request_of_an_unknown_mode (0.33s)
    --- PASS: TestErrorMessageFromDialer/request_of_another_mode (0.34s)
    --- PASS: TestErrorMessageFromDialer/response_not_JSON (0.37s)
    --- PASS: TestErrorMessageFromDialer/response_of_another_version (0.34s)
    --- PASS: TestErrorMessageFromDialer/response_without_the_report (0.38s)
    --- PASS: TestErrorMessageFromDialer/report_that_is_not_a_report (0.37s)
    --- PASS: TestErrorMessageFromDialer/report_relayed_from_another_session (0.34s)
    --- PASS: TestErrorMessageFromDialer/report_with_a_broken_signature (0.36s)
    --- PASS: TestErrorMessageFromDialer/warn_verdict (0.35s)
    --- PASS: TestErrorMessageFromDialer/expired_evidence (0.35s)
    --- PASS: TestErrorMessageFromDialer/TRAIN_measurement_mismatch (0.34s)
    error_message_test.go:482: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/request_not_JSON | not closed after 5 forced collections
    error_message_test.go:482: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/request_of_another_version | not closed after 5 forced collections
    error_message_test.go:482: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/request_of_an_unknown_mode | not closed after 5 forced collections
    error_message_test.go:482: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/request_of_another_mode | not closed after 5 forced collections
    error_message_test.go:482: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/response_not_JSON | not closed after 5 forced collections
    error_message_test.go:482: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/response_of_another_version | not closed after 5 forced collections
    error_message_test.go:482: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/response_without_the_report | not closed after 5 forced collections
    error_message_test.go:482: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/report_that_is_not_a_report | not closed after 5 forced collections
    error_message_test.go:482: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/report_relayed_from_another_session | not closed after 5 forced collections
    error_message_test.go:482: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/report_with_a_broken_signature | not closed after 5 forced collections
    error_message_test.go:482: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/warn_verdict | not closed after 5 forced collections
    error_message_test.go:482: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/expired_evidence | not closed after 5 forced collections
    error_message_test.go:482: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/TRAIN_measurement_mismatch | not closed after 5 forced collections
--- PASS: TestErrorMessageDialerSilentPeer (21.39s)
    --- PASS: TestErrorMessageDialerSilentPeer/request_not_JSON (1.58s)
    --- PASS: TestErrorMessageDialerSilentPeer/request_of_another_version (1.96s)
    --- PASS: TestErrorMessageDialerSilentPeer/request_of_an_unknown_mode (1.61s)
    --- PASS: TestErrorMessageDialerSilentPeer/request_of_another_mode (1.56s)
    --- PASS: TestErrorMessageDialerSilentPeer/response_not_JSON (2.04s)
    --- PASS: TestErrorMessageDialerSilentPeer/response_of_another_version (1.55s)
    --- PASS: TestErrorMessageDialerSilentPeer/response_without_the_report (1.58s)
    --- PASS: TestErrorMessageDialerSilentPeer/report_that_is_not_a_report (1.57s)
    --- PASS: TestErrorMessageDialerSilentPeer/report_relayed_from_another_session (1.62s)
    --- PASS: TestErrorMessageDialerSilentPeer/report_with_a_broken_signature (1.58s)
    --- PASS: TestErrorMessageDialerSilentPeer/warn_verdict (1.56s)
    --- PASS: TestErrorMessageDialerSilentPeer/expired_evidence (1.58s)
    --- PASS: TestErrorMessageDialerSilentPeer/TRAIN_measurement_mismatch (1.57s)
    error_message_test.go:514: CLOSE listener | peer answers | TestErrorMessageReceived/listener | 100µs
    error_message_test.go:527: CLOSE dialer | after a forced collection | TestErrorMessageReceived/dialer | 8.3ms
--- PASS: TestErrorMessageReceived (0.46s)
    --- PASS: TestErrorMessageReceived/listener (0.08s)
    --- PASS: TestErrorMessageReceived/dialer (0.38s)
    error_message_test.go:560: response 267 bytes
    error_message_test.go:573: CLOSE listener | peer answers | TestErrorMessageOwnAttesterDown/listener,_hand-made_client | 200µs
    error_message_test.go:618: response 267 bytes
    error_message_test.go:625: CLOSE dialer | after a forced collection | TestErrorMessageOwnAttesterDown/dialer,_hand-made_server | 11.2ms
--- PASS: TestErrorMessageOwnAttesterDown (0.39s)
    --- PASS: TestErrorMessageOwnAttesterDown/listener,_hand-made_client (0.02s)
    --- PASS: TestErrorMessageOwnAttesterDown/dialer,_hand-made_server (0.33s)
    --- PASS: TestErrorMessageOwnAttesterDown/dialer,_real_listener (0.03s)
    error_message_test.go:674: CLOSE listener | peer answers | TestErrorMessageRelaysPeerText/error_in_the_response,_listener | 200µs
    error_message_test.go:681: CLOSE dialer | after a forced collection | TestErrorMessageRelaysPeerText/error_in_the_response,_dialer | 4.7ms
    error_message_test.go:674: CLOSE listener | peer answers | TestErrorMessageRelaysPeerText/version_of_the_request,_listener | 100µs
    error_message_test.go:681: CLOSE dialer | after a forced collection | TestErrorMessageRelaysPeerText/version_of_the_request,_dialer | 15.6ms
--- PASS: TestErrorMessageRelaysPeerText (1.20s)
    --- PASS: TestErrorMessageRelaysPeerText/error_in_the_response,_listener (0.03s)
    --- PASS: TestErrorMessageRelaysPeerText/error_in_the_response,_dialer (0.33s)
    --- PASS: TestErrorMessageRelaysPeerText/version_of_the_request,_listener (0.03s)
    --- PASS: TestErrorMessageRelaysPeerText/version_of_the_request,_dialer (0.81s)
    error_message_test.go:718: CLOSE dialer | after a forced collection | TestCMCFindingN6ErrorBeforeRequest/hand-made_server | 29.8ms
    error_message_test.go:757: CLOSE listener | peer silent | TestCMCFindingN6ErrorBeforeRequest/hand-made_client_in_the_failed_dialer's_place | 972.1ms
--- PASS: TestCMCFindingN6ErrorBeforeRequest (3.20s)
    --- PASS: TestCMCFindingN6ErrorBeforeRequest/hand-made_server (0.09s)
    --- PASS: TestCMCFindingN6ErrorBeforeRequest/hand-made_client_in_the_failed_dialer's_place (1.09s)
    --- PASS: TestCMCFindingN6ErrorBeforeRequest/real_listener (2.02s)
--- PASS: TestCMCFindingN8DialerKeepsConnection (1.05s)
    error_message_test.go:883: CLOSE listener | peer silent, from TLS | TestErrorMessageSilentCloses/handshake_timeout | 1.0001s
    error_message_test.go:907: CLOSE listener | lifetime 1s, not accepted | TestErrorMessageSilentCloses/validity_ended_before_Accept | 1.0002s
--- PASS: TestErrorMessageSilentCloses (2.14s)
    --- PASS: TestErrorMessageSilentCloses/handshake_timeout (1.02s)
    --- PASS: TestErrorMessageSilentCloses/validity_ended_before_Accept (1.12s)
    error_message_test.go:931: CLOSE dialer | no forced collection | TestErrorMessageDialerUnforcedClose | 2m2.6203s
--- PASS: TestErrorMessageDialerUnforcedClose (123.52s)
PASS
ok  	github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls	173.034s
```

The whole package, run after it:

```text
ok  	github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls	148.223s
ok  	github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/atlstest	1.628s
?   	github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/internal/testhook	[no test files]
ok  	github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/provision	0.137s
```

## Limits

- One workstation, loopback addresses, mock evidence (CMC's software driver), each zone's stand-in
  `cmcd` in the test process. The messages are CMC's own and do not depend on the network; their sizes
  grow with longer (IPv6) addresses, which the 512-byte bound allows for. The times depend on the host
  and its load; only the bounds named above hold elsewhere.
- Two cases of the list under "The verification result on the wire" (the binding export and the
  deadline reset failing after `success: true`) cannot be provoked without a seam and are not tested.
- The departures these tests pin are declared in [specification changes](../../specifications.md),
  pending confirmation. The Annex A row "Error Message" stays pending until then.
