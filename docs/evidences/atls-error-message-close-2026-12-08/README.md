# The dialer's close after an attestation error (2026-12-08)

The dialer of the attested channel, in the mutual mode, now opens its TCP connection itself and runs
the attestation component's exported listener-side exchange on it, so it closes the connection on
every error and at the handshake deadline (ZT-33, "either peer MUST close the TLS connection"). This
record shows that the messages on the wire did not change, that both ends close within their
bounds, and what stays as declared. The bounds and the mechanism are described in
[The error message on the wire](../../attested-channel.md#the-error-message-on-the-wire); the run
before the change is the [earlier record](../atls-error-message-2026-12-08/README.md).

The earlier form of commit `41c30ada`, before the rebase (tree clean), a Linux amd64 workstation, Go in Docker (`golang:1.27.0`,
`go1.27.0 linux/amd64`, image
`golang@sha256:4013ae0f9e7994f8535c58c811f8f863fbed38b72e0d51e6592156f758d66146`), limited to 2 CPUs,
CMC v0.9.15 through each zone's stand-in `cmcd` over gRPC, loopback addresses, from
2026-12-08T14:16:57Z to 14:17:52Z. Load average 11.7 when the run started, 11.1 when it ended, on 6
CPUs. No cluster was created or touched.

**Rebase.** This run was made before the branch was rebased onto its final base, on the earlier forms of commits `41c30ada` and `2e53404d` (same subjects and patches, then different hashes). The files the run depends on, `go.mod`, `go.sum` and `internal/atls` (its tests import no other package of the repository), are identical in each commit's two forms: `git diff` of those paths between them prints nothing.

```bash
go test -p 2 -count=1 -v -run 'TestErrorMessage|TestCMCFinding(N6|N8)|TestDialer|TestOneSided|TestMutualBoth' ./internal/atls
```

## The wire is unchanged

Before any test was edited, the whole package `./internal/atls/...` was run on the changed dialer.
Every test passed except the three that pinned the open close, each because the connection was now
closed or the slot free: `TestErrorMessageDialerSilentPeer` (13 cases, "the dialer's connection
changed after a collection: read \"\", closed true"), `TestCMCFindingN8DialerKeepsConnection`
("finding N8 no longer holds: after Dial returned, the server read \"\", closed true", then on the
wrapper's `Dial`) and `TestErrorMessageDialerSilentPeerHoldsSlot` ("got <nil>, want atls: handshake
timed out"). They were then turned into the tests below.

`TestDialerWireUnchanged` reads the dialer's messages in order with a hand-made server and logs their
shape: the JSON keys and values, the report reduced to its presence, addresses replaced. Run on the
commit before the change (`2e53404d`, CMC's own `Dial`) and on this one, the lines are identical:

```text
WIRE honest peer | 1 request | {"attest":0,"version":"1.2.0"}
WIRE honest peer | 2 response | {"report":"\u003cpresent\u003e","version":"1.2.0"}
WIRE honest peer | 3 complete | {"success":true,"version":"1.2.0"}
WIRE peer refuses | 1 request | {"attest":0,"version":"1.2.0"}
WIRE peer refuses | 2 response | {"report":"\u003cpresent\u003e","version":"1.2.0"}
WIRE peer refuses | 3 complete | {"success":true,"version":"1.2.0"}
WIRE request of another mode | 1 request | {"attest":0,"version":"1.2.0"}
WIRE request of another mode | 3 complete | {"error":"failed to check attestation mode: mismatching attestation mode, local set to: [mutual], while remote is set to: [server]","success":false,"version":"1.2.0"}
WIRE response not JSON | 1 request | {"attest":0,"version":"1.2.0"}
WIRE response not JSON | 2 response | {"report":"\u003cpresent\u003e","version":"1.2.0"}
WIRE response not JSON | 3 complete | {"error":"verifier: failed to receive atls handshake response from ADDR: failed to detect atls response serializationt: failed to detect serialization","success":false,"version":"1.2.0"}
WIRE report with a broken signature | 1 request | {"attest":0,"version":"1.2.0"}
WIRE report with a broken signature | 2 response | {"report":"\u003cpresent\u003e","version":"1.2.0"}
WIRE report with a broken signature | 3 complete | {"error":"verifier ADDR: failed to attest ADDR: attestation report verification failed","success":false,"version":"1.2.0"}
WIRE warn verdict | 1 request | {"attest":0,"version":"1.2.0"}
WIRE warn verdict | 2 response | {"report":"\u003cpresent\u003e","version":"1.2.0"}
WIRE warn verdict | 3 complete | {"error":"verifier ADDR: failed to attest ADDR: attestation report verification failed","success":false,"version":"1.2.0"}
```

`TestMutualBothRunListenerSide` completes the exchange between a real dialer and a real listener,
both running the listener-side code, with the same channel binding at both ends and data both ways.

## Result

| Test | Shows | Result |
|---|---|---|
| `TestErrorMessageFromListener`, `TestErrorMessageFromDialer` | thirteen error cases at each end: the error message, a typed refusal, no channel, nothing back for the peer's application bytes, and the close; the dialer's with garbage collection off | passed |
| `TestErrorMessageListenerSilentPeer`, `TestErrorMessageDialerSilentPeer` | the same cases with a peer silent after the error message: closed at `HandshakeTimeout` (1 s set) | passed |
| `TestErrorMessageDialerClosesOnSilentPeer` | the other zone's gateway reads the error message, sends application bytes and stays silent; the default `HandshakeTimeout` of 10 s; nothing comes back and the dialer closes at the deadline | passed, closed 10.0099 s after `Dial` started |
| `TestDialerClosesAfterRefusal` | the wrapper's `Dial` closes the connection of a failed attestation itself, garbage collection off | passed |
| `TestErrorMessageDialerSilentPeerFreesSlot` | with one handshake slot, a new `Dial` succeeds right after a refusal by a silent peer that keeps its end open | passed |
| `TestErrorMessageReceived`, `TestErrorMessageOwnAttesterDown`, `TestErrorMessageRelaysPeerText` | the received error, the own attester down, the relayed text, at both ends | passed |
| `TestCMCFindingN6ErrorBeforeRequest` | N6 is still there: the dialer whose attester is down sends its handshake-complete message where its request belongs; the dialer now closes the connection | passed (pins a departure) |
| `TestErrorMessageSilentCloses` | the handshake timeout closes with no message, at the listener and at the dialer; a listener's connection whose validity ends before `Accept` closes with no message after `success: true` | passed (pins a departure) |
| `TestCMCFindingN8DialerKeepsConnection` | N8 in the component: CMC's own `Dial` leaves the connection open until a collection | passed (pins the component) |
| `TestOneSidedDialerKeepsConnection` | the one-sided modes keep CMC's `Dial`: in `ModeClient` the connection stays open until a forced collection | passed (pins a limitation of those modes) |

The heavy runs on the same commit are in the change's task list: `-count=20` on the two N8 tests and
`-race -count=3` on the package.

## Time to close

Observations on this host, not guarantees; the bounds are on the channel page.

| End | The peer | Measured |
|---|---|---|
| listener | sends its handshake-complete message | 0.1 to 0.9 ms |
| dialer | sends its handshake-complete message | 0 to 0.6 ms |
| listener | silent after the error message, `HandshakeTimeout` 1 s | 0.98 to 1.02 s |
| dialer | silent after the error message, `HandshakeTimeout` 1 s | 0.99 to 1.00 s |
| dialer | silent after the error message, default `HandshakeTimeout` 10 s, from the start of `Dial` | 10.0099 s |
| listener, dialer | silent after TLS, `HandshakeTimeout` 1 s, no message | 0.9997 s; 1.0005 s from the start of `Dial` |
| listener | handshaken, not accepted before `ValidUntil` (1 s), no message after `success: true` | 0.9998 s |
| dialer in `ModeClient` | sends its handshake-complete message; the close waits for a forced collection | 6.8 ms after it |

## Limits

- Loopback on one host; the two-zone kind proof with the fixed gateway is a separate record.
- The bound on the dialer's slot when the attestation component is in a call to the local `cmcd` at
  the deadline (10 s more) follows from the component's code and is not provoked by a test.
- With the default timeout the wrapper's deadline and the component's own 10 s deadline end within a
  millisecond of each other; whichever wakes the dialer first decides whether the refusal names the
  timeout or the dialer's verdict on the peer. The close is at the deadline either way.

## Output

```text
dialer_wire_test.go:155: WIRE honest peer | 1 request | {"attest":0,"version":"1.2.0"}
dialer_wire_test.go:161: WIRE honest peer | 2 response | {"report":"\u003cpresent\u003e","version":"1.2.0"}
dialer_wire_test.go:170: WIRE honest peer | 3 complete | {"success":true,"version":"1.2.0"}
dialer_wire_test.go:155: WIRE peer refuses | 1 request | {"attest":0,"version":"1.2.0"}
dialer_wire_test.go:161: WIRE peer refuses | 2 response | {"report":"\u003cpresent\u003e","version":"1.2.0"}
dialer_wire_test.go:170: WIRE peer refuses | 3 complete | {"success":true,"version":"1.2.0"}
dialer_wire_test.go:155: WIRE request of another mode | 1 request | {"attest":0,"version":"1.2.0"}
dialer_wire_test.go:170: WIRE request of another mode | 3 complete | {"error":"failed to check attestation mode: mismatching attestation mode, local set to: [mutual], while remote is set to: [server]","success":false,"version":"1.2.0"}
dialer_wire_test.go:155: WIRE response not JSON | 1 request | {"attest":0,"version":"1.2.0"}
dialer_wire_test.go:161: WIRE response not JSON | 2 response | {"report":"\u003cpresent\u003e","version":"1.2.0"}
dialer_wire_test.go:170: WIRE response not JSON | 3 complete | {"error":"verifier: failed to receive atls handshake response from ADDR: failed to detect atls response serializationt: failed to detect serialization","success":false,"version":"1.2.0"}
dialer_wire_test.go:155: WIRE report with a broken signature | 1 request | {"attest":0,"version":"1.2.0"}
dialer_wire_test.go:161: WIRE report with a broken signature | 2 response | {"report":"\u003cpresent\u003e","version":"1.2.0"}
dialer_wire_test.go:170: WIRE report with a broken signature | 3 complete | {"error":"verifier ADDR: failed to attest ADDR: attestation report verification failed","success":false,"version":"1.2.0"}
dialer_wire_test.go:155: WIRE warn verdict | 1 request | {"attest":0,"version":"1.2.0"}
dialer_wire_test.go:161: WIRE warn verdict | 2 response | {"report":"\u003cpresent\u003e","version":"1.2.0"}
dialer_wire_test.go:170: WIRE warn verdict | 3 complete | {"error":"verifier ADDR: failed to attest ADDR: attestation report verification failed","success":false,"version":"1.2.0"}
--- PASS: TestDialerWireUnchanged (1.02s)
--- PASS: TestMutualBothRunListenerSide (0.06s)
error_message_test.go:432: CLOSE listener | peer answers | TestErrorMessageFromListener/request_not_JSON | 700µs
error_message_test.go:432: CLOSE listener | peer answers | TestErrorMessageFromListener/request_of_another_version | 200µs
error_message_test.go:432: CLOSE listener | peer answers | TestErrorMessageFromListener/request_of_an_unknown_mode | 200µs
error_message_test.go:432: CLOSE listener | peer answers | TestErrorMessageFromListener/request_of_another_mode | 100µs
error_message_test.go:432: CLOSE listener | peer answers | TestErrorMessageFromListener/response_not_JSON | 100µs
error_message_test.go:432: CLOSE listener | peer answers | TestErrorMessageFromListener/response_of_another_version | 200µs
error_message_test.go:432: CLOSE listener | peer answers | TestErrorMessageFromListener/response_without_the_report | 800µs
error_message_test.go:432: CLOSE listener | peer answers | TestErrorMessageFromListener/report_that_is_not_a_report | 100µs
error_message_test.go:432: CLOSE listener | peer answers | TestErrorMessageFromListener/report_relayed_from_another_session | 100µs
error_message_test.go:432: CLOSE listener | peer answers | TestErrorMessageFromListener/report_with_a_broken_signature | 200µs
error_message_test.go:432: CLOSE listener | peer answers | TestErrorMessageFromListener/warn_verdict | 300µs
error_message_test.go:432: CLOSE listener | peer answers | TestErrorMessageFromListener/expired_evidence | 500µs
error_message_test.go:432: CLOSE listener | peer answers | TestErrorMessageFromListener/TRAIN_measurement_mismatch | 900µs
--- PASS: TestErrorMessageFromListener (0.44s)
error_message_test.go:456: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/request_not_JSON | 1.0013s
error_message_test.go:456: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/request_of_another_version | 999.7ms
error_message_test.go:456: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/request_of_an_unknown_mode | 1.0178s
error_message_test.go:456: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/request_of_another_mode | 992.8ms
error_message_test.go:456: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/response_not_JSON | 982.2ms
error_message_test.go:456: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/response_of_another_version | 984.6ms
error_message_test.go:456: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/response_without_the_report | 993.9ms
error_message_test.go:456: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/report_that_is_not_a_report | 993.6ms
error_message_test.go:456: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/report_relayed_from_another_session | 990.8ms
error_message_test.go:456: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/report_with_a_broken_signature | 992ms
error_message_test.go:456: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/warn_verdict | 988.2ms
error_message_test.go:456: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/expired_evidence | 1.0013s
error_message_test.go:456: CLOSE listener | peer silent | TestErrorMessageListenerSilentPeer/TRAIN_measurement_mismatch | 984.2ms
--- PASS: TestErrorMessageListenerSilentPeer (13.39s)
error_message_test.go:479: CLOSE dialer | peer answers | TestErrorMessageFromDialer/request_not_JSON | 100µs
error_message_test.go:479: CLOSE dialer | peer answers | TestErrorMessageFromDialer/request_of_another_version | 100µs
error_message_test.go:479: CLOSE dialer | peer answers | TestErrorMessageFromDialer/request_of_an_unknown_mode | 100µs
error_message_test.go:479: CLOSE dialer | peer answers | TestErrorMessageFromDialer/request_of_another_mode | 100µs
error_message_test.go:479: CLOSE dialer | peer answers | TestErrorMessageFromDialer/response_not_JSON | 200µs
error_message_test.go:479: CLOSE dialer | peer answers | TestErrorMessageFromDialer/response_of_another_version | 200µs
error_message_test.go:479: CLOSE dialer | peer answers | TestErrorMessageFromDialer/response_without_the_report | 100µs
error_message_test.go:479: CLOSE dialer | peer answers | TestErrorMessageFromDialer/report_that_is_not_a_report | 200µs
error_message_test.go:479: CLOSE dialer | peer answers | TestErrorMessageFromDialer/report_relayed_from_another_session | 600µs
error_message_test.go:479: CLOSE dialer | peer answers | TestErrorMessageFromDialer/report_with_a_broken_signature | 200µs
error_message_test.go:479: CLOSE dialer | peer answers | TestErrorMessageFromDialer/warn_verdict | 100µs
error_message_test.go:479: CLOSE dialer | peer answers | TestErrorMessageFromDialer/expired_evidence | 200µs
error_message_test.go:479: CLOSE dialer | peer answers | TestErrorMessageFromDialer/TRAIN_measurement_mismatch | 200µs
--- PASS: TestErrorMessageFromDialer (0.38s)
error_message_test.go:502: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/request_not_JSON | 993.4ms
error_message_test.go:502: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/request_of_another_version | 996.4ms
error_message_test.go:502: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/request_of_an_unknown_mode | 996.1ms
error_message_test.go:502: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/request_of_another_mode | 997.1ms
error_message_test.go:502: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/response_not_JSON | 995.9ms
error_message_test.go:502: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/response_of_another_version | 989.3ms
error_message_test.go:502: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/response_without_the_report | 995.2ms
error_message_test.go:502: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/report_that_is_not_a_report | 994ms
error_message_test.go:502: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/report_relayed_from_another_session | 992ms
error_message_test.go:502: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/report_with_a_broken_signature | 986.8ms
error_message_test.go:502: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/warn_verdict | 991ms
error_message_test.go:502: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/expired_evidence | 992.3ms
error_message_test.go:502: CLOSE dialer | peer silent | TestErrorMessageDialerSilentPeer/TRAIN_measurement_mismatch | 991ms
--- PASS: TestErrorMessageDialerSilentPeer (13.25s)
error_message_test.go:534: CLOSE listener | peer answers | TestErrorMessageReceived/listener | 100µs
error_message_test.go:548: CLOSE dialer | peer answers | TestErrorMessageReceived/dialer | 200µs
--- PASS: TestErrorMessageReceived (0.05s)
error_message_test.go:594: CLOSE listener | peer answers | TestErrorMessageOwnAttesterDown/listener,_hand-made_client | 200µs
error_message_test.go:646: CLOSE dialer | after a forced collection | TestErrorMessageOwnAttesterDown/dialer,_hand-made_server | 3.1ms
--- PASS: TestErrorMessageOwnAttesterDown (0.35s)
error_message_test.go:695: CLOSE listener | peer answers | TestErrorMessageRelaysPeerText/error_in_the_response,_listener | 100µs
error_message_test.go:703: CLOSE dialer | peer answers | TestErrorMessageRelaysPeerText/error_in_the_response,_dialer | 100µs
error_message_test.go:695: CLOSE listener | peer answers | TestErrorMessageRelaysPeerText/version_of_the_request,_listener | 100µs
error_message_test.go:703: CLOSE dialer | peer answers | TestErrorMessageRelaysPeerText/version_of_the_request,_dialer | 100µs
--- PASS: TestErrorMessageRelaysPeerText (0.08s)
error_message_test.go:746: CLOSE dialer | peer answers | TestCMCFindingN6ErrorBeforeRequest/hand-made_server | 0s
error_message_test.go:785: CLOSE listener | peer silent | TestCMCFindingN6ErrorBeforeRequest/hand-made_client_in_the_failed_dialer's_place | 997.1ms
--- PASS: TestCMCFindingN6ErrorBeforeRequest (1.07s)
--- PASS: TestCMCFindingN8DialerKeepsConnection (1.06s)
--- PASS: TestDialerClosesAfterRefusal (0.04s)
error_message_test.go:956: CLOSE dialer, ModeClient | after a forced collection | TestOneSidedDialerKeepsConnection | 6.8ms
--- PASS: TestOneSidedDialerKeepsConnection (1.03s)
error_message_test.go:996: CLOSE listener | peer silent, from TLS | TestErrorMessageSilentCloses/handshake_timeout | 999.7ms
error_message_test.go:1043: CLOSE dialer | peer silent, from the start of Dial | TestErrorMessageSilentCloses/handshake_timeout,_dialer | 1.0005s
error_message_test.go:1067: CLOSE listener | lifetime 1s, not accepted | TestErrorMessageSilentCloses/validity_ended_before_Accept | 999.8ms
--- PASS: TestErrorMessageSilentCloses (3.04s)
--- PASS: TestErrorMessageDialerSilentPeerFreesSlot (1.04s)
error_message_test.go:1173: CLOSE dialer | peer silent, default timeout, from the start of Dial | TestErrorMessageDialerClosesOnSilentPeer | 10.0099s (Dial returned after 10.0097s)
--- PASS: TestErrorMessageDialerClosesOnSilentPeer (10.02s)
--- PASS: TestOneSidedModeLimitations (0.03s)
--- PASS: TestDialerVerdictOnTheWire (0.09s)
ok  	github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls	46.608s
```
