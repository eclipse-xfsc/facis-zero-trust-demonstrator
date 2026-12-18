# The error message when the response and the handshake-complete message race (2026-12-08)

Limitation N5 of the attestation component, observed on the wire. When the peer's response carries an
error, CMC v0.9.15 returns from the exchange without waiting for its own response to be sent
(`attestedtls/attestation.go:188-190`; the wait is at line 196). It then writes its handshake-complete
message (`attestation.go:240`) while the goroutine of `attestation.go:174-178` may still be writing the
response. Each message is written as two writes, the length and the payload (`attestedtls/backend.go:28-53`,
the writes at lines 34 and 43). The peer can therefore receive the two messages in order, swapped, with
their writes mixed, or without the response (nothing of it, or its length alone) when the end closes first.

`TestErrorMessageResponseRace` (`internal/atls/response_race_test.go`) drives that path with a hand-made
peer that sends its request and at once a response with an error, without reading first, as a CMC peer
whose own attester fails does (`attestation.go:159-178`). It reads the first frame as CMC reads the
response, answers with a handshake-complete message stating its failure, reads the second frame, writes
application bytes and reads on until the end of the stream. It keeps every byte the real end sent after
the peer's response and checks that those bytes are exactly the end's own response and
handshake-complete message: each length before its payload, the four writes in any order, the response
possibly absent or cut after its length by the end's close, and no byte beyond. A cut response's length
must lie between 19 bytes (the smallest response CMC writes, the version alone) and 1 MiB; the test
cannot know the length of a response that was not sent. `TestRaceStreamAccounting` shows that the check
refuses application bytes, a message cut short, bytes that are not a message, and four bytes after the
handshake-complete message that are not such a length (four application bytes, four zero bytes, a length
below 19 or above 1 MiB). The outcome of each run is named from the order of the four writes in those
bytes; the order is not pinned, and each run logs its outcome, the order and the response's length
(`RACE` lines).

This is one run. The counts depend on scheduling and the race detector and differ from run to run; they
show which outcomes occur, not how often they occur in production.

Commit `3bca0163` (tree clean), a Linux amd64 workstation, Go in Docker (`golang:1.27.0`,
`go1.27.0 linux/amd64`), limited to 2 CPUs, CMC v0.9.15 through each zone's stand-in `cmcd` over gRPC,
loopback addresses, `HandshakeTimeout` 3 s. From 2026-12-08T17:49:17Z to 17:50:25Z; load average 31.4
when it started and 29.4 when it ended, on 6 CPUs, the host shared with other work. No cluster was
created or touched by this run.

```bash
go test -p 2 -race -count=300 -v -run '^TestErrorMessageResponseRace$' ./internal/atls
```

## Result

`ok`, 900 of 900 subtests passed, none failed.

Outcome, named from the order of the end's writes after the peer's response (RL, RP: the response's
length and payload; CL, CP: the handshake-complete message's):

| Real end | in order | swapped | no response | of which the response's length alone | interleaved | no complete | nothing |
|---|---|---|---|---|---|---|---|
| listener, mutual mode | 40 | 218 | 38 | 6 | 4 | 0 | 0 |
| dialer, mutual mode | 34 | 215 | 44 | 7 | 7 | 0 | 0 |
| listener, `ModeClient` | 90 | 193 | 16 | 8 | 1 | 0 | 0 |

The interleaved runs, by order: listener, mutual: `RL,CL,CP,RP` 2, `CL,RL,RP,CP` 2; dialer, mutual:
`CL,RL,RP,CP` 5, `RL,CL,CP,RP` 2; listener, `ModeClient`: `RL,CL,CP` 1 (the response's length, then the
handshake-complete message whole, then the end of the stream).

What the stream held, whatever the order:

| Real end | handshake-complete message whole | response whole | response cut after its length | response absent |
|---|---|---|---|---|
| listener, mutual mode | 300 | 262 | 6 | 32 |
| dialer, mutual mode | 300 | 256 | 7 | 37 |
| listener, `ModeClient` | 300 | 283 | 9 | 8 |

The lengths of the responses: whole, 6291, 6307 or 6319 bytes in the mutual mode and 19 bytes at the
`ModeClient` listener; cut, 6307 or 6319 bytes in the mutual mode and 19 bytes at the `ModeClient`
listener, each the length of a whole response of the same end in this run.

In every run the real end refused `ErrNotAttested` and returned no channel. Every byte it sent after the
peer's response was its own response and handshake-complete message (the response possibly cut after its
length), so it sent nothing back for the application bytes. It closed the connection at most 11.2 ms
(listener, mutual), 9.2 ms (dialer, mutual) and 4.4 ms (listener, `ModeClient`) after the peer's last
message. In every run the handshake-complete message was sent whole.

What a CMC peer does with each, reading the first frame as the response (`attestation.go:182`, `Read`
at `backend.go:57-83`) and the second as the handshake-complete message (`attestation.go:248`):

- **in order:** it reads the response, then the handshake-complete message with `success` false and an
  error, and refuses on it (`attestation.go:261-264`). The error message is received as one.
- **swapped:** it reads the handshake-complete message as the response. The two share the `error` field
  (`attestation.go:41-51`), so it refuses with the end's error text as the response's error
  (`attestation.go:188-190`); it then reads the response as the handshake-complete message. The text
  reaches the peer through the wrong message.
- **no response:** as swapped for the first frame: the handshake-complete message is read whole, as the
  response. The second read meets the end of the stream, or the response's length and then the end of
  the stream, and fails. A cut response does not change what the peer reads of the error message.
- **interleaved:** the first frame is neither message: its length is one message's and its body is not
  that message (the other message's length and bytes, with or without some of its own). The read fails on them (`attestation.go:278-288`), so the end's error text is not
  read; the second read takes its length from inside a body and waits until the end closes.
- **no complete**, **nothing:** the response alone, or no message at all. Neither occurred.

The `ModeClient` listener races the same way: its response is empty, it is written by the same
goroutine, and the handshake-complete message overtakes it. In its swapped case the frame read in the
handshake-complete message's place is the empty response, with neither `success` nor an error. That is
the loss seen with a dialer whose own attester is down (`TestErrorMessageOwnAttesterDown`, the dialer
refusing `ErrPeerAborted`): the same race, not a separate limitation of the one-sided modes.

## How it is classified

- **in order:** the error message is received as one; no departure.
- **swapped**, **no response:** the error message was sent whole and read whole, but as the response,
  not as the handshake-complete message. **interleaved:** the error message was sent whole and the peer
  cannot read it. Both depart from "error messages are correctly received". They were found after the
  approval of 8 December 2026 and are to be confirmed with the deviation text, in the mutual mode and at
  the `ModeClient` listener alike.
- **no complete**, **nothing:** the error message not sent. Neither occurred here. An error message that
  is sometimes not sent is within the deviation approved on 8 December 2026.

## A peer that cannot read on

The test peer answers after the first frame, so the end always gets its message and closes at once. A
peer that waits for bytes that never come sends nothing more; the end then closes at its
`HandshakeTimeout` (default 10 s), the bound against a silent peer. The test accepts
`ErrHandshakeTimeout` for that reason; this run did not show it.

## Output

The `RACE` lines, counted (`grep -oE` on the `-v` output, the close time and the lengths removed, then
`sort | uniq -c`):

```text
     34 RACE dialer, mutual | in order | refused ErrNotAttested | stream: RL,RP,CL,CP | response whole
      5 RACE dialer, mutual | interleaved | refused ErrNotAttested | stream: CL,RL,RP,CP | response whole
      2 RACE dialer, mutual | interleaved | refused ErrNotAttested | stream: RL,CL,CP,RP | response whole
     37 RACE dialer, mutual | no response | refused ErrNotAttested | stream: CL,CP | response absent
      7 RACE dialer, mutual | no response | refused ErrNotAttested | stream: CL,CP,RL | response cut
    215 RACE dialer, mutual | swapped | refused ErrNotAttested | stream: CL,CP,RL,RP | response whole
     90 RACE listener, ModeClient | in order | refused ErrNotAttested | stream: RL,RP,CL,CP | response whole
      1 RACE listener, ModeClient | interleaved | refused ErrNotAttested | stream: RL,CL,CP | response cut
      8 RACE listener, ModeClient | no response | refused ErrNotAttested | stream: CL,CP | response absent
      8 RACE listener, ModeClient | no response | refused ErrNotAttested | stream: CL,CP,RL | response cut
    193 RACE listener, ModeClient | swapped | refused ErrNotAttested | stream: CL,CP,RL,RP | response whole
     40 RACE listener, mutual | in order | refused ErrNotAttested | stream: RL,RP,CL,CP | response whole
      2 RACE listener, mutual | interleaved | refused ErrNotAttested | stream: CL,RL,RP,CP | response whole
      2 RACE listener, mutual | interleaved | refused ErrNotAttested | stream: RL,CL,CP,RP | response whole
     32 RACE listener, mutual | no response | refused ErrNotAttested | stream: CL,CP | response absent
      6 RACE listener, mutual | no response | refused ErrNotAttested | stream: CL,CP,RL | response cut
    218 RACE listener, mutual | swapped | refused ErrNotAttested | stream: CL,CP,RL,RP | response whole
```

Every line ended with `complete true`. Four lines as written:

```text
response_race_test.go:342: RACE dialer, mutual | swapped | refused ErrNotAttested | closed 800µs after the peer's last message | stream: CL,CP,RL,RP | response whole, length 6307 | complete true
response_race_test.go:342: RACE dialer, mutual | no response | refused ErrNotAttested | closed 100µs after the peer's last message | stream: CL,CP,RL | response cut, length 6307 | complete true
response_race_test.go:342: RACE dialer, mutual | interleaved | refused ErrNotAttested | closed 2ms after the peer's last message | stream: CL,RL,RP,CP | response whole, length 6319 | complete true
response_race_test.go:357: RACE listener, ModeClient | interleaved | refused ErrNotAttested | closed 400µs after the peer's last message | stream: RL,CL,CP | response cut, length 19 | complete true
```
