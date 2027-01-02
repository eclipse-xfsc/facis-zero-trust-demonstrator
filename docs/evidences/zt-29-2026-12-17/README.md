# ZT-29 — first attestation request

**Current verdict — No.** A mutual listener generated and sent a report after a first message lacking the required mode. The stricter regression now makes that behavior fail the ZT-29 scenario. All 18 outbound size measurements still pass. [Inbound follow-up and test output](inbound.md)

## Outbound request sizes

On 17 December 2026, all 18 first requests sent by local executables were 30-byte JSON messages with a version, the configured mode and zero optional bytes. The comparison passed in both report-free directions at equality (0 ≤ 0). Every handshake completed and carried application data. The tested implementation is `dec/zt29-request-size@153c5dea`, based on `10ce241d`.

## Byte counts

Each cell gives **additional request bytes / answering report bytes**. Cold means zero cached metadata keys. Warm means both current keys. Stale means both current keys plus 64 retired keys. The test read the cache through gRPC before making the first TLS connection for each case.

| Requested mode | Request sender | Cold | Warm | Stale |
| --- | --- | ---: | ---: | ---: |
| Mutual | Gateway dialer | 0 / 4,702 | 0 / 4,702 | 0 / 4,702 |
| Mutual | Gateway listener | 0 / 4,702 | 0 / 4,702 | 0 / 4,702 |
| Server-side | Channel probe dialer | 0 / 4,702 | 0 / 4,702 | 0 / 4,702 |
| Server-side | Channel probe listener | 0 / 0 | 0 / 0 | 0 / 0 |
| Client-side | Channel probe dialer | 0 / 0 | 0 / 0 | 0 / 0 |
| Client-side | Channel probe listener | 0 / 4,702 | 0 / 4,702 | 0 / 4,702 |

Additional bytes are the received JSON payload length minus the length of the mandatory version and mode. The four-byte transport prefix is outside the message. Report bytes are the answering report before base64 encoding in its JSON response. The observing peer uses the received cache advertisement to generate its answer, sends those bytes over the same TLS session, and checks both current metadata items are present. Fixture certificates can vary in length between runs.

**Negative control, 20:57:06–20:57:16 UTC.** Both gateway roles built on `10ce241d` sent 4,463 bytes on the first connection with 66 cached keys. Each request contained 4,433 additional bytes, exceeded its 751-byte answering report, and completed the handshake. The regression failed on both roles. This reproduces the earlier 4,433 / 754 finding with newly generated software evidence.

## Production path and scope

The gateway loads its attestation configuration in `cmd/connector-gateway/main.go`. Ingress calls `atls.Listen` and egress calls `atls.Dial` in `internal/connectorgateway/gateway.go`. Both use `prepared.cmcOptions`, which supplies the outbound serializer and selects the gRPC backend in `internal/atls/conn.go`. CMC v0.9.15 fetches the peer cache and calls `sendAtlsRequest` with that serializer. Its `attestedtls/attestation.go` marshals a double pointer to the request and writes the result to the TLS stream. The wrapper clears the cache advertisement on a copy of that request and delegates serialization. The test-only in-process report encoder retains its concrete CMC serializer. CMC remains pinned at v0.9.15.

The measured sender ran as a separate executable, built with the gateway packaging flags on Darwin arm64. Each case used a standalone cmcd with a disk-backed peer cache, loopback TLS 1.3 and software evidence. The observing TLS peer decoded frames and generated or verified session-bound evidence. Each direction was measured in its own connection. The gateway requires mutual attestation. The two one-sided modes ran through the channel probe calling the same wrapper. These measurements cover local binaries, not a deployed Linux image, cluster or hardware attester.

The refusal regressions cover invalid serialization, an unsupported version, an unknown mode, a request for no attestation, and mismatched endpoint modes. The existing CMC message-type ambiguity on a peer's early failure is documented separately under N6 in the [channel contract](../../attested-channel.md).

## Reproduce

From the repository root with Go 1.27.0 and OpenSSL 3 on PATH, build the pinned standalone daemon in a temporary directory. The test builds the two peer binaries itself. Without `ZT29_CMCD`, the ordinary suite uses the repository's gRPC fixture with the same prover and verifier.

```sh
work=$(mktemp -d)
export ZT29_CMCD="$work/cmcd"
cmc=$(go list -m -f '{{.Dir}}' github.com/Fraunhofer-AISEC/cmc)
(cd "$cmc" && CGO_ENABLED=0 go build -tags nodefaults,grpc,socket,sw -o "$ZT29_CMCD" ./cmcd)
go test -race -count=1 -v -run '^TestFirstRequestSize$' ./internal/atls/atlstest
go test -race -count=1 -v ./internal/atls/...
go test -count=1 -run '^TestMutualHandshakeInProcess$' ./internal/atls
go test -race -count=1 ./cmd/atls-probe/...
BDD_TARGET=local BDD_RUN_ID=zt29-overnight go test -count=1 -v -run '^TestFeatures$' ./internal/bdd -godog.tags=@ZT-29
```

To repeat the negative control, copy only the two new test files into a clean archive of the candidate. The expected outcome is a nonzero exit and two size failures after successful handshakes.

```sh
mkdir "$work/base"
git archive 10ce241d | tar -x -C "$work/base"
cp internal/atls/atlstest/request_size_test.go internal/atls/atlstest/request_process_test.go "$work/base/internal/atls/atlstest/"
(cd "$work/base" && go test -race -count=1 -v -run '^TestFirstRequestSize$/mutual/.*/64-stale$' ./internal/atls/atlstest)
```

## Earlier outbound run

The 18-case measurement on the committed implementation ran at 20:57:47–20:58:12 UTC. The full race suite passed at 20:57:06–20:58:52 UTC. The in-process compatibility test passed with race instrumentation disabled. The strict ZT-29 scenario passed all three steps. [Filtered test output](results.txt)
