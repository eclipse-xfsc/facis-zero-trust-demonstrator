# ZT-29 inbound follow-up

**Verdict — No.** The local mutual listener generated one report and sent a response containing it before closing. The malformed request should have resulted in zero report calls, zero report bytes, a closed connection and the wrapper’s malformed-first-message sentinel, `ErrPlainTLS`. The wrapper documents this sentinel in `internal/atls/errors.go:31`.

The tests ran on `e8eec95` with the production code from `39d30356`. The follow-up changes the existing regression’s expectations and includes it in the strict scenario. The first 18 outbound request measurements and their successful handshakes remain valid.

## Why the configured serializer cannot reject the inbound request

Both gateway roles reach the same first-request decoder. Ingress constructs a CMC listener over the accepted TLS connection. The mutual dialer constructs a CMC listener over its outbound TLS connection. The wrapper installs its serializer and selects gRPC in both cases. See `internal/atls/listener.go:188`, `internal/atls/conn.go:336` and `internal/atls/conn.go:141`.

CMC v0.9.15 calls the configured serializer when sending the first request. For the incoming request, it passes only the TLS connection to `receiveAtlsRequest`. That function selects a built-in JSON or CBOR serializer from the received bytes and calls its `Unmarshal`. It checks the decoded version. The caller then compares the decoded mode with its configured mode before invoking `obtainAR`. [Listener entry point](https://github.com/Fraunhofer-AISEC/cmc/blob/6754d3c8992133830a3fb0e4c56c860c28e38c1e/attestedtls/listener.go#L104-L113) · [Receive, compare and generate](https://github.com/Fraunhofer-AISEC/cmc/blob/6754d3c8992133830a3fb0e4c56c860c28e38c1e/attestedtls/attestation.go#L122-L159) · [First-request decoder](https://github.com/Fraunhofer-AISEC/cmc/blob/6754d3c8992133830a3fb0e4c56c860c28e38c1e/attestedtls/attestation.go#L298-L323) · [Serializer selection](https://github.com/Fraunhofer-AISEC/cmc/blob/6754d3c8992133830a3fb0e4c56c860c28e38c1e/attestationreport/serializer.go#L41-L55)

The request’s mode is a value field. An absent mode decodes to zero, which denotes mutual attestation. At the mode comparison, the distinction between an omitted mode and an explicitly requested mutual mode is already lost. The CMC listener requires a concrete TLS connection, and the outbound response serializer runs after report generation. A wrapper-side fix therefore needs a design for validating the original first frame before CMC takes ownership of the exchange. ADR-0010 pins the upstream code and specifies use of the exported CMC listener on the mutual path. [Request fields](https://github.com/Fraunhofer-AISEC/cmc/blob/6754d3c8992133830a3fb0e4c56c860c28e38c1e/attestedtls/attestation.go#L34-L39) · [Mode values](https://github.com/Fraunhofer-AISEC/cmc/blob/6754d3c8992133830a3fb0e4c56c860c28e38c1e/attestedtls/config.go#L27-L35) · [TLS connection requirement](https://github.com/Fraunhofer-AISEC/cmc/blob/6754d3c8992133830a3fb0e4c56c860c28e38c1e/attestedtls/listener.go#L69-L72) · [ADR-0010](../../adr/0010-session-attestation-through-cmcd.md)

## Test commands and observed output

Run from the repository root with the standalone daemon built as described in the [outbound evidence](README.md#reproduce). The inbound regression uses the local gRPC attester fixture to count report generation and verification. The packaged size matrix uses the standalone daemon selected by `ZT29_CMCD`.

```sh
go test -race -count=1 ./internal/atls/...
BDD_TARGET=local BDD_RUN_ID=zt29-inbound go test -count=1 -v -run '^TestFeatures$' ./internal/bdd -godog.tags=@ZT-29
```

Race suite, 17 December 2026, 21:18:51–21:20:26 UTC, exit 1. Selected output follows. The frame size below includes the JSON response envelope.

```text
--- FAIL: TestCMCFindingN6ErrorBeforeRequest (1.10s)
        error_message_test.go:776: malformed first message advanced attestation: reports=1 verifications=0
        error_message_test.go:789: expected only a refusal before close: frame bytes=6303 report present=true
        error_message_test.go:800: got atls: handshake timed out: handshake did not finish before the deadline, want atls: peer does not speak attested TLS 1.3
        error_message_test.go:819: malformed first message advanced attestation: reports=1 verifications=0
FAIL	github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls	93.550s
ok  	github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/atlstest	23.821s
?   	github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/internal/testhook	[no test files]
ok  	github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/provision	1.845s
```

Strict ZT-29 scenario, 21:18:51–21:19:18 UTC, exit 1. The two verifying ends were also exercised separately across all cache states and modes. The package event log recorded 18 passing size cases and 18 measurements with zero additional bytes.

```text
1 scenarios (1 failed)
3 steps (2 passed, 1 failed)
FAIL	github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/bdd	24.781s
```
