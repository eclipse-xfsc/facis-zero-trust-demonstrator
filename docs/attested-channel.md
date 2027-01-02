# Attested channel control

The zones talk to each other only over an attested TLS 1.3 channel (ZT-28 to ZT-35), mutually
attested unless both ends choose a one-sided [attestation mode](#attestation-modes). The
Go package `internal/atls` is the one place that establishes such a channel. It wraps the
Fraunhofer AISEC CMC attested-TLS library and exposes only the demonstrator's own types.

!!! note "v1 — frozen at `876f9d3`, 2026-10-05"
    This page is the contract of interface **IF-07 Attested channel control** in the
    [interface registry](api-docs.md): the Go interface of `internal/atls`, frozen at **v1** at
    commit `876f9d3` on 2026-10-05. The exported identifiers and their signatures are listed in
    `internal/atls/api_v1.txt`, and a test fails when the package differs from that listing.
    [Stability](#stability) states what is frozen and how the interface may change. The freeze
    is ours; the partner sign-off under the interface-freeze process is pending.

## Pinned library

| | |
|---|---|
| Library | `github.com/Fraunhofer-AISEC/cmc`, **v0.9.15** (commit `6754d3c`), unmodified upstream, no `replace` |
| Only importer | `internal/atls` and its sub-packages. A `depguard` rule in CI fails the build for any other importer ([CI/CD](ci-cd.md)) |
| Attester | one `cmcd` per zone, reached over gRPC at `Config.CmcdAddr` |
| Test-only attester | the in-process CMC (`libapi`), reachable only from `internal/atls/atlstest` |
| Handshake messages | JSON; attestation reports as the `cmcd` produces them (CBOR over gRPC) |
| Channel binding | RFC 9266 TLS exporter, label `EXPORTER-Channel-Binding`, 32 bytes. Report nonce = `sha256(exporter ‖ prover's TLS leaf certificate)` |

## Interface

```go
package atls

type Config struct {
    TLS                     *tls.Config    // exactly one static certificate + zone trust anchors
    CmcdAddr                string         // this zone's cmcd, host:port (gRPC)
    Policies                []byte         // optional attestation policies for the verifier
    ExpectedPeerIdentity    string         // URI SAN if it contains "://", DNS SAN otherwise
    HandshakeTimeout        time.Duration  // default 10 s
    ChannelLifetime         time.Duration  // default 15 min
    MaxConcurrentHandshakes int            // default 8
    Mode                    Mode           // default ModeMutual; both ends must agree
    PeerVerifier            PeerVerifier   // optional veto after attestation
}

type Mode int // ZT-29: which ends present an attestation report
const (
    ModeMutual Mode = iota // both ends (the zero value)
    ModeServer             // only the server (Listener end); the client verifies it
    ModeClient             // only the client (Dial end); the server verifies it
)
func (m Mode) String() string // "mutual", "server-side", "client-side"

const (
    DefaultHandshakeTimeout        = 10 * time.Second
    DefaultChannelLifetime         = 15 * time.Minute
    DefaultMaxConcurrentHandshakes = 8
)

func Dial(ctx context.Context, addr string, cfg Config) (*Conn, error)
func Listen(addr string, cfg Config) (*Listener, error)

func (l *Listener) Accept(ctx context.Context) (*Conn, error) // refusals come back as errors; call again
func (l *Listener) Addr() net.Addr
func (l *Listener) Close() error

type Conn struct{ net.Conn /* … */ }
func (c *Conn) Binding() []byte                    // RFC 9266 exporter, same on both ends
func (c *Conn) Peer() PeerAttestation
func (c *Conn) ConnectionState() tls.ConnectionState
func (c *Conn) Read(b []byte) (int, error)         // io.EOF and timeouts as they are; else ErrChannelLost
func (c *Conn) Write(b []byte) (int, error)        // timeouts as they are; else ErrChannelLost

type PeerAttestation struct {
    Verdict          Verdict        // VerdictSuccess, or VerdictNotAttested (see Attestation modes)
    PeerID           string         // hex SHA-256 of the peer's TLS leaf certificate
    Identity         string         // the identity the peer's certificate matched
    Measurements     []Measurement  // verified measurements of the peer's evidence
    AttestedAt       time.Time      // when this end received the verification result
    EvidenceNotAfter time.Time      // validity end of the peer's evidence (zero if none stated)
    ValidUntil       time.Time      // min(AttestedAt + ChannelLifetime, EvidenceNotAfter); not attested: handshake end + ChannelLifetime
}

type Verdict string
const VerdictSuccess Verdict = "success"
const VerdictNotAttested Verdict = "not_attested" // this end's Mode does not attest the peer

type Measurement struct {
    Evidence string  // evidence type the measurement belongs to
    Name     string  // measured component, when the evidence names it
    Index    int     // register or position
    Digest   string  // hex
    HashAlg  string  // when the evidence states it
}

type PeerVerifier interface {
    VerifyPeer(ctx context.Context, peer PeerAttestation) error
}
type PeerVerifierFunc func(ctx context.Context, peer PeerAttestation) error // adapts a function

type Error struct {
    Kind   error     // the sentinel the error matches
    Reason string    // the cause in words
    Err    error     // the underlying cause, if any
    Peer   net.Addr  // transport address of the peer; nil when no connection existed
}
func (e *Error) Error() string
func (e *Error) Unwrap() []error

var (
    // Refusals: no channel was returned.
    ErrNotAttested, ErrBindingMismatch, ErrEvidenceExpired, ErrIdentityMismatch,
    ErrPlainTLS, ErrPeerAborted, ErrAttestModeMismatch, ErrAttesterUnavailable,
    ErrHandshakeTimeout, ErrPeerRejected, ErrPeerUnreachable, ErrConfig error
    // An established channel failed.
    ErrChannelLost error
)
```

The block above is for reading. The listing that the build checks is `internal/atls/api_v1.txt`.

`*atls.Error` carries every refusal and every lost channel: `Kind` (the sentinel), `Reason`
(words), `Err` (the cause) and `Peer` (the transport address of the peer). Match with
`errors.Is(err, atls.ErrX)`.

`Peer` is set on every refusal `Accept` returns, so a listener can attribute a refusal, and on a
lost channel. A refusal from `Dial` carries it once a connection existed — in practice when the
verdict rules or the `PeerVerifier` refuse the peer; CMC keeps the connection of a handshake it
fails to itself. It is nil when no connection existed: a configuration error from `Dial` or
`Listen`, an unreachable peer, a `Dial` that timed out. It is an address, not an identity, and it
is not part of the error text.

`Peer().Identity` is the identity the peer's certificate matched, which is the configured
`ExpectedPeerIdentity`. A `PeerVerifier` reads the peer's identity from it without access to the
caller's configuration.

## What a returned channel guarantees (fail closed)

`Dial` and `Accept` return a connection only when **all** of the following hold. Any other outcome
returns a refusal and closes the connection, with one exception: the dialer of a one-sided mode,
whose connection CMC's own `Dial` owns, leaves it open after a failed attestation until a garbage
collection (N8), and against a silent server until the server or keep-alive ends it (Finding 2).

1. **TLS 1.3 with mutual certificate authentication.** This holds whatever the caller's `tls.Config`
   allows: the wrapper forces TLS 1.3 as the minimum and requires a client certificate. Key exchange
   is limited to NIST curves, with hybrid ML-KEM preferred. Session resumption is off, so every
   channel is attested afresh.
2. **The peer's certificate is trusted and names the expected peer.** Its chain ends at the zone
   trust anchors, it carries `ExpectedPeerIdentity`, and its key is ECDSA P-256/P-384 or RSA with
   at least 4096 bits (ZT-50). The peer is identified by `ExpectedPeerIdentity`, not by the host
   name it was dialled at.
3. **CMC completed the attestation exchange of the configured mode without error.** The mode is
   `Mode`, mutual unless set; a peer that asks for another mode is refused. A failure to produce
   this end's own report is not among the errors CMC returns here when the peer claims success
   (N11, under [Known CMC v0.9.15 limitations](#known-cmc-v0915-limitations)). The wrapper refuses
   on it itself: it sees this end's response as CMC marshals it and returns no channel unless that
   response carried a report (`ErrAttesterUnavailable`). In the mutual mode it refuses in the result
   callback, before the peer is told the outcome, and asks no `PeerVerifier`.
4. **On an end that attests its peer, exactly one attestation result exists for this connection,
   and its verdict is `success`.** A `warn` verdict is a refusal. A missing result means not
   attested. The result must belong to the certificate of this connection's peer. On an end whose
   mode does not attest its peer (the server in `ModeServer`, the client in `ModeClient`) no result
   may exist, and the connection's peer carries `VerdictNotAttested`: it is identified by its
   certificate (points 1 and 2) and nothing else. Points 5 and 6 apply only where the peer is
   attested.
5. **The peer's evidence is still valid** at the moment the connection is returned.
6. **The `PeerVerifier`, if configured, accepted the peer.** Without a verifier, the decision rests
   on points 1 to 5.

A returned connection has no read or write deadline left over from the handshake.

Points 4 to 6 are decided before the peer is told the outcome. CMC hands each attestation result to
the wrapper's result callback and reads the result's status only after the callback returns, then
sends its handshake-complete message (`attestedtls/grpc.go:134-148` and `libapi.go:110-124` in CMC
v0.9.15). The wrapper applies the verdict rules, the evidence validity and the `PeerVerifier` inside
that callback; when any of them refuses, it sets the result's status to `fail`, so CMC fails the
handshake and sends `success: false` with an error. Only a peer this end accepts is told
`success: true` (see [the verification result on the wire](#the-verification-result-on-the-wire)).
Point 5 is checked again when the connection is returned.

## Attestation modes

ZT-29 lets the attestation request state one of three modes. Both ends set the same `Mode`; CMC
sends it in its attestation request (`"attest"`: 0 mutual, 1 client-side, 2 server-side) and each
end refuses a request of another mode with `ErrAttestModeMismatch`.

| `Mode` | Reports presented | Server's view of the client | Client's view of the server |
|---|---|---|---|
| `ModeMutual` (default) | both | `VerdictSuccess` | `VerdictSuccess` |
| `ModeServer` | the server's | `VerdictNotAttested` | `VerdictSuccess` |
| `ModeClient` | the client's | `VerdictSuccess` | `VerdictNotAttested` |

TLS 1.3 with mutual certificate authentication, the identity check and the channel binding hold in
every mode: a report that is verified is bound to the session and to its prover's certificate as
in mutual mode (a report the mode does not ask for is not verified, N10), and the response of an end that presents none carries an empty
report. A `PeerVerifier` is refused (`ErrConfig`) on an end that does not attest its peer, since
there is nothing attested for it to judge. `ValidUntil` of a peer that is not attested is the
moment its handshake finished plus the channel lifetime.

The outbound JSON request contains the version and the requested mode. The wrapper omits
the optional list of cached metadata keys, so a prover asked to attest sends its full report.
ZT-29 counts every request byte beyond the mandatory version and mode against the answering
report. A direction that requests no report has a zero-byte allowance. `TestFirstRequestSize`
measures the first request with an empty cache, two current keys, and two current plus 64 stale
keys in each direction and mode. For ZT-30 the existing response checks compare the envelope
with its report and apply a 64-byte bound to the version-only response where no report was requested.

Two CMC v0.9.15 behaviours of the one-sided modes are not changed by the wrapper, because CMC
reads and writes the attestation messages itself on the TLS connection: a report the mode does not
ask for is ignored rather than refused (N10), and an end whose own report cannot be produced still
tells its peer success in its handshake-complete message (N11). For N11 the wrapper refuses the
channel at the failing end and closes the connection, so a peer that claims success gets none
(tested for the `ModeServer` listener); the message is CMC's and stays as it is. Both are listed under
[Known CMC v0.9.15 limitations](#known-cmc-v0915-limitations) and pinned by
`TestOneSidedModeLimitations`.

`TestHandshakeInEachMode` completes a handshake in each mode through the zones' `cmcd` and checks
which `cmcd` generated and which verified a report; `TestModeOnTheWire` reads the request and the
response on the wire in each mode from a real listener and `TestClientModeOnTheWire` from a real
dialer (JSON, the mode stated, a report exactly where the mode asks for one, and everything besides
the report smaller than it); `TestModesMustMatch` refuses each of the six
ordered pairs of different modes at both ends; `TestUnattestedRefusesAnyResult` refuses an
attestation result on an end that does not attest its peer.

A hand-made peer also sends what a listener must not accept. `TestMalformedRequestDoesNotAdvance`
sends a request that is not JSON, of another version, of an unknown mode or asking for no
attestation: the listener presents no report, answers with a handshake-complete message whose
`success` is false, and returns no channel. `TestMalformedResponseRejected` does the same with a
response that is not JSON, of another version, without the report the mode requires, or whose
report is not one. After the first two, the listener's handshake-complete message can race its own
response when the peer answers without reading that response first
([N5](#the-error-message-on-the-wire)). Until commit `2ff33bcf` the peer of this test answered that
way, and the test failed intermittently on them, reading a frame that is neither message. Since
that commit the peer reads the listener's response first, so the test no longer exercises the race,
which remains in CMC v0.9.15.
`TestReportWithInvalidSignatureRefused` presents a report bound to the session
whose evidence signature is changed in one bit: it is refused as `ErrNotAttested`, and the same
report with the bit restored is accepted.

### The attestation report: its signatures and the receiver's inputs

A report, as a zone's `cmcd` answers `Attest`, is a CBOR envelope that is not signed itself. It
holds two kinds of signed part, both a JWS in flattened JSON serialization signed with ES256:

- the evidence (type `SW Evidence`), signed by the key whose public half is in the report's
  collateral, carried without a certificate; it signs a nonce that is the SHA-256 of the report's
  encoded context, so the metadata, the collateral's key and the caller's nonce are covered by it;
- each signed metadata item (the image description and the manifest), with its signer's chain in the
  protected `x5c` header, which ends at the metadata CA of the receiver's configuration.

`TestReportSignaturesVerifyWithOpenSSL` takes a report from a zone's stand-in `cmcd` over gRPC and
verifies every one of these signatures with the `openssl` binary; the attestation library only
decodes the envelope. For each part it writes the JWS signing input (`protected.payload`), the
signature (converted from the JWS form `r ‖ s` to DER) and the signer's public key to files and runs
`openssl dgst -sha256 -verify <key.pem> -signature <signature.der> <signing-input>`. The evidence's
key is the collateral's; a metadata signer's key is read from its certificate with
`openssl x509 -in <signer.pem> -pubkey -noout`, and its chain is checked with
`openssl verify -no-CApath -no-CAstore -CAfile <configured root> -untrusted <rest of x5c> <signer.pem>`,
so the configured root is the only certificate trusted: none taken from the report, none from the
system's default store. The same signing input with one bit changed, and the same signature
with one bit changed, must each be refused (`Verification failure`). The test counts the signed parts
the report holds against the parts openssl verified, and fails on a part of another form (another
algorithm, a certificate in the context or the collateral, a metadata item named but not carried) or
on a report with no evidence or no signed metadata item. `TestOpenSSLCheckBounds` shows that guard,
and that a certificate issued by a CA planted in the default CA directory is refused by the chain
command and accepted without its two flags. `TestReportSignaturesVerifyWithOpenSSL` also digests the encoded context with `openssl dgst -sha256 -r` and requires it to be the
evidence's signed nonce. It fails, and never skips, when `openssl` is not on `PATH`; the Go image the
tests run in and the hosted runners have it. What it does not show: that the zones' own attester key
and metadata verify the same way, since no report of a zone is captured; the stand-in signs in the
form the zones' signing pipeline uses.

What the receiver needs to verify a report, and where it comes from:

| Input | Source | Shown by |
|---|---|---|
| The evidence's public key | The attestation response: the report's collateral, carried without a certificate | `TestReportSignaturesVerifyWithOpenSSL`; `TestReportVerifiesFromBoundedInputs` (refused without it) |
| The signed metadata | The attestation response: the report's context | `TestReportSignaturesVerifyWithOpenSSL`; `TestReportVerifiesFromBoundedInputs` (refused with an item removed) |
| The metadata signers' certificates | The attestation response: each item's `x5c` header | `TestReportSignaturesVerifyWithOpenSSL`; `TestReportVerifiesFromBoundedInputs` (the certificates used are those carried; refused with a chain removed) |
| The trust root (the metadata CA) | The receiver's configuration: `rootCas` of its `cmcd` ([attestation provisioning](attestation-provisioning.md)) | `TestReportVerifiesFromBoundedInputs` (a receiver whose attester has never seen the peer; the fixture uses one CA as the attester's only root and as the TLS trust anchor, whereas on the zones `rootCas` holds the metadata CA alone; the report is verified by the attester against its `rootCas`, as the handshake hands it no certificate pool, so the TLS configuration's copy is not consulted) |
| The expected measurement | TRAIN, compared after the attester's verification has passed ([ADR-0011](adr/0011-mock-tee-evidence-format-and-provisioning.md), 4.4), through the gateway's `PeerVerifier` | `TestPeerVerifierRejects`; `TestTrainRefusalInsideAHandshake` (`internal/connectorgateway`); the two-zone kind records |
| The channel binding | The receiver's own TLS session: it recomputes the commitment from its exporter and the peer's certificate | `TestMutualHandshake` (one binding at both ends); `TestRelayedReportRefused` |

The evidence's key is anchored by the report alone: as ADR-0011 says under Consequences, without
hardware a `sw` artefact is only self-consistent. What ties a report to a zone is the channel
binding: the evidence signs the commitment to the TLS exporter and the prover's own TLS leaf
certificate, which names the zone's gateway and chains to the zone CA, and the receiver recomputes it
from its own session. The measurement, under the signed metadata and against TRAIN, says what the
peer runs; it is public in TRAIN, and a report signed again with a fresh key is accepted (the resealed
report with nothing removed, below), so it does not on its own tie a report to a zone.
Because the evidence's key is anchored by the report alone, `TestReportVerifiesFromBoundedInputs` reseals
each altered report (its evidence signed again over the altered context with a fresh key placed in
the collateral) so that the receiver's refusal is the removed part's, not a stale evidence's, and
checks with the receiver's own `cmcd` that the failed check is the removed part's. The resealed report
with nothing removed is accepted.

The trust root comes from the receiver's configuration, which is neither TRAIN nor the attestation
response that the second acceptance criterion of ZT-31 names for information besides the report. This
is a declared departure, approved, under the [specification changes](specifications.md). It is closed
later by publishing the root in TRAIN, or by sending it in the attestation response; a root that a
peer sends still has to chain to an anchor the receiver already trusts, or it proves nothing. Neither
is implemented yet.

**How the row on the report's format is decided.** ZT-31's row is decided from the wire tests of the
report, `TestMutualHandshake` (one binding at both ends), `TestHandshakeInEachMode`,
`TestRelayedReportRefused` (a report bound to another session refused as a binding mismatch),
`TestReportWithInvalidSignatureRefused`, `TestReportSignaturesVerifyWithOpenSSL` and
`TestReportVerifiesFromBoundedInputs`, and from exactly one of two records of the attested channel,
in the cluster mode; both named, or neither, is refused, and the decision says which one decided it:

- **the participant zones**, named by `BDD_ATLS_ZONE_RECORD`: the record captured on the zones by
  `scripts/verify-atls-gateway/zone-record.sh`. Zone A's attested egress and zone B's attested
  ingress each recorded the channel as established after mutual attestation, over TLS 1.3, with the
  same 32-byte channel binding, naming the other zone's gateway (from the zone files) and the TRAIN
  entry that vouched for it; each zone's attested gateway image digest is recorded. A test record is
  refused: one marked as a fixture, and one whose channels read a trust list other than the zones'
  TRAIN (https on the host of the zones' TRAIN instance, `deployment/helm/tspa-public/zones/zone-b.yaml`,
  which both zones' resolvers must reach, `tcr.values.egress.httpsHosts`, with no port, query or
  fragment, under the trust framework of the zone files' `zone.trustDomain`; a reserved test name or a
  loopback or private address never is).
- **two kind zones, a local record**, named by `BDD_ATLS_GATEWAY_RECORD`: the `--out` directory of
  `scripts/verify-atls-gateway/verify.sh --kind`, a clean passed run, target `kind-records` like
  ZT-63 to ZT-70. A record marked as a fixture in its `environment.json` (test data; `verify.sh`
  never writes the mark) is refused. The same channel facts in each direction, with the kind zones'
  gateway identities;
  the revision the run was built from, a full commit and the attested gateway image's digest; and the
  measurement of each zone's gateway the run published under the gateway's identity and read back,
  with, where the run republished the measurements after its TRAIN refusals, the calls that went
  through afterwards in both directions (its `verdict.txt`). The decision names the revision and each
  pair's measurements, which the revision alone does not show. Any clean passed record of
  `verify.sh --kind` that meets these decides the row, the
  [record of 8 December 2026](evidences/atls-gateway-kind-2026-12-08/README.md) as well; that is
  intended. The [record of 17 December 2026](evidences/atls-gateway-kind-2026-12-17/README.md) is the
  one committed for the row: two kind clusters on one workstation, not the participant zones, accepted
  for ZT-31 on 17 December 2026 as local proof.

In both records every accepted channel's TRAIN entry is a UUID that vouched with one expected value,
one entry vouched for each zone's gateway wherever that zone was the peer, and the two zones' entries
differ; the decision names them. A run in which a zone's entry was republished under a new UUID is
therefore refused, although each of its channels had an entry. Refusals, of a broken signature and of a relayed report, are shown
by the wire tests and are not induced on the zones. The report commits to the TLS exporter rather
than carrying it, and the trust root comes from the receiver's configuration (above), as the
[specification changes](specifications.md) declare; the second departure awaits the client's
decision.

A record of the channel on the zones is committed,
[the A → B channel on 15 and 16 December 2026](evidences/attested-channel-zones-a-to-b-2026-12-16/README.md):
it is of that direction only and states its own limits, among them that the version of
`zone-record.sh` that was used is not recorded; its `zone-record-2026-12-15` directory is the record
`BDD_ATLS_ZONE_RECORD` names, and decides the row's A → B pair.

### The verification result on the wire

The handshake-complete message is CMC's own: `{"version":"1.2.0","success":…,"error":…}`, JSON. Its
`success` is the end's whole verdict on its peer: CMC's exchange and verification, then the
wrapper's verdict rules (a `warn` verdict, which CMC alone would count as a pass, is refused), the
evidence validity and the `PeerVerifier` (the TRAIN measurement check of the gateway), all run in
CMC's result callback before the message is sent. A peer refused by any of them is told
`success: false` with the error `verifier …: failed to attest …: attestation report verification
failed`; the wrapper's reason is not sent, it stays in the refusing end's `*atls.Error`. The peer's
CMC then fails its own handshake, and the peer's wrapper refuses the channel as `ErrNotAttested`
("the peer reported a failed attestation"), so neither end keeps a channel.
`TestListenerVerdictOnTheWire` and `TestDialerVerdictOnTheWire` read the message a hand-made peer
receives from a real listener and from a real dialer: `success: true` and no error for a peer they
accept, `success: false` and an error for a warn verdict, evidence past its validity and a refusal by
the `PeerVerifier`, each with no channel. `TestTrainRefusalInsideAHandshake`
(`internal/connectorgateway`) shows the same for the gateway's TRAIN check: the refused egress
records `refused` (`atls: peer not attested`) and neither end records a channel.

This uses no hook CMC documents for vetoes: it rests on the order of CMC v0.9.15, callback first,
status read second, which the wire tests pin. CMC is unmodified. Before commit `5bb70055` the
wrapper ran these checks after the message, and a peer they refused had been told `success: true`.

A peer can still be told `success: true` before this end refuses it in these cases, none of them a
failed verification of the peer:

- the evidence validity ends between the callback and the return of the connection (it is checked
  again then; the window is the binding export and the deadline reset, microseconds);
- the handshake deadline passes after the message was sent, or the channel binding cannot be
  exported, or the handshake deadline cannot be cleared;
- on a listener, the connection's `ValidUntil` passes before `Accept` takes it;
- in a one-sided mode, this end's own report could not be produced: CMC sends `success: true`
  (N11) and the wrapper refuses when the connection is returned;
- the test seam `atlstest.DropResult`, which hides CMC's result from the wrapper: CMC v0.9.15 always
  calls the callback before it reads the status, so outside the seam no handshake passes without one.

In each case the peer sees the connection close without application data.

These tests decide ZT-29, ZT-30 and ZT-32 as BDD rows, and with the two-zone kind records ZT-63,
ZT-65, ZT-66, ZT-68, ZT-69 and ZT-70; ZT-31 with the record of the participant zones (the A → B
channel on 15 and 16 December 2026, [its own record](evidences/attested-channel-zones-a-to-b-2026-12-16/README.md))
or of a two-zone kind run, as [the report's section](#the-attestation-report-its-signatures-and-the-receivers-inputs) says
([record](evidences/bdd-attested-channel-2026-12-03/README.md),
[verdict on the wire](evidences/atls-verdict-on-wire-kind-2026-12-03/README.md),
[ZT-31's record](evidences/atls-gateway-kind-2026-12-17/README.md)). Every row that reads a
two-zone kind record, `BDD_ATLS_GATEWAY_RECORD` or `BDD_ATLS_TAMPER_RECORD`, refuses one marked as a
fixture in its `environment.json` (test data, which `verify.sh` and `train-tamper.sh` never write).

### The error message on the wire

ZT-33 asks that an end that meets an error in the attestation exchange end it with a
machine-readable message holding a human-readable error, and that either end then close the
connection. That message is the handshake-complete message above: CMC sends it at the end of every
exchange, `success: false` with the text of its own error when it failed. The wrapper adds no
message of its own. `TestErrorMessageFromListener` and `TestErrorMessageFromDialer` run each case
below against a real listener and a real dialer, with a hand-made peer that reads the raw frames:
the message is JSON with the version, `success` false and a non-empty `error`, the end returns a
typed refusal and no channel, and no byte follows the message. The peer then writes application
bytes: nothing comes back, no caller of the wrapper holds the connection, and the test waits for the
end of the stream. `TestErrorMessageReceived` tells each end `success: false` after an exchange it
accepted.

| The real end meets | Message the peer receives | Received as an error | Connection closed | The end's refusal |
|---|---|---|---|---|
| a request that is not JSON, or of another version | handshake-complete, `success: false` | yes | yes | `ErrPlainTLS` |
| a request of an unknown mode, or of another mode | handshake-complete, `success: false` | yes | yes | `ErrAttestModeMismatch` |
| a response without the report, or whose report is not one | handshake-complete, `success: false` | yes | yes | `ErrNotAttested` |
| a response that is not JSON | handshake-complete, `success: false`; it races the end's own response (N5, below) | **not always**: yes when the peer has read the end's response before it sends its own, as the hand-made peer of these tests does; otherwise the two messages can arrive mixed, and a frame is then neither message | yes | `ErrNotAttested` |
| a response of another version | handshake-complete, `success: false`; it races the end's own response (N5, below) | **not always**, as for a response that is not JSON | yes | `ErrPlainTLS` |
| a report relayed from another session | handshake-complete, `success: false` | yes | yes | `ErrBindingMismatch` |
| a report with a broken signature, or a `warn` verdict | handshake-complete, `success: false` | yes | yes | `ErrNotAttested` |
| evidence past its validity | handshake-complete, `success: false` | yes | yes | `ErrEvidenceExpired` |
| a refusal by the `PeerVerifier` (the TRAIN check) | handshake-complete, `success: false` | yes | yes | `ErrPeerRejected` |
| the peer's `success: false` after an exchange it accepted | its own message says success | not applicable: it received the error | yes | `ErrNotAttested` |
| its own attester down, in the one-sided mode in which it alone presents a report | a response with `error` and no report; the handshake-complete message says success (N11) | yes, as an error response | after the peer's refusal: listener yes; dialer no, in that one-sided mode (N8, below). A `ModeServer` listener also closes on a peer that claims success | `ErrAttesterUnavailable`: the end saw its own response leave without a report |
| its own attester reachable but failing to produce the report, in mutual mode | a response with `error` and no report, then handshake-complete, `success: false` | yes | yes, also on a peer that claims success | `ErrAttesterUnavailable` |
| a response from the peer that carries an error (the peer's own attester down) | handshake-complete, `success: false`; it races the end's own response and can arrive swapped with it, without it, or interleaved with it (N5, below) | **not always**: swapped or without the response, it is read whole but as the response; interleaved, it cannot be read | yes | `ErrNotAttested` |
| its own attester down in mutual mode, before it sends its request | handshake-complete, `success: false`, sent where the request belongs | **no**: a CMC peer reads it as a request of mutual mode (N6) | yes | `ErrAttesterUnavailable` |
| a peer silent past `HandshakeTimeout` | **none**: the connection is closed | not applicable | yes | `ErrHandshakeTimeout` |
| on a listener, the connection's `ValidUntil` passes before `Accept` takes it, after `success: true` | **none** after `success: true` | not applicable | yes | `ErrHandshakeTimeout` or `ErrEvidenceExpired` |

The last two are tested by `TestErrorMessageSilentCloses`, the timeout at both ends; the own
attester by `TestErrorMessageOwnAttesterDown`, and in mutual mode by
`TestOwnReportFailureRefusesChannel` and, through a gateway in both roles,
`TestOwnReportFailureThroughGateway`; the racing response by
`TestErrorMessageResponseRace`; N6 by `TestCMCFindingN6ErrorBeforeRequest`. The other cases of the
list under [The verification result on the wire](#the-verification-result-on-the-wire) (the binding
export, the deadline reset) cannot be provoked without a seam and are not tested. In every case
neither end keeps a channel and no application data passes, against a peer that follows the
protocol. A peer that claims success after this end's own report failed gets no channel either: the
wrapper refuses at the failing end (N11, mitigated in the wrapper;
[record](evidences/zt70-own-report-2026-12-17/README.md)).

**The dialer owns its connection.** In the mutual mode `Dial` opens the TCP connection itself and
runs CMC's exchange on it through CMC's exported listener (`attestedtls.Listener`), as the wrapper's
`Listener` does. With mutual attestation the side CMC plays changes nothing on the wire: it is read
in one place, `convertAttestMode` (`attestedtls/attestation.go:427-451`), which gives both sides the
same answer, and both sides write their request first and send their response from a goroutine of
their own, so neither waits for the other to speak first. `TestDialerWireUnchanged` reads the
dialer's messages for an honest exchange and four refusals and logs their shape (`WIRE` lines); it
does not run CMC's own `Dial`. The comparison with it was made once, on the commit before the change
and on the change, and is in the [record](evidences/atls-error-message-close-2026-12-08/README.md):
the lines were identical. No test guards it against later drift; `TestMutualBothRunListenerSide`
completes the exchange between two real ends. Owning the connection, the wrapper closes it on every
error and when the handshake deadline ends: CMC's own `Dial` does neither (N8, Finding 2).

Because the dialer runs the component's listener code, a mutual-mode `Dial` that succeeds makes the
component log `Server-side aTLS connection complete` at `Info` (`attestedtls/listener.go:118`),
where CMC's own `Dial` logged `Client-side aTLS connection complete` (`attestedtls/dialer.go:97`).
In the gateway's logs, that line does not tell the two roles apart; the gateway's decision records,
which carry the role, do.

**Time to close.** What bounds it, then what was measured on 8 December 2026 on one workstation
(load average about 11 on 6 CPUs), over loopback, with garbage collection off for the dialer:
observations, not guarantees. Each time runs from the peer's last message (for a silent peer, from
the end's error message) to the end of the stream at the peer. The value for each case is in the
[record](evidences/atls-error-message-close-2026-12-08/README.md).

| End | The peer | Bounded by | Measured |
|---|---|---|---|
| listener, dialer | sends its handshake-complete message | the close in the error path, at once after that message: CMC closes the connection of a failed exchange (`attestedtls/listener.go`, `Accept`), and the wrapper closes it on every error (`internal/atls/listener.go`, `handshake`; `internal/atls/conn.go`, `dialOwned`) | listener 0.1 to 0.9 ms; dialer 0 to 0.6 ms |
| listener, dialer | stays silent after the error message, or after TLS | `HandshakeTimeout`, default 10 s, counted from the start of the handshake (for the dialer, from the start of `Dial`), or the caller's sooner deadline: the wrapper closes the connection when it ends (`context.AfterFunc`). CMC's own 10 s read and write deadline (`attestedtls/listener.go:28,60-67`) is the outer bound | with 1 s set: listener 0.98 to 1.02 s, dialer 0.99 to 1.00 s after the error message, 1.0 s after TLS; with the default: dialer 10.01 s after the start of `Dial` |
| listener, dialer | cannot read on: after an interleaved message it took a length from the middle of a message body (N5) and waits for bytes that never come | `HandshakeTimeout`, as against a silent peer | not measured: the test peer always answers. `TestErrorMessageResponseRace` accepts `ErrHandshakeTimeout` for this case |
| listener | handshaken and not accepted before `ValidUntil` | `ValidUntil` (the expiry timer in `handle`) | 1.0 s with 1 s set |

The dialer's handshake slot (`MaxConcurrentHandshakes`, default 8, one pool for every `Dial` of the
process) is released when CMC returns; on the dialer of a one-sided mode, whose `PeerVerifier` may
outlive the deadline, only once that verifier has returned too. Against a silent peer that is right after the close
(`TestErrorMessageDialerSilentPeerFreesSlot`: a new `Dial` succeeds while the silent peer still
keeps its end open). If CMC is in a call to the local `cmcd` when the deadline ends, the call runs
to its own bound, 10 s (`attestedtls/grpc.go:74,115,237`, `timeoutSec` in
`attestedtls/config.go:47`), so the slot is free at the latest 10 s after the deadline: 20 s after
the start of `Dial` with the defaults. `Dial` itself returns at the deadline in either case. The
result callback, and with it the `PeerVerifier`, runs after that call returns
(`attestedtls/grpc.go:133-135`), with the handshake context, so the 20 s bound holds only if the
`PeerVerifier` returns once that context is cancelled. The connector gateway's verifier does: it
passes the context on to the TRAIN check (`internal/connectorgateway/train.go:174`).

`TestErrorMessageFromDialer`, `TestErrorMessageDialerSilentPeer`, `TestDialerClosesAfterRefusal` and
`TestErrorMessageDialerClosesOnSilentPeer` (the default 10 s) prove the dialer's close with garbage
collection off; `TestErrorMessageListenerSilentPeer` runs the silent variant at the listener.

**The one-sided modes keep the open close.** In `ModeServer` and `ModeClient` the side CMC plays
decides who attests, and the mode travels in the request and must equal the peer's
(`attestedtls/attestation.go:125,143,453-460`), so the listener's side cannot stand in for the
dialer's. `Dial` there keeps CMC's own `Dial`: after a failed attestation it does not close the
connection, which is closed when a garbage collection finalises the socket (N8), and against a peer
silent after the error message nothing closes it but the peer (Finding 2), which then also keeps a
handshake slot. `TestOneSidedDialerKeepsConnection` pins it, and
`TestOneSidedVerifierTimeoutLeavesSocket` the same after a `PeerVerifier` that outlives the deadline,
whose refusal CMC still sends as `success: false`. No gateway uses these modes: the
connector gateway refuses any mode but mutual (`internal/connectorgateway/gateway.go:92`). This open
close is a documented limitation of those modes, not approved and not part of the declared departure
from ZT-33. Their error messages are not part of this limitation: they depart, or not, as in the
mutual mode.

**The response and the error message race (N5).** CMC sends the end's own response from a goroutine
(`attestedtls/attestation.go:174-178`) and waits for it only at line 196. It returns before that
wait in two places: when the peer's response carries an error (`attestation.go:188-190`), and when
it cannot receive the peer's response (`attestation.go:183-186`), which is a read error, a
serialization it does not recognise (`attestation.go:278-281`), a message it cannot unmarshal
(`attestation.go:285-288`) or one of another version (`attestation.go:291-293`). After either
return it writes its handshake-complete message (`attestation.go:240`) while the goroutine may still
be writing the response. Each message is two writes, the length and the payload
(`attestedtls/backend.go:28-53`). A response CMC can read, of its own version and without an error,
passes the wait first: one without the report, or whose report is not one, is refused after line 196
and does not race.

The second return, after a response that cannot be read or is of another version, was found on
17 December 2026, after the first. No test pins it and its outcomes were not counted. The wire tests
above do not show it: their hand-made peer reads the end's response before it sends its own
(`handMadePeer`), so that response is already written when CMC returns. A peer that answers without
reading it first meets the race. Until commit `2ff33bcf` the peer of `TestMalformedResponseRejected`
did so: that test failed intermittently on a response that is not JSON or of another version, with
a frame that is neither message. The test told no more than that: it accepted the two messages in
either order, so it did not show a swapped order, and it could not tell which messages the end sent
whole. Since commit `2ff33bcf` its peer reads the end's response first, so the test no longer meets
the race; the race remains in CMC v0.9.15, and no test pins it. So of the tests named under the
table above, `TestErrorMessageResponseRace` covers the race after a peer's response that carries an
error, and the race after a response that is not JSON or of another version is not pinned by a test.
What follows was measured on the first return only.

`TestErrorMessageResponseRace` drives the first return with a peer that sends its response with an
error at once, as a CMC peer whose own attester fails does, checks that everything the end sends after it is the end's own two messages (the
response possibly cut after a length between 19 bytes and 1 MiB), nothing else, and names the
outcome from the order of those writes. In one run of 300 per end under the race detector
([record](evidences/atls-error-message-race-2026-12-08/README.md); the counts differ from run to
run), the mutual listener and dialer sent their messages in order 40 and 34 times, swapped 218 and
215 times, without the response 38 and 44 times (6 and 7 of them with the response's length alone),
interleaved 4 and 7 times; the `ModeClient` listener 90, 193, 16 (8) and 1 times. The
handshake-complete message was sent whole in all 900 runs; no run left the peer without it. A CMC
peer reads the first frame as the response (`attestation.go:182`) and the second as the
handshake-complete message (`attestation.go:248`). In order, the error message is received as one.
Swapped, or without the response, the peer reads it whole but as the response, whose `error` field
it shares, and refuses with its text (`attestation.go:188-190`). Interleaved, the first frame takes
its length from one message and its body is not that message, so the peer cannot read it
(`attestation.go:278-288`) and does not read the error text; its second read takes a length from
inside a body and waits until the end closes. In every run the end refused `ErrNotAttested`, kept no
channel, sent nothing but its own two messages, so no answer to the application bytes, and closed at
most 11.2 ms after the peer's last message. A peer that waits for bytes that never come and sends no
last message would meet the end's close at its `HandshakeTimeout`. The wrapper never writes these
messages. The `ModeClient` listener's race is the loss seen with a dialer whose own attester is down
(`TestErrorMessageOwnAttesterDown`; however that dialer reads the message, it has seen its own
response leave without a report and refuses `ErrAttesterUnavailable`): the same N5, not a
limitation of the one-sided modes.

**Size.** An error message carries no report. ZT-33's criterion is applied to the whole serialized
message: it is shorter than the report exchanged in the same handshake (the peer's report the end
refused, else the end's own), and where the handshake produced none it stays within
`errorMessageBound`, 512 bytes. Measured with two IPv4 loopback addresses: 166 to 207 bytes for the
refusal of a request, where no report exists yet; 144 to 197 bytes for a refusal after the
responses, against reports of about 4,700 bytes (the end's own) and 8,200 bytes (the peer's); 267
bytes for the response of an end whose attester is down, the longest message without a report. The
bound does not hold for text CMC relays from the peer: an `error` in the peer's response and the
version string of its request are repeated in the message in full, whatever their length
(`TestErrorMessageRelaysPeerText`).

A refusal with no message, an error message that is sometimes not sent, an error before the request
that is not received as one, and the relayed text depart from ZT-33 as written; they are approved by
the project lead on 8 December 2026, as recorded in [specification changes](specifications.md). The
error message sent but swapped with the response, read without the response, or interleaved with it
(N5, above), was found afterwards and is to be confirmed with the deviation text, in every mode; its
second path, after a response that cannot be read or is of another version, was found on
17 December 2026. N5 is not approved, on either path: it is pending. All
of them lie in CMC's messages, which the wrapper uses unmodified and never writes; they are declared
in [specification changes](specifications.md). The close is not among them: both ends close the
connection within the bounds above. The row ZT-33 stays `pending` and gives no result. Its steps are
prepared (`internal/bdd/attested_channel_error_rows_test.go`) and are bound once the row is marked
implemented; they refuse it while a departure has no recorded approval, today N5 and N11. For N11 a
correction in the wrapper is accepted by the project lead on branch `dec/zt70-own-report` (commit
`83d4837a`): the wrapper refuses at the failing end, so a peer that claims success gets no channel.
It is not yet integrated in this branch, where that peer still gets a channel, and the departure
N11 remains without approval. A strict run of earlier steps while it was implemented is
[recorded](evidences/bdd-zt-033-2026-12-08/README.md).

## Refusals

Each refusal matches exactly one sentinel and states its reason in words. `Decided from` tells how
the wrapper reaches the decision today; it is not part of the freeze.

| Sentinel | Meaning | Decided from |
|---|---|---|
| `ErrNotAttested` | The peer's attestation did not verify as `success`: failed verification, `warn`, no result, a result for another peer, or the peer reported that it could not verify this end | wrapper verdict rules; CMC result; CMC error text |
| `ErrBindingMismatch` | The peer's report is not bound to this TLS session (for example relayed from another session) | CMC result: freshness check failed (error code `Freshness`) |
| `ErrEvidenceExpired` | The peer's evidence is past its validity | CMC result: metadata validity check `Expired`; wrapper check at return time and before `Accept` delivers |
| `ErrIdentityMismatch` | The peer's certificate is untrusted, lacks the expected identity or uses a key outside the crypto baseline; or the peer refused this end's certificate | wrapper TLS verification; TLS alert text |
| `ErrPlainTLS` | The peer does not speak attested TLS 1.3: no TLS at all, TLS 1.2 or older, or a malformed first attestation message | TLS error text; CMC error text |
| `ErrPeerAborted` | The peer completed TLS 1.3 with a valid zone certificate and left before the attestation exchange completed. Typically its attester is down. A TLS 1.3 client that holds a zone certificate and never speaks attestation looks the same | CMC error text of the final handshake exchange, with no attestation result on this end |
| `ErrAttestModeMismatch` | The peer requested an attestation mode other than this end's `Mode` (mutual unless set) | CMC error text |
| `ErrAttesterUnavailable` | This zone's `cmcd` could not be reached or failed, or produced no report for this end | CMC error text (gRPC / in-process backend); this end's own response, seen to carry no report |
| `ErrHandshakeTimeout` | The handshake did not end within the caller's deadline or `HandshakeTimeout`, or, for `Dial`, no handshake slot became free in time | wrapper deadline; `i/o timeout` from CMC; a channel lifetime that ended before `Accept` took the connection |
| `ErrPeerRejected` | The `PeerVerifier` refused the attested peer. Its error is wrapped and stays inspectable | wrapper |
| `ErrPeerUnreachable` | No TCP connection to the peer. This is a transport failure, not a refusal | dial error text |
| `ErrConfig` | Invalid configuration; no connection was attempted | wrapper validation |

One sentinel is not a refusal. It reports the loss of a channel that was established:

| Sentinel | Meaning | Decided from |
|---|---|---|
| `ErrChannelLost` | A `Read` or `Write` on an established channel failed with an error other than `io.EOF` or a timeout: a connection reset, a broken pipe, a TLS alert, or use of a channel this end closed. The error wraps the cause, so `errors.Is` against the transport error still holds | the error of the TLS connection |

A peer that closes the channel, and a peer whose process is killed, both surface as `io.EOF`,
not as `ErrChannelLost`: see [Errors of an established channel](#errors-of-an-established-channel).

### Peers that do not attest: which sentinel

The negative scenarios of the attested channel map to the sentinels as follows, seen from the
listener:

| The client | Refused with |
|---|---|
| speaks TLS 1.2 or older, or no TLS | `ErrPlainTLS` |
| speaks TLS 1.3 without a zone certificate, or with one that is untrusted or names another identity | `ErrIdentityMismatch` |
| speaks TLS 1.3 with a valid zone certificate and does not complete the attestation exchange | `ErrPeerAborted` |
| speaks TLS 1.3 with a valid zone certificate and sends a malformed first attestation message | `ErrPlainTLS` |
| completes the exchange with a report that does not verify | `ErrNotAttested`, `ErrBindingMismatch` or `ErrEvidenceExpired` |

The classifier checks its sources in this order: the wrapper's own deadline, its identity check,
the typed error codes of this connection's attestation result, then the text of CMC's error. CMC
reports errors as plain text. Every text pattern the classifier relies on is pinned by a test
against the CMC v0.9.15 source. An upgrade that rewords an error therefore fails the build instead
of silently changing a refusal. Text that CMC relays from the peer never counts as a local
attester, TLS or timeout failure. No CMC error type leaves the wrapper; CMC causes are reduced to
their text.

## Lifetime

`ValidUntil` is the earlier of `AttestedAt + ChannelLifetime` and the validity end of the peer's
evidence. For a peer this end does not attest (`VerdictNotAttested`) it is the moment its handshake
finished plus `ChannelLifetime`. TLS 1.3 does not renegotiate, so evidence never refreshes on a live channel. The owner of
the channel must re-establish it before `ValidUntil`. The default lifetime of 15 minutes matches
the channel rotation.

`Accept` never delivers a connection whose `ValidUntil` has passed. A handshaken connection that no
`Accept` call takes by its `ValidUntil` is closed by the listener, and the next `Accept` reports a
refusal attributed to that peer: `ErrEvidenceExpired` when the evidence validity end set
`ValidUntil`, `ErrHandshakeTimeout` when the channel lifetime did. `Accept` checks `ValidUntil`
again when it takes a connection. A channel that `Dial` or `Accept` has returned is still not
closed at `ValidUntil`; that stays with its owner.

The evidence validity end is the earliest of:

- the `Validity.NotAfter` of the peer's signed metadata (image description, manifests, company
  description);
- the certificates that signed that metadata;
- certificates that signed the evidence itself.

sw-driver evidence is signed with a bare key and has no certificate.

## Concurrency and timeouts

- A listener handshakes each incoming connection in its own goroutine, so one slow peer does not
  delay the others.
- At most `MaxConcurrentHandshakes` handshakes run at once per listener, and at most that many
  across all `Dial` calls of the process.
- The handshake slot and the handshake deadline cover the whole handshake: TLS, the attestation
  exchange, the verdict rules, the `PeerVerifier` and the channel binding. A `PeerVerifier` therefore
  never runs more often at once than the cap allows. It runs inside CMC's attestation exchange,
  before the handshake-complete message, so its refusal reaches the peer there as `success: false`.
  When the deadline passes while it runs, the handshake is refused with `ErrHandshakeTimeout`, also
  when the verifier ignores its context and accepts the peer later. The listener and the mutual
  dialer close the connection at the deadline, with no message (the handshake timeout of the
  declared departure from ZT-33). The dialer of a one-sided mode goes through CMC's own `Dial` and
  holds no connection it could close: it stops waiting for the verifier at the deadline, so CMC
  tells the server `success: false` then and the server closes the connection; the dialer's own
  socket is left to a garbage collection, as after any failed attestation on that path (N8). The
  slot stays taken until the verifier returns. CMC's listener gives the exchange a fixed 10 s read
  and write deadline from its start, on the listener, on the mutual dialer, and for a one-sided
  dialer on the server it talks to. A `PeerVerifier` that takes longer than 10 s fails the handshake
  on a listener and in the mutual mode, whatever `HandshakeTimeout` says. On a dialer in
  `ModeServer` with a `HandshakeTimeout` above 10 s, `Dial` may fail, or may return a connection the
  server has already closed. A successful `Dial` there means the server's identity and attestation
  were verified, not that the server accepted the session: only an answer from the application shows
  that.
- A listener takes a handshake slot before it accepts a TCP connection. While every slot is busy it
  stops accepting, and further connections wait in the operating system's backlog: the process
  holds no goroutine, descriptor or timer for them, so the cap bounds what incoming connections
  cost the listener. A connection's `HandshakeTimeout` starts when the listener accepts it, not
  while it waits in the backlog. A connection keeps its slot until `Accept` takes it or the
  listener closes it, at the latest at its `ValidUntil`, so a caller that stops calling `Accept`
  also stops the listener accepting.
- A `Dial` call waits for a slot up to its deadline and is then refused with
  `ErrHandshakeTimeout`; the listener never refuses for want of a slot.
- `Dial` returns within the context deadline or `HandshakeTimeout`, whichever is sooner, peer
  verification included. If CMC is still blocked in the peer exchange at that point, the
  connection it returns later is closed; a `PeerVerifier` still running then can only end in a
  refusal, sent to the peer at the deadline as described above. The goroutine keeps its handshake
  slot until CMC and the verifier have
  returned, so stalled peers and slow verifiers cannot exceed the cap.
- The listener closes a connection whose handshake outlives `HandshakeTimeout`.

## Errors of an established channel

After `Dial` or `Accept` has returned a channel, `Read` and `Write` behave as follows.

| What `Read` or `Write` returns | When | Form |
|---|---|---|
| `io.EOF` | The peer closed the channel, or its process died and its kernel closed the connection | as the connection returns it, not wrapped: `err == io.EOF` holds |
| a timeout error | A deadline the caller set has expired | as the connection returns it, not wrapped: it is a `net.Error` with `Timeout() == true` and matches `os.ErrDeadlineExceeded` |
| `ErrChannelLost` | Any other error: connection reset, broken pipe, TLS alert sent or received, use of a channel this end closed | an `*atls.Error` that wraps the cause; `errors.Is(err, syscall.ECONNRESET)`, `errors.Is(err, net.ErrClosed)` and the like still hold |

Standard-library consumers therefore keep working: `io.Copy`, `io.ReadAll` and `bufio` end on the
raw `io.EOF`, and a heartbeat built on read deadlines sees the raw timeout.

Limits, stated plainly:

- **`ErrChannelLost` does not cover the common crash.** A peer killed with `SIGKILL` surfaces as
  `io.EOF`, exactly as an orderly close does: Go reports an end of stream at a record boundary as
  `io.EOF` whether or not the peer sent its closing alert. The sentinel covers resets, broken
  pipes and TLS alerts. A crash and a close cannot be told apart by the error value.
- **A read deadline leaves the channel usable.** After the timeout the caller can clear or move
  the deadline and go on.
- **A write deadline that expires breaks the channel.** `crypto/tls` leaves the session corrupt
  after a write timed out; every later `Write` fails with the same timeout error. The channel must
  be discarded and a new one opened.

## Stability

The interface is frozen at **v1** (commit `876f9d3`, 2026-10-05).

### What is frozen

- **The exported surface.** Every exported identifier of `internal/atls` and its signature:
  functions, methods, types, struct fields, constants and sentinels, as listed in
  `internal/atls/api_v1.txt`.
- **The sentinel set and the meaning of each sentinel**, as the two tables under
  [Refusals](#refusals) state them, and the rule that a refusal matches exactly one sentinel.
- **The fail-closed guarantees** of
  [What a returned channel guarantees](#what-a-returned-channel-guarantees-fail-closed).
- **The defaults:** handshake timeout 10 s, channel lifetime 15 min, 8 concurrent handshakes.
- **The errors of an established channel**, as the section above states them.

### What is not frozen

- **Error texts.** The text of a sentinel, `Reason`, the text of the cause and the result of
  `Error()` may change. Match with `errors.Is`, never on text.
- **Internals.** Unexported identifiers, the classifier and its text patterns, the `Decided from`
  column, and the test-only packages `internal/atls/atlstest` and `internal/atls/internal/...`.
- **The CMC version.** The pin to v0.9.15 may move; the interface hides it. The limitations
  listed under [Known CMC v0.9.15 limitations](#known-cmc-v0915-limitations) describe that
  version.

### Errors that are not `*atls.Error`

Not every error this package returns is an `*atls.Error`:

| From | Error | Meaning |
|---|---|---|
| `Listen` | the error of package `net`, wrapped | the address could not be opened. An invalid `Config` is an `*atls.Error` matching `ErrConfig` |
| `Accept` | `ctx.Err()` | the caller's context ended before a channel or a refusal was ready |
| `Accept` | `net.ErrClosed` | the listener was closed |
| `Read`, `Write` | `io.EOF` | the peer closed the channel or died |
| `Read`, `Write` | a timeout error | a deadline of the caller expired |

Everything else `Dial`, `Accept`, `Read` and `Write` return is an `*atls.Error` matching exactly
one sentinel.

### Change policy

- **A difference is detected by the build.** `TestExportedAPIFrozen` regenerates the listing of
  the exported API and fails when it differs from `internal/atls/api_v1.txt`, naming each line
  that differs.
- **An additive change** — a new function, method, field, sentinel or constant — updates the
  listing and this document in the same change. It does not need agreement, and it does not
  change the version: the interface stays v1.
- **A removal, a changed signature, a changed default or a changed meaning of a sentinel** needs
  agreement under the interface-freeze process before it is made, and is recorded here with the
  commit and the date.
- **Recorded changes.**
    - 2026-11-18, the attestation modes of ZT-29: `Mode`, `ModeMutual`, `ModeServer`, `ModeClient`,
      `Mode.String`, `Config.Mode` and `VerdictNotAttested` are added. The default stays mutual,
      and for a `Config` that does not set `Mode` nothing changes. With another mode, guarantee 3
      refers to the configured mode, guarantees 4 to 6 hold only on the end that attests its peer,
      `ErrAttestModeMismatch` refers to the configured mode rather than to mutual, and a
      `PeerVerifier` on an end that does not attest its peer is a configuration error. These are
      changes of meaning, agreed by the Project Leader on 2026-11-18 (commit `fcf5381`).
- **The listing is never updated alone.** A failing guard is resolved by deciding the change and
  updating the listing together with this document, not by regenerating the listing to make the
  test pass.

### Peer identity

`ExpectedPeerIdentity` names the one peer a channel accepts. The rules:

- **Recommended form: a URI SAN `spiffe://<zone trust domain>/<name>`**, for example
  `spiffe://zone-b.example/gateway`. A value that contains `://` is compared with the URI SANs of
  the peer's leaf certificate.
- **A DNS SAN is accepted.** A value without `://` is compared with the DNS SANs, ignoring case.
- **The match is exact.** The whole value must equal one SAN. There are no wildcards: a
  certificate for `*.zone-b.example` does not match `gateway.zone-b.example`.
- **IP SANs and the common name are never used.** Neither is the host name the peer was dialled
  at.
- One channel expects one identity. `Peer().Identity` reports it.

### Liveness is the caller's

- **The wrapper sends no keep-alives and no heartbeats** and sets no deadline on a returned
  channel. A peer that is frozen, or unreachable behind a partition, is invisible until the
  caller's own traffic shows it. The caller detects it with an application heartbeat and a read
  deadline; the read timeout arrives unwrapped and leaves the channel usable.
- **A write deadline that expires makes the channel unusable** (see above). A caller that bounds
  its writes must discard the channel after a write timeout.
- **The wrapper does not close a returned channel at `ValidUntil`.** It reports the time; the
  owner of the channel re-establishes it before then and closes the old one. Only a connection
  that no `Accept` call has taken yet is closed at its `ValidUntil` (see [Lifetime](#lifetime)).
- **Losing this zone's `cmcd` is silent on open channels.** The attester is needed only during a
  handshake, so the loss shows at the next handshake as `ErrAttesterUnavailable`. `cmcd` v0.9.15
  has no health endpoint, and this interface offers no attester check; a check is a possible
  additive change.

### Handshake queue

Handshakes beyond `MaxConcurrentHandshakes` wait for a free slot.

- **`Dial`:** the wait and the handshake share one budget. A call that has waited and handshaken
  for `HandshakeTimeout` in total, or until the caller's context ends if sooner, is refused with
  `ErrHandshakeTimeout`. There is no separate queue timeout.
- **Listener:** incoming connections wait in the operating system's backlog, which the listener
  does not read while every slot is busy. Its length is the kernel's limit for the listening
  socket, not a `Config` field. Connections that wait there are not refused by the wrapper. Their
  handshake budget of `HandshakeTimeout` starts when the listener accepts them. A peer that fills
  every slot with silent connections delays the others by at most one handshake timeout per
  batch of slots.

## Attester selection and builds

Production code sets `CmcdAddr` and attests through the zone's `cmcd`. The in-process CMC cannot be
selected from production code:

- the Config field that selects it is unexported;
- the hook that sets it lives in a package Go's internal-package rule restricts to
  `internal/atls/...`;
- `internal/atls/atlstest` panics outside a test binary, and `depguard` refuses it in non-test
  files.

CMC's default build links every TEE driver, and the SGX driver needs cgo. A binary built with
`CGO_ENABLED=0` must use the build tags `nodefaults,grpc`. They keep only the gRPC attester and
drop the in-process backend and the TEE drivers from the binary.

## Session loss: what each end observes

The session-loss proof (`scripts/atls-probe/prove-session-loss.sh`) runs two probe processes over this
interface, each with the real `cmcd` of its zone, and takes one thing away at a time. Its findings
are in
[reconnect-findings.md](evidences/cmc-atls-channel-binding/session-loss/reconnect-findings.md).
The run recorded there is local (one machine, loopback); a run on the target cluster is pending.

| What happens | What the surviving end gets | Refusal sentinel |
|---|---|---|
| The peer process is killed while the channel is open | The next `Read` returns `io.EOF` within milliseconds | none — `io.EOF`, unwrapped |
| This zone's `cmcd` is killed while the channel is open | Nothing. The channel keeps working; the attester is needed only during a handshake | none |
| A handshake while this zone's `cmcd` is down, or dies during the handshake | The handshake is refused within milliseconds | `ErrAttesterUnavailable` |
| A handshake while the *peer's* `cmcd` is down, or dies during the handshake | The handshake is refused: "the peer left without completing the attestation exchange" | `ErrPeerAborted` |
| The peer process is frozen (half-open channel) | No error within 15 s. Writes keep succeeding, reads wait. Only the missing heartbeats of the application show it. After the peer runs again the channel continues | none |
| A new handshake towards a frozen peer | The handshake is refused after `HandshakeTimeout` | `ErrHandshakeTimeout` |
| A new handshake towards a peer that is down | The handshake is refused at once | `ErrPeerUnreachable` |

In every scenario a new channel could be opened as soon as the missing process was back.

### What v1 decided for each error surface

The session-loss proof showed five error surfaces the draft interface did not express. v1 settles
each one:

| # | Error surface | Decision in v1 | Where |
|---|---|---|---|
| 1 | The loss of an established channel had no sentinel: `Read` and `Write` returned the errors of `crypto/tls` and `net` as they were | **Sentinel added, in part.** `ErrChannelLost` wraps every `Read` and `Write` error except `io.EOF` and timeouts. A killed peer still surfaces as `io.EOF`, like an orderly close; the two cannot be told apart | [Errors of an established channel](#errors-of-an-established-channel) |
| 2 | A half-open channel is not detected: a frozen peer raises no error, and TCP keep-alive does not show it because the kernel of a frozen process still acknowledges | **Left to the caller.** The wrapper sends no heartbeat and sets no deadline. The caller runs an application heartbeat with a read deadline. A network partition, where the peer's kernel is unreachable too, was not part of the run | [Liveness is the caller's](#liveness-is-the-callers) |
| 3 | A peer whose attester is unavailable was reported as `ErrPlainTLS`, which reads as "this peer does not speak attested TLS" | **Sentinel added.** `ErrPeerAborted` names a peer that completed TLS 1.3 with a valid zone certificate and left before the attestation exchange completed. CMC hides the peer's cause (limitation N7), so a peer with a zone certificate that never attests gets the same sentinel. The end whose own `cmcd` is down still gets `ErrAttesterUnavailable` | [Refusals](#refusals) |
| 4 | Losing the local `cmcd` is silent until the next handshake: with a rotation every 15 minutes it is first noticed when the rotation fails, while the old channel stays usable until its `ValidUntil` | **Documented only.** Noticing it earlier is a health check on `cmcd`, which v0.9.15 does not offer and this interface does not add. An attester check is a possible additive change | [Liveness is the caller's](#liveness-is-the-callers) |
| 5 | A refusal returned by `Accept` did not identify the peer | **Field added.** `Error.Peer` carries the transport address of the refused connection on every refusal `Accept` returns | [Interface](#interface) |

## Known CMC v0.9.15 limitations

The wrapper is built around the following behaviour of CMC v0.9.15. Findings marked *tested* are
pinned by regression tests in `internal/atls`, which drive CMC directly. If CMC changes, those tests
fail and the entry must be revisited.

| # | Behaviour | Effect without the wrapper | Mitigation in the wrapper | Residual |
|---|---|---|---|---|
| 1 | The listener sets a 10 s read/write deadline for the handshake and never clears it (*tested*) | Accepted connections fail their first read after 10 s | Deadline cleared after a successful handshake | none |
| 2 | The client bounds only TCP connect and TLS; the attestation phase has no deadline (*tested*) | `Dial` blocks indefinitely against a silent server | In the mutual mode `Dial` does not use CMC's client: it owns the connection and closes it at `HandshakeTimeout` ([the dialer owns its connection](#the-error-message-on-the-wire)). In the one-sided modes `Dial` is bounded by context and `HandshakeTimeout` | one-sided modes only: the abandoned goroutine and socket live until the peer or keep-alive ends them, and keep a handshake slot |
| 3 | `Accept` runs TLS and attestation inline | One slow client blocks all other accepts | One goroutine per connection | none |
| 4 | The result callback fires inside verification, on failure too, and before `Accept`/`Dial` return; `warn` counts as success; some failure paths produce no callback (*tested*) | Callers may trust a result of a failed handshake, or a `warn` | A result is trusted only after a handshake that returned without error; `warn` is a refusal; on an end that attests its peer a missing result is a refusal and exactly one callback is accepted, on an end that does not, any callback is a refusal | none |
| N1 | When the peer answers with an error, one goroutine per handshake blocks forever (*tested*) | Goroutine growth under repeated failing handshakes | None in the wrapper: the goroutine outlives the handshake, so the handshake cap does not bound it. Mutual TLS limits who can reach this phase to holders of a zone certificate | leaked goroutines accumulate, one per such handshake; upstream fix needed |
| N2 | Resource-exhaustion class issue in the attestation message framing, triggerable by a peer | Memory pressure from a single connection | Mutual TLS gates the phase; the handshake cap bounds concurrency; pod memory limits | not fixable in the wrapper (CMC requires the concrete TLS connection type). Details are withheld until coordinated disclosure with the contracting authority |
| N3 | Channel binding reads only `tls.Config.Certificates[0]` | A dynamic or second certificate breaks the binding | Exactly one static certificate required; certificate callbacks refused (`ErrConfig`) | none |
| N4 | The in-process backend re-initialises process-global TEE drivers on every call, without a lock; the sw driver also writes state per report (*tested*) | Data races; with two zones in one process, a report can mix one zone's key and the other's signature, and its peer refuses it | In-process backend is test-only. Test fixtures share one sw key across the zones of one PKI. Every test zone's stand-in `cmcd` attests with a private sw driver and serialises its own report generation, so it is isolated from the global driver and only the in-process backend shares it; concurrency tests use the gRPC path | a `cmcd` serving concurrent sw-driver reports races internally. This concerns mock evidence only |
| N5 | Where CMC returns before its own response is sent, the response and the handshake-complete message are written concurrently, in every mode. It does so on two paths (`attestedtls/attestation.go`; the wait is at line 196): when the peer's response carries an error (lines 188-190), where they arrive in order, swapped, without the response, or interleaved (*tested*: `TestErrorMessageResponseRace`, [record](evidences/atls-error-message-race-2026-12-08/README.md)); and when the peer's response cannot be read or is of another version (lines 183-186), found on 17 December 2026 (source reading; no test pins it; until commit `2ff33bcf` `TestMalformedResponseRejected` failed intermittently on it, and since that commit its peer reads the end's response first, so the test no longer exercises the race, which remains in CMC v0.9.15) | A swapped message, or one without the response, is read whole but as the response; an interleaved one cannot be read, and the peer waits until the end closes | The end refuses, keeps no channel and closes at once after the peer's message, or at `HandshakeTimeout`; the swapped, response-less and interleaved messages depart from ZT-33, pending on both paths, to be confirmed with the deviation text | upstream fix needed |
| N6 | Attestation messages carry no type. When one side fails before sending its request, the other side parses its handshake-complete message as the request (*tested*: `TestCMCFindingN6ErrorBeforeRequest`, a dialer whose attester is unreachable; the listener reads its failure as a request of mutual mode and produces a report for it) | The protocol desynchronises until CMC's 10 s deadline | `HandshakeTimeout` bounds the listener side | the peer does not receive the failure as an error (ZT-33, [declared](specifications.md)); none beyond the timeout otherwise |
| N7 | CMC returns the real handshake error only when the handshake-complete exchange succeeds | A peer that leaves early hides the cause (for example a peer whose attester is down, or a plain-TLS peer) | Complete-stage failure without an attestation result on this side is reported as `ErrPeerAborted`; with a result, as `ErrNotAttested` | the precise cause is lost for peers that leave early |
| N8 | CMC's client does not close the TLS connection when attestation fails (*tested*: `TestCMCFindingN8DialerKeepsConnection` on CMC's `Dial`; with garbage collection off the peer sees no close after it returned, a forced collection closes it) | Socket held until garbage collection | In the mutual mode `Dial` does not use CMC's client and closes the connection itself (`TestDialerClosesAfterRefusal`, `TestErrorMessageFromDialer`). The one-sided modes keep it (`TestOneSidedDialerKeepsConnection`): a documented limitation of those modes, not approved; no gateway uses them | one-sided modes only; upstream fix needed |
| N10 | In a one-sided mode, the end that does not verify parses a report it did not ask for and ignores it (*tested*) | A peer can send a report, and its size, where the mode asks for none | The report is never verified or reported; the peer stays `VerdictNotAttested` | not refusable in the wrapper, which does not see the messages |
| N11 | When this end's own report cannot be produced, CMC writes the error only into the response to the peer and completes locally on the peer's success (*tested*); this holds in mutual mode too | An honest peer refuses and the channel fails at both ends; a peer that claims success anyway gets a channel without this end's evidence | **Mitigated in the wrapper**; CMC is unchanged. The wrapper sees its own response as CMC marshals it and returns no channel unless it carried a report (`ErrAttesterUnavailable`), then closes the connection. In mutual mode it refuses before CMC's handshake-complete message, which then says `success: false` (*tested* at both ends and through a gateway in both roles, [record](evidences/zt70-own-report-2026-12-17/README.md)) | In the one-sided modes the failing end still sends `success: true` before the wrapper closes the connection (*tested* for the `ModeServer` listener). The in-process backend, which only tests can select, is not observed and so not covered. An upstream fix is needed for CMC to state its own failure |
| N9 | A failed TLS dial dereferences the certificate's parsed leaf without a nil check (code reading) | A certificate without a parsed leaf panics the dialing goroutine | The wrapper always sets the parsed leaf | none |

Findings 1 to 4 and N1 were first established by reading the code; the regression tests confirmed
all five. N4 to N7 were found while testing the wrapper. N4 surfaced as an intermittent refusal of
a gRPC handshake while another test drove the in-process backend; a regression test re-initialises
CMC in a loop during a few hundred handshakes through a stand-in `cmcd` and refuses none.
