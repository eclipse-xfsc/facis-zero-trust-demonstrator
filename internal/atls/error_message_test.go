package atls_test

// ZT-33 on the wire: what each end of the attested channel tells its peer when the attestation
// exchange fails, whether the peer can read it, and whether anything follows it. The messages are
// CMC's own (attestedtls v0.9.15, attestation.go: aTlsHandshakeComplete); the wrapper only decides
// their content through the result callback. Each test drives a real end (the wrapper's Listener
// or Dial) against a hand-made peer that reads the raw frames.
//
// Existing tests that already assert part of an error case, and what the tests here add:
//
//   - TestMalformedRequestDoesNotAdvance (modes_test.go): the listener answers a request that is
//     not JSON, of another version, of an unknown mode or asking for no attestation with
//     success false and an error. Added here: the same requests against a real dialer, the raw
//     message checked as JSON with its version, the typed refusal, the nothing-follows read and
//     the size.
//   - TestMalformedResponseRejected (modes_test.go): the listener answers a response that is not
//     JSON, of another version, without the report or with one that is not a report with success
//     false and an error. Added here: the dialer side, the typed refusal, the nothing-follows read
//     and the size.
//   - TestRelayedReportRefused, TestReportWithInvalidSignatureRefused (behaviour_test.go): the
//     listener refuses those reports with its typed refusal and closes. Added here: the message
//     the peer receives, from both ends, with its size.
//   - TestListenerVerdictOnTheWire, TestDialerVerdictOnTheWire (verdict_test.go): success false
//     and an error for a warn verdict, expired evidence and a peer verifier's refusal. Added here:
//     the nothing-follows read and the size, for the same cases.
//   - TestOneSidedModeLimitations, "own attester down" (modes_test.go, N11): a listener in
//     ModeServer whose attester is down, against a real dialer and against a peer claiming
//     success, which the wrapper refuses. Added here: the dialer in ModeClient, its raw response,
//     and a peer that refuses. The mutual mode is in own_report_test.go.
//   - TestAttesterUnavailable, TestNoResultBeforeFailure (behaviour_test.go): an end whose own
//     attester is down in mutual mode is refused at both ends. Added here: what goes on the wire
//     (N6, TestCMCFindingN6ErrorBeforeRequest).
//   - TestCMCFindingN1GoroutineLeakOnPeerError (libapi_test.go): a dialer fails on a response
//     carrying an error. Added here: that the text is repeated to the peer without a bound.
//   - TestPendingConnectionExpires, "channel lifetime ends first" (bounds_test.go): the refusal
//     when the lifetime ends before Accept. Added here: what the peer saw on the wire.
//   - classify_test.go, regression_test.go: the refusal's sentinel from CMC's text; no wire.

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	ar "github.com/Fraunhofer-AISEC/cmc/attestationreport"
	"github.com/Fraunhofer-AISEC/cmc/attestedtls"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/atlstest"
)

// errorMessageBound is the size limit of an error message where its handshake produced no
// attestation report to compare it with (ZT-33's size criterion). The longest such message of
// CMC v0.9.15 measured by these tests is the response of an end whose own attester is down, 267
// bytes with two IPv4 loopback addresses and the attester's; the bound leaves room for IPv6
// addresses in their place.
//
// Sizes measured on 2026-12-08 (go test -v), at both ends alike: a refusal of a request 166 to 207
// bytes, with no report; a refusal of a response 144 to 197 bytes, against the end's own report
// of about 4,700 bytes; a refusal of a report or of the verdict on it 144 bytes, against the peer's
// report of about 8,200 bytes; the response of an end whose own attester is down 267 bytes.
const errorMessageBound = 512

// wireWait bounds every read of a hand-made peer that expects a message or the end of the stream.
const wireWait = 10 * time.Second

// quietWait is how long a hand-made peer listens for anything after the last message, where the
// real end is not expected to close the connection (a dialer in a one-sided mode, N8).
const quietWait = 300 * time.Millisecond

// readFrame reads one attested-TLS frame with a deadline. It never touches a testing.T, so a
// hand-made server may call it from its own goroutine.
func readFrame(c net.Conn) ([]byte, error) {
	_ = c.SetReadDeadline(time.Now().Add(wireWait))
	return attestedtls.Read(c)
}

func writeMsg(c net.Conn, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return attestedtls.Write(data, c)
}

// afterLast reads whatever the real end sends after the hand-made peer's last message, for at
// most wait: the bytes read, and whether the stream ended (end of stream or reset, not a timeout).
func afterLast(c net.Conn, wait time.Duration) (data []byte, closed bool) {
	_ = c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		data = append(data, buf[:n]...)
		if err != nil {
			var ne net.Error
			return data, !errors.As(err, &ne) || !ne.Timeout()
		}
	}
}

// errorCase is one way the attestation exchange fails at the real end.
type errorCase struct {
	name string
	// request, when set, is what the hand-made peer sends instead of its request.
	request []byte
	// response, when set, builds what the hand-made peer sends instead of its honest response.
	response func(t *testing.T, c *tls.Conn, peer *atlstest.Zone) []byte
	// config adjusts the real end's configuration: the end's own refusals.
	config func(atls.Config) atls.Config
	// peerReport: the hand-made peer's response carries a report of the peer, the one the size
	// of the error message is compared with. Otherwise the real end's own report is, if it sent one.
	peerReport bool
	// want is the real end's refusal.
	want error
}

func mutualRequest() []byte {
	b, _ := json.Marshal(attestedtls.AtlsHandshakeRequest{Version: atlsVersion, Attest: attestedtls.Attest_Mutual})
	return b
}

func ownReport(t *testing.T, c *tls.Conn, peer *atlstest.Zone) []byte {
	return peer.Report(t, bindNonce(exporter(t, c), peer.Cert.Certificate[0]))
}

func responseWith(report []byte) []byte {
	b, _ := json.Marshal(attestedtls.AtlsHandshakeResponse{Version: atlsVersion, Report: report})
	return b
}

func fixedResponse(raw string) func(*testing.T, *tls.Conn, *atlstest.Zone) []byte {
	return func(*testing.T, *tls.Conn, *atlstest.Zone) []byte { return []byte(raw) }
}

// errorCases are the failures of the exchange that end with an error message from the real end.
// The verdict cases of verdict_test.go that refuse the peer are appended in init.
var errorCases = []errorCase{
	{name: "request not JSON", request: []byte("GET / HTTP/1.1\r\nHost: zone-b\r\n\r\n"), want: atls.ErrPlainTLS},
	{name: "request of another version", request: []byte(`{"version":"0.0.1","attest":0}`), want: atls.ErrPlainTLS},
	{name: "request of an unknown mode", request: []byte(`{"version":"` + atlsVersion + `","attest":7}`), want: atls.ErrAttestModeMismatch},
	{name: "request of another mode", request: []byte(`{"version":"` + atlsVersion + `","attest":2}`), want: atls.ErrAttestModeMismatch},
	{name: "response not JSON", response: fixedResponse("not an attestation response"), want: atls.ErrNotAttested},
	{name: "response of another version", response: fixedResponse(`{"version":"0.0.1","report":"` + base64.StdEncoding.EncodeToString([]byte("{}")) + `"}`), want: atls.ErrPlainTLS},
	{name: "response without the report", response: fixedResponse(`{"version":"` + atlsVersion + `"}`), want: atls.ErrNotAttested},
	{name: "report that is not a report", response: fixedResponse(`{"version":"` + atlsVersion + `","report":"` + base64.StdEncoding.EncodeToString([]byte("garbage")) + `"}`), want: atls.ErrNotAttested},
	{name: "report relayed from another session", peerReport: true, want: atls.ErrBindingMismatch,
		response: func(t *testing.T, _ *tls.Conn, peer *atlstest.Zone) []byte {
			other := make([]byte, 32)
			_, _ = rand.Read(other)
			return responseWith(peer.Report(t, bindNonce(other, peer.Cert.Certificate[0])))
		}},
	{name: "report with a broken signature", peerReport: true, want: atls.ErrNotAttested,
		response: func(t *testing.T, c *tls.Conn, peer *atlstest.Zone) []byte {
			return responseWith(withBrokenSignature(t, ownReport(t, c, peer)))
		}},
}

func init() {
	for _, v := range verdictCases {
		if v.want != nil {
			errorCases = append(errorCases, errorCase{name: v.name, config: v.config, peerReport: true, want: v.want})
		}
	}
}

// wire is what a hand-made peer saw of one handshake with a real end.
type wire struct {
	response []byte // the real end's response, nil when it sent none
	complete []byte // the real end's handshake-complete message
	peerResp []byte // the response the hand-made peer sent
	after    []byte // bytes the real end sent after the hand-made peer's last message
	closed   bool   // the real end's side of the stream ended within the wait
	// closeIn is the time from the hand-made peer's last message (or, for a silent peer, from the
	// real end's error message) to the end of the stream, when it ended within the wait.
	closeIn time.Duration
	conn    *tls.Conn // the hand-made server's connection, open, for the dialer's close
	err     error     // the exchange broke off
}

// appData is what a hand-made peer that answers writes after its last message: application bytes,
// which the real end must neither read nor answer once it has refused the channel.
var appData = []byte("GET /after-the-error HTTP/1.1\r\nHost: zone-b\r\n\r\n")

// silentTimeout is the real end's HandshakeTimeout in the tests where the hand-made peer stays
// silent after the real end's error message.
const silentTimeout = time.Second

// closeSlack is how much later than its bound a close may be observed on a loaded host.
const closeSlack = 5 * time.Second

// handMadePeer runs one attestation exchange in mutual mode against a real end on c, with the
// fault of tc, and answers the real end's handshake-complete message with complete. Both ends of
// the protocol send their request first, so the order is the same against a listener and a
// dialer. The real end's response is read before the hand-made one is sent: on the paths where
// CMC returns early it writes its response and its handshake-complete message concurrently, and
// the frames could interleave (N5). A peer that answers then writes application bytes; a silent
// one sends nothing after the real end's handshake-complete message.
func handMadePeer(t *testing.T, c *tls.Conn, peer *atlstest.Zone, tc errorCase, complete attestedtls.AtlsHandshakeComplete, silent bool, wait time.Duration) (w wire) {
	if _, w.err = readFrame(c); w.err != nil { // the real end's request
		return w
	}
	req := tc.request
	if req == nil {
		req = mutualRequest()
	}
	if w.err = attestedtls.Write(req, c); w.err != nil {
		return w
	}
	if tc.request == nil {
		if w.response, w.err = readFrame(c); w.err != nil {
			return w
		}
		if tc.response != nil {
			w.peerResp = tc.response(t, c, peer)
		} else {
			w.peerResp = responseWith(ownReport(t, c, peer))
		}
		if w.err = attestedtls.Write(w.peerResp, c); w.err != nil {
			return w
		}
	}
	if w.complete, w.err = readFrame(c); w.err != nil {
		return w
	}
	last := time.Now()
	if !silent {
		if w.err = writeMsg(c, complete); w.err != nil {
			return w
		}
		last = time.Now()
		// The real end may already have closed; the write's outcome does not matter.
		_, _ = c.Write(appData)
	}
	w.after, w.closed = afterLast(c, wait)
	if w.closed {
		w.closeIn = time.Since(last)
	}
	return w
}

// peerAccepts is the hand-made peer's handshake-complete message: it has nothing against the
// real end, so any failure the real end reports is its own.
var peerAccepts = attestedtls.AtlsHandshakeComplete{Version: atlsVersion, Success: true}

// refusingListener runs tc against a real listener with a hand-made client and returns what the
// client saw and what Accept returned. A silent client leaves the listener to its HandshakeTimeout,
// silentTimeout here.
func refusingListener(t *testing.T, tc errorCase, complete attestedtls.AtlsHandshakeComplete, silent bool) (wire, accepted) {
	t.Helper()
	f := newFixture(t)
	cfg := f.b.Config(t, f.a)
	if tc.config != nil {
		cfg = tc.config(cfg)
	}
	if silent {
		cfg.HandshakeTimeout = silentTimeout
	}
	ln := listen(t, cfg)
	acc := acceptOne(ln, 20*time.Second)
	c := fakeTLSClient(t, ln.Addr().String(), f.a)
	w := handMadePeer(t, c, f.a, tc, complete, silent, wireWait)
	return w, <-acc
}

// refusingDialer runs tc against a real dialer in the mutual mode with a hand-made server and
// returns what the server saw (closed when the test ends) and what Dial returned. Garbage
// collection is off for the test, so a close the server sees is the dialer's own and not a
// finaliser's (N8). A silent server leaves the dialer to its HandshakeTimeout, silentTimeout here.
func refusingDialer(t *testing.T, tc errorCase, complete attestedtls.AtlsHandshakeComplete, silent bool) (wire, *atls.Conn, error) {
	t.Helper()
	f := newFixture(t)
	cfg := f.a.Config(t, f.b)
	if tc.config != nil {
		cfg = tc.config(cfg)
	}
	if silent {
		cfg.HandshakeTimeout = silentTimeout
	}
	noCollection(t)
	got := make(chan wire, 1)
	addr := fakeTLSServer(t, f.b, func(c *tls.Conn) {
		w := handMadePeer(t, c, f.b, tc, complete, silent, wireWait)
		w.conn = c
		got <- w
	})
	conn, err := dial(t, addr, cfg)
	select {
	case w := <-got:
		t.Cleanup(func() { _ = w.conn.Close() })
		return w, conn, err
	case <-time.After(2 * wireWait):
		t.Fatal("the hand-made server did not finish")
		return wire{}, conn, err
	}
}

// noCollection switches garbage collection off until the test ends, after one collection from
// which the test starts on a clean heap.
func noCollection(t *testing.T) {
	t.Helper()
	runtime.GC()
	gc := debug.SetGCPercent(-1)
	t.Cleanup(func() { debug.SetGCPercent(gc) })
}

// closedWithin checks that the real end closed the connection within bound of the hand-made
// peer's last message (for a silent peer, of the real end's error message).
func closedWithin(t *testing.T, w wire, bound time.Duration) {
	t.Helper()
	if !w.closed {
		t.Fatal("the connection was not closed")
	}
	if w.closeIn > bound {
		t.Fatalf("the connection was closed %v after the last message, bound %v", w.closeIn, bound)
	}
}

// closedByCollection forces garbage collections until the connection the real dialer dropped
// without closing (N8) is closed by the finaliser of its socket, and returns the time from the
// first forced collection to the close. Nothing may arrive meanwhile.
func closedByCollection(t *testing.T, c net.Conn) time.Duration {
	t.Helper()
	start := time.Now()
	for time.Since(start) < wireWait {
		runtime.GC()
		after, closed := afterLast(c, 50*time.Millisecond)
		if len(after) > 0 {
			t.Fatalf("the dialer sent %q after its refusal", after)
		}
		if closed {
			return time.Since(start)
		}
	}
	t.Fatal("the dialer's connection was not closed after forced garbage collections")
	return 0
}

// logClose records one time to close, for the evidence record: grep CLOSE in the -v output.
func logClose(t *testing.T, end, variant string, d time.Duration) {
	t.Helper()
	t.Logf("CLOSE %s | %s | %s | %v", end, variant, t.Name(), d.Round(100*time.Microsecond))
}

// failureMessage checks raw is a machine-readable handshake-complete message stating failure
// with a human-readable error, and returns it.
func failureMessage(t *testing.T, raw []byte) attestedtls.AtlsHandshakeComplete {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("the error message is not JSON: %q", raw)
	}
	for _, k := range []string{"attest", "report"} {
		if _, ok := m[k]; ok {
			t.Fatalf("the error message carries %q, it is not a handshake-complete message: %s", k, raw)
		}
	}
	var done attestedtls.AtlsHandshakeComplete
	if err := json.Unmarshal(raw, &done); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["success"]; !ok || done.Success || done.Version != atlsVersion || strings.TrimSpace(done.Error) == "" {
		t.Fatalf("not a failure with a human-readable error: %s", raw)
	}
	return done
}

// nothingFollows checks that the real end sent nothing after its error message and, where it
// must close (closes), that the stream ended.
func nothingFollows(t *testing.T, w wire, closes bool) {
	t.Helper()
	if len(w.after) > 0 {
		t.Fatalf("%d bytes followed the error message: %q", len(w.after), w.after)
	}
	if closes && !w.closed {
		t.Fatal("the connection was not closed after the error message")
	}
}

// sizeWithin applies ZT-33's size criterion: the error message is shorter than the report
// exchanged in the same handshake (the peer's that was refused, else the end's own), or within
// errorMessageBound where the handshake produced none.
func sizeWithin(t *testing.T, tc errorCase, w wire, msg []byte) {
	t.Helper()
	var report []byte
	whose := "no report"
	if tc.peerReport {
		var r attestedtls.AtlsHandshakeResponse
		_ = json.Unmarshal(w.peerResp, &r)
		report, whose = r.Report, "the peer's report"
	} else if len(w.response) > 0 {
		var r attestedtls.AtlsHandshakeResponse
		if err := json.Unmarshal(w.response, &r); err != nil {
			t.Fatalf("the real end's response is not JSON: %q", w.response)
		}
		report, whose = r.Report, "the end's own report"
	}
	t.Logf("error message %d bytes, %s %d bytes", len(msg), whose, len(report))
	switch {
	case len(report) > 0 && len(msg) >= len(report):
		t.Errorf("error message %d bytes, %s %d bytes", len(msg), whose, len(report))
	case len(report) == 0 && len(msg) > errorMessageBound:
		t.Errorf("error message %d bytes with no report in the handshake, bound %d", len(msg), errorMessageBound)
	}
}

// ZT-33: a real listener that fails the exchange tells the hand-made client in a JSON
// handshake-complete message with success false and an error, refuses with a typed refusal and
// returns no channel. The client answers with its own handshake-complete message and application
// bytes: nothing comes back, and the listener closes the connection in its code path (CMC's Accept
// and the wrapper's handshake close it on every error).
func TestErrorMessageFromListener(t *testing.T) {
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			w, a := refusingListener(t, tc, peerAccepts, false)
			if w.err != nil {
				t.Fatalf("the exchange broke off: %v", w.err)
			}
			failureMessage(t, w.complete)
			if a.conn != nil {
				t.Fatal("a channel was returned")
			}
			assertRefusal(t, a.err, tc.want)
			nothingFollows(t, w, true)
			sizeWithin(t, tc, w, w.complete)
			logClose(t, "listener", "peer answers", w.closeIn)
		})
	}
}

// ZT-33: a client that reads the listener's error message and stays silent: CMC waits for the
// client's handshake-complete message, and the wrapper closes the connection at HandshakeTimeout,
// counted from the start of the handshake.
func TestErrorMessageListenerSilentPeer(t *testing.T) {
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			w, a := refusingListener(t, tc, peerAccepts, true)
			if w.err != nil {
				t.Fatalf("the exchange broke off: %v", w.err)
			}
			failureMessage(t, w.complete)
			if a.conn != nil {
				t.Fatal("a channel was returned")
			}
			assertRefusal(t, a.err, atls.ErrHandshakeTimeout)
			nothingFollows(t, w, true)
			if w.closeIn > silentTimeout+closeSlack {
				t.Fatalf("closed %v after the error message, HandshakeTimeout %v", w.closeIn, silentTimeout)
			}
			logClose(t, "listener", "peer silent", w.closeIn)
		})
	}
}

// ZT-33: the same for a real dialer against a hand-made server. Nothing comes back to the server's
// application bytes, and the dialer closes the connection itself as soon as the exchange failed,
// with garbage collection off (conn.go, dialOwned; CMC's own Dial would not, N8).
func TestErrorMessageFromDialer(t *testing.T) {
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			w, conn, err := refusingDialer(t, tc, peerAccepts, false)
			if w.err != nil {
				t.Fatalf("the exchange broke off: %v", w.err)
			}
			failureMessage(t, w.complete)
			if conn != nil {
				t.Fatal("a channel was returned")
			}
			assertRefusal(t, err, tc.want)
			nothingFollows(t, w, true)
			closedWithin(t, w, closeSlack)
			sizeWithin(t, tc, w, w.complete)
			logClose(t, "dialer", "peer answers", w.closeIn)
		})
	}
}

// ZT-33 at the dialer with a server that reads the dialer's error message and stays silent: Dial
// refuses at HandshakeTimeout and closes the connection then, with garbage collection off. Before
// the dialer owned its connection, CMC's goroutine kept reading it and nothing closed it.
func TestErrorMessageDialerSilentPeer(t *testing.T) {
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			w, conn, err := refusingDialer(t, tc, peerAccepts, true)
			if w.err != nil {
				t.Fatalf("the exchange broke off: %v", w.err)
			}
			failureMessage(t, w.complete)
			if conn != nil {
				t.Fatal("a channel was returned")
			}
			assertRefusal(t, err, atls.ErrHandshakeTimeout)
			nothingFollows(t, w, true)
			// From the error message, which comes after the start of Dial: at most HandshakeTimeout.
			closedWithin(t, w, silentTimeout+closeSlack)
			logClose(t, "dialer", "peer silent", w.closeIn)
		})
	}
}

// peerRefuses is a hand-made peer's handshake-complete message stating failure.
var peerRefuses = attestedtls.AtlsHandshakeComplete{Version: atlsVersion, Success: false, Error: "hand-made peer: attestation of the real end failed"}

// successMessage checks raw is a handshake-complete message stating success.
func successMessage(t *testing.T, raw []byte) {
	t.Helper()
	var done attestedtls.AtlsHandshakeComplete
	if err := json.Unmarshal(raw, &done); err != nil || !done.Success || done.Error != "" {
		t.Fatalf("the real end did not report success: %q", raw)
	}
}

// ZT-33: an end that is told success false after an exchange it accepted refuses the channel as
// not attested. The listener closes the connection; nothing follows at either end.
func TestErrorMessageReceived(t *testing.T) {
	honest := errorCase{name: "honest exchange"}
	t.Run("listener", func(t *testing.T) {
		w, a := refusingListener(t, honest, peerRefuses, false)
		if w.err != nil {
			t.Fatalf("the exchange broke off: %v", w.err)
		}
		successMessage(t, w.complete)
		if a.conn != nil {
			t.Fatal("a channel was returned")
		}
		assertRefusal(t, a.err, atls.ErrNotAttested)
		nothingFollows(t, w, true)
		logClose(t, "listener", "peer answers", w.closeIn)
	})
	t.Run("dialer", func(t *testing.T) {
		w, conn, err := refusingDialer(t, honest, peerRefuses, false)
		if w.err != nil {
			t.Fatalf("the exchange broke off: %v", w.err)
		}
		successMessage(t, w.complete)
		if conn != nil {
			t.Fatal("a channel was returned")
		}
		assertRefusal(t, err, atls.ErrNotAttested)
		nothingFollows(t, w, true)
		closedWithin(t, w, closeSlack)
		logClose(t, "dialer", "peer answers", w.closeIn)
	})
}

// attesterDownResponse checks raw is a response with a human-readable error and no report, and
// within errorMessageBound: no report exists in a handshake whose only prover failed.
func attesterDownResponse(t *testing.T, raw []byte) {
	t.Helper()
	var r attestedtls.AtlsHandshakeResponse
	if err := json.Unmarshal(raw, &r); err != nil || r.Version != atlsVersion || strings.TrimSpace(r.Error) == "" || len(r.Report) != 0 {
		t.Fatalf("not a response stating the failure without a report: %q", raw)
	}
	t.Logf("response %d bytes", len(raw))
	if len(raw) > errorMessageBound {
		t.Errorf("response %d bytes, bound %d", len(raw), errorMessageBound)
	}
}

// ZT-33 when an end's own attester is down while it must present a report: CMC states the failure
// in the response, not in the handshake-complete message (N11), and a peer that refuses on it
// leaves no channel at either end. The failing end names its own attester as the refusal. With an
// unreachable attester the mutual mode fails earlier, before the request (N6); the one-sided mode
// in which the failing end is the only prover reaches the response. The listener in ModeServer
// against a real dialer is TestOneSidedModeLimitations; the mutual mode with an attester that
// fails only the report is TestOwnReportFailureRefusesChannel.
func TestErrorMessageOwnAttesterDown(t *testing.T) {
	t.Run("listener, hand-made client", func(t *testing.T) {
		f := newFixture(t)
		sc := withMode(f.b.Config(t, f.a), atls.ModeServer)
		sc.CmcdAddr = atlstest.UnreachableCmcd(t)
		ln := listen(t, sc)
		acc := acceptOne(ln, 20*time.Second)
		c := fakeTLSClient(t, ln.Addr().String(), f.a)
		recvMsg(t, c)
		sendMsg(t, c, attestedtls.AtlsHandshakeRequest{Version: atlsVersion, Attest: attestedtls.Attest_Server})
		attesterDownResponse(t, recvMsg(t, c))
		sendMsg(t, c, attestedtls.AtlsHandshakeResponse{Version: atlsVersion})
		successMessage(t, recvMsg(t, c)) // N11: the failing end reports no failure of its own
		sendMsg(t, c, peerRefuses)
		last := time.Now()
		_, _ = c.Write(appData)
		a := <-acc
		if a.conn != nil {
			t.Fatal("a channel was returned")
		}
		assertRefusal(t, a.err, atls.ErrAttesterUnavailable)
		after, closed := afterLast(c, wireWait)
		nothingFollows(t, wire{after: after, closed: closed}, true)
		logClose(t, "listener", "peer answers", time.Since(last))
	})
	t.Run("dialer, hand-made server", func(t *testing.T) {
		f := newFixture(t)
		cc := withMode(f.a.Config(t, f.b), atls.ModeClient)
		cc.CmcdAddr = atlstest.UnreachableCmcd(t)
		type seen struct {
			msgs [3][]byte
			conn *tls.Conn
		}
		got := make(chan seen, 1)
		addr := fakeTLSServer(t, f.b, func(c *tls.Conn) {
			var msgs [3][]byte
			defer func() { got <- seen{msgs, c} }()
			if _, err := readFrame(c); err != nil {
				return
			}
			if writeMsg(c, attestedtls.AtlsHandshakeRequest{Version: atlsVersion, Attest: attestedtls.Attest_Client}) != nil {
				return
			}
			var err error
			if msgs[0], err = readFrame(c); err != nil {
				return
			}
			if writeMsg(c, attestedtls.AtlsHandshakeResponse{Version: atlsVersion}) != nil {
				return
			}
			if msgs[1], err = readFrame(c); err != nil {
				return
			}
			if writeMsg(c, peerRefuses) != nil {
				return
			}
			_, _ = c.Write(appData)
			msgs[2], _ = afterLast(c, quietWait)
		})
		conn, err := dial(t, addr, cc)
		var sv seen
		select {
		case sv = <-got:
			t.Cleanup(func() { _ = sv.conn.Close() })
		case <-time.After(2 * wireWait):
			t.Fatal("the hand-made server did not finish")
		}
		msgs := sv.msgs
		attesterDownResponse(t, msgs[0])
		successMessage(t, msgs[1])
		if conn != nil {
			t.Fatal("a channel was returned")
		}
		assertRefusal(t, err, atls.ErrAttesterUnavailable)
		nothingFollows(t, wire{after: msgs[2]}, false)
		logClose(t, "dialer", "after a forced collection", closedByCollection(t, sv.conn))
	})
	t.Run("dialer, real listener", func(t *testing.T) {
		f := newFixture(t)
		ln := listen(t, withMode(f.b.Config(t, f.a), atls.ModeClient))
		acc := acceptOne(ln, 20*time.Second)
		cc := withMode(f.a.Config(t, f.b), atls.ModeClient)
		cc.CmcdAddr = atlstest.UnreachableCmcd(t)
		conn, err := dial(t, ln.Addr().String(), cc)
		if conn != nil {
			t.Fatal("the dialer kept a channel")
		}
		// The listener's handshake-complete message races its response here (N5,
		// TestErrorMessageResponseRace; docs/attested-channel.md, "The response and the error
		// message race"): it can arrive swapped with the response, without it, or interleaved with it.
		// However the dialer reads it, it has seen its own response leave without a report by then
		// and names its own attester. Both ends refuse and neither keeps a channel.
		assertRefusal(t, err, atls.ErrAttesterUnavailable)
		a := <-acc
		if a.conn != nil {
			t.Fatal("the listener kept a channel")
		}
		assertRefusal(t, a.err, atls.ErrNotAttested)
	})
}

// ZT-33's size criterion does not hold for text CMC relays from the peer: an error in the peer's
// response, and the version string of the peer's request, are repeated in the real end's
// handshake-complete message whatever their length. Pinned so that a CMC change is noticed.
func TestErrorMessageRelaysPeerText(t *testing.T) {
	long := strings.Repeat("x", 4*errorMessageBound)
	cases := []errorCase{
		{name: "error in the response", want: atls.ErrNotAttested, response: func(*testing.T, *tls.Conn, *atlstest.Zone) []byte {
			b, _ := json.Marshal(attestedtls.AtlsHandshakeResponse{Version: atlsVersion, Error: long})
			return b
		}},
		{name: "version of the request", want: atls.ErrPlainTLS, request: []byte(`{"version":"` + long + `","attest":0}`)},
	}
	check := func(t *testing.T, w wire) {
		t.Helper()
		if w.err != nil {
			t.Fatalf("the exchange broke off: %v", w.err)
		}
		done := failureMessage(t, w.complete)
		if !strings.Contains(done.Error, long) || len(w.complete) <= errorMessageBound {
			t.Fatalf("CMC no longer relays the peer's text without a bound: %d bytes, %.200s", len(w.complete), w.complete)
		}
	}
	for _, tc := range cases {
		t.Run(tc.name+", listener", func(t *testing.T) {
			w, a := refusingListener(t, tc, peerAccepts, false)
			check(t, w)
			assertRefusal(t, a.err, tc.want)
			nothingFollows(t, w, true)
			logClose(t, "listener", "peer answers", w.closeIn)
		})
		t.Run(tc.name+", dialer", func(t *testing.T) {
			w, _, err := refusingDialer(t, tc, peerAccepts, false)
			check(t, w)
			assertRefusal(t, err, tc.want)
			nothingFollows(t, w, true)
			closedWithin(t, w, closeSlack)
			logClose(t, "dialer", "peer answers", w.closeIn)
		})
	}
}

// Finding N6: attestation messages carry no type. A dialer whose own attester is unreachable fails
// before it sends its request, and the first message its peer receives is its handshake-complete
// message. A real listener reads it as a request of mutual mode and carries on: it is not received
// as the error it is.
func TestCMCFindingN6ErrorBeforeRequest(t *testing.T) {
	t.Run("hand-made server", func(t *testing.T) {
		f := newFixture(t)
		cc := f.a.Config(t, f.b)
		cc.CmcdAddr = atlstest.UnreachableCmcd(t)
		noCollection(t)
		first := make(chan []byte, 1)
		conns := make(chan *tls.Conn, 1)
		addr := fakeTLSServer(t, f.b, func(c *tls.Conn) {
			raw, _ := readFrame(c)
			_ = writeMsg(c, peerAccepts)
			_, _ = c.Write(appData)
			first <- raw
			conns <- c
		})
		_, err := dial(t, addr, cc)
		assertRefusal(t, err, atls.ErrAttesterUnavailable)
		var raw []byte
		select {
		case raw = <-first:
		case <-time.After(2 * wireWait):
			t.Fatal("the hand-made server did not finish")
		}
		done := failureMessage(t, raw)
		if !strings.Contains(done.Error, "failed to fetch peer cache") {
			t.Fatalf("finding N6 no longer holds: first message %s", raw)
		}
		c := <-conns
		t.Cleanup(func() { _ = c.Close() })
		start := time.Now()
		after, closed := afterLast(c, wireWait)
		w := wire{after: after, closed: closed, closeIn: time.Since(start)}
		nothingFollows(t, w, true)
		closedWithin(t, w, closeSlack)
		logClose(t, "dialer", "peer answers", w.closeIn)
	})
	// What a listener does with such a message, read from a hand-made client in the failed
	// dialer's place: it answers with its response, waits for the client's, and closes the
	// connection at its HandshakeTimeout without a handshake-complete message.
	t.Run("hand-made client in the failed dialer's place", func(t *testing.T) {
		f := newFixture(t)
		sc := f.b.Config(t, f.a)
		sc.HandshakeTimeout = silentTimeout
		ln := listen(t, sc)
		acc := acceptOne(ln, 20*time.Second)
		c := fakeTLSClient(t, ln.Addr().String(), f.a)
		recvMsg(t, c) // the listener's request
		sendMsg(t, c, attestedtls.AtlsHandshakeComplete{Version: atlsVersion, Error: "failed to fetch peer cache"})
		last := time.Now()
		var frames [][]byte
		for {
			raw, err := readFrame(c)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					t.Fatal("the listener did not close the connection")
				}
				break
			}
			frames = append(frames, raw)
		}
		closeIn := time.Since(last)
		if len(frames) != 1 || !bytes.Contains(frames[0], []byte(`"report"`)) {
			t.Fatalf("finding N6 no longer holds: the listener sent %d frames, want its response with a report", len(frames))
		}
		if closeIn > silentTimeout+closeSlack {
			t.Fatalf("closed %v after the message, HandshakeTimeout %v", closeIn, silentTimeout)
		}
		a := <-acc
		if a.conn != nil {
			t.Fatal("a channel was returned")
		}
		assertRefusal(t, a.err, atls.ErrHandshakeTimeout)
		logClose(t, "listener", "peer silent", closeIn)
	})
	t.Run("real listener", func(t *testing.T) {
		f := newFixture(t)
		sc := f.b.Config(t, f.a)
		// The listener waits for a response the failed dialer never sends; keep it short.
		sc.HandshakeTimeout = 2 * time.Second
		ln := listen(t, sc)
		acc := acceptOne(ln, 20*time.Second)
		cc := f.a.Config(t, f.b)
		cc.CmcdAddr = atlstest.UnreachableCmcd(t)
		_, err := dial(t, ln.Addr().String(), cc)
		assertRefusal(t, err, atls.ErrAttesterUnavailable)
		a := <-acc
		if a.conn != nil {
			t.Fatal("a channel was returned")
		}
		assertAnyRefusal(t, a.err)
		ae := refusalError(t, a.err)
		if ae.Reason == "the peer reported a failed attestation" || strings.Contains(a.err.Error(), "reports failed attestation") {
			t.Fatalf("finding N6 no longer holds: the listener received the dialer's error as an error: %v", a.err)
		}
		// The listener took the dialer's handshake-complete message for a request of mutual mode
		// and produced its own report for it.
		if attest, verify := f.b.CmcdCalls(); attest != 1 || verify != 0 {
			t.Fatalf("finding N6 no longer holds: the listener's cmcd made %d reports and %d verifications", attest, verify)
		}
	})
}

// ZT-29 / N6: when a dialer fails before sending its request, the listener must
// reject its first message as malformed before asking cmcd to attest. Not met yet: it fails until
// the wrapper checks the first message itself, and TestCMCFindingN6ErrorBeforeRequest, which pins
// what happens today, goes when it passes.
func TestMalformedFirstMessageGetsNoReport(t *testing.T) {
	// Inspect every byte following the first inbound message. The listener may
	// send a refusal before closing.
	t.Run("hand-made client in the failed dialer's place", func(t *testing.T) {
		f := newFixture(t)
		sc := f.b.Config(t, f.a)
		sc.HandshakeTimeout = silentTimeout
		ln := listen(t, sc)
		acc := acceptOne(ln, 20*time.Second)
		c := fakeTLSClient(t, ln.Addr().String(), f.a)
		recvMsg(t, c) // the listener's request
		sendMsg(t, c, attestedtls.AtlsHandshakeComplete{Version: atlsVersion, Error: "failed to fetch peer cache"})
		last := time.Now()
		after, closed := afterLast(c, wireWait)
		closeIn := time.Since(last)
		if !closed {
			t.Error("listener left the malformed handshake open")
		}
		if n, v := f.b.CmcdCalls(); n != 0 || v != 0 {
			t.Errorf("malformed first message advanced attestation: reports=%d verifications=%d", n, v)
		}
		if len(after) > 0 {
			// A single, complete failure frame is the only permitted reply.
			if len(after) < 4 || uint64(binary.BigEndian.Uint32(after[:4])) != uint64(len(after)-4) {
				t.Errorf("unexpected framing in %d bytes after the malformed request", len(after))
			} else {
				var msg struct {
					Report  json.RawMessage
					Success *bool
					Error   string
				}
				if err := json.Unmarshal(after[4:], &msg); err != nil || msg.Report != nil || msg.Success == nil || *msg.Success || msg.Error == "" {
					t.Errorf("expected only a refusal before close: frame bytes=%d report present=%t", len(after)-4, msg.Report != nil)
				}
			}
		}
		if closeIn > silentTimeout+closeSlack {
			t.Fatalf("closed %v after the message, HandshakeTimeout %v", closeIn, silentTimeout)
		}
		a := <-acc
		if a.conn != nil {
			t.Fatal("a channel was returned")
		}
		assertRefusal(t, a.err, atls.ErrPlainTLS)
		logClose(t, "listener", "peer silent", closeIn)
	})
	t.Run("real listener", func(t *testing.T) {
		f := newFixture(t)
		sc := f.b.Config(t, f.a)
		// Bound the exchange even on an implementation that waits for another message.
		sc.HandshakeTimeout = 2 * time.Second
		ln := listen(t, sc)
		acc := acceptOne(ln, 20*time.Second)
		cc := f.a.Config(t, f.b)
		cc.CmcdAddr = atlstest.UnreachableCmcd(t)
		_, err := dial(t, ln.Addr().String(), cc)
		assertRefusal(t, err, atls.ErrAttesterUnavailable)
		a := <-acc
		if a.conn != nil {
			t.Fatal("a channel was returned")
		}
		if n, v := f.b.CmcdCalls(); n != 0 || v != 0 {
			t.Errorf("malformed first message advanced attestation: reports=%d verifications=%d", n, v)
		}
		assertRefusal(t, a.err, atls.ErrPlainTLS)
	})
}

// Finding N8, in the component: CMC's own Dial does not close the connection of a failed
// attestation; the socket is closed when the garbage collector finalises it. With collection off,
// the hand-made server's end stays open after Dial returned its error; a forced collection closes
// it. The wrapper's Dial no longer runs CMC's Dial in the mutual mode
// (TestDialerClosesAfterRefusal); the one-sided modes still do (TestOneSidedDialerKeepsConnection).
// Pinned so that a component that fixes it is noticed.
func TestCMCFindingN8DialerKeepsConnection(t *testing.T) {
	f := newFixture(t)
	conns := make(chan *tls.Conn, 1)
	addr := fakeTLSServer(t, f.b, func(c *tls.Conn) {
		w := handMadePeer(t, c, f.b, errorCase{}, peerRefuses, false, 0)
		if w.err != nil {
			_ = c.Close()
			c = nil
		}
		conns <- c
	})

	// CMC's own Dial, attesting through the zone's stand-in cmcd over gRPC, as a gateway does.
	ser, err := ar.NewJsonSerializer()
	if err != nil {
		t.Fatal(err)
	}
	clientTLS := f.a.TLSConfig()
	clientTLS.MinVersion = tls.VersionTLS13
	clientTLS.ServerName = "localhost"
	opts := []attestedtls.ConnectionOption[attestedtls.CmcConfig]{
		attestedtls.WithCmcApi("grpc"),
		attestedtls.WithCmcAddr(f.a.Config(t, f.b).CmcdAddr),
		attestedtls.WithAttest(attestedtls.Attest_Mutual),
		attestedtls.WithMtls(true),
		attestedtls.WithSerializer(ser),
	}
	noCollection(t)
	conn, err := attestedtls.Dial("tcp", addr, clientTLS, opts...)
	if conn != nil {
		t.Fatal("a connection was returned")
	}
	if err == nil {
		t.Fatal("CMC's Dial accepted a peer that reported failure")
	}
	c := serverConn(t, conns)
	if after, closed := afterLast(c, time.Second); len(after) > 0 || closed {
		t.Fatalf("finding N8 no longer holds: after Dial returned, the server read %q, closed %v", after, closed)
	}
	closedByCollection(t, c)
}

// serverConn takes the hand-made server's connection, open, once its exchange is over.
func serverConn(t *testing.T, conns <-chan *tls.Conn) *tls.Conn {
	t.Helper()
	var c *tls.Conn
	select {
	case c = <-conns:
	case <-time.After(2 * wireWait):
		t.Fatal("the hand-made server did not finish")
	}
	if c == nil {
		t.Fatal("the exchange broke off")
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// The wrapper's Dial in the mutual mode closes the connection of a failed attestation itself:
// with collection off, the hand-made server sees the end of the stream right after its last
// message. The dialer refuses here on its own verdict (warn); every error case closes the same way
// (TestErrorMessageFromDialer).
func TestDialerClosesAfterRefusal(t *testing.T) {
	f := newFixture(t)
	cc := atlstest.ForceVerdict(f.a.Config(t, f.b), "warn")
	conns := make(chan *tls.Conn, 1)
	lasts := make(chan time.Time, 1)
	addr := fakeTLSServer(t, f.b, func(c *tls.Conn) {
		w := handMadePeer(t, c, f.b, errorCase{}, peerAccepts, false, 0)
		lasts <- time.Now()
		if w.err != nil {
			_ = c.Close()
			c = nil
		}
		conns <- c
	})

	noCollection(t)
	conn, err := dial(t, addr, cc)
	if conn != nil {
		t.Fatal("a channel was returned")
	}
	assertRefusal(t, err, atls.ErrNotAttested)
	c := serverConn(t, conns)
	last := <-lasts
	after, closed := afterLast(c, wireWait)
	w := wire{after: after, closed: closed, closeIn: time.Since(last)}
	nothingFollows(t, w, true)
	closedWithin(t, w, closeSlack)
}

// The one-sided modes keep CMC's Dial (conn.go, dialComponent) and with it N8: a dialer in
// ModeClient refused by a hand-made server that reports failure leaves the connection open after
// Dial returned, with collection off, until a forced collection closes it. A documented limitation
// of those modes, which no gateway uses.
func TestOneSidedDialerKeepsConnection(t *testing.T) {
	f := newFixture(t)
	cc := withMode(f.a.Config(t, f.b), atls.ModeClient)
	conns := make(chan *tls.Conn, 1)
	addr := fakeTLSServer(t, f.b, func(c *tls.Conn) {
		ok := func() bool {
			if _, err := readFrame(c); err != nil { // the dialer's request
				return false
			}
			if writeMsg(c, attestedtls.AtlsHandshakeRequest{Version: atlsVersion, Attest: attestedtls.Attest_Client}) != nil {
				return false
			}
			if _, err := readFrame(c); err != nil { // the dialer's response, with its report
				return false
			}
			if writeMsg(c, attestedtls.AtlsHandshakeResponse{Version: atlsVersion}) != nil {
				return false
			}
			if _, err := readFrame(c); err != nil { // the dialer's handshake-complete message
				return false
			}
			return writeMsg(c, peerRefuses) == nil
		}()
		if !ok {
			_ = c.Close()
			c = nil
		}
		conns <- c
	})

	noCollection(t)
	conn, err := dial(t, addr, cc)
	if conn != nil {
		t.Fatal("a channel was returned")
	}
	assertRefusal(t, err, atls.ErrNotAttested)
	c := serverConn(t, conns)
	if after, closed := afterLast(c, time.Second); len(after) > 0 || closed {
		t.Fatalf("the one-sided dialer now closes its connection (read %q, closed %v): update the limitation", after, closed)
	}
	logClose(t, "dialer, ModeClient", "after a forced collection", closedByCollection(t, c))
}

// ZT-33's residual: two refusals close the connection without an error message. A hand-made peer
// that stays silent after TLS sees only the real end's request, then the end of the stream, from a
// listener and from a dialer. A client told success true whose connection's validity ends before
// Accept takes it sees the end of the stream and nothing else.
func TestErrorMessageSilentCloses(t *testing.T) {
	t.Run("handshake timeout", func(t *testing.T) {
		f := newFixture(t)
		sc := f.b.Config(t, f.a)
		sc.HandshakeTimeout = time.Second
		ln := listen(t, sc)
		acc := acceptOne(ln, 20*time.Second)
		c := fakeTLSClient(t, ln.Addr().String(), f.a)
		start := time.Now()
		var frames [][]byte
		for {
			raw, err := readFrame(c)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					t.Fatal("the listener did not close the connection")
				}
				break
			}
			frames = append(frames, raw)
		}
		closeIn := time.Since(start)
		if len(frames) != 1 || !bytes.Contains(frames[0], []byte(`"attest"`)) {
			t.Fatalf("the silent client received %q, want the listener's request only", frames)
		}
		if closeIn > time.Second+closeSlack {
			t.Fatalf("closed %v after TLS, HandshakeTimeout 1s", closeIn)
		}
		a := <-acc
		if a.conn != nil {
			t.Fatal("a channel was returned")
		}
		assertRefusal(t, a.err, atls.ErrHandshakeTimeout)
		logClose(t, "listener", "peer silent, from TLS", closeIn)
	})
	t.Run("handshake timeout, dialer", func(t *testing.T) {
		// A hand-made server that stays silent after TLS sees the dialer's request only, then
		// the end of the stream at the dialer's HandshakeTimeout, with no handshake-complete
		// message; garbage collection is off, so the close is the dialer's own.
		f := newFixture(t)
		cc := f.a.Config(t, f.b)
		cc.HandshakeTimeout = time.Second
		type seen struct {
			frames  [][]byte
			timeout bool
			closed  time.Time
		}
		got := make(chan seen, 1)
		addr := fakeTLSServer(t, f.b, func(c *tls.Conn) {
			var sv seen
			for {
				raw, err := readFrame(c)
				if err != nil {
					var ne net.Error
					sv.timeout = errors.As(err, &ne) && ne.Timeout()
					break
				}
				sv.frames = append(sv.frames, raw)
			}
			sv.closed = time.Now()
			got <- sv
		})
		noCollection(t)
		start := time.Now()
		conn, err := dial(t, addr, cc)
		if conn != nil {
			t.Fatal("a channel was returned")
		}
		assertRefusal(t, err, atls.ErrHandshakeTimeout)
		sv := <-got
		if sv.timeout {
			t.Fatal("the dialer did not close the connection")
		}
		if len(sv.frames) != 1 || !bytes.Contains(sv.frames[0], []byte(`"attest"`)) {
			t.Fatalf("the silent server received %q, want the dialer's request only", sv.frames)
		}
		closeIn := sv.closed.Sub(start)
		if closeIn > time.Second+closeSlack {
			t.Fatalf("closed %v after Dial started, HandshakeTimeout 1s", closeIn)
		}
		logClose(t, "dialer", "peer silent, from the start of Dial", closeIn)
	})
	t.Run("validity ended before Accept", func(t *testing.T) {
		f := newFixture(t)
		sc := f.b.Config(t, f.a)
		sc.ChannelLifetime = time.Second
		ln := listen(t, sc)
		c, done := honestClient(t, ln.Addr().String(), f.a)
		if !done.Success {
			t.Fatalf("the listener refused the honest client: %+v", done)
		}
		last := time.Now()
		_, _ = c.Write(appData)
		after, closed := afterLast(c, wireWait)
		closeIn := time.Since(last)
		nothingFollows(t, wire{after: after, closed: closed}, true)
		if closeIn > time.Second+closeSlack {
			t.Fatalf("closed %v after the handshake, ChannelLifetime 1s", closeIn)
		}
		a := <-acceptOne(ln, 5*time.Second)
		if a.conn != nil {
			t.Fatal("a channel was returned")
		}
		assertRefusal(t, a.err, atls.ErrHandshakeTimeout)
		logClose(t, "listener", "lifetime 1s, not accepted", closeIn)
	})
}

// A dialer that gave up on a silent peer no longer holds its Dial slot (dialGate, shared by every
// Dial of the process, at most MaxConcurrentHandshakes at a time): the connection is closed at the
// deadline, CMC returns and the slot is freed, while the silent peer still keeps its end open. With
// one slot, a new Dial succeeds within closeSlack after the refused one returned.
func TestErrorMessageDialerSilentPeerFreesSlot(t *testing.T) {
	f := newFixture(t)
	oneSlot := f.a.Config(t, f.b)
	oneSlot.MaxConcurrentHandshakes = 1
	oneSlot.HandshakeTimeout = silentTimeout
	toListener := func() error {
		ln := listen(t, f.b.Config(t, f.a))
		acc := acceptOne(ln, 2*silentTimeout)
		c, err := dial(t, ln.Addr().String(), oneSlot)
		if c != nil {
			_ = c.Close()
			if a := <-acc; a.conn != nil {
				_ = a.conn.Close()
			}
		}
		return err
	}
	untilAccepted := func(why string, within time.Duration) {
		t.Helper()
		for deadline := time.Now().Add(within); toListener() != nil; {
			if time.Now().After(deadline) {
				t.Fatalf("no Dial succeeded with one slot %s", why)
			}
		}
	}
	untilAccepted("before the test", wireWait) // no other test's handshake holds a slot

	conns := make(chan *tls.Conn, 1)
	addr := fakeTLSServer(t, f.b, func(c *tls.Conn) {
		_, _ = readFrame(c) // the dialer's request; then silence
		conns <- c
	})
	_, err := dial(t, addr, oneSlot)
	assertRefusal(t, err, atls.ErrHandshakeTimeout)
	silent := <-conns
	t.Cleanup(func() { _ = silent.Close() })

	untilAccepted("after the refused Dial, the silent peer still open", closeSlack)
}

// The case the project lead asked to be tested: the other zone's gateway reads the dialer's error
// message, sends application bytes and stays silent. With the default HandshakeTimeout (10 s, the
// gateway's) and garbage collection off, Dial refuses, nothing is read back, and the server sees the
// end of the stream at the deadline: no earlier than 10 s and no later than 10 s plus closeSlack
// after Dial started.
func TestErrorMessageDialerClosesOnSilentPeer(t *testing.T) {
	if testing.Short() {
		t.Skip("waits 10 s")
	}
	f := newFixture(t)
	cc := atlstest.ForceVerdict(f.a.Config(t, f.b), "warn")
	if cc.HandshakeTimeout != 0 {
		t.Fatalf("the fixture sets HandshakeTimeout %v; this test needs the default", cc.HandshakeTimeout)
	}
	type seen struct {
		w      wire
		closed time.Time
	}
	got := make(chan seen, 1)
	addr := fakeTLSServer(t, f.b, func(c *tls.Conn) {
		w := handMadePeer(t, c, f.b, errorCase{}, peerAccepts, true, 0)
		if w.err == nil {
			_, _ = c.Write(appData) // application bytes after the error message, then silence
			w.after, w.closed = afterLast(c, atls.DefaultHandshakeTimeout+closeSlack)
		}
		w.conn = c
		got <- seen{w, time.Now()}
	})

	noCollection(t)
	start := time.Now()
	conn, err := dial(t, addr, cc)
	returned := time.Since(start)
	if conn != nil {
		t.Fatal("a channel was returned")
	}
	// The wrapper's deadline and CMC's own 10 s read deadline end within a millisecond of each
	// other here; whichever wakes the dialer first decides whether the refusal names the timeout
	// or the dialer's own verdict on the peer. Either way the connection is closed at the deadline.
	if !errors.Is(err, atls.ErrHandshakeTimeout) && !errors.Is(err, atls.ErrNotAttested) {
		t.Fatalf("got %v, want a handshake timeout or the dialer's warn verdict", err)
	}
	var s seen
	select {
	case s = <-got:
	case <-time.After(2 * (atls.DefaultHandshakeTimeout + closeSlack)):
		t.Fatal("the hand-made server did not finish")
	}
	t.Cleanup(func() { _ = s.w.conn.Close() })
	if s.w.err != nil {
		t.Fatalf("the exchange broke off: %v", s.w.err)
	}
	failureMessage(t, s.w.complete)
	nothingFollows(t, s.w, true)
	closeAt := s.closed.Sub(start)
	if closeAt < atls.DefaultHandshakeTimeout || closeAt > atls.DefaultHandshakeTimeout+closeSlack {
		t.Fatalf("the connection was closed %v after Dial started, want at HandshakeTimeout %v", closeAt, atls.DefaultHandshakeTimeout)
	}
	t.Logf("CLOSE dialer | peer silent, default timeout, from the start of Dial | %s | %v (Dial returned after %v)",
		t.Name(), closeAt.Round(100*time.Microsecond), returned.Round(100*time.Microsecond))
}
