package atls_test

// The dialer in the mutual mode runs CMC's listener-side exchange on a connection the wrapper opens
// (conn.go, dialOwned). These tests show that this changes nothing a peer can see: the dialer's
// messages, their order and their content are those of CMC's own Dial, and a real dialer and a real
// listener, both running the listener-side code, complete the exchange.

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"regexp"
	"testing"
	"time"

	"github.com/Fraunhofer-AISEC/cmc/attestedtls"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/atlstest"
)

// addrPattern matches the IPv4 addresses with ports that CMC writes into its error texts; they
// change with every run.
var addrPattern = regexp.MustCompile(`\d+\.\d+\.\d+\.\d+:\d+`)

// wireShape is what of a dialer's message stays the same from run to run: the JSON keys and, for
// every value but the report, the value with addresses replaced. The report is reduced to whether
// it is present; the hand-made server verifies it separately.
func wireShape(t *testing.T, raw []byte) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("the dialer sent a message that is not JSON: %q", raw)
	}
	if _, ok := m["report"]; ok {
		m["report"] = "<present>"
	}
	if e, ok := m["error"].(string); ok {
		m["error"] = addrPattern.ReplaceAllString(e, "ADDR")
	}
	out, err := json.Marshal(m) // sorted keys
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// caseNamed returns the error case of that name from errorCases.
func caseNamed(t *testing.T, name string) errorCase {
	t.Helper()
	for _, c := range errorCases {
		if c.name == name {
			return c
		}
	}
	t.Fatalf("no error case %q", name)
	return errorCase{}
}

// recordingPeer is handMadePeer for an answering peer that also keeps the real end's request.
func recordingPeer(t *testing.T, c *tls.Conn, peer *atlstest.Zone, tc errorCase, complete attestedtls.AtlsHandshakeComplete) (request []byte, w wire) {
	if request, w.err = readFrame(c); w.err != nil {
		return request, w
	}
	req := tc.request
	if req == nil {
		req = mutualRequest()
	}
	if w.err = attestedtls.Write(req, c); w.err != nil {
		return request, w
	}
	if tc.request == nil {
		if w.response, w.err = readFrame(c); w.err != nil {
			return request, w
		}
		if tc.response != nil {
			w.peerResp = tc.response(t, c, peer)
		} else {
			w.peerResp = responseWith(ownReport(t, c, peer))
		}
		if w.err = attestedtls.Write(w.peerResp, c); w.err != nil {
			return request, w
		}
	}
	if w.complete, w.err = readFrame(c); w.err != nil {
		return request, w
	}
	w.err = writeMsg(c, complete)
	return request, w
}

// TestDialerWireUnchanged reads the dialer's messages in order with a hand-made server and logs
// their shape (WIRE lines): an honest exchange, the peer refusing, and a refusal of the dialer at
// each stage (the request, the response, the report, the verdict). The lines are the same before
// and after the dialer owns its connection (compared in the evidence record); the assertions hold
// for both: the request comes first and is exactly the mutual request, a response with the
// dialer's report follows, and the handshake-complete message states the dialer's outcome.
func TestDialerWireUnchanged(t *testing.T) {
	cases := []struct {
		name     string
		tc       errorCase
		complete attestedtls.AtlsHandshakeComplete
		want     error
	}{
		{name: "honest peer", complete: peerAccepts},
		{name: "peer refuses", complete: peerRefuses, want: atls.ErrNotAttested},
		{name: "request of another mode", tc: caseNamed(t, "request of another mode"), complete: peerAccepts, want: atls.ErrAttestModeMismatch},
		{name: "response not JSON", tc: caseNamed(t, "response not JSON"), complete: peerAccepts, want: atls.ErrNotAttested},
		{name: "report with a broken signature", tc: caseNamed(t, "report with a broken signature"), complete: peerAccepts, want: atls.ErrNotAttested},
		{name: "warn verdict", tc: caseNamed(t, "warn verdict"), complete: peerAccepts, want: atls.ErrNotAttested},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			cfg := f.a.Config(t, f.b)
			if c.tc.config != nil {
				cfg = c.tc.config(cfg)
			}
			type seen struct {
				request []byte
				w       wire
			}
			got := make(chan seen, 1)
			addr := fakeTLSServer(t, f.b, func(conn *tls.Conn) {
				req, w := recordingPeer(t, conn, f.b, c.tc, c.complete)
				w.conn = conn
				got <- seen{request: req, w: w}
			})
			conn, err := dial(t, addr, cfg)
			var s seen
			select {
			case s = <-got:
			case <-time.After(2 * wireWait):
				t.Fatal("the hand-made server did not finish")
			}
			t.Cleanup(func() { _ = s.w.conn.Close() })
			if s.w.err != nil {
				t.Fatalf("the exchange broke off: %v", s.w.err)
			}
			if c.want == nil {
				if err != nil {
					t.Fatalf("Dial refused an honest peer: %v", err)
				}
				_ = conn.Close()
			} else {
				if conn != nil {
					t.Fatal("a channel was returned")
				}
				assertRefusal(t, err, c.want)
			}

			if !bytes.Equal(s.request, mutualRequest()) {
				t.Fatalf("the dialer's request is %q, want %q", s.request, mutualRequest())
			}
			t.Logf("WIRE %s | 1 request | %s", c.name, wireShape(t, s.request))
			if c.tc.request == nil {
				var resp attestedtls.AtlsHandshakeResponse
				if err := json.Unmarshal(s.w.response, &resp); err != nil || resp.Version != atlsVersion || len(resp.Report) == 0 || resp.Error != "" {
					t.Fatalf("the dialer's response is not a response with its report: %q", s.w.response)
				}
				t.Logf("WIRE %s | 2 response | %s", c.name, wireShape(t, s.w.response))
			}
			var complete attestedtls.AtlsHandshakeComplete
			if err := json.Unmarshal(s.w.complete, &complete); err != nil || complete.Version != atlsVersion {
				t.Fatalf("the dialer's last message is not a handshake-complete message: %q", s.w.complete)
			}
			if wantSuccess := c.want == nil || c.name == "peer refuses"; complete.Success != wantSuccess {
				t.Fatalf("the dialer reported success %v, want %v: %q", complete.Success, wantSuccess, s.w.complete)
			}
			t.Logf("WIRE %s | 3 complete | %s", c.name, wireShape(t, s.w.complete))
		})
	}
}

// TestMutualBothRunListenerSide: a real dialer and a real listener in the mutual mode, both running
// CMC's listener-side exchange, complete it well within the handshake timeout, agree on the
// channel binding and carry data both ways. Both ends write their request first and CMC sends
// each response from its own goroutine (attestedtls attestation.go), so neither waits for the
// other to speak first.
func TestMutualBothRunListenerSide(t *testing.T) {
	f := newFixture(t)
	server := f.b.Config(t, f.a)
	client := f.a.Config(t, f.b)
	client.HandshakeTimeout = 10 * time.Second
	start := time.Now()
	cli, srv := pair(t, server, client)
	if d := time.Since(start); d > client.HandshakeTimeout {
		t.Fatalf("the handshake took %v, longer than its timeout", d)
	}
	if !bytes.Equal(cli.Binding(), srv.Binding()) || len(cli.Binding()) == 0 {
		t.Fatalf("the ends disagree on the channel binding: %x against %x", cli.Binding(), srv.Binding())
	}
	exchange(t, cli, srv, "from the dialer")
	exchange(t, srv, cli, "from the listener")
}
