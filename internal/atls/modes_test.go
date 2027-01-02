package atls_test

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Fraunhofer-AISEC/cmc/attestedtls"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/atlstest"
)

var modes = []struct {
	mode           atls.Mode
	cmc            attestedtls.AttestSelect
	server, client bool // which ends present a report
}{
	{atls.ModeMutual, attestedtls.Attest_Mutual, true, true},
	{atls.ModeServer, attestedtls.Attest_Server, true, false},
	{atls.ModeClient, attestedtls.Attest_Client, false, true},
}

func withMode(cfg atls.Config, m atls.Mode) atls.Config { cfg.Mode = m; return cfg }

// ZT-29: a handshake completes in each mode, through the zones' cmcd over gRPC. Only the ends the
// mode names produce a report, only their peers verify one, and an end that attests nothing
// reports its peer as not attested.
func TestHandshakeInEachMode(t *testing.T) {
	for _, m := range modes {
		t.Run(m.mode.String(), func(t *testing.T) {
			f := newFixture(t) // server zone a, client zone b
			sc, cc := withMode(f.a.Config(t, f.b), m.mode), withMode(f.b.Config(t, f.a), m.mode)
			cli, srv := pair(t, sc, cc)
			want := func(attested bool) atls.Verdict {
				if attested {
					return atls.VerdictSuccess
				}
				return atls.VerdictNotAttested
			}
			for _, end := range []struct {
				name     string
				conn     *atls.Conn
				attested bool
				identity string // the identity this end expects of its peer
			}{{"client's view of the server", cli, m.server, cc.ExpectedPeerIdentity}, {"server's view of the client", srv, m.client, sc.ExpectedPeerIdentity}} {
				p := end.conn.Peer()
				// The identity the peer's certificate matched, attested or not.
				if end.identity == "" || p.Identity != end.identity {
					t.Errorf("%s: identity %q, want %q", end.name, p.Identity, end.identity)
				}
				if p.Verdict != want(end.attested) || p.AttestedAt.IsZero() == end.attested || p.PeerID == "" || p.ValidUntil.IsZero() ||
					(!end.attested && len(p.Measurements) > 0) {
					t.Errorf("%s: verdict %q, attested at %v, %d measurements, PeerID %q, ValidUntil %v",
						end.name, p.Verdict, p.AttestedAt, len(p.Measurements), p.PeerID, p.ValidUntil)
				}
			}
			calls := func(attested bool) int64 {
				if attested {
					return 1
				}
				return 0
			}
			if attest, verify := f.a.CmcdCalls(); attest != calls(m.server) || verify != calls(m.client) {
				t.Errorf("server's cmcd: %d reports, %d verifications", attest, verify)
			}
			if attest, verify := f.b.CmcdCalls(); attest != calls(m.client) || verify != calls(m.server) {
				t.Errorf("client's cmcd: %d reports, %d verifications", attest, verify)
			}
			if len(cli.Binding()) != 32 || string(cli.Binding()) != string(srv.Binding()) {
				t.Error("the ends disagree on the channel binding")
			}
			exchange(t, cli, srv, "ping in "+m.mode.String())
			exchange(t, srv, cli, "pong")
		})
	}
}

// Two ends configured with different modes are refused at both ends, in each of the six orders.
func TestModesMustMatch(t *testing.T) {
	for _, server := range modes {
		for _, client := range modes {
			if server.mode == client.mode {
				continue
			}
			t.Run(server.mode.String()+" server, "+client.mode.String()+" client", func(t *testing.T) {
				f := newFixture(t)
				ln := listen(t, withMode(f.a.Config(t, f.b), server.mode))
				acc := acceptOne(ln, 15*time.Second)
				_, err := dial(t, ln.Addr().String(), withMode(f.b.Config(t, f.a), client.mode))
				assertRefusal(t, err, atls.ErrAttestModeMismatch)
				assertRefusal(t, (<-acc).err, atls.ErrAttestModeMismatch)
			})
		}
	}
}

// A PeerVerifier on an end that does not attest its peer, and an unknown mode, are configuration
// errors.
func TestModeConfiguration(t *testing.T) {
	f := newFixture(t)
	verifier := atls.PeerVerifierFunc(func(_ context.Context, _ atls.PeerAttestation) error { return nil })
	server := withMode(f.a.Config(t, f.b), atls.ModeServer)
	server.PeerVerifier = verifier
	if _, err := atls.Listen("127.0.0.1:0", server); !errors.Is(err, atls.ErrConfig) {
		t.Errorf("verifier on a server that attests no client: %v", err)
	}
	client := withMode(f.b.Config(t, f.a), atls.ModeClient)
	client.PeerVerifier = verifier
	if _, err := atls.Dial(t.Context(), "127.0.0.1:1", client); !errors.Is(err, atls.ErrConfig) {
		t.Errorf("verifier on a client that attests no server: %v", err)
	}
	if _, err := atls.Listen("127.0.0.1:0", withMode(f.a.Config(t, f.b), atls.Mode(7))); !errors.Is(err, atls.ErrConfig) {
		t.Errorf("unknown mode: %v", err)
	}
}

// ZT-29 and ZT-30 on the wire: the server's request is machine-readable JSON stating its mode;
// its response carries a report exactly when the mode makes the server present one; and each
// request and response meets its size bound.
func TestModeOnTheWire(t *testing.T) {
	for _, m := range modes {
		t.Run(m.mode.String(), func(t *testing.T) {
			f := newFixture(t)
			ln := listen(t, withMode(f.a.Config(t, f.b), m.mode))
			acc := acceptOne(ln, 15*time.Second)
			c := fakeTLSClient(t, ln.Addr().String(), f.b)

			sendMsg(t, c, attestedtls.AtlsHandshakeRequest{Version: atlsVersion, Attest: m.cmc})
			rawReq := recvMsg(t, c)
			var req map[string]json.RawMessage
			if err := json.Unmarshal(rawReq, &req); err != nil {
				t.Fatalf("the request is not JSON: %v", err)
			}
			var stated attestedtls.AttestSelect
			if err := json.Unmarshal(req["attest"], &stated); err != nil || stated != m.cmc {
				t.Fatalf("the request states mode %s (%v), want %s", req["attest"], err, m.cmc)
			}

			var own []byte
			if m.client {
				own = f.b.Report(t, bindNonce(exporter(t, c), f.b.Cert.Certificate[0]))
			}
			sendMsg(t, c, attestedtls.AtlsHandshakeResponse{Version: atlsVersion, Report: own})
			rawResp := recvMsg(t, c)
			var resp attestedtls.AtlsHandshakeResponse
			if err := json.Unmarshal(rawResp, &resp); err != nil {
				t.Fatalf("the response is not JSON: %v", err)
			}
			if (len(resp.Report) > 0) != m.server || resp.Error != "" {
				t.Fatalf("response: %d report bytes, error %q", len(resp.Report), resp.Error)
			}
			sendMsg(t, c, attestedtls.AtlsHandshakeComplete{Version: atlsVersion, Success: true})
			recvMsg(t, c)
			if a := <-acc; a.err != nil {
				t.Fatalf("the server refused the fake client: %v", a.err)
			}

			checkSizes(t, "server", rawReq, own, rawResp, resp.Report)
		})
	}
}

// emptyResponseBound bounds a response that presents no report (ZT-30).
const emptyResponseBound = 64

// checkSizes applies the size rule of ZT-29 and ZT-30 to one end's messages: its request against
// the report that answers it, its response besides its report against that report.
func checkSizes(t *testing.T, end string, request, answeringReport, response, ownReport []byte) {
	t.Helper()
	var req attestedtls.AtlsHandshakeRequest
	if err := json.Unmarshal(request, &req); err != nil {
		t.Fatal(err)
	}
	bare, err := json.Marshal(attestedtls.AtlsHandshakeRequest{Version: req.Version, Attest: req.Attest})
	if err != nil {
		t.Fatal(err)
	}
	if extra := len(request) - len(bare); extra > len(answeringReport) {
		t.Errorf("%s: %d optional request bytes, %d answering report bytes", end, extra, len(answeringReport))
	}
	rest := len(withoutReport(t, response))
	switch {
	case len(ownReport) > 0 && rest >= len(ownReport):
		t.Errorf("%s: response besides its report %d bytes, report %d bytes", end, rest, len(ownReport))
	case len(ownReport) == 0 && rest > emptyResponseBound:
		t.Errorf("%s: a response without a report carries %d bytes", end, rest)
	}
}

// withoutReport is the message with its report member removed, every other member kept.
func withoutReport(t *testing.T, raw []byte) []byte {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	delete(m, "report")
	out, _ := json.Marshal(m)
	return out
}

// ZT-29 and ZT-30 from the client: a real dialer's request states its mode, its response carries
// a report exactly when the mode makes the client present one, and the rest of each message is
// smaller than that report.
func TestClientModeOnTheWire(t *testing.T) {
	for _, m := range modes {
		t.Run(m.mode.String(), func(t *testing.T) {
			f := newFixture(t)
			got := make(chan [3][]byte, 1)
			addr := fakeTLSServer(t, f.a, func(c *tls.Conn) {
				req := recvMsg(t, c)
				sendMsg(t, c, attestedtls.AtlsHandshakeRequest{Version: atlsVersion, Attest: m.cmc})
				resp := recvMsg(t, c)
				// The report this server would answer the client's request with, bound to this
				// session and to the server's certificate.
				var answer []byte
				if m.server {
					answer = f.a.Report(t, bindNonce(exporter(t, c), f.a.Cert.Certificate[0]))
				}
				got <- [3][]byte{req, resp, answer}
				_ = c.Close()
			})
			_, _ = dial(t, addr, withMode(f.b.Config(t, f.a), m.mode))
			var msgs [3][]byte
			select {
			case msgs = <-got:
			case <-time.After(15 * time.Second):
				t.Fatal("the fake server captured no request and response")
			}
			var req map[string]json.RawMessage
			var resp attestedtls.AtlsHandshakeResponse
			if json.Unmarshal(msgs[0], &req) != nil || json.Unmarshal(msgs[1], &resp) != nil {
				t.Fatalf("not JSON: %s / %s", msgs[0], msgs[1])
			}
			var stated attestedtls.AttestSelect
			if raw, ok := req["attest"]; !ok || json.Unmarshal(raw, &stated) != nil || stated != m.cmc {
				t.Fatalf("client request states mode %s, want %s", req["attest"], m.cmc)
			}
			if (len(resp.Report) > 0) != m.client || resp.Error != "" {
				t.Fatalf("client response: %d report bytes, error %q", len(resp.Report), resp.Error)
			}
			checkSizes(t, "client", msgs[0], msgs[2], msgs[1], resp.Report)
		})
	}
}

// Two CMC v0.9.15 limitations of the one-sided modes, pinned so that a CMC change is noticed
// (docs/attested-channel.md, N10 and N11).
func TestOneSidedModeLimitations(t *testing.T) {
	// N10: a report the mode does not ask for is ignored, not refused.
	t.Run("unsolicited report", func(t *testing.T) {
		f := newFixture(t)
		ln := listen(t, withMode(f.a.Config(t, f.b), atls.ModeServer))
		acc := acceptOne(ln, 15*time.Second)
		c := fakeTLSClient(t, ln.Addr().String(), f.b)
		sendMsg(t, c, attestedtls.AtlsHandshakeRequest{Version: atlsVersion, Attest: attestedtls.Attest_Server})
		recvMsg(t, c)
		sendMsg(t, c, attestedtls.AtlsHandshakeResponse{Version: atlsVersion, Report: f.b.Report(t, bindNonce(exporter(t, c), f.b.Cert.Certificate[0]))})
		recvMsg(t, c)
		sendMsg(t, c, attestedtls.AtlsHandshakeComplete{Version: atlsVersion, Success: true})
		recvMsg(t, c)
		a := <-acc
		if a.err != nil || a.conn.Peer().Verdict != atls.VerdictNotAttested {
			t.Fatalf("CMC now treats an unsolicited report differently: %v", a.err)
		}
	})
	// N11: when this end's own report cannot be produced, CMC tells only the peer, and here, where
	// this end has no verdict of its own to give, its handshake-complete message still says
	// success. An honest peer refuses, and so the channel fails at both ends; a peer that claims
	// success anyway is refused by the wrapper, which returns no channel without its own report.
	t.Run("own attester down", func(t *testing.T) {
		f := newFixture(t)
		server := withMode(f.a.Config(t, f.b), atls.ModeServer)
		server.CmcdAddr = atlstest.UnreachableCmcd(t)
		ln := listen(t, server)
		acc := acceptOne(ln, 15*time.Second)
		if _, err := dial(t, ln.Addr().String(), withMode(f.b.Config(t, f.a), atls.ModeServer)); err == nil {
			t.Fatal("an honest client accepted a server without a report")
		}
		a := <-acc
		if a.conn != nil {
			t.Fatal("the server kept a channel its honest client refused")
		}
		assertRefusal(t, a.err, atls.ErrAttesterUnavailable)
		acc = acceptOne(ln, 15*time.Second)
		c := fakeTLSClient(t, ln.Addr().String(), f.b)
		sendMsg(t, c, attestedtls.AtlsHandshakeRequest{Version: atlsVersion, Attest: attestedtls.Attest_Server})
		recvMsg(t, c)
		sendMsg(t, c, attestedtls.AtlsHandshakeResponse{Version: atlsVersion})
		resp := recvMsg(t, c)
		sendMsg(t, c, attestedtls.AtlsHandshakeComplete{Version: atlsVersion, Success: true})
		done := recvMsg(t, c)
		var r attestedtls.AtlsHandshakeResponse
		if err := json.Unmarshal(resp, &r); err != nil || r.Error == "" || len(r.Report) != 0 {
			t.Fatalf("CMC no longer reports its failure to the peer: %s", resp)
		}
		var said attestedtls.AtlsHandshakeComplete
		if err := json.Unmarshal(done, &said); err != nil || !said.Success {
			t.Fatalf("CMC now tells the peer of its own failed report: %s", done)
		}
		a = <-acc
		if a.conn != nil {
			t.Fatal("the server returned a channel without its own report")
		}
		assertRefusal(t, a.err, atls.ErrAttesterUnavailable)
		expectClosed(t, c)
	})
}

// completeAfter reads the server's messages after the fake client's last one until its
// handshake-complete message, and returns that message. A response met on the way is returned too.
func completeAfter(t *testing.T, c *tls.Conn) (attestedtls.AtlsHandshakeComplete, []byte) {
	t.Helper()
	var response []byte
	for range 2 {
		raw := recvMsg(t, c)
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("the server sent a message that is not JSON: %q", raw)
		}
		if _, ok := m["success"]; ok {
			var done attestedtls.AtlsHandshakeComplete
			_ = json.Unmarshal(raw, &done)
			return done, response
		}
		response = raw
	}
	t.Fatal("the server sent no handshake-complete message")
	return attestedtls.AtlsHandshakeComplete{}, nil
}

// ZT-29: a malformed request, or one asking for attestation information this end does not
// support, does not advance the handshake: the listener presents no report, tells the client the
// attestation failed and returns no channel.
func TestMalformedRequestDoesNotAdvance(t *testing.T) {
	for name, raw := range map[string][]byte{
		"not JSON":        []byte("GET / HTTP/1.1\r\nHost: zone-b\r\n\r\n"),
		"unknown version": []byte(`{"version":"0.0.1","attest":0}`),
		"unknown mode":    []byte(`{"version":"` + atlsVersion + `","attest":7}`),
		"no attestation":  []byte(`{"version":"` + atlsVersion + `","attest":3}`),
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			ln := listen(t, f.b.Config(t, f.a))
			acc := acceptOne(ln, 15*time.Second)
			c := fakeTLSClient(t, ln.Addr().String(), f.a)
			recvMsg(t, c) // the server's own request
			if err := attestedtls.Write(raw, c); err != nil {
				t.Fatal(err)
			}
			done, response := completeAfter(t, c)
			if response != nil || done.Success || done.Error == "" {
				t.Fatalf("after a malformed request: response %q, complete %+v", response, done)
			}
			_ = c.Close()
			assertAnyRefusal(t, (<-acc).err)
			if attest, verify := f.b.CmcdCalls(); attest != 0 || verify != 0 {
				t.Errorf("the server's cmcd made %d reports and %d verifications", attest, verify)
			}
		})
	}
}

// ZT-30: a malformed response is rejected by the receiving end: the listener verifies nothing it
// cannot read, tells the client the attestation failed and returns no channel.
func TestMalformedResponseRejected(t *testing.T) {
	for name, c := range map[string]struct {
		raw      func(t *testing.T, c *tls.Conn) []byte
		verified int64 // whether the server's cmcd was asked to verify what it received
	}{
		"not JSON": {raw: func(*testing.T, *tls.Conn) []byte { return []byte("not an attestation response") }, verified: 0},
		"unknown version": {raw: func(*testing.T, *tls.Conn) []byte {
			return []byte(`{"version":"0.0.1","report":"` + base64.StdEncoding.EncodeToString([]byte("{}")) + `"}`)
		}, verified: 0},
		"no report where one is required": {raw: func(*testing.T, *tls.Conn) []byte {
			return []byte(`{"version":"` + atlsVersion + `"}`)
		}, verified: 1},
		"report that is not a report": {raw: func(*testing.T, *tls.Conn) []byte {
			return []byte(`{"version":"` + atlsVersion + `","report":"` + base64.StdEncoding.EncodeToString([]byte("garbage")) + `"}`)
		}, verified: 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			ln := listen(t, f.b.Config(t, f.a))
			acc := acceptOne(ln, 15*time.Second)
			conn := fakeTLSClient(t, ln.Addr().String(), f.a)
			sendMsg(t, conn, attestedtls.AtlsHandshakeRequest{Version: atlsVersion, Attest: attestedtls.Attest_Mutual})
			recvMsg(t, conn) // the server's request
			// The server's response is read before the malformed message goes out: CMC v0.9.15
			// writes its refusal while its own response may still be on the way, and the two can
			// arrive interleaved (N5).
			recvMsg(t, conn)
			if err := attestedtls.Write(c.raw(t, conn), conn); err != nil {
				t.Fatal(err)
			}
			done, _ := completeAfter(t, conn)
			if done.Success || done.Error == "" {
				t.Fatalf("after a malformed response the server completed with %+v", done)
			}
			_ = conn.Close()
			a := <-acc
			assertAnyRefusal(t, a.err)
			if a.conn != nil {
				t.Fatal("a channel was returned")
			}
			if _, verify := f.b.CmcdCalls(); verify != c.verified {
				t.Errorf("the server's cmcd verified %d times, want %d", verify, c.verified)
			}
		})
	}
}
