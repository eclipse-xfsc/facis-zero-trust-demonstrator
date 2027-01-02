package atls_test

// ZT-70 when the failed attestation is this end's own: its attester cannot produce the report.
// CMC v0.9.15 then states the error only in its response to the peer (limitation N11), so a peer
// that ignores the error and says success would get a channel without this end's evidence. The
// wrapper refuses on its own: the tests drive a real end, and a real gateway in both roles, whose
// stand-in attester fails only the report, against an honest end and against a hand-made peer that
// claims success. Every case has a control in which the same code runs with a working attester.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Fraunhofer-AISEC/cmc/attestedtls"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/atlstest"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/connectorgateway"
)

// noReportCloseBound is how long after the peer's last message the failing end may take to close
// the connection.
const noReportCloseBound = 3 * time.Second

const (
	noReportRequest = "GET /own-report HTTP/1.1\r\nHost: destination.example\r\n\r\n"
	noReportReply   = "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\ndestination"
)

// noReportFaults are the ways the local attester fails to produce the report.
var noReportFaults = []struct {
	name  string
	fault atlstest.AttestFault
}{
	{"attester returns an error", atlstest.AttestFails},
	{"attester returns an empty report", atlstest.AttestEmpty},
}

// claimed is what a hand-made peer saw of a real end in mutual mode. The peer presents a valid
// report of its own bound to the session, ignores whatever the real end's response says and
// answers the real end's handshake-complete message with success true.
type claimed struct {
	response attestedtls.AtlsHandshakeResponse // the real end's response
	complete attestedtls.AtlsHandshakeComplete // the real end's handshake-complete message
	err      error                             // the exchange broke off
	last     time.Time                         // when the peer sent its success
}

// claimSuccess runs the attestation exchange of a peer that claims success on c. Both ends send
// their request first, so the order is the same against a listener and a dialer.
func claimSuccess(t *testing.T, c *tls.Conn, peer *atlstest.Zone) (w claimed) {
	var raw []byte
	if _, w.err = readFrame(c); w.err != nil { // the real end's request
		return w
	}
	if w.err = attestedtls.Write(mutualRequest(), c); w.err != nil {
		return w
	}
	if raw, w.err = readFrame(c); w.err != nil {
		return w
	}
	if w.err = json.Unmarshal(raw, &w.response); w.err != nil {
		return w
	}
	report := peer.Report(t, bindNonce(exporter(t, c), peer.Cert.Certificate[0]))
	if w.err = attestedtls.Write(responseWith(report), c); w.err != nil {
		return w
	}
	if raw, w.err = readFrame(c); w.err != nil {
		return w
	}
	if w.err = json.Unmarshal(raw, &w.complete); w.err != nil {
		return w
	}
	w.err = writeMsg(c, peerAccepts)
	w.last = time.Now()
	return w
}

// refusedOnTheWire checks what the peer that claims success was told by an end whose own report
// failed: a response without a report (and with the error, when the attester gave one), then a
// handshake-complete message saying success false with an error.
func refusedOnTheWire(t *testing.T, w claimed, fault atlstest.AttestFault) {
	t.Helper()
	if w.err != nil {
		t.Fatalf("the exchange broke off: %v", w.err)
	}
	if len(w.response.Report) != 0 || (fault == atlstest.AttestFails && strings.TrimSpace(w.response.Error) == "") {
		t.Errorf("the failing end's response carries %d report bytes and the error %q, want no report and the error",
			len(w.response.Report), w.response.Error)
	}
	if w.complete.Success || strings.TrimSpace(w.complete.Error) == "" {
		t.Errorf("the failing end told its peer success=%t error=%q, want success false with an error",
			w.complete.Success, w.complete.Error)
	}
}

// refusedLocally checks the failing end kept no channel and names its own attester.
func refusedLocally(t *testing.T, end string, conn *atls.Conn, err error) {
	t.Helper()
	if conn != nil {
		t.Errorf("CHANNEL ESTABLISHED: the %s returned a channel although it presented no report", end)
		return
	}
	assertRefusal(t, err, atls.ErrAttesterUnavailable)
}

// TestOwnReportFailureRefusesChannel: in mutual mode, at the listener and at the dialer, an end
// whose attester cannot produce its report keeps no channel: not with an honest peer, which
// refuses too, and not with a peer that claims success. Against that peer the end's own
// handshake-complete message says success false, it sends nothing after it, reads no application
// data and closes the connection itself. The control is the same peer and a working attester.
func TestOwnReportFailureRefusesChannel(t *testing.T) {
	// outcome is one handshake of a real end against the peer that claims success: what the peer
	// saw, what the real end returned, and what followed the peer's success on the wire.
	type outcome struct {
		w      claimed
		conn   *atls.Conn
		err    error
		after  []byte
		closed bool
		in     time.Duration
	}
	// listenerVersus runs a real listener of zone b against the peer that claims success.
	listenerVersus := func(t *testing.T, fault atlstest.AttestFault) outcome {
		f := newFixture(t)
		f.b.SetAttestFault(fault)
		ln := listen(t, f.b.Config(t, f.a))
		acc := acceptOne(ln, 20*time.Second)
		c := fakeTLSClient(t, ln.Addr().String(), f.a)
		w := claimSuccess(t, c, f.a)
		_, _ = c.Write(appData)
		a := <-acc
		if a.conn != nil {
			t.Cleanup(func() { _ = a.conn.Close() })
		}
		wait := noReportCloseBound
		if a.conn != nil {
			wait = quietWait
		}
		after, closed := afterLast(c, wait)
		return outcome{w, a.conn, a.err, after, closed, time.Since(w.last)}
	}
	// dialerVersus runs a real dialer of zone a against the peer that claims success. Garbage
	// collection is off, so a close the peer sees is the dialer's own.
	dialerVersus := func(t *testing.T, fault atlstest.AttestFault) outcome {
		f := newFixture(t)
		f.a.SetAttestFault(fault)
		noCollection(t)
		type seen struct {
			w      claimed
			after  []byte
			closed bool
			in     time.Duration
			conn   *tls.Conn
		}
		got := make(chan seen, 1)
		dialed := make(chan bool, 1)
		addr := fakeTLSServer(t, f.b, func(c *tls.Conn) {
			s := seen{w: claimSuccess(t, c, f.b), conn: c}
			_, _ = c.Write(appData)
			wait := noReportCloseBound
			if <-dialed {
				wait = quietWait
			}
			s.after, s.closed = afterLast(c, wait)
			s.in = time.Since(s.w.last)
			got <- s
		})
		conn, err := dial(t, addr, f.a.Config(t, f.b))
		dialed <- conn != nil
		if conn != nil {
			t.Cleanup(func() { _ = conn.Close() })
		}
		select {
		case s := <-got:
			t.Cleanup(func() { _ = s.conn.Close() })
			return outcome{s.w, conn, err, s.after, s.closed, s.in}
		case <-time.After(2 * wireWait):
			t.Fatal("the hand-made server did not finish")
			return outcome{}
		}
	}
	// carried checks the control: the channel exists and carries the peer's application data.
	carried := func(t *testing.T, end string, o outcome) {
		t.Helper()
		w, conn, closed := o.w, o.conn, o.closed
		if w.err != nil || o.err != nil || conn == nil {
			t.Fatalf("control: the %s returned %v (exchange: %v), want a channel", end, o.err, w.err)
		}
		if len(w.response.Report) == 0 || w.response.Error != "" || !w.complete.Success {
			t.Errorf("control: the %s sent %d report bytes, error %q, success=%t", end, len(w.response.Report), w.response.Error, w.complete.Success)
		}
		if closed {
			t.Errorf("control: the %s closed the connection", end)
		}
		got := make([]byte, len(appData))
		_ = conn.SetReadDeadline(time.Now().Add(wireWait))
		if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, appData) {
			t.Errorf("control: the %s read %q (%v), want the peer's application data", end, got, err)
		}
		t.Logf("RESULT %s | working attester | peer claims success | channel established, %d application bytes read", end, len(got))
	}
	// refused checks a failing end: told its peer failure, kept no channel, sent nothing more, closed.
	refused := func(t *testing.T, end, name string, fault atlstest.AttestFault, o outcome) {
		t.Helper()
		t.Logf("RESULT %s | %s | peer claims success | channel=%t refusal=%v | told success=%t | %d bytes after | closed=%t in %v",
			end, name, o.conn != nil, o.err, o.w.complete.Success, len(o.after), o.closed, o.in.Round(100*time.Microsecond))
		refusedOnTheWire(t, o.w, fault)
		refusedLocally(t, end, o.conn, o.err)
		if len(o.after) != 0 || !o.closed || o.in > noReportCloseBound {
			t.Errorf("after the peer's success the %s sent %d bytes, closed=%t after %v; want 0 bytes and a close within %v", end, len(o.after), o.closed, o.in, noReportCloseBound)
		}
	}

	t.Run("listener/control, peer claims success", func(t *testing.T) {
		carried(t, "listener", listenerVersus(t, atlstest.AttestWorks))
	})
	t.Run("dialer/control, peer claims success", func(t *testing.T) {
		carried(t, "dialer", dialerVersus(t, atlstest.AttestWorks))
	})
	for _, nf := range noReportFaults {
		t.Run("listener/"+nf.name+"/peer claims success", func(t *testing.T) {
			refused(t, "listener", nf.name, nf.fault, listenerVersus(t, nf.fault))
		})
		t.Run("dialer/"+nf.name+"/peer claims success", func(t *testing.T) {
			refused(t, "dialer", nf.name, nf.fault, dialerVersus(t, nf.fault))
		})
		t.Run("listener/"+nf.name+"/honest peer", func(t *testing.T) {
			f := newFixture(t)
			f.b.SetAttestFault(nf.fault)
			ln := listen(t, f.b.Config(t, f.a))
			acc := acceptOne(ln, 20*time.Second)
			conn, err := dial(t, ln.Addr().String(), f.a.Config(t, f.b))
			if conn != nil {
				_ = conn.Close()
				t.Fatal("the honest dialer kept a channel with a listener that presented no report")
			}
			assertAnyRefusal(t, err)
			a := <-acc
			refusedLocally(t, "listener", a.conn, a.err)
			t.Logf("RESULT listener | %s | honest peer | listener: %v | peer: %v", nf.name, a.err, err)
		})
		t.Run("dialer/"+nf.name+"/honest peer", func(t *testing.T) {
			f := newFixture(t)
			f.a.SetAttestFault(nf.fault)
			ln := listen(t, f.b.Config(t, f.a))
			acc := acceptOne(ln, 20*time.Second)
			conn, err := dial(t, ln.Addr().String(), f.a.Config(t, f.b))
			refusedLocally(t, "dialer", conn, err)
			a := <-acc
			if a.conn != nil {
				_ = a.conn.Close()
				t.Fatal("the honest listener kept a channel with a dialer that presented no report")
			}
			assertAnyRefusal(t, a.err)
			t.Logf("RESULT dialer | %s | honest peer | dialer: %v | peer: %v", nf.name, err, a.err)
		})
	}
}

// A PeerVerifier is not asked about a peer when this end's own report failed.
func TestOwnReportFailureAsksNoVerifier(t *testing.T) {
	f := newFixture(t)
	f.b.SetAttestFault(atlstest.AttestFails)
	cfg := f.b.Config(t, f.a)
	asked := make(chan struct{}, 1)
	cfg.PeerVerifier = atls.PeerVerifierFunc(func(context.Context, atls.PeerAttestation) error {
		asked <- struct{}{}
		return nil
	})
	ln := listen(t, cfg)
	acc := acceptOne(ln, 20*time.Second)
	c := fakeTLSClient(t, ln.Addr().String(), f.a)
	w := claimSuccess(t, c, f.a)
	a := <-acc
	refusedOnTheWire(t, w, atlstest.AttestFails)
	refusedLocally(t, "listener", a.conn, a.err)
	select {
	case <-asked:
		t.Error("the peer verifier was asked although this end presented no report")
	default:
	}
}

// gatewayRecords collects the decisions one gateway recorded.
type gatewayRecords struct {
	mu      sync.Mutex
	entries []connectorgateway.Event
}

func (g *gatewayRecords) record(e connectorgateway.Event) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.entries = append(g.entries, e)
}

// settled waits for the gateway's first decision, stops the gateway, which waits for every
// connection it was handling, and returns everything it recorded.
func (g *gatewayRecords) settled(t *testing.T, gw *connectorgateway.Gateway) []connectorgateway.Event {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		g.mu.Lock()
		n := len(g.entries)
		g.mu.Unlock()
		if n > 0 {
			break
		}
	}
	_ = gw.Close()
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]connectorgateway.Event(nil), g.entries...)
}

// gatewayRefused checks the gateway recorded exactly one decision, the refusal on its own attester.
func gatewayRefused(t *testing.T, all []connectorgateway.Event) {
	t.Helper()
	for _, e := range all {
		if e.Decision == "established" {
			t.Errorf("CHANNEL ESTABLISHED: the gateway recorded %+v although it presented no report", e)
		}
	}
	if len(all) != 1 || all[0].Decision != "refused" || all[0].Reason != atls.ErrAttesterUnavailable.Error() {
		t.Errorf("the gateway recorded %+v, want one refusal with the reason %q", all, atls.ErrAttesterUnavailable)
	}
}

// readAll reads c until it ends or wait passes: the bytes, whether the stream ended, and when.
func readAll(c net.Conn, wait time.Duration) (data []byte, closed bool, at time.Time) {
	data, closed = afterLast(c, wait)
	return data, closed, time.Now()
}

// TestOwnReportFailureThroughGateway: a real gateway in mutual mode, as ingress (the server of
// the channel) and as egress (its client), whose attester cannot produce its report, against a
// peer that claims success. The gateway records one refusal and no channel, closes the connection
// itself, and the destination receives zero application bytes: the upstream behind the ingress,
// although the peer sent a request, and the peer of the egress, although the local caller sent
// one. Nobody gets a reply. With a working attester the same code delivers the request and the
// reply, byte for byte.
func TestOwnReportFailureThroughGateway(t *testing.T) {
	cases := append([]struct {
		name  string
		fault atlstest.AttestFault
	}{{"control, working attester", atlstest.AttestWorks}}, noReportFaults...)

	for _, tc := range cases {
		t.Run("ingress/"+tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.b.SetAttestFault(tc.fault)
			upstream, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = upstream.Close() }()
			// The upstream keeps what its first connection sent, answers a whole request and closes.
			type arrival struct {
				request []byte
				err     error
			}
			arrived := make(chan arrival, 1)
			go func() {
				conn, err := upstream.Accept()
				if err != nil {
					arrived <- arrival{err: err}
					return
				}
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(wireWait))
				request := make([]byte, len(noReportRequest))
				n, err := io.ReadFull(conn, request)
				if err == nil {
					_, err = io.WriteString(conn, noReportReply)
				}
				arrived <- arrival{request: request[:n], err: err}
			}()
			rec := &gatewayRecords{}
			ingress, err := connectorgateway.Start(t.Context(),
				connectorgateway.Config{Role: "ingress", Listen: "127.0.0.1:0", Target: upstream.Addr().String()},
				f.b.Config(t, f.a), rec.record)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ingress.Close() }()

			c := fakeTLSClient(t, ingress.Addr().String(), f.a)
			w := claimSuccess(t, c, f.a)
			if _, err := io.WriteString(c, noReportRequest); err != nil {
				t.Logf("peer: writing the request: %v", err)
			}
			reply, closed, at := readAll(c, wireWait)
			all := rec.settled(t, ingress)
			// The ingress is stopped: whatever it was going to open towards the upstream is open.
			_ = upstream.(*net.TCPListener).SetDeadline(time.Now().Add(500 * time.Millisecond))
			a := <-arrived
			var ne net.Error
			connected := !errors.As(a.err, &ne) || !ne.Timeout()
			t.Logf("RESULT ingress | %s | decisions %+v | told success=%t | upstream: connection=%t, %d application bytes | peer read %d application bytes | closed=%t in %v",
				tc.name, all, w.complete.Success, connected, len(a.request), len(reply), closed, at.Sub(w.last).Round(100*time.Microsecond))

			if tc.fault == atlstest.AttestWorks {
				if w.err != nil || len(all) != 1 || all[0].Decision != "established" {
					t.Fatalf("control: the ingress recorded %+v (exchange: %v), want a channel", all, w.err)
				}
				if a.err != nil || string(a.request) != noReportRequest {
					t.Errorf("control: the upstream received %q (%v), want the peer's request", a.request, a.err)
				}
				if string(reply) != noReportReply {
					t.Errorf("control: the peer read %q, want the upstream's reply", reply)
				}
				return
			}
			refusedOnTheWire(t, w, tc.fault)
			gatewayRefused(t, all)
			if connected || len(a.request) != 0 {
				t.Errorf("APPLICATION BYTES PASSED: the upstream got a connection carrying %d bytes %q (%v), want no connection and 0 bytes", len(a.request), a.request, a.err)
			}
			if len(reply) != 0 {
				t.Errorf("the peer read %d bytes after the handshake: %q, want 0", len(reply), reply)
			}
			if in := at.Sub(w.last); !closed || in > noReportCloseBound {
				t.Errorf("the ingress closed=%t %v after the peer's success, want a close within %v", closed, in, noReportCloseBound)
			}
		})

		t.Run("egress/"+tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.a.SetAttestFault(tc.fault)
			noCollection(t)
			// The destination is the peer: after claiming success it keeps every application byte
			// the egress sends, answers a whole request and closes.
			type arrival struct {
				w       claimed
				request []byte
				closed  bool
				at      time.Time
			}
			arrived := make(chan arrival, 1)
			addr := fakeTLSServer(t, f.b, func(c *tls.Conn) {
				defer func() { _ = c.Close() }()
				a := arrival{w: claimSuccess(t, c, f.b)}
				_ = c.SetReadDeadline(time.Now().Add(noReportCloseBound))
				request := make([]byte, len(noReportRequest))
				n, err := io.ReadFull(c, request)
				var ne net.Error
				a.request, a.at, a.closed = request[:n], time.Now(), err != nil && (!errors.As(err, &ne) || !ne.Timeout())
				if err == nil {
					_, _ = io.WriteString(c, noReportReply)
				}
				arrived <- a
			})
			rec := &gatewayRecords{}
			egress, err := connectorgateway.Start(t.Context(),
				connectorgateway.Config{Role: "egress", Listen: "127.0.0.1:0", Target: addr},
				f.a.Config(t, f.b), rec.record)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = egress.Close() }()

			caller, err := net.Dial("tcp", egress.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = caller.Close() }()
			if _, err := io.WriteString(caller, noReportRequest); err != nil {
				t.Fatalf("caller: writing the request: %v", err)
			}
			reply, callerClosed, _ := readAll(caller, 2*wireWait)
			var a arrival
			select {
			case a = <-arrived:
			case <-time.After(2 * wireWait):
				t.Fatal("the hand-made destination did not finish")
			}
			all := rec.settled(t, egress)
			w := a.w
			t.Logf("RESULT egress | %s | decisions %+v | told success=%t | destination read %d application bytes | caller read %d bytes, closed=%t | destination saw close=%t in %v",
				tc.name, all, w.complete.Success, len(a.request), len(reply), callerClosed, a.closed, a.at.Sub(w.last).Round(100*time.Microsecond))

			if tc.fault == atlstest.AttestWorks {
				if w.err != nil || len(all) != 1 || all[0].Decision != "established" {
					t.Fatalf("control: the egress recorded %+v (exchange: %v), want a channel", all, w.err)
				}
				if string(a.request) != noReportRequest {
					t.Errorf("control: the destination received %q, want the caller's request", a.request)
				}
				if string(reply) != noReportReply {
					t.Errorf("control: the caller read %q, want the destination's reply", reply)
				}
				return
			}
			refusedOnTheWire(t, w, tc.fault)
			gatewayRefused(t, all)
			if len(a.request) != 0 {
				t.Errorf("APPLICATION BYTES PASSED: the destination read %d bytes %q after the attestation messages, want 0", len(a.request), a.request)
			}
			if len(reply) != 0 || !callerClosed {
				t.Errorf("the caller read %d bytes %q, closed=%t; want 0 bytes and a closed connection", len(reply), reply, callerClosed)
			}
			if in := a.at.Sub(w.last); !a.closed || in > noReportCloseBound {
				t.Errorf("the egress closed=%t %v after the peer's success, want a close within %v", a.closed, in, noReportCloseBound)
			}
		})
	}
}
