package atls_test

// Tests for the resource and timing bounds of the listener and Dial: connections waiting for a
// handshake slot, connections nobody accepts before their validity ends, and peer verification
// within the handshake deadline and slot.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/atlstest"
)

// listenerHandlers counts the goroutines that handle one incoming connection of a listener.
func listenerHandlers() int {
	buf := make([]byte, 1<<22)
	buf = buf[:runtime.Stack(buf, true)]
	n := 0
	for _, g := range bytes.Split(buf, []byte("\n\n")) {
		if bytes.Contains(g, []byte("atls.(*Listener).handle(")) {
			n++
		}
	}
	return n
}

// openDescriptors counts the open file descriptors of the process.
func openDescriptors(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("cannot count descriptors: %v", err)
	}
	return len(entries)
}

// More clients than the cap connect and stay silent. The listener holds a goroutine and a
// descriptor only for the connections it handshakes; the others wait in the kernel backlog. Each
// silent client is closed when its handshake times out, and an honest client is accepted after.
func TestSilentClientsWaitInBacklog(t *testing.T) {
	f := newFixture(t)
	const silent, capacity = 8, 2
	const timeout = time.Second
	sc := f.b.Config(t, f.a)
	sc.MaxConcurrentHandshakes = capacity
	sc.HandshakeTimeout = timeout
	ln := listen(t, sc)

	fdsBefore := openDescriptors(t)
	start := time.Now()
	clients := make([]net.Conn, 0, silent)
	for range silent {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		clients = append(clients, c)
	}
	// Give the listener time to accept whatever it is going to accept, well within the timeout.
	time.Sleep(timeout / 3)
	if n := listenerHandlers(); n > capacity {
		t.Fatalf("listener runs %d connection goroutines for %d silent clients, cap %d", n, silent, capacity)
	}
	// The process holds one descriptor per client end, plus one per connection the listener
	// accepted; allow one more for anything else the runtime opens meanwhile.
	if extra := openDescriptors(t) - fdsBefore - silent; extra > capacity+1 {
		t.Fatalf("listener holds %d descriptors for %d silent clients, cap %d", extra, silent, capacity)
	}

	// Every silent client is closed once its handshake times out: they are handshaken cap at a
	// time, so the last batch ends after silent/cap timeouts.
	drained := time.Duration(silent/capacity) * timeout
	for i, c := range clients {
		_ = c.SetReadDeadline(start.Add(drained + 3*time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatalf("silent client %d received data", i)
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatalf("silent client %d still open after %v", i, time.Since(start))
		}
	}
	if d := time.Since(start); d < timeout {
		t.Fatalf("silent clients closed after %v, before the handshake timeout %v", d, timeout)
	}

	// The refusals of the silent clients are reported first; then the honest client's channel.
	cc := f.a.Config(t, f.b)
	cc.HandshakeTimeout = 20 * time.Second
	type dialed struct {
		c   *atls.Conn
		err error
	}
	dc := make(chan dialed, 1)
	go func() {
		c, err := dial(t, ln.Addr().String(), cc)
		dc <- dialed{c, err}
	}()
	refusals := 0
	for {
		a := <-acceptOne(ln, 20*time.Second)
		if a.err != nil {
			if !errors.Is(a.err, atls.ErrHandshakeTimeout) {
				t.Fatalf("silent client refused with %v, want a handshake timeout", a.err)
			}
			refusals++
			if refusals > silent {
				t.Fatalf("more refusals than silent clients: %v", a.err)
			}
			continue
		}
		defer func() { _ = a.conn.Close() }()
		break
	}
	d := <-dc
	if d.err != nil {
		t.Fatalf("honest client: %v", d.err)
	}
	_ = d.c.Close()
	if refusals != silent {
		t.Fatalf("%d refusals for %d silent clients", refusals, silent)
	}
}

// expiringFixture is a fixture whose dialing zone's evidence ends on a whole second about two
// seconds from now (signed metadata states its validity in whole seconds); end is that second.
func expiringFixture(t *testing.T) (f *fixture, end time.Time) {
	t.Helper()
	// Start just after a whole second, so the evidence has close to two seconds left.
	next := time.Now().Truncate(time.Second).Add(time.Second)
	time.Sleep(time.Until(next) + 20*time.Millisecond)
	end = next.Add(2 * time.Second)
	return newFixture(t, atlstest.WithEvidenceValidity(time.Now().Add(-time.Minute), end)), end
}

// handshakeUnaccepted completes one handshake against ln without calling Accept and returns the
// dialer's end.
func handshakeUnaccepted(t *testing.T, ln *atls.Listener, f *fixture) *atls.Conn {
	t.Helper()
	cli, err := dial(t, ln.Addr().String(), f.a.Config(t, f.b))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	return cli
}

// sleepPast sleeps until two seconds have passed since from, and at least until after end.
func sleepPast(from, end time.Time) {
	until := from.Add(2 * time.Second)
	if !until.After(end) {
		until = end.Add(200 * time.Millisecond)
	}
	time.Sleep(time.Until(until))
}

// A handshaken connection that nobody accepts before its ValidUntil is closed and refused; Accept
// never returns a connection whose validity has passed.
func TestPendingConnectionExpires(t *testing.T) {
	t.Run("accept called after the evidence expired", func(t *testing.T) {
		f, end := expiringFixture(t)
		ln := listen(t, f.b.Config(t, f.a))
		cli := handshakeUnaccepted(t, ln, f)
		if !time.Now().Before(end) {
			t.Fatal("the handshake ended after the evidence expired")
		}
		sleepPast(time.Now(), end)
		err := (<-acceptOne(ln, 5*time.Second)).err
		assertRefusal(t, err, atls.ErrEvidenceExpired)
		if ae := refusalError(t, err); ae.Peer == nil || ae.Peer.String() != cli.LocalAddr().String() {
			t.Fatalf("refusal names peer %v, want %s", ae.Peer, cli.LocalAddr())
		}
		expectClosed(t, cli)
	})
	t.Run("nobody accepts before the evidence expires", func(t *testing.T) {
		f, end := expiringFixture(t)
		ln := listen(t, f.b.Config(t, f.a))
		cli := handshakeUnaccepted(t, ln, f)
		// The listener closes the connection at its ValidUntil without any Accept call.
		_ = cli.SetReadDeadline(end.Add(2 * time.Second))
		if _, err := cli.Read(make([]byte, 1)); err == nil {
			t.Fatal("the dialer received data")
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("the listener did not close the connection at its ValidUntil")
		}
		if time.Now().Before(end) {
			t.Fatalf("the listener closed the connection before its ValidUntil %v", end)
		}
		assertRefusal(t, (<-acceptOne(ln, 5*time.Second)).err, atls.ErrEvidenceExpired)
	})
	t.Run("channel lifetime ends first", func(t *testing.T) {
		f := newFixture(t)
		sc := f.b.Config(t, f.a)
		sc.ChannelLifetime = time.Second
		ln := listen(t, sc)
		handshakeUnaccepted(t, ln, f)
		time.Sleep(2 * time.Second)
		assertRefusal(t, (<-acceptOne(ln, 5*time.Second)).err, atls.ErrHandshakeTimeout)
	})
	t.Run("accept called in time", func(t *testing.T) {
		f, end := expiringFixture(t)
		ln := listen(t, f.b.Config(t, f.a))
		cli := handshakeUnaccepted(t, ln, f)
		a := <-acceptOne(ln, 5*time.Second)
		if a.err != nil {
			t.Fatalf("accept in time: %v", a.err)
		}
		defer func() { _ = a.conn.Close() }()
		if p := a.conn.Peer(); !p.ValidUntil.Equal(end) || !p.EvidenceNotAfter.Equal(end) {
			t.Fatalf("ValidUntil %v / EvidenceNotAfter %v, want %v", p.ValidUntil, p.EvidenceNotAfter, end)
		}
		exchange(t, cli, a.conn, "in time")
	})
}

// Verifiers for the slow-verifier tests: one waits for its context to end, one sleeps past the
// deadline ignoring its context and then accepts the peer.
var (
	blockingVerifier = atls.PeerVerifierFunc(func(ctx context.Context, _ atls.PeerAttestation) error {
		<-ctx.Done()
		return ctx.Err()
	})
	lateVerifier = atls.PeerVerifierFunc(func(context.Context, atls.PeerAttestation) error {
		time.Sleep(3 * time.Second)
		return nil
	})
)

// The PeerVerifier runs within the handshake deadline: a verifier still running when the deadline
// passes refuses the channel as a handshake timeout, whether it honours its context or not.
func TestSlowVerifierTimesOut(t *testing.T) {
	f := newFixture(t)
	const deadline = 1500 * time.Millisecond
	verifiers := map[string]atls.PeerVerifier{"honours its context": blockingVerifier, "ignores its context": lateVerifier}

	for name, v := range verifiers {
		t.Run("dialer, verifier "+name, func(t *testing.T) {
			ln := listen(t, f.b.Config(t, f.a))
			acc := acceptOne(ln, 15*time.Second)
			cc := f.a.Config(t, f.b)
			cc.HandshakeTimeout = deadline
			cc.PeerVerifier = v
			start := time.Now()
			c, err := atls.Dial(context.Background(), ln.Addr().String(), cc)
			if c != nil {
				_ = c.Close()
			}
			assertRefusal(t, err, atls.ErrHandshakeTimeout)
			if d := time.Since(start); d > deadline+time.Second {
				t.Fatalf("Dial returned after %v, handshake timeout %v", d, deadline)
			}
			// The mutual dialer owns its connection and closes it at the deadline, before the
			// verifier returns: the server sees the end of the stream, not a message, and keeps no
			// channel.
			srv := <-acc
			if srv.conn != nil {
				_ = srv.conn.Close()
				t.Fatal("the server got a channel from a client whose verifier timed out")
			}
			assertAnyRefusal(t, srv.err)
		})
		// In ModeServer only the dialer attests, through CMC's own Dial, which holds the connection
		// the wrapper cannot close. The dialer stops waiting for its verifier at the deadline, so
		// CMC tells the server success:false then, not when the verifier returns: the server, which
		// waits far longer, is refused by then. (With a verifier that honours its context this
		// passed before too; the one that ignores it is the case that shows the deadline.)
		t.Run("dialer in server mode, verifier "+name, func(t *testing.T) {
			sc := withMode(f.b.Config(t, f.a), atls.ModeServer)
			sc.HandshakeTimeout = 15 * time.Second
			ln := listen(t, sc)
			acc := acceptOne(ln, 15*time.Second)
			cc := withMode(f.a.Config(t, f.b), atls.ModeServer)
			cc.HandshakeTimeout = deadline
			cc.PeerVerifier = v
			start := time.Now()
			c, err := atls.Dial(context.Background(), ln.Addr().String(), cc)
			if c != nil {
				_ = c.Close()
			}
			assertRefusal(t, err, atls.ErrHandshakeTimeout)
			if d := time.Since(start); d > deadline+time.Second {
				t.Fatalf("Dial returned after %v, handshake timeout %v", d, deadline)
			}
			srv := <-acc
			if srv.conn != nil {
				_ = srv.conn.Close()
				t.Fatal("the server got a channel from a client whose verifier timed out")
			}
			// Told in the client's handshake-complete message, not by a closed connection.
			toldFailure(t, srv.err)
			if d := time.Since(start); d > deadline+time.Second {
				t.Fatalf("the server was refused after %v, the client's handshake timeout %v", d, deadline)
			}
		})
		// In ModeClient only the listener attests. It owns its connection and closes it at the
		// deadline, as in the mutual mode.
		t.Run("listener in client mode, verifier "+name, func(t *testing.T) {
			sc := withMode(f.b.Config(t, f.a), atls.ModeClient)
			sc.HandshakeTimeout = deadline
			sc.PeerVerifier = v
			ln := listen(t, sc)
			acc := acceptOne(ln, 15*time.Second)
			start := time.Now()
			cli, err := dial(t, ln.Addr().String(), withMode(f.a.Config(t, f.b), atls.ModeClient))
			if cli != nil {
				_ = cli.Close()
				t.Fatal("the client got a channel from a server whose verifier timed out")
			}
			assertAnyRefusal(t, err)
			if d := time.Since(start); d > deadline+time.Second {
				t.Fatalf("the client was refused after %v, handshake timeout %v", d, deadline)
			}
			assertRefusal(t, (<-acc).err, atls.ErrHandshakeTimeout)
		})
		t.Run("listener, verifier "+name, func(t *testing.T) {
			sc := f.b.Config(t, f.a)
			sc.HandshakeTimeout = deadline
			sc.PeerVerifier = v
			ln := listen(t, sc)
			acc := acceptOne(ln, 15*time.Second)
			start := time.Now()
			cli, err := dial(t, ln.Addr().String(), f.a.Config(t, f.b))
			if cli != nil {
				_ = cli.Close()
				t.Fatal("the client got a channel from a server whose verifier timed out")
			}
			assertAnyRefusal(t, err)
			// The listener closes the connection at the deadline, not when the verifier returns.
			if d := time.Since(start); d > deadline+time.Second {
				t.Fatalf("the client was refused after %v, handshake timeout %v", d, deadline)
			}
			err = (<-acc).err
			assertRefusal(t, err, atls.ErrHandshakeTimeout)
			if ae := refusalError(t, err); ae.Peer == nil {
				t.Fatal("the refusal names no peer")
			}
		})
	}
}

// ZT-30: the evidence validity is checked again once the PeerVerifier accepted. Evidence that ends
// while the verifier runs refuses the channel at the verifying end, and its peer is told so in the
// handshake-complete message: on the dialer and on the listener, in the mutual mode and in the
// one-sided mode in which that end alone verifies.
func TestEvidenceEndsWhileVerifierRuns(t *testing.T) {
	for _, c := range []struct {
		name       string
		mode       atls.Mode
		onListener bool
	}{
		{"dialer, mutual", atls.ModeMutual, false},
		{"dialer, server mode", atls.ModeServer, false},
		{"listener, mutual", atls.ModeMutual, true},
		{"listener, client mode", atls.ModeClient, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, end := expiringFixture(t) // zone a's evidence ends at end
			var calls atomic.Int64
			verifier := atls.PeerVerifierFunc(func(context.Context, atls.PeerAttestation) error {
				calls.Add(1)
				time.Sleep(time.Until(end) + 200*time.Millisecond)
				return nil
			})
			// The verifying end is zone b; zone a, whose evidence ends, is its peer.
			sc, cc := withMode(f.a.Config(t, f.b), c.mode), withMode(f.b.Config(t, f.a), c.mode)
			if c.onListener {
				sc, cc = withMode(f.b.Config(t, f.a), c.mode), withMode(f.a.Config(t, f.b), c.mode)
				sc.PeerVerifier = verifier
			} else {
				cc.PeerVerifier = verifier
			}
			sc.HandshakeTimeout, cc.HandshakeTimeout = 15*time.Second, 15*time.Second
			ln := listen(t, sc)
			acc := acceptOne(ln, 15*time.Second)
			conn, err := atls.Dial(context.Background(), ln.Addr().String(), cc)
			if conn != nil {
				_ = conn.Close()
				t.Fatal("the dialer got a channel")
			}
			srv := <-acc
			if srv.conn != nil {
				_ = srv.conn.Close()
				t.Fatal("the listener got a channel")
			}
			refused, told := err, srv.err
			if c.onListener {
				refused, told = srv.err, err
			}
			assertRefusal(t, refused, atls.ErrEvidenceExpired)
			toldFailure(t, told)
			if n := calls.Load(); n != 1 {
				t.Fatalf("the verifier was asked %d times, want 1", n)
			}
		})
	}
}

// Cancelling the caller's context while the verifier of a one-sided dialer runs refuses the
// channel as a handshake timeout that wraps context.Canceled, and the server is told success:false
// at once, though the verifier ignores its context.
func TestOneSidedVerifierCancelled(t *testing.T) {
	f := newFixture(t)
	sc := withMode(f.b.Config(t, f.a), atls.ModeServer)
	sc.HandshakeTimeout = 15 * time.Second
	ln := listen(t, sc)
	acc := acceptOne(ln, 15*time.Second)
	started, release := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(release) })
	cc := withMode(f.a.Config(t, f.b), atls.ModeServer)
	cc.HandshakeTimeout = 15 * time.Second
	cc.PeerVerifier = atls.PeerVerifierFunc(func(context.Context, atls.PeerAttestation) error {
		close(started)
		<-release // ignores its context
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-started
		cancel()
	}()
	conn, err := atls.Dial(ctx, ln.Addr().String(), cc)
	if conn != nil {
		_ = conn.Close()
		t.Fatal("a channel was returned")
	}
	assertRefusal(t, err, atls.ErrHandshakeTimeout)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("the refusal does not wrap context.Canceled: %v", err)
	}
	srv := <-acc
	if srv.conn != nil {
		_ = srv.conn.Close()
		t.Fatal("the server got a channel")
	}
	toldFailure(t, srv.err)
}

// The dialer of a one-sided mode whose verifier outlives the deadline: CMC tells the server
// success:false at the deadline and the server closes the connection, but the dialer's own socket
// stays open until a garbage collection finalises it (N8). CMC's Dial does not close it and the
// wrapper never holds it. A documented limitation of those modes, which no gateway uses.
func TestOneSidedVerifierTimeoutLeavesSocket(t *testing.T) {
	f := newFixture(t)
	sc := withMode(f.b.Config(t, f.a), atls.ModeServer)
	sc.HandshakeTimeout = 15 * time.Second
	ln := listen(t, sc)
	acc := acceptOne(ln, 15*time.Second)
	addr, client := relayToServer(t, ln.Addr().String())
	const deadline = 1500 * time.Millisecond
	cc := withMode(f.a.Config(t, f.b), atls.ModeServer)
	cc.HandshakeTimeout = deadline
	cc.PeerVerifier = lateVerifier

	noCollection(t)
	start := time.Now()
	c, err := atls.Dial(context.Background(), addr, cc)
	if c != nil {
		_ = c.Close()
		t.Fatal("a channel was returned")
	}
	assertRefusal(t, err, atls.ErrHandshakeTimeout)
	srv := <-acc
	if srv.conn != nil {
		_ = srv.conn.Close()
		t.Fatal("the server got a channel")
	}
	toldFailure(t, srv.err)
	if d := time.Since(start); d > deadline+time.Second {
		t.Fatalf("the server was refused after %v, the client's handshake timeout %v", d, deadline)
	}
	cl := <-client
	if cl == nil {
		t.Fatal("the relay lost the connection")
	}
	t.Cleanup(func() { _ = cl.Close() })
	if after, closed := afterLast(cl, time.Second); len(after) > 0 || closed {
		t.Fatalf("the one-sided dialer now closes its socket (read %q, closed %v): update the limitation", after, closed)
	}
	logClose(t, "dialer, ModeServer, verifier past the deadline", "after a forced collection", closedByCollection(t, cl))
}

// A PeerVerifier of a dialer in ModeServer that takes longer than the attestation component's
// fixed 10 s exchange deadline, under a HandshakeTimeout above 10 s, does not always fail the
// handshake: Dial may fail, or may return a connection the server has already closed. The server
// has nothing to verify in ModeServer: it sends its handshake-complete message with success: true
// at once and gives up when its 10 s deadline passes. Here the verifier returns only after the
// server has given up, and a relay that forwards everything the server sends, its TLS close_notify
// included, and withholds only the FIN and the reset makes Dial return the closed connection. A
// successful Dial there shows that the server was verified, not that it accepted the session.
func TestOneSidedSlowVerifierGetsClosedChannel(t *testing.T) {
	if testing.Short() {
		t.Skip("waits 10 s")
	}
	f := newFixture(t)
	sc := withMode(f.b.Config(t, f.a), atls.ModeServer)
	sc.HandshakeTimeout = 30 * time.Second
	ln := listen(t, sc)
	acc := acceptOne(ln, 30*time.Second)
	var srv accepted
	gaveUp := make(chan struct{})
	go func() { srv = <-acc; close(gaveUp) }()
	addr, client := relayToServer(t, ln.Addr().String())
	cc := withMode(f.a.Config(t, f.b), atls.ModeServer)
	cc.HandshakeTimeout = 30 * time.Second
	cc.PeerVerifier = atls.PeerVerifierFunc(func(context.Context, atls.PeerAttestation) error {
		select { // past the component's 10 s, within HandshakeTimeout
		case <-gaveUp:
		case <-time.After(20 * time.Second):
		}
		return nil
	})

	conn, err := atls.Dial(context.Background(), addr, cc)
	if err != nil {
		t.Fatalf("Dial refused the channel (%v): a dialer in ModeServer whose verifier outlives the component's 10 s now fails; update the documentation of HandshakeTimeout", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	select {
	case <-gaveUp:
	default:
		t.Fatal("the verifier returned before the server gave up")
	}
	if srv.conn != nil {
		_ = srv.conn.Close()
		t.Fatal("the server kept a channel")
	}
	assertRefusal(t, srv.err, atls.ErrHandshakeTimeout)
	// The server's close_notify has already come through the relay: the first read on the returned
	// channel reports the end of the stream.
	cl := <-client
	if cl == nil {
		t.Fatal("the relay lost the connection")
	}
	t.Cleanup(func() { _ = cl.Close() })
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("the first read on the returned channel gave %d bytes and %v, want io.EOF", n, err)
	}
}

// The dialer of a one-sided mode stops waiting for its PeerVerifier at the deadline but keeps its
// handshake slot until the verifier returns, so verifiers that ignore their context never run more
// often at once than MaxConcurrentHandshakes.
func TestOneSidedVerifierKeepsSlot(t *testing.T) {
	f := newFixture(t)
	ln := listen(t, withMode(f.b.Config(t, f.a), atls.ModeServer))
	acceptAll(ln)
	oneSlot := func() atls.Config {
		c := withMode(f.a.Config(t, f.b), atls.ModeServer)
		c.MaxConcurrentHandshakes = 1
		c.HandshakeTimeout = time.Second
		return c
	}
	plain := func() error {
		c, err := atls.Dial(context.Background(), ln.Addr().String(), oneSlot())
		if c != nil {
			_ = c.Close()
		}
		return err
	}
	untilDialed := func(why string, within time.Duration) {
		t.Helper()
		for deadline := time.Now().Add(within); plain() != nil; {
			if time.Now().After(deadline) {
				t.Fatalf("no Dial succeeded with one slot %s", why)
			}
		}
	}
	untilDialed("before the test", wireWait) // no other test's handshake holds a slot

	release := make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(free)
	slow := oneSlot()
	slow.PeerVerifier = atls.PeerVerifierFunc(func(context.Context, atls.PeerAttestation) error {
		<-release // ignores its context
		return nil
	})
	c, err := atls.Dial(context.Background(), ln.Addr().String(), slow)
	if c != nil {
		_ = c.Close()
		t.Fatal("a channel was returned")
	}
	assertRefusal(t, err, atls.ErrHandshakeTimeout)

	// The verifier still runs: the only slot is still taken.
	err = plain()
	assertRefusal(t, err, atls.ErrHandshakeTimeout)
	if !strings.Contains(err.Error(), "no handshake slot") {
		t.Fatalf("refused for another reason than the slot: %v", err)
	}
	free()
	untilDialed("after the verifier returned", closeSlack)
}

// Peer verification holds the handshake slot: with a slow verifier on both ends, no end runs
// more verifications at once than its cap.
func TestSlowVerifiersRespectCap(t *testing.T) {
	f := newFixture(t)
	const clients, capacity = 6, 2
	var srvRunning, srvPeak, cliRunning, cliPeak atomic.Int64
	slow := func(running, peak *atomic.Int64) atls.PeerVerifier {
		return atls.PeerVerifierFunc(func(context.Context, atls.PeerAttestation) error {
			n := running.Add(1)
			for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
			}
			time.Sleep(300 * time.Millisecond)
			running.Add(-1)
			return nil
		})
	}
	sc := f.b.Config(t, f.a)
	sc.MaxConcurrentHandshakes = capacity
	sc.HandshakeTimeout = 30 * time.Second
	sc.PeerVerifier = slow(&srvRunning, &srvPeak)
	ln := listen(t, sc)
	cc := f.a.Config(t, f.b)
	cc.MaxConcurrentHandshakes = capacity
	cc.HandshakeTimeout = 30 * time.Second
	cc.PeerVerifier = slow(&cliRunning, &cliPeak)

	var wg sync.WaitGroup
	errs := make(chan error, 2*clients)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range clients {
			a := <-acceptOne(ln, 30*time.Second)
			if a.err != nil {
				errs <- a.err
				continue
			}
			_ = a.conn.Close()
		}
	}()
	for range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := dial(t, ln.Addr().String(), cc)
			if err != nil {
				errs <- err
				return
			}
			_ = c.Close()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("handshake: %v", err)
	}
	if p := srvPeak.Load(); p > capacity {
		t.Fatalf("listener ran %d verifications at once, cap %d", p, capacity)
	}
	if p := cliPeak.Load(); p > capacity {
		t.Fatalf("dialer ran %d verifications at once, cap %d", p, capacity)
	}
	if srvPeak.Load() < 2 && cliPeak.Load() < 2 {
		t.Fatal("no verifications overlapped; the test proves nothing")
	}
}
