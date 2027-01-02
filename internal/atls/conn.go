package atls

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	ar "github.com/Fraunhofer-AISEC/cmc/attestationreport"
	"github.com/Fraunhofer-AISEC/cmc/attestedtls"
)

// bindingLabel and bindingLen are the RFC 9266 tls-exporter channel binding.
const (
	bindingLabel = "EXPORTER-Channel-Binding"
	bindingLen   = 32
)

// Conn is an established, attested TLS 1.3 connection with mutual certificate authentication.
type Conn struct {
	net.Conn
	tls     *tls.Conn
	binding []byte
	peer    PeerAttestation
}

// Binding returns the RFC 9266 tls-exporter value of this session (label
// "EXPORTER-Channel-Binding", 32 bytes). Both ends of one channel return the same value.
func (c *Conn) Binding() []byte {
	return append([]byte(nil), c.binding...)
}

// Peer returns what the attestation established about the peer.
func (c *Conn) Peer() PeerAttestation {
	p := c.peer
	p.Measurements = append([]Measurement(nil), c.peer.Measurements...)
	return p
}

// ConnectionState returns the TLS state of the connection.
func (c *Conn) ConnectionState() tls.ConnectionState {
	return c.tls.ConnectionState()
}

// Read reads from the channel. io.EOF and timeout errors are returned exactly as the connection
// returns them; any other error is returned as an *Error matching ErrChannelLost that wraps it.
func (c *Conn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	return n, c.transportErr("read failed", err)
}

// Write writes to the channel. Timeout errors are returned exactly as the connection returns
// them; any other error is returned as an *Error matching ErrChannelLost that wraps it. After a
// write deadline has expired the TLS session is broken and the channel must be discarded.
func (c *Conn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	return n, c.transportErr("write failed", err)
}

// transportErr classifies an error of an established channel: io.EOF and timeouts stay as they
// are, so standard-library consumers and the caller's deadlines keep working; everything else
// is a lost channel.
func (c *Conn) transportErr(reason string, err error) error {
	if err == nil || errors.Is(err, io.EOF) {
		return err
	}
	var t interface{ Timeout() bool }
	if errors.As(err, &t) && t.Timeout() {
		return err
	}
	return &Error{Kind: ErrChannelLost, Reason: reason, Err: err, Peer: c.RemoteAddr()}
}

// gate caps concurrent handshakes. Waiters give up when their context ends.
type gate struct {
	mu   sync.Mutex
	n    int
	wake chan struct{}
	// inflight and peak observe the cap in tests.
	inflight atomic.Int64
	peak     atomic.Int64
}

func newGate() *gate { return &gate{wake: make(chan struct{})} }

func (g *gate) acquire(ctx context.Context, limit int) error {
	for {
		g.mu.Lock()
		if g.n < limit {
			g.n++
			g.mu.Unlock()
			cur := g.inflight.Add(1)
			for {
				p := g.peak.Load()
				if cur <= p || g.peak.CompareAndSwap(p, cur) {
					break
				}
			}
			return nil
		}
		wake := g.wake
		g.mu.Unlock()
		select {
		case <-wake:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (g *gate) release() {
	g.inflight.Add(-1)
	g.mu.Lock()
	g.n--
	close(g.wake)
	g.wake = make(chan struct{})
	g.mu.Unlock()
}

// dialGate is shared by all Dial calls of the process: the dialer side of the channel.
var dialGate = newGate()

// responseObserver is the serializer of one handshake's messages. It tells the recorder what this
// end's attestation response carries; what is sent is unchanged.
type responseObserver struct {
	ar.Serializer
	rec *recorder
}

func (o responseObserver) Marshal(v any) ([]byte, error) {
	switch resp := v.(type) {
	case *attestedtls.AtlsHandshakeResponse:
		if resp != nil {
			o.rec.sawResponse(resp.Report, resp.Error)
		}
	case attestedtls.AtlsHandshakeResponse:
		o.rec.sawResponse(resp.Report, resp.Error)
	}
	return o.Serializer.Marshal(v)
}

// cmcConfig builds the per-connection CMC configuration: this zone's attester, the configured
// attestation mode over mTLS, JSON handshake messages, and a callback bound to this connection only.
func (p *prepared) cmcOptions(rec *recorder) ([]attestedtls.ConnectionOption[attestedtls.CmcConfig], error) {
	ser, err := jsonSerializer()
	if err != nil {
		return nil, err
	}
	// The test-only libapi backend also uses this serializer to generate reports.
	// CMC identifies their encoding by concrete type, so it needs the original.
	if p.inProcess == nil {
		ser = requestSerializer{ser}
	}
	if rec.presents {
		ser = responseObserver{Serializer: ser, rec: rec}
	}
	opts := []attestedtls.ConnectionOption[attestedtls.CmcConfig]{
		attestedtls.WithAttest(p.cmcMode()),
		attestedtls.WithMtls(true),
		attestedtls.WithSerializer(ser),
		attestedtls.WithResultCb(rec.callback),
	}
	if len(p.policies) > 0 {
		opts = append(opts, attestedtls.WithCmcPolicies(p.policies))
	}
	if p.inProcess != nil {
		opts = append(opts, attestedtls.WithCmcApi("libapi"), attestedtls.WithLibApiCmcConfig(p.inProcess))
	} else {
		opts = append(opts, attestedtls.WithCmcApi("grpc"), attestedtls.WithCmcAddr(p.cmcdAddr))
	}
	return opts, nil
}

// finish takes the verdict reached in CMC's result callback for a connection CMC completed,
// checks the evidence validity again, resets deadlines and computes the binding. On every
// refusal it closes the connection and records the peer's address on the error.
func (p *prepared) finish(tc *tls.Conn, rec *recorder) (*Conn, error) {
	conn, err := p.accept(tc, rec)
	if err != nil {
		_ = tc.Close()
		return nil, attribute(err, tc.RemoteAddr())
	}
	return conn, nil
}

// finishWithin runs finish within the handshake deadline: the connection is closed when ctx
// ends, and an outcome reached after the deadline is refused as a handshake timeout.
func (p *prepared) finishWithin(ctx context.Context, tc *tls.Conn, rec *recorder) (*Conn, error) {
	if ctx.Err() != nil {
		_ = tc.Close()
		return nil, attribute(timeoutError(ctx), tc.RemoteAddr())
	}
	stop := context.AfterFunc(ctx, func() { _ = tc.Close() })
	conn, err := p.finish(tc, rec)
	timedOut := !stop()
	if timedOut || ctx.Err() != nil {
		_ = tc.Close()
		return nil, attribute(timeoutError(ctx), tc.RemoteAddr())
	}
	return conn, err
}

// accept is finish without the handling of a refusal.
func (p *prepared) accept(tc *tls.Conn, rec *recorder) (*Conn, error) {
	cs := tc.ConnectionState()
	peers := cs.PeerCertificates
	if len(peers) == 0 {
		return nil, refuse(ErrNotAttested, "peer presented no certificate", nil)
	}
	// No channel without this end's own report, whatever CMC and the peer concluded (N11). In the
	// mutual mode the verdict below already refused on it; the one-sided modes are refused here.
	if err := rec.ownRequired(); err != nil {
		return nil, err
	}
	var (
		peer PeerAttestation
		err  error
	)
	if p.attestsPeer() {
		// Decided in CMC's result callback, before the peer was told the outcome; the evidence
		// validity is checked again now.
		peer, err = rec.decision()
		if err == nil {
			err = stillValid(peer, time.Now())
		}
	} else {
		peer, err = unattested(rec, peers[0], p.lifetime, time.Now())
	}
	if err != nil {
		return nil, err
	}
	// The TLS verification of this connection matched the certificate against p.expected
	// (verifyPeer); a handshake that got here carries that identity, whether the peer is attested
	// or not.
	peer.Identity = p.expected
	binding, err := cs.ExportKeyingMaterial(bindingLabel, nil, bindingLen)
	if err != nil {
		return nil, refuse(ErrNotAttested, "cannot export the channel binding", textCause(err))
	}
	// CMC leaves its handshake deadline on the connection; clear it for the caller.
	if err := tc.SetDeadline(time.Time{}); err != nil {
		return nil, refuse(ErrNotAttested, "cannot clear the handshake deadline", textCause(err))
	}
	return &Conn{Conn: tc, tls: tc, binding: binding, peer: peer}, nil
}

// newRecorder returns the recorder of one handshake. On an end that attests its peer it decides
// on the peer in CMC's result callback, so that CMC's handshake-complete message carries this
// end's whole verdict: the verdict rules, then the PeerVerifier, within ctx.
func (p *prepared) newRecorder(ctx context.Context) *recorder {
	rec := newRecorder(p.rewrite)
	// The in-process backend (tests only) hands the serializer to CMC's report generation, which
	// accepts CMC's own serializer types only, so its response cannot be observed.
	rec.presents = p.presentsReport() && p.inProcess == nil
	if p.attestsPeer() {
		rec.decide = func() (PeerAttestation, error) { return p.verdict(ctx, rec) }
	}
	return rec
}

// verdict applies the verdict rules to the recorded result, asks the PeerVerifier and checks the
// evidence validity again once the verifier accepted, so that evidence ending while the verifier
// ran is refused in CMC's handshake-complete message. A verifier that returns after ctx ended is a
// handshake timeout, whatever it returned. It refuses first, and
// asks no verifier, when this end's own response carried no report: CMC has sent the response by
// the time it verifies the peer's (attestedtls/attestation.go:196), and would otherwise tell the
// peer success (N11).
func (p *prepared) verdict(ctx context.Context, rec *recorder) (PeerAttestation, error) {
	if err := rec.ownRequired(); err != nil {
		return PeerAttestation{}, err
	}
	leaf := rec.peerLeaf()
	if leaf == nil {
		return PeerAttestation{}, refuse(ErrNotAttested, "peer presented no certificate", nil)
	}
	peer, err := judge(rec, leaf, p.lifetime, time.Now())
	if err != nil {
		return PeerAttestation{}, err
	}
	// The TLS verification of this connection matched the certificate against p.expected
	// (verifyPeer); a handshake that got here carries that identity.
	peer.Identity = p.expected
	if p.verifier != nil {
		if err := p.askVerifier(ctx, rec, peer); err != nil {
			return PeerAttestation{}, err
		}
		if err := stillValid(peer, time.Now()); err != nil {
			return PeerAttestation{}, err
		}
	}
	return peer, nil
}

// askVerifier asks the PeerVerifier. A verifier that returns after ctx ended is a handshake
// timeout, whatever it returned.
//
// On the dialer of a one-sided mode the answer is not awaited past ctx: that dialer goes through
// CMC's own Dial, and the wrapper holds no connection it could close at the deadline. Returning
// the timeout lets CMC send its handshake-complete message with success:false at the deadline, and
// the server closes the connection on it. The verifier keeps running in its own goroutine;
// rec.verifying lets Dial hold the handshake slot until it returns.
func (p *prepared) askVerifier(ctx context.Context, rec *recorder, peer PeerAttestation) error {
	var err error
	if p.role == roleClient && p.cmcMode() != attestedtls.Attest_Mutual {
		answer := make(chan error, 1)
		rec.verifying.Add(1)
		go func() {
			defer rec.verifying.Done()
			answer <- p.verifier.VerifyPeer(ctx, peer)
		}()
		select {
		case err = <-answer:
		case <-ctx.Done():
		}
	} else {
		err = p.verifier.VerifyPeer(ctx, peer)
	}
	if ctx.Err() != nil {
		return timeoutError(ctx)
	}
	if err != nil {
		return refuse(ErrPeerRejected, "the peer verifier refused the attested peer", err)
	}
	return nil
}

// Dial opens an attested TLS 1.3 channel to addr. It returns only when the server's
// certificate carries the expected identity and the attestation of the configured Mode
// completed; when the Mode attests the server, also when its attestation verified with verdict
// success, its evidence is valid and the PeerVerifier (if any) accepted it. The handshake,
// peer verification included, is bounded by ctx and Config.HandshakeTimeout, whichever ends first.
func Dial(ctx context.Context, addr string, cfg Config) (*Conn, error) {
	p, err := cfg.prepare(roleClient)
	if err != nil {
		return nil, err
	}
	ctx, cancel := p.handshakeContext(ctx)
	defer cancel()

	if err := dialGate.acquire(ctx, p.maxConcurrent); err != nil {
		return nil, refuse(ErrHandshakeTimeout, "no handshake slot became free before the deadline", err)
	}
	rec := p.newRecorder(ctx)
	tlsCfg := p.connTLS(rec)
	opts, err := p.cmcOptions(rec)
	if err != nil {
		dialGate.release()
		return nil, refuse(ErrConfig, "cannot build the attestation configuration", textCause(err))
	}

	type dialed struct {
		conn *Conn
		err  error
	}
	done := make(chan dialed, 1)
	go func() {
		// The slot is held until CMC returns, the connection is finished and no PeerVerifier of
		// this handshake still runs (askVerifier), so peer verifications and calls to the local
		// attester count against the cap.
		defer func() {
			rec.verifying.Wait()
			dialGate.release()
		}()
		var d dialed
		if p.cmcMode() == attestedtls.Attest_Mutual {
			d.conn, d.err = p.dialOwned(ctx, addr, tlsCfg, opts, rec)
		} else {
			d.conn, d.err = p.dialComponent(ctx, addr, tlsCfg, opts, rec)
		}
		done <- d
	}()

	select {
	case d := <-done:
		return d.conn, d.err
	case <-ctx.Done():
		// In the one-sided modes CMC's attestation phase has no deadline; close whatever it
		// returns later. In the mutual mode the connection is already closed.
		go func() {
			if d := <-done; d.conn != nil {
				_ = d.conn.Close()
			}
		}()
		return nil, timeoutError(ctx)
	}
}

// dialOwned is Dial in the mutual mode. The wrapper opens the TCP connection itself and runs CMC's
// exchange on it through a one-shot CMC listener, as the Listener does: with mutual attestation the
// side CMC plays changes nothing on the wire (attestedtls convertAttestMode). Owning the connection,
// the wrapper closes it on every error and when ctx ends, so no peer can keep it open and no
// garbage collection is waited for (CMC's own Dial does neither, limitation N8).
func (p *prepared) dialOwned(ctx context.Context, addr string, tlsCfg *tls.Config,
	opts []attestedtls.ConnectionOption[attestedtls.CmcConfig], rec *recorder) (*Conn, error) {
	cc, err := attestedtls.NewCmcConfig(opts...)
	if err != nil {
		return nil, refuse(ErrConfig, "cannot build the attestation configuration", textCause(err))
	}
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, classify(err, rec, false, ctx)
	}
	if tlsCfg.ServerName == "" {
		// As tls.DialWithDialer, which CMC's Dial uses, names the server in its hello.
		if host, _, err := net.SplitHostPort(addr); err == nil {
			tlsCfg.ServerName = host
		}
	}
	tc := tls.Client(raw, tlsCfg)
	cmcLn := attestedtls.Listener{Listener: &oneShot{conn: tc, addr: raw.LocalAddr()}, CmcConfig: cc, Config: tlsCfg}

	// Bound the whole exchange: closing the connection unblocks CMC's reads and writes.
	stop := context.AfterFunc(ctx, func() { _ = tc.Close() })
	c, err := cmcLn.Accept()
	timedOut := !stop()

	if err != nil {
		_ = tc.Close()
		return nil, classify(err, rec, timedOut, ctx)
	}
	if timedOut || c != net.Conn(tc) {
		_ = tc.Close()
		return nil, timeoutError(ctx)
	}
	return p.finishWithin(ctx, tc, rec)
}

// dialComponent is Dial in the one-sided modes, through CMC's own Dial: there the side CMC plays
// decides who attests and the mode travels in the request, so the listener's side cannot stand in
// for it. CMC's Dial does not close the connection of a failed attestation (N8) and has no deadline
// in the attestation phase (Finding 2). A PeerVerifier still running at the deadline is not
// awaited (askVerifier), so CMC tells the server success:false then.
func (p *prepared) dialComponent(ctx context.Context, addr string, tlsCfg *tls.Config,
	opts []attestedtls.ConnectionOption[attestedtls.CmcConfig], rec *recorder) (*Conn, error) {
	c, err := attestedtls.Dial("tcp", addr, tlsCfg, opts...)
	if err != nil {
		refusal := classify(err, rec, false, ctx)
		// CMC v0.9.15 returns no connection with an error, so such a refusal carries no
		// peer address; should it ever return one, close it and name its peer.
		if c != nil {
			refusal.Peer = c.RemoteAddr()
			_ = c.Close()
		}
		return nil, refusal
	}
	return p.finishWithin(ctx, c, rec)
}
