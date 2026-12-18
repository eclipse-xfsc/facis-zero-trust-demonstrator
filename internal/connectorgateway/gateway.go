// Package connectorgateway carries opaque application streams through an attested
// inter-zone channel. HTTP authorities, headers, bodies, gRPC frames and trailers
// stay byte-for-byte intact; only the two in-zone legs use the local mesh transport.
package connectorgateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/trainresolve"
)

type Config struct {
	Role         string `json:"role"`
	Listen       string `json:"listen"`
	Target       string `json:"target"`
	Certificate  string `json:"certificate"`
	Key          string `json:"key"`
	CA           string `json:"ca"`
	Cmcd         string `json:"cmcd"`
	PeerIdentity string `json:"peerIdentity"`
	// Train, when present, checks every peer's measurement against TRAIN after the channel's
	// verdict (the "train" block); absent, the decision rests on the attestation verdict alone.
	Train *Train `json:"train,omitempty"`
}

// Attestation loads credentials from mounted files. There is deliberately no
// plain TLS, insecure verification or non-mutual mode switch.
func (c Config) Attestation() (atls.Config, error) {
	cert, err := tls.LoadX509KeyPair(c.Certificate, c.Key)
	if err != nil {
		return atls.Config{}, fmt.Errorf("load gateway certificate: %w", err)
	}
	pem, err := os.ReadFile(c.CA)
	if err != nil {
		return atls.Config{}, fmt.Errorf("load gateway trust: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return atls.Config{}, errors.New("gateway trust contains no certificate")
	}
	return atls.Config{TLS: &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: roots, ClientCAs: roots}, CmcdAddr: c.Cmcd, ExpectedPeerIdentity: c.PeerIdentity}, nil
}

// Event records a channel decision, never application metadata or credentials.
// Record callbacks must be concurrency safe.
type Event struct {
	Role       string `json:"role"`
	Decision   string `json:"decision"`
	Reason     string `json:"reason"`
	Peer       string `json:"peer,omitempty"`
	Binding    string `json:"binding,omitempty"`
	TLSVersion uint16 `json:"tlsVersion,omitempty"`
	// Code is the registered reason code of a refusal that has one (the CHAN-* family of the TRAIN
	// check); the Reason stays the channel's sentinel.
	Code string `json:"code,omitempty"`
	// Detail is the cause of such a refusal in words: the verifier's reason, then its cause.
	Detail string `json:"detail,omitempty"`
	// Train is the TRAIN check that accepted the peer of an established channel, when configured; on
	// a start, the check of the gateway's own measurement under Identity.
	Train *TrainRecord `json:"train,omitempty"`
	// Identity is the gateway's own, from its certificate, on a decision about its own measurement.
	Identity string `json:"identity,omitempty"`
}
type Record func(Event)

type Gateway struct {
	addr   net.Addr
	cancel context.CancelFunc
	done   chan struct{}
}

func (g *Gateway) Addr() net.Addr { return g.addr }
func (g *Gateway) Close() error   { g.cancel(); <-g.done; return nil }

// Start starts exactly one role. An ingress never exposes a raw application
// listener, and an egress has only atls.Dial as its inter-connector dial path.
func Start(parent context.Context, c Config, att atls.Config, record Record) (*Gateway, error) {
	if c.Role != "ingress" && c.Role != "egress" {
		return nil, errors.New("role must be ingress or egress")
	}
	if _, _, err := net.SplitHostPort(c.Target); err != nil {
		return nil, fmt.Errorf("target: %w", err)
	}
	if att.Mode != atls.ModeMutual {
		return nil, errors.New("gateway requires mutual attestation")
	}
	if record == nil {
		return nil, errors.New("gateway requires a decision recorder")
	}
	// The TRAIN check, when configured, is the channel's peer verifier: asked after the attestation
	// verdict, within the handshake deadline, on both roles.
	var train *trainAdapter
	if c.Train != nil {
		if att.PeerVerifier != nil {
			return nil, errors.New("train: the attestation configuration already carries a peer verifier")
		}
		v, err := c.Train.verifier()
		if err != nil {
			return nil, fmt.Errorf("train: %w", err)
		}
		train = newTrainAdapter(v)
		att.PeerVerifier = train
	}
	// Validate even the egress configuration before accepting local connections.
	probe, err := atls.Listen("127.0.0.1:0", att)
	if err != nil {
		return nil, err
	}
	_ = probe.Close()
	ctx, cancel := context.WithCancel(parent)
	var addr net.Addr
	var accept func() (net.Conn, error)
	var closeListener func() error
	if c.Role == "ingress" {
		ln, e := atls.Listen(c.Listen, att)
		if e != nil {
			cancel()
			return nil, e
		}
		addr, closeListener = ln.Addr(), ln.Close
		accept = func() (net.Conn, error) { return ln.Accept(ctx) }
	} else {
		ln, e := net.Listen("tcp", c.Listen)
		if e != nil {
			cancel()
			return nil, e
		}
		addr, closeListener, accept = ln.Addr(), ln.Close, ln.Accept
	}
	g := &Gateway{addr: addr, cancel: cancel, done: make(chan struct{})}
	stop := context.AfterFunc(ctx, func() { _ = closeListener() })
	go func() {
		defer close(g.done)
		defer stop()
		defer func() { _ = closeListener() }()
		var wg sync.WaitGroup
		defer wg.Wait()
		slots := make(chan struct{}, 128)
		for {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return
			}
			conn, e := accept()
			if e != nil {
				<-slots
				if ctx.Err() != nil || errors.Is(e, net.ErrClosed) {
					return
				}
				refusal(record, c, e)
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-slots }()
				forward(ctx, c, att, conn, record, train)
			}()
		}
	}()
	return g, nil
}

// refusal records a channel the role could not establish: the channel's sentinel as the reason,
// and, when the TRAIN check refused the attested peer, the check's reason code and its cause. The
// peer is named then, since the verifier runs only once the peer's certificate matched the
// configured identity.
func refusal(record Record, c Config, err error) {
	ev := Event{Role: c.Role, Decision: "refused", Reason: "upstream_unavailable"}
	var e *atls.Error
	if errors.As(err, &e) {
		ev.Reason = e.Kind.Error()
		var t *trainresolve.Error
		if errors.Is(err, atls.ErrPeerRejected) && errors.As(err, &t) {
			ev.Peer, ev.Code, ev.Detail = c.PeerIdentity, t.Code, t.Reason
			if t.Err != nil {
				ev.Detail += ": " + t.Err.Error()
			}
		}
	}
	record(ev)
}

func forward(ctx context.Context, cfg Config, att atls.Config, incoming net.Conn, record Record, train *trainAdapter) {
	defer func() { _ = incoming.Close() }()
	stopIncoming := context.AfterFunc(ctx, func() { _ = incoming.Close() })
	defer stopIncoming()
	var protected *atls.Conn
	var outgoing net.Conn
	var err error
	if cfg.Role == "egress" {
		protected, err = atls.Dial(ctx, cfg.Target, att)
		if err == nil {
			outgoing = protected
		}
	} else {
		protected = incoming.(*atls.Conn) // only atls.Listener.Accept supplies this role
		outgoing, err = (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", cfg.Target)
	}
	if err != nil {
		refusal(record, cfg, err)
		return
	}
	defer func() { _ = outgoing.Close() }()
	stopOutgoing := context.AfterFunc(ctx, func() { _ = outgoing.Close() })
	defer stopOutgoing()
	// Bound pooled HTTP/2 streams as well as fresh connections by the verdict lifetime.
	expiry := time.AfterFunc(time.Until(protected.Peer().ValidUntil), func() {
		record(Event{Role: cfg.Role, Decision: "refused", Reason: "channel_expired"})
		_ = incoming.Close()
		_ = outgoing.Close()
	})
	defer expiry.Stop()
	record(Event{Role: cfg.Role, Decision: "established", Reason: "mutual_attestation", Peer: protected.Peer().Identity, Binding: hex.EncodeToString(protected.Binding()), TLSVersion: protected.ConnectionState().Version, Train: train.take(protected.Peer())})
	done := make(chan struct{})
	go func() { relay(outgoing, incoming); close(done) }()
	relay(incoming, outgoing)
	_ = incoming.Close()
	<-done
}

// Preserve TCP half-closes so a request EOF does not discard the reply.
func relay(dst, src net.Conn) {
	_, err := io.Copy(dst, src)
	raw := dst
	if c, ok := dst.(*atls.Conn); ok {
		raw = c.Conn
	}
	if cw, ok := raw.(interface{ CloseWrite() error }); ok && err == nil {
		_ = cw.CloseWrite()
	} else {
		_ = dst.Close()
	}
}
