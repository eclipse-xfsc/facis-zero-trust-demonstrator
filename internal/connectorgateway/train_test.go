package connectorgateway

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/atlstest"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/trainresolve"
)

// Two well-formed TEEM-sha256 values: the one TRAIN publishes and another one.
const (
	teemPublished = "5ef6ba7c1f2a4d3e8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a"
	teemOther     = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
)

// fakeSource answers every lookup with one resolution, or one failure, and counts the calls.
type fakeSource struct {
	expected trainresolve.Expected
	err      error
	calls    atomic.Int64
}

func (f *fakeSource) Resolve(_ context.Context, l trainresolve.Lookup) (trainresolve.Expected, error) {
	f.calls.Add(1)
	if f.err != nil {
		return trainresolve.Expected{}, f.err
	}
	exp := f.expected
	exp.Key, exp.Pointers = l.Key, l.Pointers
	return exp, nil
}

// useSource makes every verifier built during the test resolve through src.
func useSource(t *testing.T, src trainresolve.Source) {
	t.Helper()
	prev := newSource
	newSource = func(trainresolve.TCRConfig) (trainresolve.Source, error) { return src, nil }
	t.Cleanup(func() { newSource = prev })
}

// attested is the peer as the channel hands it to the verifier: the identity its certificate
// matched and, per verified container, one measurement in the shape the attester reports it
// (evidence "SW Result", the component's name, the template hash, SHA-256).
func attested(identity string, digests ...string) atls.PeerAttestation {
	p := atls.PeerAttestation{PeerID: "7f3a", Identity: identity, AttestedAt: time.Now()}
	for i, d := range digests {
		p.Measurements = append(p.Measurements, atls.Measurement{Evidence: "SW Result", Name: "atls-gateway", Index: i, Digest: d, HashAlg: "SHA-256"})
	}
	return p
}

// A block the gateway cannot honour is refused by its text, before anything is read or dialled.
func TestTrainValidate(t *testing.T) {
	cases := map[string]struct {
		block Train
		want  string
	}{
		"no resolver":         {Train{}, "train.tcr is required"},
		"path":                {Train{TCR: "http://tcr.ztd-mgmt.svc:8080/tcr/v1/resolve"}, "origin only"},
		"scheme":              {Train{TCR: "ftp://tcr.ztd-mgmt.svc"}, "http(s)"},
		"address":             {Train{TCR: "http://192.0.2.5:8080"}, "not by address"},
		"ca with http":        {Train{TCR: "http://tcr.ztd-mgmt.svc:8080", CA: "ca.pem"}, "https origin"},
		"pointer":             {Train{TCR: "http://tcr.ztd-mgmt.svc:8080", Pointers: []string{"Zone-B"}}, "trust-scheme pointer"},
		"ttl":                 {Train{TCR: "http://tcr.ztd-mgmt.svc:8080", TTLSeconds: -1}, "ttlSeconds"},
		"negative resolution": {Train{TCR: "http://tcr.ztd-mgmt.svc:8080", ResolveTimeoutSeconds: -1}, "resolveTimeoutSeconds must not be negative"},
		"long resolution":     {Train{TCR: "http://tcr.ztd-mgmt.svc:8080", ResolveTimeoutSeconds: 10}, "below the handshake timeout (10 s)"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			err := c.block.Validate()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("refusal %q expected, got %v", c.want, err)
			}
		})
	}
	good := Train{TCR: "https://tcr.ztd-mgmt.svc.cluster.local:8443", CA: "ca.pem", Pointers: []string{"zone-b.example"}, TTLSeconds: 20, ResolveTimeoutSeconds: 9}
	if err := good.Validate(); err != nil {
		t.Fatalf("a complete block must pass: %v", err)
	}
}

// The verifier is built from the block: the CA must hold a certificate, the cache window and the
// resolution budget are the block's.
func TestTrainVerifierFromTheBlock(t *testing.T) {
	useSource(t, &fakeSource{})
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(empty, []byte("no certificate here\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		block Train
		want  string
	}{
		"ca missing": {Train{TCR: "https://tcr.test:8443", CA: filepath.Join(dir, "none.pem")}, "train.ca"},
		"ca empty":   {Train{TCR: "https://tcr.test:8443", CA: empty}, "contains no certificate"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := c.block.verifier(); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("refusal %q expected, got %v", c.want, err)
			}
		})
	}
	v, err := (&Train{TCR: "https://tcr.test:8443", CA: atlstest.NewPKI(t).CAFile, TTLSeconds: 20, ResolveTimeoutSeconds: 2}).verifier()
	if err != nil {
		t.Fatal(err)
	}
	if v.TTL != 20*time.Second || v.ResolveTimeout != 2*time.Second {
		t.Fatalf("the block's window and budget must reach the verifier: %v %v", v.TTL, v.ResolveTimeout)
	}
	v, err = (&Train{TCR: "http://tcr.test:8080"}).verifier()
	if err != nil {
		t.Fatal(err)
	}
	if v.TTL != trainresolve.DefaultTTL || v.ResolveTimeout != trainresolve.DefaultResolveTimeout {
		t.Fatalf("zero means the defaults: %v %v", v.TTL, v.ResolveTimeout)
	}
}

// The adapter hands the verifier what the channel knows of the peer and keeps the outcome of an
// accepted check for the channel's established record; every refusal carries its reason code.
func TestTrainAdapterDecides(t *testing.T) {
	published := trainresolve.Expected{EntryUUID: "entry-b", Values: []string{teemPublished}, TrustList: "https://tspa.test/trust-list"}
	cases := map[string]struct {
		source   *fakeSource
		block    Train
		peer     atls.PeerAttestation
		code     string
		calls    int64
		accepted bool
	}{
		"accepted":           {&fakeSource{expected: published}, Train{TCR: "http://tcr.test:8080"}, attested("spiffe://zone-b/gateway", teemPublished), "", 1, true},
		"mismatch":           {&fakeSource{expected: published}, Train{TCR: "http://tcr.test:8080"}, attested("spiffe://zone-b/gateway", teemOther), trainresolve.CodeMeasurementMismatch, 1, false},
		"unpublished":        {&fakeSource{expected: trainresolve.Expected{}}, Train{TCR: "http://tcr.test:8080"}, attested("spiffe://zone-b/gateway", teemPublished), trainresolve.CodeMeasurementUnpublished, 1, false},
		"unreachable":        {&fakeSource{err: errors.New("dial tcp: connection refused")}, Train{TCR: "http://tcr.test:8080"}, attested("spiffe://zone-b/gateway", teemPublished), trainresolve.CodeTrustUnreachable, 1, false},
		"zone unknown":       {&fakeSource{expected: published}, Train{TCR: "http://tcr.test:8080"}, attested("gateway.zone-b.example", teemPublished), trainresolve.CodeZoneUnknown, 0, false},
		"no measurement":     {&fakeSource{expected: published}, Train{TCR: "http://tcr.test:8080"}, attested("spiffe://zone-b/gateway"), trainresolve.CodeMeasurementMismatch, 0, false},
		"configured pointer": {&fakeSource{expected: published}, Train{TCR: "http://tcr.test:8080", Pointers: []string{"zone-b.example"}}, attested("gateway.zone-b.example", teemPublished), "", 1, true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			useSource(t, c.source)
			v, err := c.block.verifier()
			if err != nil {
				t.Fatal(err)
			}
			a := newTrainAdapter(v)
			err = a.VerifyPeer(t.Context(), c.peer)
			if got := trainresolve.CodeOf(err); got != c.code {
				t.Fatalf("code %q expected, got %q (%v)", c.code, got, err)
			}
			if c.source.calls.Load() != c.calls {
				t.Fatalf("%d resolver call(s) expected, got %d", c.calls, c.source.calls.Load())
			}
			rec := a.take(c.peer)
			if !c.accepted {
				if rec != nil {
					t.Fatalf("a refusal leaves no outcome for the record: %+v", rec)
				}
				return
			}
			if rec == nil || rec.EntryUUID != "entry-b" || rec.ExpectedCount != 1 || rec.FromCache || rec.TrustList != published.TrustList {
				t.Fatalf("the accepted outcome must reach the record once: %+v", rec)
			}
			if a.take(c.peer) != nil {
				t.Fatal("an outcome is handed over once")
			}
			if err := a.VerifyPeer(t.Context(), c.peer); err != nil {
				t.Fatal(err)
			}
			if rec = a.take(c.peer); rec == nil || !rec.FromCache || c.source.calls.Load() != 1 {
				t.Fatalf("the second check of the peer is served from the cache: %+v, %d call(s)", rec, c.source.calls.Load())
			}
		})
	}
}

// An outcome the channel never collected does not stay forever.
func TestTrainAdapterForgetsUncollectedOutcomes(t *testing.T) {
	useSource(t, &fakeSource{expected: trainresolve.Expected{EntryUUID: "e", Values: []string{teemPublished}}})
	v, err := (&Train{TCR: "http://tcr.test:8080"}).verifier()
	if err != nil {
		t.Fatal(err)
	}
	a := newTrainAdapter(v)
	now := time.Now()
	a.now = func() time.Time { return now }
	stale := attested("spiffe://zone-b/gateway", teemPublished)
	if err := a.VerifyPeer(t.Context(), stale); err != nil {
		t.Fatal(err)
	}
	now = now.Add(pendingFor + time.Second)
	fresh := attested("spiffe://zone-b/gateway", teemPublished)
	if err := a.VerifyPeer(t.Context(), fresh); err != nil {
		t.Fatal(err)
	}
	if a.take(stale) != nil || a.take(fresh) == nil {
		t.Fatal("the stale outcome is swept when a new one is remembered; the fresh one stays")
	}
	var none *trainAdapter
	if none.take(fresh) != nil {
		t.Fatal("no adapter, no record")
	}
}

// The refusal record names the TRAIN check's reason code, its cause and the peer; other refusals
// are recorded as before.
func TestRefusalCarriesTheTrainCode(t *testing.T) {
	ev := &events{}
	cfg := Config{Role: "ingress", PeerIdentity: "spiffe://zone-a/gateway"}
	cause := &trainresolve.Error{Code: trainresolve.CodeMeasurementMismatch, Kind: trainresolve.ErrMismatch, Reason: "the peer presented 1 measurement(s) [0f1e2d3c4b5a...], TRAIN expects 1 value(s) [5ef6ba7c1f2a...]"}
	refusal(ev.record, cfg, &atls.Error{Kind: atls.ErrPeerRejected, Reason: "the peer verifier refused the attested peer", Err: cause})
	refusal(ev.record, cfg, &atls.Error{Kind: atls.ErrPeerRejected, Reason: "the peer verifier refused the attested peer", Err: &trainresolve.Error{Code: trainresolve.CodeTrustUnreachable, Kind: trainresolve.ErrUnreachable, Reason: "asking the resolver", Err: errors.New("dial tcp: connection refused")}})
	refusal(ev.record, cfg, &atls.Error{Kind: atls.ErrPlainTLS, Reason: "no attestation"})
	refusal(ev.record, cfg, errors.New("dial tcp: connection refused"))
	got := ev.snapshot()
	if len(got) != 4 {
		t.Fatalf("four refusals expected: %+v", got)
	}
	if got[0].Decision != "refused" || got[0].Reason != atls.ErrPeerRejected.Error() || got[0].Code != trainresolve.CodeMeasurementMismatch || got[0].Detail != cause.Reason || got[0].Peer != cfg.PeerIdentity {
		t.Fatalf("a TRAIN refusal carries the sentinel, the code, the cause and the peer: %+v", got[0])
	}
	if got[1].Code != trainresolve.CodeTrustUnreachable || got[1].Detail != "asking the resolver: dial tcp: connection refused" {
		t.Fatalf("the cause's own cause follows the reason: %+v", got[1])
	}
	if got[2].Reason != atls.ErrPlainTLS.Error() || got[2].Code != "" || got[2].Detail != "" || got[2].Peer != "" {
		t.Fatalf("a refusal of the channel itself is recorded as before: %+v", got[2])
	}
	if got[3].Reason != "upstream_unavailable" || got[3].Code != "" {
		t.Fatalf("an upstream failure is recorded as before: %+v", got[3])
	}
}

// A bad train block refuses the role before any listener opens; a verifier already configured on
// the channel is refused too, since the gateway's check is the channel's one verifier.
func TestStartRefusesABadTrainBlock(t *testing.T) {
	a, _ := configs(t)
	for name, c := range map[string]struct {
		train *Train
		att   atls.Config
		want  string
	}{
		"no resolver":     {&Train{}, a, "train.tcr is required"},
		"long resolution": {&Train{TCR: "http://tcr.test:8080", ResolveTimeoutSeconds: 10}, a, "below the handshake timeout"},
		"a second verifier": {&Train{TCR: "http://tcr.test:8080"}, func() atls.Config {
			c := a
			c.PeerVerifier = atls.PeerVerifierFunc(func(context.Context, atls.PeerAttestation) error { return nil })
			return c
		}(), "already carries a peer verifier"},
	} {
		t.Run(name, func(t *testing.T) {
			useSource(t, &fakeSource{})
			listen := "127.0.0.1:0"
			g, err := Start(t.Context(), Config{Role: "egress", Listen: listen, Target: "127.0.0.1:1", Train: c.train}, c.att, func(Event) {})
			if err == nil {
				_ = g.Close()
				t.Fatal("a bad train block was accepted")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("refusal %q expected, got %v", c.want, err)
			}
		})
	}
}

// Inside a real handshake the check runs after the attestation verdict and fails closed on what
// the peer presented: the test zones' evidence carries no container measurement, so the peer is
// refused as a mismatch before TRAIN is ever asked, and the ingress records the code, the cause
// and the peer. Nothing reaches the upstream.
func TestTrainRefusalInsideAHandshake(t *testing.T) {
	a, b := configs(t)
	src := &fakeSource{expected: trainresolve.Expected{EntryUUID: "entry-a", Values: []string{teemPublished}}}
	useSource(t, src)
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = upstream.Close() }()
	var reached atomic.Bool
	go func() {
		for {
			c, err := upstream.Accept()
			if err != nil {
				return
			}
			reached.Store(true)
			_ = c.Close()
		}
	}()
	ev := &events{}
	ingress, err := Start(t.Context(), Config{Role: "ingress", Listen: "127.0.0.1:0", Target: upstream.Addr().String(), PeerIdentity: b.ExpectedPeerIdentity, Train: &Train{TCR: "http://tcr.test:8080"}}, b, ev.record)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ingress.Close() }()
	egress, err := Start(t.Context(), Config{Role: "egress", Listen: "127.0.0.1:0", Target: ingress.Addr().String(), PeerIdentity: a.ExpectedPeerIdentity}, a, ev.record)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = egress.Close() }()
	conn, err := net.DialTimeout("tcp", egress.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	_, _ = conn.Write([]byte("GET /must-not-arrive HTTP/1.1\r\nHost: resource\r\n\r\n"))
	refused := ev.wait(t, "ingress", "refused")
	if refused.Reason != atls.ErrPeerRejected.Error() || refused.Code != trainresolve.CodeMeasurementMismatch || refused.Peer != b.ExpectedPeerIdentity || !strings.Contains(refused.Detail, "no well-formed SHA-256 measurement") {
		t.Fatalf("the TRAIN refusal must be recorded with its code, cause and peer: %+v", refused)
	}
	if src.calls.Load() != 0 {
		t.Fatalf("a peer without a measurement is refused before TRAIN is asked: %d call(s)", src.calls.Load())
	}
	if reached.Load() {
		t.Fatal("a refused peer reached the upstream")
	}
	// Neither end establishes anything: the ingress told the egress its attestation failed (ZT-32),
	// so the egress, which runs no check of its own, refuses the channel too.
	if told := ev.wait(t, "egress", "refused"); told.Reason != atls.ErrNotAttested.Error() {
		t.Fatalf("the egress must be refused as not attested by its peer's failure message: %+v", told)
	}
	for _, e := range ev.snapshot() {
		if e.Decision == "established" {
			t.Fatalf("no end may establish a channel the ingress refused: %+v", e)
		}
	}
}

// The gateway asks TRAIN about itself as its peers will: under every identity its certificate carries,
// with its own component's measurement in its verified evidence and no other's, and any answer but a published
// match refuses it.
func TestCheckOwn(t *testing.T) {
	digest := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	uri := func(s string) *url.URL {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	zoneA := &x509.Certificate{URIs: []*url.URL{uri("spiffe://zone-a/gateway")}, DNSNames: []string{"gateway.zone-a.example"}}
	published := trainresolve.Expected{Values: []string{teemPublished}, EntryUUID: "e1", TrustList: "list"}
	cases := map[string]struct {
		cert     *x509.Certificate
		pointers []string
		answers  map[string]trainresolve.Expected
		down     bool
		evidence map[string][]byte
		measured string
		identity string
		pointer  string
		code     string
	}{
		"published":                       {cert: zoneA, answers: map[string]trainresolve.Expected{"spiffe://zone-a/gateway": published}, measured: teemPublished, identity: "spiffe://zone-a/gateway"},
		"another measurement":             {cert: zoneA, answers: map[string]trainresolve.Expected{"spiffe://zone-a/gateway": published}, measured: teemOther, identity: "spiffe://zone-a/gateway", code: trainresolve.CodeMeasurementMismatch},
		"published under another id only": {cert: zoneA, answers: map[string]trainresolve.Expected{"spiffe://zone-z/gateway": published}, measured: teemPublished, identity: "spiffe://zone-a/gateway", code: trainresolve.CodeMeasurementUnpublished},
		"no answer":                       {cert: zoneA, down: true, measured: teemPublished, identity: "spiffe://zone-a/gateway", code: trainresolve.CodeTrustUnreachable},
		"one of two identities published": {cert: &x509.Certificate{URIs: []*url.URL{uri("spiffe://zone-a/gateway"), uri("spiffe://zone-a/other")}},
			answers: map[string]trainresolve.Expected{"spiffe://zone-a/gateway": published}, measured: teemPublished, identity: "spiffe://zone-a/gateway spiffe://zone-a/other", code: trainresolve.CodeMeasurementUnpublished},
		"a URI identity, in its own domain's list whatever the pointers": {cert: zoneA, pointers: []string{"zone-b.example"}, pointer: "zone-a",
			answers: map[string]trainresolve.Expected{"spiffe://zone-a/gateway": published}, measured: teemPublished, identity: "spiffe://zone-a/gateway"},
		"a DNS identity at the pointers": {cert: &x509.Certificate{DNSNames: []string{"gateway.zone-a.example"}}, pointers: []string{"zone-a.example"}, pointer: "zone-a.example",
			answers: map[string]trainresolve.Expected{"gateway.zone-a.example": published}, measured: teemPublished, identity: "gateway.zone-a.example"},
		"another component's measurement published, its own not": {cert: zoneA, answers: map[string]trainresolve.Expected{"spiffe://zone-a/gateway": published},
			evidence: map[string][]byte{"atls-gateway": digest(teemOther), "connector": digest(teemPublished)}, identity: "spiffe://zone-a/gateway", code: trainresolve.CodeMeasurementMismatch},
		"its own published, beside another component's": {cert: zoneA, answers: map[string]trainresolve.Expected{"spiffe://zone-a/gateway": published},
			evidence: map[string][]byte{"atls-gateway": digest(teemPublished), "connector": digest(teemOther)}, identity: "spiffe://zone-a/gateway"},
		"evidence without its own component": {cert: zoneA, answers: map[string]trainresolve.Expected{"spiffe://zone-a/gateway": published},
			evidence: map[string][]byte{"connector": digest(teemPublished)}, identity: "spiffe://zone-a/gateway", code: trainresolve.CodeMeasurementMismatch},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			useSource(t, sourceFunc(func(l trainresolve.Lookup) (trainresolve.Expected, error) {
				if c.down {
					return trainresolve.Expected{}, errors.New("connection refused")
				}
				if c.pointer != "" && !slices.Equal(l.Pointers, []string{c.pointer}) {
					t.Errorf("looked up at %v, not at %s", l.Pointers, c.pointer)
				}
				exp := c.answers[l.Key]
				exp.Key, exp.Pointers = l.Key, l.Pointers
				return exp, nil
			}))
			block := Train{TCR: "http://tcr.ztd-mgmt.svc:8080", Pointers: c.pointers}
			if c.evidence == nil {
				c.evidence = map[string][]byte{"atls-gateway": digest(c.measured)}
			}
			identity, record, err := block.CheckOwn(t.Context(), c.cert, "atls-gateway", c.evidence)
			if identity != c.identity || trainresolve.CodeOf(err) != c.code {
				t.Fatalf("identity %q and code %q expected, got %q, %v", c.identity, c.code, identity, err)
			}
			if c.code == "" && (err != nil || record.EntryUUID != "e1" || record.ExpectedCount != 1) {
				t.Fatalf("the check that passed must name its entry: %+v, %v", record, err)
			}
			if c.code != "" && record != (TrainRecord{}) {
				t.Fatalf("a refusal names no entry: %+v", record)
			}
		})
	}
	block := Train{TCR: "http://tcr.ztd-mgmt.svc:8080"}
	if _, _, err := block.CheckOwn(t.Context(), &x509.Certificate{}, "atls-gateway", nil); err == nil || !strings.Contains(err.Error(), "no identity") {
		t.Fatalf("a certificate without an identity must be refused, got %v", err)
	}
}

// sourceFunc answers each lookup with a function.
type sourceFunc func(trainresolve.Lookup) (trainresolve.Expected, error)

func (f sourceFunc) Resolve(_ context.Context, l trainresolve.Lookup) (trainresolve.Expected, error) {
	return f(l)
}
