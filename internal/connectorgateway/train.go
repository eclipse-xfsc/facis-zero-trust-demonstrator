package connectorgateway

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/trainresolve"
)

// Train is the "train" block of the configuration: the TRAIN check of every peer, run after the
// channel's own verdict and never instead of it (ADR-0011, decision 4.4; docs/train-resolve.md).
// The measurements the channel extracted from the peer's verified evidence must equal a
// TEEM-sha256 value TRAIN publishes under the peer's authenticated identity, resolved through the
// zone's Trust Content Resolver over the umbrella's lane atls-gateway-to-tcr. A peer TRAIN does not
// vouch for is refused, and the refusal carries its reason code (CHAN-*). Absent, the gateway
// behaves as it did without it: the decision rests on the attestation verdict alone.
type Train struct {
	// TCR is the resolver's origin, scheme and host only (http(s)://host[:port]), by name: inside
	// the mesh an http origin, since mesh mutual TLS carries the lane; otherwise https.
	TCR string `json:"tcr"`
	// CA is a PEM file holding the CA certificate(s) the resolver's certificate chains to; https
	// origins only. Empty with https, the image's root store applies.
	CA string `json:"ca,omitempty"`
	// RequireDIDVerified also requires the resolver's DID configuration check to have passed
	// (trainresolve.TCRConfig).
	RequireDIDVerified bool `json:"requireDidVerified,omitempty"`
	// Pointers are fixed trust-scheme pointers (zone domains) for peer identities that carry no
	// trust domain; empty, the pointer is the host of the peer identity URI (trainresolve.DefaultKey).
	Pointers []string `json:"pointers,omitempty"`
	// TTLSeconds bounds how long a resolution is served from the cache; 0 means 300 s.
	TTLSeconds int `json:"ttlSeconds,omitempty"`
	// ResolveTimeoutSeconds bounds one resolution at the resolver; 0 means 5 s. It stays below the
	// handshake timeout the channel enforces (atls.DefaultHandshakeTimeout, which the gateway does
	// not change): a longer resolution could never finish inside a handshake.
	ResolveTimeoutSeconds int `json:"resolveTimeoutSeconds,omitempty"`
}

// TrainRecord is what an established channel's record keeps of the TRAIN check that accepted the
// peer: the entry that vouched for it, where the list was read, how many values it held and whether
// the resolution came from the cache. Neither the published values nor the presented digests are
// recorded.
type TrainRecord struct {
	EntryUUID     string `json:"entryUUID,omitempty"`
	TrustList     string `json:"trustList,omitempty"`
	ExpectedCount int    `json:"expectedCount"`
	FromCache     bool   `json:"fromCache"`
}

// newSource builds the Source over the resolver; tests replace it with a fake.
var newSource = func(cfg trainresolve.TCRConfig) (trainresolve.Source, error) { return trainresolve.NewTCR(cfg) }

var pointerPattern = regexp.MustCompile(`^[a-z0-9.-]+$`)

// handshakeSeconds is the handshake timeout the channel enforces, in seconds.
const handshakeSeconds = int(atls.DefaultHandshakeTimeout / time.Second)

// Validate refuses a block the gateway cannot honour. Nothing is read or dialled.
func (t *Train) Validate() error {
	if t.TCR == "" {
		return errors.New("train.tcr is required")
	}
	u, err := url.Parse(t.TCR)
	if err != nil {
		return fmt.Errorf("train.tcr: %w", err)
	}
	if _, err := trainresolve.NewTCR(trainresolve.TCRConfig{BaseURL: t.TCR}); err != nil {
		return fmt.Errorf("train.tcr: %w", err)
	}
	if net.ParseIP(u.Hostname()) != nil {
		return errors.New("train.tcr must name the resolver by name, not by address")
	}
	if t.CA != "" && u.Scheme != "https" {
		return errors.New("train.ca needs an https origin")
	}
	for _, p := range t.Pointers {
		if !pointerPattern.MatchString(p) {
			return fmt.Errorf("train.pointers: %q is not a trust-scheme pointer (a lowercase DNS name)", p)
		}
	}
	if t.TTLSeconds < 0 {
		return errors.New("train.ttlSeconds must not be negative")
	}
	if t.ResolveTimeoutSeconds < 0 {
		return errors.New("train.resolveTimeoutSeconds must not be negative")
	}
	if t.ResolveTimeoutSeconds >= handshakeSeconds {
		return fmt.Errorf("train.resolveTimeoutSeconds must stay below the handshake timeout (%d s)", handshakeSeconds)
	}
	return nil
}

// Check validates the block and the CA file it names, so that a configuration this gateway cannot honour is
// refused before anything is asked or recorded.
func (t *Train) Check() error {
	_, err := t.verifier()
	return err
}

// verifier validates the block, loads the CA and builds the verifier over the resolver.
func (t *Train) verifier() (*trainresolve.Verifier, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	var roots *x509.CertPool
	if t.CA != "" {
		pem, err := os.ReadFile(t.CA)
		if err != nil {
			return nil, fmt.Errorf("train.ca: %w", err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("train.ca contains no certificate")
		}
	}
	src, err := newSource(trainresolve.TCRConfig{BaseURL: t.TCR, Client: trainresolve.NewHTTPClient(roots), RequireDIDVerified: t.RequireDIDVerified})
	if err != nil {
		return nil, fmt.Errorf("train.tcr: %w", err)
	}
	key := trainresolve.DefaultKey
	if len(t.Pointers) > 0 {
		key = trainresolve.WithPointers(t.Pointers...)
	}
	v := trainresolve.New(src, key)
	if t.TTLSeconds > 0 {
		v.TTL = time.Duration(t.TTLSeconds) * time.Second
	}
	if t.ResolveTimeoutSeconds > 0 {
		v.ResolveTimeout = time.Duration(t.ResolveTimeoutSeconds) * time.Second
	}
	return v, nil
}

// CheckOwn asks TRAIN about this gateway what its peers will ask: whether its own measurement, the one its
// verified evidence carries for component (measured holds each component's template hash, by name), is
// published under the identity they know it by, the URI its certificate carries, in the list its own trust domain points to,
// where a peer looks unless it sets pointers of its own (this gateway's are for its peers). A certificate without a URI is looked up by
// its DNS names at the configured pointers, as a peer does with such an identity. Every identity of the certificate
// must be published, since any of them may be the one a peer expects. Another component's measurement never
// counts: evidence without component's is refused, whatever else it measures. It returns the identities and the
// record of the last one's check; a refusal is the verifier's, with its reason code.
func (t *Train) CheckOwn(ctx context.Context, leaf *x509.Certificate, component string, measured map[string][]byte) (string, TrainRecord, error) {
	var identities []string
	for _, u := range leaf.URIs {
		identities = append(identities, u.String())
	}
	if len(identities) == 0 {
		identities = leaf.DNSNames
	}
	if len(identities) == 0 {
		return "", TrainRecord{}, errors.New("train: the gateway's certificate carries no identity a peer could look up")
	}
	own := *t
	if len(leaf.URIs) > 0 {
		own.Pointers = nil
	}
	v, err := own.verifier()
	if err != nil {
		return "", TrainRecord{}, fmt.Errorf("train: %w", err)
	}
	names := strings.Join(identities, " ")
	digest, ok := measured[component]
	if !ok {
		return names, TrainRecord{}, &trainresolve.Error{Kind: trainresolve.ErrMismatch, Code: trainresolve.CodeMeasurementMismatch,
			Reason: fmt.Sprintf("the gateway's verified evidence holds no measurement of its own component %q", component)}
	}
	digests := []trainresolve.Digest{{Hex: hex.EncodeToString(digest), HashAlg: "SHA-256"}}
	var record TrainRecord
	for _, id := range identities {
		out, err := v.Check(ctx, trainresolve.Peer{Identity: id, Digests: digests})
		if err != nil {
			return names, TrainRecord{}, err
		}
		record = TrainRecord{EntryUUID: out.Expected.EntryUUID, TrustList: out.Expected.TrustList, ExpectedCount: len(out.Expected.Values), FromCache: out.FromCache}
	}
	return names, record, nil
}

// trainAdapter is the channel's PeerVerifier over the TRAIN verifier. It hands the verifier the
// peer's identity and the measurements of its verified evidence, and keeps the outcome of an
// accepted check until the channel's established record picks it up.
type trainAdapter struct {
	v   *trainresolve.Verifier
	now func() time.Time

	mu      sync.Mutex
	pending map[outcomeKey]pendingOutcome
}

// outcomeKey names one handshake by what both the verifier and the established channel see of it:
// the peer certificate's fingerprint and the instant the attestation result was received.
type outcomeKey struct {
	peerID     string
	attestedAt int64
}

type pendingOutcome struct {
	record TrainRecord
	at     time.Time
}

// pendingFor bounds how long an accepted outcome waits for its channel: a channel refused after
// the verifier (a binding that could not be exported, a deadline) never reaches forward.
const pendingFor = 2 * atls.DefaultHandshakeTimeout

func newTrainAdapter(v *trainresolve.Verifier) *trainAdapter {
	return &trainAdapter{v: v, now: time.Now, pending: map[outcomeKey]pendingOutcome{}}
}

// VerifyPeer is the adapter of docs/train-resolve.md: the identity the certificate matched and
// every measurement of the verified evidence, as the evidence states them. Any refusal is returned
// as the verifier classified it; the channel wraps it as ErrPeerRejected.
func (a *trainAdapter) VerifyPeer(ctx context.Context, p atls.PeerAttestation) error {
	peer := trainresolve.Peer{Identity: p.Identity}
	for _, m := range p.Measurements {
		peer.Digests = append(peer.Digests, trainresolve.Digest{Hex: m.Digest, HashAlg: m.HashAlg})
	}
	out, err := a.v.Check(ctx, peer)
	if err != nil {
		return err
	}
	a.remember(p, TrainRecord{EntryUUID: out.Expected.EntryUUID, TrustList: out.Expected.TrustList, ExpectedCount: len(out.Expected.Values), FromCache: out.FromCache})
	return nil
}

func (a *trainAdapter) remember(p atls.PeerAttestation, r TrainRecord) {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, o := range a.pending {
		if now.Sub(o.at) > pendingFor {
			delete(a.pending, k)
		}
	}
	a.pending[outcomeKey{p.PeerID, p.AttestedAt.UnixNano()}] = pendingOutcome{record: r, at: now}
}

// take returns and forgets the outcome of this handshake, nil when there is none or no adapter.
func (a *trainAdapter) take(p atls.PeerAttestation) *TrainRecord {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	k := outcomeKey{p.PeerID, p.AttestedAt.UnixNano()}
	o, ok := a.pending[k]
	if !ok {
		return nil
	}
	delete(a.pending, k)
	return &o.record
}
