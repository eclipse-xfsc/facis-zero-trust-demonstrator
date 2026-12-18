package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"google.golang.org/grpc"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/policyhook/envoyhook"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/policyhook/hook"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/trustlist"
)

// The TRAIN allow list of the zone's entry (ZT-18). `connector admit-peers` answers the entry
// proxy's ext_authz check for every request a counter-connector sends: the peer is admitted only
// when a subject alternative name (URI or DNS) of the client certificate it presented on the
// inter-zone TLS connection is the ServiceTypeIdentifier of an active service in the trust list of
// the configured trust framework. The list is retrieved from the TSPA and verified
// (internal/trustlist: the trust-list VC's JsonWebSignature2020 proof under the configured issuer
// DID, its validity window, the list's hash), kept for at most the refresh interval and never past
// the VC's expiry. Every refresh is a full verification: the VC, the issuer's DID document and the
// list are each fetched and checked again. Every decision is one IF-01 decision event on stdout.
const (
	reasonPeerNotListed    = "CHAN-ZONE-UNKNOWN"      // 403: no SAN of the peer is an active service of the list
	reasonTrustUnreachable = "CHAN-TRUST-UNREACHABLE" // 503: the list cannot be retrieved or verified - fail closed
)

type peerAdmitter struct {
	// The client and the clock of every read. Each refresh verifies with a trustlist.Verifier of its
	// own (refreshOnce), so that no result of an earlier read is reused.
	http      *http.Client
	now       func() time.Time
	did       string // the trust list issuer, pinned: the TCR's DNS walk is not repeated here
	vcURL     string
	framework string
	refresh   time.Duration
	events    *eventSink
	log       *slog.Logger // the reader's records: each refresh, each transport error (stderr)

	// The refresh runs in the background (run): a request never waits for a read.
	readTimeout time.Duration // the three fetches of one refresh together
	backoff     time.Duration // the first wait after a failed refresh, doubled up to maxBackoff
	maxBackoff  time.Duration

	mu   sync.Mutex
	held *heldList
}

// heldList is the last verified trust list: the one whose VC proof, issuer DID document and hash the
// read that returned at `verified` fetched and checked. It is used until the earlier of its
// verification plus the refresh interval and its VC's expiry, whatever the refresh loop does meanwhile: a failed or
// pending refresh never renews it.
type heldList struct {
	list     any
	verified time.Time // when the read that verified it returned
	expires  time.Time // of its VC
	until    time.Time // min(verified + refresh, expires)
}

// Defaults of the refresh. A read through the attested channel can need a cold channel twice (the
// zone gateway's 15 s connect attempt and its one retry): each fetch may take fetchTimeout, the
// three together readTimeout.
const (
	fetchTimeout      = 40 * time.Second
	readTimeout       = 100 * time.Second
	refreshBackoff    = 5 * time.Second
	refreshMaxBackoff = 60 * time.Second
)

// current is the held trust list and its VC's expiry, or why there is none.
func (a *peerAdmitter) current() (any, time.Time, error) {
	a.mu.Lock()
	h := a.held
	a.mu.Unlock()
	if h == nil {
		return nil, time.Time{}, errors.New("no verified trust list held yet")
	}
	if now := a.now(); !now.Before(h.until) {
		return nil, time.Time{}, fmt.Errorf("the trust list verified at %s lapsed at %s",
			h.verified.UTC().Format(time.RFC3339), h.until.UTC().Format(time.RFC3339))
	}
	return h.list, h.expires, nil
}

// refreshOnce reads and verifies the list once, within readTimeout, records the outcome and, on
// success, holds the new list. Idle connections are closed afterwards, so that no tunnel stays open
// between reads.
//
// The read is a full verification, with a verifier made for it: a trustlist.Verifier keeps a
// verified result by the VC's bytes for up to 5 minutes and answers from it after fetching the VC
// alone. One kept across refreshes would let a refresh pass, and renew the held list's limit,
// without the DID document or the list being fetched, for as long as the VC's bytes stay the same.
func (a *peerAdmitter) refreshOnce(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, a.readTimeout)
	defer cancel()
	started := a.now()
	lists := &trustlist.Verifier{HTTP: a.http, Now: a.now}
	list, expires, err := lists.TrustList(ctx, a.did, a.vcURL)
	a.http.CloseIdleConnections()
	verified := a.now()
	took := verified.Sub(started).Round(time.Millisecond).String()
	if err != nil {
		attrs := []any{"framework", a.framework, "outcome", "failed", "cause", err.Error(), "took", took}
		a.mu.Lock()
		if h := a.held; h != nil && verified.Before(h.until) {
			attrs = append(attrs, "held_until", h.until.UTC().Format(time.RFC3339))
		} else {
			attrs = append(attrs, "held_until", "none")
		}
		a.mu.Unlock()
		a.log.Error("trust-list refresh", attrs...)
		return err
	}
	h := &heldList{list: list, verified: verified, expires: expires, until: verified.Add(a.refresh)}
	if expires.Before(h.until) {
		h.until = expires
	}
	a.mu.Lock()
	a.held = h
	a.mu.Unlock()
	a.log.Info("trust-list refresh", "framework", a.framework, "outcome", "verified", "took", took,
		"verified", verified.UTC().Format(time.RFC3339), "held_until", h.until.UTC().Format(time.RFC3339),
		"expires", expires.UTC().Format(time.RFC3339))
	return nil
}

// nextRead is how long the loop waits before the next read: ahead of the held list's end by the
// time a read may take (at most half the interval), or the backoff after a failure. A held list
// nearer to its end than that margin (a VC about to expire: reading again returns the same VC until
// its issuer renews it) is read again after half of what is left, never sooner than the backoff (or
// than the margin itself, when an interval is so short that the margin is the smaller) nor later than
// maxBackoff, so the reads before an expiry are a handful, not one a second.
func (a *peerAdmitter) nextRead(err error, failures int) time.Duration {
	if err != nil {
		wait := a.backoff
		for i := 1; i < failures && wait < a.maxBackoff; i++ {
			wait *= 2
		}
		return min(wait, a.maxBackoff)
	}
	ahead := min(a.readTimeout+10*time.Second, a.refresh/2)
	a.mu.Lock()
	until := a.held.until
	a.mu.Unlock()
	left, floor := until.Sub(a.now()), min(a.backoff, ahead)
	if wait := left - ahead; wait >= floor {
		return wait
	}
	return min(max(left/2, floor), a.maxBackoff)
}

// run refreshes the list until ctx ends: at once, then ahead of each held list's end.
func (a *peerAdmitter) run(ctx context.Context) {
	failures := 0
	for {
		err := a.refreshOnce(ctx)
		if err != nil {
			failures++
		} else {
			failures = 0
		}
		t := time.NewTimer(a.nextRead(err, failures))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// peerNames are the URI and DNS subject alternative names of the certificate the proxy forwards
// (URL-encoded PEM). The proxy has verified it against the peers' CA before the check is asked.
func peerNames(forwarded string) []string {
	raw, err := url.QueryUnescape(forwarded)
	if err != nil {
		return nil
	}
	block, _ := pem.Decode([]byte(raw))
	if block == nil {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	var names []string
	for _, u := range cert.URIs {
		names = append(names, u.String())
	}
	return append(names, cert.DNSNames...)
}

// Evaluate implements envoyhook.Evaluator.
func (a *peerAdmitter) Evaluate(ctx context.Context, req hook.Request) hook.Outcome {
	id := req.Headers.Get("X-Request-Id")
	names := peerNames(req.PeerCertificate)
	list, expires, err := a.current()
	if err != nil {
		return a.refuse(id, http.StatusServiceUnavailable, "trust_list_unavailable", reasonTrustUnreachable,
			fmt.Sprintf("framework=%s: %v", a.framework, err))
	}
	for _, name := range names {
		if trustlist.ListsActive(list, name) {
			a.events.emit("decision", id, eventPayload{State: "allowed", Detail: fmt.Sprintf(
				"peer=%s listed active in the trust list of %s, issuer %s, valid until %s",
				name, a.framework, a.did, expires.UTC().Format(time.RFC3339))})
			return hook.Outcome{Allowed: true, CorrelationID: id}
		}
	}
	return a.refuse(id, http.StatusForbidden, "peer_not_listed", reasonPeerNotListed,
		fmt.Sprintf("peer=%s not an active service of the trust list of %s", strings.Join(names, ","), a.framework))
}

func (a *peerAdmitter) refuse(id string, status int, msg, code, detail string) hook.Outcome {
	a.events.emit("decision", id, eventPayload{State: "denied", ReasonCode: code, Detail: detail})
	body, _ := json.Marshal(hook.Refusal{Error: msg, ReasonCode: code})
	return hook.Outcome{CorrelationID: id, Status: status, ReasonCode: code, Body: body, SetHeaders: []hook.Header{
		{Name: "content-type", Value: hook.ContentTypeJSON}, {Name: hook.HeaderReasonCode, Value: code}}}
}

// trustTransport is the reader's transport: a clone of the default transport (its dial and handshake
// timeouts), TLS 1.3 at least, RootCAs only when given (else the system roots), and an explicit
// proxy: with proxy set every request goes through it (an https URL as a CONNECT tunnel, the TLS
// session inside the reader's own), unset none, and the environment (HTTPS_PROXY, ...) is never read.
func trustTransport(proxy *url.URL, roots *x509.CertPool) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	if proxy != nil {
		t.Proxy = http.ProxyURL(proxy)
	}
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}
	return t
}

// httpsOnly refuses every request that is not https before it reaches the transport, with or
// without a proxy (the list's location comes in the credential, so the reader cannot trust it to be
// https), and records every refusal and transport error with its cause: internal/trustlist folds
// them all into "unreachable".
type httpsOnly struct {
	next *http.Transport
	log  *slog.Logger
}

func (h httpsOnly) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		err := fmt.Errorf("refused %s://%s%s: the trust-list reader fetches https only", r.URL.Scheme, r.URL.Host, r.URL.Path)
		h.log.Error("trust-list fetch", "outcome", "refused", "url", r.URL.Redacted(), "cause", err.Error())
		return nil, err
	}
	resp, err := h.next.RoundTrip(r)
	if err != nil {
		h.log.Error("trust-list fetch", "outcome", "failed", "url", r.URL.Redacted(), "cause", err.Error())
	}
	return resp, err
}

// CloseIdleConnections lets http.Client.CloseIdleConnections reach the transport.
func (h httpsOnly) CloseIdleConnections() { h.next.CloseIdleConnections() }

type admitOptions struct {
	addr, tspaURL, framework, issuer, caFile, zone, proxy string
	refresh                                               time.Duration
	proxyURL                                              *url.URL
}

// parseTrustProxy validates --trust-proxy: http://host:port, nothing else.
func parseTrustProxy(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Hostname() == "" || u.Port() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New("--trust-proxy must be http://host:port")
	}
	if p, err := strconv.Atoi(u.Port()); err != nil || p < 1 || p > 65535 {
		return nil, errors.New("--trust-proxy must be http://host:port")
	}
	return &url.URL{Scheme: "http", Host: u.Host}, nil
}

func parseAdmit(args []string, env func(string) string, stderr io.Writer) (admitOptions, error) {
	var o admitOptions
	fs := flag.NewFlagSet("connector admit-peers", flag.ContinueOnError)
	fs.SetOutput(stderr)
	for _, f := range []struct {
		name, variable, def, help string
		dst                       *string
	}{
		{"addr", "CONNECTOR_ADMIT_ADDR", "127.0.0.1:50051", "ext_authz gRPC listener", &o.addr},
		{"tspa-url", "CONNECTOR_TSPA_URL", "", "the TSPA's REST base, https://host[:port]/.../tspa/v1", &o.tspaURL},
		{"trust-framework", "CONNECTOR_TRUST_FRAMEWORK", "", "the trust framework whose list names the counter-connectors", &o.framework},
		{"trust-list-issuer", "CONNECTOR_TRUST_LIST_ISSUER", "", "did:web of the trust list's issuer; its DID document is fetched over HTTPS", &o.issuer},
		{"trust-ca-file", "CONNECTOR_TRUST_CA_FILE", "", "PEM CA bundle for the HTTPS fetches; default the system roots", &o.caFile},
		{"trust-proxy", "CONNECTOR_TRUST_PROXY", "", "http://host:port of the proxy every fetch goes through as a CONNECT tunnel; default none (the environment is never read)", &o.proxy},
		{"zone", "CONNECTOR_ZONE", "", "the zone this entry serves, a or b: the source of its events", &o.zone},
	} {
		def := f.def
		if v := env(f.variable); v != "" {
			def = v
		}
		fs.StringVar(f.dst, f.name, def, f.help+" ($"+f.variable+")")
	}
	fs.DurationVar(&o.refresh, "refresh", 5*time.Minute, "how long a verified list is kept, counted from its verification, never past its VC's expiry")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	u, err := url.Parse(o.tspaURL)
	switch {
	case fs.NArg() > 0:
		return o, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	case err != nil || u.Scheme != "https" || u.Host == "":
		return o, errors.New("--tspa-url must be an https URL")
	case o.framework == "" || strings.ContainsAny(o.framework, "/?#"):
		return o, errors.New("--trust-framework is required")
	case !strings.HasPrefix(o.issuer, "did:web:"):
		return o, errors.New("--trust-list-issuer must be a did:web")
	case o.zone != "a" && o.zone != "b":
		return o, errors.New("--zone must be a or b")
	case o.refresh <= 0:
		return o, errors.New("--refresh must be positive")
	}
	if o.proxy != "" {
		if o.proxyURL, err = parseTrustProxy(o.proxy); err != nil {
			return o, err
		}
	}
	return o, nil
}

// trustClient is the reader's HTTP client: the https guard over trustTransport, one fetch at most
// fetchTimeout, no redirect followed.
func trustClient(proxy *url.URL, roots *x509.CertPool, log *slog.Logger) *http.Client {
	return &http.Client{Timeout: fetchTimeout, Transport: httpsOnly{next: trustTransport(proxy, roots), log: log},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func admitPeers(args []string, stdout, stderr io.Writer) int {
	o, err := parseAdmit(args, os.Getenv, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		_, _ = fmt.Fprintf(stderr, "connector: %v\n", err)
		return exitUsage
	}
	var roots *x509.CertPool
	if o.caFile != "" {
		pemBytes, err := os.ReadFile(o.caFile)
		roots = x509.NewCertPool()
		if err != nil || !roots.AppendCertsFromPEM(pemBytes) {
			_, _ = fmt.Fprintf(stderr, "connector: --trust-ca-file holds no PEM certificate\n")
			return exitUsage
		}
	}
	log := slog.New(slog.NewJSONHandler(stderr, nil)).With("component", "trust-list-reader", "zone", o.zone)
	admitter := &peerAdmitter{http: trustClient(o.proxyURL, roots, log), now: time.Now,
		did: o.issuer, framework: o.framework,
		vcURL: strings.TrimRight(o.tspaURL, "/") + "/" + o.framework + "/vc/trust-list", refresh: o.refresh,
		events: newEventSink(stdout, o.zone), log: log,
		readTimeout: readTimeout, backoff: refreshBackoff, maxBackoff: refreshMaxBackoff}
	ln, err := net.Listen("tcp", o.addr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "connector: %v\n", err)
		return exitFailed
	}
	srv := grpc.NewServer(grpc.MaxRecvMsgSize(64*1024), grpc.MaxSendMsgSize(64*1024))
	envoyhook.RegisterAuthz(srv, admitter)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	go admitter.run(ctx)
	go func() { <-ctx.Done(); srv.GracefulStop() }()
	if err := srv.Serve(ln); err != nil {
		_, _ = fmt.Fprintf(stderr, "connector: %v\n", err)
		return exitFailed
	}
	return exitOK
}
