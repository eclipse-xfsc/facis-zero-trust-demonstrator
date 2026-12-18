package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/policyhook/hook"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/trustlist"
)

// The trust-list reader's transport, its https guard, its proxy and its background refresh
// (admit.go). The documents are signed here, under a key of the test, so that the list's location
// and the issuer can be any name: the three fetches each go to a host of their own.

// testPKI is a CA and one server certificate for the names given.
type testPKI struct {
	pool *x509.CertPool
	pem  []byte // the CA certificate
	cert tls.Certificate
}

func newTestPKI(t *testing.T, names ...string) testPKI {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return testPKI{pool: pool, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}}
}

// tlsOrigin is an HTTPS server on the loopback, at most maxVersion, counting its connections and
// answering each path from files (404 otherwise).
type tlsOrigin struct {
	addr  string
	conns atomic.Int32
	reqs  atomic.Int32
	srv   *http.Server
}

func newTLSOrigin(t *testing.T, pki testPKI, maxVersion uint16, files map[string][]byte) *tlsOrigin {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	o := &tlsOrigin{addr: ln.Addr().String()}
	o.srv = &http.Server{ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			o.reqs.Add(1)
			body, ok := files[r.Host+r.URL.Path]
			if !ok {
				body, ok = files[r.URL.Path]
			}
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(body)
		}),
		ConnState: func(_ net.Conn, s http.ConnState) {
			if s == http.StateNew {
				o.conns.Add(1)
			}
		},
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{pki.cert}, MinVersion: tls.VersionTLS12, MaxVersion: maxVersion}}
	go func() { _ = o.srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = o.srv.Close() })
	return o
}

// connectProxy is an in-process CONNECT proxy: it tunnels each authority it knows to its address,
// counts the CONNECTs and the authorities asked for, and answers anything else 405. A silent proxy
// accepts connections and never answers.
type connectProxy struct {
	addr     string
	routes   map[string]string
	silent   bool
	mu       sync.Mutex
	asked    []string
	conns    atomic.Int32
	connects atomic.Int32
}

func newConnectProxy(t *testing.T, routes map[string]string, silent bool) *connectProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &connectProxy{addr: ln.Addr().String(), routes: routes, silent: silent}
	var held []net.Conn
	var mu sync.Mutex
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range held {
			_ = c.Close()
		}
		mu.Unlock()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			p.conns.Add(1)
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
			if !p.silent {
				go p.serve(c)
			}
		}
	}()
	return p
}

func (p *connectProxy) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	r, err := http.ReadRequest(bufio.NewReader(c))
	if err != nil {
		return
	}
	p.mu.Lock()
	p.asked = append(p.asked, r.Method+" "+r.Host)
	target, ok := p.routes[r.Host]
	p.mu.Unlock()
	if r.Method != http.MethodConnect || !ok {
		_, _ = io.WriteString(c, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
		return
	}
	p.connects.Add(1)
	up, err := net.Dial("tcp", target)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer func() { _ = up.Close() }()
	_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
	<-done
}

// route points an authority at another address (127.0.0.1:1: nothing answers).
func (p *connectProxy) route(authority, addr string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.routes[authority] = addr
}

func (p *connectProxy) authorities() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.asked...)
}

// signedDocs are the three documents of one trust list: the VC (issuer did, the list at listURL),
// the list (the fixture's, naming listedPeer) and the issuer's DID document, signed by a key of the
// test and valid from issued to expires.
type signedDocs struct{ vc, list, did []byte }

func signDocs(t *testing.T, did, listURL string, issued, expires time.Time) signedDocs {
	t.Helper()
	list, err := os.ReadFile(tspaFixture + "trust-list.json")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(tspaFixture + "vc.json")
	if err != nil {
		t.Fatal(err)
	}
	var vc map[string]any
	if err := json.Unmarshal(raw, &vc); err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	vm := did + "#key-1"
	vc["issuer"] = did
	vc["issuanceDate"] = issued.UTC().Format(time.RFC3339)
	vc["expirationDate"] = expires.UTC().Format(time.RFC3339)
	subject := vc["credentialSubject"].(map[string]any)
	subject["trustlistURI"] = listURL
	subject["hash"] = trustlist.MultihashSHA256(list)
	proof := map[string]any{"type": "JsonWebSignature2020", "created": issued.UTC().Format(time.RFC3339),
		"proofPurpose": "assertionMethod", "verificationMethod": vm}
	delete(vc, "proof")
	options := map[string]any{"@context": vc["@context"]}
	for k, v := range proof {
		options[k] = v
	}
	hOpts, err := trustlist.CanonicalSHA256(options)
	if err != nil {
		t.Fatal(err)
	}
	hDoc, err := trustlist.CanonicalSHA256(vc)
	if err != nil {
		t.Fatal(err)
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","b64":false,"crit":["b64"]}`))
	sig := ed25519.Sign(priv, append([]byte(header+"."), append(hOpts, hDoc...)...))
	proof["jws"] = header + ".." + base64.RawURLEncoding.EncodeToString(sig)
	vc["proof"] = proof
	vcRaw, _ := json.Marshal(vc)
	didRaw, _ := json.Marshal(map[string]any{
		"@context": []string{"https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/jws-2020/v1"},
		"id":       did,
		"verificationMethod": []any{map[string]any{"id": vm, "type": "JsonWebKey2020", "controller": did,
			"publicKeyJwk": map[string]string{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(pub)}}},
		"assertionMethod": []string{vm},
	})
	return signedDocs{vc: vcRaw, list: list, did: didRaw}
}

// The three hosts of a read: the TSPA's VC, the list, the issuer's DID document.
const (
	vcHost     = "tspa.test"
	listHost   = "list.test"
	issuerHost = "issuer.test"
	issuerDID  = "did:web:" + issuerHost
	vcURL      = "https://" + vcHost + "/tspa/v1/facis-ztd.local/vc/trust-list"
	listURL    = "https://" + listHost + "/tspa/v1/facis-ztd.local/trust-list"
)

// readerFiles serves the three documents by host and path.
func readerFiles(d signedDocs) map[string][]byte {
	return map[string][]byte{
		vcHost + "/tspa/v1/facis-ztd.local/vc/trust-list": d.vc,
		listHost + "/tspa/v1/facis-ztd.local/trust-list":  d.list,
		issuerHost + "/.well-known/did.json":              d.did,
	}
}

// testReader is an admitter whose clock the test moves, reading through client.
func testReader(client *http.Client, clock *time.Time, log *bytes.Buffer, events *bytes.Buffer) *peerAdmitter {
	return &peerAdmitter{
		http: client, now: func() time.Time { return *clock },
		did: issuerDID, vcURL: vcURL, framework: "facis-ztd.local", refresh: time.Minute,
		events: newEventSink(events, "a"), log: slog.New(slog.NewJSONHandler(log, nil)),
		readTimeout: 10 * time.Second, backoff: time.Second, maxBackoff: 4 * time.Second,
	}
}

// records are the reader's JSON records written to buf.
func records(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var r map[string]any
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("record not JSON: %q", line)
		}
		out = append(out, r)
	}
	return out
}

func decide(a *peerAdmitter, cert string) hook.Outcome {
	return a.Evaluate(context.Background(), hook.Request{Headers: http.Header{"X-Request-Id": {"req"}}, PeerCertificate: cert})
}

func TestTrustTransportIsTLS13Only(t *testing.T) {
	pki := newTestPKI(t, "origin.test")
	files := map[string][]byte{"/doc": []byte("body")}
	tls12 := newTLSOrigin(t, pki, tls.VersionTLS12, files)
	tls13 := newTLSOrigin(t, pki, tls.VersionTLS13, files)
	tr := trustTransport(nil, pki.pool)
	if tr.Proxy != nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS13 || tr.TLSClientConfig.RootCAs != pki.pool {
		t.Fatalf("transport: proxy %v, TLS min %x, roots %v", tr.Proxy != nil, tr.TLSClientConfig.MinVersion, tr.TLSClientConfig.RootCAs)
	}
	get := func(tr *http.Transport, addr string) error {
		c := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		req, _ := http.NewRequest(http.MethodGet, "https://origin.test/doc", nil)
		tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		resp, err := c.Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
			return errors.New("not TLS 1.3")
		}
		return nil
	}
	if err := get(trustTransport(nil, pki.pool), tls12.addr); err == nil || !strings.Contains(err.Error(), "protocol version") {
		t.Errorf("a server capped at TLS 1.2, with a CA file: %v; want a protocol version refusal", err)
	}
	if err := get(trustTransport(nil, pki.pool), tls13.addr); err != nil {
		t.Errorf("a TLS 1.3 server, with a CA file: %v", err)
	}
	// Without a CA file the system roots decide; the version is refused before any certificate is read.
	noCA := trustTransport(nil, nil)
	if noCA.TLSClientConfig.RootCAs != nil {
		t.Fatal("without a CA file the roots are the system's")
	}
	if err := get(noCA, tls12.addr); err == nil || !strings.Contains(err.Error(), "protocol version") {
		t.Errorf("a server capped at TLS 1.2, without a CA file: %v; want a protocol version refusal", err)
	}
	// And a TLS 1.3 server whose CA is among the system roots passes: a child process of this test,
	// whose system roots are the test CA (SSL_CERT_FILE is read once per process).
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pki.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSystemRootsChild$", "-test.v")
	cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+ca, "SSL_CERT_DIR="+t.TempDir(), "TRUST_TEST_ORIGIN="+tls13.addr,
		"TRUST_TEST_ORIGIN12="+tls12.addr)
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS: TestSystemRootsChild") {
		t.Errorf("a TLS 1.3 server without a CA file (system roots): %v\n%s", err, out)
	}
}

// TestSystemRootsChild runs only as the child of TestTrustTransportIsTLS13Only.
func TestSystemRootsChild(t *testing.T) {
	addr := os.Getenv("TRUST_TEST_ORIGIN")
	if addr == "" {
		t.Skip("run by TestTrustTransportIsTLS13Only")
	}
	for _, c := range []struct {
		addr string
		ok   bool
	}{{addr, true}, {os.Getenv("TRUST_TEST_ORIGIN12"), false}} {
		tr := trustTransport(nil, nil)
		tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, c.addr)
		}
		resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get("https://origin.test/doc")
		if err == nil {
			_ = resp.Body.Close()
		}
		if (err == nil) != c.ok {
			t.Errorf("origin %s: %v, want ok=%v", c.addr, err, c.ok)
		}
	}
}

func TestTrustProxyConfiguration(t *testing.T) {
	base := []string{"--tspa-url", "https://tspa.test/tspa-service/tspa/v1", "--trust-framework", "facis-ztd.local",
		"--trust-list-issuer", fixtureDID, "--zone", "a"}
	noEnv := func(string) string { return "" }
	o, err := parseAdmit(append(base, "--trust-proxy", "http://ztd-connector-gateway:8081"), noEnv, io.Discard)
	if err != nil || o.proxyURL == nil || o.proxyURL.String() != "http://ztd-connector-gateway:8081" {
		t.Fatalf("a valid proxy: %v, %v", o.proxyURL, err)
	}
	env := func(k string) string {
		if k == "CONNECTOR_TRUST_PROXY" {
			return "http://10.0.0.1:3128"
		}
		return ""
	}
	if o, err := parseAdmit(base, env, io.Discard); err != nil || o.proxyURL == nil || o.proxyURL.Host != "10.0.0.1:3128" {
		t.Errorf("CONNECTOR_TRUST_PROXY: %v, %v", o.proxyURL, err)
	}
	if o, err := parseAdmit(base, noEnv, io.Discard); err != nil || o.proxyURL != nil {
		t.Errorf("unset: %v, %v", o.proxyURL, err)
	}
	for _, bad := range []string{"https://gw:8081", "socks5://gw:1080", "http://gw", "http://:8081", "gw:8081",
		"http://user:pw@gw:8081", "http://gw:8081/path", "http://gw:8081?x=1", "http://gw:8081#f", "http://gw:0",
		"http://gw:70000", "http://gw:port"} {
		if _, err := parseAdmit(append(base, "--trust-proxy", bad), noEnv, io.Discard); err == nil {
			t.Errorf("--trust-proxy %q accepted", bad)
		}
	}
	// --tspa-url must be https: the reader fetches nothing else.
	for _, bad := range []string{"http://tspa.test/tspa-service/tspa/v1", "ftp://tspa.test/x", "https:///x"} {
		args := append([]string{}, base...)
		args[1] = bad
		if _, err := parseAdmit(args, noEnv, io.Discard); err == nil || !strings.Contains(err.Error(), "https") {
			t.Errorf("--tspa-url %q: %v", bad, err)
		}
	}
}

func TestNoProxyMeansNoneEvenWithTheEnvironment(t *testing.T) {
	pki := newTestPKI(t, "127.0.0.1")
	origin := newTLSOrigin(t, pki, tls.VersionTLS13, map[string][]byte{"/doc": []byte("body")})
	proxy := newConnectProxy(t, map[string]string{origin.addr: origin.addr}, false)
	t.Setenv("HTTPS_PROXY", "http://"+proxy.addr)
	t.Setenv("https_proxy", "http://"+proxy.addr)
	t.Setenv("NO_PROXY", "")
	var log bytes.Buffer
	c := trustClient(nil, pki.pool, slog.New(slog.NewJSONHandler(&log, nil)))
	resp, err := c.Get("https://" + origin.addr + "/doc")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if proxy.conns.Load() != 0 || origin.conns.Load() != 1 {
		t.Errorf("unset --trust-proxy with HTTPS_PROXY set: %d connections to the proxy, %d to the origin; want 0 and 1",
			proxy.conns.Load(), origin.conns.Load())
	}
}

func TestOnlyHTTPSIsFetched(t *testing.T) {
	pki := newTestPKI(t, "127.0.0.1")
	plain := newTLSOrigin(t, pki, tls.VersionTLS13, nil) // counts any connection at all
	proxy := newConnectProxy(t, map[string]string{plain.addr: plain.addr}, false)
	for _, viaProxy := range []bool{false, true} {
		var log bytes.Buffer
		var p *url.URL
		if viaProxy {
			p = &url.URL{Scheme: "http", Host: proxy.addr}
		}
		c := trustClient(p, pki.pool, slog.New(slog.NewJSONHandler(&log, nil)))
		_, err := c.Get("http://" + plain.addr + "/tspa/v1/trust-list")
		recs := records(t, &log)
		if err == nil || len(recs) != 1 || recs[0]["outcome"] != "refused" || !strings.Contains(recs[0]["cause"].(string), "https only") {
			t.Errorf("proxy %v: an http:// location: %v, records %v", viaProxy, err, recs)
		}
	}
	if plain.conns.Load() != 0 || proxy.conns.Load() != 0 {
		t.Errorf("an http:// location sent something: %d connections to the origin, %d to the proxy", plain.conns.Load(), proxy.conns.Load())
	}

	// The same location named by the credential: the refresh fails, records the refusal and holds no list.
	clock := time.Now()
	docs := signDocs(t, issuerDID, "http://"+listHost+"/tspa/v1/facis-ztd.local/trust-list", clock.Add(-time.Hour), clock.Add(time.Hour))
	pki2 := newTestPKI(t, vcHost, listHost, issuerHost)
	origin := newTLSOrigin(t, pki2, tls.VersionTLS13, readerFiles(docs))
	routes := map[string]string{vcHost + ":443": origin.addr, listHost + ":443": origin.addr, issuerHost + ":443": origin.addr,
		listHost + ":80": origin.addr}
	proxy2 := newConnectProxy(t, routes, false)
	var log, events bytes.Buffer
	a := testReader(trustClient(&url.URL{Scheme: "http", Host: proxy2.addr}, pki2.pool, slog.New(slog.NewJSONHandler(&log, nil))), &clock, &log, &events)
	if err := a.refreshOnce(context.Background()); err == nil {
		t.Fatal("a credential naming an http:// list was accepted")
	}
	if a.held != nil {
		t.Fatal("a list is held after the refused read")
	}
	if !strings.Contains(log.String(), `"outcome":"refused"`) || !strings.Contains(log.String(), "http://"+listHost) {
		t.Errorf("the refusal is not recorded with its location: %s", log.String())
	}
	for _, auth := range proxy2.authorities() {
		if strings.HasPrefix(auth, "GET") || strings.HasSuffix(auth, ":80") {
			t.Errorf("the http:// list left the reader: %s", auth)
		}
	}
	if got := decide(a, forwardedCert(t, listedPeer)); got.Status != http.StatusServiceUnavailable || got.ReasonCode != reasonTrustUnreachable {
		t.Errorf("without a list: %+v", got)
	}
}

// A redirect is an answer, never a location to fetch: the reader reads the three documents where its
// configuration and the credential name them. An origin that answers each of the three with a redirect to a
// host serving a complete, valid read (the control shows it is one) leaves the reader without a list: the
// refresh fails, nothing is held, and the other host is never asked for, by the proxy or directly.
func TestARedirectIsNotFollowed(t *testing.T) {
	const movedHost = "moved.test"
	clock := time.Now()
	docs := signDocs(t, issuerDID, listURL, clock.Add(-time.Hour), clock.Add(24*time.Hour))
	pki := newTestPKI(t, vcHost, listHost, issuerHost, movedHost)
	moved := newTLSOrigin(t, pki, tls.VersionTLS13, map[string][]byte{
		"/tspa/v1/facis-ztd.local/vc/trust-list": docs.vc,
		"/tspa/v1/facis-ztd.local/trust-list":    docs.list,
		"/.well-known/did.json":                  docs.did,
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var redirected atomic.Int64
	redirector := &http.Server{ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			redirected.Add(1)
			http.Redirect(w, r, "https://"+movedHost+r.URL.Path, http.StatusFound)
		}),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{pki.cert}, MinVersion: tls.VersionTLS13}}
	go func() { _ = redirector.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = redirector.Close() })
	read := func(origin string) (*peerAdmitter, *connectProxy, error) {
		proxy := newConnectProxy(t, map[string]string{vcHost + ":443": origin, listHost + ":443": origin,
			issuerHost + ":443": origin, movedHost + ":443": moved.addr}, false)
		var log, events bytes.Buffer
		a := testReader(trustClient(&url.URL{Scheme: "http", Host: proxy.addr}, pki.pool, slog.New(slog.NewJSONHandler(&log, nil))), &clock, &log, &events)
		return a, proxy, a.refreshOnce(context.Background())
	}

	// The control: the documents the redirect points at are a read the reader accepts.
	if a, _, err := read(moved.addr); err != nil || a.held == nil {
		t.Fatalf("the control read of the documents behind the redirect: %v", err)
	}
	before := moved.conns.Load()

	a, proxy, err := read(ln.Addr().String())
	if err == nil {
		t.Fatal("a read answered by redirects was accepted")
	}
	if a.held != nil {
		t.Fatal("a list is held after a read answered by redirects")
	}
	if redirected.Load() == 0 {
		t.Fatal("the redirecting origin was never asked: the test measured nothing")
	}
	if got := moved.conns.Load() - before; got != 0 {
		t.Errorf("the redirect was followed: %d connections to its target", got)
	}
	for _, auth := range proxy.authorities() {
		if strings.Contains(auth, movedHost) {
			t.Errorf("the redirect's target was asked for at the proxy: %s", auth)
		}
	}
	if got := decide(a, forwardedCert(t, listedPeer)); got.Status != http.StatusServiceUnavailable || got.ReasonCode != reasonTrustUnreachable {
		t.Errorf("without a list: %+v", got)
	}

	// The client itself hands the redirect back as the answer.
	c := trustClient(nil, pki.pool, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	resp, err := c.Get("https://" + ln.Addr().String() + "/.well-known/did.json")
	if err != nil {
		t.Fatalf("the redirecting origin, directly: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusFound || moved.conns.Load() != before {
		t.Errorf("the client answered %d with %d connections to the redirect's target; want 302 and none", resp.StatusCode, moved.conns.Load()-before)
	}
}

func TestTransportErrorsAreRecordedWithTheirCause(t *testing.T) {
	pki := newTestPKI(t, "127.0.0.1")
	tls12 := newTLSOrigin(t, pki, tls.VersionTLS12, map[string][]byte{"/doc": []byte("body")})
	var log bytes.Buffer
	c := trustClient(nil, pki.pool, slog.New(slog.NewJSONHandler(&log, nil)))
	if _, err := c.Get("https://" + tls12.addr + "/doc"); err == nil {
		t.Fatal("a TLS 1.2 server answered")
	}
	recs := records(t, &log)
	if len(recs) != 1 || recs[0]["outcome"] != "failed" || !strings.Contains(recs[0]["cause"].(string), "protocol version") {
		t.Errorf("the handshake error is not recorded with its cause: %v", recs)
	}
}

func TestASilentProxyFailsTheReadAndNothingGoesDirect(t *testing.T) {
	pki := newTestPKI(t, "127.0.0.1")
	origin := newTLSOrigin(t, pki, tls.VersionTLS13, map[string][]byte{"/doc": []byte("body")})
	proxy := newConnectProxy(t, nil, true)
	var log bytes.Buffer
	c := trustClient(&url.URL{Scheme: "http", Host: proxy.addr}, pki.pool, slog.New(slog.NewJSONHandler(&log, nil)))
	c.Timeout = 2 * time.Second
	if _, err := c.Get("https://" + origin.addr + "/doc"); err == nil {
		t.Fatal("a read through a silent proxy succeeded")
	}
	// A refused proxy port too.
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := dead.Addr().String()
	_ = dead.Close()
	c2 := trustClient(&url.URL{Scheme: "http", Host: deadAddr}, pki.pool, slog.New(slog.NewJSONHandler(&log, nil)))
	if _, err := c2.Get("https://" + origin.addr + "/doc"); err == nil {
		t.Fatal("a read through a closed proxy port succeeded")
	}
	if proxy.conns.Load() == 0 || origin.conns.Load() != 0 {
		t.Errorf("connections: %d to the proxy, %d to the origin; want some and none", proxy.conns.Load(), origin.conns.Load())
	}
	if n := strings.Count(log.String(), `"outcome":"failed"`); n != 2 {
		t.Errorf("want two recorded failures: %s", log.String())
	}
}

func TestTheThreeFetchesGoThroughTheProxy(t *testing.T) {
	clock := time.Now()
	docs := signDocs(t, issuerDID, listURL, clock.Add(-time.Hour), clock.Add(24*time.Hour))
	pki := newTestPKI(t, vcHost, listHost, issuerHost)
	origin := newTLSOrigin(t, pki, tls.VersionTLS13, readerFiles(docs))
	proxy := newConnectProxy(t, map[string]string{vcHost + ":443": origin.addr, listHost + ":443": origin.addr,
		issuerHost + ":443": origin.addr}, false)
	var log, events bytes.Buffer
	a := testReader(trustClient(&url.URL{Scheme: "http", Host: proxy.addr}, pki.pool, slog.New(slog.NewJSONHandler(&log, nil))), &clock, &log, &events)
	if err := a.refreshOnce(context.Background()); err != nil {
		t.Fatalf("read through the proxy: %v\n%s", err, log.String())
	}
	asked := proxy.authorities()
	want := []string{"CONNECT " + vcHost + ":443", "CONNECT " + issuerHost + ":443", "CONNECT " + listHost + ":443"}
	if strings.Join(asked, ",") != strings.Join(want, ",") || proxy.connects.Load() != 3 {
		t.Errorf("the proxy saw %v (%d CONNECTs); want %v", asked, proxy.connects.Load(), want)
	}
	// Every connection the origin took came through the proxy's tunnels: none was opened directly.
	if origin.conns.Load() != 3 || origin.reqs.Load() != 3 {
		t.Errorf("origin: %d connections, %d requests; want 3 and 3, all tunnelled", origin.conns.Load(), origin.reqs.Load())
	}
	if got := decide(a, forwardedCert(t, listedPeer)); !got.Allowed {
		t.Errorf("listed peer after the read: %+v", got)
	}
}

func TestTheReadRunsInTheBackgroundAndNeverOutlivesItsLimit(t *testing.T) {
	start := time.Now()
	clock := start
	docs := signDocs(t, issuerDID, listURL, start.Add(-time.Hour), start.Add(24*time.Hour))
	pki := newTestPKI(t, vcHost, listHost, issuerHost)
	origin := newTLSOrigin(t, pki, tls.VersionTLS13, readerFiles(docs))
	routes := map[string]string{vcHost + ":443": origin.addr, listHost + ":443": origin.addr, issuerHost + ":443": origin.addr}
	proxy := newConnectProxy(t, routes, false)
	var log, events bytes.Buffer
	a := testReader(trustClient(&url.URL{Scheme: "http", Host: proxy.addr}, pki.pool, slog.New(slog.NewJSONHandler(&log, nil))), &clock, &log, &events)
	listed := forwardedCert(t, listedPeer)

	// No list yet: refused at once, nothing fetched for the request.
	if got := decide(a, listed); got.Status != http.StatusServiceUnavailable || got.ReasonCode != reasonTrustUnreachable {
		t.Fatalf("before the first read: %+v", got)
	}
	if proxy.conns.Load() != 0 {
		t.Fatal("a request fetched the list")
	}
	if err := a.refreshOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	verified := a.held.verified
	recs := records(t, &log)
	if r := recs[len(recs)-1]; r["msg"] != "trust-list refresh" || r["outcome"] != "verified" || r["held_until"] == nil {
		t.Errorf("the refresh record: %v", r)
	}
	if got := decide(a, listed); !got.Allowed {
		t.Fatalf("after the read: %+v", got)
	}

	// The source goes away; every later refresh fails, and is recorded with its cause, but the list
	// verified at `verified` is used until verified + refresh, not past it.
	proxy.route(vcHost+":443", "127.0.0.1:1")
	for i := 1; i <= 3; i++ {
		clock = verified.Add(time.Duration(i) * 15 * time.Second)
		log.Reset()
		if err := a.refreshOnce(context.Background()); err == nil {
			t.Fatal("a refresh with the source down succeeded")
		}
		r := records(t, &log)
		last := r[len(r)-1]
		if last["outcome"] != "failed" || last["cause"] == nil || last["held_until"] == "none" {
			t.Errorf("failed refresh %d: records %v", i, r)
		}
		if got := decide(a, listed); !got.Allowed {
			t.Errorf("%s after the verification, inside the interval: %+v", clock.Sub(verified), got)
		}
	}
	clock = verified.Add(time.Minute - time.Millisecond)
	if got := decide(a, listed); !got.Allowed {
		t.Errorf("just before the limit: %+v", got)
	}
	clock = verified.Add(time.Minute)
	if got := decide(a, listed); got.Status != http.StatusServiceUnavailable || got.ReasonCode != reasonTrustUnreachable {
		t.Errorf("at verification + refresh, after failed refreshes: %+v", got)
	}
	// The source back: the next read admits again.
	proxy.route(vcHost+":443", origin.addr)
	if err := a.refreshOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := decide(a, listed); !got.Allowed {
		t.Errorf("after recovery: %+v", got)
	}

	// A credential that expires before the interval ends ends the list sooner.
	clock = start
	short := signDocs(t, issuerDID, listURL, start.Add(-time.Hour), start.Add(30*time.Second))
	origin2 := newTLSOrigin(t, pki, tls.VersionTLS13, readerFiles(short))
	for _, h := range []string{vcHost, listHost, issuerHost} {
		proxy.route(h+":443", origin2.addr)
	}
	if err := a.refreshOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	clock = start.Add(29 * time.Second)
	if got := decide(a, listed); !got.Allowed {
		t.Errorf("before the credential's expiry: %+v", got)
	}
	clock = start.Add(30 * time.Second)
	if got := decide(a, listed); got.Status != http.StatusServiceUnavailable {
		t.Errorf("at the credential's expiry, inside the interval: %+v", got)
	}
}

func TestTheLoopReadsAheadAndBacksOff(t *testing.T) {
	clock := time.Now()
	var log, events bytes.Buffer
	a := testReader(&http.Client{}, &clock, &log, &events)
	a.refresh = 5 * time.Minute
	a.readTimeout = 100 * time.Second
	a.held = &heldList{verified: clock, until: clock.Add(5 * time.Minute)}
	if got := a.nextRead(nil, 0); got != 5*time.Minute-110*time.Second {
		t.Errorf("after a read: next in %s, want 5m minus the read's time and a margin", got)
	}
	a.refresh, a.held.until = 30*time.Second, clock.Add(30*time.Second)
	if got := a.nextRead(nil, 0); got != 15*time.Second {
		t.Errorf("a short interval: next in %s, want half of it", got)
	}
	for failures, want := range map[int]time.Duration{1: time.Second, 2: 2 * time.Second, 3: 4 * time.Second, 9: 4 * time.Second} {
		if got := a.nextRead(errors.New("x"), failures); got != want {
			t.Errorf("after %d failures: %s, want %s", failures, got, want)
		}
	}

	// The loop reads at once on start, then stops with its context.
	now := time.Now()
	docs := signDocs(t, issuerDID, listURL, now.Add(-time.Hour), now.Add(time.Hour))
	pki := newTestPKI(t, vcHost, listHost, issuerHost)
	origin := newTLSOrigin(t, pki, tls.VersionTLS13, readerFiles(docs))
	proxy := newConnectProxy(t, map[string]string{vcHost + ":443": origin.addr, listHost + ":443": origin.addr,
		issuerHost + ":443": origin.addr}, false)
	b := testReader(trustClient(&url.URL{Scheme: "http", Host: proxy.addr}, pki.pool, slog.New(slog.NewJSONHandler(&log, nil))), &now, &log, &events)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { b.run(ctx); close(done) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		b.mu.Lock()
		held := b.held != nil
		b.mu.Unlock()
		if held {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the loop read nothing: %s", log.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop did not stop with its context")
	}
}

// countingOrigin answers the three documents of a read from memory, by host and path, counts the
// fetches each host answered or refused, and fails every fetch of a host that is down.
type countingOrigin struct {
	mu    sync.Mutex
	files map[string][]byte
	gets  map[string]int
	down  map[string]bool
}

func newCountingOrigin(d signedDocs) *countingOrigin {
	return &countingOrigin{files: readerFiles(d), gets: map[string]int{}, down: map[string]bool{}}
}

func (o *countingOrigin) RoundTrip(r *http.Request) (*http.Response, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.gets[r.URL.Host]++
	body, ok := o.files[r.URL.Host+r.URL.Path]
	if o.down[r.URL.Host] || !ok {
		return nil, errors.New("connection refused")
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
}

func (o *countingOrigin) set(host string, down bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.down[host] = down
}

// fetched is how often the VC, the DID document and the list were asked for.
func (o *countingOrigin) fetched() [3]int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return [3]int{o.gets[vcHost], o.gets[issuerHost], o.gets[listHost]}
}

// zoneReader is a reader with the zones' timing: a 5 min interval, the 100 s read deadline, a 5 s
// backoff doubled up to 60 s. Its read-ahead (190 s after a read) falls inside the 5 minutes for
// which a trustlist.Verifier would answer from the VC's bytes alone.
func zoneReader(origin http.RoundTripper, clock *time.Time, log *bytes.Buffer) *peerAdmitter {
	a := testReader(&http.Client{Transport: origin}, clock, log, &bytes.Buffer{})
	a.refresh, a.readTimeout, a.backoff, a.maxBackoff = 5*time.Minute, readTimeout, refreshBackoff, refreshMaxBackoff
	return a
}

func verifiedRecords(t *testing.T, log *bytes.Buffer) int {
	t.Helper()
	n := 0
	for _, r := range records(t, log) {
		if r["msg"] == "trust-list refresh" && r["outcome"] == "verified" {
			n++
		}
	}
	return n
}

func TestEveryVerifiedRefreshIsAFullVerification(t *testing.T) {
	start := time.Now()
	clock := start
	origin := newCountingOrigin(signDocs(t, issuerDID, listURL, start.Add(-time.Hour), start.Add(24*time.Hour)))
	var log bytes.Buffer
	a := zoneReader(origin, &clock, &log)
	listed := forwardedCert(t, listedPeer)
	for read := 1; read <= 6; read++ {
		if err := a.refreshOnce(context.Background()); err != nil {
			t.Fatalf("read %d: %v", read, err)
		}
		// Every read recorded `verified` fetched the VC, the DID document and the list, the same VC
		// bytes included: none was answered from an earlier read.
		if got, n := origin.fetched(), verifiedRecords(t, &log); n != read || got != [3]int{read, read, read} {
			t.Fatalf("after %d reads: %d recorded verified; VC, DID document and list fetched %v times, want %d each",
				read, n, got, read)
		}
		// The limit is one interval after this full verification, never later.
		if until := a.held.until; !a.held.verified.Equal(clock) || !until.Equal(clock.Add(5*time.Minute)) {
			t.Fatalf("read %d at %s: held until %s, verified %s", read, clock, until, a.held.verified)
		}
		if got := decide(a, listed); !got.Allowed {
			t.Fatalf("after read %d: %+v", read, got)
		}
		wait := a.nextRead(nil, 0)
		if wait != 190*time.Second {
			t.Fatalf("read %d: next read in %s, want 190 s", read, wait)
		}
		clock = clock.Add(wait)
	}
}

func TestARefreshThatCannotVerifyFullyFailsAndTheListLapsesOnTime(t *testing.T) {
	for name, host := range map[string]string{"the list": listHost, "the DID document": issuerHost} {
		t.Run(name+" unreachable, the VC still served", func(t *testing.T) {
			start := time.Now()
			clock := start
			origin := newCountingOrigin(signDocs(t, issuerDID, listURL, start.Add(-time.Hour), start.Add(24*time.Hour)))
			var log bytes.Buffer
			a := zoneReader(origin, &clock, &log)
			listed := forwardedCert(t, listedPeer)
			if err := a.refreshOnce(context.Background()); err != nil {
				t.Fatal(err)
			}
			limit := start.Add(5 * time.Minute)
			origin.set(host, true)

			// The loop's own schedule: the read-ahead, then the backoff after each failure, up to the limit.
			var err error
			failures := 0
			for {
				next := clock.Add(a.nextRead(err, failures))
				if !next.Before(limit) {
					break
				}
				clock = next
				vcBefore := origin.fetched()[0]
				if err = a.refreshOnce(context.Background()); err == nil {
					t.Fatalf("%s after the verification: a refresh without %s succeeded", clock.Sub(start), name)
				}
				failures++
				if origin.fetched()[0] != vcBefore+1 {
					t.Fatalf("the VC was not fetched by the refresh at %s", clock.Sub(start))
				}
				if !a.held.until.Equal(limit) {
					t.Fatalf("a failed refresh moved the limit to %s, want %s", a.held.until, limit)
				}
				if got := decide(a, listed); !got.Allowed {
					t.Fatalf("%s after the verification, inside the interval: %+v", clock.Sub(start), got)
				}
			}
			if failures < 3 || verifiedRecords(t, &log) != 1 {
				t.Fatalf("%d failed refreshes and %d recorded verified; want several and 1", failures, verifiedRecords(t, &log))
			}
			recs := records(t, &log)
			if last := recs[len(recs)-1]; last["outcome"] != "failed" || last["cause"] == nil ||
				last["held_until"] != limit.UTC().Format(time.RFC3339) {
				t.Errorf("the last failed refresh's record: %v", last)
			}
			clock = limit.Add(-time.Millisecond)
			if got := decide(a, listed); !got.Allowed {
				t.Errorf("just before the limit: %+v", got)
			}
			clock = limit
			if got := decide(a, listed); got.Status != http.StatusServiceUnavailable || got.ReasonCode != reasonTrustUnreachable {
				t.Errorf("one interval after the last full verification: %+v", got)
			}
			// Back, the next read verifies fully and admits again.
			origin.set(host, false)
			before := origin.fetched()
			if err := a.refreshOnce(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := origin.fetched(); got != [3]int{before[0] + 1, before[1] + 1, before[2] + 1} {
				t.Errorf("the recovering read fetched %v after %v, want each once more", got, before)
			}
			if got := decide(a, listed); !got.Allowed {
				t.Errorf("after recovery: %+v", got)
			}
		})
	}
}

func TestTheReadsBeforeAnExpiryAreBounded(t *testing.T) {
	start := time.Now()
	clock := start
	var log bytes.Buffer
	a := zoneReader(newCountingOrigin(signedDocs{}), &clock, &log)
	// 5 s more than the read-ahead margin (110 s) are left: the read-ahead is still what decides.
	a.held = &heldList{verified: start, until: start.Add(115 * time.Second)}
	if got := a.nextRead(nil, 0); got != 5*time.Second {
		t.Errorf("115 s before the end: next read in %s, want 5 s", got)
	}
	// A VC that expires inside the margin: every read returns the same VC, so the same end. From the
	// margin to the end the loop reads a handful of times, never sooner than the backoff.
	end := start.Add(110 * time.Second)
	a.held = &heldList{verified: start, until: end}
	reads := 0
	for clock.Before(end) {
		wait := a.nextRead(nil, 0)
		if wait < a.backoff || wait > a.maxBackoff {
			t.Fatalf("%s before the end: next read in %s, outside %s to %s", end.Sub(clock), wait, a.backoff, a.maxBackoff)
		}
		clock = clock.Add(wait)
		reads++
		a.held = &heldList{verified: clock, until: end}
	}
	if reads < 3 || reads > 8 {
		t.Errorf("%d reads in the 110 s before the expiry, want 3 to 8", reads)
	}
	// An interval shorter than twice the backoff (2 s in the local proof, 10 s on kind) still reads
	// half the interval ahead: the backoff does not delay a read past the list's end.
	for _, refresh := range []time.Duration{2 * time.Second, 10 * time.Second} {
		clock = start
		a.refresh, a.held = refresh, &heldList{verified: start, until: start.Add(refresh)}
		if got := a.nextRead(nil, 0); got != refresh/2 {
			t.Errorf("an interval of %s: next read in %s, want %s", refresh, got, refresh/2)
		}
	}
	a.refresh = 5 * time.Minute
	a.held = &heldList{verified: start, until: end}
	// At and past the end the wait is the backoff, never zero or negative.
	for _, past := range []time.Duration{0, time.Second, time.Hour} {
		clock = end.Add(past)
		if got := a.nextRead(nil, 0); got != a.backoff {
			t.Errorf("%s past the end: next read in %s, want the backoff", past, got)
		}
	}
}
