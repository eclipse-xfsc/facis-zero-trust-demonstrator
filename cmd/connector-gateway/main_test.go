package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/atlstest"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/provision"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/connectorgateway"
)

// zoneFiles is the mounted material of one zone's gateway: certificate, key and trust anchor.
type zoneFiles struct {
	cert, key, ca, cmcd, identity string
}

// materialOf writes a test zone's certificate and key as the gateway mounts them and starts the
// zone's stand-in cmcd.
func materialOf(t *testing.T, dir string, z *atlstest.Zone, peer *atlstest.Zone) zoneFiles {
	t.Helper()
	var certPEM []byte
	for _, der := range z.Cert.Certificate {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	key, err := x509.MarshalPKCS8PrivateKey(z.Cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	f := zoneFiles{
		cert:     filepath.Join(dir, z.Name+"-cert.pem"),
		key:      filepath.Join(dir, z.Name+"-key.pem"),
		ca:       z.PKI.CAFile,
		cmcd:     z.Config(t, peer).CmcdAddr,
		identity: z.Identity,
	}
	for path, data := range map[string][]byte{f.cert: certPEM, f.key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// configFile writes a gateway configuration and returns its path.
func configFile(t *testing.T, dir, name string, cfg map[string]any) string {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name+".json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// freeAddr reserves a loopback port and releases it for the gateway to bind.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// waitListening dials addr until it accepts; a refusal recorded by an attested listener for the
// probe is expected and tolerated by the assertions.
func waitListening(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s never listened", addr)
}

// safeBuffer collects the JSON lines of several roles.
type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) events(t *testing.T) []connectorgateway.Event {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []connectorgateway.Event
	for _, line := range strings.Split(strings.TrimSpace(s.b.String()), "\n") {
		if line == "" {
			continue
		}
		var e connectorgateway.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("stdout line is not one JSON decision: %q", line)
		}
		out = append(out, e)
	}
	return out
}

func find(events []connectorgateway.Event, role, decision string) (connectorgateway.Event, bool) {
	for _, e := range events {
		if e.Role == role && e.Decision == decision {
			return e, true
		}
	}
	return connectorgateway.Event{}, false
}

// Two processes of the binary, one per role, with the material each zone mounts: an HTTP call
// through the egress reaches the ingress's target over a mutually attested channel, and each
// process records the decision as one JSON line with the same channel binding.
func TestRunPairCarriesHTTPOverTheAttestedChannel(t *testing.T) {
	pki := atlstest.NewPKI(t)
	a, b := atlstest.NewZone(t, pki, "a"), atlstest.NewZone(t, pki, "b")
	dir := t.TempDir()
	ma, mb := materialOf(t, dir, a, b), materialOf(t, dir, b, a)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/resource" || r.Header.Get("X-Call") != "one" {
			t.Error("call information changed on the way")
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, "answer")
	}))
	defer upstream.Close()
	ingressAddr, egressAddr := freeAddr(t), freeAddr(t)
	ingress := configFile(t, dir, "ingress", map[string]any{
		"role": "ingress", "listen": ingressAddr, "target": strings.TrimPrefix(upstream.URL, "http://"),
		"certificate": mb.cert, "key": mb.key, "ca": mb.ca, "cmcd": mb.cmcd, "peerIdentity": ma.identity,
	})
	health := freeAddr(t)
	egress := configFile(t, dir, "egress", map[string]any{
		"role": "egress", "listen": egressAddr, "target": ingressAddr,
		"certificate": ma.cert, "key": ma.key, "ca": ma.ca, "cmcd": ma.cmcd, "peerIdentity": mb.identity,
		"health": health,
	})
	ctx, cancel := context.WithCancel(t.Context())
	out := &safeBuffer{}
	errs := make(chan error, 2)
	for _, path := range []string{ingress, egress} {
		go func() { errs <- run(ctx, []string{"--config", path}, out, cancel) }()
	}
	// Neither listener is probed directly: a bare connect to the attested listener would be a
	// refused handshake of its own. The call is retried until both roles serve.
	var res *http.Response
	var body []byte
	deadline := time.Now().Add(15 * time.Second)
	for {
		client := &http.Client{Timeout: 10 * time.Second}
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+egressAddr+"/resource", nil)
		req.Header.Set("X-Call", "one")
		var err error
		res, err = client.Do(req)
		if err == nil {
			body, _ = io.ReadAll(res.Body)
			_ = res.Body.Close()
			client.CloseIdleConnections()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no call made it through the pair: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if res.StatusCode != http.StatusAccepted || string(body) != "answer" {
		t.Fatalf("the answer changed on the way: %d %q", res.StatusCode, body)
	}
	// The readiness endpoint answers once the role serves, /healthz only.
	for path, want := range map[string]int{"/healthz": http.StatusOK, "/": http.StatusNotFound} {
		hr, err := http.Get("http://" + health + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = hr.Body.Close()
		if hr.StatusCode != want {
			t.Fatalf("health %s: %d", path, hr.StatusCode)
		}
	}
	cancel()
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatalf("a role did not stop cleanly: %v", err)
		}
	}
	events := out.events(t)
	left, ok1 := find(events, "egress", "established")
	right, ok2 := find(events, "ingress", "established")
	if !ok1 || !ok2 {
		t.Fatalf("both roles must record the established channel: %+v", events)
	}
	if left.Reason != "mutual_attestation" || right.Reason != "mutual_attestation" {
		t.Fatalf("the channel is mutual attestation only: %+v %+v", left, right)
	}
	if left.Binding == "" || left.Binding != right.Binding {
		t.Fatalf("the two ends must record one channel binding: %q %q", left.Binding, right.Binding)
	}
	if left.TLSVersion != tls.VersionTLS13 || right.TLSVersion != tls.VersionTLS13 {
		t.Fatalf("TLS 1.3 only: %d %d", left.TLSVersion, right.TLSVersion)
	}
	if left.Peer != mb.identity || right.Peer != ma.identity {
		t.Fatalf("each end records the identity it expected: %q %q", left.Peer, right.Peer)
	}
	for _, e := range events {
		switch e.Decision {
		case "started":
			t.Fatalf("no startup check was configured, none may be recorded: %+v", e)
		case "established":
			if e.Binding != left.Binding {
				t.Fatalf("one call, one channel: a second binding was recorded: %+v", events)
			}
		}
	}
}

// A configuration the gateway cannot honour is refused before any listener opens; every refusal
// is exit status 1.
func TestRunRefusesAConfigurationItCannotHonour(t *testing.T) {
	pki := atlstest.NewPKI(t)
	a, b := atlstest.NewZone(t, pki, "a"), atlstest.NewZone(t, pki, "b")
	dir := t.TempDir()
	m := materialOf(t, dir, a, b)
	good := map[string]any{
		"role": "ingress", "listen": freeAddr(t), "target": "127.0.0.1:1",
		"certificate": m.cert, "key": m.key, "ca": m.ca, "cmcd": m.cmcd, "peerIdentity": b.Identity,
	}
	with := func(changes map[string]any) map[string]any {
		cfg := map[string]any{}
		for k, v := range good {
			cfg[k] = v
		}
		for k, v := range changes {
			if v == nil {
				delete(cfg, k)
			} else {
				cfg[k] = v
			}
		}
		return cfg
	}
	cases := map[string]struct {
		args []string
		cfg  map[string]any
		want string
	}{
		"missing file":                    {args: []string{"--config", filepath.Join(dir, "absent.json")}, want: "no such file"},
		"positional argument":             {args: []string{"--config", configFile(t, dir, "pos", good), "extra"}, want: "positional"},
		"unknown field":                   {cfg: with(map[string]any{"plainTLS": true}), want: "unknown field"},
		"unknown role":                    {cfg: with(map[string]any{"role": "relay"}), want: "ingress or egress"},
		"certificate missing":             {cfg: with(map[string]any{"certificate": filepath.Join(dir, "none.pem")}), want: "gateway certificate"},
		"attestation incomplete":          {cfg: with(map[string]any{"attestation": map[string]any{"zone": "x.json"}}), want: "metadataCA"},
		"attestation negative":            {cfg: with(map[string]any{"attestation": map[string]any{"zone": "x.json", "metadataCA": []string{m.ca}, "timeoutSeconds": -1}}), want: "negative"},
		"health without port":             {cfg: with(map[string]any{"health": "0.0.0.0"}), want: "health"},
		"train without the startup check": {cfg: with(map[string]any{"train": map[string]any{"tcr": "http://tcr.test:8080"}}), want: "train needs the attestation block"},
		"train without resolver":          {cfg: with(map[string]any{"train": map[string]any{}}), want: "train.tcr"},
		"train resolver path":             {cfg: with(map[string]any{"train": map[string]any{"tcr": "http://tcr.test:8080/tcr/v1/resolve"}}), want: "origin only"},
		"train resolver address":          {cfg: with(map[string]any{"train": map[string]any{"tcr": "http://127.0.0.1:8080"}}), want: "not by address"},
		"train negative window":           {cfg: with(map[string]any{"train": map[string]any{"tcr": "http://tcr.test:8080", "ttlSeconds": -1}}), want: "ttlSeconds"},
		"train long resolution":           {cfg: with(map[string]any{"train": map[string]any{"tcr": "http://tcr.test:8080", "resolveTimeoutSeconds": 10}}), want: "below the handshake"},
		"train ca with http":              {cfg: with(map[string]any{"train": map[string]any{"tcr": "http://tcr.test:8080", "ca": m.ca}}), want: "https origin"},
		"train ca missing":                {cfg: with(map[string]any{"attestation": map[string]any{"zone": "x.json", "metadataCA": []string{m.ca}}, "train": map[string]any{"tcr": "https://tcr.test:8443", "ca": filepath.Join(dir, "none.pem")}}), want: "train.ca"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			args := c.args
			if args == nil {
				args = []string{"--config", configFile(t, dir, strings.ReplaceAll(name, " ", "-"), c.cfg)}
			}
			out := &safeBuffer{}
			err := run(t.Context(), args, out, func() {})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("refusal %q expected, got %v", c.want, err)
			}
			if exitCode(err) != 1 {
				t.Fatalf("a configuration refusal is exit status 1, got %d", exitCode(err))
			}
			if listen, ok := c.cfg["listen"].(string); ok {
				if conn, err := net.DialTimeout("tcp", listen, 200*time.Millisecond); err == nil {
					_ = conn.Close()
					t.Fatal("a refused configuration opened a listener")
				}
			}
			if len(out.events(t)) != 0 {
				t.Fatalf("a configuration refusal records no decision: %+v", out.events(t))
			}
		})
	}
}

// The startup check decides whether the role serves at all: a rejected report or an unreachable
// attester is recorded as a refusal, exits with its own status and opens no listener; a verified
// report is recorded as the start and the role serves.
func TestStartupCheckGatesTheRole(t *testing.T) {
	pki := atlstest.NewPKI(t)
	a, b := atlstest.NewZone(t, pki, "a"), atlstest.NewZone(t, pki, "b")
	dir := t.TempDir()
	m := materialOf(t, dir, a, b)
	zoneFile := filepath.Join("..", "..", "deployment", "attestation", "zone-a.json")
	cases := map[string]struct {
		check  error
		exit   int
		reason string
		serves bool
	}{
		"report rejected":      {check: errors.New("component atls-gateway: verified aa, configured bb"), exit: 2, reason: "evidence_rejected"},
		"attester unreachable": {check: fmt.Errorf("%w: 127.0.0.1:1: refused", provision.ErrNoReport), exit: 3, reason: "attester_unavailable"},
		"evidence verified":    {exit: 0, reason: "evidence_verified", serves: true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			var got struct {
				cmcd string
				zone string
				cas  int
			}
			checkEvidence = func(ctx context.Context, cmcdAddr string, cas []*x509.Certificate, z *provision.Zone) (*provision.Evidence, error) {
				if _, ok := ctx.Deadline(); !ok {
					t.Error("the startup check must be bounded")
				}
				got.cmcd, got.zone, got.cas = cmcdAddr, z.Zone, len(cas)
				if c.check != nil {
					return nil, c.check
				}
				return &provision.Evidence{}, nil
			}
			t.Cleanup(func() { checkEvidence = provision.Check })
			listen, health := freeAddr(t), freeAddr(t)
			cfg := configFile(t, dir, strings.ReplaceAll(name, " ", "-"), map[string]any{
				"role": "ingress", "listen": listen, "target": "127.0.0.1:1",
				"certificate": m.cert, "key": m.key, "ca": m.ca, "cmcd": m.cmcd, "peerIdentity": b.Identity,
				"attestation": map[string]any{"zone": zoneFile, "metadataCA": []string{m.ca}, "timeoutSeconds": 5},
				"health":      health,
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			out := &safeBuffer{}
			done := make(chan error, 1)
			go func() { done <- run(ctx, []string{"--config", cfg}, out, cancel) }()
			var err error
			if c.serves {
				// Ready only once the check passed and the listener is up: /healthz answers.
				deadline := time.Now().Add(8 * time.Second)
				for {
					hr, err := http.Get("http://" + health + "/healthz")
					if err == nil {
						_ = hr.Body.Close()
						if hr.StatusCode == http.StatusOK {
							break
						}
					}
					if time.Now().After(deadline) {
						t.Fatalf("the readiness endpoint never answered: %v", err)
					}
					time.Sleep(20 * time.Millisecond)
				}
				cancel()
			}
			select {
			case err = <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("run did not return")
			}
			if exitCode(err) != c.exit {
				t.Fatalf("exit %d expected, got %d (%v)", c.exit, exitCode(err), err)
			}
			if got.cmcd != m.cmcd || got.zone != "zone-a" || got.cas != 1 {
				t.Fatalf("the check must receive the zone's cmcd, configuration and metadata CA: %+v", got)
			}
			events := out.events(t)
			decision := "refused"
			if c.serves {
				decision = "started"
			}
			if len(events) == 0 || events[0].Role != "ingress" || events[0].Decision != decision || events[0].Reason != c.reason {
				t.Fatalf("the first decision must be the startup outcome %s/%s: %+v", decision, c.reason, events)
			}
			if !c.serves {
				for _, addr := range []string{listen, health} {
					if conn, dialErr := net.DialTimeout("tcp", addr, 200*time.Millisecond); dialErr == nil {
						_ = conn.Close()
						t.Fatalf("a refused startup check opened %s", addr)
					}
				}
				if len(events) != 1 {
					t.Fatalf("a refused startup records one decision only: %+v", events)
				}
			}
		})
	}
}

// With a "train" block the role serves only once TRAIN holds its own measurement under the identity of
// its own certificate, the one its peers look up: another measurement, another identity's entry, or a
// resolver without an answer, and it opens no listener. A resolver that comes back in time is enough.
func TestStartupCheckAsksTrainForTheGatewaysOwnMeasurement(t *testing.T) {
	pki := atlstest.NewPKI(t)
	a, b := atlstest.NewZone(t, pki, "a"), atlstest.NewZone(t, pki, "b")
	dir := t.TempDir()
	m := materialOf(t, dir, a, b)
	zoneFile := filepath.Join("..", "..", "deployment", "attestation", "zone-a.json")
	own, other := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	prevRetry := resolverRetry
	resolverRetry = 20 * time.Millisecond
	checkEvidence = func(context.Context, string, []*x509.Certificate, *provision.Zone) (*provision.Evidence, error) {
		return &provision.Evidence{Verified: map[string][]byte{"atls-gateway": bytes.Repeat([]byte{0xab}, 32)}}, nil
	}
	t.Cleanup(func() { checkEvidence, resolverRetry = provision.Check, prevRetry })
	cases := map[string]struct {
		identity, value string // the one entry TRAIN holds
		down            int64  // how many questions go without an answer first; negative, all of them
		exit            int
		code            string
	}{
		"published under its identity":       {identity: a.Identity, value: own},
		"the resolver answers a little late": {identity: a.Identity, value: own, down: 2},
		"another measurement published":      {identity: a.Identity, value: other, exit: 4, code: "CHAN-MEASUREMENT-MISMATCH"},
		"published under another identity":   {identity: "spiffe://elsewhere/gateway", value: own, exit: 4, code: "CHAN-MEASUREMENT-UNPUBLISHED"},
		"no answer":                          {identity: a.Identity, value: own, down: -1, exit: 4, code: "CHAN-TRUST-UNREACHABLE"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			var asked atomic.Int64
			var lastIssuer atomic.Value
			resolver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := asked.Add(1)
				var q struct {
					Issuer string `json:"issuer"`
				}
				_ = json.NewDecoder(r.Body).Decode(&q)
				lastIssuer.Store(q.Issuer)
				if c.down < 0 || n <= c.down {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				writeResolution(w, q.Issuer, c.identity, c.value)
			}))
			defer resolver.Close()
			_, port, err := net.SplitHostPort(strings.TrimPrefix(resolver.URL, "http://"))
			if err != nil {
				t.Fatal(err)
			}
			listen := freeAddr(t)
			cfg := configFile(t, dir, "own-"+strings.ReplaceAll(name, " ", "-"), map[string]any{
				"role": "ingress", "listen": listen, "target": "127.0.0.1:1",
				"certificate": m.cert, "key": m.key, "ca": m.ca, "cmcd": m.cmcd, "peerIdentity": b.Identity,
				"attestation": map[string]any{"zone": zoneFile, "metadataCA": []string{m.ca}, "timeoutSeconds": 1},
				"train":       map[string]any{"tcr": "http://localhost:" + port, "resolveTimeoutSeconds": 1},
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			out := &safeBuffer{}
			done := make(chan error, 1)
			go func() { done <- run(ctx, []string{"--config", cfg}, out, cancel) }()
			if c.exit == 0 {
				waitListening(t, listen)
				cancel()
			}
			select {
			case err = <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("run did not return")
			}
			if exitCode(err) != c.exit {
				t.Fatalf("exit %d expected, got %d (%v)", c.exit, exitCode(err), err)
			}
			if got, _ := lastIssuer.Load().(string); got != a.Identity {
				t.Fatalf("TRAIN must be asked under the certificate's identity %s, not %q", a.Identity, got)
			}
			first := out.events(t)[0]
			if first.Identity != a.Identity {
				t.Fatalf("the decision must name the identity asked for: %+v", first)
			}
			if c.exit == 0 {
				if first.Decision != "started" || first.Reason != "evidence_verified" || first.Train == nil || first.Train.ExpectedCount != 1 {
					t.Fatalf("the start must carry the TRAIN check of its own measurement: %+v", first)
				}
				return
			}
			if first.Decision != "refused" || first.Reason != "own_measurement_refused" || first.Code != c.code || first.Train != nil {
				t.Fatalf("a refusal with %s expected: %+v", c.code, first)
			}
			if conn, dialErr := net.DialTimeout("tcp", listen, 200*time.Millisecond); dialErr == nil {
				_ = conn.Close()
				t.Fatal("a gateway TRAIN does not vouch for opened its listener")
			}
		})
	}
}

// The attested listener refuses a plain TLS 1.3 client with a zone certificate that never attests,
// and records why; the binary surfaces that refusal as it is.
func TestRunRecordsRefusalsOfUnattestedPeers(t *testing.T) {
	pki := atlstest.NewPKI(t)
	a, b := atlstest.NewZone(t, pki, "a"), atlstest.NewZone(t, pki, "b")
	dir := t.TempDir()
	m := materialOf(t, dir, b, a)
	listen := freeAddr(t)
	cfg := configFile(t, dir, "ingress", map[string]any{
		"role": "ingress", "listen": listen, "target": "127.0.0.1:1",
		"certificate": m.cert, "key": m.key, "ca": m.ca, "cmcd": m.cmcd, "peerIdentity": a.Identity,
	})
	ctx, cancel := context.WithCancel(t.Context())
	out := &safeBuffer{}
	done := make(chan error, 1)
	go func() { done <- run(ctx, []string{"--config", cfg}, out, cancel) }()
	waitListening(t, listen)
	tlsCfg := a.TLSConfig()
	tlsCfg.InsecureSkipVerify = true // test client only; the listener verifies the client
	conn, err := tls.Dial("tcp", listen, tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: bypass\r\n\r\n")
	_, _ = io.ReadAll(conn)
	_ = conn.Close()
	deadline := time.Now().Add(15 * time.Second)
	var refusal connectorgateway.Event
	for time.Now().Before(deadline) {
		if e, ok := func() (connectorgateway.Event, bool) {
			for _, e := range out.events(t) {
				if e.Decision == "refused" && e.Reason == atls.ErrHandshakeTimeout.Error() {
					return e, true
				}
			}
			return connectorgateway.Event{}, false
		}(); ok {
			refusal = e
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if refusal.Role != "ingress" {
		t.Fatalf("the unattested TLS peer must be refused with the handshake timeout: %+v", out.events(t))
	}
}

// With the train block, the ingress asks TRAIN about the attested peer after the channel's verdict
// and records a refusal with its reason code, its cause and the peer. The test zones' evidence
// carries no container measurement, so the peer is refused as a mismatch before the resolver is
// consulted: the resolver is asked for the ingress's own measurement, at its start, and never for the
// peer's, and no call makes it through the pair.
func TestRunRecordsTrainRefusalWithItsCode(t *testing.T) {
	pki := atlstest.NewPKI(t)
	a, b := atlstest.NewZone(t, pki, "a"), atlstest.NewZone(t, pki, "b")
	dir := t.TempDir()
	ma, mb := materialOf(t, dir, a, b), materialOf(t, dir, b, a)
	var resolverCalls, upstreamCalls atomic.Int64
	checkEvidence = func(context.Context, string, []*x509.Certificate, *provision.Zone) (*provision.Evidence, error) {
		return &provision.Evidence{Verified: map[string][]byte{"atls-gateway": bytes.Repeat([]byte{0xab}, 32)}}, nil
	}
	t.Cleanup(func() { checkEvidence = provision.Check })
	resolver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Issuer string `json:"issuer"`
		}
		_ = json.NewDecoder(r.Body).Decode(&q)
		if q.Issuer != mb.identity {
			resolverCalls.Add(1)
		}
		writeResolution(w, q.Issuer, mb.identity, strings.Repeat("ab", 32))
	}))
	defer resolver.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
	}))
	defer upstream.Close()
	// The resolver is named, never addressed: localhost is the name of the test server's address.
	_, resolverPort, err := net.SplitHostPort(strings.TrimPrefix(resolver.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	ingressAddr, egressAddr := freeAddr(t), freeAddr(t)
	ingress := configFile(t, dir, "train-ingress", map[string]any{
		"role": "ingress", "listen": ingressAddr, "target": strings.TrimPrefix(upstream.URL, "http://"),
		"certificate": mb.cert, "key": mb.key, "ca": mb.ca, "cmcd": mb.cmcd, "peerIdentity": ma.identity,
		"attestation": map[string]any{"zone": filepath.Join("..", "..", "deployment", "attestation", "zone-b.json"), "metadataCA": []string{mb.ca}},
		"train":       map[string]any{"tcr": "http://localhost:" + resolverPort, "ttlSeconds": 5, "resolveTimeoutSeconds": 2},
	})
	egress := configFile(t, dir, "train-egress", map[string]any{
		"role": "egress", "listen": egressAddr, "target": ingressAddr,
		"certificate": ma.cert, "key": ma.key, "ca": ma.ca, "cmcd": ma.cmcd, "peerIdentity": mb.identity,
	})
	ctx, cancel := context.WithCancel(t.Context())
	out := &safeBuffer{}
	errs := make(chan error, 2)
	for _, path := range []string{ingress, egress} {
		go func() { errs <- run(ctx, []string{"--config", path}, out, cancel) }()
	}
	waitListening(t, egressAddr)
	var refusal connectorgateway.Event
	deadline := time.Now().Add(20 * time.Second)
	for refusal.Role == "" && time.Now().Before(deadline) {
		client := &http.Client{Timeout: 5 * time.Second}
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+egressAddr+"/must-not-arrive", nil)
		if res, err := client.Do(req); err == nil {
			_ = res.Body.Close()
		}
		client.CloseIdleConnections()
		for _, e := range out.events(t) {
			if e.Role == "ingress" && e.Decision == "refused" && e.Code != "" {
				refusal = e
				break
			}
		}
	}
	cancel()
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatalf("a role did not stop cleanly: %v", err)
		}
	}
	if refusal.Role == "" {
		t.Fatalf("the ingress must record the TRAIN refusal with its code: %+v", out.events(t))
	}
	if refusal.Reason != atls.ErrPeerRejected.Error() || refusal.Code != "CHAN-MEASUREMENT-MISMATCH" || refusal.Peer != ma.identity || !strings.Contains(refusal.Detail, "no well-formed SHA-256 measurement") {
		t.Fatalf("the refusal carries the sentinel, the code, the cause and the peer: %+v", refusal)
	}
	if resolverCalls.Load() != 0 {
		t.Fatalf("a peer without a measurement is refused before the resolver is asked: %d call(s)", resolverCalls.Load())
	}
	if upstreamCalls.Load() != 0 {
		t.Fatal("a refused peer reached the upstream")
	}
	// The refusing end establishes nothing. The egress, which runs no check of its own, may record
	// the channel its side of the handshake completed before the ingress closed it: nothing crossed it.
	for _, e := range out.events(t) {
		if e.Role == "ingress" && e.Decision == "established" {
			t.Fatalf("the ingress may establish no channel with the refused peer: %+v", e)
		}
	}
}

// writeResolution answers a resolve request as the resolver does, from a list with one entry: under
// identity, with one measurement. An issuer the list does not hold gets the verified list without an entry.
func writeResolution(w http.ResponseWriter, issuer, identity, value string) {
	endpoint := map[string]any{"vcUri": "https://list/vc", "tlUri": "https://list/tl", "vcVerified": true}
	if issuer == identity {
		endpoint["trustList"] = map[string]any{
			"UUID":           "e1",
			"TSPInformation": map[string]any{"TSPCertificationList": map[string]any{"TSPCertification": []any{map[string]any{"Type": "TEEM-sha256", "Value": value}}}},
			"TSPServices":    map[string]any{"TSPService": []any{map[string]any{"ServiceTypeIdentifier": identity}}},
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"trustSchemePointers": []any{map[string]any{"pointer": "a", "dids": []string{"did:web:framework"}}},
		"resolvedResults":     []any{map[string]any{"did": "did:web:framework", "resolvedDoc": map[string]any{"endpoints": []any{endpoint}, "didVerified": true}}},
	})
}

func TestExitCode(t *testing.T) {
	if exitCode(nil) != 0 || exitCode(errors.New("x")) != 1 || exitCode(checkFailed{errors.New("x")}) != 2 ||
		exitCode(fmt.Errorf("wrapped: %w", checkFailed{errors.New("x")})) != 2 || exitCode(fmt.Errorf("%w: y", provision.ErrNoReport)) != 3 ||
		exitCode(fmt.Errorf("wrapped: %w", unpublished{errors.New("x")})) != 4 {
		t.Fatal("exit status mapping changed")
	}
}

// brokenWriter fails every write: the decisions cannot be recorded.
type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("stdout gone") }

// A decision that cannot be recorded stops the role and is an error of the run (exit status 1),
// never a silent orderly stop.
func TestRunStopsWhenADecisionCannotBeRecorded(t *testing.T) {
	pki := atlstest.NewPKI(t)
	a, b := atlstest.NewZone(t, pki, "a"), atlstest.NewZone(t, pki, "b")
	dir := t.TempDir()
	m := materialOf(t, dir, a, b)
	checkEvidence = func(context.Context, string, []*x509.Certificate, *provision.Zone) (*provision.Evidence, error) {
		return &provision.Evidence{}, nil
	}
	t.Cleanup(func() { checkEvidence = provision.Check })
	cfg := configFile(t, dir, "broken", map[string]any{
		"role": "ingress", "listen": freeAddr(t), "target": "127.0.0.1:1",
		"certificate": m.cert, "key": m.key, "ca": m.ca, "cmcd": m.cmcd, "peerIdentity": b.Identity,
		"attestation": map[string]any{"zone": filepath.Join("..", "..", "deployment", "attestation", "zone-a.json"), "metadataCA": []string{m.ca}},
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, []string{"--config", cfg}, brokenWriter{}, cancel) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "could not be recorded") || exitCode(err) != 1 {
			t.Fatalf("the run must end with the recording error, exit 1: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the run did not stop when its first decision could not be recorded")
	}
}
