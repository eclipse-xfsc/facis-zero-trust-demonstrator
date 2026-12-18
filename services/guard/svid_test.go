package guard

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/policyhook/hook"
)

const participant = "spiffe://test/ns/demo/sa/participant"

// xfccWithCert is what the guard's sidecar forwards with set_current_client_cert_details {uri, cert}.
func xfccWithCert(t *testing.T, uri string, notAfter time.Time) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u, _ := url.Parse(uri)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: notAfter.Add(-time.Hour), NotAfter: notAfter, URIs: []*url.URL{u}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return `By=spiffe://test/ns/demo/sa/ztd-guard;Hash=00;Subject="";URI=` + uri + `;Cert="` + url.QueryEscape(pemText) + `"`
}

// envoyCerts is an Envoy admin /certs dump holding one SPIFFE certificate expiring at until.
func envoyCerts(until time.Time) string {
	return fmt.Sprintf(`{"certificates":[{"ca_cert":[{"subject_alt_names":[],"expiration_time":"2036-01-01T00:00:00Z"}],
"cert_chain":[{"subject_alt_names":[{"uri":"spiffe://test/ns/demo/sa/ztd-guard"}],"expiration_time":%q}]}]}`, until.UTC().Format(time.RFC3339))
}

func TestSVIDFreshnessRefusesExpiredCredentials(t *testing.T) {
	now := time.Date(2026, 12, 17, 22, 0, 0, 0, time.UTC)
	ownUntil := now.Add(time.Minute)
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(envoyCerts(ownUntil))) }))
	defer admin.Close()
	cfg := testConfig("http://127.0.0.1:1")
	cfg.SVIDFreshness = &SVIDFreshness{OwnCertsURL: admin.URL + "/certs"}
	events := &tenantEvents{}
	r, err := New(cfg, events)
	if err != nil {
		t.Fatal(err)
	}
	r.own.read(t.Context())
	r.now = func() time.Time { return now }
	r.own.readAt = now // the read happened "now" on the injected clock
	ask := func(xfcc string) hook.Outcome {
		h := http.Header{}
		if xfcc != "" {
			h.Set("X-Forwarded-Client-Cert", xfcc)
		}
		return r.Evaluate(t.Context(), hook.Request{Method: "POST", Path: "/demo", Host: "resource.example", Headers: h})
	}
	// Both valid: past the check, refused next for the missing token.
	if got := ask(xfccWithCert(t, participant, now.Add(time.Minute))); got.ReasonCode != "TOK-MISSING" {
		t.Fatalf("valid credentials: %s", got.ReasonCode)
	}
	for name, tc := range map[string]struct {
		xfcc   string
		reason string
		status int
	}{
		"caller expired":      {xfccWithCert(t, participant, now), "MESH-SVID-EXPIRED", 503},
		"caller long expired": {xfccWithCert(t, participant, now.Add(-time.Hour)), "MESH-SVID-EXPIRED", 503},
		"no certificate":      {`By=spiffe://test/ns/demo/sa/ztd-guard;Hash=00;Subject="";URI=` + participant, "MESH-PAIR-DENIED", 403},
		"another identity":    {xfccWithCert(t, "spiffe://test/ns/demo/sa/other", now.Add(time.Minute)), "MESH-PAIR-DENIED", 403},
	} {
		if got := ask(tc.xfcc); got.Allowed || got.ReasonCode != tc.reason || got.Status != tc.status {
			t.Errorf("%s: %s/%d", name, got.ReasonCode, got.Status)
		}
	}
	ask(xfccWithCert(t, participant, now))
	if d := events.ps[len(events.ps)-1].Detail; d != "caller_svid_expired caller_not_after=2026-12-17T22:00:00Z own_not_after=2026-12-17T22:01:00Z" {
		t.Errorf("event detail %q", d)
	}
	// This pod's own SVID expired, or not read for longer than ownMaxAge: refused, a valid caller too.
	r.now = func() time.Time { return ownUntil }
	r.own.readAt = ownUntil
	if got := ask(xfccWithCert(t, participant, ownUntil.Add(time.Hour))); got.ReasonCode != "MESH-SVID-EXPIRED" {
		t.Errorf("own expired: %s", got.ReasonCode)
	}
	r.now = func() time.Time { return now.Add(ownMaxAge + time.Second) }
	r.own.readAt = now
	if got := ask(xfccWithCert(t, participant, now.Add(time.Hour))); got.ReasonCode != "MESH-SVID-EXPIRED" {
		t.Errorf("own stale: %s", got.ReasonCode)
	}
}

func TestSVIDFreshnessConfiguration(t *testing.T) {
	cfg := testConfig("http://127.0.0.1:1")
	for _, u := range []string{"http://10.0.0.1:15000/certs", "https://127.0.0.1:15000/certs", "", "http://localhost:15000/certs", "http://127.0.0.1:15000/config_dump", "http://127.0.0.1:15000/certs?x=1"} {
		cfg.SVIDFreshness = &SVIDFreshness{OwnCertsURL: u}
		if _, err := New(cfg, nil); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
	if got, ok := spiffeExpiry(strings.NewReader(envoyCerts(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)))); !ok || got.Year() != 2026 {
		t.Fatalf("spiffeExpiry: %v %v", got, ok)
	}
}
