package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/if03"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/presentation"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/sdjwt"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/sdjwt/sdjwtfixture"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/statuslist"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/statuslist/statuslistfixture"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/transit"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/verificationclient/fixtureholder"
)

// memSecret stands in for the Secret, counting writes.
type memSecret struct {
	data   map[string][]byte
	writes int
}

func (m *memSecret) read(context.Context) (map[string][]byte, error) { return m.data, nil }
func (m *memSecret) write(_ context.Context, d map[string][]byte) error {
	if m.data == nil {
		m.data = map[string][]byte{}
	}
	for k, v := range d {
		m.data[k] = v
	}
	m.writes++
	return nil
}

// testIssuer stands in for the transit key: a process key behind the same SignFunc shape.
func testIssuer(t *testing.T) (issuer, *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return issuer{name: "https://issuer.zone-a.test", kid: "demonstrator-issuer-v1", pub: &k.PublicKey,
		sign: func(_ context.Context, in []byte) ([]byte, error) { return sdjwtfixture.SignES256(k, in) }}, k
}

func testOptions(statusURI string) options {
	return options{vct: defaultVCT, jti: "urn:uuid:seed-0001", organisation: defaultOrganisation, statusURI: statusURI,
		statusIndex: 0, validity: 90 * 24 * time.Hour, minRemaining: 7 * 24 * time.Hour,
		namespace: "ztd-data", secret: "seeded-credential", credentialKey: "credential.sdjwt", holderKeyKey: "holder-key.pem"}
}

// TestIssuedCredentialIsJudgedLikeAPresentation issues through the SignFunc, presents through the
// token store's file holder, and has the verifier's policy judge it against a status list the same
// issuer signs: verified while entry 0 is clear, revoked once it is set.
func TestIssuedCredentialIsJudgedLikeAPresentation(t *testing.T) {
	iss, _ := testIssuer(t)
	revoked := false
	var listURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		set := map[int]statuslist.Status{}
		if revoked {
			set[0] = statuslist.Invalid
		}
		tok, err := statuslistfixture.Sign(r.Context(), statuslistfixture.Options{Signer: iss.sign, Kid: iss.kid,
			Issuer: iss.name, Subject: listURL, Bits: 1, Size: 64, Set: set, IssuedAt: time.Now().Add(-time.Minute)})
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/statuslist+jwt")
		_, _ = w.Write([]byte(tok))
	}))
	t.Cleanup(srv.Close)
	listURL = srv.URL + "/lists/participant.jwt"

	o := testOptions(listURL)
	store := &memSecret{}
	now := time.Now()
	if action, err := seed(context.Background(), o, iss, store, now); err != nil || action != "issued" {
		t.Fatalf("seed: %q %v", action, err)
	}

	dir := t.TempDir()
	cred, key := filepath.Join(dir, "credential.sdjwt"), filepath.Join(dir, "holder-key.pem")
	if err := os.WriteFile(cred, store.data[o.credentialKey], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, store.data[o.holderKeyKey], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureholder.Load(cred, key, now); err != nil {
		t.Fatalf("the token store's file holder refuses the seeded material: %v", err)
	}

	trusted := if03.Issuers{iss.name: {iss.kid: iss.pub}}
	judge := func() presentation.Verdict {
		t.Helper()
		vp, err := sdjwt.Bind(context.Background(), string(store.data[o.credentialKey]), holderSigner(t, store.data[o.holderKeyKey]),
			"nonce-1", "https://verifier.zone-a.test", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		policy := presentation.Policy{Trusted: trusted, AcceptedVCT: map[string]bool{defaultVCT: true},
			Status: &statuslist.Client{HTTP: srv.Client(), Trusted: trusted, AllowedPrefixes: []string{srv.URL + "/lists/"}, CacheTTL: time.Nanosecond}}
		v, err := policy.Judge(context.Background(), vp, presentation.Binding{Nonce: "nonce-1", Audience: "https://verifier.zone-a.test", Now: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := judge(); v.Status != if03.StatusVerified || len(v.CredentialRefs) != 1 || v.CredentialRefs[0] != iss.name+"#"+o.jti {
		t.Fatalf("clear entry: %+v, want verified with ref %s#%s", v, iss.name, o.jti)
	}
	revoked = true
	if v := judge(); v.Status != if03.StatusRevoked || v.ReasonCode != if03.CodeRevoked {
		t.Fatalf("set entry: %+v, want revoked %s", v, if03.CodeRevoked)
	}
}

func holderSigner(t *testing.T, keyPEM []byte) func(context.Context, []byte) ([]byte, error) {
	t.Helper()
	b, _ := pem.Decode(keyPEM)
	if b == nil {
		t.Fatal("holder key is not PEM")
	}
	k, err := x509.ParseECPrivateKey(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return func(_ context.Context, in []byte) ([]byte, error) { return sdjwtfixture.SignES256(k, in) }
}

// TestSeedIsIdempotent keeps a credential that still verifies and reissues when it does not.
func TestSeedIsIdempotent(t *testing.T) {
	iss, _ := testIssuer(t)
	o := testOptions("https://status.zone-a.test/lists/participant.jwt")
	store := &memSecret{}
	now := time.Now()
	ctx := context.Background()
	if a, err := seed(ctx, o, iss, store, now); err != nil || a != "issued" {
		t.Fatalf("first: %q %v", a, err)
	}
	first := string(store.data[o.credentialKey])
	if a, err := seed(ctx, o, iss, store, now.Add(time.Hour)); err != nil || a != "kept" || store.writes != 1 ||
		string(store.data[o.credentialKey]) != first {
		t.Fatalf("second: %q %v, %d writes", a, err, store.writes)
	}
	cases := map[string]func(*options, *issuer, *time.Time){
		"rotate":        func(o *options, _ *issuer, _ *time.Time) { o.rotate = true },
		"other jti":     func(o *options, _ *issuer, _ *time.Time) { o.jti = "urn:uuid:seed-0002" },
		"other index":   func(o *options, _ *issuer, _ *time.Time) { o.statusIndex = 3 },
		"other issuer":  func(_ *options, i *issuer, _ *time.Time) { other, _ := testIssuer(t); *i = other },
		"expiring soon": func(_ *options, _ *issuer, n *time.Time) { *n = n.Add(85 * 24 * time.Hour) },
	}
	for name, change := range cases {
		o2, iss2, at := o, iss, now
		change(&o2, &iss2, &at)
		before := store.writes
		if a, err := seed(ctx, o2, iss2, store, at); err != nil || a != "issued" || store.writes != before+1 {
			t.Fatalf("%s: %q %v", name, a, err)
		}
		// Back to the original credential for the next case.
		if _, err := seed(ctx, testOptionsRotated(o), iss, store, now); err != nil {
			t.Fatal(err)
		}
	}
	if keep(ctx, o, iss, []byte("not a credential~"), store.data[o.holderKeyKey], now) {
		t.Fatal("a malformed credential was kept")
	}
	if keep(ctx, o, iss, store.data[o.credentialKey], []byte("not a key"), now) {
		t.Fatal("a credential without its holder key was kept")
	}
}

func testOptionsRotated(o options) options { o.rotate = true; return o }

func TestParseRequiresTheSeedInputs(t *testing.T) {
	env := func(string) string { return "" }
	if _, err := parse("issue", []string{"--openbao-url", "http://b", "--openbao-token-file", "/t", "--signing-key", "k",
		"--issuer", "https://i"}, env, &discard{}); err == nil {
		t.Fatal("issue without jti, status uri, namespace and secret was accepted")
	}
	if _, err := parse("issue", []string{"--openbao-url", "http://b", "--openbao-token-file", "/t", "--signing-key", "k",
		"--issuer", "https://i", "--jti", "j", "--status-uri", "https://s/l.jwt", "--namespace", "n", "--secret", "s",
		"--validity", "24h", "--min-remaining", "48h"}, env, &discard{}); err == nil {
		t.Fatal("min-remaining longer than validity was accepted")
	}
}

type discard struct{}

func (*discard) Write(p []byte) (int, error) { return len(p), nil }

// TestPinnedVersionSurvivesRotation: the transit key rotated to v2 while the status list and the
// verifier's issuer-keys stay on v1. With --key-version 1 the rerun selects v1 again and keeps the v1
// credential; unpinned it would select v2 and reissue.
func TestPinnedVersionSurvivesRotation(t *testing.T) {
	latest := transit.KeyVersion{Name: "demonstrator-issuer", Version: 2}
	if k, err := pinVersion(latest, 1); err != nil || k.Version != 1 || k.Name != latest.Name {
		t.Fatalf("pinned to 1 after rotation: %+v %v", k, err)
	}
	if k, _ := pinVersion(latest, 0); k.Version != 2 {
		t.Fatalf("unpinned: %+v, want the latest", k)
	}
	if _, err := pinVersion(latest, 3); err == nil {
		t.Fatal("a version the key does not have was accepted")
	}
	v1, _ := testIssuer(t) // kid demonstrator-issuer-v1: the v1 key the pinned run selects again
	o := testOptions("https://status.zone-a.test/lists/participant.jwt")
	store := &memSecret{}
	ctx, now := context.Background(), time.Now()
	if a, err := seed(ctx, o, v1, store, now); err != nil || a != "issued" {
		t.Fatalf("first run: %q %v", a, err)
	}
	if a, err := seed(ctx, o, v1, store, now.Add(time.Hour)); err != nil || a != "kept" || store.writes != 1 {
		t.Fatalf("rerun after rotation, pinned: %q %v, %d writes", a, err, store.writes)
	}
	o.keyVersion = 1
	if _, err := parse("issue", []string{"--openbao-url=http://b:8200", "--openbao-token-file=/t", "--signing-key=demonstrator-issuer",
		"--issuer=https://issuer.zone-a.test", "--key-version=1", "--jti=j", "--status-uri=http://s/l.jwt", "--namespace=n",
		"--secret=s"}, func(string) string { return "" }, io.Discard); err != nil {
		t.Fatalf("--key-version not parsed: %v", err)
	}
}
