package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

// memSecret stands in for the Secret, counting writes. Its version moves with each write, and a write
// against another version is refused as the API server refuses it (409); between, when set, changes
// the Secret after the read, as another writer would.
type memSecret struct {
	data    map[string][]byte
	writes  int
	version int
	between func(m *memSecret)
}

func (m *memSecret) read(context.Context) (map[string][]byte, string, error) {
	data := map[string][]byte{}
	for k, v := range m.data {
		data[k] = v
	}
	v := strconv.Itoa(m.version)
	if m.between != nil {
		m.between(m)
	}
	return data, v, nil
}
func (m *memSecret) write(_ context.Context, version string, d map[string][]byte) error {
	if version != strconv.Itoa(m.version) {
		return errors.New("409 Conflict")
	}
	m.version++
	if m.data == nil {
		m.data = map[string][]byte{}
	}
	for k, v := range d {
		if v == nil { // null in the merge patch: the entry goes
			delete(m.data, k)
			continue
		}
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
	return options{vct: defaultVCT, jti: "urn:uuid:seed-0001", role: defaultRole, entitlement: defaultEntitlement,
		organisation: defaultOrganisation, statusURI: statusURI,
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
	if action, err := seed(context.Background(), o, iss, nil, store, now); err != nil || action != "issued" {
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
	if v := judge(); v.Status != if03.StatusVerified || len(v.CredentialRefs) != 1 || v.CredentialRefs[0] != iss.name+"#"+o.jti ||
		v.Claims["role"] != "participant" || v.Claims["entitlement"] != "read" {
		t.Fatalf("clear entry: %+v, want verified participant/read with ref %s#%s", v, iss.name, o.jti)
	}
	// A second role, by configuration only: the verifier reads that role and entitlement.
	o2 := o
	o2.role, o2.entitlement = "auditor", "audit"
	if action, err := seed(context.Background(), o2, iss, nil, store, now); err != nil || action != "issued" {
		t.Fatalf("seed of the second role: %q %v", action, err)
	}
	if v := judge(); v.Status != if03.StatusVerified || v.Claims["role"] != "auditor" || v.Claims["entitlement"] != "audit" {
		t.Fatalf("second role: %+v, want verified auditor/audit", v)
	}
	// A role only: no entitlement claim, which the verifier then leaves out.
	o3 := o
	o3.role, o3.entitlement = "report-viewer", ""
	if action, err := seed(context.Background(), o3, iss, nil, store, now); err != nil || action != "issued" {
		t.Fatalf("seed of a role only: %q %v", action, err)
	}
	if v := judge(); v.Status != if03.StatusVerified || v.Claims["role"] != "report-viewer" || len(v.Claims) != 1 {
		t.Fatalf("a role only: %+v, want verified report-viewer without an entitlement", v)
	}
	if action, err := seed(context.Background(), o, iss, nil, store, now); err != nil || action != "issued" {
		t.Fatalf("seed back to the first role: %q %v", action, err)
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
	if a, err := seed(ctx, o, iss, nil, store, now); err != nil || a != "issued" {
		t.Fatalf("first: %q %v", a, err)
	}
	first := string(store.data[o.credentialKey])
	if a, err := seed(ctx, o, iss, nil, store, now.Add(time.Hour)); err != nil || a != "kept" || store.writes != 1 ||
		string(store.data[o.credentialKey]) != first {
		t.Fatalf("second: %q %v, %d writes", a, err, store.writes)
	}
	cases := map[string]func(*options, *issuer, *time.Time){
		"rotate":            func(o *options, _ *issuer, _ *time.Time) { o.rotate = true },
		"other jti":         func(o *options, _ *issuer, _ *time.Time) { o.jti = "urn:uuid:seed-0002" },
		"other index":       func(o *options, _ *issuer, _ *time.Time) { o.statusIndex = 3 },
		"other role":        func(o *options, _ *issuer, _ *time.Time) { o.role = "auditor" },
		"other entitlement": func(o *options, _ *issuer, _ *time.Time) { o.entitlement = "write" },
		"no entitlement":    func(o *options, _ *issuer, _ *time.Time) { o.entitlement = "" },
		"other issuer":      func(_ *options, i *issuer, _ *time.Time) { other, _ := testIssuer(t); *i = other },
		"expiring soon":     func(_ *options, _ *issuer, n *time.Time) { *n = n.Add(85 * 24 * time.Hour) },
	}
	for name, change := range cases {
		o2, iss2, at := o, iss, now
		change(&o2, &iss2, &at)
		before := store.writes
		if a, err := seed(ctx, o2, iss2, nil, store, at); err != nil || a != "issued" || store.writes != before+1 {
			t.Fatalf("%s: %q %v", name, a, err)
		}
		// Back to the original credential for the next case.
		if _, err := seed(ctx, testOptionsRotated(o), iss, nil, store, now); err != nil {
			t.Fatal(err)
		}
	}
	if keep(ctx, o, iss, nil, []byte("not a credential~"), store.data[o.holderKeyKey], now) {
		t.Fatal("a malformed credential was kept")
	}
	if keep(ctx, o, iss, nil, store.data[o.credentialKey], []byte("not a key"), now) {
		t.Fatal("a credential without its holder key was kept")
	}
}

func testOptionsRotated(o options) options { o.rotate = true; return o }

func newP256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestSeedBindsToTheWallet binds the credential to the wallet key it is given: the cnf is that key,
// a presentation signed with it is verified by the verifier's policy, the Secret carries no holder
// key, the credential is kept while the wallet key stays and reissued once its latest version is
// another key. A Secret that holds a generated binding's holder key is not written: the run fails
// and the credential and the key stay as they were, until the key is removed deliberately.
func TestSeedBindsToTheWallet(t *testing.T) {
	iss, _ := testIssuer(t)
	o := testOptions("https://status.zone-a.test/lists/participant.jwt")
	o.holderTransitMount, o.holderTransitKey = "ocm/zone-a", "wallet-zone-a"
	wallet := newP256(t)
	store := &memSecret{data: map[string][]byte{o.credentialKey: []byte("a generated binding's credential"),
		o.holderKeyKey: []byte("a generated binding's holder key")}}
	ctx, now := context.Background(), time.Now()
	if a, err := seed(ctx, o, iss, &wallet.PublicKey, store, now); err == nil || a != "" || store.writes != 0 ||
		string(store.data[o.credentialKey]) != "a generated binding's credential" ||
		string(store.data[o.holderKeyKey]) != "a generated binding's holder key" {
		t.Fatalf("over a generated binding's holder key: %q %v, %d writes", a, err, store.writes)
	}
	delete(store.data, o.holderKeyKey)
	if a, err := seed(ctx, o, iss, &wallet.PublicKey, store, now); err != nil || a != "issued" {
		t.Fatalf("seed: %q %v", a, err)
	}
	if _, present := store.data[o.holderKeyKey]; present {
		t.Fatal("the Secret still carries a holder key")
	}
	held, err := sdjwt.Inspect(string(store.data[o.credentialKey]), now)
	if err != nil {
		t.Fatal(err)
	}
	if bound, err := held.Holder.PublicKey(); err != nil || !bound.Equal(&wallet.PublicKey) {
		t.Fatalf("cnf is not the wallet key: %v", err)
	}
	vp, err := sdjwt.Bind(ctx, string(store.data[o.credentialKey]), func(_ context.Context, in []byte) ([]byte, error) {
		return sdjwtfixture.SignES256(wallet, in)
	}, "nonce-1", "https://verifier.zone-a.test", now)
	if err != nil {
		t.Fatal(err)
	}
	p, err := sdjwt.Parse(vp)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sdjwt.Verify(p, if03.Issuers{iss.name: {iss.kid: iss.pub}}, map[string]bool{defaultVCT: true},
		sdjwt.Expect{Nonce: "nonce-1", Audience: "https://verifier.zone-a.test", Now: now}); err != nil {
		t.Fatalf("a presentation signed with the wallet key: %v", err)
	}

	writes := store.writes
	if a, err := seed(ctx, o, iss, &wallet.PublicKey, store, now.Add(time.Hour)); err != nil || a != "kept" || store.writes != writes {
		t.Fatalf("same wallet key: %q %v", a, err)
	}
	// A holder key beside a credential that would be kept is refused all the same, and nothing is written.
	store.data[o.holderKeyKey] = []byte("a holder key left behind")
	if a, err := seed(ctx, o, iss, &wallet.PublicKey, store, now.Add(time.Hour)); err == nil || a != "" || store.writes != writes {
		t.Fatalf("a kept credential beside a holder key: %q %v, %d writes", a, err, store.writes-writes)
	}
	delete(store.data, o.holderKeyKey)
	if a, err := seed(ctx, o, iss, &newP256(t).PublicKey, store, now.Add(time.Hour)); err != nil || a != "issued" {
		t.Fatalf("the wallet key rotated: %q %v", a, err)
	}
	other, _ := testIssuer(t)
	if keep(ctx, o, other, &wallet.PublicKey, store.data[o.credentialKey], nil, now) {
		t.Fatal("a credential another issuer key does not verify was kept")
	}
	// A generated binding is not kept when the wallet is asked for, nor the reverse.
	generated := &memSecret{}
	if _, err := seed(ctx, testOptions(o.statusURI), iss, nil, generated, now); err != nil {
		t.Fatal(err)
	}
	if keep(ctx, o, iss, &wallet.PublicKey, generated.data[o.credentialKey], generated.data[o.holderKeyKey], now) {
		t.Fatal("a credential bound to a generated key was kept for the wallet")
	}
	if keep(ctx, testOptions(o.statusURI), iss, nil, store.data[o.credentialKey], nil, now) {
		t.Fatal("a wallet-bound credential was kept without a holder key")
	}
}

// TestSeedWritesTheIssuerJWK writes the issuer's key beside the kid when asked, keeps a credential
// only when it has the jwk the issuer is set to write, and the verifier's policy accepts it.
func TestSeedWritesTheIssuerJWK(t *testing.T) {
	iss, _ := testIssuer(t)
	o := testOptions("https://status.zone-a.test/lists/participant.jwt")
	store := &memSecret{}
	ctx, now := context.Background(), time.Now()
	if _, err := seed(ctx, o, iss, nil, store, now); err != nil {
		t.Fatal(err)
	}
	if h, err := issuerHeader(string(store.data[o.credentialKey]), iss); err != nil || h.JWK != nil {
		t.Fatalf("without --header-jwk: header %+v, %v", h, err)
	}
	withJWK := iss
	withJWK.headerJWK = true
	if a, err := seed(ctx, o, withJWK, nil, store, now); err != nil || a != "issued" {
		t.Fatalf("a credential without the jwk was not reissued: %q %v", a, err)
	}
	h, err := issuerHeader(string(store.data[o.credentialKey]), withJWK)
	if err != nil || h.JWK == nil {
		t.Fatalf("with --header-jwk: header %+v, %v", h, err)
	}
	if carried, err := h.JWK.PublicKey(); err != nil || !carried.Equal(iss.pub) {
		t.Fatal("the header jwk is not the issuer key")
	}
	if a, err := seed(ctx, o, withJWK, nil, store, now); err != nil || a != "kept" {
		t.Fatalf("with the jwk: %q %v", a, err)
	}
	if a, err := seed(ctx, o, iss, nil, store, now); err != nil || a != "issued" {
		t.Fatalf("a credential with the jwk was kept for an issuer that writes none: %q %v", a, err)
	}
	if keep(ctx, o, iss, nil, []byte("no tilde"), nil, now) {
		t.Fatal("a credential without a tilde was kept")
	}
}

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
	base := []string{"--openbao-url", "http://b", "--openbao-token-file", "/t", "--signing-key", "k",
		"--issuer", "https://i", "--jti", "j", "--status-uri", "https://s/l.jwt", "--namespace", "n", "--secret", "s"}
	for name, extra := range map[string][]string{
		"wallet mount without key": {"--holder-transit-mount", "ocm/zone-a"},
		"wallet key without mount": {"--holder-transit-key", "wallet-zone-a"},
		"header-jwk not a boolean": {"--header-jwk", "yes"},
		"wallet mount not a path":  {"--holder-transit-mount", "ocm//x", "--holder-transit-key", "wallet-zone-a"},
		"wallet key not a name":    {"--holder-transit-mount", "ocm/zone-a", "--holder-transit-key", "a/b"},
		"empty role":               {"--role", ""},
		"role with a space":        {"--role", "participant reader"},
		"entitlement too long":     {"--entitlement", strings.Repeat("e", 129)},
		"the unverified role":      {"--role", "unverified"},
	} {
		if _, err := parse("issue", append(append([]string{}, base...), extra...), env, &discard{}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if o, err := parse("issue", base, env, &discard{}); err != nil || o.role != "participant" || o.entitlement != "read" {
		t.Fatalf("default role and entitlement: %q %q %v", o.role, o.entitlement, err)
	}
	roleEnv := func(k string) string {
		return map[string]string{"SEED_CREDENTIAL_ROLE": "auditor", "SEED_CREDENTIAL_ENTITLEMENT": "audit"}[k]
	}
	if o, err := parse("issue", base, roleEnv, &discard{}); err != nil || o.role != "auditor" || o.entitlement != "audit" {
		t.Fatalf("role and entitlement from the environment: %q %q %v", o.role, o.entitlement, err)
	}
	if o, err := parse("issue", append(append([]string{}, base...), "--role", "report-viewer", "--entitlement="), roleEnv, &discard{}); err != nil ||
		o.role != "report-viewer" || o.entitlement != "" {
		t.Fatalf("a role only, over the environment's entitlement: %q %q %v", o.role, o.entitlement, err)
	}
	o, err := parse("issue", append(append([]string{}, base...), "--holder-transit-mount", "ocm/zone-a",
		"--holder-transit-key", "wallet-zone-a", "--header-jwk", "true"), env, &discard{})
	if err != nil || o.holderTransitMount != "ocm/zone-a" || o.holderTransitKey != "wallet-zone-a" || !o.headerJWK {
		t.Fatalf("wallet binding and header jwk: %+v %v", o, err)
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
	if a, err := seed(ctx, o, v1, nil, store, now); err != nil || a != "issued" {
		t.Fatalf("first run: %q %v", a, err)
	}
	if a, err := seed(ctx, o, v1, nil, store, now.Add(time.Hour)); err != nil || a != "kept" || store.writes != 1 {
		t.Fatalf("rerun after rotation, pinned: %q %v, %d writes", a, err, store.writes)
	}
	o.keyVersion = 1
	if _, err := parse("issue", []string{"--openbao-url=http://b:8200", "--openbao-token-file=/t", "--signing-key=demonstrator-issuer",
		"--issuer=https://issuer.zone-a.test", "--key-version=1", "--jti=j", "--status-uri=http://s/l.jwt", "--namespace=n",
		"--secret=s"}, func(string) string { return "" }, io.Discard); err != nil {
		t.Fatalf("--key-version not parsed: %v", err)
	}
}

// The wallet binding as the Job takes it, from its environment: the key read is the latest version
// of the named key in the named engine, read only, and without the setting nothing is read.
func TestTheWalletKeyIsReadFromTheNamedEngine(t *testing.T) {
	wallet, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&wallet.PublicKey)
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Method+" "+r.URL.Path)
		if r.Method != http.MethodGet || r.URL.Path != "/v1/ocm/zone-b/keys/wallet-zone-b" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": "ecdsa-p256", "latest_version": 2,
			"keys": map[string]any{"1": map[string]string{"public_key": "old"}, "2": map[string]string{"public_key": pemKey}}}})
	}))
	defer srv.Close()
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--signing-key", "k", "--issuer", "https://i", "--jti", "j", "--status-uri", "https://s/l.jwt",
		"--namespace", "n", "--secret", "s"}
	env := map[string]string{"SEED_CREDENTIAL_OPENBAO_URL": srv.URL, "SEED_CREDENTIAL_OPENBAO_TOKEN_FILE": token}
	get := func(k string) string { return env[k] }

	o, err := parse("issue", args, get, &discard{})
	if err != nil {
		t.Fatal(err)
	}
	if pub, err := walletKey(context.Background(), o); pub != nil || err != nil || len(asked) != 0 {
		t.Fatalf("without a wallet: %v %v, asked %v", pub, err, asked)
	}

	env["SEED_CREDENTIAL_HOLDER_TRANSIT_MOUNT"], env["SEED_CREDENTIAL_HOLDER_TRANSIT_KEY"] = "ocm/zone-b", "wallet-zone-b"
	if o, err = parse("issue", args, get, &discard{}); err != nil {
		t.Fatal(err)
	}
	pub, err := walletKey(context.Background(), o)
	if err != nil || pub == nil || !pub.Equal(&wallet.PublicKey) {
		t.Fatalf("wallet key: %v %v", pub, err)
	}
	if len(asked) != 1 || asked[0] != "GET /v1/ocm/zone-b/keys/wallet-zone-b" {
		t.Fatalf("asked %v", asked)
	}

	env["SEED_CREDENTIAL_HOLDER_TRANSIT_KEY"] = "wallet-zone-c"
	if o, err = parse("issue", args, get, &discard{}); err != nil {
		t.Fatal(err)
	}
	if _, err := walletKey(context.Background(), o); err == nil {
		t.Fatal("a key the engine does not hold was read")
	}
}

// TestSeedWritesOnlyTheSecretItRead: a holder key written into the Secret between the run's read and
// its write (another writer, a resumed install) fails the write on the version, and the run with it;
// the key and the credential beside it stay. The next run reads the key and refuses before writing.
func TestSeedWritesOnlyTheSecretItRead(t *testing.T) {
	iss, _ := testIssuer(t)
	o := testOptions("https://status.zone-a.test/lists/participant.jwt")
	o.holderTransitMount, o.holderTransitKey = "ocm/zone-a", "wallet-zone-a"
	wallet := newP256(t)
	store := &memSecret{between: func(m *memSecret) {
		m.data = map[string][]byte{o.credentialKey: []byte("written meanwhile"), o.holderKeyKey: []byte("a holder key written meanwhile")}
		m.version++
		m.between = nil
	}}
	ctx, now := context.Background(), time.Now()
	if a, err := seed(ctx, o, iss, &wallet.PublicKey, store, now); err == nil || a != "" || store.writes != 0 {
		t.Fatalf("a write over a Secret changed since the read: %q %v, %d writes", a, err, store.writes)
	}
	if string(store.data[o.holderKeyKey]) != "a holder key written meanwhile" || string(store.data[o.credentialKey]) != "written meanwhile" {
		t.Fatal("the Secret written meanwhile was changed")
	}
	if a, err := seed(ctx, o, iss, &wallet.PublicKey, store, now); err == nil || a != "" || store.writes != 0 {
		t.Fatalf("the next run over that holder key: %q %v, %d writes", a, err, store.writes)
	}
}

// TestKubeSecretWritesAgainstTheVersionRead: the Secret's resourceVersion is read with its data and
// sent back in the merge patch, where the API server holds the write to it (409 when it moved); a
// read without a resourceVersion is refused, and so is a write without one.
func TestKubeSecretWritesAgainstTheVersionRead(t *testing.T) {
	current := "41"
	var patched map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			_, _ = io.WriteString(w, `{"metadata":{"resourceVersion":"`+current+`"},"data":{"credential.sdjwt":"Y3JlZA=="}}`)
		case http.MethodPatch:
			if r.Header.Get("Content-Type") != "application/merge-patch+json" {
				t.Errorf("content type %q", r.Header.Get("Content-Type"))
			}
			patched = nil
			_ = json.NewDecoder(r.Body).Decode(&patched)
			md, _ := patched["metadata"].(map[string]any)
			if md["resourceVersion"] != current {
				w.WriteHeader(http.StatusConflict)
				return
			}
			_, _ = io.WriteString(w, `{}`)
		}
	}))
	defer srv.Close()
	s := kubeSecret{kube: &kubeClient{base: srv.URL, http: srv.Client()}, namespace: "ztd-m3-b", name: "seeded-credential"}
	ctx := context.Background()
	data, version, err := s.read(ctx)
	if err != nil || version != "41" || string(data["credential.sdjwt"]) != "cred" {
		t.Fatalf("read: %q %v", version, err)
	}
	if err := s.write(ctx, version, map[string][]byte{"credential.sdjwt": []byte("new")}); err != nil {
		t.Fatalf("a write against the version read: %v", err)
	}
	current = "42"
	if err := s.write(ctx, version, map[string][]byte{"credential.sdjwt": []byte("new")}); err == nil {
		t.Fatal("a write against a version that moved was taken")
	}
	if err := s.write(ctx, "", map[string][]byte{"credential.sdjwt": []byte("new")}); err == nil {
		t.Fatal("a write without a version was sent")
	}
	current = ""
	if _, _, err := s.read(ctx); err == nil {
		t.Fatal("a Secret without a resourceVersion was read as writable")
	}
}
