package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/verificationclient"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/verificationclient/transitholder"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/token-store/internal/acquire"
)

// fakeBao is an OpenBao that answers key reads under any mount and Kubernetes logins, and records
// each request's method, path and token.
type fakeBao struct {
	pub    string
	mu     sync.Mutex
	seen   []string
	logins int
}

func (f *fakeBao) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method == http.MethodPost && r.URL.Path == "/v1/auth/kubernetes/login" {
		f.logins++
		f.seen = append(f.seen, "login")
		_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{
			"client_token": fmt.Sprintf("login-%d", f.logins), "lease_duration": 3600}})
		return
	}
	f.seen = append(f.seen, r.Method+" "+r.URL.Path+" "+r.Header.Get("X-Vault-Token"))
	if r.Method != http.MethodGet || !strings.Contains(r.URL.Path, "/keys/") {
		http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": "ecdsa-p256", "exportable": false,
		"allow_plaintext_backup": false, "latest_version": 1, "keys": map[string]any{"1": map[string]string{"public_key": f.pub}}}})
}

func (f *fakeBao) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.seen...)
}

func startFakeBao(t *testing.T) (*fakeBao, string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	f := &fakeBao{pub: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv.URL
}

// transitRoutesFile writes a routes file whose one route presents with a holder of kind "transit"
// on mount ocm/acme, key key.
func transitRoutesFile(t *testing.T, dir, key string) string {
	t.Helper()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	pubFile := write("verifier.pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	raw, _ := json.Marshal(map[string]any{
		"signing_key":     "token-store",
		"trusted_issuers": []any{map[string]any{"issuer": "https://verifier.test.invalid", "kid": "k1", "public_key_file": pubFile}},
		"routes": []any{map[string]any{
			"name": "zone-b-api", "peer_zone": "zone-b", "audience": "https://resource.test.invalid",
			"connector_url": "https://connector.test.invalid/", "client_id": "store", "client_secret_file": filepath.Join(dir, "secret"),
			"verification_outcomes": map[string]any{"url": "https://verifier.test.invalid", "holder": map[string]any{
				"kind": "transit", "credential_file": filepath.Join(dir, "credential.sd-jwt"), "transit_mount": "ocm/acme", "transit_key": key}},
		}},
	})
	return write("acquire.json", raw)
}

// holderKeys is the OpenBao client the route's transit holder signs with.
func holderKeys(t *testing.T, l *acquire.Loaded) transitholder.Keys {
	t.Helper()
	c, ok := l.Routes["zone-b-api"].Outcomes.(*verificationclient.Client)
	if !ok {
		t.Fatalf("outcomes %T", l.Routes["zone-b-api"].Outcomes)
	}
	h, ok := c.Holder.(transitholder.Holder)
	if !ok || h.Keys == nil {
		t.Fatalf("holder %#v", c.Holder)
	}
	return h.Keys
}

// serve gives a transit holder the store's OpenBao address and token, on its own engine, and asks
// OpenBao nothing at start.
func TestServeGivesATransitHolderTheStoresOpenBao(t *testing.T) {
	dir := t.TempDir()
	bao, addr := startFakeBao(t)
	tokenFile := filepath.Join(dir, "bao-token")
	if err := os.WriteFile(tokenFile, []byte("store-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o := serveOptions{acquireConfig: transitRoutesFile(t, dir, "wallet-acme"), openBaoTokenFile: tokenFile}
	o.cfg.OpenBaoURL = addr
	if err := o.loadAcquisition(); err != nil {
		t.Fatal(err)
	}
	if got := bao.requests(); len(got) != 0 {
		t.Fatalf("OpenBao asked at start: %v", got)
	}
	if _, _, err := holderKeys(t, o.cfg.Acquisition).LatestPublicKey(t.Context(), "wallet-acme"); err != nil {
		t.Fatal(err)
	}
	if got := bao.requests(); len(got) != 1 || got[0] != "GET /v1/ocm/acme/keys/wallet-acme store-token" {
		t.Fatalf("the holder's read: %v", got)
	}

	// The store's key names are refused on the default engine only: on the wallet's engine they name the wallet's keys.
	o = serveOptions{acquireConfig: transitRoutesFile(t, dir, "token-store"), openBaoTokenFile: tokenFile}
	o.cfg.OpenBaoURL = addr
	if err := o.loadAcquisition(); err != nil {
		t.Fatalf("the store's key name on another engine: %v", err)
	}
}

// With Kubernetes auth, the store's client and the holder share one token source: one login serves
// both.
func TestServeWithKubernetesAuthLogsInOnceForTheStoreAndTheHolder(t *testing.T) {
	dir := t.TempDir()
	bao, addr := startFakeBao(t)
	jwtFile := filepath.Join(dir, "sa-token")
	if err := os.WriteFile(jwtFile, []byte("projected-jwt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o := serveOptions{acquireConfig: transitRoutesFile(t, dir, "wallet-acme"),
		openBaoAuthRole: "ztd-token-store", openBaoAuthMount: "kubernetes", openBaoJWTFile: jwtFile}
	o.cfg.OpenBaoURL = addr
	if err := o.loadAcquisition(); err != nil {
		t.Fatal(err)
	}
	if _, err := o.cfg.OpenBao.LatestKey(t.Context(), "token-store"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := holderKeys(t, o.cfg.Acquisition).LatestPublicKey(t.Context(), "wallet-acme"); err != nil {
		t.Fatal(err)
	}
	want := []string{"login", "GET /v1/transit/keys/token-store login-1", "GET /v1/ocm/acme/keys/wallet-acme login-1"}
	if got := bao.requests(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("requests %v, want %v", got, want)
	}
}

// acquire, keys and sweep-orphans open the store the same way: the holder reads with the store's
// token, on its own engine.
func TestOpenStoreGivesATransitHolderTheStoresOpenBao(t *testing.T) {
	dir := t.TempDir()
	bao, addr := startFakeBao(t)
	tokenFile := filepath.Join(dir, "bao-token")
	if err := os.WriteFile(tokenFile, []byte("store-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := openStore(t.Context(), acquireOptions{databaseURL: testDatabase, openBaoURL: addr,
		openBaoTokenFile: tokenFile, configFile: transitRoutesFile(t, dir, "wallet-acme")})
	if err != nil {
		t.Fatalf("%s: %v", st.what, err)
	}
	defer st.pool.Close()
	if _, _, err := holderKeys(t, &st.cfg).LatestPublicKey(t.Context(), "wallet-acme"); err != nil {
		t.Fatal(err)
	}
	if got := bao.requests(); len(got) != 1 || got[0] != "GET /v1/ocm/acme/keys/wallet-acme store-token" {
		t.Fatalf("the holder's read: %v", got)
	}

	// Likewise here: the store's key name on the wallet's engine is the wallet's key.
	st, err = openStore(t.Context(), acquireOptions{databaseURL: testDatabase, openBaoURL: addr,
		openBaoTokenFile: tokenFile, configFile: transitRoutesFile(t, dir, "token-store")})
	if err != nil {
		t.Fatalf("the store's key name on another engine: %v", err)
	}
	st.pool.Close()
}

// retire reads a routes file with a transit holder for its routes only: it is given no OpenBao, and
// an unknown route is still the usage error, not a config one.
func TestRetireReadsATransitHolderRoutesFile(t *testing.T) {
	dir := t.TempDir()
	cfg := transitRoutesFile(t, dir, "wallet-acme")
	var out, errOut bytes.Buffer
	code := retireCmd([]string{"--database-url", testDatabase, "--acquire-config", cfg, "--route", "nowhere"},
		func(string) string { return "" }, &out, &errOut)
	if code != exitUsage || !strings.Contains(errOut.String(), "no such route") {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if strings.Contains(errOut.String(), "loading the acquisition config") || out.Len() != 0 {
		t.Fatalf("stdout %q, stderr %s", out.String(), errOut.String())
	}
}
