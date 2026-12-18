package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/if03"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/jose"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/meshcaller"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/statuslist"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/transit"
)

const (
	writer = "spiffe://zone-a.test/ns/ztd-data/sa/scenario-hooks"
	issuer = "https://issuer.zone-a.test"
	base   = "http://status-list.ztd-mgmt.svc:8080"
)

// fakeVault stands in for OpenBao: one ECDSA key and a KV v2 store with versions and check-and-set.
type fakeVault struct {
	mu        sync.Mutex
	key       *ecdsa.PrivateKey
	values    map[string][]byte
	versions  map[string]int
	conflicts int // Update refuses this many times with ErrVersionConflict before writing
	pubReads  int // PublicKey calls
	pubFails  int // PublicKey fails this many times before answering
}

func newFakeVault(t *testing.T) *fakeVault {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeVault{key: k, values: map[string][]byte{}, versions: map[string]int{}}
}

func (f *fakeVault) Sign(_ context.Context, _ transit.KeyVersion, in []byte) ([]byte, error) {
	d := sha256.Sum256(in)
	r, s, err := ecdsa.Sign(rand.Reader, f.key, d[:])
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return sig, nil
}

func (f *fakeVault) PublicKey(context.Context, transit.KeyVersion) (*ecdsa.PublicKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pubReads++
	if f.pubFails > 0 {
		f.pubFails--
		return nil, errors.New("openbao unavailable")
	}
	return &f.key.PublicKey, nil
}

func (f *fakeVault) ReadVersion(_ context.Context, path string) ([]byte, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.values[path]
	if !ok {
		return nil, 0, transit.ErrNotFound
	}
	return append([]byte(nil), v...), f.versions[path], nil
}

func (f *fakeVault) Update(_ context.Context, path string, value []byte, version int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.conflicts > 0 {
		f.conflicts--
		return transit.ErrVersionConflict
	}
	if f.versions[path] != version {
		return transit.ErrVersionConflict
	}
	f.values[path] = append([]byte(nil), value...)
	f.versions[path] = version + 1
	return nil
}

func newServer(t *testing.T, kv *fakeVault) *httptest.Server {
	t.Helper()
	writers, err := meshcaller.NewXFCC([]string{writer})
	if err != nil {
		t.Fatal(err)
	}
	s := &server{kv: kv, key: transit.KeyVersion{Name: "demonstrator-issuer", Version: 1}, kid: "demonstrator-issuer-v1",
		issuer: issuer, base: base, lists: map[string]int{"participant": 16},
		writers: writers, log: slog.New(slog.NewJSONHandler(io.Discard, nil)), now: time.Now}
	ts := httptest.NewServer(s.routes())
	t.Cleanup(ts.Close)
	return ts
}

func put(t *testing.T, ts *httptest.Server, idx, body, caller string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/lists/participant/entries/"+idx, strings.NewReader(body))
	if caller != "" {
		req.Header.Set("X-Forwarded-Client-Cert", `By=spiffe://zone-a.test/ns/ztd-mgmt/sa/status-list;Hash=00;URI=`+caller)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// entry fetches the list and returns entry idx as the verifier reads it.
func entry(t *testing.T, ts *httptest.Server, kv *fakeVault, idx int) statuslist.Status {
	t.Helper()
	resp, err := ts.Client().Get(ts.URL + "/lists/participant.jwt")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/statuslist+jwt" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("GET list: %d %q %s", resp.StatusCode, resp.Header.Get("Content-Type"), raw)
	}
	trusted := if03.Issuers{issuer: {"demonstrator-issuer-v1": &kv.key.PublicKey}}
	list, err := statuslist.Parse(string(raw), trusted, issuer, base+"/lists/participant.jwt", time.Now())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if list.TTL != listTTL || list.Len() < 16 {
		t.Fatalf("ttl %s len %d", list.TTL, list.Len())
	}
	s, err := list.At(idx)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// With --header-jwk the list carries the signing key beside the kid, and still parses by the kid's
// trusted key; without it, no jwk.
func TestHeaderJWK(t *testing.T) {
	kv := newFakeVault(t)
	if err := initList(context.Background(), kv, "participant", 16); err != nil {
		t.Fatal(err)
	}
	writers, err := meshcaller.NewXFCC([]string{writer})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []bool{false, true} {
		s := &server{kv: kv, key: transit.KeyVersion{Name: "demonstrator-issuer", Version: 1}, kid: "demonstrator-issuer-v1",
			issuer: issuer, base: base, lists: map[string]int{"participant": 16}, headerJWK: want,
			writers: writers, log: slog.New(slog.NewJSONHandler(io.Discard, nil)), now: time.Now}
		ts := httptest.NewServer(s.routes())
		if entry(t, ts, kv, 3) != statuslist.Valid {
			t.Fatalf("header-jwk %v: entry 3 not valid", want)
		}
		resp, err := ts.Client().Get(ts.URL + "/lists/participant.jwt")
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		ts.Close()
		headerJSON, err := jose.DecodeB64(strings.SplitN(string(raw), ".", 2)[0])
		if err != nil {
			t.Fatal(err)
		}
		var h jose.Header
		if err := json.Unmarshal(headerJSON, &h); err != nil {
			t.Fatal(err)
		}
		if (h.JWK != nil) != want || h.Kid != "demonstrator-issuer-v1" {
			t.Fatalf("header-jwk %v: header %s", want, headerJSON)
		}
		if want {
			if carried, err := h.JWK.PublicKey(); err != nil || !carried.Equal(&kv.key.PublicKey) {
				t.Fatal("the header jwk is not the signing key")
			}
		}
	}
	if _, err := parse("serve", []string{"--header-jwk", "yes"}, func(string) string { return "" }, io.Discard); err == nil {
		t.Fatal("--header-jwk yes was accepted")
	}
}

// The public key the header carries is read from OpenBao once, not per request; a read that fails
// answers 503 and is tried again by the next request.
func TestHeaderJWKKeyIsReadOnce(t *testing.T) {
	kv := newFakeVault(t)
	if err := initList(context.Background(), kv, "participant", 16); err != nil {
		t.Fatal(err)
	}
	kv.pubFails = 1
	s := &server{kv: kv, key: transit.KeyVersion{Name: "demonstrator-issuer", Version: 1}, kid: "demonstrator-issuer-v1",
		issuer: issuer, base: base, lists: map[string]int{"participant": 16}, headerJWK: true,
		log: slog.New(slog.NewJSONHandler(io.Discard, nil)), now: time.Now}
	ts := httptest.NewServer(s.routes())
	defer ts.Close()
	for i, want := range []int{http.StatusServiceUnavailable, http.StatusOK, http.StatusOK, http.StatusOK} {
		resp, err := ts.Client().Get(ts.URL + "/lists/participant.jwt")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("request %d: %d, want %d", i, resp.StatusCode, want)
		}
	}
	if kv.pubReads != 2 {
		t.Fatalf("the public key was read %d times, want 2 (one failed, one kept)", kv.pubReads)
	}
}

func TestUninitialisedListIsRefusedNotRecreated(t *testing.T) {
	kv := newFakeVault(t)
	ts := newServer(t, kv)
	resp, err := ts.Client().Get(ts.URL + "/lists/participant.jwt")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 503 || !strings.Contains(string(body), codeUninitialised) {
		t.Fatalf("GET before init: %d %s", resp.StatusCode, body)
	}
	if got := put(t, ts, "3", "1", writer); got != 503 {
		t.Fatalf("PUT before init: %d", got)
	}
	if len(kv.values) != 0 {
		t.Fatal("the service wrote a state it was not given")
	}
}

func TestPutThenGetAndRestart(t *testing.T) {
	kv := newFakeVault(t)
	if err := initList(context.Background(), kv, "participant", 16); err != nil {
		t.Fatal(err)
	}
	if err := initList(context.Background(), kv, "participant", 16); err == nil {
		t.Fatal("a second init succeeded")
	}
	ts := newServer(t, kv)
	if entry(t, ts, kv, 3) != statuslist.Valid {
		t.Fatal("entry 3 not valid after init")
	}
	if got := put(t, ts, "3", "1", writer); got != 200 {
		t.Fatalf("PUT 1: %d", got)
	}
	if entry(t, ts, kv, 3) != statuslist.Invalid || entry(t, ts, kv, 2) != statuslist.Valid {
		t.Fatal("entry 3 not invalid, or entry 2 changed")
	}
	restarted := newServer(t, kv) // a new process over the same KV
	if entry(t, restarted, kv, 3) != statuslist.Invalid {
		t.Fatal("state lost across a restart")
	}
	if got := put(t, restarted, "3", "0", writer); got != 200 || entry(t, restarted, kv, 3) != statuslist.Valid {
		t.Fatalf("PUT 0: %d", got)
	}
}

func TestWritesAreRefused(t *testing.T) {
	kv := newFakeVault(t)
	_ = initList(context.Background(), kv, "participant", 16)
	ts := newServer(t, kv)
	cases := []struct {
		idx, body, caller string
		want              int
	}{
		{"3", "1", "", 403},
		{"3", "1", "spiffe://zone-a.test/ns/ztd-data/sa/ztd-participant", 403},
		{"3", "2", writer, 400},
		{"3", "yes", writer, 400},
		{"16", "1", writer, 400},
		{"-1", "1", writer, 400},
		{"03", "1", writer, 400},
	}
	for _, c := range cases {
		if got := put(t, ts, c.idx, c.body, c.caller); got != c.want {
			t.Fatalf("PUT %s %q by %q: %d, want %d", c.idx, c.body, c.caller, got, c.want)
		}
	}
	if kv.versions["status-list/participant"] != 1 {
		t.Fatal("a refused write changed the state")
	}
	resp, _ := ts.Client().Get(ts.URL + "/lists/other.jwt")
	if resp.StatusCode != 404 {
		t.Fatalf("unknown list: %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
}

func TestCheckAndSetRetriesThenGivesUp(t *testing.T) {
	kv := newFakeVault(t)
	_ = initList(context.Background(), kv, "participant", 16)
	ts := newServer(t, kv)
	kv.conflicts = casAttempts - 1
	if got := put(t, ts, "5", "1", writer); got != 200 || entry(t, ts, kv, 5) != statuslist.Invalid {
		t.Fatalf("write after %d conflicts: %d", casAttempts-1, got)
	}
	kv.conflicts = casAttempts
	if got := put(t, ts, "6", "1", writer); got != 409 || entry(t, ts, kv, 6) != statuslist.Valid {
		t.Fatalf("write after %d conflicts: %d, want 409 and no change", casAttempts, got)
	}
}

// TestStartsBeforeTheKeyExists is the fresh install: the server starts before the init Job created
// the signing key, is not ready and answers 503, then serves once the key exists.
func TestStartsBeforeTheKeyExists(t *testing.T) {
	kv := newFakeVault(t)
	if err := initList(context.Background(), kv, "participant", 16); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	exists := false
	writers, _ := meshcaller.NewXFCC([]string{writer})
	s := &server{kv: kv, issuer: issuer, base: base, lists: map[string]int{"participant": 16}, writers: writers,
		log: slog.New(slog.NewJSONHandler(io.Discard, nil)), now: time.Now,
		resolve: func(context.Context) (transit.KeyVersion, error) {
			mu.Lock()
			defer mu.Unlock()
			if !exists {
				return transit.KeyVersion{}, transit.ErrNotFound
			}
			return transit.KeyVersion{Name: "demonstrator-issuer", Version: 1}, nil
		}}
	api, ops := httptest.NewServer(s.routes()), httptest.NewServer(s.opsRoutes())
	t.Cleanup(api.Close)
	t.Cleanup(ops.Close)
	status := func(url string) int {
		resp, err := http.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := status(ops.URL + "/readyz"); got != http.StatusServiceUnavailable {
		t.Fatalf("ready before the key exists: %d", got)
	}
	if got := status(api.URL + "/lists/participant.jwt"); got != http.StatusServiceUnavailable {
		t.Fatalf("list served before the key exists: %d", got)
	}
	mu.Lock()
	exists = true
	mu.Unlock()
	if got := status(ops.URL + "/readyz"); got != http.StatusOK {
		t.Fatalf("not ready once the key exists: %d", got)
	}
	if got := status(api.URL + "/lists/participant.jwt"); got != http.StatusOK {
		t.Fatalf("list not served once the key exists: %d", got)
	}
}
