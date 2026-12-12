package transitholder_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/if03"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/oid4vp"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/presentation"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/sdjwt"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/sdjwt/sdjwtfixture"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/transit"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/verificationclient/transitholder"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/verificationtest"
)

const (
	nonce    = "challenge-0123456789abcdef"
	audience = "https://api.zone-b.test"
	keyName  = "wallet-acme"
)

func request(vct ...string) oid4vp.Request {
	return oid4vp.Request{ClientID: audience, Nonce: nonce, ResponseURI: "https://verifier.zone-b.test/v1/responses/x",
		DCQL: oid4vp.DCQLQuery("credential", vct...)}
}

// judge is the verification service's verdict on vp: the presentation policy it runs, with the
// fixture issuer trusted and the status list clear.
func judge(t *testing.T, vp string, b presentation.Binding) presentation.Verdict {
	t.Helper()
	got, err := verificationtest.Policy(&verificationtest.Status{}).Judge(t.Context(), vp, b)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// fakeKeys is a transit key in memory: one version, held in the process only by the test.
type fakeKeys struct {
	mu        sync.Mutex
	key       *ecdsa.PrivateKey
	version   int
	signer    *ecdsa.PrivateKey // signs instead of key when set: a server that answers with another key
	signErr   error
	latestErr error
	signed    []transit.KeyVersion
	read      int // LatestPublicKey calls
}

func newKeys(t *testing.T) *fakeKeys {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeKeys{key: k, version: 3}
}

func (f *fakeKeys) LatestPublicKey(ctx context.Context, name string) (transit.KeyVersion, *ecdsa.PublicKey, error) {
	f.mu.Lock()
	f.read++
	f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return transit.KeyVersion{}, nil, err
	}
	if f.latestErr != nil {
		return transit.KeyVersion{}, nil, f.latestErr
	}
	if name != keyName {
		return transit.KeyVersion{}, nil, transit.ErrNotFound
	}
	return transit.KeyVersion{Name: name, Version: f.version}, &f.key.PublicKey, nil
}

func (f *fakeKeys) Sign(ctx context.Context, k transit.KeyVersion, in []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.signed = append(f.signed, k)
	f.mu.Unlock()
	if f.signErr != nil {
		return nil, f.signErr
	}
	key := f.key
	if f.signer != nil {
		key = f.signer
	}
	return sdjwtfixture.SignES256(key, in)
}

// issue signs a credential of the fixture issuer bound to holder, with role and entitlement
// disclosed.
func issue(t *testing.T, holder *ecdsa.PublicKey, o sdjwtfixture.IssueOptions) string {
	t.Helper()
	o.IssuerKey, o.Kid, o.Issuer, o.Holder = sdjwtfixture.TestIssuerKey(), verificationtest.CredentialKid, verificationtest.CredentialIssuer, holder
	if o.VCT == "" {
		o.VCT = verificationtest.CredentialVCT
	}
	if o.IssuedAt.IsZero() {
		o.IssuedAt = time.Now()
	}
	o.JTI = "urn:uuid:00000000-0000-4000-8000-0000000000aa"
	o.Claims = append([]sdjwtfixture.Claim{{Name: "role", Value: "participant-operator"}, {Name: "entitlement", Value: "write"}}, o.Claims...)
	o.Disclosable = []string{"role", "entitlement"}
	o.Status = &sdjwt.StatusRef{URI: "https://status.fixture.invalid/lists/participant.jwt", Index: 42}
	issued, err := sdjwtfixture.Issue(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := sdjwtfixture.Select(issued, "role", "entitlement")
	if err != nil {
		t.Fatal(err)
	}
	return credential
}

func writeCredential(t *testing.T, dir, credential string) string {
	t.Helper()
	path := filepath.Join(dir, "holder-credential.sd-jwt")
	if err := os.WriteFile(path, []byte(credential+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestThePresentationIsSignedInTransitAndAcceptedByTheVerifier(t *testing.T) {
	now := time.Now()
	keys := newKeys(t)
	h := transitholder.Holder{CredentialFile: writeCredential(t, t.TempDir(), issue(t, &keys.key.PublicKey, sdjwtfixture.IssueOptions{IssuedAt: now})),
		Key: keyName, Keys: keys, Now: func() time.Time { return now }}
	vp, err := h.Present(t.Context(), request(verificationtest.CredentialVCT))
	if err != nil {
		t.Fatal(err)
	}
	got := judge(t, vp, presentation.Binding{Nonce: nonce, Audience: audience, Now: now})
	if got.Status != if03.StatusVerified || got.Claims["role"] != "participant-operator" || got.Claims["entitlement"] != "write" {
		t.Fatalf("verdict %+v", got)
	}
	if len(keys.signed) != 1 || keys.signed[0] != (transit.KeyVersion{Name: keyName, Version: 3}) {
		t.Errorf("signed with %v; want exactly one signature pinned to the version whose public key was checked", keys.signed)
	}
	for name, b := range map[string]presentation.Binding{
		"another nonce":    {Nonce: "challenge-of-someone-else1", Audience: audience, Now: now},
		"another audience": {Nonce: nonce, Audience: "https://other.zone-b.test", Now: now},
	} {
		if got := judge(t, vp, b); got.Status != if03.StatusFailed || got.ReasonCode != if03.CodeInvalid {
			t.Errorf("%s: verdict %+v", name, got)
		}
	}
	// As the verifier's own library reads it: the key binding is the wallet key's.
	p, err := sdjwt.Parse(vp)
	if err != nil {
		t.Fatal(err)
	}
	trusted := if03.Issuers{verificationtest.CredentialIssuer: {verificationtest.CredentialKid: &sdjwtfixture.TestIssuerKey().PublicKey}}
	v, err := sdjwt.Verify(p, trusted, map[string]bool{verificationtest.CredentialVCT: true}, sdjwt.Expect{Nonce: nonce, Audience: audience, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if bound, err := v.Holder.PublicKey(); err != nil || !bound.Equal(&keys.key.PublicKey) {
		t.Errorf("cnf %+v is not the wallet key: %v", v.Holder, err)
	}
}

func TestTheHolderRefusesWhatItCannotPresent(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	keys := newKeys(t)
	credential := issue(t, &keys.key.PublicKey, sdjwtfixture.IssueOptions{IssuedAt: now})
	path := writeCredential(t, dir, credential)
	other := issue(t, &sdjwtfixture.TestHolderKey().PublicKey, sdjwtfixture.IssueOptions{IssuedAt: now})
	expired := issue(t, &keys.key.PublicKey, sdjwtfixture.IssueOptions{IssuedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour)})
	presented, err := sdjwtfixture.Present(t.Context(), credential, keys.key, nonce, audience, now)
	if err != nil {
		t.Fatal(err)
	}
	// A credential that a verifier reads but that leaves no room for the key binding.
	large := issue(t, &keys.key.PublicKey, sdjwtfixture.IssueOptions{IssuedAt: now,
		Claims: []sdjwtfixture.Claim{{Name: "note", Value: strings.Repeat("n", (sdjwt.MaxLength-120-len(credential))*3/4)}}})
	if len(large) >= sdjwt.MaxLength || len(large) < sdjwt.MaxLength-300 {
		t.Fatalf("the large credential is %d bytes; it must be just under %d", len(large), sdjwt.MaxLength)
	}
	file := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	query := func(format string) json.RawMessage {
		raw, _ := json.Marshal(map[string]any{"credentials": []map[string]any{{"id": "c", "format": format,
			"meta": map[string]any{"vct_values": []string{verificationtest.CredentialVCT}}}}})
		return raw
	}
	asked := request(verificationtest.CredentialVCT)

	type call struct {
		holder transitholder.Holder
		req    oid4vp.Request
		want   error
	}
	with := func(edit func(*transitholder.Holder, *fakeKeys)) transitholder.Holder {
		k := newKeys(t)
		k.key = keys.key
		h := transitholder.Holder{CredentialFile: path, Key: keyName, Keys: k, Now: func() time.Time { return now }}
		edit(&h, k)
		return h
	}
	same := func(*transitholder.Holder, *fakeKeys) {}
	// The base of every case below presents: each refusal is its one change.
	for name, req := range map[string]oid4vp.Request{"asked": asked,
		"the query form": {ClientID: audience, Nonce: nonce, DCQL: query(sdjwt.TypIssuer)}} {
		if vp, err := with(same).Present(t.Context(), req); err != nil || vp == "" {
			t.Fatalf("the base, %s: %v", name, err)
		}
	}
	// Refused before OpenBao is asked anything: neither read nor signed.
	beforeOpenBao := map[string]bool{"no room for the key binding": true, "no nonce": true}
	var errs []error
	for name, c := range map[string]call{
		"no credential file":   {with(func(h *transitholder.Holder, _ *fakeKeys) { h.CredentialFile = filepath.Join(dir, "absent") }), asked, transitholder.ErrMaterial},
		"no path":              {with(func(h *transitholder.Holder, _ *fakeKeys) { h.CredentialFile = "" }), asked, transitholder.ErrMaterial},
		"a directory":          {with(func(h *transitholder.Holder, _ *fakeKeys) { h.CredentialFile = dir }), asked, transitholder.ErrMaterial},
		"malformed credential": {with(func(h *transitholder.Holder, _ *fakeKeys) { h.CredentialFile = file("malformed", "a.b.c~") }), asked, transitholder.ErrMaterial},
		"a presentation":       {with(func(h *transitholder.Holder, _ *fakeKeys) { h.CredentialFile = file("presented", presented) }), asked, transitholder.ErrMaterial},
		"a file past the bound": {with(func(h *transitholder.Holder, _ *fakeKeys) {
			h.CredentialFile = file("oversized", strings.Repeat("a", sdjwt.MaxLength+1))
		}), asked, transitholder.ErrMaterial},
		"expired credential":          {with(func(h *transitholder.Holder, _ *fakeKeys) { h.CredentialFile = file("expired", expired) }), asked, transitholder.ErrMaterial},
		"no room for the key binding": {with(func(h *transitholder.Holder, _ *fakeKeys) { h.CredentialFile = file("large", large) }), asked, transitholder.ErrMaterial},
		"cnf names another key":       {with(func(h *transitholder.Holder, _ *fakeKeys) { h.CredentialFile = file("other", other) }), asked, transitholder.ErrMaterial},
		"the wallet key was rotated": {with(func(_ *transitholder.Holder, k *fakeKeys) {
			k.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			k.version = 4
		}), asked, transitholder.ErrMaterial},
		"another vct":         {with(same), request("https://facis.example/credentials/visitor"), transitholder.ErrNotAsked},
		"another format":      {with(same), oid4vp.Request{ClientID: audience, Nonce: nonce, DCQL: query("mso_mdoc")}, transitholder.ErrNotAsked},
		"no nonce":            {with(same), oid4vp.Request{ClientID: audience, DCQL: query(sdjwt.TypIssuer)}, transitholder.ErrNotAsked},
		"no query":            {with(same), oid4vp.Request{ClientID: audience, Nonce: nonce}, transitholder.ErrNotAsked},
		"no keys":             {with(func(h *transitholder.Holder, _ *fakeKeys) { h.Keys = nil }), asked, transitholder.ErrKey},
		"another key name":    {with(func(h *transitholder.Holder, _ *fakeKeys) { h.Key = "wallet-other" }), asked, transitholder.ErrKey},
		"OpenBao unreachable": {with(func(_ *transitholder.Holder, k *fakeKeys) { k.latestErr = errors.New("dial tcp: " + credential) }), asked, transitholder.ErrKey},
		"signing fails": {with(func(_ *transitholder.Holder, k *fakeKeys) {
			k.signErr = &transit.StatusError{Op: "sign", Status: http.StatusForbidden}
		}), asked, transitholder.ErrKey},
		"signed with other key": {with(func(_ *transitholder.Holder, k *fakeKeys) { k.signer = sdjwtfixture.TestOtherIssuerKey() }), asked, transitholder.ErrKey},
	} {
		vp, err := c.holder.Present(t.Context(), c.req)
		if !errors.Is(err, c.want) || vp != "" {
			t.Errorf("%s: got %q, %v; want %v", name, vp, err, c.want)
			continue
		}
		if k, ok := c.holder.Keys.(*fakeKeys); ok && (c.want == transitholder.ErrNotAsked || beforeOpenBao[name]) && (k.read != 0 || len(k.signed) != 0) {
			t.Errorf("%s: OpenBao was asked (%d reads, %d signatures) for a presentation refused before it", name, k.read, len(k.signed))
		}
		errs = append(errs, err)
	}
	for _, err := range errs {
		if text := err.Error(); strings.Contains(text, dir) || strings.Contains(text, credential[:40]) || strings.Contains(text, keyName) {
			t.Errorf("the refusal repeats a path, the credential or the key: %v", err)
		}
	}
	if _, err := (transitholder.Holder{}).Present(t.Context(), asked); !errors.Is(err, transitholder.ErrMaterial) {
		t.Errorf("the zero holder: %v", err)
	}
}

func TestTheHolderReadsItsMaterialAtEveryPresentationAndStopsWithItsContext(t *testing.T) {
	now := time.Now()
	keys := newKeys(t)
	dir := t.TempDir()
	h := transitholder.Holder{CredentialFile: writeCredential(t, dir, issue(t, &keys.key.PublicKey, sdjwtfixture.IssueOptions{IssuedAt: now})),
		Key: keyName, Keys: keys, Now: func() time.Time { return now }}
	if _, err := h.Present(t.Context(), request(verificationtest.CredentialVCT)); err != nil {
		t.Fatal(err)
	}
	// A credential issued again for another key is refused at the next presentation, with no restart.
	writeCredential(t, dir, issue(t, &sdjwtfixture.TestHolderKey().PublicKey, sdjwtfixture.IssueOptions{IssuedAt: now}))
	if _, err := h.Present(t.Context(), request(verificationtest.CredentialVCT)); !errors.Is(err, transitholder.ErrMaterial) {
		t.Errorf("after the credential was replaced: %v", err)
	}
	writeCredential(t, dir, issue(t, &keys.key.PublicKey, sdjwtfixture.IssueOptions{IssuedAt: now}))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := h.Present(ctx, request(verificationtest.CredentialVCT)); !errors.Is(err, transitholder.ErrKey) || !errors.Is(err, context.Canceled) {
		t.Errorf("with its context ended: %v", err)
	}
}

// TestAgainstOpenBao runs the holder against a real OpenBao when TRANSIT_TEST_ADDR and
// TRANSIT_TEST_TOKEN are set (for example `bao server -dev`), and skips otherwise. It enables a
// transit engine of its own at ocm/<random>, creates the key there as the wallet's key Job does
// (ecdsa-p256, not exportable), and removes the engine at the end.
func TestAgainstOpenBao(t *testing.T) {
	addr, token := os.Getenv("TRANSIT_TEST_ADDR"), os.Getenv("TRANSIT_TEST_TOKEN")
	if addr == "" || token == "" {
		t.Skip("TRANSIT_TEST_ADDR and TRANSIT_TEST_TOKEN not set")
	}
	suffix := make([]byte, 6)
	_, _ = rand.Read(suffix)
	mount := "ocm/test-" + hex.EncodeToString(suffix)
	raw := func(method, path, body string) int {
		req, _ := http.NewRequest(method, strings.TrimSuffix(addr, "/")+path, strings.NewReader(body))
		req.Header.Set("X-Vault-Token", token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: request failed", method, path)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if s := raw(http.MethodPost, "/v1/sys/mounts/"+mount, `{"type":"transit"}`); s != http.StatusNoContent {
		t.Fatalf("enabling transit at the test mount: status %d", s)
	}
	t.Cleanup(func() { raw(http.MethodDelete, "/v1/sys/mounts/"+mount, "") })
	bao, err := transit.New(transit.Config{Addr: addr, TransitMount: mount,
		Token: func(context.Context) (string, error) { return token, nil }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	v1, err := bao.EnsureKey(ctx, keyName)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := bao.PublicKey(ctx, v1)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	h := transitholder.Holder{CredentialFile: writeCredential(t, t.TempDir(), issue(t, pub, sdjwtfixture.IssueOptions{IssuedAt: now})),
		Key: keyName, Keys: bao, Now: func() time.Time { return now }}
	vp, err := h.Present(ctx, request(verificationtest.CredentialVCT))
	if err != nil {
		t.Fatal(err)
	}
	if got := judge(t, vp, presentation.Binding{Nonce: nonce, Audience: audience, Now: now}); got.Status != if03.StatusVerified {
		t.Fatalf("verdict %+v", got)
	}
	// After a rotation the latest version is another key: the credential bound to the first is
	// refused until it is issued again.
	if _, err := bao.Rotate(ctx, keyName); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Present(ctx, request(verificationtest.CredentialVCT)); !errors.Is(err, transitholder.ErrMaterial) {
		t.Errorf("after a rotation: %v", err)
	}
}
