package acquire

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/if03"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/sdjwt"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/sdjwt/sdjwtfixture"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/transit"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/verificationclient"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/verificationclient/transitholder"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/verificationtest"
)

func TestLoadConfigBuildsARouteWhoseOutcomesComeFromAPresentation(t *testing.T) {
	dir := t.TempDir()
	verifierKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	verifier := verificationtest.Start(t, verificationtest.Options{Issuer: vpIssuer, Kid: vpKid, Key: verifierKey,
		Policy: verificationtest.Policy(&verificationtest.Status{})})
	pub, _ := x509.MarshalPKIXPublicKey(&verifierKey.PublicKey)
	holderKey, _ := x509.MarshalECPrivateKey(sdjwtfixture.TestHolderKey())
	otherKey, _ := x509.MarshalECPrivateKey(verifierKey)
	credentialFile := filepath.Join(dir, "holder-credential.sd-jwt")
	if err := os.WriteFile(credentialFile, []byte(verificationtest.Credential(t, vpRole, vpEntitle, time.Now())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	holderKeyFile := writePEM(t, dir, "holder-key.pem", "EC PRIVATE KEY", holderKey)
	fixtureKeyFile := writePEM(t, dir, "fixture-key.pem", "EC PRIVATE KEY", otherKey)

	path := filepath.Join(dir, "acquire.json")
	load := func(outcomes map[string]any) (Loaded, error) {
		route := map[string]any{
			"name": "zone-b-api", "peer_zone": "zone-b", "audience": audience, "connector_url": "https://connector.zone-b.test/",
			"client_id": clientID, "client_secret_file": filepath.Join(dir, "secret"),
		}
		for k, v := range outcomes {
			route[k] = v
		}
		raw, _ := json.Marshal(map[string]any{
			"signing_key":     "token-store",
			"trusted_issuers": []any{map[string]any{"issuer": vpIssuer, "kid": vpKid, "public_key_file": writePEM(t, dir, "pub.pem", "PUBLIC KEY", pub)}},
			"routes":          []any{route},
		})
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadConfig(path, nil)
	}
	holder := func() map[string]any {
		return map[string]any{"kind": "file", "credential_file": credentialFile, "key_file": holderKeyFile}
	}
	block := func(edit func(map[string]any)) map[string]any {
		b := map[string]any{"url": verifier.URL + "/", "timeout_seconds": 3, "holder": holder()}
		if edit != nil {
			edit(b)
		}
		return map[string]any{"verification_outcomes": b}
	}
	withHolder := func(edit func(map[string]any)) map[string]any {
		return block(func(b map[string]any) {
			h := holder()
			edit(h)
			b["holder"] = h
		})
	}
	// A challenge of its own for every call: one that got no presentation leaves its request open.
	var ch Challenge
	outcome := func(l Loaded) (string, error) {
		ch = Challenge{Value: "challenge-" + randHex(16), ClientID: clientID, Audience: audience, ExpiresAt: time.Now().Add(2 * time.Minute)}
		return l.Routes["zone-b-api"].Outcomes.Outcome(t.Context(), ch)
	}

	got, err := load(block(nil))
	if err != nil {
		t.Fatal(err)
	}
	jws, err := outcome(got)
	if err != nil {
		t.Fatal(err)
	}
	o, err := if03.Verify(jws, got.Trusted, if03.Expect{ClientID: clientID, Challenge: ch.Value, Audience: audience}, time.Now())
	if err != nil || o.Claims.Role != vpRole || o.Claims.Entitlement != vpEntitle {
		t.Fatalf("outcome %+v refused: %v", o, err)
	}
	client := got.Routes["zone-b-api"].Outcomes.(*verificationclient.Client)
	if client.Timeout != 3*time.Second || client.BaseURL != verifier.URL {
		t.Errorf("client built with timeout %s and url %q", client.Timeout, client.BaseURL)
	}
	for name, seconds := range map[string]any{"absent": nil, "zero": 0, "the least": 1, "the most": int(verificationclient.MaxTimeout / time.Second)} {
		l, err := load(block(func(b map[string]any) {
			if seconds == nil {
				delete(b, "timeout_seconds")
			} else {
				b["timeout_seconds"] = seconds
			}
		}))
		if err != nil {
			t.Errorf("timeout_seconds %s: %v", name, err)
			continue
		}
		if _, err := outcome(l); err != nil {
			t.Errorf("timeout_seconds %s: the route yields no outcome: %v", name, err)
		}
	}

	// The holder's files are read when it presents, not when the routes are: a command that only
	// reads the routes needs neither, and a missing file is that presentation's failure.
	absent, err := load(withHolder(func(h map[string]any) { h["credential_file"] = filepath.Join(dir, "absent") }))
	if err != nil {
		t.Fatalf("a route whose credential file is not there yet: %v", err)
	}
	if _, err := outcome(absent); !errors.Is(err, verificationclient.ErrHolder) || verificationclient.Stage(err) != "holder" {
		t.Errorf("presenting without the file: %v", err)
	}
	wrongKey, err := load(withHolder(func(h map[string]any) { h["key_file"] = fixtureKeyFile }))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := outcome(wrongKey); !errors.Is(err, verificationclient.ErrHolder) {
		t.Errorf("presenting with a key the credential does not name: %v", err)
	}

	for name, c := range map[string]struct {
		outcomes map[string]any
		reason   string
	}{
		"both outcome sources": {func() map[string]any {
			b := block(nil)
			b["fixture_outcomes"] = map[string]any{"issuer": vpIssuer, "kid": vpKid, "private_key_file": fixtureKeyFile, "role": vpRole}
			return b
		}(), "exclude each other"},
		"relative url":                {block(func(b map[string]any) { b["url"] = "verification.zone-b" }), "absolute http(s) url"},
		"url with credentials":        {block(func(b map[string]any) { b["url"] = "https://user:pass@verification.zone-b.test" }), "absolute http(s) url"},
		"url with a bare query":       {block(func(b map[string]any) { b["url"] = "https://verification.zone-b.test/?" }), "without query or fragment"},
		"url with a fragment":         {block(func(b map[string]any) { b["url"] = "https://verification.zone-b.test/#x" }), "without query or fragment"},
		"timeout past the bound":      {block(func(b map[string]any) { b["timeout_seconds"] = int(verificationclient.MaxTimeout/time.Second) + 1 }), "timeout_seconds of 1 to"},
		"negative timeout":            {block(func(b map[string]any) { b["timeout_seconds"] = -1 }), "timeout_seconds of 1 to"},
		"timeout that would wrap":     {block(func(b map[string]any) { b["timeout_seconds"] = 18446744074 }), ""},
		"timeout that wraps negative": {block(func(b map[string]any) { b["timeout_seconds"] = 9223372037 }), ""},
		"no holder":                   {block(func(b map[string]any) { delete(b, "holder") }), `holder of kind "file"`},
		"holder of another kind":      {withHolder(func(h map[string]any) { h["kind"] = "wallet" }), `holder of kind "file"`},
		"holder without a kind":       {withHolder(func(h map[string]any) { delete(h, "kind") }), `holder of kind "file"`},
		"no credential file":          {withHolder(func(h map[string]any) { delete(h, "credential_file") }), "credential_file and key_file"},
		"no key file":                 {withHolder(func(h map[string]any) { h["key_file"] = "" }), "credential_file and key_file"},
		"unknown member":              {block(func(b map[string]any) { b["wallet"] = "ocm" }), `unknown field "wallet"`},
		"unknown holder member":       {withHolder(func(h map[string]any) { h["pin"] = "1234" }), `unknown field "pin"`},
	} {
		_, err := load(c.outcomes)
		if err == nil || !strings.Contains(err.Error(), c.reason) {
			t.Errorf("%s: got %v; want a refusal naming %q", name, err, c.reason)
			continue
		}
		if strings.Contains(err.Error(), dir) || strings.Contains(err.Error(), "pass@") || strings.Contains(err.Error(), "1234") {
			t.Errorf("%s: the refusal repeats a path or a credential: %v", name, err)
		}
	}
}

// memKeys is a transit key in memory, behind the holder's interface: what an OpenBao engine gives
// a holder of kind "transit", without one.
type memKeys struct{ key *ecdsa.PrivateKey }

func (m memKeys) LatestPublicKey(_ context.Context, name string) (transit.KeyVersion, *ecdsa.PublicKey, error) {
	return transit.KeyVersion{Name: name, Version: 1}, &m.key.PublicKey, nil
}

func (m memKeys) Sign(_ context.Context, _ transit.KeyVersion, in []byte) ([]byte, error) {
	return sdjwtfixture.SignES256(m.key, in)
}

func TestLoadConfigBuildsATransitHolder(t *testing.T) {
	dir := t.TempDir()
	verifierKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	walletKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	verifier := verificationtest.Start(t, verificationtest.Options{Issuer: vpIssuer, Kid: vpKid, Key: verifierKey,
		Policy: verificationtest.Policy(&verificationtest.Status{})})
	pub, _ := x509.MarshalPKIXPublicKey(&verifierKey.PublicKey)
	holderKey, _ := x509.MarshalECPrivateKey(sdjwtfixture.TestHolderKey())
	issued, err := sdjwtfixture.Issue(t.Context(), sdjwtfixture.IssueOptions{
		IssuerKey: sdjwtfixture.TestIssuerKey(), Kid: verificationtest.CredentialKid, Issuer: verificationtest.CredentialIssuer,
		VCT: verificationtest.CredentialVCT, JTI: "urn:uuid:00000000-0000-4000-8000-0000000000aa",
		Claims: []sdjwtfixture.Claim{{Name: "role", Value: vpRole}, {Name: "entitlement", Value: vpEntitle}}, Disclosable: []string{"role", "entitlement"},
		Holder: &walletKey.PublicKey, IssuedAt: time.Now(),
		Status: &sdjwt.StatusRef{URI: "https://status.fixture.invalid/lists/participant.jwt", Index: 42},
	})
	if err != nil {
		t.Fatal(err)
	}
	credentialFile := filepath.Join(dir, "holder-credential.sd-jwt")
	if err := os.WriteFile(credentialFile, []byte(issued.SDJWT+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	holderKeyFile := writePEM(t, dir, "holder-key.pem", "EC PRIVATE KEY", holderKey)
	publicKeyFile := writePEM(t, dir, "pub.pem", "PUBLIC KEY", pub)

	var mounts []string
	open := func(mount string) (transitholder.Keys, error) {
		mounts = append(mounts, mount)
		return memKeys{key: walletKey}, nil
	}
	path := filepath.Join(dir, "acquire.json")
	load := func(holder map[string]any, keys TransitKeys) (Loaded, error) {
		raw, _ := json.Marshal(map[string]any{
			"signing_key":           "token-store",
			"connector_signing_key": "connector",
			"trusted_issuers":       []any{map[string]any{"issuer": vpIssuer, "kid": vpKid, "public_key_file": publicKeyFile}},
			"routes": []any{map[string]any{
				"name": "zone-b-api", "peer_zone": "zone-b", "audience": audience, "connector_url": "https://connector.zone-b.test/",
				"client_id": clientID, "client_secret_file": filepath.Join(dir, "secret"),
				"verification_outcomes": map[string]any{"url": verifier.URL, "holder": holder},
			}},
		})
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadConfig(path, keys)
	}
	holder := func(edit func(map[string]any)) map[string]any {
		h := map[string]any{"kind": "transit", "credential_file": credentialFile, "transit_mount": "ocm/acme", "transit_key": "wallet-acme"}
		if edit != nil {
			edit(h)
		}
		return h
	}

	got, err := load(holder(nil), open)
	if err != nil {
		t.Fatal(err)
	}
	if len(mounts) != 1 || mounts[0] != "ocm/acme" {
		t.Errorf("the OpenBao client was opened for mounts %v", mounts)
	}
	client := got.Routes["zone-b-api"].Outcomes.(*verificationclient.Client)
	if h, ok := client.Holder.(transitholder.Holder); !ok || h.CredentialFile != credentialFile || h.Key != "wallet-acme" || h.Keys == nil {
		t.Fatalf("holder %#v", client.Holder)
	}
	ch := Challenge{Value: "challenge-" + randHex(16), ClientID: clientID, Audience: audience, ExpiresAt: time.Now().Add(2 * time.Minute)}
	jws, err := client.Outcome(t.Context(), ch)
	if err != nil {
		t.Fatal(err)
	}
	o, err := if03.Verify(jws, got.Trusted, if03.Expect{ClientID: clientID, Challenge: ch.Value, Audience: audience}, time.Now())
	if err != nil || o.Claims.Role != vpRole || o.Claims.Entitlement != vpEntitle {
		t.Fatalf("outcome %+v refused: %v", o, err)
	}
	// Kind "file" is unchanged by the second kind.
	if _, err := load(map[string]any{"kind": "file", "credential_file": credentialFile, "key_file": holderKeyFile}, nil); err != nil {
		t.Errorf("a holder of kind file: %v", err)
	}

	// Read for its routes only (retire): the holder is accepted, and a presentation reaches no OpenBao.
	routesOnly, err := load(holder(nil), RoutesOnly)
	if err != nil {
		t.Fatalf("routes only: %v", err)
	}
	ro := routesOnly.Routes["zone-b-api"].Outcomes.(*verificationclient.Client)
	if _, err := ro.Outcome(t.Context(), Challenge{Value: "challenge-" + randHex(16), ClientID: clientID, Audience: audience, ExpiresAt: time.Now().Add(2 * time.Minute)}); !errors.Is(err, verificationclient.ErrHolder) {
		t.Errorf("a routes-only holder presented: %v", err)
	}

	failing := func(string) (transitholder.Keys, error) { return nil, errors.New("transit: invalid mount " + dir) }
	for name, c := range map[string]struct {
		holder map[string]any
		keys   TransitKeys
		reason string
	}{
		"no credential file":         {holder(func(h map[string]any) { delete(h, "credential_file") }), open, "credential_file, transit_mount and transit_key"},
		"no mount":                   {holder(func(h map[string]any) { h["transit_mount"] = "" }), open, "credential_file, transit_mount and transit_key"},
		"no key":                     {holder(func(h map[string]any) { delete(h, "transit_key") }), open, "credential_file, transit_mount and transit_key"},
		"transit with a key file":    {holder(func(h map[string]any) { h["key_file"] = holderKeyFile }), open, "no key_file"},
		"file with a mount":          {map[string]any{"kind": "file", "credential_file": credentialFile, "key_file": holderKeyFile, "transit_mount": "ocm/acme"}, open, "neither transit_mount nor transit_key"},
		"file with a transit key":    {map[string]any{"kind": "file", "credential_file": credentialFile, "key_file": holderKeyFile, "transit_key": "wallet-acme"}, open, "neither transit_mount nor transit_key"},
		"mount with a dot segment":   {holder(func(h map[string]any) { h["transit_mount"] = "ocm/../sys" }), open, "transit_mount must be a mount path"},
		"mount with a leading slash": {holder(func(h map[string]any) { h["transit_mount"] = "/ocm/acme" }), open, "transit_mount must be a mount path"},
		"mount with a query":         {holder(func(h map[string]any) { h["transit_mount"] = "ocm/acme?x=1" }), open, "transit_mount must be a mount path"},
		"key with a slash":           {holder(func(h map[string]any) { h["transit_key"] = "wallet/acme" }), open, "transit_key must be a transit key name"},
		"key of dots":                {holder(func(h map[string]any) { h["transit_key"] = ".." }), open, "transit_key must be a transit key name"},
		"the store's own key":        {holder(func(h map[string]any) { h["transit_mount"], h["transit_key"] = "transit", "token-store" }), open, "must not be the store's signing_key or connector_signing_key"},
		"the connector's key":        {holder(func(h map[string]any) { h["transit_mount"], h["transit_key"] = "transit", "connector" }), open, "must not be the store's signing_key or connector_signing_key"},
		"no OpenBao client":          {holder(nil), nil, "needs an OpenBao client"},
		"a client that fails":        {holder(nil), failing, "no OpenBao client for transit_mount"},
		"another kind":               {holder(func(h map[string]any) { h["kind"] = "ocm" }), open, `holder of kind "file" or "transit"`},
		"unknown holder member":      {holder(func(h map[string]any) { h["transit_role"] = "ztd" }), open, `unknown field "transit_role"`},
	} {
		_, err := load(c.holder, c.keys)
		if err == nil || !strings.Contains(err.Error(), c.reason) {
			t.Errorf("%s: got %v; want a refusal naming %q", name, err, c.reason)
			continue
		}
		if strings.Contains(err.Error(), dir) || strings.Contains(err.Error(), "ocm/acme") || strings.Contains(err.Error(), "../sys") {
			t.Errorf("%s: the refusal repeats a path or a configured value: %v", name, err)
		}
	}
}
