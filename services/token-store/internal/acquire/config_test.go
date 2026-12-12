package acquire

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/if03"
)

func writePEM(t *testing.T, dir, name, typ string, der []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadConfigBuildsRoutesWhoseFixtureOutcomesVerify(t *testing.T) {
	dir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	priv, _ := x509.MarshalECPrivateKey(key)
	cfg := map[string]any{
		"signing_key":           "token-store",
		"connector_signing_key": "connector",
		"trusted_issuers":       []any{map[string]any{"issuer": vpIssuer, "kid": vpKid, "public_key_file": writePEM(t, dir, "pub.pem", "PUBLIC KEY", pub)}},
		"routes": []any{map[string]any{
			"name": "zone-b-api", "peer_zone": "zone-b", "audience": audience, "connector_url": "https://connector.zone-b.test/",
			"client_id": clientID, "client_secret_file": filepath.Join(dir, "secret"),
			"fixture_outcomes": map[string]any{"issuer": vpIssuer, "kid": vpKid, "private_key_file": writePEM(t, dir, "key.pem", "EC PRIVATE KEY", priv), "role": vpRole},
		}},
	}
	raw, _ := json.Marshal(cfg)
	path := filepath.Join(dir, "acquire.json")
	_ = os.WriteFile(path, raw, 0o600)
	got, err := LoadConfig(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.KVPrefix != KVPrefix {
		t.Fatal("legacy KV prefix changed")
	}
	cfg["kv_prefix"] = "ztd/example/upstream"
	raw, _ = json.Marshal(cfg)
	_ = os.WriteFile(path, raw, 0o600)
	isolated, err := LoadConfig(path, nil)
	if err != nil || isolated.KVPrefix != "ztd/example/upstream" {
		t.Fatal("isolated KV prefix not loaded")
	}
	for _, invalid := range []string{"/root", "root/", "../escape", "root//child", "root/%2fescape", "root?query", strings.Repeat("x", 257)} {
		cfg["kv_prefix"] = invalid
		raw, _ = json.Marshal(cfg)
		_ = os.WriteFile(path, raw, 0o600)
		if _, err := LoadConfig(path, nil); err == nil {
			t.Error("unsafe KV prefix accepted")
		}
	}
	r, ok := got.Routes["zone-b-api"]
	if !ok || got.SigningKey != "token-store" || r.Outcomes == nil {
		t.Fatalf("loaded %+v", got)
	}
	ch := Challenge{Value: strings.Repeat("c", 43), ClientID: clientID, Audience: audience}
	seen := map[string]bool{}
	for range 2 {
		jws, err := r.Outcomes.Outcome(t.Context(), ch)
		if err != nil {
			t.Fatal(err)
		}
		o, err := if03.Verify(jws, got.Trusted, if03.Expect{ClientID: clientID, Challenge: ch.Value, Audience: audience}, time.Now())
		if err != nil {
			t.Fatalf("fixture outcome refused: %v", err)
		}
		if v := o.ExpiresAt.Sub(o.VerifiedAt); v < 60*time.Second || v > 120*time.Second {
			t.Errorf("validity %v", v)
		}
		seen[o.OutcomeID] = true
	}
	if len(seen) != 2 {
		t.Error("the fixture reused an outcome_id")
	}

	// Unknown members and missing fields are refused.
	for _, bad := range []struct{ raw, reason string }{{`{"signing_key":"k","extra":1}`, `unknown field "extra"`}, {`{"trusted_issuers":[]}`, "signing_key is required"}, {`{"signing_key":"k"}`, "at least one trusted issuer"}} {
		_ = os.WriteFile(path, []byte(bad.raw), 0o600)
		if _, err := LoadConfig(path, nil); err == nil || !strings.Contains(err.Error(), bad.reason) {
			t.Errorf("wrong refusal for %s: %v", bad.raw, err)
		}
	}
}

func TestLoadConfigBuildsTheSubstitutionRoutes(t *testing.T) {
	dir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	issuers := []any{map[string]any{"issuer": vpIssuer, "kid": vpKid, "public_key_file": writePEM(t, dir, "pub.pem", "PUBLIC KEY", pub)}}
	route := func(name, tenant string, extra map[string]any) map[string]any {
		r := map[string]any{"name": name, "peer_zone": "zone-b", "audience": audience, "tenant": tenant,
			"connector_url": "https://connector.zone-b.test", "client_id": clientID, "client_secret_file": filepath.Join(dir, "secret")}
		for k, v := range extra {
			r[k] = v
		}
		return r
	}
	sub := map[string]any{"callers": []string{"spiffe://zone-a.test/ns/ztd-mgmt/sa/guard"}, "methods": []string{"GET"},
		"target_prefix": audience + "/v1"}
	load := func(routes ...any) (Loaded, error) {
		raw, _ := json.Marshal(map[string]any{"signing_key": "k", "connector_signing_key": "issuer", "trusted_issuers": issuers, "routes": routes})
		path := filepath.Join(dir, "acquire.json")
		_ = os.WriteFile(path, raw, 0o600)
		return LoadConfig(path, nil)
	}
	got, err := load(route("a", "", sub), route("cli-only", "t1", nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Substitution) != 1 || got.Substitution[0].TargetPrefix != audience+"/v1" || got.Substitution[0].Tenant != "" {
		t.Fatalf("substitution routes %+v", got.Substitution)
	}
	if r, ok := got.For("zone-b", audience, "t1"); !ok || r.Name != "cli-only" {
		t.Errorf("For: %+v %v", r, ok)
	}
	for name, routes := range map[string][]any{
		"same route key":           {route("a", "", sub), route("b", "", nil)},
		"methods without callers":  {route("a", "", map[string]any{"methods": []string{"GET"}})},
		"caller not a SPIFFE ID":   {route("a", "", map[string]any{"callers": []string{"guard"}, "methods": []string{"GET"}, "target_prefix": audience})},
		"target prefix with dots":  {route("a", "", map[string]any{"callers": sub["callers"], "methods": []string{"GET"}, "target_prefix": audience + "/v1/../x"})},
		"callers without a method": {route("a", "", map[string]any{"callers": sub["callers"], "target_prefix": audience})},
	} {
		if _, err := load(routes...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadConfigRefusesSharedSigningKey(t *testing.T) {
	dir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	cfg := map[string]any{"signing_key": "shared", "trusted_issuers": []any{map[string]any{"issuer": vpIssuer, "kid": vpKid, "public_key_file": writePEM(t, dir, "public.pem", "PUBLIC KEY", pub)}}}
	p := filepath.Join(dir, "acquire.json")
	for _, issuer := range []string{"", "distinct", "shared"} {
		cfg["connector_signing_key"] = issuer
		raw, _ := json.Marshal(cfg)
		if err := os.WriteFile(p, raw, 0600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadConfig(p, nil)
		if issuer == "shared" {
			if err == nil || !strings.Contains(err.Error(), "connector_signing_key") {
				t.Fatal("shared key name not refused")
			}
		} else if err != nil {
			t.Fatalf("optional/distinct key name refused: %v", err)
		}
	}
}

// A key name transit would refuse is refused when the configuration is read, with the rule in the
// message, so a bad name is a usage error at start rather than an outage retried forever.
func TestLoadConfigRefusesABadKeyName(t *testing.T) {
	dir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	issuers := []any{map[string]any{"issuer": vpIssuer, "kid": vpKid, "public_key_file": writePEM(t, dir, "pub.pem", "PUBLIC KEY", pub)}}
	load := func(signing, connector string) error {
		cfg := map[string]any{"signing_key": signing, "trusted_issuers": issuers}
		if connector != "" {
			cfg["connector_signing_key"] = connector
		}
		raw, _ := json.Marshal(cfg)
		path := filepath.Join(dir, "acquire.json")
		_ = os.WriteFile(path, raw, 0o600)
		_, err := LoadConfig(path, nil)
		return err
	}
	if err := load("ztd-token_store.1", ""); err != nil {
		t.Fatalf("a valid name refused: %v", err)
	}
	for _, bad := range []string{"bad/name", "with space", "k:v1", "key\n", "..", strings.Repeat("k", 129)} {
		if err := load(bad, ""); err == nil || !strings.Contains(err.Error(), "transit key name") {
			t.Errorf("signing_key %q: %v", bad, err)
		}
		if err := load("good", bad); err == nil || !strings.Contains(err.Error(), "transit key name") {
			t.Errorf("connector_signing_key %q: %v", bad, err)
		}
	}
}

// Whether a route's token is renewed without a person is decided here: a route is given an outcome
// source only by one of the two blocks. One that names neither, or names them as null, is loaded
// with none, which is what the renewal worker reads as not eligible.
func TestARouteThatNamesNoOutcomeSourceIsLoadedWithNone(t *testing.T) {
	dir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	path := filepath.Join(dir, "acquire.json")
	for name, extra := range map[string]map[string]any{
		"neither block":       {},
		"both blocks null":    {"fixture_outcomes": nil, "verification_outcomes": nil},
		"the hook block null": {"verification_outcomes": nil},
	} {
		t.Run(name, func(t *testing.T) {
			route := map[string]any{
				"name": "zone-b-api", "peer_zone": "zone-b", "audience": audience, "connector_url": "https://connector.zone-b.test/",
				"client_id": clientID, "client_secret_file": filepath.Join(dir, "secret"),
			}
			for k, v := range extra {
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
			got, err := LoadConfig(path, nil)
			if err != nil {
				t.Fatal(err)
			}
			if r, ok := got.Routes["zone-b-api"]; !ok || r.Outcomes != nil {
				t.Errorf("loaded %v with outcome source %v; want the route with none", ok, r.Outcomes)
			}
		})
	}
}
