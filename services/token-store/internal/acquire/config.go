package acquire

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/connectorclient"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/if03"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/if03/if03fixture"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/meshcaller"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/transit"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/verificationclient"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/verificationclient/fixtureholder"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/verificationclient/transitholder"
)

// Config is the acquisition configuration file (JSON). It holds file paths, never secrets.
type Config struct {
	// SigningKey is the store's transit key name (D9).
	SigningKey string `json:"signing_key"`
	// ConnectorSigningKey is an optional configuration cross-check; readiness compares key material.
	ConnectorSigningKey string `json:"connector_signing_key"`
	// KVPrefix confines stored tokens and orphan sweeps to one deployment. Empty retains the legacy prefix.
	KVPrefix string `json:"kv_prefix"`
	// TrustedIssuers are the IF-03 issuers whose outcomes the store accepts: the peer's verifier keys.
	TrustedIssuers []struct {
		Issuer        string `json:"issuer"`
		Kid           string `json:"kid"`
		PublicKeyFile string `json:"public_key_file"` // PEM "PUBLIC KEY", P-256
	} `json:"trusted_issuers"`
	Routes []struct {
		Name             string `json:"name"`
		PeerZone         string `json:"peer_zone"`
		Audience         string `json:"audience"`
		Tenant           string `json:"tenant"`
		ConnectorURL     string `json:"connector_url"`
		ClientID         string `json:"client_id"`
		ClientSecretFile string `json:"client_secret_file"`
		// Callers, Methods and TargetPrefix make the route substitutable (D7): the SPIFFE IDs
		// allowed to call /internal/substitute for it, the methods and the target URIs under the
		// prefix. A route without callers is acquired by the command line only.
		Callers      []string `json:"callers"`
		Methods      []string `json:"methods"`
		TargetPrefix string   `json:"target_prefix"`
		// FixtureOutcomes makes the route's outcomes come from a fixture signer (tests, demo).
		FixtureOutcomes *struct {
			Issuer          string `json:"issuer"`
			Kid             string `json:"kid"`
			PrivateKeyFile  string `json:"private_key_file"` // PEM "EC PRIVATE KEY" or "PRIVATE KEY", P-256
			Role            string `json:"role"`
			Entitlement     string `json:"entitlement"`
			ValiditySeconds int    `json:"validity_seconds"`
		} `json:"fixture_outcomes"`
		// VerificationOutcomes makes the route's outcomes come from the verification service: at
		// every acquisition and renewal a holder presents the credential and the service answers
		// with the signed outcome.
		VerificationOutcomes *struct {
			URL            string       `json:"url"`             // the verification service's base URL
			TimeoutSeconds int          `json:"timeout_seconds"` // 1 to 10; absent or zero means 5
			Holder         HolderConfig `json:"holder"`
		} `json:"verification_outcomes"`
	} `json:"routes"`
}

// HolderConfig is who presents for a route's verification_outcomes. Its kind selects the holder
// and the members it takes: "file" is the stand-in of fixtureholder, its credential and key read
// from two files at every presentation; "transit" is transitholder, its credential read from a
// file at every presentation and its key binding signed by a transit key that never leaves OpenBao.
type HolderConfig struct {
	Kind           string `json:"kind"`
	CredentialFile string `json:"credential_file"` // the SD-JWT VC to present, with its disclosures
	KeyFile        string `json:"key_file"`        // "file": PEM, P-256, the credential's holder key
	TransitMount   string `json:"transit_mount"`   // "transit": the engine holding the key, e.g. ocm/<tenant>
	TransitKey     string `json:"transit_key"`     // "transit": the key the credential's cnf names
}

// Loaded is a validated Config with its keys read.
type Loaded struct {
	SigningKey string
	KVPrefix   string
	Trusted    if03.Issuers
	Routes     map[string]Route
	// Substitution authorizes /internal/substitute: one meshcaller.Route per route with callers.
	Substitution meshcaller.Routes
}

// For is the route of (peer zone, audience, tenant); a route key names at most one route.
func (l Loaded) For(peerZone, audience, tenant string) (Route, bool) {
	for _, r := range l.Routes {
		if r.PeerZone == peerZone && r.Audience == audience && r.Tenant == tenant {
			return r, true
		}
	}
	return Route{}, false
}

// TransitKeys gives a holder of kind "transit" its OpenBao client: one for the transit engine at
// mount, reached as the store's own client is, with the same address and token source.
type TransitKeys func(mount string) (transitholder.Keys, error)

// OpenBaoKeys is the TransitKeys of the OpenBao at addr, reached with token.
func OpenBaoKeys(addr string, token transit.TokenSource) TransitKeys {
	return func(mount string) (transitholder.Keys, error) {
		c, err := transit.New(transit.Config{Addr: addr, TransitMount: mount, Token: token})
		if err != nil {
			return nil, err
		}
		return c, nil
	}
}

// RoutesOnly is the TransitKeys of a command that is given no OpenBao and never presents (retire):
// a holder of kind "transit" is checked and accepted as with OpenBaoKeys, and any presentation it
// were asked for would fail with no OpenBao reached. The commands that have an OpenBao client
// (acquire, keys, sweep-orphans, serve) use OpenBaoKeys, which asks OpenBao nothing until a
// presentation.
var RoutesOnly TransitKeys = func(string) (transitholder.Keys, error) { return noKeys{}, nil }

type noKeys struct{}

var errRoutesOnly = errors.New("acquisition config: read for its routes only; no OpenBao client")

func (noKeys) LatestPublicKey(context.Context, string) (transit.KeyVersion, *ecdsa.PublicKey, error) {
	return transit.KeyVersion{}, nil, errRoutesOnly
}

func (noKeys) Sign(context.Context, transit.KeyVersion, []byte) ([]byte, error) {
	return nil, errRoutesOnly
}

// LoadConfig reads and validates the configuration file. keys opens the OpenBao client of a holder
// of kind "transit"; nil refuses such a holder. Errors name the field, never a file's content.
func LoadConfig(path string, keys TransitKeys) (Loaded, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Loaded{}, fmt.Errorf("acquisition config: %w", err)
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Loaded{}, fmt.Errorf("acquisition config: %w", err)
	}
	if c.ConnectorSigningKey != "" && c.SigningKey == c.ConnectorSigningKey {
		return Loaded{}, errors.New("acquisition config: connector_signing_key must differ from signing_key when supplied")
	}
	if c.SigningKey == "" {
		return Loaded{}, errors.New("acquisition config: signing_key is required")
	}
	// A name transit would refuse is refused here, so a bad name stops the service at start with a
	// usage error rather than being retried as an outage.
	if err := transit.ValidName(c.SigningKey); err != nil {
		return Loaded{}, errors.New("acquisition config: signing_key must be a transit key name: 1-128 characters from A-Z, a-z, 0-9, '.', '_' and '-'")
	}
	if c.ConnectorSigningKey != "" && transit.ValidName(c.ConnectorSigningKey) != nil {
		return Loaded{}, errors.New("acquisition config: connector_signing_key must be a transit key name: 1-128 characters from A-Z, a-z, 0-9, '.', '_' and '-'")
	}
	if c.KVPrefix == "" {
		c.KVPrefix = KVPrefix
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*$`).MatchString(c.KVPrefix) || len(c.KVPrefix) > 256 {
		return Loaded{}, errors.New("acquisition config: kv_prefix must contain plain non-empty path segments")
	}
	out := Loaded{SigningKey: c.SigningKey, KVPrefix: c.KVPrefix, Trusted: if03.Issuers{}, Routes: map[string]Route{}}
	for _, ti := range c.TrustedIssuers {
		pub, err := readPublicKey(ti.PublicKeyFile)
		if ti.Issuer == "" || ti.Kid == "" || err != nil {
			return Loaded{}, fmt.Errorf("acquisition config: trusted issuer %q: issuer, kid and a P-256 public_key_file are required", ti.Issuer)
		}
		if out.Trusted[ti.Issuer] == nil {
			out.Trusted[ti.Issuer] = map[string]*ecdsa.PublicKey{}
		}
		out.Trusted[ti.Issuer][ti.Kid] = pub
	}
	if len(out.Trusted) == 0 {
		return Loaded{}, errors.New("acquisition config: at least one trusted issuer is required")
	}
	for _, r := range c.Routes {
		if r.Name == "" || r.PeerZone == "" || r.Audience == "" || r.ClientID == "" || r.ClientSecretFile == "" {
			return Loaded{}, fmt.Errorf("acquisition config: route %q: name, peer_zone, audience, client_id and client_secret_file are required", r.Name)
		}
		if _, err := connectorclient.BaseURL(r.ConnectorURL); err != nil {
			return Loaded{}, fmt.Errorf("acquisition config: route %q: connector_url must be an absolute http(s) URL", r.Name)
		}
		if _, dup := out.Routes[r.Name]; dup {
			return Loaded{}, fmt.Errorf("acquisition config: route %q defined twice", r.Name)
		}
		if _, dup := out.For(r.PeerZone, r.Audience, r.Tenant); dup {
			return Loaded{}, fmt.Errorf("acquisition config: route %q: another route has the same peer_zone, audience and tenant", r.Name)
		}
		if len(r.Callers) > 0 {
			out.Substitution = append(out.Substitution, meshcaller.Route{Callers: r.Callers, PeerZone: r.PeerZone,
				Audience: r.Audience, Tenant: r.Tenant, Methods: r.Methods, TargetPrefix: r.TargetPrefix})
			if _, err := meshcaller.NewRoutes(out.Substitution[len(out.Substitution)-1:]); err != nil {
				return Loaded{}, fmt.Errorf("acquisition config: route %q: %w", r.Name, err)
			}
		} else if len(r.Methods) > 0 || r.TargetPrefix != "" {
			return Loaded{}, fmt.Errorf("acquisition config: route %q: methods and target_prefix need callers", r.Name)
		}
		route := Route{Name: r.Name, PeerZone: r.PeerZone, Audience: r.Audience, Tenant: r.Tenant,
			ConnectorURL: r.ConnectorURL, ClientID: r.ClientID, ClientSecretFile: r.ClientSecretFile}
		if f := r.FixtureOutcomes; f != nil {
			key, err := if03fixture.ReadPrivateKey(f.PrivateKeyFile)
			if err != nil || f.Issuer == "" || f.Kid == "" || f.Role == "" {
				return Loaded{}, fmt.Errorf("acquisition config: route %q: fixture_outcomes needs issuer, kid, role and a P-256 private_key_file", r.Name)
			}
			v := time.Duration(f.ValiditySeconds) * time.Second
			if v != 0 && (v < 60*time.Second || v > 120*time.Second) {
				return Loaded{}, fmt.Errorf("acquisition config: route %q: validity_seconds must be 60 to 120", r.Name)
			}
			route.Outcomes = if03fixture.Fixture{Issuer: f.Issuer, Kid: f.Kid, Key: key, Validity: v,
				Claims: if03.Claims{Role: f.Role, Entitlement: f.Entitlement}}
		}
		if v := r.VerificationOutcomes; v != nil {
			if r.FixtureOutcomes != nil {
				return Loaded{}, fmt.Errorf("acquisition config: route %q: fixture_outcomes and verification_outcomes exclude each other", r.Name)
			}
			// The bound is checked on the number as written: converted to a duration first, a
			// large value would wrap into the range.
			maxSeconds := int(verificationclient.MaxTimeout / time.Second)
			base, err := connectorclient.BaseURL(v.URL)
			if err != nil || strings.Contains(v.URL, "?") || v.TimeoutSeconds < 0 || v.TimeoutSeconds > maxSeconds {
				return Loaded{}, fmt.Errorf("acquisition config: route %q: verification_outcomes needs an absolute http(s) url without query or fragment, and timeout_seconds of 1 to %d when set", r.Name, maxSeconds)
			}
			holder, err := loadHolder(r.Name, v.Holder, storeKeys{c.SigningKey, c.ConnectorSigningKey}, keys)
			if err != nil {
				return Loaded{}, err
			}
			route.Outcomes = &verificationclient.Client{BaseURL: base, Timeout: time.Duration(v.TimeoutSeconds) * time.Second, Holder: holder}
		}
		out.Routes[r.Name] = route
	}
	return out, nil
}

// storeKeys are the transit keys of the default engine the configuration names for other roles.
type storeKeys struct{ signing, connector string }

// loadHolder builds the holder of route from h. Its files are read at every presentation, not
// here: only an acquisition needs them, and the commands that only read the routes do not.
func loadHolder(route string, h HolderConfig, own storeKeys, keys TransitKeys) (verificationclient.Holder, error) {
	switch h.Kind {
	case "file":
		if h.CredentialFile == "" || h.KeyFile == "" || h.TransitMount != "" || h.TransitKey != "" {
			return nil, fmt.Errorf(`acquisition config: route %q: a holder of kind "file" takes credential_file and key_file, and neither transit_mount nor transit_key`, route)
		}
		return fixtureholder.Files{CredentialFile: h.CredentialFile, KeyFile: h.KeyFile}, nil
	case "transit":
		if h.CredentialFile == "" || h.TransitMount == "" || h.TransitKey == "" || h.KeyFile != "" {
			return nil, fmt.Errorf(`acquisition config: route %q: a holder of kind "transit" takes credential_file, transit_mount and transit_key, and no key_file`, route)
		}
		if transit.ValidMount(h.TransitMount) != nil {
			return nil, fmt.Errorf("acquisition config: route %q: transit_mount must be a mount path: segments of 1-128 characters from A-Z, a-z, 0-9, '.', '_' and '-', joined by '/'", route)
		}
		if transit.ValidName(h.TransitKey) != nil {
			return nil, fmt.Errorf("acquisition config: route %q: transit_key must be a transit key name: 1-128 characters from A-Z, a-z, 0-9, '.', '_' and '-'", route)
		}
		// The store's own key signs its proofs and rotates, and the connector's key signs its
		// tokens; a credential bound to either would have to be issued again at every rotation, and
		// one key would serve two roles. Any other key is kept out only by the OpenBao policy of
		// the store's token: this file cannot know which keys are a wallet's.
		if h.TransitMount == transit.DefaultMount && (h.TransitKey == own.signing || (own.connector != "" && h.TransitKey == own.connector)) {
			return nil, fmt.Errorf("acquisition config: route %q: a holder's transit key must not be the store's signing_key or connector_signing_key", route)
		}
		if keys == nil {
			return nil, fmt.Errorf(`acquisition config: route %q: a holder of kind "transit" needs an OpenBao client`, route)
		}
		k, err := keys(h.TransitMount)
		if err != nil || k == nil {
			return nil, fmt.Errorf("acquisition config: route %q: no OpenBao client for transit_mount", route)
		}
		return transitholder.Holder{CredentialFile: h.CredentialFile, Key: h.TransitKey, Keys: k}, nil
	}
	return nil, fmt.Errorf(`acquisition config: route %q: verification_outcomes needs a holder of kind "file" or "transit"`, route)
}

func pemBlock(path, want1, want2 string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(raw)
	if b == nil || (b.Type != want1 && b.Type != want2) {
		return nil, errors.New("not a PEM block of the expected type")
	}
	return b.Bytes, nil
}

func readPublicKey(path string) (*ecdsa.PublicKey, error) {
	der, err := pemBlock(path, "PUBLIC KEY", "PUBLIC KEY")
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKIXPublicKey(der)
	pub, ok := k.(*ecdsa.PublicKey)
	if err != nil || !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("not a P-256 public key")
	}
	return pub, nil
}
