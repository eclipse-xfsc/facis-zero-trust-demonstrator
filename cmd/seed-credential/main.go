// Command seed-credential issues the demonstrator's one seeded credential: a participant-reader
// SD-JWT VC signed by the demonstrator issuer's key in OpenBao transit, bound to a holder key it
// generates, pointing at the zone's status list. It writes the credential and the holder key into
// the Secret the token store's file holder reads, and keeps an existing credential that still
// verifies (docs/seed-credential.md).
//
//	seed-credential issue        issue (or keep) the credential and write it to the Secret
//	seed-credential issuer-key   print {"<issuer>": {"keys": [<issuer JWK>]}} for the verifier's issuer-keys file
//
// Every flag defaults to the SEED_CREDENTIAL_* variable of the same name. The credential and the
// holder key are never logged.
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
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/if03"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/jose"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/sdjwt"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/sdjwt/sdjwtfixture"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/transit"
)

const usage = `usage:
  seed-credential issue        issue (or keep) the seeded credential and write it to the Secret
  seed-credential issuer-key   print the issuer's trust-set entry for the verifier's issuer-keys file

flags (each defaults to SEED_CREDENTIAL_<NAME>):
  --openbao-url URL           OpenBao, http(s)://host[:port]
  --openbao-token-file PATH   file holding the OpenBao token, read on every call
  --signing-key NAME          transit key of the demonstrator issuer (created if missing)
  --key-version N             pin that key version, as the status list's --key-version (default 0: the latest)
  --issuer URI                iss of the credential
  --vct URI                   credential type (default the participant type)
  --jti ID                    the credential's stable id
  --organisation NAME         organisation claim (default "Zone A GmbH")
  --status-uri URL            the status list the credential names
  --status-index N            its entry (default 0)
  --validity D                lifetime of a new credential (default 2160h)
  --min-remaining D           an existing credential is reissued when it expires sooner (default 168h)
  --namespace NS              namespace of the Secret (the token store's)
  --secret NAME               the Secret, created empty beforehand
  --credential-key KEY        data key of the credential (default credential.sdjwt)
  --holder-key-key KEY        data key of the holder key, PEM (default holder-key.pem)
  --rotate                    reissue even when the kept credential still verifies
`

// Profile is the seeded participant-reader credential's claims, as the fixture credential carries
// them (cmd/sdjwt-fixture).
const (
	defaultVCT          = "https://facis.example/credentials/participant"
	defaultOrganisation = "Zone A GmbH"
)

type options struct {
	openBaoURL, openBaoTokenFile, signingKey, issuer, vct, jti, organisation, statusURI string
	namespace, secret, credentialKey, holderKeyKey                                      string
	statusIndex, keyVersion                                                             int
	validity, minRemaining                                                              time.Duration
	rotate                                                                              bool
}

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(args []string, env func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "issue" && args[0] != "issuer-key") {
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	o, err := parse(args[0], args[1:], env, stderr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "seed-credential: %v\n", err)
		return 2
	}
	log := slog.New(slog.NewJSONHandler(stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	kv, err := transit.New(transit.Config{Addr: o.openBaoURL, Token: tokenFile(o.openBaoTokenFile)})
	if err != nil {
		log.Error("openbao", "err", err)
		return 1
	}
	latest, err := kv.EnsureKey(ctx, o.signingKey)
	if err != nil {
		log.Error("issuer key not available", "err", err)
		return 1
	}
	key, err := pinVersion(latest, o.keyVersion)
	if err != nil {
		log.Error("issuer key version", "err", err)
		return 1
	}
	pub, err := kv.PublicKey(ctx, key)
	if err != nil {
		log.Error("issuer key not read", "err", err)
		return 1
	}
	iss := issuer{name: o.issuer, kid: fmt.Sprintf("%s-v%d", key.Name, key.Version), pub: pub,
		sign: func(ctx context.Context, in []byte) ([]byte, error) { return kv.Sign(ctx, key, in) }}
	if args[0] == "issuer-key" {
		jwk := jose.PublicJWK(pub)
		jwk.Kid = iss.kid
		_ = json.NewEncoder(stdout).Encode(map[string]any{o.issuer: map[string]any{"keys": []jose.JWK{jwk}}})
		return 0
	}
	kube, err := inClusterKube()
	if err != nil {
		log.Error("kubernetes", "err", err)
		return 1
	}
	action, err := seed(ctx, o, iss, kubeSecret{kube: kube, namespace: o.namespace, name: o.secret}, time.Now())
	if err != nil {
		log.Error("seeded credential not written", "err", err)
		return 1
	}
	log.Info("seeded credential", "action", action, "issuer", o.issuer, "kid", iss.kid, "jti", o.jti,
		"status_uri", o.statusURI, "status_index", o.statusIndex, "secret", o.namespace+"/"+o.secret)
	return 0
}

// pinVersion is the key version to issue, export and check with: the latest, or the one --key-version
// pins, so a rotation of the transit key does not move the credential off the version the status list
// and the verifier's issuer-keys file are pinned to. A pinned version the key does not have yet is an
// error; one it has is read back (PublicKey) by the caller.
func pinVersion(latest transit.KeyVersion, pinned int) (transit.KeyVersion, error) {
	if pinned == 0 {
		return latest, nil
	}
	if pinned > latest.Version {
		return transit.KeyVersion{}, fmt.Errorf("--key-version %d is newer than the key's latest %d", pinned, latest.Version)
	}
	return transit.KeyVersion{Name: latest.Name, Version: pinned}, nil
}

// issuer is the demonstrator issuer: its name, the pinned key version's kid and public key, and
// a signer bound to that version.
type issuer struct {
	name, kid string
	pub       *ecdsa.PublicKey
	sign      jose.SignFunc
}

// secretStore is the one Secret the credential lives in.
type secretStore interface {
	read(ctx context.Context) (map[string][]byte, error)
	write(ctx context.Context, data map[string][]byte) error
}

// seed keeps the credential in the Secret when it still verifies against the issuer, carries the
// configured jti, status reference and type, and outlives minRemaining; otherwise (or with
// --rotate) it issues a new one with a new holder key and writes both. It returns "kept" or "issued".
func seed(ctx context.Context, o options, iss issuer, store secretStore, now time.Time) (string, error) {
	data, err := store.read(ctx)
	if err != nil {
		return "", err
	}
	if !o.rotate && keep(ctx, o, iss, data[o.credentialKey], data[o.holderKeyKey], now) {
		return "kept", nil
	}
	holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	issued, err := sdjwtfixture.Issue(ctx, sdjwtfixture.IssueOptions{
		Signer: iss.sign, Kid: iss.kid, Issuer: iss.name, VCT: o.vct, JTI: o.jti,
		Claims: []sdjwtfixture.Claim{{Name: "role", Value: "participant"}, {Name: "entitlement", Value: "read"},
			{Name: "organisation", Value: o.organisation}},
		Disclosable: []string{"role", "entitlement", "organisation"},
		Holder:      &holder.PublicKey, Status: &sdjwt.StatusRef{URI: o.statusURI, Index: o.statusIndex},
		IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(o.validity),
	})
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalECPrivateKey(holder)
	if err != nil {
		return "", err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if err := store.write(ctx, map[string][]byte{o.credentialKey: []byte(issued.SDJWT), o.holderKeyKey: keyPEM}); err != nil {
		return "", err
	}
	return "issued", nil
}

// keep reports whether the stored credential is the configured one and still good: it presents it
// once with the stored holder key and verifies the presentation as a verifier would (issuer
// signature and kid, type, holder binding, validity), then compares jti, status and remaining life.
func keep(ctx context.Context, o options, iss issuer, credential, keyPEM []byte, now time.Time) bool {
	if len(credential) == 0 || len(keyPEM) == 0 {
		return false
	}
	b, _ := pem.Decode(keyPEM)
	if b == nil {
		return false
	}
	holder, err := x509.ParseECPrivateKey(b.Bytes)
	if err != nil {
		return false
	}
	const nonce, aud = "seed-credential-check", "urn:seed-credential:check"
	vp, err := sdjwt.Bind(ctx, string(credential), func(_ context.Context, in []byte) ([]byte, error) {
		return sdjwtfixture.SignES256(holder, in)
	}, nonce, aud, now)
	if err != nil {
		return false
	}
	p, err := sdjwt.Parse(vp)
	if err != nil {
		return false
	}
	v, err := sdjwt.Verify(p, if03.Issuers{iss.name: {iss.kid: iss.pub}}, map[string]bool{o.vct: true},
		sdjwt.Expect{Nonce: nonce, Audience: aud, Now: now})
	if err != nil || v.JTI != o.jti || v.Status == nil || v.Status.URI != o.statusURI || v.Status.Index != o.statusIndex {
		return false
	}
	return !v.ExpiresAt.IsZero() && v.ExpiresAt.After(now.Add(o.minRemaining))
}

func parse(cmd string, args []string, env func(string) string, stderr io.Writer) (options, error) {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	def := func(name, fallback string) string {
		if v := env("SEED_CREDENTIAL_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))); v != "" {
			return v
		}
		return fallback
	}
	var o options
	var index, validity, remaining, rotate, version string
	fs.StringVar(&o.openBaoURL, "openbao-url", def("openbao-url", ""), "")
	fs.StringVar(&o.openBaoTokenFile, "openbao-token-file", def("openbao-token-file", ""), "")
	fs.StringVar(&o.signingKey, "signing-key", def("signing-key", ""), "")
	fs.StringVar(&version, "key-version", def("key-version", "0"), "")
	fs.StringVar(&o.issuer, "issuer", def("issuer", ""), "")
	fs.StringVar(&o.vct, "vct", def("vct", defaultVCT), "")
	fs.StringVar(&o.jti, "jti", def("jti", ""), "")
	fs.StringVar(&o.organisation, "organisation", def("organisation", defaultOrganisation), "")
	fs.StringVar(&o.statusURI, "status-uri", def("status-uri", ""), "")
	fs.StringVar(&index, "status-index", def("status-index", "0"), "")
	fs.StringVar(&validity, "validity", def("validity", "2160h"), "")
	fs.StringVar(&remaining, "min-remaining", def("min-remaining", "168h"), "")
	fs.StringVar(&o.namespace, "namespace", def("namespace", ""), "")
	fs.StringVar(&o.secret, "secret", def("secret", ""), "")
	fs.StringVar(&o.credentialKey, "credential-key", def("credential-key", "credential.sdjwt"), "")
	fs.StringVar(&o.holderKeyKey, "holder-key-key", def("holder-key-key", "holder-key.pem"), "")
	fs.StringVar(&rotate, "rotate", def("rotate", "false"), "")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if _, err := fmt.Sscanf(index, "%d", &o.statusIndex); err != nil || o.statusIndex < 0 {
		return o, errors.New("--status-index must be a non-negative integer")
	}
	if _, err := fmt.Sscanf(version, "%d", &o.keyVersion); err != nil || o.keyVersion < 0 {
		return o, errors.New("--key-version must be a non-negative integer")
	}
	var err error
	if o.validity, err = time.ParseDuration(validity); err != nil || o.validity <= 0 {
		return o, errors.New("--validity must be a positive duration")
	}
	if o.minRemaining, err = time.ParseDuration(remaining); err != nil || o.minRemaining < 0 || o.minRemaining >= o.validity {
		return o, errors.New("--min-remaining must be a duration shorter than --validity")
	}
	o.rotate = rotate == "true"
	required := []struct{ name, v string }{{"--openbao-url", o.openBaoURL}, {"--openbao-token-file", o.openBaoTokenFile},
		{"--signing-key", o.signingKey}, {"--issuer", o.issuer}}
	if cmd == "issue" {
		required = append(required, []struct{ name, v string }{{"--jti", o.jti}, {"--status-uri", o.statusURI},
			{"--namespace", o.namespace}, {"--secret", o.secret}, {"--vct", o.vct}}...)
	}
	for _, r := range required {
		if r.v == "" {
			return o, fmt.Errorf("%s is required", r.name)
		}
	}
	if o.credentialKey == o.holderKeyKey {
		return o, errors.New("--credential-key and --holder-key-key must differ")
	}
	return o, nil
}

func tokenFile(path string) transit.TokenSource {
	return func(context.Context) (string, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", errors.New("openbao token file not readable")
		}
		return strings.TrimSpace(string(b)), nil
	}
}
