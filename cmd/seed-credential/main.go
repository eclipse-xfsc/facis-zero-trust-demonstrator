// Command seed-credential issues the demonstrator's one seeded credential: an SD-JWT VC, by default
// the participant-reader profile's (role participant, entitlement read; --role and --entitlement
// issue another, --entitlement= one with a role only), signed by the demonstrator issuer's key in OpenBao transit, pointing at the zone's status
// list. It is bound to a holder key it generates, or, with --holder-transit-key, to the latest
// version of the organisational wallet's transit key, which it only reads. It writes the credential,
// and a generated holder key, into the Secret the token store's holder reads, and keeps an existing
// credential that still verifies (docs/seed-credential.md). With --header-jwk the issuer's public
// key is written beside the kid, for verifiers that take it from the header (the W-Stack's
// sd-jwt-service).
//
//	seed-credential issue        issue (or keep) the credential and write it to the Secret
//	seed-credential serve        answer POST /rotate: reissue it, for one caller of the mesh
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
	"regexp"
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
  seed-credential serve        answer POST /rotate with a reissue, for --caller only, until SIGTERM
  seed-credential issuer-key   print the issuer's trust-set entry for the verifier's issuer-keys file

flags (each defaults to SEED_CREDENTIAL_<NAME>):
  --openbao-url URL           OpenBao, http(s)://host[:port]
  --openbao-token-file PATH   file holding the OpenBao token, read on every call
  --openbao-auth-role ROLE    OpenBao Kubernetes auth role: log in with the projected service-account
                              token instead of a token file
  --openbao-auth-mount PATH   OpenBao Kubernetes auth mount (default kubernetes)
  --openbao-jwt-file PATH     projected service-account token, reread at every login
                              (default /var/run/secrets/openbao/token)
  --signing-key NAME          transit key of the demonstrator issuer (created if missing)
  --key-version N             pin that key version, as the status list's --key-version (default 0: the latest)
  --issuer URI                iss of the credential
  --vct URI                   credential type (default the participant type)
  --jti ID                    the credential's stable id
  --role NAME                 role claim (default participant)
  --entitlement NAME          entitlement claim (default read); --entitlement= issues a role only,
                              which SEED_CREDENTIAL_ENTITLEMENT cannot (empty is unset)
  --organisation NAME         organisation claim (default "Zone A GmbH")
  --status-uri URL            the status list the credential names
  --status-index N            its entry (default 0)
  --validity D                lifetime of a new credential (default 2160h)
  --min-remaining D           an existing credential is reissued when it expires sooner (default 168h)
  --namespace NS              namespace of the Secret (the token store's)
  --secret NAME               the Secret, created empty beforehand
  --credential-key KEY        data key of the credential (default credential.sdjwt)
  --holder-key-key KEY        data key of the holder key, PEM (default holder-key.pem)
  --holder-transit-mount PATH the wallet's transit engine (ocm/<tenant>); with --holder-transit-key
  --holder-transit-key NAME   bind to that transit key's latest version instead of a generated key;
                              the Secret then carries no holder key
  --header-jwk true|false     write the issuer's public key beside the kid (default false)
  --rotate                    reissue even when the kept credential still verifies
  --caller ID                 serve: the one SPIFFE ID POST /rotate admits (the scenario-hook runner)
  --addr ADDR                 serve: the API (default :8080), plain HTTP behind the pod's sidecar
  --ops-addr ADDR             serve: /healthz (default :9090)
`

// Profile is the seeded participant-reader credential's claims, as the fixture credential carries
// them (cmd/sdjwt-fixture): the defaults of --vct, --role, --entitlement and --organisation.
const (
	defaultVCT          = "https://facis.example/credentials/participant"
	defaultRole         = "participant"
	defaultEntitlement  = "read"
	defaultOrganisation = "Zone A GmbH"
)

// claimValue is what --role and --entitlement take: a name the connector's scope map can name.
var claimValue = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

type options struct {
	openBaoURL, openBaoTokenFile, signingKey, issuer, vct, jti, organisation, statusURI string
	openBaoAuthRole, openBaoAuthMount, openBaoJWTFile                                   string
	role, entitlement                                                                   string
	namespace, secret, credentialKey, holderKeyKey                                      string
	holderTransitMount, holderTransitKey                                                string
	caller, addr, opsAddr                                                               string
	statusIndex, keyVersion                                                             int
	validity, minRemaining                                                              time.Duration
	rotate, headerJWK                                                                   bool
}

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(args []string, env func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "issue" && args[0] != "serve" && args[0] != "issuer-key") {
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
	switch args[0] {
	case "serve":
		if err := serve(ctx, o, log); err != nil {
			log.Error("rotation endpoint stopped", "err", err)
			return 1
		}
	case "issuer-key":
		iss, err := openIssuer(ctx, o)
		if err != nil {
			log.Error("issuer key not exported", "err", err)
			return 1
		}
		jwk := jose.PublicJWK(iss.pub)
		jwk.Kid = iss.kid
		_ = json.NewEncoder(stdout).Encode(map[string]any{o.issuer: map[string]any{"keys": []jose.JWK{jwk}}})
	default:
		out, err := issueOnce(ctx, o, time.Now())
		if err != nil {
			log.Error("seeded credential not written", "err", err)
			return 1
		}
		holder := "generated"
		if o.holderTransitKey != "" {
			holder = "transit " + o.holderTransitMount + "/" + o.holderTransitKey
		}
		log.Info("seeded credential", "action", out.action, "issuer", o.issuer, "kid", out.kid, "jti", o.jti,
			"role", o.role, "entitlement", o.entitlement, "status_uri", o.statusURI, "status_index", o.statusIndex, "secret", o.namespace+"/"+o.secret,
			"holder", holder, "header_jwk", o.headerJWK)
	}
	return 0
}

// openIssuer is the demonstrator issuer at its pinned key version, signing through OpenBao.
func openIssuer(ctx context.Context, o options) (issuer, error) {
	kv, err := transit.New(transit.Config{Addr: o.openBaoURL, Token: o.openBaoToken()})
	if err != nil {
		return issuer{}, fmt.Errorf("openbao: %w", err)
	}
	latest, err := kv.EnsureKey(ctx, o.signingKey)
	if err != nil {
		return issuer{}, fmt.Errorf("issuer key not available: %w", err)
	}
	key, err := pinVersion(latest, o.keyVersion)
	if err != nil {
		return issuer{}, fmt.Errorf("issuer key version: %w", err)
	}
	pub, err := kv.PublicKey(ctx, key)
	if err != nil {
		return issuer{}, fmt.Errorf("issuer key not read: %w", err)
	}
	return issuer{name: o.issuer, kid: fmt.Sprintf("%s-v%d", key.Name, key.Version), pub: pub, headerJWK: o.headerJWK,
		sign: func(ctx context.Context, in []byte) ([]byte, error) { return kv.Sign(ctx, key, in) }}, nil
}

// issued is one run of issueOnce: what it did, under which kid, and the Secret it did it in.
type issued struct {
	action, kid string
	store       *written
}

// issueOnce is the whole of `issue`: the issuer's key, the wallet's when there is one, and the Secret.
// Everything is opened anew, so the service-account tokens are read as they are now.
func issueOnce(ctx context.Context, o options, now time.Time) (issued, error) {
	iss, err := openIssuer(ctx, o)
	if err != nil {
		return issued{}, err
	}
	kube, err := inClusterKube()
	if err != nil {
		return issued{}, fmt.Errorf("kubernetes: %w", err)
	}
	wallet, err := walletKey(ctx, o)
	if err != nil {
		return issued{}, fmt.Errorf("wallet key %s/%s not read: %w", o.holderTransitMount, o.holderTransitKey, err)
	}
	store := &written{secretStore: kubeSecret{kube: kube, namespace: o.namespace, name: o.secret}}
	action, err := seed(ctx, o, iss, wallet, store, now)
	return issued{action: action, kid: iss.kid, store: store}, err
}

// walletKey is the latest version of the organisational wallet's transit key the credential is bound
// to, or nil without --holder-transit-key. Read only: the Job never creates, rotates or signs with it.
func walletKey(ctx context.Context, o options) (*ecdsa.PublicKey, error) {
	if o.holderTransitKey == "" {
		return nil, nil
	}
	wkv, err := transit.New(transit.Config{Addr: o.openBaoURL, TransitMount: o.holderTransitMount, Token: o.openBaoToken()})
	if err != nil {
		return nil, err
	}
	_, pub, err := wkv.LatestPublicKey(ctx, o.holderTransitKey)
	return pub, err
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

// issuer is the demonstrator issuer: its name, the pinned key version's kid and public key, a
// signer bound to that version, and whether its credentials carry that key beside the kid.
type issuer struct {
	name, kid string
	pub       *ecdsa.PublicKey
	sign      jose.SignFunc
	headerJWK bool
}

// secretStore is the one Secret the credential lives in. read returns its data and the version it
// read; write takes that version as a precondition, so a Secret changed since the read is not written.
type secretStore interface {
	read(ctx context.Context) (map[string][]byte, string, error)
	write(ctx context.Context, version string, data map[string][]byte) error
}

// seed keeps the credential in the Secret when it still verifies against the issuer, carries the
// configured jti, status reference, type and holder key (wallet's, when given), has the jwk header
// when the issuer writes one, and outlives minRemaining; otherwise (or with --rotate) it issues a new
// one, bound to wallet or to a new holder key, and writes it, with the generated key. Bound to the
// wallet it refuses a Secret that holds a holder key (a generated binding's) before it keeps or writes
// anything: replacing that credential would remove the key with it. Every write is conditional on the version read, so
// the Secret it checked is the Secret it writes. It returns "kept" or "issued".
func seed(ctx context.Context, o options, iss issuer, wallet *ecdsa.PublicKey, store secretStore, now time.Time) (string, error) {
	data, version, err := store.read(ctx)
	if err != nil {
		return "", err
	}
	if wallet != nil && len(data[o.holderKeyKey]) > 0 {
		return "", fmt.Errorf("the Secret holds %s, the holder key of a generated binding: bound to the wallet, the credential would be replaced and that key removed; remove %s deliberately (keeping a copy if it is still needed), then run again", o.holderKeyKey, o.holderKeyKey)
	}
	if !o.rotate && keep(ctx, o, iss, wallet, data[o.credentialKey], data[o.holderKeyKey], now) {
		return "kept", nil
	}
	holderPub := wallet
	var holder *ecdsa.PrivateKey
	if wallet == nil {
		if holder, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return "", err
		}
		holderPub = &holder.PublicKey
	}
	claims := []sdjwtfixture.Claim{{Name: "role", Value: o.role}}
	if o.entitlement != "" {
		claims = append(claims, sdjwtfixture.Claim{Name: "entitlement", Value: o.entitlement})
	}
	claims = append(claims, sdjwtfixture.Claim{Name: "organisation", Value: o.organisation})
	disclosable := make([]string, len(claims))
	for i, c := range claims {
		disclosable[i] = c.Name
	}
	var headerJWK *ecdsa.PublicKey
	if iss.headerJWK {
		headerJWK = iss.pub
	}
	made, err := sdjwtfixture.Issue(ctx, sdjwtfixture.IssueOptions{
		Signer: iss.sign, Kid: iss.kid, HeaderJWK: headerJWK, Issuer: iss.name, VCT: o.vct, JTI: o.jti,
		Claims: claims, Disclosable: disclosable,
		Holder: holderPub, Status: &sdjwt.StatusRef{URI: o.statusURI, Index: o.statusIndex},
		IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(o.validity),
	})
	if err != nil {
		return "", err
	}
	if wallet != nil {
		// A nil entry is null in the merge patch: an empty holder-key entry goes (a non-empty one stopped the run above).
		if err := store.write(ctx, version, map[string][]byte{o.credentialKey: []byte(made.SDJWT), o.holderKeyKey: nil}); err != nil {
			return "", err
		}
		return "issued", nil
	}
	der, err := x509.MarshalECPrivateKey(holder)
	if err != nil {
		return "", err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if err := store.write(ctx, version, map[string][]byte{o.credentialKey: []byte(made.SDJWT), o.holderKeyKey: keyPEM}); err != nil {
		return "", err
	}
	return "issued", nil
}

// keep reports whether the stored credential is the configured one and still good. With a generated
// holder key it presents it once with the stored key and verifies the presentation as a verifier
// would (issuer signature and kid, type, holder binding, validity); bound to the wallet, whose key it
// cannot sign with, it checks the same without the key binding: the holder's checks (Inspect), the
// issuer signature and kid, and a cnf that is the wallet key's latest version. Both then compare
// jti, status, role, entitlement, type, the jwk header and remaining life.
func keep(ctx context.Context, o options, iss issuer, wallet *ecdsa.PublicKey, credential, keyPEM []byte, now time.Time) bool {
	if len(credential) == 0 {
		return false
	}
	header, err := issuerHeader(string(credential), iss)
	if err != nil || (header.JWK != nil) != iss.headerJWK {
		return false
	}
	if wallet != nil {
		v, err := sdjwt.Inspect(string(credential), now)
		if err != nil || v.Issuer != iss.name || v.Kid != iss.kid || v.VCT != o.vct {
			return false
		}
		if bound, err := v.Holder.PublicKey(); err != nil || !bound.Equal(wallet) {
			return false
		}
		return current(o, v, now)
	}
	if len(keyPEM) == 0 {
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
	return err == nil && current(o, v, now)
}

// current reports whether a verified credential carries the configured jti, status reference, role
// and entitlement (none, when none is configured), and outlives minRemaining.
func current(o options, v sdjwt.Verified, now time.Time) bool {
	if v.JTI != o.jti || v.Status == nil || v.Status.URI != o.statusURI || v.Status.Index != o.statusIndex {
		return false
	}
	if role, _, ok := jose.String(v.Claims, "role"); !ok || role != o.role {
		return false
	}
	if ent, present, ok := jose.String(v.Claims, "entitlement"); present != (o.entitlement != "") || present && (!ok || ent != o.entitlement) {
		return false
	}
	return !v.ExpiresAt.IsZero() && v.ExpiresAt.After(now.Add(o.minRemaining))
}

// issuerHeader verifies the credential's issuer JWT with the issuer's pinned key under its kid, and
// returns its header.
func issuerHeader(credential string, iss issuer) (jose.Header, error) {
	issuerJWT, _, found := strings.Cut(credential, "~")
	if !found {
		return jose.Header{}, errors.New("not a held credential")
	}
	h, _, err := jose.Verify(issuerJWT, jose.HeaderPolicy{Typ: sdjwt.TypIssuer, KidNeeded: true, JWKWithKid: true},
		func(h jose.Header) (*ecdsa.PublicKey, error) {
			if h.Kid != iss.kid {
				return nil, errors.New("another kid")
			}
			return iss.pub, nil
		})
	return h, err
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
	var index, validity, remaining, rotate, version, headerJWK string
	fs.StringVar(&o.openBaoURL, "openbao-url", def("openbao-url", ""), "")
	fs.StringVar(&o.openBaoTokenFile, "openbao-token-file", def("openbao-token-file", ""), "")
	fs.StringVar(&o.openBaoAuthRole, "openbao-auth-role", def("openbao-auth-role", ""), "")
	fs.StringVar(&o.openBaoAuthMount, "openbao-auth-mount", def("openbao-auth-mount", "kubernetes"), "")
	fs.StringVar(&o.openBaoJWTFile, "openbao-jwt-file", def("openbao-jwt-file", defaultJWTFile), "")
	fs.StringVar(&o.signingKey, "signing-key", def("signing-key", ""), "")
	fs.StringVar(&version, "key-version", def("key-version", "0"), "")
	fs.StringVar(&o.issuer, "issuer", def("issuer", ""), "")
	fs.StringVar(&o.vct, "vct", def("vct", defaultVCT), "")
	fs.StringVar(&o.jti, "jti", def("jti", ""), "")
	fs.StringVar(&o.role, "role", def("role", defaultRole), "")
	fs.StringVar(&o.entitlement, "entitlement", def("entitlement", defaultEntitlement), "")
	fs.StringVar(&o.organisation, "organisation", def("organisation", defaultOrganisation), "")
	fs.StringVar(&o.statusURI, "status-uri", def("status-uri", ""), "")
	fs.StringVar(&index, "status-index", def("status-index", "0"), "")
	fs.StringVar(&validity, "validity", def("validity", "2160h"), "")
	fs.StringVar(&remaining, "min-remaining", def("min-remaining", "168h"), "")
	fs.StringVar(&o.namespace, "namespace", def("namespace", ""), "")
	fs.StringVar(&o.secret, "secret", def("secret", ""), "")
	fs.StringVar(&o.credentialKey, "credential-key", def("credential-key", "credential.sdjwt"), "")
	fs.StringVar(&o.holderKeyKey, "holder-key-key", def("holder-key-key", "holder-key.pem"), "")
	fs.StringVar(&o.holderTransitMount, "holder-transit-mount", def("holder-transit-mount", ""), "")
	fs.StringVar(&o.holderTransitKey, "holder-transit-key", def("holder-transit-key", ""), "")
	fs.StringVar(&headerJWK, "header-jwk", def("header-jwk", "false"), "")
	fs.StringVar(&rotate, "rotate", def("rotate", "false"), "")
	fs.StringVar(&o.caller, "caller", def("caller", ""), "")
	fs.StringVar(&o.addr, "addr", def("addr", ":8080"), "")
	fs.StringVar(&o.opsAddr, "ops-addr", def("ops-addr", ":9090"), "")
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
	switch headerJWK {
	case "true", "false":
		o.headerJWK = headerJWK == "true"
	default:
		return o, errors.New("--header-jwk must be true or false")
	}
	if !claimValue.MatchString(o.role) || o.entitlement != "" && !claimValue.MatchString(o.entitlement) {
		return o, errors.New("--role and --entitlement (when given) must each be 1 to 128 letters, digits, '.', '_', ':' or '-', starting with a letter or digit")
	}
	if o.role == if03.RoleUnverified {
		return o, fmt.Errorf("--role %q is the role a verifier writes when it read no credential; issue another", if03.RoleUnverified)
	}
	if (o.holderTransitMount == "") != (o.holderTransitKey == "") {
		return o, errors.New("--holder-transit-mount and --holder-transit-key go together")
	}
	if o.holderTransitKey != "" && (transit.ValidMount(o.holderTransitMount) != nil || transit.ValidName(o.holderTransitKey) != nil) {
		return o, errors.New("--holder-transit-mount must be a mount path (e.g. ocm/zone-a) and --holder-transit-key a key name")
	}
	required := []struct{ name, v string }{{"--openbao-url", o.openBaoURL},
		{"--signing-key", o.signingKey}, {"--issuer", o.issuer}}
	if cmd != "issuer-key" {
		required = append(required, []struct{ name, v string }{{"--jti", o.jti}, {"--status-uri", o.statusURI},
			{"--namespace", o.namespace}, {"--secret", o.secret}, {"--vct", o.vct}}...)
	}
	if cmd == "serve" {
		required = append(required, struct{ name, v string }{"--caller", o.caller})
	}
	for _, r := range required {
		if r.v == "" {
			return o, fmt.Errorf("%s is required", r.name)
		}
	}
	if (o.openBaoTokenFile == "") == (o.openBaoAuthRole == "") {
		return o, errors.New("set exactly one of --openbao-token-file (SEED_CREDENTIAL_OPENBAO_TOKEN_FILE) and --openbao-auth-role (SEED_CREDENTIAL_OPENBAO_AUTH_ROLE)")
	}
	if o.openBaoAuthRole != "" && transit.ValidMount(o.openBaoAuthMount) != nil {
		return o, errors.New("--openbao-auth-mount must be a mount path: segments of 1-128 characters from A-Z, a-z, 0-9, '.', '_' and '-', joined by '/'")
	}
	if o.openBaoAuthRole != "" && o.openBaoJWTFile == "" {
		return o, errors.New("--openbao-jwt-file is required with --openbao-auth-role")
	}
	if o.credentialKey == o.holderKeyKey {
		return o, errors.New("--credential-key and --holder-key-key must differ")
	}
	return o, nil
}

// openBaoToken is the token file or, given a role, the Kubernetes auth login.
func (o options) openBaoToken() transit.TokenSource {
	if o.openBaoAuthRole != "" {
		return (&transit.KubernetesAuth{Addr: o.openBaoURL, Mount: o.openBaoAuthMount,
			Role: o.openBaoAuthRole, JWTFile: o.openBaoJWTFile}).Token
	}
	return tokenFile(o.openBaoTokenFile)
}

// defaultJWTFile is where the chart projects the service-account token for the Kubernetes auth login.
const defaultJWTFile = "/var/run/secrets/openbao/token"

func tokenFile(path string) transit.TokenSource {
	return func(context.Context) (string, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", errors.New("openbao token file not readable")
		}
		return strings.TrimSpace(string(b)), nil
	}
}
