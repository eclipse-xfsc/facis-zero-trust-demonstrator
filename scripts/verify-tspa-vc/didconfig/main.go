// Command didconfig verifies the did-configuration document our TSPA image serves
// (deployment/docker/tspa), with code that shares nothing with the TSPA: JSON-LD canonicalisation
// by json-gold under pinned contexts in safe mode, Ed25519 from the standard library. It reads
// files only; scripts/verify-tspa-vc/run.sh runs it on the document of the image it started.
//
//	go run ./scripts/verify-tspa-vc/didconfig -document did-configuration.json -did did.json \
//	    -origin https://tspa.local.test -validity 720h [-issued-within 10m]
//
// It prints one "ok" line per fact it checked. The first fact that does not hold is printed as
// "not ok" and ends the run with status 1.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/piprate/json-gold/ld"
)

const (
	didConfigurationContext = "https://identity.foundation/.well-known/did-configuration/v1"
	credentialsContext      = "https://www.w3.org/2018/credentials/v1"
	jwsContext              = "https://w3id.org/security/suites/jws-2020/v1"
	// The expirationDate upstream's template carries, which the image served before patch 0004.
	upstreamExpirationDate = "2025-12-04T14:08:28-06:00"
)

// The context identity.foundation publishes at didConfigurationContext, fetched on 2026-12-08; the
// same JSON as the copy the TSPA signs under.
//
//go:embed did-configuration-v1.jsonld
var didConfigurationV1 []byte

// loader serves the three contexts a Domain Linkage Credential names, from files: the two W3C ones
// are the verification service's pinned copies. Nothing is loaded from the network.
type loader struct{ w3c string }

func (l loader) LoadDocument(u string) (*ld.RemoteDocument, error) {
	raw := didConfigurationV1
	var err error
	switch u {
	case didConfigurationContext:
	case credentialsContext:
		raw, err = os.ReadFile(filepath.Join(l.w3c, "credentials-v1.jsonld"))
	case jwsContext:
		raw, err = os.ReadFile(filepath.Join(l.w3c, "jws-2020-v1.jsonld"))
	default:
		return nil, fmt.Errorf("context %q is not pinned", u)
	}
	if err != nil {
		return nil, err
	}
	doc, err := ld.DocumentFromReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	return &ld.RemoteDocument{DocumentURL: u, Document: doc}, nil
}

// canonicalSHA256 is the SHA-256 of doc's URDNA2015 canonical form: one half of what a
// JsonWebSignature2020 proof signs. Safe mode refuses a document with a term no context defines,
// which would otherwise be dropped from what the proof covers.
func canonicalSHA256(doc map[string]any, l loader) ([]byte, error) {
	opts := ld.NewJsonLdOptions("")
	opts.Algorithm = ld.AlgorithmURDNA2015
	opts.Format = "application/n-quads"
	opts.DocumentLoader = l
	opts.SafeMode = true
	out, err := ld.NewJsonLdProcessor().Normalize(doc, opts)
	if err != nil {
		return nil, fmt.Errorf("canonicalisation refused: %w", err)
	}
	s, _ := out.(string)
	if s == "" {
		return nil, errors.New("canonical form empty")
	}
	sum := sha256.Sum256([]byte(s))
	return sum[:], nil
}

func b64(s string) ([]byte, error) { return base64.RawURLEncoding.Strict().DecodeString(s) }

// verifyProof checks the credential's JsonWebSignature2020 proof with key: EdDSA over a detached,
// unencoded payload, the SHA-256 of the canonical proof options followed by that of the document.
func verifyProof(credential map[string]any, vm string, key ed25519.PublicKey, l loader) error {
	proof, _ := credential["proof"].(map[string]any)
	if proof == nil || proof["type"] != "JsonWebSignature2020" || proof["proofPurpose"] != "assertionMethod" {
		return errors.New("no JsonWebSignature2020 assertion proof")
	}
	if proof["verificationMethod"] != vm {
		return fmt.Errorf("proof names %v, not %s", proof["verificationMethod"], vm)
	}
	jws, _ := proof["jws"].(string)
	parts := strings.Split(jws, ".")
	if len(parts) != 3 || parts[1] != "" {
		return errors.New("jws is not a detached compact JWS")
	}
	headerRaw, err := b64(parts[0])
	if err != nil {
		return errors.New("jws header unreadable")
	}
	var h struct {
		Alg  string   `json:"alg"`
		B64  *bool    `json:"b64"`
		Crit []string `json:"crit"`
	}
	if json.Unmarshal(headerRaw, &h) != nil || h.Alg != "EdDSA" || h.B64 == nil || *h.B64 || !slices.Equal(h.Crit, []string{"b64"}) {
		return errors.New("jws header is not EdDSA with an unencoded payload")
	}
	sig, err := b64(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("jws signature malformed")
	}
	options := map[string]any{"@context": credential["@context"]}
	for k, v := range proof {
		if k != "jws" {
			options[k] = v
		}
	}
	document := map[string]any{}
	for k, v := range credential {
		if k != "proof" {
			document[k] = v
		}
	}
	hOptions, err := canonicalSHA256(options, l)
	if err != nil {
		return err
	}
	hDocument, err := canonicalSHA256(document, l)
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, slices.Concat([]byte(parts[0]+"."), hOptions, hDocument), sig) {
		return errors.New("signature does not verify")
	}
	return nil
}

// assertionKey returns the DID document's id and the id and Ed25519 key of the one verification
// method it lists under assertionMethod.
func assertionKey(path string) (did, vm string, key ed25519.PublicKey, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", "", nil, err
	}
	var doc struct {
		ID                 string `json:"id"`
		VerificationMethod []struct {
			ID           string `json:"id"`
			PublicKeyJwk struct {
				Kty string `json:"kty"`
				Crv string `json:"crv"`
				X   string `json:"x"`
			} `json:"publicKeyJwk"`
		} `json:"verificationMethod"`
		AssertionMethod []string `json:"assertionMethod"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", "", nil, fmt.Errorf("DID document: %w", err)
	}
	if len(doc.AssertionMethod) != 1 {
		return "", "", nil, errors.New("DID document: expected one assertionMethod")
	}
	for _, m := range doc.VerificationMethod {
		if m.ID != doc.AssertionMethod[0] {
			continue
		}
		x, err := b64(m.PublicKeyJwk.X)
		if err != nil || m.PublicKeyJwk.Kty != "OKP" || m.PublicKeyJwk.Crv != "Ed25519" || len(x) != ed25519.PublicKeySize {
			return "", "", nil, errors.New("DID document: the assertion key is not an Ed25519 JWK")
		}
		return doc.ID, m.ID, ed25519.PublicKey(x), nil
	}
	return "", "", nil, errors.New("DID document: the assertionMethod names no verification method")
}

// check carries the first failure: after one, every later step is skipped.
type check struct{ err error }

func (c *check) step(text func() string, f func() error) {
	if c.err != nil {
		return
	}
	if err := f(); err != nil {
		c.err = err
		return
	}
	fmt.Println("ok  " + text())
}

func run() error {
	document := flag.String("document", "", "the did-configuration document, as served")
	didPath := flag.String("did", "", "the issuer's DID document")
	origin := flag.String("origin", "", "the origin the document must link the DID to")
	validity := flag.Duration("validity", 0, "expirationDate must be issuanceDate plus this")
	issuedWithin := flag.Duration("issued-within", 0, "issuanceDate must be at most this old (0: not checked)")
	contexts := flag.String("contexts", "internal/trustlist/contexts", "directory of the pinned W3C contexts")
	flag.Parse()
	if *document == "" || *didPath == "" || *origin == "" || *validity <= 0 {
		return errors.New("usage: didconfig -document FILE -did FILE -origin URL -validity DURATION [-issued-within DURATION]")
	}
	l := loader{w3c: *contexts}
	did, vm, key, err := assertionKey(*didPath)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*document)
	if err != nil {
		return err
	}
	var doc struct {
		Context string            `json:"@context"`
		Linked  []json.RawMessage `json:"linked_dids"`
	}
	var credential map[string]any
	var jwt string
	var issued, expires time.Time
	c := &check{}

	c.step(func() string {
		return "shape: the did-configuration context and two linked_dids, a credential and a JWT"
	}, func() error {
		if err := json.Unmarshal(raw, &doc); err != nil {
			return fmt.Errorf("document: %w", err)
		}
		if doc.Context != didConfigurationContext || len(doc.Linked) != 2 {
			return fmt.Errorf("@context %q with %d linked_dids", doc.Context, len(doc.Linked))
		}
		if json.Unmarshal(doc.Linked[0], &credential) != nil || json.Unmarshal(doc.Linked[1], &jwt) != nil {
			return errors.New("linked_dids is not a credential followed by a JWT")
		}
		want := []any{credentialsContext, didConfigurationContext, jwsContext}
		if got, _ := credential["@context"].([]any); !slices.Equal(got, want) {
			return fmt.Errorf("the credential's @context is %v", credential["@context"])
		}
		return nil
	})

	c.step(func() string { return fmt.Sprintf("subject: %s linked to %s, issued by itself", did, *origin) }, func() error {
		subject, _ := credential["credentialSubject"].(map[string]any)
		types, _ := credential["type"].([]any)
		if credential["issuer"] != did || subject["id"] != did || subject["origin"] != *origin || !slices.Contains(types, any("DomainLinkageCredential")) {
			return fmt.Errorf("issuer %v, subject %v, type %v", credential["issuer"], subject, types)
		}
		return nil
	})

	c.step(func() string {
		return fmt.Sprintf("window: %v .. %v, %s after issuance, open now", credential["issuanceDate"], credential["expirationDate"], *validity)
	}, func() error {
		from, _ := credential["issuanceDate"].(string)
		until, _ := credential["expirationDate"].(string)
		var err1, err2 error
		issued, err1 = time.Parse(time.RFC3339, from)
		expires, err2 = time.Parse(time.RFC3339, until)
		if err1 != nil || err2 != nil {
			return fmt.Errorf("issuanceDate %q or expirationDate %q is not a date-time", from, until)
		}
		now := time.Now()
		switch {
		case expires.Sub(issued) != *validity:
			return fmt.Errorf("window %s .. %s is %s, not %s", from, until, expires.Sub(issued), *validity)
		case now.Before(issued.Add(-time.Minute)) || !now.Before(expires):
			return fmt.Errorf("window %s .. %s is not open at %s", from, until, now.UTC().Format(time.RFC3339))
		case *issuedWithin > 0 && now.Sub(issued) > *issuedWithin:
			return fmt.Errorf("issued %s, more than %s ago", from, *issuedWithin)
		}
		return nil
	})

	c.step(func() string { return "proof: JsonWebSignature2020 by " + vm + " verifies (URDNA2015, Ed25519)" }, func() error {
		if err := verifyProof(credential, vm, key, l); err != nil {
			return fmt.Errorf("proof: %w", err)
		}
		return nil
	})

	c.step(func() string {
		return "proof covers the date: with upstream's " + upstreamExpirationDate + " in its place the same proof does not verify"
	}, func() error {
		altered := map[string]any{}
		for k, v := range credential {
			altered[k] = v
		}
		altered["expirationDate"] = upstreamExpirationDate
		if verifyProof(altered, vm, key, l) == nil {
			return errors.New("the proof still verifies with another expirationDate: it does not cover the date")
		}
		return nil
	})

	c.step(func() string {
		return fmt.Sprintf("jwt: EdDSA by %s verifies; nbf %d and exp %d are the credential's dates", vm, issued.Unix(), expires.Unix())
	}, func() error {
		parts := strings.Split(jwt, ".")
		if len(parts) != 3 {
			return errors.New("jwt: not a compact JWS")
		}
		var h struct{ Alg, Kid string }
		var claims struct {
			Iss, Sub string
			Nbf, Exp int64
			VC       struct {
				IssuanceDate, ExpirationDate string
				CredentialSubject            struct{ ID, Origin string }
			}
		}
		headerRaw, err1 := b64(parts[0])
		payload, err2 := b64(parts[1])
		sig, err3 := b64(parts[2])
		if err1 != nil || err2 != nil || err3 != nil || json.Unmarshal(headerRaw, &h) != nil || json.Unmarshal(payload, &claims) != nil {
			return errors.New("jwt: unreadable")
		}
		if h.Alg != "EdDSA" || h.Kid != vm {
			return fmt.Errorf("jwt: header alg %q kid %q", h.Alg, h.Kid)
		}
		if !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), sig) {
			return errors.New("jwt: signature does not verify")
		}
		if claims.Iss != did || claims.Sub != did || claims.VC.CredentialSubject.ID != did || claims.VC.CredentialSubject.Origin != *origin {
			return fmt.Errorf("jwt: iss %q sub %q subject %+v", claims.Iss, claims.Sub, claims.VC.CredentialSubject)
		}
		if claims.Nbf != issued.Unix() || claims.Exp != expires.Unix() ||
			claims.VC.IssuanceDate != credential["issuanceDate"] || claims.VC.ExpirationDate != credential["expirationDate"] {
			return fmt.Errorf("jwt: nbf %d exp %d, vc %s .. %s differ from the credential's dates", claims.Nbf, claims.Exp, claims.VC.IssuanceDate, claims.VC.ExpirationDate)
		}
		return nil
	})
	return c.err
}

func main() {
	if err := run(); err != nil {
		fmt.Println("not ok  " + err.Error())
		os.Exit(1)
	}
}
