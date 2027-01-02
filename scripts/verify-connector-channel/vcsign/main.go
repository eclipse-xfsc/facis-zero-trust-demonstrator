// Command vcsign re-signs a trust-list VC with another list location, for the refusal of an http:// list
// location in scripts/verify-connector-channel (kind.sh): the VC the run's TSPA issued, its trustlistURI
// replaced, signed again with the run's own trust-list key the way the TSPA signs it (a JsonWebSignature2020
// proof, EdDSA over the SHA-256 of the URDNA2015 forms of the proof options and of the document, as
// internal/trustlist verifies it), so that a reader verifies it and then meets the location it refuses.
//
//	go run ./scripts/verify-connector-channel/vcsign <vc.json> <signing-key.jwk> <trustlistURI> >out.json
//
// The key is the run's Ed25519 JWK (kty OKP, crv Ed25519, d, x). Exit status: 0 written, 1 failed, 2 usage.
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/trustlist"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil)).With("component", "vcsign")
	if len(os.Args) != 4 {
		log.Error("bad arguments", "usage", "vcsign <vc.json> <signing-key.jwk> <trustlistURI>")
		os.Exit(2)
	}
	out, err := resign(os.Args[1], os.Args[2], os.Args[3])
	if err != nil {
		log.Error("the VC was not re-signed", "cause", err.Error())
		os.Exit(1)
	}
	if _, err := os.Stdout.Write(append(out, '\n')); err != nil {
		log.Error("the VC was not written", "cause", err.Error())
		os.Exit(1)
	}
}

func resign(vcPath, keyPath, listURI string) ([]byte, error) {
	var vc map[string]any
	raw, err := os.ReadFile(vcPath)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &vc); err != nil {
		return nil, fmt.Errorf("the VC: %w", err)
	}
	var jwk struct{ Kty, Crv, D, X string }
	raw, err = os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &jwk); err != nil || jwk.Kty != "OKP" || jwk.Crv != "Ed25519" {
		return nil, errors.New("the key is not an Ed25519 JWK")
	}
	seed, err := base64.RawURLEncoding.DecodeString(jwk.D)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("the key's d is not an Ed25519 seed")
	}
	subject, ok := vc["credentialSubject"].(map[string]any)
	if !ok {
		return nil, errors.New("the VC has no credentialSubject")
	}
	old, ok := vc["proof"].(map[string]any)
	if !ok {
		return nil, errors.New("the VC has no proof")
	}
	subject["trustlistURI"] = listURI
	delete(vc, "proof")
	proof := map[string]any{"type": "JsonWebSignature2020", "created": time.Now().UTC().Format(time.RFC3339),
		"proofPurpose": "assertionMethod", "verificationMethod": old["verificationMethod"]}
	options := map[string]any{"@context": vc["@context"]}
	for k, v := range proof {
		options[k] = v
	}
	hOpts, err := trustlist.CanonicalSHA256(options)
	if err != nil {
		return nil, err
	}
	hDoc, err := trustlist.CanonicalSHA256(vc)
	if err != nil {
		return nil, err
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","b64":false,"crit":["b64"]}`))
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), append([]byte(header+"."), append(hOpts, hDoc...)...))
	proof["jws"] = header + ".." + base64.RawURLEncoding.EncodeToString(sig)
	vc["proof"] = proof
	return json.Marshal(vc)
}
