package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/trustlist"
)

const fixture = "../../../services/verification-service/testdata/tspa/"

// docs answers GETs from a map and records every URL asked for.
type docs struct {
	files map[string][]byte
	asked []string
}

func (d *docs) RoundTrip(r *http.Request) (*http.Response, error) {
	d.asked = append(d.asked, r.URL.String())
	b, ok := d.files[r.URL.String()]
	if !ok {
		return nil, errors.New("not served")
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(b)), Request: r}, nil
}

// The re-signed VC verifies under the issuer's key, and the reader then asks for the new list location.
func TestTheResignedVCVerifiesAndPointsAtTheNewLocation(t *testing.T) {
	const did = "did:web:tspa.local.test"
	raw, err := os.ReadFile(fixture + "vc.json")
	if err != nil {
		t.Fatal(err)
	}
	var vc map[string]any
	if err := json.Unmarshal(raw, &vc); err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	b64 := base64.RawURLEncoding.EncodeToString
	key, _ := json.Marshal(map[string]string{"kty": "OKP", "crv": "Ed25519", "d": b64(priv.Seed()), "x": b64(pub)})
	vm, _ := vc["proof"].(map[string]any)["verificationMethod"].(string)
	vcPath, keyPath := filepath.Join(dir, "vc.json"), filepath.Join(dir, "key.jwk")
	if err := os.WriteFile(vcPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	const list = "http://tspa.local.test/tspa-service/tspa/v1/facis-ztd.local/trust-list"
	signed, err := resign(vcPath, keyPath, list)
	if err != nil {
		t.Fatal(err)
	}
	didDoc, _ := json.Marshal(map[string]any{
		"@context": []string{"https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/jws-2020/v1"}, "id": did,
		"verificationMethod": []any{map[string]any{"id": vm, "type": "JsonWebKey2020", "controller": did,
			"publicKeyJwk": map[string]string{"kty": "OKP", "crv": "Ed25519", "x": b64(pub)}}},
		"assertionMethod": []string{vm}})
	served := &docs{files: map[string][]byte{"https://tspa.test/vc": signed, "https://tspa.local.test/.well-known/did.json": didDoc}}
	issued, _ := time.Parse(time.RFC3339, vc["issuanceDate"].(string))
	v := &trustlist.Verifier{HTTP: &http.Client{Transport: served}, Now: func() time.Time { return issued.Add(time.Hour) }}
	_, _, err = v.TrustList(context.Background(), did, "https://tspa.test/vc")
	if err == nil || !strings.HasPrefix(err.Error(), "trust list:") {
		t.Fatalf("verification did not reach the list: %v", err)
	}
	if last := served.asked[len(served.asked)-1]; last != list {
		t.Fatalf("the reader asked for %s last, want %s", last, list)
	}
	// The same VC with its location changed afterwards no longer verifies.
	var tampered map[string]any
	_ = json.Unmarshal(signed, &tampered)
	tampered["credentialSubject"].(map[string]any)["trustlistURI"] = "https://elsewhere.test/list"
	served.files["https://tspa.test/vc"], _ = json.Marshal(tampered)
	if _, _, err := v.TrustList(context.Background(), did, "https://tspa.test/vc"); err == nil || strings.HasPrefix(err.Error(), "trust list:") {
		t.Fatalf("a tampered VC: %v", err)
	}
}
