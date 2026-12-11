package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/provision"
)

// An unreachable cmcd is "no report" (exit 3), not a rejected report (exit 2).
func TestCheckWithoutCmcdExitsThree(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}

	err = check([]string{"--zone", "../../deployment/attestation/zone-a.json", "--cmcd", addr, "--ca", ca, "--timeout", "2s"})
	if code := exitCode(err); code != 3 {
		t.Fatalf("exit %d for %v", code, err)
	}
	if exitCode(checkFailed{errors.New("rejected")}) != 2 || exitCode(errors.New("usage")) != 1 || exitCode(nil) != 0 {
		t.Fatal("exit codes")
	}
}

// testCA is a throwaway metadata CA with a signer under it, and the CA certificate as a PEM file.
type testCA struct {
	file   string
	leaf   *x509.Certificate
	ca     *x509.Certificate
	signer *ecdsa.PrivateKey
}

func newTestCA(t *testing.T) testCA {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "signer"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0)}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(leafDER)
	file := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return testCA{file: file, leaf: leaf, ca: ca, signer: key}
}

// signedMaterial renders the zone file and signs its two documents with c, as the signing step
// does with metatool: a directory holding the material as delivery receives it.
func signedMaterial(t *testing.T, zone string, c testCA) string {
	t.Helper()
	dir := t.TempDir()
	if err := render([]string{"--zone", zone, "--out", dir}); err != nil {
		t.Fatal(err)
	}
	x5c := []string{base64.StdEncoding.EncodeToString(c.leaf.Raw), base64.StdEncoding.EncodeToString(c.ca.Raw)}
	js, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: c.signer}, (&jose.SignerOptions{}).WithHeader("x5c", x5c))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{provision.ManifestFile, provision.ImageDescriptionFile} {
		raw, err := os.ReadFile(filepath.Join(dir, "unsigned", name))
		if err != nil {
			t.Fatal(err)
		}
		obj, err := js.Sign(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(obj.FullSerialize()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// stdoutOf runs f and returns what it printed.
func stdoutOf(t *testing.T, f func() error) (string, error) {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdout
	os.Stdout = file
	defer func() { os.Stdout = saved }()
	runErr := f()
	os.Stdout = saved
	_ = file.Close()
	out, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(out), runErr
}

const zoneA = "../../deployment/attestation/zone-a.json"

// verify accepts what the signing step produces and prints what delivery and the release read:
// the zone, the signing time, the end of validity and the aggregate.
func TestVerifyAcceptsSignedMaterial(t *testing.T) {
	ca := newTestCA(t)
	dir := signedMaterial(t, zoneA, ca)
	out, err := stdoutOf(t, func() error { return verify([]string{"--zone", zoneA, "--dir", dir, "--ca", ca.file}) })
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	var got map[string]string
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("output %q: %v", out, err)
	}
	var want expected
	raw, _ := os.ReadFile(filepath.Join(dir, expectedFile))
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if got["zone"] != "zone-a" || got["aggregate"] != want.Aggregate || len(want.Aggregate) != 64 {
		t.Errorf("output %v, expected values %+v", got, want)
	}
	for _, key := range []string{"signed_at", "not_after"} {
		if _, err := time.Parse(time.RFC3339, got[key]); err != nil {
			t.Errorf("%s %q: %v", key, got[key], err)
		}
	}

	// expected.json is checked when it is there, and its absence is not a refusal.
	if err := os.Remove(filepath.Join(dir, expectedFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := stdoutOf(t, func() error { return verify([]string{"--zone", zoneA, "--dir", dir, "--ca", ca.file}) }); err != nil {
		t.Errorf("verify without expected.json: %v", err)
	}
}

// What verify refuses is exit 2 and names the reason; what it cannot read, or was not told, is
// exit 1: a caller must be able to tell refused material from a check that did not run.
func TestVerifyExitCodes(t *testing.T) {
	ca := newTestCA(t)
	other := newTestCA(t)
	unsigned := func() string {
		dir := signedMaterial(t, zoneA, ca)
		for _, name := range []string{provision.ManifestFile, provision.ImageDescriptionFile} {
			raw, _ := os.ReadFile(filepath.Join(dir, "unsigned", name))
			if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	// withExpected is signed material whose expected.json has been through edit.
	withExpected := func(edit func(rendered string) string) string {
		dir := signedMaterial(t, zoneA, ca)
		raw, err := os.ReadFile(filepath.Join(dir, expectedFile))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, expectedFile), []byte(edit(string(raw))), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	zeros := strings.Repeat("0", 64)
	withoutLog := func() string {
		dir := signedMaterial(t, zoneA, ca)
		if err := os.Remove(filepath.Join(dir, provision.MeasurementLogFile)); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	for name, tc := range map[string]struct {
		args []string
		code int
		want string
	}{
		"unsigned documents":           {[]string{"--zone", zoneA, "--dir", unsigned(), "--ca", ca.file}, 2, "does not verify against the metadata CA"},
		"another metadata CA":          {[]string{"--zone", zoneA, "--dir", signedMaterial(t, zoneA, ca), "--ca", other.file}, 2, "does not verify against the metadata CA"},
		"another zone's configuration": {[]string{"--zone", "../../deployment/attestation/zone-b.json", "--dir", signedMaterial(t, zoneA, ca), "--ca", ca.file}, 2, "is not what the configuration"},
		"expected values of another": {[]string{"--zone", zoneA, "--dir", withExpected(func(string) string {
			return `{"zone":"zone-a","template_hashes":{},"aggregate":"` + zeros + `"}`
		}), "--ca", ca.file}, 2, "expected.json"},
		// Documents that decode to the right values without being the rendered file.
		"expected values with a second document": {[]string{"--zone", zoneA, "--dir", withExpected(func(r string) string {
			return r + `{"aggregate":"` + zeros + `"}`
		}), "--ca", ca.file}, 2, "expected.json"},
		"expected values with a repeated key": {[]string{"--zone", zoneA, "--dir", withExpected(func(r string) string {
			return strings.Replace(r, `"zone"`, `"aggregate": "`+zeros+`", "zone"`, 1)
		}), "--ca", ca.file}, 2, "expected.json"},
		"expected values under other key names": {[]string{"--zone", zoneA, "--dir", withExpected(func(r string) string {
			return strings.Replace(r, `"aggregate"`, `"AGGREGATE"`, 1)
		}), "--ca", ca.file}, 2, "expected.json"},
		"a directory that is not there": {[]string{"--zone", zoneA, "--dir", filepath.Join(t.TempDir(), "absent"), "--ca", ca.file}, 1, "cannot be read"},
		"material without its log":      {[]string{"--zone", zoneA, "--dir", withoutLog(), "--ca", ca.file}, 1, "cannot be read"},
		"no CA given":                   {[]string{"--zone", zoneA, "--dir", signedMaterial(t, zoneA, ca)}, 1, "verify needs"},
	} {
		_, err := stdoutOf(t, func() error { return verify(tc.args) })
		if code := exitCode(err); code != tc.code || err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: exit %d, %v; want exit %d and %q", name, exitCode(err), err, tc.code, tc.want)
		}
	}
}
