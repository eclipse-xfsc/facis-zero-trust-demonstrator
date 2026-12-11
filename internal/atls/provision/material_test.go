package provision

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// signer is a metadata CA and a signing certificate under it, as the pipeline holds them.
type signer struct {
	ca   *x509.Certificate
	leaf *x509.Certificate
	key  *ecdsa.PrivateKey
}

// newSigner creates a CA and a signer under it, both valid from an hour ago until notAfter (the CA
// an hour longer).
func newSigner(t *testing.T, name string, notAfter time.Time) signer {
	t.Helper()
	return newSignerUnder(t, name, notAfter.Add(time.Hour), notAfter)
}

// newSignerUnder creates a CA valid until caNotAfter and a signer under it valid until notAfter.
func newSignerUnder(t *testing.T, name string, caNotAfter, notAfter time.Time) signer {
	t.Helper()
	notBefore := time.Now().Add(-time.Hour)
	if notAfter.Before(notBefore) {
		notBefore = notAfter.Add(-time.Hour)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name + " CA"},
		NotBefore: notBefore, NotAfter: caNotAfter,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name + " signer"},
		NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(leafDER)
	return signer{ca: ca, leaf: leaf, key: key}
}

// sign is what CMC's metatool produces: a JWS in full serialization carrying the signer's chain.
func (s signer) sign(t *testing.T, payload []byte) []byte {
	t.Helper()
	x5c := []string{base64.StdEncoding.EncodeToString(s.leaf.Raw), base64.StdEncoding.EncodeToString(s.ca.Raw)}
	js, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: s.key}, (&jose.SignerOptions{}).WithHeader("x5c", x5c))
	if err != nil {
		t.Fatal(err)
	}
	obj, err := js.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(obj.FullSerialize())
}

// writeMaterial writes z's material signed by s at signedAt, as the signing step lays it out.
func writeMaterial(t *testing.T, z *Zone, s signer, signedAt time.Time) string {
	t.Helper()
	dir := t.TempDir()
	md, err := z.Metadata(signedAt)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range md {
		writeFile(t, filepath.Join(dir, name), s.sign(t, append(data, '\n')))
	}
	log, err := z.MeasurementLog()
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, MeasurementLogFile), append(log, '\n'))
	return dir
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// signedDocument is one document of z, signed by s at signedAt.
func signedDocument(t *testing.T, z *Zone, s signer, signedAt time.Time, name string) []byte {
	t.Helper()
	md, err := z.Metadata(signedAt)
	if err != nil {
		t.Fatal(err)
	}
	return s.sign(t, append(md[name], '\n'))
}

func mustParse(t *testing.T, config string) *Zone {
	t.Helper()
	z, err := Parse([]byte(config))
	if err != nil {
		t.Fatal(err)
	}
	return z
}

func TestVerifyMaterialAccepts(t *testing.T) {
	z := mustParse(t, goodZone)
	signedAt := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	metadataEnd := signedAt.AddDate(0, 0, 30)
	long := newSigner(t, "metadata", time.Now().AddDate(1, 0, 0))
	dir := writeMaterial(t, z, long, signedAt)
	roots := []*x509.Certificate{long.ca}

	m, err := VerifyMaterial(dir, roots, z, time.Now())
	if err != nil {
		t.Fatalf("the pipeline's own material: %v", err)
	}
	if !m.SignedAt.Equal(signedAt) || !m.NotAfter.Equal(metadataEnd) {
		t.Errorf("signed at %s, valid until %s; want %s and %s", m.SignedAt, m.NotAfter, signedAt, metadataEnd)
	}
	// The window is [signedAt, signedAt + validity): its first and its last second are inside.
	for name, now := range map[string]time.Time{"the signing second": signedAt, "the last second": metadataEnd.Add(-time.Second)} {
		if _, err := VerifyMaterial(dir, roots, z, now); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	// A signer that expires before the documents do ends the material's validity.
	short := newSigner(t, "short-lived", time.Now().Add(48*time.Hour))
	m, err = VerifyMaterial(writeMaterial(t, z, short, signedAt), []*x509.Certificate{short.ca}, z, time.Now())
	if err != nil {
		t.Fatalf("material of a short-lived signer: %v", err)
	}
	if !m.NotAfter.Equal(short.leaf.NotAfter) {
		t.Errorf("valid until %s, the signer's certificate expires at %s", m.NotAfter, short.leaf.NotAfter)
	}

	// A CA that expires before its signer ends the material's validity as well.
	shortCA := newSignerUnder(t, "short-lived CA", time.Now().Add(24*time.Hour), time.Now().AddDate(1, 0, 0))
	m, err = VerifyMaterial(writeMaterial(t, z, shortCA, signedAt), []*x509.Certificate{shortCA.ca}, z, time.Now())
	if err != nil {
		t.Fatalf("material under a short-lived CA: %v", err)
	}
	if !m.NotAfter.Equal(shortCA.ca.NotAfter) {
		t.Errorf("valid until %s, the CA expires at %s", m.NotAfter, shortCA.ca.NotAfter)
	}

	// The fixtures the refusals below build on verify where they should: another configuration
	// against itself, another signer against its own CA.
	changed := mustParse(t, strings.Replace(goodZone, "0123456789abcdef0", "1123456789abcdef0", 1))
	if _, err := VerifyMaterial(writeMaterial(t, changed, long, signedAt), roots, changed, time.Now()); err != nil {
		t.Errorf("the changed configuration against its own material: %v", err)
	}
	rogue := newSigner(t, "rogue", time.Now().AddDate(1, 0, 0))
	if _, err := VerifyMaterial(writeMaterial(t, z, rogue, signedAt), []*x509.Certificate{rogue.ca}, z, time.Now()); err != nil {
		t.Errorf("the rogue signer against its own CA: %v", err)
	}
}

func TestVerifyMaterialRefuses(t *testing.T) {
	z := mustParse(t, goodZone)
	changed := mustParse(t, strings.Replace(goodZone, "0123456789abcdef0", "1123456789abcdef0", 1))
	otherZone := mustParse(t, strings.Replace(goodZone, `"zone":"zone-x"`, `"zone":"zone-y"`, 1))
	shorter := mustParse(t, strings.Replace(goodZone, `"validity_days":30`, `"validity_days":7`, 1))
	signedAt := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	pipeline := newSigner(t, "metadata", time.Now().AddDate(1, 0, 0))
	rogue := newSigner(t, "rogue", time.Now().AddDate(1, 0, 0))
	expired := newSigner(t, "expired", time.Now().Add(-time.Minute))
	short := newSigner(t, "short-lived", time.Now().Add(48*time.Hour))
	roots := []*x509.Certificate{pipeline.ca}
	good := func() string { return writeMaterial(t, z, pipeline, signedAt) }
	replace := func(name string, data []byte) func() string {
		return func() string {
			dir := good()
			writeFile(t, filepath.Join(dir, name), data)
			return dir
		}
	}

	for name, tc := range map[string]struct {
		dir   func() string
		roots []*x509.Certificate
		zone  *Zone
		now   time.Time
		want  string
	}{
		"signed outside the metadata CA": {
			dir: func() string { return writeMaterial(t, z, rogue, signedAt) }, want: "does not verify against the metadata CA",
		},
		"signed by a signer whose certificate has expired": {
			dir: func() string { return writeMaterial(t, z, expired, signedAt) }, roots: []*x509.Certificate{expired.ca},
			want: "does not verify against the metadata CA",
		},
		"signed for another configuration": {
			dir: func() string { return writeMaterial(t, changed, pipeline, signedAt) }, want: ManifestFile + ": it is not what the configuration",
		},
		"signed for the configuration before its validity changed": {
			dir: good, zone: shorter, want: ManifestFile + ": it is not what the configuration",
		},
		"the image description of another zone": {
			dir:  replace(ImageDescriptionFile, signedDocument(t, otherZone, pipeline, signedAt, ImageDescriptionFile)),
			want: ImageDescriptionFile + ": it is not what the configuration",
		},
		"the image description of another signing": {
			dir:  replace(ImageDescriptionFile, signedDocument(t, z, pipeline, signedAt.Add(-time.Hour), ImageDescriptionFile)),
			want: "not of one signing",
		},
		"the measurement log of another configuration": {
			dir: func() string {
				log, _ := changed.MeasurementLog()
				return replace(MeasurementLogFile, log)()
			}, want: "is not the measurement log",
		},
		"a payload edited after signing": {
			dir: func() string {
				dir := good()
				other, _ := changed.Metadata(signedAt)
				signed, _ := os.ReadFile(filepath.Join(dir, ManifestFile))
				writeFile(t, filepath.Join(dir, ManifestFile), swapPayload(t, signed, append(other[ManifestFile], '\n')))
				return dir
			}, zone: changed, want: "does not verify against the metadata CA",
		},
		"a document that is not signed at all": {
			dir: func() string {
				md, _ := z.Metadata(signedAt)
				return replace(ManifestFile, md[ManifestFile])()
			}, want: "does not verify against the metadata CA",
		},
		"expired": {dir: good, now: signedAt.AddDate(0, 0, 30), want: "valid from"},
		// Asked about a moment after the signer's certificate expires, within the documents' validity.
		"asked about a time after the signer's chain expires": {
			dir: func() string { return writeMaterial(t, z, short, signedAt) }, roots: []*x509.Certificate{short.ca},
			now: time.Now().Add(72 * time.Hour), want: "a certificate of its signer's chain expired at",
		},
		"not yet valid": {dir: good, now: signedAt.Add(-time.Second), want: "valid from"},
		"no metadata CA": {
			dir: good, roots: []*x509.Certificate{}, want: "no metadata CA",
		},
	} {
		if tc.roots == nil {
			tc.roots = roots
		}
		if tc.zone == nil {
			tc.zone = z
		}
		if tc.now.IsZero() {
			tc.now = time.Now()
		}
		_, err := VerifyMaterial(tc.dir(), tc.roots, tc.zone, tc.now)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, tc.want)
		}
		if errors.Is(err, ErrMaterialUnreadable) {
			t.Errorf("%s: reported as unreadable, it was read and refused", name)
		}
	}
}

// Material that cannot be read is not material that was refused.
func TestVerifyMaterialUnreadable(t *testing.T) {
	z := mustParse(t, goodZone)
	signedAt := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	pipeline := newSigner(t, "metadata", time.Now().AddDate(1, 0, 0))
	roots := []*x509.Certificate{pipeline.ca}
	for _, missing := range []string{ManifestFile, ImageDescriptionFile, MeasurementLogFile} {
		dir := writeMaterial(t, z, pipeline, signedAt)
		if err := os.Remove(filepath.Join(dir, missing)); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyMaterial(dir, roots, z, time.Now()); !errors.Is(err, ErrMaterialUnreadable) || !errors.Is(err, os.ErrNotExist) {
			t.Errorf("without %s: %v", missing, err)
		}
	}
	if _, err := VerifyMaterial(filepath.Join(t.TempDir(), "absent"), roots, z, time.Now()); !errors.Is(err, ErrMaterialUnreadable) {
		t.Errorf("a directory that does not exist: %v", err)
	}
}

// swapPayload replaces the payload of a JWS in full serialization and keeps its signature.
func swapPayload(t *testing.T, signed, payload []byte) []byte {
	t.Helper()
	const key = `"payload":"`
	s := string(signed)
	i := strings.Index(s, key)
	if i < 0 {
		t.Fatal("no payload member in the JWS")
	}
	j := strings.Index(s[i+len(key):], `"`)
	return []byte(s[:i+len(key)] + base64.RawURLEncoding.EncodeToString(payload) + s[i+len(key)+j:])
}
