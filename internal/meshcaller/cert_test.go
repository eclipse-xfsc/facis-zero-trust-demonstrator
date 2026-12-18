package meshcaller

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/url"
	"testing"
	"time"
)

func certPEM(t *testing.T, uri string, notAfter time.Time) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u, _ := url.Parse(uri)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: notAfter.Add(-time.Hour), NotAfter: notAfter, URIs: []*url.URL{u}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// What Envoy writes with set_current_client_cert_details {uri, cert}: Cert is quoted URL-encoded PEM.
func envoyXFCCWithCert(uri, pemText string) string {
	return envoyXFCC(uri) + `;Cert="` + url.QueryEscape(pemText) + `"`
}

func TestForwardedCertificate(t *testing.T) {
	exp := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	c, err := ForwardedCertificate(request(envoyXFCCWithCert(guard, certPEM(t, guard, exp))), guard)
	if err != nil || !c.NotAfter.Equal(exp) {
		t.Fatalf("got %v, %v", c, err)
	}
	for name, r := range map[string]struct{ field, id string }{
		"no cert":          {envoyXFCC(guard), guard},
		"another identity": {envoyXFCCWithCert(guard, certPEM(t, mallory, exp)), guard},
		"not PEM":          {envoyXFCC(guard) + `;Cert="garbage"`, guard},
		"two elements":     {envoyXFCCWithCert(guard, certPEM(t, guard, exp)) + "," + envoyXFCCWithCert(guard, certPEM(t, guard, exp)), guard},
	} {
		if _, err := ForwardedCertificate(request(r.field), r.id); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
