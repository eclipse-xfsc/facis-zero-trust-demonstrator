package meshcaller

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
)

// ErrNoCertificate is returned when the sidecar forwarded no usable certificate for the caller.
var ErrNoCertificate = errors.New("caller: no forwarded certificate")

// ForwardedCertificate returns the client certificate the receiving sidecar verified when the
// connection was set up, as it forwards it in the single X-Forwarded-Client-Cert element under Cert
// (URL-encoded PEM; set_current_client_cert_details.cert, zone-policy's xfcc-sanitize-set). The
// certificate must name id, the caller Authenticate returned, as its URI SAN. Envoy forwards the
// certificate of the connection's handshake on every request of that connection, a reused or a
// resumed one too, so its NotAfter is the caller credential's actual expiry (ZT-52).
func ForwardedCertificate(r *http.Request, id string) (*x509.Certificate, error) {
	var elements []map[string][]string
	for _, field := range r.Header.Values(headerXFCC) {
		parsed, err := ParseXFCC(field)
		if err != nil {
			return nil, ErrNoCertificate
		}
		elements = append(elements, parsed...)
	}
	if len(elements) != 1 || len(elements[0]["cert"]) != 1 {
		return nil, ErrNoCertificate
	}
	raw, err := url.QueryUnescape(elements[0]["cert"][0])
	if err != nil {
		return nil, ErrNoCertificate
	}
	block, rest := pem.Decode([]byte(raw))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) > 0 {
		return nil, ErrNoCertificate
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, ErrNoCertificate
	}
	for _, u := range cert.URIs {
		if u.String() == id {
			return cert, nil
		}
	}
	return nil, ErrNoCertificate
}
