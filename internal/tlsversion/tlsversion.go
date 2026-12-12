// Package tlsversion finds out which TLS versions a server accepts, one handshake per version.
//
// Only the server's own answer about the version counts. A server refuses a version with the
// protocol_version alert; a timeout, a reset or any other alert proves nothing about it. A server
// accepts a version once it has chosen it, even when the handshake then fails for another reason: one
// that asks for a client certificate the probe does not have has still accepted the version.
package tlsversion

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"time"
)

// Outcomes of one attempt.
const (
	Accepted = "accepted" // the server chose the version
	Refused  = "refused"  // the server sent the protocol_version alert
	Failed   = "failed"   // neither: the attempt says nothing about the version
)

// Versions are the versions tried, each on its own connection: a server may refuse TLS 1.2 and still
// accept an older version, since a client names the versions it supports as a set (RFC 8446, 4.2.1).
var Versions = []uint16{tls.VersionTLS13, tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10}

// Attempt is one handshake offering exactly one version.
type Attempt struct {
	Version string `json:"version"`
	Outcome string `json:"outcome"`
	Error   string `json:"error,omitempty"`
}

// Session is what the server chose and presented in the TLS 1.3 attempt.
type Session struct {
	CipherSuite string `json:"cipherSuite"`
	KeyExchange string `json:"keyExchange"`
	Key         string `json:"key"`
	Signature   string `json:"signature"`
	NotAfter    string `json:"notAfter"`
}

// Result is every attempt against one server.
type Result struct {
	Attempts []Attempt `json:"attempts"`
	Session  *Session  `json:"session,omitempty"`
}

// TLS13Only reports whether the server accepted TLS 1.3 and refused every older version.
func (r Result) TLS13Only() bool {
	if len(r.Attempts) != len(Versions) {
		return false
	}
	for i, a := range r.Attempts {
		want := Refused
		if Versions[i] == tls.VersionTLS13 {
			want = Accepted
		}
		if a.Version != tls.VersionName(Versions[i]) || a.Outcome != want {
			return false
		}
	}
	return true
}

// Probe attempts every version against address, asking for serverName (none when empty).
func Probe(ctx context.Context, address, serverName string, timeout time.Duration) Result {
	var r Result
	for _, version := range Versions {
		a, s := attempt(ctx, address, serverName, version, timeout)
		r.Attempts = append(r.Attempts, a)
		if version == tls.VersionTLS13 {
			r.Session = s
		}
	}
	return r
}

func attempt(ctx context.Context, address, serverName string, version uint16, timeout time.Duration) (Attempt, *Session) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	a := Attempt{Version: tls.VersionName(version), Outcome: Failed}
	var session *Session
	config := &tls.Config{
		ServerName: serverName,
		MinVersion: version,
		MaxVersion: version,
		// The probe sends nothing and trusts nothing it reads: it asks about the version. The
		// certificates of the control planes are not issued for a name a client outside could check.
		InsecureSkipVerify: true, //nolint:gosec // see above
		// Every suite the library knows, so that a refusal of an old version is not a lack of a suite.
		CipherSuites: allSuites(),
		// Runs once the server has chosen the version and sent its certificate.
		VerifyConnection: func(state tls.ConnectionState) error {
			a.Outcome = Accepted
			session = describe(state)
			return nil
		},
	}
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		a.Error = err.Error()
		return a, nil
	}
	defer func() { _ = raw.Close() }()
	if err := tls.Client(raw, config).HandshakeContext(ctx); err != nil {
		a.Error = err.Error()
		if a.Outcome != Accepted && RefusedVersion(err) {
			a.Outcome = Refused
		}
	}
	return a, session
}

func allSuites() []uint16 {
	var ids []uint16
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		ids = append(ids, s.ID)
	}
	return ids
}

func describe(state tls.ConnectionState) *Session {
	s := &Session{CipherSuite: tls.CipherSuiteName(state.CipherSuite), KeyExchange: state.CurveID.String()}
	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		s.Key = keyName(leaf)
		s.Signature = leaf.SignatureAlgorithm.String()
		s.NotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
	}
	return s
}

func keyName(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case interface{ Size() int }: // an RSA key: its size in bytes
		return fmt.Sprintf("RSA-%d", k.Size()*8)
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return c.PublicKeyAlgorithm.String()
}

// RefusedVersion reports whether err is the peer's protocol_version alert, which a server sends when it
// supports none of the versions the client offers (RFC 8446, section 6.2). crypto/tls reports an alert
// from the peer as a net.OpError of the operation "remote error" and does not export the alert's type,
// so its text is what there is to compare.
func RefusedVersion(err error) bool {
	var remote *net.OpError
	return errors.As(err, &remote) && remote.Op == "remote error" &&
		remote.Err != nil && remote.Err.Error() == "tls: protocol version not supported"
}
