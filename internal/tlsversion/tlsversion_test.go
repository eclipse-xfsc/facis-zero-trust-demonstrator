package tlsversion

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func serve(t *testing.T, config *tls.Config) string {
	t.Helper()
	s := httptest.NewUnstartedServer(http.NotFoundHandler())
	s.TLS = config
	s.Config.ErrorLog = nil
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.Listener.Addr().String()
}

func TestProbe(t *testing.T) {
	// A listener that accepts and closes: every attempt ends without an answer about the version.
	closing, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closing.Close() }()
	go func() {
		for {
			c, err := closing.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	for name, c := range map[string]struct {
		address string
		want    [4]string
		only13  bool
	}{
		"TLS 1.3 only": {serve(t, &tls.Config{MinVersion: tls.VersionTLS13}), [4]string{Accepted, Refused, Refused, Refused}, true},
		"TLS 1.3 only, client certificate required": {
			serve(t, &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert}), [4]string{Accepted, Refused, Refused, Refused}, true},
		"TLS 1.3 only, post-quantum key exchange required": {
			serve(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}), [4]string{Accepted, Refused, Refused, Refused}, true},
		"TLS 1.2 minimum": {serve(t, &tls.Config{MinVersion: tls.VersionTLS12}), [4]string{Accepted, Accepted, Refused, Refused}, false},
		"TLS 1.2 minimum, client certificate required": {
			serve(t, &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAnyClientCert}), [4]string{Accepted, Accepted, Refused, Refused}, false},
		"TLS 1.0 minimum": {serve(t, &tls.Config{MinVersion: tls.VersionTLS10, CipherSuites: allSuites()}), [4]string{Accepted, Accepted, Accepted, Accepted}, false},
		"TLS 1.2 only":    {serve(t, &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}), [4]string{Refused, Accepted, Refused, Refused}, false},
		"no TLS answer":   {closing.Addr().String(), [4]string{Failed, Failed, Failed, Failed}, false},
		"nothing listens": {"127.0.0.1:1", [4]string{Failed, Failed, Failed, Failed}, false},
	} {
		t.Run(name, func(t *testing.T) {
			r := Probe(t.Context(), c.address, "", 5*time.Second)
			for i, a := range r.Attempts {
				if a.Outcome != c.want[i] {
					t.Errorf("%s: %s (%s), want %s", a.Version, a.Outcome, a.Error, c.want[i])
				}
			}
			if r.TLS13Only() != c.only13 {
				t.Errorf("TLS13Only is %v, want %v", r.TLS13Only(), c.only13)
			}
			if c.want[0] == Accepted && (r.Session == nil || r.Session.Key != "RSA-2048" || r.Session.CipherSuite == "" || r.Session.KeyExchange == "") {
				t.Errorf("session %+v", r.Session)
			}
		})
	}
	if (Result{}).TLS13Only() {
		t.Error("no attempt counts as TLS 1.3 only")
	}
}
