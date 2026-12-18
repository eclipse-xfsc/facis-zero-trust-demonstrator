package atls_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"testing"
	"time"

	ar "github.com/Fraunhofer-AISEC/cmc/attestationreport"
	"github.com/Fraunhofer-AISEC/cmc/attestedtls"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/atlstest"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/internal/testhook"
)

// honestClient runs the client's side of a mutual exchange by hand with zone's own report, returns
// the listener's handshake-complete message, then answers it with success.
func honestClient(t *testing.T, addr string, zone *atlstest.Zone) (*tls.Conn, attestedtls.AtlsHandshakeComplete) {
	t.Helper()
	c := fakeTLSClient(t, addr, zone)
	sendMsg(t, c, attestedtls.AtlsHandshakeRequest{Version: atlsVersion, Attest: attestedtls.Attest_Mutual})
	recvMsg(t, c) // the listener's request
	sendMsg(t, c, attestedtls.AtlsHandshakeResponse{Version: atlsVersion, Report: zone.Report(t, bindNonce(exporter(t, c), zone.Cert.Certificate[0]))})
	done, _ := completeAfter(t, c)
	sendMsg(t, c, attestedtls.AtlsHandshakeComplete{Version: atlsVersion, Success: true})
	return c, done
}

// honestServer answers one dialer by hand with zone's own report and success, and returns its
// address and the dialer's handshake-complete message.
func honestServer(t *testing.T, zone *atlstest.Zone) (string, <-chan attestedtls.AtlsHandshakeComplete) {
	t.Helper()
	got := make(chan attestedtls.AtlsHandshakeComplete, 1)
	addr := fakeTLSServer(t, zone, func(c *tls.Conn) {
		sendMsg(t, c, attestedtls.AtlsHandshakeRequest{Version: atlsVersion, Attest: attestedtls.Attest_Mutual})
		recvMsg(t, c) // the dialer's request
		sendMsg(t, c, attestedtls.AtlsHandshakeResponse{Version: atlsVersion, Report: zone.Report(t, bindNonce(exporter(t, c), zone.Cert.Certificate[0]))})
		recvMsg(t, c) // the dialer's response
		var done attestedtls.AtlsHandshakeComplete
		if err := json.Unmarshal(recvMsg(t, c), &done); err != nil {
			t.Errorf("the dialer's handshake-complete message is not JSON: %v", err)
		}
		sendMsg(t, c, attestedtls.AtlsHandshakeComplete{Version: atlsVersion, Success: true})
		got <- done
		silentUntilCleanup(t)(c)
	})
	return addr, got
}

// expireEvidence makes the wrapper read the peer's evidence as valid until an hour ago, after
// CMC's verifier passed it: only the wrapper's own validity check can refuse it.
func expireEvidence(cfg atls.Config) atls.Config {
	return testhook.RewriteResult(cfg, func(r *ar.AttestationResult) bool {
		r.Metadata.ImageDescriptionResult.Validity = &ar.Validity{
			NotBefore: time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339),
			NotAfter:  time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
		}
		return true
	}).(atls.Config)
}

// errMismatch stands for the TRAIN check's refusal; internal/connectorgateway runs the real one.
var errMismatch = errors.New("the peer's measurement is not the one TRAIN expects")

// verdictCases are the end's own checks after CMC's verification passed, and what each refuses as.
var verdictCases = []struct {
	name   string
	config func(atls.Config) atls.Config
	want   error // nil: accepted
}{
	{"accepted", func(c atls.Config) atls.Config { return c }, nil},
	{"warn verdict", func(c atls.Config) atls.Config { return atlstest.ForceVerdict(c, "warn") }, atls.ErrNotAttested},
	{"expired evidence", expireEvidence, atls.ErrEvidenceExpired},
	{"TRAIN measurement mismatch", func(c atls.Config) atls.Config {
		c.PeerVerifier = atls.PeerVerifierFunc(func(context.Context, atls.PeerAttestation) error { return errMismatch })
		return c
	}, atls.ErrPeerRejected},
}

// checkComplete asserts that the handshake-complete message on the wire carries this end's whole
// verdict: success only for a peer it accepts, a failure with an error for one it refuses (ZT-32).
func checkComplete(t *testing.T, done attestedtls.AtlsHandshakeComplete, accepted bool) {
	t.Helper()
	if done.Version != atlsVersion {
		t.Fatalf("handshake-complete version %q, want %q", done.Version, atlsVersion)
	}
	if done.Success != accepted || accepted != (done.Error == "") {
		t.Fatalf("handshake-complete %+v for a peer this end %s", done, map[bool]string{true: "accepts", false: "refuses"}[accepted])
	}
}

// ZT-32, ZT-68: the listener's handshake-complete message reports its own refusals as failure.
func TestListenerVerdictOnTheWire(t *testing.T) {
	for _, c := range verdictCases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			ln := listen(t, c.config(f.b.Config(t, f.a)))
			acc := acceptOne(ln, 15*time.Second)
			cli, done := honestClient(t, ln.Addr().String(), f.a)
			checkComplete(t, done, c.want == nil)
			a := <-acc
			if c.want == nil {
				if a.err != nil {
					t.Fatalf("accept: %v", a.err)
				}
				_ = a.conn.Close()
				return
			}
			if a.conn != nil {
				t.Fatal("a channel was returned")
			}
			assertRefusal(t, a.err, c.want)
			expectClosed(t, cli)
		})
	}
}

// ZT-32, ZT-68: the dialer's handshake-complete message reports its own refusals as failure.
func TestDialerVerdictOnTheWire(t *testing.T) {
	for _, c := range verdictCases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			addr, got := honestServer(t, f.b)
			conn, err := dial(t, addr, c.config(f.a.Config(t, f.b)))
			select {
			case done := <-got:
				checkComplete(t, done, c.want == nil)
			case <-time.After(15 * time.Second):
				t.Fatal("the dialer sent no handshake-complete message")
			}
			if c.want == nil {
				if err != nil {
					t.Fatalf("dial: %v", err)
				}
				_ = conn.Close()
				return
			}
			if conn != nil {
				t.Fatal("a channel was returned")
			}
			assertRefusal(t, err, c.want)
		})
	}
}
