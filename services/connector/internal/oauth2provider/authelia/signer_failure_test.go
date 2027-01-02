package authelia

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/transit"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/connector/internal/dpoptest"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/connector/internal/oauth2provider"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/connector/internal/signing"
)

// lostTransit is OpenBao transit lost after the provider was built: the key's public half was read
// at start, but every signature now fails as OpenBao's error status would make it fail or, when
// hangs is set, never comes back until the request's deadline ends the call, as a call to an
// OpenBao that does not answer does.
type lostTransit struct {
	key   *ecdsa.PrivateKey
	hangs bool
}

func (f *lostTransit) Sign(ctx context.Context, _ transit.KeyVersion, _ []byte) ([]byte, error) {
	if f.hangs {
		<-ctx.Done()

		return nil, fmt.Errorf("transit: sign: %w", ctx.Err())
	}

	return nil, &transit.StatusError{Op: "sign", Status: http.StatusServiceUnavailable}
}

func (f *lostTransit) PublicKey(context.Context, transit.KeyVersion) (*ecdsa.PublicKey, error) {
	return &f.key.PublicKey, nil
}

func (f *lostTransit) EnsureKey(context.Context, string) (transit.KeyVersion, error) {
	return transit.KeyVersion{}, nil
}

// signerDeadline stands in for the connector's request deadline (5 s, services/connector), short
// here so a hanging signer is cut quickly.
const signerDeadline = 300 * time.Millisecond

// Transit lost after start issues nothing, by either grant: the token endpoint answers 500 with the
// reason server_error (TOK-SERVER-ERROR) and no token, no access token is stored and, for the
// verified-presentation grant, the challenge stays unconsumed and no outcome is committed. A signer
// that never answers is cut by the request's deadline and refused the same way.
func TestSignerLost_IssuesNoToken(t *testing.T) {
	for _, hangs := range []bool{false, true} {
		mode := "transit fails"
		if hangs {
			mode = "transit hangs"
		}

		t.Run(mode+", client_credentials", func(t *testing.T) {
			h, tokens := lostSignerHarness(t, hangs)
			h.seedClient("participant", true, []string{resourceScope}, []string{resourceAudience})

			started := time.Now()
			got := h.token("participant", h.tokenProof(dpoptest.NewKey(t)), []string{resourceScope}, resourceAudience)
			wantNoToken(t, h, tokens, got, time.Since(started))
		})

		t.Run(mode+", verified presentation", func(t *testing.T) {
			h, tokens := lostSignerHarness(t, hangs)
			h.seedVPClient(vpClient)

			challenge := h.newChallenge(vpClient, resourceAudience)
			started := time.Now()
			got := h.grant(vpClient, h.tokenProof(dpoptest.NewKey(t)), h.sign(verifiedOutcome(vpClient, challenge, resourceAudience)), challenge, resourceAudience)
			wantNoToken(t, h, tokens, got, time.Since(started))

			if stored, err := h.stores.Challenges.GetChallenge(t.Context(), challenge); err != nil || !stored.ConsumedAt.IsZero() {
				t.Errorf("challenge: %+v, %v; want unconsumed", stored, err)
			}

			h.wantNothingCommitted(t) // on the PostgreSQL store (CONNECTOR_TEST_STORE=pg); the memory store commits nothing to read
		})
	}
}

// lostSignerHarness is a verified-presentation harness whose provider signs through signing.Transit
// over a lostTransit, behind a request deadline, with the access tokens it stores recorded.
func lostSignerHarness(t *testing.T, hangs bool) (*vpHarness, *recordingTokens) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	signer, err := signing.NewTransit(t.Context(), &lostTransit{key: key, hangs: hangs}, transit.KeyVersion{Name: "connector-at", Version: 1})
	if err != nil {
		t.Fatal(err)
	}

	h := newVPHarness(t, nil)
	h.signer.TokenSigner = signer // the provider holds h.signer; the restart below rebuilds it on this key

	tokens := &recordingTokens{TokenStore: h.stores.AccessTokens}
	h.stores.AccessTokens = tokens
	h.restart()

	// The harness serves a *http.ServeMux; the deadline goes in front of it in another.
	inner := h.handler.Load().(http.Handler)
	bounded := http.NewServeMux()
	bounded.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), signerDeadline)
		defer cancel()
		inner.ServeHTTP(w, r.WithContext(ctx))
	})
	h.handler.Store(bounded)

	return h, tokens
}

// wantNoToken checks a refusal of the signer's: the request reached it, was answered 500
// server_error without a token in time, and stored no access token.
func wantNoToken(t *testing.T, h *vpHarness, tokens *recordingTokens, got result, took time.Duration) {
	t.Helper()

	if h.signer.signed.Load() == 0 {
		t.Error("the request never reached the signer")
	}

	if got.status != http.StatusInternalServerError || got.str("access_token") != "" {
		t.Errorf("status %d, body %v; want 500 without a token", got.status, got.body)
	}

	if got.reason() != oauth2provider.CodeServerError || got.str("error") != "server_error" {
		t.Errorf("error %q reason %q, want server_error and %q (TOK-SERVER-ERROR)", got.str("error"), got.reason(), oauth2provider.CodeServerError)
	}

	if tokens.signature != "" {
		t.Error("an access token was stored")
	}

	if took > signerDeadline+2*time.Second {
		t.Errorf("answered after %s: the deadline did not end the signer's call", took)
	}
}
