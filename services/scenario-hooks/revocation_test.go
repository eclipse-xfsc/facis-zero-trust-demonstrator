package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/connectorclient"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/if03"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/if03/if03fixture"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/jose"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/sdjwt"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/sdjwt/sdjwtfixture"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/statuslist"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/statuslist/statuslistfixture"
)

const (
	testIssuer   = "https://issuer.zone-a.test"
	testKid      = "demonstrator-issuer-v1"
	testRoute    = "participant-reader"
	outcomeIss   = "https://verification.zone-a.test"
	outcomeKid   = "verification-service-outcome-v1"
	testAudience = "https://hooks.zone-a.test/probe"
)

// zone stands in for the status-list service and the token store.
type zone struct {
	mu        sync.Mutex
	bit       int
	key       *ecdsa.PrivateKey
	base      string
	retired   []string // actor/scenario/request of the retirements received
	acquire   int      // status the acquisition answers: 200 activated or 409 refused
	signWrong bool     // sign the list with another key
}

func (z *zone) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /lists/participant.jwt", func(w http.ResponseWriter, r *http.Request) {
		z.mu.Lock()
		bit, key := z.bit, z.key
		if z.signWrong {
			key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		}
		z.mu.Unlock()
		set := map[int]statuslist.Status{}
		if bit == 1 {
			set[0] = statuslist.Status(1)
		}
		tok, err := statuslistfixture.Sign(r.Context(), statuslistfixture.Options{Key: key, Kid: testKid, Issuer: testIssuer,
			Subject: z.base + "/lists/participant.jwt", Bits: 1, Size: 16, Set: set, IssuedAt: time.Now(),
			ExpiresAt: time.Now().Add(5 * time.Minute), TTL: 30 * time.Second})
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/statuslist+jwt")
		_, _ = io.WriteString(w, tok)
	})
	mux.HandleFunc("PUT /lists/participant/entries/0", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		z.mu.Lock()
		z.bit = map[string]int{"0": 0, "1": 1}[string(b)]
		v := z.bit
		z.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]int{"index": 0, "value": v, "version": 2})
	})
	mux.HandleFunc("POST /internal/retire", func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		z.mu.Lock()
		z.retired = append(z.retired, in["actor"]+"/"+in["scenarioId"]+"/"+in["requestId"])
		z.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"route": in["route"], "retired": []string{"t1"}})
	})
	mux.HandleFunc("POST /internal/acquire", func(w http.ResponseWriter, _ *http.Request) {
		if z.acquire == http.StatusConflict {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"route":"participant-reader","outcome":"refused","code":"CRED-OUTCOME-NOT-VERIFIED","cause":"CRED-REVOKED"}`)
			return
		}
		_, _ = io.WriteString(w, `{"route":"participant-reader","outcome":"activated","tokenId":"t2"}`)
	})
	return mux
}

type revHarness struct {
	*harness
	z        *zone
	verifier *refVerifier
	rev      *revocation
	key      *ecdsa.PrivateKey
}

// refVerifier stands in for the verification service: it signs an IF-03 outcome for the challenge,
// with the status, reason and credential_refs the test sets.
type refVerifier struct {
	key        *ecdsa.PrivateKey
	status     string // "verified" or "revoked"
	reasonCode string
	refs       []string
}

func (v *refVerifier) Outcome(ctx context.Context, ch connectorclient.Challenge) (string, error) {
	at := time.Now().UTC().Truncate(time.Second)
	fields := map[string]any{
		"iss": outcomeIss, "outcome_id": if03fixture.NewUUID(), "client_id": ch.ClientID, "challenge": ch.Value,
		"audience": ch.Audience, "claims": if03.Claims{Role: "participant", Entitlement: "read"}, "status": v.status,
		"verified_at": at.Format(time.RFC3339), "expires_at": at.Add(90 * time.Second).Format(time.RFC3339),
	}
	if v.status != "verified" {
		fields["reason_code"] = v.reasonCode
		fields["claims"] = if03.Claims{Role: if03.RoleUnverified}
	}
	if len(v.refs) > 0 {
		fields["credential_refs"] = v.refs
	}
	payload, _ := json.Marshal(fields)
	return jose.Sign(ctx, jose.Header{Typ: if03.Typ, Kid: outcomeKid}, payload, func(_ context.Context, in []byte) ([]byte, error) {
		return if03fixture.SignES256(v.key, in)
	})
}

const seededJTI = "urn:uuid:00000000-0000-4000-8000-0000000000aa"

var seededRef = testIssuer + "#" + seededJTI

// writeCredential issues a credential with the issuer key and writes it to a file, as the seed Job
// writes it into the holder Secret.
func writeCredential(t *testing.T, key *ecdsa.PrivateKey, issuer, statusURI string, idx int) string {
	t.Helper()
	holder, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cred, err := sdjwtfixture.Issue(context.Background(), sdjwtfixture.IssueOptions{IssuerKey: key, Kid: testKid,
		Issuer: issuer, VCT: "https://facis.example/credentials/participant", JTI: seededJTI,
		Claims: []sdjwtfixture.Claim{{Name: "role", Value: "participant"}, {Name: "entitlement", Value: "read"}},
		Holder: &holder.PublicKey, Status: &sdjwt.StatusRef{URI: statusURI, Index: idx},
		IssuedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "credential.sdjwt")
	if err := os.WriteFile(path, []byte(cred.SDJWT), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newRevHarness(t *testing.T) *revHarness {
	t.Helper()
	issuerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	outcomeKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	z := &zone{key: issuerKey, acquire: http.StatusOK}
	up := httptest.NewServer(z.handler())
	t.Cleanup(up.Close)
	z.base = up.URL
	v := &refVerifier{key: outcomeKey, status: "verified", refs: []string{seededRef}}
	h := &revHarness{harness: &harness{t: t, led: newMemLedger(), be: &backends{}}, z: z, verifier: v, key: issuerKey}
	s := &server{
		ledger: h.led, logger: slog.New(slog.NewJSONHandler(io.Discard, nil)), now: time.Now,
		bearer: func() (string, error) { return testBearer, nil },
		steps: steps{client: up.Client(), minStatusSeconds: 60, poll: time.Millisecond, bootstrapTimeout: time.Second,
			sleep: func(context.Context, time.Duration) error { return nil },
			revocation: &revocation{
				profile: testRoute, statusBase: up.URL, listName: "participant", listIndex: 0, issuer: testIssuer,
				issuerKeys:  if03.Issuers{testIssuer: {testKid: &issuerKey.PublicKey}},
				outcomeKeys: if03.Issuers{outcomeIss: {outcomeKid: &outcomeKey.PublicKey}},
				verifier:    v, probeAudience: testAudience, tokenStore: up.URL, route: testRoute,
				newChallenge: randomChallenge, now: time.Now,
				credential: writeCredential(t, issuerKey, testIssuer, up.URL+"/lists/participant.jwt", 0),
			}},
	}
	h.rev = s.steps.(steps).revocation
	h.srv = httptest.NewServer(s.routes())
	t.Cleanup(h.srv.Close)
	return h
}

func TestRevokeSequence(t *testing.T) {
	h := newRevHarness(t)
	for i, st := range []struct {
		step, value string
		want        any
	}{
		{"read-status", "", 0.0},
		{"publish-status", "1", 1.0},
		{"read-status", "", 1.0},
		{"retire-fixture-token", `"participant-reader"`, true},
	} {
		s, a := h.post(st.step, envelope("v"+mustJSON(i), 1, st.value), testBearer)
		if s != 200 || mustJSON(a.Value) != mustJSON(st.want) {
			t.Fatalf("%s: %d %+v, want %v", st.step, s, a, st.want)
		}
	}
	if len(h.z.retired) != 1 || h.z.retired[0] != "op1/scn-1/v3" {
		t.Fatalf("retirement carried %v, want the operator, scenario and request ids", h.z.retired)
	}
	h.verifier.status, h.verifier.reasonCode = "revoked", if03.CodeRevoked
	if s, a := h.post("verify-revocation", envelope("v9", 1, ""), testBearer); s != 200 || a.Value != "revoked" {
		t.Fatalf("verify-revocation: %d %+v", s, a)
	}
	h.z.acquire = http.StatusConflict
	if s, a := h.post("acquire-route", envelope("v10", 1, ""), testBearer); s != 200 ||
		!jsonEqual(a.Value, `{"outcome":"refused","code":"CRED-OUTCOME-NOT-VERIFIED","cause":"CRED-REVOKED","message":"The credential is revoked in the status list."}`) {
		t.Fatalf("acquire-route: %d %+v", s, a)
	}
}

func TestVerifyRevocationAnswers(t *testing.T) {
	h := newRevHarness(t)
	if s, a := h.post("verify-revocation", envelope("w1", 1, ""), testBearer); s != 200 || a.Value != "verified" {
		t.Fatalf("verified outcome: %d %+v", s, a)
	}
	fail := func(id, why string) {
		t.Helper()
		if s, a := h.post("verify-revocation", envelope(id, 1, ""), testBearer); s != 502 || a.Error.Code != codeFailed {
			t.Fatalf("%s: %d %+v, want 502 %s", why, s, a, codeFailed)
		}
	}
	h.verifier.status, h.verifier.reasonCode = "revoked", "CRED-EXPIRED"
	fail("w2", "not verified for another cause")
	h.verifier.reasonCode, h.verifier.refs = if03.CodeRevoked, nil
	fail("w3", "a revoked outcome that names no credential")
	h.verifier.refs = []string{testIssuer + "#urn:uuid:another"}
	fail("w4", "a revoked outcome about another credential")
	h.verifier.refs = []string{seededRef}
	h.verifier.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	fail("w5", "an outcome signed by another key")
}

func TestProbeRefusesAHolderCredentialThatIsNotTheSeed(t *testing.T) {
	h := newRevHarness(t)
	h.verifier.status, h.verifier.reasonCode = "revoked", if03.CodeRevoked
	h.rev.credential = writeCredential(t, h.key, "https://issuer.elsewhere.test", h.rev.statusURI(), 0)
	if s, a := h.post("verify-revocation", envelope("p1", 1, ""), testBearer); s != 502 || !strings.Contains(a.Error.Detail, "not the seeded one") {
		t.Fatalf("credential of another issuer: %d %+v", s, a)
	}
	h.rev.credential = writeCredential(t, h.key, testIssuer, h.rev.statusURI(), 3)
	if s, a := h.post("verify-revocation", envelope("p2", 1, ""), testBearer); s != 502 || !strings.Contains(a.Error.Detail, "not the seeded one") {
		t.Fatalf("credential at another status index: %d %+v", s, a)
	}
}

func TestRevocationInputsAreFixed(t *testing.T) {
	h := newRevHarness(t)
	for i, c := range []struct{ step, value string }{
		{"publish-status", "2"}, {"publish-status", `"1"`}, {"publish-status", "null"}, {"retire-fixture-token", `"participant-writer"`},
		{"retire-fixture-token", `1`},
	} {
		if s, a := h.post(c.step, envelope("x"+mustJSON(i), 1, c.value), testBearer); s != 400 || a.Error.Code != codeInvalid {
			t.Fatalf("%s %s: %d %+v, want 400", c.step, c.value, s, a)
		}
	}
	if len(h.z.retired) != 0 {
		t.Fatal("a refused profile reached the token store")
	}
}

func TestReadStatusChecksTheList(t *testing.T) {
	h := newRevHarness(t)
	h.z.signWrong = true
	if s, a := h.post("read-status", envelope("y1", 1, ""), testBearer); s != 502 || !strings.Contains(a.Error.Detail, "does not verify") {
		t.Fatalf("list signed by another key: %d %+v", s, a)
	}
}
