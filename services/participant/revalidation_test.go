package participant_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/connectorclient"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/connectortest"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/dpopproof"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/if03"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/pgtest"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/verificationclient"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/verificationclient/fixtureholder"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/verificationtest"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/participant"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/protectedresource"
)

// The verification service of the session: the issuer of its outcomes and the identity it answers,
// which the mesh's sidecars would carry and verificationtest.Sidecar sets here.
const (
	sessionVerifier = "https://verification.zone-a.test"
	sessionCaller   = "spiffe://zone-a.test/ns/ztd-data/sa/ztd-participant"
)

// outcomeClaims are the status and the reason code of a signed IF-03 outcome.
func outcomeClaims(t *testing.T, outcome string) (status, reason string) {
	t.Helper()
	var claims struct {
		Status     string `json:"status"`
		ReasonCode string `json:"reason_code"`
	}
	if err := json.Unmarshal(jwtPayload(t, outcome), &claims); err != nil {
		t.Fatal(err)
	}
	return claims.Status, claims.ReasonCode
}

// exchange is one grant the Participant made, as it crossed the wire: the outcome it presented
// and what the connector answered. No credential is kept beyond the test.
type exchange struct {
	outcomeStatus string
	verifiedAt    time.Time
	status        int
	reason        string
	accessToken   string
}

// grantRecorder is the Participant's HTTP transport to the connector: it records every grant.
type grantRecorder struct {
	mu        sync.Mutex
	exchanges []exchange
}

func (g *grantRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	var outcome string
	if req.URL.Path == "/oauth2/token" && req.Body != nil {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
		form, _ := url.ParseQuery(string(body))
		outcome = form.Get("outcome")
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil || outcome == "" {
		return resp, err
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	var claims struct {
		Status     string    `json:"status"`
		VerifiedAt time.Time `json:"verified_at"`
	}
	if parts := strings.Split(outcome, "."); len(parts) == 3 {
		payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
		_ = json.Unmarshal(payload, &claims)
	}
	var answer struct {
		AccessToken string `json:"access_token"`
		Reason      string `json:"reason"`
	}
	_ = json.Unmarshal(raw, &answer)
	g.mu.Lock()
	g.exchanges = append(g.exchanges, exchange{outcomeStatus: claims.Status, verifiedAt: claims.VerifiedAt,
		status: resp.StatusCode, reason: answer.Reason, accessToken: answer.AccessToken})
	g.mu.Unlock()
	return resp, nil
}

func (g *grantRecorder) all() []exchange {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]exchange(nil), g.exchanges...)
}

// sessionRecord is what one run of TestSessionRevalidation observed, written to the file named by
// SESSION_REVALIDATION_RECORD when it is set. It holds times, statuses and reason codes only: no
// token, proof or secret.
type sessionRecord struct {
	Interval        string  `json:"interval"`
	IntervalSeconds float64 `json:"interval_seconds"`
	// ServedWhileVerified counts the requests of the first three intervals, every one served with data.
	ServedWhileVerified int `json:"served_while_verified"`
	// Tokens are the tokens the Resource saw in those intervals, in the order of their first use.
	Tokens         []tokenLife `json:"tokens"`
	RevokedAt      time.Time   `json:"revoked_at"`
	LastVerifiedAt time.Time   `json:"last_verified_at"`
	AccessEndsAt   time.Time   `json:"access_ends_at"`
	// AfterRevocation is every request sent once the verifier answered revoked.
	AfterRevocation []sessionRequest `json:"after_revocation"`
	// RevokedRenewals are the Participant's own grants that presented a revoked outcome.
	RevokedRenewals []revokedRenewal `json:"revoked_renewals"`
	Direct          directToken      `json:"direct_token"`
	// Verifier is what answered the session's presentations.
	Verifier verifierRecord `json:"verifier"`
}

// verifierRecord names the verifier of a run: the service, the issuer and key id of its outcomes,
// and the status and reason code of the outcome it signed once the credential was revoked.
type verifierRecord struct {
	Service       string `json:"service"`
	Issuer        string `json:"issuer"`
	Kid           string `json:"kid"`
	RevokedStatus string `json:"revoked_status"`
	RevokedReason string `json:"revoked_reason"`
}

type tokenLife struct {
	VerifiedAt time.Time `json:"verified_at"`
	IssuedAt   time.Time `json:"issued_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type sessionRequest struct {
	SentAt time.Time `json:"sent_at"`
	Status int       `json:"status"`
	Data   bool      `json:"data"`
}

type revokedRenewal struct {
	Status      int    `json:"status"`
	Reason      string `json:"reason"`
	TokenIssued bool   `json:"token_issued"`
}

// directToken is a token used at the Resource with a fresh proof before and after its expiry.
type directToken struct {
	ExpiresAt          time.Time `json:"expires_at"`
	StatusBeforeExpiry int       `json:"status_before_expiry"`
	StatusAfterExpiry  int       `json:"status_after_expiry"`
	ReasonAfterExpiry  string    `json:"reason_after_expiry"`
}

// TestSessionRevalidation runs a Participant's session against the real connector with a short
// re-validation interval (the access-token lifespan) and the real Protected Resource verifier.
// While the credential verifies, the session goes on across several intervals, each interval a new
// token granted on a fresh verification, and no token outlives its verification by more than the
// interval. Once the verifier answers revoked, the next renewal is refused and access ends without
// any action, within one interval of the last verification. A token used directly after its expiry,
// with a fresh proof, is refused as expired.
//
// The verifier is the deployable verification service, started as the token store's end-to-end test
// starts it (verificationtest.StartService): its binary with its own database, its outcome key in
// OpenBao transit, a pinned FIXTURE trust list and a credential issuer, holder and status list
// generated for the run. The session's credential is revoked in the issuer's status list, and the
// service signs the revoked outcome itself. The Participant is given the service's client as its
// outcome source and is the service's one allowed caller here; the Participant binary's own token
// mode signs outcomes with a fixture key. The Participant calls the Resource directly; the guard's
// per-request policy decision is not on this path. With SESSION_REVALIDATION_RECORD set, what the
// run observed is written to that file.
func TestSessionRevalidation(t *testing.T) {
	addr, token := os.Getenv("TRANSIT_TEST_ADDR"), os.Getenv("TRANSIT_TEST_TOKEN")
	if addr == "" || token == "" {
		t.Skip("TRANSIT_TEST_ADDR and TRANSIT_TEST_TOKEN not set")
	}
	const interval = 12 * time.Second
	record := sessionRecord{Interval: interval.String(), IntervalSeconds: interval.Seconds()}
	dsn := pgtest.MigratedURL(t, "revalidation")

	// The credential side, generated for this run, and the verification service that judges it. The
	// connector trusts the service's outcome key, as the consumers' trust set names it.
	kit := verificationtest.Provision(t, "https://issuer.zone-a.test")
	vsURL, vsKey, trustSet, _ := verificationtest.StartService(t, kit, sessionVerifier, sessionCaller, addr, token)
	trusted, err := if03.ParseIssuers(trustSet)
	if err != nil {
		t.Fatalf("trust-set output: %v", err)
	}
	kid := vsKey + "-v1"
	_, outcomeKey, ok := trusted.Key(kid)
	if !ok {
		t.Fatalf("trust-set names no key %s: %s", kid, trustSet)
	}
	record.Verifier = verifierRecord{Service: "services/verification-service", Issuer: sessionVerifier, Kid: kid}
	c := connectortest.Start(t, dsn, addr, token, connectortest.Options{
		Issuer: cIssuer, VPIssuer: sessionVerifier, VPKid: kid, VPKey: outcomeKey,
		Audiences: []string{resourceAud},
		ScopeMap:  []connectortest.Scope{{Role: "report-reader", Entitlement: "read", Scopes: []string{protectedresource.ScopeReportRead}}},

		AccessTokenLifespan: interval,
	})
	clientID, clientSecret := c.Register(t, "participant session", protectedresource.ScopeReportRead, resourceAud)

	// The Resource in token mode behind a recorder, as in TestTokenPathEndToEnd.
	front, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	publicBase := "http://" + front.Addr().String()
	for k, v := range map[string]string{
		"PROTECTED_RESOURCE_MODE": "token", "PROTECTED_RESOURCE_TOKEN_ISSUER": cIssuer,
		"PROTECTED_RESOURCE_JWKS_URL": c.Base + "/.well-known/jwks.json", "PROTECTED_RESOURCE_AUDIENCE": resourceAud,
		"PROTECTED_RESOURCE_PUBLIC_BASE_URL": publicBase, "PROTECTED_RESOURCE_ADAPTER_MODE": "sample",
	} {
		t.Setenv(k, v)
	}
	rcfg, err := protectedresource.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	resourceLogs := &syncBuffer{}
	resource := httptest.NewServer(protectedresource.NewServer(rcfg, slog.New(slog.NewJSONHandler(resourceLogs, nil))).Handler())
	t.Cleanup(resource.Close)
	backend, _ := url.Parse(resource.URL)
	proxy := httputil.NewSingleHostReverseProxy(backend)
	rec := &recorder{}
	frontSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.pairs = append(rec.pairs, [2]string{r.Header.Get("Authorization"), r.Header.Get("DPoP")})
		rec.mu.Unlock()
		proxy.ServeHTTP(w, r)
	})}
	go func() { _ = frontSrv.Serve(front) }()
	t.Cleanup(func() { _ = frontSrv.Close() })

	// The Participant, with the verification service as its outcome source: it presents the run's
	// credential to the service on every renewal.
	holder, err := fixtureholder.New(kit.Credential(t, "report-reader", "read", verificationtest.CredentialOptions{}), kit.HolderKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	outcomes := &verificationclient.Client{BaseURL: vsURL, Holder: holder, HTTP: &http.Client{Transport: verificationtest.Sidecar{ID: sessionCaller}}}
	grants := &grantRecorder{}
	connectorHTTP := &http.Client{Transport: grants, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	boot, err := participant.NewConnectorBootstrap(c.Base, credentials(t, clientID, clientSecret), resourceAud, outcomes, connectorHTTP)
	if err != nil {
		t.Fatal(err)
	}
	pcfg := participant.Config{Address: "127.0.0.1:0", RequestTimeout: 10 * time.Second, AdapterMode: participant.ModeToken,
		ResourceURL: publicBase, LogLevel: "debug", Bootstrapper: boot}
	plogs := &syncBuffer{}
	app := participant.NewServer(pcfg, slog.New(slog.NewJSONHandler(plogs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	app.Start(ctx)
	srv := httptest.NewServer(app.Handler())
	t.Cleanup(srv.Close)
	var bodies []string
	waitReady(t, participantUnderTest{url: srv.URL, logs: plogs}, &bodies)

	demo := `{"resource":"sample-report","action":"read","requestId":"revalidation","correlationId":"revalidation-run"}`
	// call makes one request and reports when it was sent, its status and whether protected data came
	// back.
	call := func() (time.Time, int, bool) {
		sent := time.Now()
		status, got, _ := getJSON(t, http.MethodPost, srv.URL+"/demo", demo)
		data, _ := got["safeData"].(map[string]any)
		return sent, status, len(data) > 0
	}

	// Three intervals of requests: every one is served with data, by at least three tokens in turn.
	start := time.Now()
	for time.Since(start) < 3*interval {
		if _, status, data := call(); status != http.StatusOK || !data {
			t.Fatalf("a request was refused while the credential verified: %d\nparticipant logs:\n%s\nresource logs:\n%s", status, plogs.String(), resourceLogs.String())
		}
		record.ServedWhileVerified++
		time.Sleep(500 * time.Millisecond)
	}
	// Every token the Resource saw, with the verification of the outcome it was granted on.
	verifiedFor := map[string]time.Time{}
	for _, e := range grants.all() {
		if e.status == http.StatusOK && e.accessToken != "" {
			verifiedFor[e.accessToken] = e.verifiedAt
		}
	}
	used := map[string]bool{}
	for _, pair := range rec.seen() {
		access := strings.TrimPrefix(pair[0], "DPoP ")
		if used[access] {
			continue
		}
		used[access] = true
		verified, ok := verifiedFor[access]
		if !ok {
			t.Fatal("the Resource saw a token the Participant was not granted")
		}
		var claims struct{ Iat, Exp int64 }
		if err := json.Unmarshal(jwtPayload(t, access), &claims); err != nil {
			t.Fatal(err)
		}
		iat, exp := time.Unix(claims.Iat, 0), time.Unix(claims.Exp, 0)
		record.Tokens = append(record.Tokens, tokenLife{VerifiedAt: verified.UTC(), IssuedAt: iat.UTC(), ExpiresAt: exp.UTC()})
		if exp.Sub(iat) > interval || exp.After(verified.Add(interval)) {
			t.Errorf("a token lives from %s to %s; the interval is %s from its verification at %s", iat, exp, interval, verified)
		}
	}
	if len(used) < 3 {
		t.Fatalf("%d tokens served three intervals; the session was not re-validated", len(used))
	}

	// The credential is revoked in the issuer's status list. The service reads the list again within
	// its lifetime (one second here); the revocation is counted from the first outcome the service
	// signs as revoked, asked for by a client of the test's own so that the session's is left alone.
	kit.Revoke(true)
	probeID, probeSecret := c.Register(t, "revocation probe", protectedresource.ScopeReportRead, resourceAud)
	probe := connectorclient.Client{BaseURL: c.Base, ClientID: probeID, ClientSecret: probeSecret}
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		ch, err := probe.Challenge(t.Context(), resourceAud)
		if err != nil {
			t.Fatal(err)
		}
		outcome, err := outcomes.Outcome(t.Context(), ch)
		if err != nil {
			t.Fatal(err)
		}
		if status, reason := outcomeClaims(t, outcome); status == if03.StatusRevoked {
			record.Verifier.RevokedStatus, record.Verifier.RevokedReason = status, reason
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the verification service never answered revoked for the revoked credential")
		}
	}
	record.RevokedAt = time.Now().UTC()
	// Requests go on; access ends by itself, at the latest one interval after the last verification
	// a token was granted on. A grant is recorded when its answer arrives, so the last verification
	// is read again at every request.
	lastVerified := func() time.Time {
		var last time.Time
		for _, e := range grants.all() {
			if e.status == http.StatusOK && e.verifiedAt.After(last) {
				last = e.verifiedAt
			}
		}
		return last
	}
	for refused := 0; refused < 3; time.Sleep(500 * time.Millisecond) {
		accessEnds := lastVerified().Add(interval)
		if time.Now().After(accessEnds.Add(40 * time.Second)) {
			t.Fatalf("only %d requests were sent after access ended at %s", refused, accessEnds)
		}
		sent, status, data := call()
		record.AfterRevocation = append(record.AfterRevocation, sessionRequest{SentAt: sent.UTC(), Status: status, Data: data})
		if !sent.Before(accessEnds) {
			refused++
		}
	}
	accessEnds := lastVerified().Add(interval)
	record.LastVerifiedAt, record.AccessEndsAt = lastVerified().UTC(), accessEnds.UTC()
	if record.LastVerifiedAt.After(record.RevokedAt) {
		t.Fatalf("a token was granted on a verification at %s, after the service answered revoked at %s", record.LastVerifiedAt, record.RevokedAt)
	}
	refused := 0
	for _, req := range record.AfterRevocation {
		if req.SentAt.Before(accessEnds) {
			continue
		}
		if req.Status == http.StatusOK || req.Data {
			t.Fatalf("a request sent at %s, after access ended at %s, was served", req.SentAt, accessEnds)
		}
		refused++
	}
	if refused < 3 {
		t.Fatalf("%d requests were sent after access ended at %s", refused, accessEnds)
	}
	// The renewal after the revocation was the Participant's own, and the connector refused it.
	automatic := false
	for _, e := range grants.all() {
		if e.outcomeStatus == "revoked" {
			record.RevokedRenewals = append(record.RevokedRenewals, revokedRenewal{Status: e.status, Reason: e.reason, TokenIssued: e.accessToken != ""})
			if e.status != http.StatusBadRequest || e.reason != "CRED-OUTCOME-NOT-VERIFIED" || e.accessToken != "" {
				t.Fatalf("a revoked outcome was answered %d %q", e.status, e.reason)
			}
			automatic = true
		}
	}
	if !automatic {
		t.Fatal("the session never presented a revoked outcome after the revocation")
	}

	// What the connector answers to a revoked outcome, for the same client.
	key := newKey(t)
	client := connectorclient.Client{BaseURL: c.Base, ClientID: clientID, ClientSecret: clientSecret}
	ch, err := client.Challenge(t.Context(), resourceAud)
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := outcomes.Outcome(t.Context(), ch)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Grant(t.Context(), key, revoked, ch.Value, resourceAud)
	var refusal *connectorclient.Error
	if !errors.As(err, &refusal) || refusal.Reason != "CRED-OUTCOME-NOT-VERIFIED" {
		reason := ""
		if refusal != nil {
			reason = refusal.Reason
		}
		t.Fatalf("a revoked outcome was answered with %v (%q), want the refusal CRED-OUTCOME-NOT-VERIFIED", err, reason)
	}

	// A token of the test's own key, used directly at the Resource with a fresh proof each time:
	// served before its expiry, refused as expired after it.
	kit.Revoke(false)
	var verified string
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if ch, err = client.Challenge(t.Context(), resourceAud); err != nil {
			t.Fatal(err)
		}
		if verified, err = outcomes.Outcome(t.Context(), ch); err != nil {
			t.Fatal(err)
		}
		if status, _ := outcomeClaims(t, verified); status == if03.StatusVerified {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the verification service never answered verified again")
		}
	}
	issued, err := client.Grant(t.Context(), key, verified, ch.Value, resourceAud)
	if err != nil {
		t.Fatal(err)
	}
	var claims struct{ Exp int64 }
	if err := json.Unmarshal(jwtPayload(t, issued.AccessToken), &claims); err != nil {
		t.Fatal(err)
	}
	direct := func() (int, bool) {
		proof, err := dpopproof.Build(t.Context(), key, dpopproof.Claims{HTM: http.MethodPost, HTU: publicBase + "/demo", ATH: connectorclient.ATH(issued.AccessToken)})
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest(http.MethodPost, publicBase+"/demo", strings.NewReader(demo))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "DPoP "+issued.AccessToken)
		req.Header.Set("DPoP", proof)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var body struct {
			SafeData map[string]any `json:"safeData"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&body)
		return resp.StatusCode, len(body.SafeData) > 0
	}
	status, data := direct()
	if status != http.StatusOK || !data {
		t.Fatalf("the token was refused before its expiry: %d", status)
	}
	record.Direct = directToken{ExpiresAt: time.Unix(claims.Exp, 0).UTC(), StatusBeforeExpiry: status}
	time.Sleep(time.Until(time.Unix(claims.Exp, 0)) + 100*time.Millisecond)
	before := strings.Count(resourceLogs.String(), `"reasonCode":"token_expired"`)
	status, data = direct()
	if status != http.StatusUnauthorized || data {
		t.Fatalf("the token was answered with %d after its expiry", status)
	}
	if strings.Count(resourceLogs.String(), `"reasonCode":"token_expired"`) != before+1 {
		t.Fatalf("the refusal after the expiry was not for the expiry:\n%s", resourceLogs.String())
	}
	record.Direct.StatusAfterExpiry, record.Direct.ReasonAfterExpiry = status, "token_expired"

	if path := os.Getenv("SESSION_REVALIDATION_RECORD"); path != "" {
		raw, err := json.MarshalIndent(record, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// jwtPayload is the decoded payload of a compact JWS.
func jwtPayload(t *testing.T, compact string) []byte {
	t.Helper()
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %q", compact)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
