package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/token-store/internal/acquire"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/token-store/internal/testsupport"
)

// stubAcquirer answers the explicit acquisition with a fixed result.
type stubAcquirer struct {
	tok   acquire.Token
	err   error
	route string
	reqID string
}

func (s *stubAcquirer) Acquire(_ context.Context, r acquire.Route) (acquire.Token, error) {
	s.route, s.reqID = r.Name, r.RequestID
	return s.tok, s.err
}

func TestAcquireEndpointMapsOutcomesAndAdmitsOnlyItsCallers(t *testing.T) {
	stub := &stubAcquirer{}
	s := &Server{
		cfg: Config{AcquireCallers: []string{hooksPrincipal}, RetireCallers: []string{"spiffe://zone-a.test/ns/ztd-data/sa/other"},
			Acquisition: &acquire.Loaded{Routes: map[string]acquire.Route{"reader": {Name: "reader", PeerZone: "zone-b", Audience: "aud"}}}},
		log: testLogger(&testsupport.Buffer{}), callers: headerCaller{}, now: time.Now, acquirer: stub,
	}
	h := s.apiRoutes()
	post := func(caller, body string) (int, map[string]any) {
		req := httptest.NewRequest(http.MethodPost, "/internal/acquire", strings.NewReader(body))
		if caller != "" {
			req.Header.Set("X-Test-Caller", caller)
			req.Header.Set("X-Request-Id", "run-1")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	body := `{"route":"reader","actor":"op","scenarioId":"s","requestId":"r"}`

	if code, out := post("spiffe://zone-a.test/ns/ztd-data/sa/other", body); code != http.StatusForbidden || out["reason_code"] != "TOK-CALLER-DENIED" {
		t.Fatalf("a retire caller: %d %v; want 403", code, out)
	}
	if code, out := post(hooksPrincipal, `{"route":"nope"}`); code != http.StatusNotFound || out["reason_code"] != "TOK-ROUTE-UNKNOWN" {
		t.Fatalf("unknown route: %d %v; want 404", code, out)
	}
	if code, _ := post(hooksPrincipal, body+`}`); code != http.StatusUnprocessableEntity {
		t.Fatalf("trailing data: %d; want 422", code)
	}

	stub.tok = acquire.Token{ID: "tok-1"}
	if code, out := post(hooksPrincipal, body); code != http.StatusOK || out["outcome"] != "activated" || out["tokenId"] != "tok-1" || stub.route != "reader" || stub.reqID != "run-1" {
		t.Fatalf("activated: %d %v, route %q, request id %q", code, out, stub.route, stub.reqID)
	}

	for _, c := range []struct {
		err         error
		status      int
		outcome     string
		code, cause string
	}{
		{&acquire.Error{Code: "CRED-OUTCOME-NOT-VERIFIED", Cause: "CRED-REVOKED"}, http.StatusConflict, "refused", "CRED-OUTCOME-NOT-VERIFIED", "CRED-REVOKED"},
		{&acquire.Error{Code: acquire.CodePeerRefused}, http.StatusConflict, "refused", acquire.CodePeerRefused, ""},
		{&acquire.Error{Code: acquire.CodeActivationRefused}, http.StatusConflict, "refused", acquire.CodeActivationRefused, ""},
		{&acquire.Error{Code: acquire.CodeOutcomeSource}, http.StatusServiceUnavailable, "failed", acquire.CodeOutcomeSource, ""},
		{&acquire.Error{Code: acquire.CodeKeyRetired}, http.StatusServiceUnavailable, "failed", acquire.CodeKeyRetired, ""},
		{errors.New("plain"), http.StatusServiceUnavailable, "failed", acquire.CodeStore, ""},
	} {
		stub.tok, stub.err = acquire.Token{ID: "never-sent"}, c.err
		code, out := post(hooksPrincipal, body)
		if code != c.status || out["outcome"] != c.outcome || out["code"] != c.code || (c.cause != "" && out["cause"] != c.cause) {
			t.Fatalf("%v: %d %v; want %d %s %s %s", c.err, code, out, c.status, c.outcome, c.code, c.cause)
		}
		if _, leaked := out["tokenId"]; leaked {
			t.Fatalf("%v: a refusal carried a token id", c.err)
		}
	}
}

// TestWriteDeadlineCoversAnExplicitAcquisition: an acquisition may activate a token up to its own
// deadline, so the server must still be able to send that answer.
func TestWriteDeadlineCoversAnExplicitAcquisition(t *testing.T) {
	s := &Server{cfg: Config{ReadinessTimeout: 2 * time.Second}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if got := s.httpServer(http.NotFoundHandler()).WriteTimeout; got <= acquireOpTimeout || got <= retireOpTimeout {
		t.Fatalf("write deadline %s does not exceed the acquisition (%s) and retirement (%s) deadlines", got, acquireOpTimeout, retireOpTimeout)
	}
}
