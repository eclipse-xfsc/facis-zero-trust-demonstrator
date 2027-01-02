package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/oid4vp"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/verificationclient"
)

// live adds the Participant's /demo and the rotation endpoint to the revocation harness.
type live struct {
	*revHarness
	ids    []string // X-Request-Id/X-Correlation-ID of every call received
	demo   func(w http.ResponseWriter, in map[string]string)
	rotate func(w http.ResponseWriter)
	client *http.Client // the one client of every backend call
}

func newLive(t *testing.T) *live {
	h := &live{revHarness: newRevHarness(t)}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /participant/demo", func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		h.demo(w, in)
	})
	mux.HandleFunc("POST /rotation/rotate", func(w http.ResponseWriter, _ *http.Request) { h.rotate(w) })
	// The verifier's two calls: a request that echoes the challenge, then the presentation, refused.
	mux.HandleFunc("POST /verifier"+verificationclient.RequestsPath, func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"request_id": strings.Repeat("a", 43), "nonce": in["challenge"],
			"client_id": in["audience"], "response_mode": oid4vp.ResponseModeDirectPost, "dcql_query": map[string]any{}})
	})
	mux.Handle("/", h.z.handler())
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ids = append(h.ids, r.Header.Get("X-Request-Id")+"/"+r.Header.Get("X-Correlation-ID"))
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(up.Close)
	h.rev.tokenStore = up.URL
	h.client = backendClient(up.Client().Transport)
	s := &server{ledger: h.led, logger: slog.New(slog.NewJSONHandler(io.Discard, nil)), now: time.Now,
		bearer: func() (string, error) { return testBearer, nil },
		steps: steps{client: h.client, participantURL: up.URL + "/participant",
			resourceURL: up.URL + "/resource", bootstrapTimeout: time.Second,
			rotationURL: up.URL + "/rotation", poll: time.Millisecond, sleep: sleepCtx, revocation: h.rev}}
	h.srv = httptest.NewServer(s.routes())
	t.Cleanup(h.srv.Close)
	return h
}

// stubHolder presents a fixed text: the calls around it are what the test reads.
type stubHolder struct{}

func (stubHolder) Present(context.Context, oid4vp.Request) (string, error) { return "vp", nil }

func report(w http.ResponseWriter, in map[string]string) {
	_ = json.NewEncoder(w).Encode(map[string]any{"mode": "token", "outcome": "success", "correlationId": in["correlationId"],
		"safeData": map[string]any{"report": map[string]string{"id": "REPORT-1", "content": "private text"}}})
}

func TestReadReport(t *testing.T) {
	h := newLive(t)
	h.demo = report
	s, a := h.post("read-report", envelope("rr-1", 1, ""), testBearer)
	if s != 200 || !jsonEqual(a.Value, `{"outcome":"success","reportId":"REPORT-1"}`) {
		t.Fatalf("read-report: %d %+v", s, a)
	}
	answers := func(status int, body string) func(http.ResponseWriter, map[string]string) {
		return func(w http.ResponseWriter, _ map[string]string) {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}
	}
	for i, c := range []struct {
		why, reason, message string
		demo                 func(http.ResponseWriter, map[string]string)
	}{
		{"a refusal by the policy", "TOKEN_FORBIDDEN", sentences["TOKEN_FORBIDDEN"],
			answers(403, `{"outcome":"denied","reasonCode":"TOKEN_FORBIDDEN","explanation":"upstream text"}`)},
		{"an unknown code", "SOMETHING_NEW", "", answers(503, `{"reasonCode":"SOMETHING_NEW","explanation":"upstream text"}`)},
		{"a reason that is no code", "", "", answers(502, `{"reasonCode":"upstream text with spaces"}`)},
		{"a sample-mode answer", "", "", func(w http.ResponseWriter, in map[string]string) {
			_ = json.NewEncoder(w).Encode(map[string]any{"mode": "sample", "outcome": "success", "correlationId": in["correlationId"],
				"safeData": map[string]any{"report": map[string]string{"id": "REPORT-1"}}})
		}},
		{"text where the outcome goes", "", "", answers(200, `{"mode":"token","outcome":"upstream text"}`)},
		{"text where the report's id goes", "", "", func(w http.ResponseWriter, in map[string]string) {
			_ = json.NewEncoder(w).Encode(map[string]any{"mode": "token", "outcome": "success", "correlationId": in["correlationId"],
				"safeData": map[string]any{"report": map[string]string{"id": "upstream text"}}})
		}},
		{"an answer to another request", "", "", func(w http.ResponseWriter, _ map[string]string) {
			report(w, map[string]string{"correlationId": "other"})
		}},
	} {
		h.demo = c.demo
		s, a := h.post("read-report", envelope("rr-x"+mustJSON(i), 1, ""), testBearer)
		if s != 502 || a.Error == nil || a.Error.Code != codeFailed || a.Error.Reason != c.reason || a.Error.Message != c.message {
			t.Errorf("%s: %d %+v %+v", c.why, s, a, a.Error)
		}
		if strings.Contains(mustJSON(a), "upstream text") {
			t.Errorf("%s: the backend's text was passed on", c.why)
		}
	}
}

func TestRotateCredential(t *testing.T) {
	h := newLive(t)
	const issued = "2027-01-01T10:00:00Z"
	// The mounted copy changes a little after the rotation answers, as the kubelet's refresh does.
	h.rotate = func(w http.ResponseWriter) {
		fresh, err := os.ReadFile(writeCredential(t, h.key, testIssuer, h.rev.statusURI(), 0))
		if err != nil {
			t.Error(err)
		}
		sum := sha256.Sum256(fresh)
		go func() {
			time.Sleep(30 * time.Millisecond)
			_ = os.WriteFile(h.rev.credential+".new", fresh, 0o600)
			_ = os.Rename(h.rev.credential+".new", h.rev.credential)
		}()
		_ = json.NewEncoder(w).Encode(map[string]string{"credentialDigest": "sha256:" + hex.EncodeToString(sum[:]), "issuedAt": issued})
	}
	before, _ := os.ReadFile(h.rev.credential)
	s, a := h.post("rotate-credential", envelope("rc-1", 1, ""), testBearer)
	after, _ := os.ReadFile(h.rev.credential)
	if s != 200 || !jsonEqual(a.Value, `{"rotated":true,"issuedAt":"`+issued+`"}`) || string(after) == string(before) {
		t.Fatalf("rotate-credential: %d %+v %+v", s, a, a.Error)
	}

	// A rotation that never reaches the mounted copy is not a success.
	h.rotate = func(w http.ResponseWriter) {
		_, _ = io.WriteString(w, `{"credentialDigest":"sha256:00","issuedAt":"`+issued+`"}`)
	}
	start, calls := time.Now(), 0
	h.rev.now = func() time.Time { calls++; return start.Add(time.Duration(calls) * time.Minute) }
	if s, a := h.post("rotate-credential", envelope("rc-2", 1, ""), testBearer); s != 504 || a.Error.Code != codeFailed {
		t.Fatalf("a copy that never arrives: %d %+v", s, a)
	}
	h.rev.now = time.Now
	h.rotate = func(w http.ResponseWriter) {
		w.WriteHeader(403)
		_, _ = io.WriteString(w, `{"code":"SEED-CALLER-DENIED"}`)
	}
	if s, a := h.post("rotate-credential", envelope("rc-3", 1, ""), testBearer); s != 502 || a.Error.Reason != "SEED-CALLER-DENIED" || a.Error.Message == "" {
		t.Fatalf("a refused rotation: %d %+v", s, a)
	}
}

func TestRotateCredentialWithoutABackend(t *testing.T) {
	if s, a := newRevHarness(t).post("rotate-credential", envelope("rn-1", 1, ""), testBearer); s != 503 || a.Error.Code != codeUnavailable {
		t.Fatalf("no rotation URL: %d %+v", s, a)
	}
}

func TestEveryBackendCallCarriesTheRequestID(t *testing.T) {
	h := newLive(t)
	h.demo = report
	h.rotate = func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) }
	h.rev.verifier = &verificationclient.Client{BaseURL: h.rev.tokenStore + "/verifier",
		HTTP: h.client, Holder: stubHolder{}}
	h.rev.statusBase = h.rev.tokenStore // the recording server: the call counts here, not its answer
	h.rev.credential = writeCredential(t, h.key, testIssuer, h.rev.statusURI(), 0)
	for i, c := range []struct {
		step, value string
		calls       int // at least
	}{
		{"read-report", "", 1}, {"verify-revocation", "", 2}, {"acquire-route", "", 1}, {"rotate-credential", "", 1}, {"read-status", "", 1}, {"publish-status", "1", 1},
		{"retire-fixture-token", `"participant-reader"`, 1}, {"reset-participant", "", 1},
		{"reset-resource", "", 1}, {"observe-bootstrap", "", 1},
	} {
		id, before := "id-"+mustJSON(i), len(h.ids)
		h.post(c.step, envelope(id, 1, c.value), testBearer)
		if n := len(h.ids) - before; n < c.calls {
			t.Errorf("%s made %d backend calls, want %d", c.step, n, c.calls)
		}
		for _, got := range h.ids[before:] {
			if got != id+"/"+id {
				t.Errorf("%s carried %q, want %q twice", c.step, got, id)
			}
		}
	}
}

func TestSentencesNameRealCodes(t *testing.T) {
	raw, err := os.ReadFile("../../docs/contracts/reason-codes.json")
	if err != nil {
		t.Fatal(err)
	}
	for code, text := range sentences {
		if strings.HasPrefix(code, "CRED-") && !strings.Contains(string(raw), `"`+code+`"`) {
			t.Errorf("%s is not in docs/contracts/reason-codes.json", code)
		}
		if !reasonPattern.MatchString(code) || text == "" {
			t.Errorf("%s has no usable code or sentence", code)
		}
	}
}
