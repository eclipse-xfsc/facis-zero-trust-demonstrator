package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/pgtest"
)

const testBearer = "0123456789abcdef0123456789abcdef-test"

// memLedger is the ledger's contract in memory, for the server tests; pgLedger runs the same
// contract against PostgreSQL in TestPGLedgerContract.
type memLedger struct {
	mu         sync.Mutex
	rows       map[string]*memRow
	newest     int64
	failFinish bool
}

type memRow struct {
	c    call
	done bool
	rec  recorded
}

func newMemLedger() *memLedger { return &memLedger{rows: map[string]*memRow{}} }

func (l *memLedger) begin(_ context.Context, c call, _ time.Time) (*recorded, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if r, ok := l.rows[c.requestID]; ok {
		if r.c.digest != c.digest {
			return nil, errDigestMismatch
		}
		if !r.done {
			return nil, errInFlight
		}
		rec := r.rec
		return &rec, nil
	}
	if c.generation < l.newest {
		return nil, errStale
	}
	l.newest = c.generation
	l.rows[c.requestID] = &memRow{c: c}
	return nil, nil
}

func (l *memLedger) finish(_ context.Context, id string, status int, body []byte, _ time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failFinish {
		return io.ErrUnexpectedEOF
	}
	r := l.rows[id]
	r.done, r.rec = true, recorded{status: status, body: body}
	return nil
}

func (l *memLedger) ping(context.Context) error { return nil }

func (l *memLedger) exclusive(context.Context) (func(), error) { return func() {}, nil }

// backends stands in for the Participant and the Protected Resource.
type backends struct {
	mu            sync.Mutex
	resourceCalls int
	states        []string // successive /state answers; the last repeats
	mode          string
	resetStatus   int
	resource      string // body of the resource's /reset
}

func (b *backends) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /resource/reset", func(w http.ResponseWriter, _ *http.Request) {
		b.mu.Lock()
		b.resourceCalls++
		body := b.resource
		b.mu.Unlock()
		_, _ = io.WriteString(w, body)
	})
	mux.HandleFunc("POST /participant/reset", func(w http.ResponseWriter, _ *http.Request) {
		if b.resetStatus != 0 {
			w.WriteHeader(b.resetStatus)
			_, _ = io.WriteString(w, `{"status":"error","reason":"reset_wait_timeout"}`)
			return
		}
		_, _ = io.WriteString(w, `{"mode":"token","state":"idle","attempt":0,"lastErrorCode":"","history":[{"state":"idle","reason":"reset"}]}`)
	})
	mux.HandleFunc("GET /participant/state", func(w http.ResponseWriter, _ *http.Request) {
		b.mu.Lock()
		state := b.states[0]
		if len(b.states) > 1 {
			b.states = b.states[1:]
		}
		mode := b.mode
		b.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"mode": mode, "state": state, "lastErrorCode": "", "history": []any{}})
	})
	return mux
}

type harness struct {
	t     *testing.T
	srv   *httptest.Server
	led   *memLedger
	be    *backends
	slept time.Duration
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	be := &backends{mode: "token", states: []string{"idle", "bootstrapping", "ready"},
		resource: `{"status":"reset","mode":"token","seedVersion":"v1"}`}
	up := httptest.NewServer(be.handler())
	t.Cleanup(up.Close)
	h := &harness{t: t, led: newMemLedger(), be: be}
	s := &server{
		ledger: h.led, logger: slog.New(slog.NewJSONHandler(io.Discard, nil)), now: time.Now,
		bearer: func() (string, error) { return testBearer, nil },
		steps: steps{
			client: up.Client(), participantURL: up.URL + "/participant", resourceURL: up.URL + "/resource",
			minStatusSeconds: 60, bootstrapTimeout: 5 * time.Second, poll: time.Millisecond,
			sleep: func(ctx context.Context, d time.Duration) error { h.slept += d; return ctx.Err() },
		},
	}
	h.srv = httptest.NewUnstartedServer(s.routes())
	h.srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	h.srv.StartTLS()
	t.Cleanup(h.srv.Close)
	return h
}

func envelope(id string, gen int64, value string) string {
	v := ""
	if value != "" {
		v = `,"value":` + value
	}
	return `{"requestId":"` + id + `","scenarioId":"scn-1","generation":` + mustJSON(gen) +
		`,"operator":{"preferredUsername":"op1","subject":"sub-1"}` + v + `}`
}

func (h *harness) post(step, body, bearer string) (int, answer) {
	h.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, h.srv.URL+"/steps/"+step, strings.NewReader(body))
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := h.srv.Client().Do(req)
	if err != nil {
		h.t.Fatalf("POST %s: %v", step, err)
	}
	defer func() { _ = resp.Body.Close() }()
	var a answer
	raw, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(raw, &a); err != nil {
		h.t.Fatalf("POST %s: answer %q is not JSON", step, raw)
	}
	return resp.StatusCode, a
}

func TestAuthentication(t *testing.T) {
	h := newHarness(t)
	for _, bearer := range []string{"", "wrong-token-wrong-token-wrong-token-x"} {
		status, a := h.post("reset-resource", envelope("r1", 1, ""), bearer)
		if status != http.StatusUnauthorized || a.Error == nil || a.Error.Code != codeUnauthenticated {
			t.Fatalf("bearer %q: got %d %+v, want 401 %s", bearer, status, a.Error, codeUnauthenticated)
		}
	}
	if h.be.resourceCalls != 0 || len(h.led.rows) != 0 {
		t.Fatal("an unauthenticated call reached a backend or the ledger")
	}
}

func TestTLS12Refused(t *testing.T) {
	h := newHarness(t)
	conf := h.srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	conf.MaxVersion = tls.VersionTLS12
	conn, err := tls.Dial("tcp", strings.TrimPrefix(h.srv.URL, "https://"), conf)
	if err == nil {
		_ = conn.Close()
		t.Fatal("a TLS 1.2 handshake succeeded")
	}
}

func TestResetSteps(t *testing.T) {
	h := newHarness(t)
	if s, a := h.post("reset-resource", envelope("r1", 1, ""), testBearer); s != 200 ||
		!jsonEqual(a.Value, `{"status":"reset","seedVersion":"v1"}`) {
		t.Fatalf("reset-resource: %d %+v", s, a)
	}
	if s, a := h.post("reset-participant", envelope("r2", 1, ""), testBearer); s != 200 ||
		!jsonEqual(a.Value, `{"state":"idle","history":[{"state":"idle","reason":"reset"}]}`) {
		t.Fatalf("reset-participant: %d %+v", s, a)
	}
	if s, a := h.post("observe-bootstrap", envelope("r3", 1, ""), testBearer); s != 200 || a.Value != "ready" {
		t.Fatalf("observe-bootstrap: %d %+v", s, a)
	}
}

func TestCacheExpiryWaitsForReal(t *testing.T) {
	h := newHarness(t)
	if s, a := h.post("fixture-cache-expiry", envelope("c1", 1, `{"statusListSeconds":5}`), testBearer); s != 200 || a.Value != true {
		t.Fatalf("cache-expiry: %d %+v", s, a)
	}
	if h.slept != 60*time.Second {
		t.Fatalf("waited %s, want the configured 60s floor", h.slept)
	}
	if s, a := h.post("cache-expiry", envelope("c2", 1, `{"statusListSeconds":60,"trustListSeconds":300}`), testBearer); s != 400 || a.Error.Code != codeUnsupported {
		t.Fatalf("trust-list wait: %d %+v, want 400 %s", s, a.Error, codeUnsupported)
	}
	if s, a := h.post("cache-expiry", envelope("c3", 1, `{"trustListSeconds":0}`), testBearer); s != 400 || a.Error.Code != codeInvalid {
		t.Fatalf("missing statusListSeconds: %d %+v", s, a.Error)
	}
}

func TestStepsWithoutBackendFailClosed(t *testing.T) {
	h := newHarness(t)
	for i, step := range []string{"publish-status", "read-status", "retire-fixture-token", "verify-revocation", "acquire-route"} {
		s, a := h.post(step, envelope("u"+mustJSON(i), 1, `1`), testBearer)
		if s != http.StatusServiceUnavailable || a.Error == nil || a.Error.Code != codeUnavailable || a.Value != nil {
			t.Fatalf("%s: %d %+v, want 503 %s and no value", step, s, a, codeUnavailable)
		}
	}
	if s, _ := h.post("rotate-everything", envelope("u9", 1, ""), testBearer); s != http.StatusNotFound {
		t.Fatalf("unknown step: %d, want 404", s)
	}
}

func TestIdempotencyAndGenerations(t *testing.T) {
	h := newHarness(t)
	body := envelope("same", 3, "")
	s1, a1 := h.post("reset-resource", body, testBearer)
	s2, a2 := h.post("reset-resource", body, testBearer)
	if s1 != 200 || s2 != 200 || mustJSON(a1) != mustJSON(a2) || h.be.resourceCalls != 1 {
		t.Fatalf("replay: %d/%d, backend called %d times, want one call and the same answer", s1, s2, h.be.resourceCalls)
	}
	if s, a := h.post("reset-participant", body, testBearer); s != 409 || a.Error.Code != codeConflict {
		t.Fatalf("same id, other step: %d %+v, want 409 %s", s, a.Error, codeConflict)
	}
	if s, a := h.post("reset-resource", envelope("older", 2, ""), testBearer); s != 409 || a.Error.Code != codeStale {
		t.Fatalf("older generation: %d %+v, want 409 %s", s, a.Error, codeStale)
	}
	if s, _ := h.post("reset-resource", envelope("newer", 4, ""), testBearer); s != 200 {
		t.Fatalf("newer generation: %d", s)
	}
}

func TestInvalidEnvelope(t *testing.T) {
	h := newHarness(t)
	for _, body := range []string{
		`{}`,
		`{"requestId":"a","scenarioId":"s","generation":0,"operator":{"preferredUsername":"o","subject":"s"}}`,
		`{"requestId":"a b","scenarioId":"s","generation":1,"operator":{"preferredUsername":"o","subject":"s"}}`,
		`{"requestId":"a","scenarioId":"s","generation":1,"operator":{"preferredUsername":"","subject":"s"}}`,
		`{"requestId":"a","scenarioId":"s","generation":1,"operator":{"preferredUsername":"o","subject":"s"},"extra":1}`,
		`not json`,
		envelope("a", 1, "") + `}`,
		envelope("a", 1, "") + `]`,
		envelope("a", 1, "") + ` trailing`,
		envelope("a", 1, "") + envelope("b", 1, ""),
	} {
		if s, a := h.post("reset-resource", body, testBearer); s != 400 || a.Error.Code != codeBadRequest {
			t.Fatalf("%s: %d %+v, want 400 %s", body, s, a.Error, codeBadRequest)
		}
	}
	if h.be.resourceCalls != 0 {
		t.Fatal("an invalid request reached a backend")
	}
}

func TestBackendFailuresAreNamedStepFailures(t *testing.T) {
	h := newHarness(t)
	h.be.resetStatus = http.StatusServiceUnavailable
	if s, a := h.post("reset-participant", envelope("f1", 1, ""), testBearer); s != 502 || a.Error.Code != codeFailed ||
		!strings.Contains(a.Error.Detail, "reset_wait_timeout") {
		t.Fatalf("participant 503: %d %+v", s, a.Error)
	}
	h.be.resource = `{"status":"reset","seedVersion":"v2"}`
	if s, a := h.post("reset-resource", envelope("f2", 1, ""), testBearer); s != 502 || a.Error.Code != codeFailed {
		t.Fatalf("wrong seed version: %d %+v", s, a.Error)
	}
	h.be.resource = `not json`
	if s, a := h.post("reset-resource", envelope("f3", 1, ""), testBearer); s != 502 || a.Error.Code != codeFailed {
		t.Fatalf("malformed answer: %d %+v", s, a.Error)
	}
	h.be.states = []string{"failed_registration"}
	if s, a := h.post("observe-bootstrap", envelope("f4", 1, ""), testBearer); s != 502 || a.Error.Code != codeFailed {
		t.Fatalf("failed bootstrap: %d %+v", s, a.Error)
	}
	h.be.states, h.be.mode = []string{"ready"}, "sample"
	if s, a := h.post("observe-bootstrap", envelope("f5", 1, ""), testBearer); s != 502 || a.Error.Code != codeFailed {
		t.Fatalf("sample mode: %d %+v", s, a.Error)
	}
}

func TestAnswerNotSentWhenItCannotBeKept(t *testing.T) {
	h := newHarness(t)
	h.led.failFinish = true
	if s, a := h.post("reset-resource", envelope("k1", 1, ""), testBearer); s != 500 || a.Error.Code != codeRecord || a.Value != nil {
		t.Fatalf("unkept answer: %d %+v", s, a)
	}
	h.led.failFinish = false
	if s, a := h.post("reset-resource", envelope("k1", 1, ""), testBearer); s != 409 || a.Error.Code != codeInFlight {
		t.Fatalf("retry of an interrupted call: %d %+v, want 409 %s", s, a.Error, codeInFlight)
	}
}

// TestOlderGenerationCannotRunAfterNewer is the race the execution slot closes: a call admitted at
// generation 1 whose backend is slow, and a generation-2 call arriving meanwhile. The second waits for
// the first to finish, and a generation-1 call arriving after the second is refused, not run.
func TestOlderGenerationCannotRunAfterNewer(t *testing.T) {
	h := newHarness(t)
	release := make(chan struct{})
	entered := make(chan struct{})
	var order []string
	var mu sync.Mutex
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		order = append(order, r.Header.Get("X-Test-Order"))
		first := len(order) == 1
		mu.Unlock()
		if first {
			close(entered)
			<-release
		}
		_, _ = io.WriteString(w, `{"status":"reset","seedVersion":"v1"}`)
	}))
	t.Cleanup(slow.Close)
	s := &server{ledger: h.led, logger: slog.New(slog.NewJSONHandler(io.Discard, nil)), now: time.Now,
		bearer: func() (string, error) { return testBearer, nil },
		steps: steps{client: slow.Client(), resourceURL: slow.URL, participantURL: slow.URL, minStatusSeconds: 1,
			bootstrapTimeout: time.Second, poll: time.Millisecond, sleep: sleepCtx}}
	ts := httptest.NewServer(s.routes())
	t.Cleanup(ts.Close)
	send := func(id string, gen int64) int {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/steps/reset-resource", strings.NewReader(envelope(id, gen, "")))
		req.Header.Set("Authorization", "Bearer "+testBearer)
		req.Header.Set("X-Test-Order", id)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Error(err)
			return 0
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	done := make(chan int, 2)
	go func() { done <- send("old", 1) }()
	<-entered
	go func() { done <- send("new", 2) }()
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	if len(order) != 1 {
		t.Fatalf("the generation-2 call reached the backend while generation 1 was still running: %v", order)
	}
	mu.Unlock()
	close(release)
	if a, b := <-done, <-done; a != 200 || b != 200 {
		t.Fatalf("statuses %d, %d", a, b)
	}
	if got := send("late-old", 1); got != http.StatusConflict {
		t.Fatalf("a generation-1 call after generation 2 ran: %d, want 409", got)
	}
	mu.Lock()
	defer mu.Unlock()
	// The runner does not forward the caller's headers, so the backend counts calls: two ran (old,
	// then new, which waited above), and the late generation-1 call did not reach it.
	if len(order) != 2 {
		t.Fatalf("backend reached %d times, want 2", len(order))
	}
}

// TestPGLedgerContract runs the ledger's contract against PostgreSQL (skipped without one).
func TestPGLedgerContract(t *testing.T) {
	url := pgtest.DatabaseURL(t, "hooks")
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	l := pgLedger{db: pool}
	if err := l.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	c := call{requestID: "a", digest: "d1", scenarioID: "s", step: "reset-resource", operator: "o", subject: "x", generation: 2}
	if kept, err := l.begin(ctx, c, now); err != nil || kept != nil {
		t.Fatalf("first begin: %v %v", kept, err)
	}
	if _, err := l.begin(ctx, c, now); err != errInFlight {
		t.Fatalf("begin while running: %v, want errInFlight", err)
	}
	if err := l.finish(ctx, "a", 200, []byte(`{"step":"reset-resource"}`), now); err != nil {
		t.Fatal(err)
	}
	kept, err := l.begin(ctx, c, now)
	if err != nil || kept == nil || kept.status != 200 || !bytes.Contains(kept.body, []byte("reset-resource")) {
		t.Fatalf("replay: %+v %v", kept, err)
	}
	other := c
	other.digest = "d2"
	if _, err := l.begin(ctx, other, now); err != errDigestMismatch {
		t.Fatalf("other digest: %v", err)
	}
	stale := call{requestID: "b", digest: "d", scenarioID: "s", step: "x", operator: "o", subject: "x", generation: 1}
	if _, err := l.begin(ctx, stale, now); err != errStale {
		t.Fatalf("stale: %v", err)
	}
}

func jsonEqual(v any, want string) bool {
	var a, b any
	_ = json.Unmarshal([]byte(mustJSON(v)), &a)
	_ = json.Unmarshal([]byte(want), &b)
	return mustJSON(a) == mustJSON(b)
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }
