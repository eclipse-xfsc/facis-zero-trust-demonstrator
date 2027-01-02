package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Envelope failure codes (docs/scenario-hooks.md).
const (
	codeUnauthenticated = "HOOK-UNAUTHENTICATED"
	codeBadRequest      = "HOOK-REQUEST-INVALID"
	codeConflict        = "HOOK-REQUEST-CONFLICT"  // request id reused for another request
	codeInFlight        = "HOOK-REQUEST-IN-FLIGHT" // still running, or interrupted: recover with a reset
	codeStale           = "HOOK-STALE-GENERATION"  // a newer generation was seen
	codeRecord          = "HOOK-RECORD-FAILED"     // the call could not be kept, so it is not answered as done
	codeAuthUnavailable = "HOOK-AUTH-UNAVAILABLE"  // the bearer Secret cannot be read
)

const maxBody = 64 << 10

var idPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// request is the envelope ORCE sends for every step. The operator is the one ORCE authenticated and
// authorised (ztd-operator); the runner records it, it does not re-check it.
type request struct {
	RequestID  string          `json:"requestId"`
	ScenarioID string          `json:"scenarioId"`
	Generation int64           `json:"generation"`
	Operator   operator        `json:"operator"`
	Value      json.RawMessage `json:"value,omitempty"`
}

type operator struct {
	PreferredUsername string `json:"preferredUsername"`
	Subject           string `json:"subject"`
}

type answer struct {
	RequestID string     `json:"requestId,omitempty"`
	Step      string     `json:"step"`
	Value     any        `json:"value,omitempty"`
	Error     *errorBody `json:"error,omitempty"`
}

// errorBody is a refusal. Reason is the backend's own reason code and Message the runner's sentence
// for it, each only when there is one.
type errorBody struct {
	Code    string `json:"code"`
	Detail  string `json:"detail"`
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
}

type runner interface {
	run(ctx context.Context, name string, value json.RawMessage, c call) (any, *stepError)
}

type server struct {
	mu     sync.Mutex // the execution slot within this process; the ledger's covers other processes
	ledger ledger
	steps  runner
	bearer func() (string, error)
	logger *slog.Logger
	now    func() time.Time
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /steps/{name}", s.handleStep)
	return mux
}

func opsRoutes(pool *pgxpool.Pool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := pool.Ping(ctx); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	return mux
}

func (s *server) handleStep(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if e := s.authenticate(r); e != nil {
		s.reply(w, e.status, answer{Step: name, Error: &errorBody{Code: e.code, Detail: e.detail}}, nil)
		return
	}
	if !known(name) {
		s.reply(w, http.StatusNotFound, answer{Step: name, Error: &errorBody{Code: codeUnsupported, Detail: "unknown step"}}, nil)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		s.reply(w, http.StatusRequestEntityTooLarge, answer{Step: name, Error: &errorBody{Code: codeBadRequest, Detail: "body too large"}}, nil)
		return
	}
	var req request
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.Decode(&struct{}{}) != io.EOF || !valid(req) {
		s.reply(w, http.StatusBadRequest, answer{Step: name, Error: &errorBody{Code: codeBadRequest,
			Detail: "body must be {requestId, scenarioId, generation >= 1, operator{preferredUsername, subject}, value?}"}}, nil)
		return
	}
	sum := sha256.Sum256(append([]byte(name+"\n"), raw...))
	c := call{requestID: req.RequestID, digest: hex.EncodeToString(sum[:]), scenarioID: req.ScenarioID,
		step: name, generation: req.Generation, operator: req.Operator.PreferredUsername, subject: req.Operator.Subject}

	release, err := s.exclusive(r.Context())
	if err != nil {
		s.reply(w, http.StatusServiceUnavailable, answer{RequestID: c.requestID, Step: name, Error: &errorBody{Code: codeRecord, Detail: "the execution slot could not be taken"}}, &c)
		return
	}
	defer release()
	kept, err := s.ledger.begin(r.Context(), c, s.now())
	switch {
	case errors.Is(err, errDigestMismatch):
		s.reply(w, http.StatusConflict, answer{RequestID: c.requestID, Step: name, Error: &errorBody{Code: codeConflict, Detail: err.Error()}}, &c)
		return
	case errors.Is(err, errInFlight):
		s.reply(w, http.StatusConflict, answer{RequestID: c.requestID, Step: name, Error: &errorBody{Code: codeInFlight, Detail: err.Error()}}, &c)
		return
	case errors.Is(err, errStale):
		s.reply(w, http.StatusConflict, answer{RequestID: c.requestID, Step: name, Error: &errorBody{Code: codeStale, Detail: err.Error()}}, &c)
		return
	case err != nil:
		s.reply(w, http.StatusServiceUnavailable, answer{RequestID: c.requestID, Step: name, Error: &errorBody{Code: codeRecord, Detail: "the call could not be recorded"}}, &c)
		return
	case kept != nil:
		s.logger.Info("hook step replayed", slog.String("requestId", c.requestID), slog.String("step", name), slog.Int("status", kept.status))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(kept.status)
		_, _ = w.Write(kept.body)
		return
	}

	value, stepErr := s.steps.run(r.Context(), name, req.Value, c)
	status, out := http.StatusOK, answer{RequestID: c.requestID, Step: name, Value: value}
	if stepErr != nil {
		status, out = stepErr.status, answer{RequestID: c.requestID, Step: name, Error: &errorBody{Code: stepErr.code,
			Detail: stepErr.detail, Reason: stepErr.reason, Message: sentences[stepErr.reason]}}
	}
	body, _ := json.Marshal(out)
	// The answer is kept before it is sent: a call ORCE saw answered is always in the ledger. A step
	// that ran but could not be kept stays "running", so a retry is refused until a recovery reset.
	finishCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
	defer cancel()
	if err := s.ledger.finish(finishCtx, c.requestID, status, body, s.now()); err != nil {
		s.reply(w, http.StatusInternalServerError, answer{RequestID: c.requestID, Step: name, Error: &errorBody{Code: codeRecord, Detail: "the step ran but its answer could not be kept"}}, &c)
		return
	}
	s.log(&c, status, out.Error)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// exclusive takes the process slot, then the ledger's. Both are held from begin to finish.
func (s *server) exclusive(ctx context.Context) (func(), error) {
	s.mu.Lock()
	release, err := s.ledger.exclusive(ctx)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	return func() { release(); s.mu.Unlock() }, nil
}

func valid(r request) bool {
	return idPattern.MatchString(r.RequestID) && idPattern.MatchString(r.ScenarioID) && r.Generation >= 1 &&
		strings.TrimSpace(r.Operator.PreferredUsername) != "" && strings.TrimSpace(r.Operator.Subject) != "" &&
		len(r.Operator.PreferredUsername) <= 256 && len(r.Operator.Subject) <= 256
}

func (s *server) authenticate(r *http.Request) *stepError {
	want, err := s.bearer()
	if err != nil {
		s.logger.Error("bearer unavailable", slog.String("error", err.Error()))
		return fail(http.StatusServiceUnavailable, codeAuthUnavailable, "the runner cannot check credentials")
	}
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return fail(http.StatusUnauthorized, codeUnauthenticated, "a valid bearer token is required")
	}
	return nil
}

func (s *server) reply(w http.ResponseWriter, status int, a answer, c *call) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scenario-hooks"`)
	}
	s.log(c, status, a.Error)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(a)
}

func (s *server) log(c *call, status int, e *errorBody) {
	attrs := []any{slog.Int("status", status)}
	if c != nil {
		attrs = append(attrs, slog.String("requestId", c.requestID), slog.String("scenarioId", c.scenarioID),
			slog.Int64("generation", c.generation), slog.String("step", c.step), slog.String("operator", c.operator))
	}
	if e != nil {
		attrs = append(attrs, slog.String("code", e.Code), slog.String("reason", e.Reason))
	}
	s.logger.Info("hook step", attrs...)
}
