package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Step failure codes, in the reason vocabulary (docs/scenario-hooks.md).
const (
	codeUnavailable = "HOOK-STEP-UNAVAILABLE" // the step's backend is not deployed yet
	codeUnsupported = "HOOK-STEP-UNSUPPORTED" // the step or its input is outside this runner's scope
	codeInvalid     = "HOOK-STEP-INVALID"     // the input is malformed
	codeFailed      = "HOOK-STEP-FAILED"      // the backend answered, but not as the step requires
	codeUnreachable = "HOOK-BACKEND-UNREACHABLE"
)

// maxWaitSeconds bounds a cache wait: the status list's 60 s and the trust list's 300 s with room.
const maxWaitSeconds = 600

type stepError struct {
	status       int
	code, detail string
	reason       string // the backend's own reason code, when it refused with one
}

func (e *stepError) Error() string { return e.code + ": " + e.detail }

func fail(status int, code, format string, a ...any) *stepError {
	return &stepError{status: status, code: code, detail: fmt.Sprintf(format, a...)}
}

// steps runs the named steps against the zone's services. Each returns the value ORCE checks.
type steps struct {
	client                      *http.Client
	participantURL, resourceURL string
	minStatusSeconds            int
	bootstrapTimeout, poll      time.Duration
	sleep                       func(context.Context, time.Duration) error
	revocation                  *revocation // nil until the zone's revocation backends are configured
	rotationURL                 string      // the credential rotation in the management plane; empty: none
}

// notYet are the steps whose backends (status list, token-store retirement and acquisition, the
// verification probe) a runner without revocation configuration does not have: they fail closed
// rather than answer as the fixture did.
var notYet = map[string]bool{
	"publish-status": true, "read-status": true, "retire-fixture-token": true, "retire-token": true,
	"verify-revocation": true, "acquire-route": true,
}

// known lists every step name this runner answers; anything else is 404.
func known(name string) bool {
	switch name {
	case "cache-expiry", "fixture-cache-expiry", "reset-resource", "reset-participant", "observe-bootstrap",
		"read-report", "rotate-credential":
		return true
	}
	return notYet[name]
}

func (s steps) run(ctx context.Context, name string, value json.RawMessage, c call) (any, *stepError) {
	ctx = context.WithValue(ctx, requestIDKey{}, c.requestID)
	if notYet[name] {
		if s.revocation == nil {
			return nil, fail(http.StatusServiceUnavailable, codeUnavailable, "%s has no backend on this zone yet", name)
		}
		switch name {
		case "publish-status":
			return s.publishStatus(ctx, value)
		case "read-status":
			return s.readStatus(ctx)
		case "retire-fixture-token", "retire-token":
			return s.retireToken(ctx, value, c)
		case "verify-revocation":
			return s.verifyRevocation(ctx)
		case "acquire-route":
			return s.acquireRoute(ctx, c)
		}
	}
	switch name {
	case "cache-expiry", "fixture-cache-expiry":
		return s.cacheExpiry(ctx, value)
	case "reset-resource":
		return s.resetResource(ctx)
	case "reset-participant":
		return s.resetParticipant(ctx)
	case "observe-bootstrap":
		return s.observeBootstrap(ctx)
	case "read-report":
		return s.readReport(ctx, c)
	case "rotate-credential":
		return s.rotateCredential(ctx)
	}
	return nil, fail(http.StatusNotFound, codeUnsupported, "unknown step %q", name)
}

// cacheExpiry waits out the verifiers' caches for real: at least the status-list TTL this runner was
// configured with, whatever shorter value the caller passes. A trust-list wait belongs to the tamper
// hook's measurement restore, which this runner does not do, so it is refused rather than skipped.
func (s steps) cacheExpiry(ctx context.Context, value json.RawMessage) (any, *stepError) {
	var in struct {
		StatusListSeconds *int `json:"statusListSeconds"`
		TrustListSeconds  int  `json:"trustListSeconds"`
	}
	dec := json.NewDecoder(bytes.NewReader(value))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || in.StatusListSeconds == nil {
		return nil, fail(http.StatusBadRequest, codeInvalid, "value must be {statusListSeconds[, trustListSeconds]}")
	}
	if in.TrustListSeconds != 0 {
		return nil, fail(http.StatusBadRequest, codeUnsupported, "measurement restore is not done by this runner, so a trust-list wait is refused")
	}
	wait := *in.StatusListSeconds
	if wait < 0 || wait > maxWaitSeconds {
		return nil, fail(http.StatusBadRequest, codeInvalid, "statusListSeconds must be 0..%d", maxWaitSeconds)
	}
	if wait < s.minStatusSeconds {
		wait = s.minStatusSeconds
	}
	if err := s.sleep(ctx, time.Duration(wait)*time.Second); err != nil {
		return nil, fail(http.StatusServiceUnavailable, codeFailed, "wait interrupted")
	}
	return true, nil
}

// resetResource expects 200 {"status":"reset","seedVersion":"v1",...} and returns those two fields.
func (s steps) resetResource(ctx context.Context) (any, *stepError) {
	var out struct {
		Status      string `json:"status"`
		SeedVersion string `json:"seedVersion"`
	}
	if e := s.call(ctx, http.MethodPost, s.resourceURL+"/reset", &out); e != nil {
		return nil, e
	}
	if out.Status != "reset" || out.SeedVersion != "v1" {
		return nil, fail(http.StatusBadGateway, codeFailed, "resource answered status=%q seedVersion=%q", out.Status, out.SeedVersion)
	}
	return map[string]string{"status": out.Status, "seedVersion": out.SeedVersion}, nil
}

type transition struct {
	State  string `json:"state"`
	Reason string `json:"reason"`
}

type snapshot struct {
	Mode          string       `json:"mode"`
	State         string       `json:"state"`
	LastErrorCode string       `json:"lastErrorCode"`
	History       []transition `json:"history"`
}

// resetParticipant expects 200 with state idle and the single idle/reset history entry; a 503
// (reset_wait_timeout) is a failure of the step.
func (s steps) resetParticipant(ctx context.Context) (any, *stepError) {
	var out snapshot
	if e := s.call(ctx, http.MethodPost, s.participantURL+"/reset", &out); e != nil {
		return nil, e
	}
	if out.State != "idle" || len(out.History) != 1 || out.History[0] != (transition{"idle", "reset"}) {
		return nil, fail(http.StatusBadGateway, codeFailed, "participant answered state=%q with %d history entries", out.State, len(out.History))
	}
	return map[string]any{"state": out.State, "history": out.History}, nil
}

// observeBootstrap polls /state until the Participant is ready in token mode. A failed_* state or the
// timeout fails the step; sample mode fails it too, since its journey is fixture-only.
func (s steps) observeBootstrap(ctx context.Context) (any, *stepError) {
	ctx, cancel := context.WithTimeout(ctx, s.bootstrapTimeout)
	defer cancel()
	for {
		var out snapshot
		if e := s.call(ctx, http.MethodGet, s.participantURL+"/state", &out); e != nil {
			return nil, e
		}
		switch {
		case out.Mode != "token":
			return nil, fail(http.StatusBadGateway, codeFailed, "participant is in %q mode, not token mode", out.Mode)
		case out.State == "ready":
			return "ready", nil
		case strings.HasPrefix(out.State, "failed_"):
			return nil, fail(http.StatusBadGateway, codeFailed, "participant bootstrap ended in %s (%s)", out.State, out.LastErrorCode)
		}
		if err := s.sleep(ctx, s.poll); err != nil {
			return nil, fail(http.StatusGatewayTimeout, codeFailed, "participant not ready within %s (last state %s)", s.bootstrapTimeout, out.State)
		}
	}
}

// call sends one request and decodes a 200 JSON answer into out. Any other status, a malformed body
// or a transport error is a step failure naming the backend's answer, never its body.
func (s steps) call(ctx context.Context, method, url string, out any) *stepError {
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return fail(http.StatusInternalServerError, codeFailed, "request: %v", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fail(http.StatusGatewayTimeout, codeUnreachable, "%s %s: timed out", method, url)
		}
		return fail(http.StatusBadGateway, codeUnreachable, "%s %s: unreachable", method, url)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fail(http.StatusBadGateway, codeUnreachable, "%s %s: reading the answer failed", method, url)
	}
	if resp.StatusCode != http.StatusOK {
		return refused(method, url, resp.StatusCode, body)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fail(http.StatusBadGateway, codeFailed, "%s %s: malformed answer", method, url)
	}
	return nil
}

// refused is the step failure for a backend's answer other than 200: its status and its reason code.
func refused(method, url string, status int, body []byte) *stepError {
	reason := reasonOf(body)
	e := fail(http.StatusBadGateway, codeFailed, "%s", strings.TrimSpace(fmt.Sprintf("%s %s answered %d %s", method, url, status, reason)))
	e.reason = reason
	return e
}
