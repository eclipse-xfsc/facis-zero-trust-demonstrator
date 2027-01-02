package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"time"
)

// The seeded request of read-report: fixed, so nothing in a step can name another.
const (
	reportResource = "sample-report"
	reportAction   = "read"
)

// rotationWait bounds how long rotate-credential waits for its own mounted copy: the kubelet refreshes
// a Secret's files within its sync period (a minute) and its cache.
const rotationWait = 4 * time.Minute

// rotateCredential has the management plane issue a new seeded credential, and answers once the
// runner's own mounted copy is that one and still names the configured issuer and status entry.
func (s steps) rotateCredential(ctx context.Context) (any, *stepError) {
	if s.revocation == nil || s.rotationURL == "" {
		return nil, fail(http.StatusServiceUnavailable, codeUnavailable, "rotate-credential has no backend on this zone yet")
	}
	var out struct {
		Digest   string    `json:"credentialDigest"`
		IssuedAt time.Time `json:"issuedAt"`
	}
	if e := s.call(ctx, http.MethodPost, s.rotationURL+"/rotate", &out); e != nil {
		return nil, e
	}
	if !strings.HasPrefix(out.Digest, "sha256:") || out.IssuedAt.IsZero() {
		return nil, fail(http.StatusBadGateway, codeFailed, "the rotation answered without a digest or a date")
	}
	for deadline := s.revocation.now().Add(rotationWait); ; {
		raw, err := os.ReadFile(s.revocation.credential)
		sum := sha256.Sum256(raw)
		if err == nil && "sha256:"+hex.EncodeToString(sum[:]) == out.Digest {
			if _, err := s.revocation.refOf(raw); err != nil {
				return nil, fail(http.StatusBadGateway, codeFailed, "%v", err)
			}
			return map[string]any{"rotated": true, "issuedAt": out.IssuedAt.UTC().Format(time.RFC3339)}, nil
		}
		if s.revocation.now().After(deadline) {
			return nil, fail(http.StatusGatewayTimeout, codeFailed, "the new credential was issued but did not reach the runner within %s", rotationWait)
		}
		if err := s.sleep(ctx, s.poll); err != nil {
			return nil, fail(http.StatusServiceUnavailable, codeFailed, "the wait for the new credential was interrupted")
		}
	}
}

// readReport asks the Participant for the seeded report, over the whole token path, and returns the id
// of the report that came back. Anything but a token-mode success fails the step.
func (s steps) readReport(ctx context.Context, c call) (any, *stepError) {
	body, _ := json.Marshal(map[string]string{"resource": reportResource, "action": reportAction,
		"requestId": c.requestID, "correlationId": c.requestID})
	type item struct {
		ID string `json:"id"`
	}
	var out struct {
		Mode          string `json:"mode"`
		Outcome       string `json:"outcome"`
		CorrelationID string `json:"correlationId"`
		SafeData      struct {
			Report  item `json:"report"`
			Summary item `json:"summary"`
		} `json:"safeData"`
	}
	if e := s.send(ctx, http.MethodPost, s.participantURL+"/demo", "application/json", body, &out); e != nil {
		return nil, e
	}
	id := out.SafeData.Report.ID
	if id == "" {
		id = out.SafeData.Summary.ID
	}
	if out.Mode != "token" || out.Outcome != "success" || !reasonPattern.MatchString(id) || out.CorrelationID != c.requestID {
		return nil, fail(http.StatusBadGateway, codeFailed, "the participant did not answer with the report asked for, in token mode")
	}
	return map[string]string{"outcome": "success", "reportId": id}, nil
}

type requestIDKey struct{}

// requestIDs sends the step's request id with every backend call, so one id links the records of the
// whole path. X-Correlation-ID is the same value: a proxy may rewrite X-Request-Id for its tracing.
type requestIDs struct{ next http.RoundTripper }

// backendClient is the one client of every backend call.
func backendClient(rt http.RoundTripper) *http.Client {
	return &http.Client{Timeout: 30 * time.Second, Transport: requestIDs{rt}, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func (t requestIDs) RoundTrip(r *http.Request) (*http.Response, error) {
	if id, ok := r.Context().Value(requestIDKey{}).(string); ok {
		r = r.Clone(r.Context())
		r.Header.Set("X-Request-Id", id)
		r.Header.Set("X-Correlation-ID", id)
	}
	return t.next.RoundTrip(r)
}
