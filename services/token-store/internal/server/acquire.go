package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/token-store/internal/acquire"
)

// acquireOpTimeout bounds one explicit acquisition: challenge, outcome, grant and activation.
const acquireOpTimeout = 30 * time.Second

// routeAcquirer is the acquisition /internal/acquire runs (acquire.Acquirer); tests stand in for it.
type routeAcquirer interface {
	Acquire(ctx context.Context, r acquire.Route) (acquire.Token, error)
}

// acquireAnswer is /internal/acquire's body. It never carries the token: only its id on success, and
// on a refusal the acquisition's reason code and the verifier's cause.
type acquireAnswer struct {
	Route   string `json:"route"`
	Outcome string `json:"outcome"` // activated | refused | failed
	TokenID string `json:"tokenId,omitempty"`
	Code    string `json:"code,omitempty"`
	Cause   string `json:"cause,omitempty"`
}

// handleAcquire runs the named route's acquisition now, as `token-store acquire --route` does, for the
// scenario-hook runner only (its own caller list): the revocation run's explicit acquisition, before
// any protected request. A refusal (the verifier's, the peer's or the store's own) is 409 with its
// code and cause; a failure to reach or record anything is 503.
func (s *Server) handleAcquire(w http.ResponseWriter, r *http.Request) {
	c, err := s.callers.Authenticate(r)
	if err != nil || !slices.Contains(s.cfg.AcquireCallers, c.SPIFFEID) {
		s.refuse(w, r, http.StatusForbidden, "TOK-CALLER-DENIED")
		return
	}
	var req retireBody
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRetireBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.Decode(&struct{}{}) != io.EOF || req.Route == "" ||
		len(req.Route) > maxRetireFieldLn || len(req.Actor) > maxRetireFieldLn ||
		len(req.ScenarioID) > maxRetireFieldLn || len(req.RequestID) > maxRetireFieldLn {
		s.refuse(w, r, http.StatusUnprocessableEntity, "TOK-REQUEST-INVALID")
		return
	}
	var route acquire.Route
	ok := false
	if s.cfg.Acquisition != nil {
		route, ok = s.cfg.Acquisition.Routes[req.Route]
	}
	if !ok || s.acquirer == nil {
		s.refuse(w, r, http.StatusNotFound, "TOK-ROUTE-UNKNOWN")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), acquireOpTimeout)
	defer cancel()
	if f, ok := fieldsFrom(ctx); ok {
		route.RequestID = f.correlationID // so the Connector's records of this acquisition name the request
	}
	tok, err := s.acquirer.Acquire(ctx, route)
	attrs := []any{"route", route.Name, "caller", c.SPIFFEID, "actor", req.Actor, "scenario_id", req.ScenarioID, "request_id", req.RequestID}
	if err == nil {
		s.log.InfoContext(r.Context(), "explicit acquisition activated", append(attrs, "token_id", tok.ID)...)
		writeJSON(w, http.StatusOK, acquireAnswer{Route: route.Name, Outcome: "activated", TokenID: tok.ID})
		return
	}
	var ae *acquire.Error
	if !errors.As(err, &ae) {
		ae = &acquire.Error{Code: acquire.CodeStore}
	}
	status, outcome := http.StatusServiceUnavailable, "failed"
	if refused(ae.Code) {
		status, outcome = http.StatusConflict, "refused"
	}
	s.log.InfoContext(r.Context(), "explicit acquisition "+outcome, append(attrs, "reason_code", ae.Code, "cause", ae.Cause)...)
	writeJSON(w, status, acquireAnswer{Route: route.Name, Outcome: outcome, Code: ae.Code, Cause: ae.Cause})
}

// refused tells a refusal (the credential, the outcome, the peer or the activation said no) from a
// failure to complete the acquisition (store, transport, key or KV), using the acquisition's codes.
func refused(code string) bool {
	switch code {
	case acquire.CodePeerRefused, acquire.CodeTokenInvalid, acquire.CodeActivationRefused:
		return true
	}
	return strings.HasPrefix(code, "CRED-")
}
