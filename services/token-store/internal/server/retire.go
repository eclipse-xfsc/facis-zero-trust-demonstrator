package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/token-store/internal/acquire"
)

const (
	maxRetireBody    = 4 << 10
	retireOpTimeout  = 10 * time.Second
	maxRetireFieldLn = 256
)

type retireBody struct {
	Route      string `json:"route"`
	Actor      string `json:"actor"`
	ScenarioID string `json:"scenarioId"`
	RequestID  string `json:"requestId"`
}

// handleRetire takes a route's live upstream token out of service (acquire.RetireRoute), for the
// scenario-hook runner only: its own caller list, never the replay or substitution callers.
func (s *Server) handleRetire(w http.ResponseWriter, r *http.Request) {
	c, err := s.callers.Authenticate(r)
	if err != nil || !slices.Contains(s.cfg.RetireCallers, c.SPIFFEID) {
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
	var routes map[string]acquire.Route
	if s.cfg.Acquisition != nil {
		routes = s.cfg.Acquisition.Routes
	}
	ctx, cancel := context.WithTimeout(r.Context(), retireOpTimeout)
	defer cancel()
	out, err := acquire.RetireRoute(ctx, s.pool, routes, acquire.RetireRequest{
		Route: req.Route, Actor: req.Actor, ScenarioID: req.ScenarioID, RequestID: req.RequestID,
	}, s.now())
	switch {
	case errors.Is(err, acquire.ErrUnknownRoute):
		s.refuse(w, r, http.StatusNotFound, "TOK-ROUTE-UNKNOWN")
	case err != nil:
		s.log.ErrorContext(r.Context(), "retirement failed", "route", req.Route, "err", err)
		s.refuse(w, r, http.StatusServiceUnavailable, "TOK-RETIRE-FAILED")
	default:
		s.log.InfoContext(r.Context(), "route retired", "route", out.Route, "retired", len(out.TokenIDs),
			"caller", c.SPIFFEID, "actor", req.Actor, "scenario_id", req.ScenarioID, "request_id", req.RequestID)
		writeJSON(w, http.StatusOK, out)
	}
}
