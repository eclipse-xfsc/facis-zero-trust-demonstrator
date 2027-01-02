package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/pgtest"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/token-store/internal/acquire"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/token-store/internal/testsupport"
)

const hooksPrincipal = "spiffe://zone-a.test/ns/ztd-data/sa/scenario-hooks"

func TestRetireEndpointAdmitsOnlyItsCallersAndKnownRoutes(t *testing.T) {
	ctx := t.Context()
	pool, err := pgxpool.New(ctx, pgtest.MigratedURL(t, "retire_api"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, `INSERT INTO signing_key (key_ref, jkt, alg, state) VALUES ('transit:k:v1', 'jkt-k', 'ES256', 'active')`); err != nil {
		t.Fatal(err)
	}
	var tokenID string
	if err := pool.QueryRow(ctx, `WITH o AS (INSERT INTO verified_outcome
		(outcome_id, issuer, client_id, challenge, audience, status, claims, verified_at, expires_at, consumed_at)
		VALUES (gen_random_uuid(), 'iss', 'c', 'ch', 'aud', 'verified', '{}', now(), now() + interval '5 min', now()) RETURNING outcome_id)
		INSERT INTO upstream_token (token_id, peer_zone, audience, tenant, outcome_id, token_ref, key_ref, state, issued_at, expires_at, renew_after)
		SELECT gen_random_uuid(), 'zone-b', 'aud', '', outcome_id, 'ref', 'transit:k:v1', 'active', now(), now() + interval '5 min', now() + interval '4 min' FROM o
		RETURNING token_id::text`).Scan(&tokenID); err != nil {
		t.Fatal(err)
	}
	buf := &testsupport.Buffer{}
	s := &Server{
		cfg: Config{RetireCallers: []string{hooksPrincipal}, ReplayCallers: []string{"spiffe://zone-a.test/ns/ztd-data/sa/guard"},
			Acquisition: &acquire.Loaded{Routes: map[string]acquire.Route{
				"reader": {Name: "reader", PeerZone: "zone-b", Audience: "aud", ClientID: "c"},
			}}},
		log: testLogger(buf), pool: pool, callers: headerCaller{}, now: time.Now,
	}
	h := s.apiRoutes()
	post := func(caller, body string) (int, map[string]any) {
		req := httptest.NewRequest(http.MethodPost, "/internal/retire", strings.NewReader(body))
		if caller != "" {
			req.Header.Set("X-Test-Caller", caller)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	if code, out := post("spiffe://zone-a.test/ns/ztd-data/sa/guard", `{"route":"reader"}`); code != http.StatusForbidden || out["reason_code"] != "TOK-CALLER-DENIED" {
		t.Fatalf("a replay caller: %d %v; want 403 TOK-CALLER-DENIED", code, out)
	}
	if code, _ := post("", `{"route":"reader"}`); code != http.StatusForbidden {
		t.Fatalf("no caller: %d; want 403", code)
	}
	if code, out := post(hooksPrincipal, `{"route":"nope"}`); code != http.StatusNotFound || out["reason_code"] != "TOK-ROUTE-UNKNOWN" {
		t.Fatalf("unknown route: %d %v; want 404 TOK-ROUTE-UNKNOWN", code, out)
	}
	if code, _ := post(hooksPrincipal, `{"route":"reader","extra":1}`); code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown field: %d; want 422", code)
	}
	code, out := post(hooksPrincipal, `{"route":"reader","actor":"op","scenarioId":"s","requestId":"r"}`)
	ids, _ := out["retired"].([]any)
	if code != http.StatusOK || len(ids) != 1 || ids[0] != tokenID {
		t.Fatalf("retire: %d %v; want 200 retiring %s", code, out, tokenID)
	}
}
