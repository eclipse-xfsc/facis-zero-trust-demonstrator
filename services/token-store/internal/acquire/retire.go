package acquire

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrUnknownRoute is a retirement for a route name the loaded configuration does not have.
var ErrUnknownRoute = errors.New("acquire: no such route")

// RetireRequest names the route whose live upstream token is retired and who asked (the scenario
// hook's operator and ids, recorded with the retirement).
type RetireRequest struct {
	Route, Actor, ScenarioID, RequestID string
}

// Retirement is what RetireRoute retired: the route and the ids of the rows it took out of service.
type Retirement struct {
	Route    string   `json:"route"`
	TokenIDs []string `json:"retired"`
}

// RetireRoute takes the route's live upstream token (active or renewing) out of service, so the
// next substitution finds none and acquires again, presenting the credential anew (the revocation
// hook, docs/scenarios.md). It holds the route lock activation holds (lockRoute), so it never
// interleaves with an acquisition or a renewal of the route, and in the same transaction it raises
// the route's generation (route_generation) and records the retirement in audit_event. An
// acquisition that read the generation before this commit is refused at activation (stage), one
// that starts after it activates. It changes upstream_token rows only: signing keys, token values,
// proof_jti, replay_epoch and verified_outcome are untouched. A route with no live row has nothing to
// retire: success with no ids, and the generation is raised all the same.
func RetireRoute(ctx context.Context, db *pgxpool.Pool, routes map[string]Route, req RetireRequest, now time.Time) (Retirement, error) {
	r, ok := routes[req.Route]
	if !ok {
		return Retirement{}, ErrUnknownRoute
	}
	// READ COMMITTED whatever the session default: each statement after the route lock must see what
	// committed while this transaction waited for it.
	tx, err := db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return Retirement{}, err
	}
	defer rollback(ctx, tx)
	if err := lockRoute(ctx, tx, r); err != nil {
		return Retirement{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO route_generation (peer_zone, audience, tenant, generation) VALUES ($1, $2, $3, 1)
		ON CONFLICT (peer_zone, audience, tenant) DO UPDATE SET generation = route_generation.generation + 1`,
		r.PeerZone, r.Audience, r.Tenant); err != nil {
		return Retirement{}, err
	}
	rows, err := tx.Query(ctx, `UPDATE upstream_token SET state = 'retired', updated_at = $4
		WHERE peer_zone = $1 AND audience = $2 AND tenant = $3 AND state IN ('active', 'renewing')
		RETURNING token_id::text`, r.PeerZone, r.Audience, r.Tenant, now)
	if err != nil {
		return Retirement{}, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return Retirement{}, err
	}
	if ids == nil {
		ids = []string{}
	}
	detail, _ := json.Marshal(map[string]any{
		"route": r.Name, "peer_zone": r.PeerZone, "audience": r.Audience, "tenant": r.Tenant,
		"actor": req.Actor, "scenario_id": req.ScenarioID, "request_id": req.RequestID, "token_ids": ids,
	})
	if _, err := tx.Exec(ctx, auditRetiredSQL, req.RequestID, r.ClientID, detail); err != nil {
		return Retirement{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Retirement{}, err
	}
	return Retirement{Route: r.Name, TokenIDs: ids}, nil
}

// auditRetiredSQL is a seam for the rollback test: the retirement and its record commit together.
var auditRetiredSQL = `INSERT INTO audit_event (kind, correlation_id, client_id, detail) VALUES ('upstream.retired', $1, $2, $3)`

// lockRoute takes the route's transaction-scoped advisory lock. Activation (acquisition and the
// renewal's replacement alike) and retirement hold it, so the three serialise per route; it is
// taken after the token's own lock in activation, and retirement takes no other, so the order
// never cycles.
func lockRoute(ctx context.Context, tx pgx.Tx, r Route) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('route:' || $1 || '|' || $2 || '|' || $3, 0))`,
		r.PeerZone, r.Audience, r.Tenant)
	return err
}

// rowQuerier is a pool or a transaction.
type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// routeGeneration is the route's retirement counter, 0 for a route never retired, read by primary
// key.
func routeGeneration(ctx context.Context, q rowQuerier, r Route) (int64, error) {
	var g int64
	err := q.QueryRow(ctx, `SELECT coalesce((SELECT generation FROM route_generation
		WHERE peer_zone = $1 AND audience = $2 AND tenant = $3), 0)`, r.PeerZone, r.Audience, r.Tenant).Scan(&g)
	return g, err
}
