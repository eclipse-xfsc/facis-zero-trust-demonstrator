package acquire

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/pgtest"
)

// retireEnv is a migrated database with one store key, two routes (same peer and audience, two
// tenants) and the replay records a retirement must leave alone.
type retireEnv struct {
	t      *testing.T
	ctx    context.Context
	pool   *pgxpool.Pool
	routes map[string]Route
}

const retireKey = "transit:retire-key:v1"

func newRetireEnv(t *testing.T) *retireEnv {
	t.Helper()
	ctx := t.Context()
	pool, err := pgxpool.New(ctx, pgtest.MigratedURL(t, "retire"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	e := &retireEnv{t: t, ctx: ctx, pool: pool, routes: map[string]Route{
		"reader": {Name: "reader", PeerZone: "zone-b", Audience: "https://resource.test", ClientID: "client-a"},
		"other":  {Name: "other", PeerZone: "zone-b", Audience: "https://resource.test", Tenant: "t2", ClientID: "client-a"},
	}}
	e.exec(`INSERT INTO signing_key (key_ref, jkt, alg, state) VALUES ($1, 'jkt-retire', 'ES256', 'active')`, retireKey)
	e.exec(`INSERT INTO proof_jti (jkt, htm, htu, jti, not_after) VALUES ('jkt-retire', 'POST', 'https://x/', 'j1', now() + interval '1 hour')`)
	e.exec(`INSERT INTO replay_epoch (id, started_at) VALUES (1, now())`)
	return e
}

func (e *retireEnv) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.pool.Exec(e.ctx, sql, args...); err != nil {
		e.t.Fatal(err)
	}
}

func (e *retireEnv) count(sql string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.pool.QueryRow(e.ctx, sql, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// outcome inserts a consumed receipt and returns its id.
func (e *retireEnv) outcome() string {
	e.t.Helper()
	var id string
	if err := e.pool.QueryRow(e.ctx, `INSERT INTO verified_outcome
		(outcome_id, issuer, client_id, challenge, audience, status, claims, verified_at, expires_at, consumed_at)
		VALUES (gen_random_uuid(), 'iss', 'client-a', gen_random_uuid()::text, 'https://resource.test', 'verified', '{}',
		        now(), now() + interval '5 min', now())
		RETURNING outcome_id::text`).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return id
}

// token inserts a row of route r in the given state and returns its id.
func (e *retireEnv) token(r Route, state string) string {
	e.t.Helper()
	var id string
	claimedAt, claimedBy := any(nil), any(nil)
	if state == "renewing" {
		claimedAt, claimedBy = time.Now(), "worker-1"
	}
	if err := e.pool.QueryRow(e.ctx, `INSERT INTO upstream_token
		(token_id, peer_zone, audience, tenant, outcome_id, token_ref, key_ref, state, issued_at, expires_at, renew_after, claimed_at, claimed_by)
		VALUES (gen_random_uuid(), $1, $2, $3, $4, 'ref', $5, $6, now(), now() + interval '5 min', now() + interval '4 min', $7, $8)
		RETURNING token_id::text`, r.PeerZone, r.Audience, r.Tenant, e.outcome(), retireKey, state, claimedAt, claimedBy).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *retireEnv) stateOf(id string) string {
	e.t.Helper()
	var s string
	if err := e.pool.QueryRow(e.ctx, `SELECT state FROM upstream_token WHERE token_id = $1`, id).Scan(&s); err != nil {
		e.t.Fatal(err)
	}
	return s
}

func (e *retireEnv) retire(route string) (Retirement, error) {
	return RetireRoute(e.ctx, e.pool, e.routes, RetireRequest{Route: route, Actor: "operator-1", ScenarioID: "s-1", RequestID: "r-1"}, time.Now())
}

func TestRetireRouteRetiresTheRoutesLiveRowAndNothingElse(t *testing.T) {
	e := newRetireEnv(t)
	live := e.token(e.routes["reader"], "active")
	other := e.token(e.routes["other"], "active")
	receipts := e.count(`SELECT count(*) FROM verified_outcome WHERE consumed_at IS NOT NULL`)

	got, err := e.retire("reader")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.TokenIDs) != 1 || got.TokenIDs[0] != live {
		t.Fatalf("retired %v; want [%s]", got.TokenIDs, live)
	}
	if s := e.stateOf(live); s != "retired" {
		t.Fatalf("the route's row is %s; want retired", s)
	}
	if s := e.stateOf(other); s != "active" {
		t.Fatalf("the other tenant's row is %s; want active", s)
	}
	// What substitution reads: no live row on the route, so the next use acquires again.
	if n := e.count(`SELECT count(*) FROM upstream_token WHERE tenant = '' AND state = 'active'`); n != 0 {
		t.Fatalf("%d live rows left on the route", n)
	}
	// Replay and consumption records are untouched.
	if n := e.count(`SELECT count(*) FROM proof_jti`); n != 1 {
		t.Fatalf("proof_jti has %d rows; want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM replay_epoch`); n != 1 {
		t.Fatalf("replay_epoch has %d rows; want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM verified_outcome WHERE consumed_at IS NOT NULL`); n != receipts {
		t.Fatalf("%d consumed receipts; want %d", n, receipts)
	}
	if n := e.count(`SELECT count(*) FROM audit_event WHERE kind = 'upstream.retired'
		AND detail->>'route' = 'reader' AND detail->>'actor' = 'operator-1' AND detail->'token_ids' ? $1`, live); n != 1 {
		t.Fatalf("%d retirement records naming the row; want 1", n)
	}
}

func TestRetireRouteIsIdempotentAndRefusesAnUnknownRoute(t *testing.T) {
	e := newRetireEnv(t)
	e.token(e.routes["reader"], "active")
	if _, err := e.retire("reader"); err != nil {
		t.Fatal(err)
	}
	got, err := e.retire("reader")
	if err != nil || len(got.TokenIDs) != 0 {
		t.Fatalf("second retirement: %v %v; want success with no ids", got, err)
	}
	if _, err := e.retire("nope"); !errors.Is(err, ErrUnknownRoute) {
		t.Fatalf("unknown route: %v; want ErrUnknownRoute", err)
	}
}

// A renewal claimed before the retirement must not bring the route back: its replacement's fence
// (the claimed row still renewing, stage) no longer matches.
func TestRetireRouteEndsARenewalInFlight(t *testing.T) {
	e := newRetireEnv(t)
	id := e.token(e.routes["reader"], "renewing")
	var claimedAt time.Time
	if err := e.pool.QueryRow(e.ctx, `SELECT claimed_at FROM upstream_token WHERE token_id = $1`, id).Scan(&claimedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := e.retire("reader"); err != nil {
		t.Fatal(err)
	}
	tag, err := e.pool.Exec(e.ctx, `UPDATE upstream_token SET state = 'retired', updated_at = now()
		WHERE token_id = $1 AND state = 'renewing' AND claimed_by = $2 AND claimed_at = $3`, id, "worker-1", claimedAt)
	if err != nil {
		t.Fatal(err)
	}
	if tag.RowsAffected() != 0 {
		t.Fatal("the renewal's fence still matched a retired row")
	}
}

func TestRetireRouteRollsBackWhenItsRecordFails(t *testing.T) {
	e := newRetireEnv(t)
	id := e.token(e.routes["reader"], "active")
	saved := auditRetiredSQL
	auditRetiredSQL = `INSERT INTO no_such_table VALUES ($1, $2, $3)`
	t.Cleanup(func() { auditRetiredSQL = saved })
	if _, err := e.retire("reader"); err == nil {
		t.Fatal("retirement succeeded without its record")
	}
	if s := e.stateOf(id); s != "active" {
		t.Fatalf("row is %s after the failed retirement; want active", s)
	}
}

// Each retirement raises the route's generation, by primary key, also when nothing was live.
func TestARetirementRaisesTheRouteGeneration(t *testing.T) {
	e := newRetireEnv(t)
	r := e.routes["reader"]
	for want := int64(0); want < 3; want++ {
		g, err := routeGeneration(e.ctx, e.pool, r)
		if err != nil || g != want {
			t.Fatalf("generation %d, %v; want %d", g, err, want)
		}
		if _, err := e.retire("reader"); err != nil {
			t.Fatal(err)
		}
	}
	if g, err := routeGeneration(e.ctx, e.pool, e.routes["other"]); err != nil || g != 0 {
		t.Fatalf("the other tenant's generation is %d, %v; want 0", g, err)
	}
}

// The retirement waits for an activation holding the route's lock.
func TestRetireRouteWaitsForTheRouteLock(t *testing.T) {
	e := newRetireEnv(t)
	e.token(e.routes["reader"], "active")
	tx, err := e.pool.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := lockRoute(e.ctx, tx, e.routes["reader"]); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := e.retire("reader"); done <- err }()
	select {
	case err := <-done:
		t.Fatalf("retirement finished while the route was locked: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(e.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("retirement did not finish after the lock was released")
	}
}

// retireDuringGrant makes the next grant's answer retire the route first: the acquisition read the
// generation before the retirement and activates after it.
func (e *env) retireDuringGrant(pool *pgxpool.Pool) {
	var once sync.Once
	e.hook.set(func(h *hook) {
		h.onResponse = func(b []byte) ([]byte, error) {
			once.Do(func() {
				if _, err := RetireRoute(e.ctx, pool, map[string]Route{e.route.Name: e.route},
					RetireRequest{Route: e.route.Name, Actor: "op", ScenarioID: "s", RequestID: "r"}, time.Now()); err != nil {
					e.t.Errorf("retire during the grant: %v", err)
				}
			})
			return b, nil
		}
	})
}

func (e *env) liveRows() int {
	e.t.Helper()
	return count(e.t, e.poolA, `SELECT count(*) FROM upstream_token WHERE peer_zone = $1 AND audience = $2 AND tenant = $3
		AND state IN ('active', 'renewing')`, e.route.PeerZone, e.route.Audience, e.route.Tenant)
}

// The paused-retirement interleaving: an acquisition that started before a retirement committed is
// refused at activation, and one started after it activates.
func TestAnAcquisitionStartedBeforeARetirementDoesNotActivate(t *testing.T) {
	e := newEnv(t)
	e.retireDuringGrant(e.poolA)
	_, err := e.acquire()
	e.wantCode(err, CodeActivationRefused)
	if n := e.liveRows(); n != 0 {
		t.Fatalf("%d live rows after the refused activation; want 0", n)
	}
	e.hook.set(func(h *hook) { h.onResponse = nil })
	e.mustAcquire()
	if n := e.liveRows(); n != 1 {
		t.Fatalf("%d live rows after the fresh acquisition; want 1", n)
	}
}

// The fence orders by the generation, not by any clock: an application clock far ahead or behind
// changes neither outcome.
func TestTheFenceIgnoresTheApplicationClock(t *testing.T) {
	for _, skew := range []time.Duration{-30 * time.Second, 30 * time.Second} { // inside the outcome's validity, beyond the old timestamp fence
		t.Run(skew.String(), func(t *testing.T) {
			e := newEnv(t)
			e.clock.Advance(skew)
			e.retireDuringGrant(e.poolA)
			_, err := e.acquire()
			e.wantCode(err, CodeActivationRefused)
			e.hook.set(func(h *hook) { h.onResponse = nil })
			e.mustAcquire()
		})
	}
}

// Both transactions pin READ COMMITTED: with REPEATABLE READ as the sessions' default, the
// activation still sees the retirement that committed while it waited.
func TestTheFenceHoldsUnderARepeatableReadDefault(t *testing.T) {
	e := newEnv(t)
	rr := e.poolWith("repeatable read")
	e.a.DB = rr
	e.retireDuringGrant(rr)
	_, err := e.acquire()
	e.wantCode(err, CodeActivationRefused)
	e.hook.set(func(h *hook) { h.onResponse = nil })
	e.mustAcquire()
	if n := e.liveRows(); n != 1 {
		t.Fatalf("%d live rows; want 1", n)
	}
}

// A renewal's replacement racing a retirement through the real Replace path brings nothing back.
func TestARenewalRacingARetirementActivatesNothing(t *testing.T) {
	e := newEnv(t)
	tok := e.mustAcquire()
	var f Fence
	if err := e.poolA.QueryRow(e.ctx, `UPDATE upstream_token SET state = 'renewing', claimed_by = 'worker-1', claimed_at = now()
		WHERE token_id = $1 RETURNING token_id::text, claimed_by, claimed_at`, tok.ID).Scan(&f.TokenID, &f.ClaimedBy, &f.ClaimedAt); err != nil {
		t.Fatal(err)
	}
	e.retireDuringGrant(e.poolA)
	_, err := e.a.Replace(e.ctx, e.route, f)
	var ae *Error
	if !errors.As(err, &ae) || (ae.Code != CodeActivationRefused && ae.Code != CodeClaimLost) {
		t.Fatalf("replace racing a retirement: %v; want %s or %s", err, CodeActivationRefused, CodeClaimLost)
	}
	if n := e.liveRows(); n != 0 {
		t.Fatalf("%d live rows after the race; want 0", n)
	}
}
