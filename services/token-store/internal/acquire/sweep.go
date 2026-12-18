package acquire

import (
	"context"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// sighting is when a sweep first found a value unused, by the sweeping process's clock, and how:
// dead (its row retired or failed) or without a row.
type sighting struct {
	at   time.Time
	dead bool
}

// SweepOrphans deletes the KV values under KVPrefix that no token can use any more: their token_id
// has no upstream_token row (an orphan), or its row is neither active nor renewing (a token retired
// by its renewal or by rotation, or failed; both states are terminal). A value goes only once this
// process's sweeps have found it unused in the same way, without a row or dead, for longer than
// OrphanAge, measured by this process's own clock between two sweeps, never by comparing its clock
// with a time the database or OpenBao wrote (D10). A value seen without a row and later dead was
// live in between, maybe read by a substitution just before it was retired, so the age starts again
// from the first sight of it dead. OrphanAge is longer than any activation can take between writing
// its value and committing its row, and longer than any substitution that read the row as live can
// still be reading the value. At the deletion the row is checked again under the token's advisory
// lock (deleteIfUnused), so an activation that committed meanwhile keeps its value. Deletion is of
// all versions and the metadata; the row stays, for the audit trail. The first sweep of a process
// only records what it finds. It returns how many values it deleted; an error names the operation
// and the path, never a value.
func (a *Acquirer) SweepOrphans(ctx context.Context) (int, error) {
	a.sweepMu.Lock()
	defer a.sweepMu.Unlock()
	names, err := a.Secrets.List(ctx, a.kvPrefix())
	if err != nil {
		return 0, fmt.Errorf("list %s: %w", a.kvPrefix(), err)
	}
	var ids []string
	for _, id := range names {
		if uuidPattern.MatchString(id) { // else a sub-folder or a name that is not ours
			ids = append(ids, id)
		}
	}
	type rowState struct {
		ID   string
		Live bool
	}
	rows, err := a.DB.Query(ctx, `SELECT token_id::text, state IN ('active', 'renewing') FROM upstream_token
		WHERE token_id = ANY($1::uuid[])`, ids)
	if err != nil {
		return 0, fmt.Errorf("rows: %w", err)
	}
	states, err := pgx.CollectRows(rows, pgx.RowToStructByPos[rowState])
	if err != nil {
		return 0, fmt.Errorf("rows: %w", err)
	}
	live, dead := map[string]bool{}, map[string]bool{}
	for _, r := range states {
		if r.Live {
			live[r.ID] = true
		} else {
			dead[r.ID] = true
		}
	}
	now := a.now()
	seen := make(map[string]sighting, len(ids)) // what this sweep keeps in mind; a vanished value is forgotten
	defer func() { a.seen = seen }()
	deleted := 0
	for i, id := range ids {
		if live[id] {
			continue
		}
		first, ok := a.seen[id]
		switch {
		case !ok || first.dead != dead[id]:
			seen[id] = sighting{at: now, dead: dead[id]} // first sight, or unused in another way now
			continue
		case now.Sub(first.at) <= OrphanAge:
			seen[id] = first
			continue
		}
		if a.sweepPause != nil {
			a.sweepPause(id)
		}
		path := a.kvPrefix() + "/" + id
		gone, err := a.deleteIfUnused(ctx, id, path, first.dead)
		if err != nil {
			for _, rest := range ids[i:] { // what was not reached stays in mind
				if s, ok := a.seen[rest]; ok && !live[rest] {
					seen[rest] = s
				}
			}
			return deleted, fmt.Errorf("%s: %w", path, err)
		}
		if !gone {
			continue // its row changed meanwhile; the next sweep looks again
		}
		deleted++
		if first.dead {
			continue // a retired or failed token's value: its row already tells its end
		}
		if _, err := a.DB.Exec(ctx, auditSQL, "upstream.orphan_deleted", nil, nil, nil, id, CodeOrphan, nil); err != nil {
			a.log().ErrorContext(ctx, "audit row not written", "token_id", id, "reason_code", CodeOrphan)
		}
		a.log().InfoContext(ctx, "orphaned upstream token value deleted", "token_id", id)
	}
	return deleted, nil
}
