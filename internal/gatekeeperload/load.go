package gatekeeperload

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/tsabundle"
)

// Loader keeps Gatekeeper on the policy the TSA has active, and on no other: from its start on, while it knows
// of no such policy that Gatekeeper confirmed, it has Gatekeeper refuse what the constraint selects (Blocked).
type Loader struct {
	Source string // the bundle sidecar's source URL
	HTTP   *http.Client
	API    *API
	// Constraint is the constraint's spec: what the policy is asked about, and what a violation of it does. The
	// block uses the same spec with the action deny (Blocking).
	Constraint json.RawMessage
	// Webhooks is how many Gatekeeper webhook pods must enforce a revision before it counts as loaded.
	Webhooks int
	Log      *slog.Logger

	loaded atomic.Value // string: the revision Gatekeeper enforces and the TSA has active, "" when not so
	last   string       // the revision last logged as loaded
	// held is the policy this loader read from the TSA and Gatekeeper confirmed in force, nil when there is
	// none: at the loader's start, whatever the cluster holds, after a policy of the TSA that did not come into
	// force, and after Gatekeeper's error on the one held. It is kept only in the loader: nothing on the cluster
	// is taken for a policy of the TSA.
	held *loadable
	// inForce is what the loader last wrote to be in force, the policy or the block: the block from its start on.
	inForce []object
	// started: the block of the loader's start is written. blocked: the loader said why it blocks.
	started, blocked bool
	failed           struct {
		bundle, why string
		at          time.Time
	}
	// stored is each object's spec as the API server stored it when the loader last wrote all of it.
	stored map[string]storedSpec
}

// loadable is one policy of the TSA, ready for Gatekeeper.
type loadable struct {
	tsabundle.Source
	template, constraint, candidate object
}

// same: one policy, by the bundle it came from and by what Gatekeeper is given of it.
func (p *loadable) same(o *loadable) bool {
	return o != nil && p.Bundle == o.Bundle && reflect.DeepEqual(p.template["spec"], o.template["spec"])
}

type storedSpec struct{ wanted, stored any }

// Timings, shortened by the tests.
var (
	// LoadWindow bounds the wait for Gatekeeper to report what was applied.
	LoadWindow = 60 * time.Second
	// RetryFailedAfter is how long a bundle Gatekeeper refused, or did not confirm in force, is left alone.
	RetryFailedAfter = 5 * time.Minute
	pause            = 500 * time.Millisecond
)

// Loaded is the revision that is active in the TSA and enforced by Gatekeeper, "" when there is none.
func (l *Loader) Loaded() string { v, _ := l.loaded.Load().(string); return v }

// Run syncs every poll until ctx ends.
func (l *Loader) Run(ctx context.Context, poll time.Duration) {
	for {
		if err := l.Sync(ctx); err != nil && ctx.Err() == nil {
			l.Log.Error("policy not loaded", "reason", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(poll):
		}
	}
}

// Sync reads the active policy from the TSA and has Gatekeeper enforce it. A policy new to this loader
// is first given to Gatekeeper as a candidate, a template no constraint uses: one Gatekeeper refuses
// never reaches the template in force. Template and constraint are written every time, so a change made
// beside the loader is taken back; nothing is ever removed.
//
// What is in force when that does not succeed:
//   - the TSA does not say which policy it has active (no answer, or none that is this policy's): the policy
//     this loader loaded stays, for it is the last the TSA was known to have active; a loader that loaded none
//     blocks;
//   - the TSA has a policy active that Gatekeeper cannot be given, refuses, or does not confirm in force within
//     LoadWindow: the loader blocks. The policy before it is not put back: it is no longer the TSA's;
//   - Gatekeeper reports an error on the policy this loader loaded: the loader blocks, whether the TSA names
//     that policy or does not say which it has active. No report of it in time is not an error: the policy
//     stays, and the loader is not ready.
//
// A loader takes nothing from the cluster for a policy: what a template there says of itself, anyone who
// may write templates can have written. So the first thing a loader writes, before it asks the TSA, is the block.
func (l *Loader) Sync(ctx context.Context) (err error) {
	defer func() {
		if err != nil {
			l.loaded.Store("")
		}
	}()
	of, err := tsabundle.SourceCoordinates(l.Source)
	if err != nil {
		return err
	}
	if !l.started {
		if err := l.start(ctx, of); err != nil {
			return err
		}
	}
	source, err := l.read(ctx)
	if err == nil && source.At(of.Version) != of {
		err = errors.New("the TSA policy service answered with another policy")
	}
	if err != nil {
		if l.held == nil {
			return l.block(ctx, of, err)
		}
		return errors.Join(err, l.keep(ctx, of))
	}
	next, err := l.make(source)
	if err == nil && next.same(l.held) {
		if err := l.keep(ctx, of); err != nil {
			return err
		}
	} else {
		if err == nil {
			err = l.replace(ctx, next)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return l.block(ctx, of, fmt.Errorf("revision %s: %w", source.Version, err))
		}
		l.held, l.blocked, l.inForce = next, false, []object{next.template, next.constraint}
	}
	if l.Loaded() != next.Version {
		var spec struct{ EnforcementAction string }
		_ = json.Unmarshal(l.Constraint, &spec)
		l.Log.Info("policy loaded", "policy", policyName(next.Coordinates), "bundle", next.Bundle, "revision", next.Version,
			"previous_revision", l.last, "action", spec.EnforcementAction)
		l.last = next.Version
		l.loaded.Store(next.Version)
	}
	return nil
}

// start writes the block over whatever the cluster holds for the policy, before the TSA is asked: until the
// TSA's policy is in force, which takes the TSA's answer and Gatekeeper's on the candidate, nothing but the block
// decides. It does not wait for Gatekeeper: every pass after it writes the block again or the TSA's policy, and
// waits for that.
func (l *Loader) start(ctx context.Context, of tsabundle.Coordinates) error {
	template, err := Blocked(of)
	if err != nil {
		return err
	}
	constraint, err := Blocking(of, l.Constraint)
	if err != nil {
		return err
	}
	// The template first: whatever template the cluster holds is gone with this write, and under a constraint
	// that denies the block is in force with it. Under one that only reports, it is with the next write, made
	// also when this one failed: of what the constraint selects, neither write lets more through than before.
	_, err = l.write(ctx, template)
	// The kind of a constraint exists only a moment after its template: not found is for the next write of it.
	if _, late := l.write(ctx, constraint); err == nil && !errors.Is(late, errNotFound) {
		err = late
	}
	if err != nil {
		return fmt.Errorf("the block of the loader's start is not written: %w", err)
	}
	l.started, l.inForce = true, []object{template, constraint}
	l.Log.Info("started blocking", "policy", policyName(of), "code", BlockedCode, "reason", "no policy of the TSA policy service is confirmed in force yet")
	return nil
}

// keep writes the policy this loader loaded once more. Gatekeeper's own error on it, a policy it had confirmed,
// means that it enforces nothing of it any more: the loader blocks, whatever the TSA says then.
func (l *Loader) keep(ctx context.Context, of tsabundle.Coordinates) error {
	err := l.settle(ctx, nil, l.held.template, l.held.constraint)
	var refused refusal
	if errors.As(err, &refused) {
		return l.block(ctx, of, fmt.Errorf("revision %s: no longer in force: %w", l.held.Version, err))
	}
	return err
}

// make is the TSA's active policy as Gatekeeper's objects, when it is one the loader can give and has not just
// failed to.
func (l *Loader) make(source tsabundle.Source) (p *loadable, err error) {
	if source.Bundle == l.failed.bundle && time.Since(l.failed.at) < RetryFailedAfter {
		return nil, fmt.Errorf("it was %s at %s; tried again after %s", l.failed.why, l.failed.at.UTC().Format(time.RFC3339), RetryFailedAfter)
	}
	p = &loadable{Source: source}
	if p.template, err = Template(source); err != nil {
		return nil, err
	}
	if p.constraint, err = Constraint(source.Coordinates, l.Constraint); err != nil {
		return nil, err
	}
	if p.candidate, err = Candidate(source); err != nil {
		return nil, err
	}
	return p, nil
}

// replace puts p in force: as a candidate first, with what is in force written beside it, then as the template
// and the constraint, until Gatekeeper confirms them.
func (l *Loader) replace(ctx context.Context, p *loadable) error {
	// From here on what Gatekeeper enforces is not what the TSA has active.
	l.loaded.Store("")
	if err := l.settle(ctx, l.inForce, p.candidate); err != nil {
		var refused refusal
		if errors.As(err, &refused) {
			l.putOff(p.Source, "refused", err)
		}
		return err
	}
	// The template before the constraint: the constraint may have an action that only reports, and under it the
	// template of before, which may be the block's, would refuse nothing.
	if err := l.inOrder(ctx, p.template, p.constraint); err != nil {
		if ctx.Err() == nil {
			l.putOff(p.Source, "not confirmed in force", err)
		}
		return fmt.Errorf("not confirmed in force: %w", err)
	}
	return nil
}

// block has Gatekeeper refuse what the constraint selects, because of why, and holds no policy from then on. It
// refuses whatever action the constraint is configured with. The template is written first, as at the start: it
// is what takes a template out that is not the loader's. Where the constraint only reported until then, the block
// refuses from the constraint's write on.
// It answers with why, and with what kept the block from being confirmed in force.
func (l *Loader) block(ctx context.Context, of tsabundle.Coordinates, why error) error {
	l.held = nil
	template, err := Blocked(of)
	if err != nil {
		return errors.Join(why, err)
	}
	constraint, err := Blocking(of, l.Constraint)
	if err != nil {
		return errors.Join(why, err)
	}
	if !l.blocked {
		l.Log.Warn("admissions blocked", "policy", policyName(of), "code", BlockedCode, "reason", why.Error())
	}
	l.blocked, l.inForce = true, []object{template, constraint}
	if err := l.settle(ctx, nil, template, constraint); err != nil {
		return errors.Join(why, fmt.Errorf("the block is not confirmed in force: %w", err))
	}
	return why
}

// putOff leaves a bundle alone for a while, so that the policy in force does not change back and forth.
func (l *Loader) putOff(s tsabundle.Source, why string, err error) {
	l.failed.bundle, l.failed.why, l.failed.at = s.Bundle, why, time.Now()
	l.Log.Error("policy "+why, "bundle", s.Bundle, "revision", s.Version, "reason", err.Error())
}

// read gets the active policy's source from the TSA pod.
func (l *Loader) read(ctx context.Context) (tsabundle.Source, error) {
	var s tsabundle.Source
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.Source, nil)
	if err != nil {
		return s, err
	}
	resp, err := l.HTTP.Do(req)
	if err != nil {
		return s, errors.New("the TSA policy service did not answer")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return s, fmt.Errorf("the TSA policy service answered %d", resp.StatusCode)
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&s) != nil || s.Validate() != nil || s.Rego == "" || s.Bundle == "" {
		return s, errors.New("the TSA policy service answered without a policy")
	}
	return s, nil
}

// errPending: Gatekeeper has not reported on what was written yet.
var errPending = errors.New("no report by Gatekeeper's webhook pods in time")

// refusal is Gatekeeper's own error on a policy, as opposed to one it never gave an answer on.
type refusal string

func (r refusal) Error() string { return "refused by Gatekeeper: " + string(r) }

// settle writes the objects until Gatekeeper reports that it took them all; an error other than
// errPending ends the wait. The kind of a constraint exists only a moment after its template: until
// then, not found. What is in force beside them is written as often, and not waited for.
func (l *Loader) settle(ctx context.Context, inForce []object, objects ...object) error {
	return l.settling(ctx, false, inForce, objects...)
}

// inOrder is settle for objects of which one must not be in the cluster without the one before it: an object is
// not written in a pass in which the Kubernetes API did not take the one before.
func (l *Loader) inOrder(ctx context.Context, objects ...object) error {
	return l.settling(ctx, true, nil, objects...)
}

func (l *Loader) settling(ctx context.Context, inOrder bool, inForce []object, objects ...object) error {
	deadline := time.Now().Add(LoadWindow)
	for {
		var all error
		wait := time.Now().Before(deadline)
		for _, o := range inForce {
			_, _ = l.write(ctx, o)
		}
		for _, o := range objects {
			now, err := l.write(ctx, o)
			written := err == nil
			if written {
				err = l.taken(now)
			}
			all = errors.Join(all, err)
			wait = wait && (err == nil || errors.Is(err, errPending) || errors.Is(err, errNotFound))
			if inOrder && !written {
				break
			}
		}
		if all == nil || !wait {
			return all
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pause):
		}
	}
}

// write makes the object's spec what o says and nothing more. An apply takes back the fields it names
// and leaves the ones somebody else added, such as one more exclusion in a constraint's match; when the
// spec is not the one the API server stored for o, the whole of it is replaced.
func (l *Loader) write(ctx context.Context, o object) (object, error) {
	now, err := l.API.apply(ctx, o)
	if err != nil {
		return nil, err
	}
	known := l.stored[path(o)]
	if known.wanted != nil && reflect.DeepEqual(known.wanted, o["spec"]) && reflect.DeepEqual(known.stored, now["spec"]) {
		return now, nil
	}
	if now, err = l.API.replaceSpec(ctx, o); err != nil {
		return nil, err
	}
	if l.stored == nil {
		l.stored = map[string]storedSpec{}
	}
	l.stored[path(o)] = storedSpec{wanted: o["spec"], stored: now["spec"]}
	return now, nil
}

// status is what each Gatekeeper pod reports of a template or a constraint.
type status struct {
	Metadata struct {
		UID        string
		Generation int64
	}
	Status struct {
		ByPod []struct {
			TemplateUID, ConstraintUID string
			ObservedGeneration         int64
			Operations                 []string
			Enforced                   bool
			Errors                     []struct{ Code, Message string }
		}
	}
}

// taken: as many webhook pods as configured report this very generation, and none reports an error. Of a
// constraint each of them must also say that it enforces it.
func (l *Loader) taken(o object) error {
	raw, _ := json.Marshal(o)
	var s status
	if json.Unmarshal(raw, &s) != nil {
		return errPending
	}
	webhooks := 0
	for _, p := range s.Status.ByPod {
		if p.ObservedGeneration != s.Metadata.Generation || p.TemplateUID+p.ConstraintUID != s.Metadata.UID {
			continue
		}
		if len(p.Errors) > 0 {
			return refusal(fmt.Sprintf("%.300s", strings.TrimSpace(p.Errors[0].Code+" "+p.Errors[0].Message)))
		}
		if slices.Contains(p.Operations, "webhook") && (o["kind"] == "ConstraintTemplate" || p.Enforced) {
			webhooks++
		}
	}
	if webhooks < l.Webhooks {
		return errPending
	}
	return nil
}
