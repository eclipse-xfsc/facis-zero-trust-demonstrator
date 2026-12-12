package bdd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/cucumber/godog"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/policyhook/hook"
)

// ZT-47 (Continuous Authentication Enforcement) on the local-services target of servicesProof (real
// connector, PostgreSQL and OpenBao), as ZT-51 and ZT-41 are.
//
// The re-validation interval is the connector's access-token lifespan: a session holds no access
// beyond one lifespan after the last verification of its credential, so it has to present the
// credential again within every interval to go on. The row is decided from three things:
//
//   - the connector's configuration, which takes the interval from a flag or the environment and
//     refuses one above 15 minutes, and its deadline rule (a token ends one lifespan after the
//     verification it was granted on);
//   - the record of one Participant session against the real connector and the deployable
//     verification service (SESSION_REVALIDATION_RECORD): requests served across three intervals by
//     tokens granted on a fresh verification each, then, once the service answers revoked for the
//     credential revoked in its issuer's status list, the session's own renewal refused and every
//     request sent after the last verified interval refused, with no action by anyone;
//   - the guard's catalogue: every request is authenticated and decided by the policy, and a request
//     with no token, an expired token or a scope the policy does not accept is denied.
//
// The session calls the Resource directly and the guard is exercised by its own test: the two are not
// one request path here.
const (
	testSession = "TestSessionRevalidation"
	// maxRevalidation is the longest re-validation interval Annex A accepts.
	maxRevalidation = 15 * time.Minute
	// sessionVerifier is the verifier a session record must name: the deployable service, not a
	// signer of the test's own.
	sessionVerifier = "services/verification-service"
)

var (
	zt47Configuration = []string{"TestParseServe"}
	zt47Deadline      = []string{"TestAccessDeadline", "TestVP_AccessEndsOneLifespanAfterTheVerification"}
	zt47Session       = []string{testSession}
	zt47Guard         = []string{testGuard}
)

// sessionRun is the record TestSessionRevalidation writes (services/participant/revalidation_test.go).
type sessionRun struct {
	IntervalSeconds     float64 `json:"interval_seconds"`
	ServedWhileVerified int     `json:"served_while_verified"`
	Tokens              []struct {
		VerifiedAt time.Time `json:"verified_at"`
		IssuedAt   time.Time `json:"issued_at"`
		ExpiresAt  time.Time `json:"expires_at"`
	} `json:"tokens"`
	RevokedAt       time.Time `json:"revoked_at"`
	LastVerifiedAt  time.Time `json:"last_verified_at"`
	AccessEndsAt    time.Time `json:"access_ends_at"`
	AfterRevocation []struct {
		SentAt time.Time `json:"sent_at"`
		Status int       `json:"status"`
		Data   bool      `json:"data"`
	} `json:"after_revocation"`
	RevokedRenewals []struct {
		Status      int    `json:"status"`
		Reason      string `json:"reason"`
		TokenIssued bool   `json:"token_issued"`
	} `json:"revoked_renewals"`
	Direct struct {
		ExpiresAt          time.Time `json:"expires_at"`
		StatusBeforeExpiry int       `json:"status_before_expiry"`
		StatusAfterExpiry  int       `json:"status_after_expiry"`
		ReasonAfterExpiry  string    `json:"reason_after_expiry"`
	} `json:"direct_token"`
	Verifier struct {
		Service       string `json:"service"`
		Issuer        string `json:"issuer"`
		Kid           string `json:"kid"`
		RevokedStatus string `json:"revoked_status"`
		RevokedReason string `json:"revoked_reason"`
	} `json:"verifier"`
}

// decideSessionRecord decides ZT-47's session from its record. Re-evaluation at the interval: the
// interval is 15 minutes or less, at least three tokens served the session, each granted on a later
// verification than the one before it and before that one's token expired, and none lives longer than
// one interval or beyond one interval after its verification. Automatic revocation: the session's own
// renewal presented the revoked outcome and was refused with no token, access ends one interval after
// the last verification, and no request sent from then on is served (at least three were sent). A
// token is served before its expiry and refused as expired after it. The verifier of the run is the
// verification service, and the outcome it signed for the revoked credential is revoked, CRED-REVOKED.
func decideSessionRecord(raw []byte) error {
	var r sessionRun
	if err := json.Unmarshal(raw, &r); err != nil {
		return fmt.Errorf("the session record: %w", err)
	}
	interval := time.Duration(r.IntervalSeconds * float64(time.Second))
	var bad []error
	fail := func(format string, a ...any) { bad = append(bad, fmt.Errorf(format, a...)) }

	if interval <= 0 || interval > maxRevalidation {
		fail("the re-validation interval is %s, not within %s", interval, maxRevalidation)
	}
	if r.ServedWhileVerified == 0 {
		fail("no request was served while the credential verified")
	}
	if len(r.Tokens) < 3 {
		fail("%d token(s) served the session: it was not re-validated across three intervals", len(r.Tokens))
	}
	for i, tok := range r.Tokens {
		if tok.VerifiedAt.IsZero() || tok.ExpiresAt.Sub(tok.IssuedAt) > interval || tok.ExpiresAt.After(tok.VerifiedAt.Add(interval)) {
			fail("token %d lives from %s to %s on a verification at %s: beyond the interval %s", i+1, tok.IssuedAt, tok.ExpiresAt, tok.VerifiedAt, interval)
		}
		if i > 0 {
			prev := r.Tokens[i-1]
			if !tok.VerifiedAt.After(prev.VerifiedAt) {
				fail("token %d was not granted on a fresh verification (%s, the one before %s)", i+1, tok.VerifiedAt, prev.VerifiedAt)
			}
			if tok.VerifiedAt.After(prev.ExpiresAt) {
				fail("token %d was verified at %s, after the one before expired at %s", i+1, tok.VerifiedAt, prev.ExpiresAt)
			}
		}
	}

	if len(r.RevokedRenewals) == 0 {
		fail("the session never presented a revoked outcome: its renewal was not its own")
	}
	for _, renewal := range r.RevokedRenewals {
		if renewal.Status != 400 || renewal.Reason != "CRED-OUTCOME-NOT-VERIFIED" || renewal.TokenIssued {
			fail("a revoked outcome was answered %d %q (token issued: %v)", renewal.Status, renewal.Reason, renewal.TokenIssued)
		}
	}
	if r.RevokedAt.IsZero() || r.LastVerifiedAt.IsZero() || r.LastVerifiedAt.After(r.RevokedAt) {
		fail("the last verification (%s) is not before the revocation (%s)", r.LastVerifiedAt, r.RevokedAt)
	}
	if !r.AccessEndsAt.Equal(r.LastVerifiedAt.Add(interval)) {
		fail("access ends at %s, not one interval after the last verification at %s", r.AccessEndsAt, r.LastVerifiedAt)
	}
	refused := 0
	for _, req := range r.AfterRevocation {
		if req.SentAt.Before(r.RevokedAt) {
			fail("a request at %s is recorded as after the revocation at %s", req.SentAt, r.RevokedAt)
		}
		if req.SentAt.Before(r.AccessEndsAt) {
			continue
		}
		if req.Status == 200 || req.Data {
			fail("a request sent at %s, after access ended at %s, was served (%d)", req.SentAt, r.AccessEndsAt, req.Status)
		}
		refused++
	}
	if refused < 3 {
		fail("%d request(s) were sent after access ended: too few to show that it stays ended", refused)
	}

	v := r.Verifier
	if v.Service != sessionVerifier || v.Issuer == "" || v.Kid == "" {
		fail("the verifier of the run is %q (issuer %q, key %q), not %s with its outcome key", v.Service, v.Issuer, v.Kid, sessionVerifier)
	}
	if v.RevokedStatus != "revoked" || v.RevokedReason != "CRED-REVOKED" {
		fail("the verifier answered %q %q for the revoked credential", v.RevokedStatus, v.RevokedReason)
	}

	d := r.Direct
	if d.ExpiresAt.IsZero() || d.StatusBeforeExpiry != 200 || d.StatusAfterExpiry != 401 || d.ReasonAfterExpiry != "token_expired" {
		fail("a token used directly: %d before its expiry, %d %q after it", d.StatusBeforeExpiry, d.StatusAfterExpiry, d.ReasonAfterExpiry)
	}
	return errors.Join(bad...)
}

func registerSessionRevalidationRow(ctx *godog.ScenarioContext, dryRun bool) {
	p := &servicesProof{}
	ctx.Before(func(c context.Context, _ *godog.Scenario) (context.Context, error) {
		*p = servicesProof{dryRun: dryRun}
		return c, nil
	})
	record := func() string { return filepath.Join(p.evidence, "session-revalidation.json") }

	ctx.Step(exact("an authenticated session with a configurable re-validation interval of 15 minutes or less"), func(c context.Context) error {
		if err := p.setUp("bdd-zt-047"); err != nil {
			return err
		}
		if err := p.run(c, pkgConnector, zt47Configuration); err != nil {
			return err
		}
		if err := p.run(c, pkgAuthelia, zt47Deadline); err != nil {
			return err
		}
		return p.passed(append(append([]string{}, zt47Configuration...), zt47Deadline...)...)
	})
	ctx.Step(exact("protected-resource requests continue over time"), func(c context.Context) error {
		if err := p.run(c, pkgParticipant, zt47Session, "SESSION_REVALIDATION_RECORD="+record()); err != nil {
			return err
		}
		return p.run(c, pkgStoreServer, zt47Guard, "GUARD_CATALOGUE_OUT="+p.evidence)
	})
	ctx.Step(exact("authentication and authorization are re-evaluated at the configured interval AND access is revoked automatically when the session becomes non-compliant."), func() error {
		if p.dryRun {
			return godog.ErrSkip
		}
		if err := p.passed(append(append([]string{}, zt47Session...), zt47Guard...)...); err != nil {
			return err
		}
		raw, err := os.ReadFile(record())
		if err != nil {
			return fmt.Errorf("%s: the session test wrote no record: %w", p.row, err)
		}
		if err := decideSessionRecord(raw); err != nil {
			return fmt.Errorf("%s: %w; record %s", p.row, err, record())
		}
		// Every request is authenticated and decided by the policy at the guard.
		cases, err := p.catalogue()
		if err != nil {
			return err
		}
		if _, err := allowedControl(cases); err != nil {
			return err
		}
		for _, refusal := range []struct {
			name   string
			status int
			code   string
		}{
			{"no token", 401, "TOK-MISSING"},
			{"expired token", 401, "TOK-EXPIRED"},
			{"insufficient scope", 403, hook.ReasonRuleDeny},
		} {
			if err := denied(cases, refusal.name, refusal.status, refusal.code); err != nil {
				return err
			}
		}
		return nil
	})
}
