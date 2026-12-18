package bdd

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/cucumber/godog"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/policyhook/hook"
)

// ZT-51 and ZT-41 on the local-services target of servicesProof (real connector, PostgreSQL and
// OpenBao), as ZT-75 and ZT-76 are.
const (
	pkgVerification = "services/verification-service"
	pkgPresentation = "internal/presentation"
	pkgHook         = "internal/policyhook/hook"
)

var (
	// ZT-51: the verification service signs "revoked" CRED-REVOKED for a revoked credential, and the
	// presentation check gives CRED-STATUS-UNAVAILABLE for a status list it cannot read; the store
	// refuses either outcome and zone B issues no token, at acquisition and at renewal; substitution
	// then has no upstream token, and the guard denies a request it cannot substitute.
	zt51Verification = []string{"TestEachFailureIsADistinctRefusal"}
	zt51Presentation = []string{"TestJudge"}
	zt51Renewal      = []string{testEndToEnd, testRevoked, "TestRenewalFailsClosedWithoutAnOutcome"}
	zt51Hook         = []string{"TestSubstitutionRefusalKeepsTheEvaluatedRule"}

	// ZT-41: real connector tokens for the roles report-reader, report-viewer, report-both and
	// outsider at the Resource in token mode (the test asserts the full report for one, the summary
	// for the other, and no content for the outsider); the Resource's scope table and its refusal of
	// a token the verifier refuses, before the handler.
	zt41Participant = []string{applicationFeedTest}
	zt41Resource    = []string{"TestTokenModeScopeTable", "TestTokenModeVerifierRefusalNeverReachesHandler"}
)

func registerRevocationAndResourceRows(ctx *godog.ScenarioContext, dryRun bool) {
	p := &servicesProof{}
	ctx.Before(func(c context.Context, _ *godog.Scenario) (context.Context, error) {
		*p = servicesProof{dryRun: dryRun}
		return c, nil
	})

	ctx.Step(exact("a credential is revoked or revocation status cannot be verified"), func() error { return p.setUp("bdd-zt-051") })
	ctx.Step(exact("the credential is presented for protected access"), func(c context.Context) error {
		for _, run := range []struct {
			pkg   string
			tests []string
			extra []string
		}{
			{pkgVerification, zt51Verification, nil},
			{pkgPresentation, zt51Presentation, nil},
			{pkgRenew, zt51Renewal, []string{p.e2eRecord()}},
			{pkgHook, zt51Hook, nil},
		} {
			if err := p.run(c, run.pkg, run.tests, run.extra...); err != nil {
				return err
			}
		}
		return nil
	})
	ctx.Step(exact("verification fails closed and the protected resource is not reached."), func() error {
		if p.dryRun {
			return godog.ErrSkip
		}
		var all []string
		for _, tests := range [][]string{zt51Verification, zt51Presentation, zt51Renewal, zt51Hook} {
			all = append(all, tests...)
		}
		if err := p.passed(all...); err != nil {
			return err
		}
		return p.lines("vp-e2e.txt", linePresented, lineIssued, lineCalled, lineRevoked)
	})

	feed := func() string { return "APPLICATION_FEED_RECORD=" + filepath.Join(p.evidence, "feed.json") }
	ctx.Step(exact("the protected-resource mock configured with role-differentiated responses"), func() error { return p.setUp("bdd-zt-041") })
	ctx.Step(exact("it is called with access tokens carrying different roles"), func(c context.Context) error {
		if err := p.run(c, pkgParticipant, zt41Participant, feed()); err != nil {
			return err
		}
		return p.run(c, pkgResource, zt41Resource)
	})
	ctx.Step(exact("each role receives its configured response AND a token carrying no permitted role receives no protected content."), func() error {
		if p.dryRun {
			return godog.ErrSkip
		}
		if err := p.passed(append(zt41Participant, zt41Resource...)...); err != nil {
			return err
		}
		raw, err := os.ReadFile(filepath.Join(p.evidence, "feed.json"))
		if err != nil {
			return err
		}
		var events []hook.Event
		if err := json.Unmarshal(raw, &events); err != nil {
			return err
		}
		return checkApplicationFeed(events)
	})
}
