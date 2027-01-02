package bdd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/cucumber/godog"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/policyhook/hook"
)

// ZT-48 (Least Privilege Access Control) in the cluster mode. The row names two kinds of identity and
// each has its own proof.
//
// Participants, live on the local-services target of servicesProof (real connector, PostgreSQL and
// OpenBao), with the tests of ZT-41: tokens of the roles reader, viewer, both and outsider at the
// Resource, each given its role's response and the outsider none, and the guard refusing a request
// whose token lacks the scope the rule requires.
//
// Operators, whose entitlement is the privileged one: the rules of the privileged-operations runner
// (services/accessrunner) live, and the record of one run of its end-to-end proof on kind with
// Keycloak, named by
//
//	BDD_ACCESS_RUNNER_LOG  the output of scripts/verify-access-runner/verify.sh, as the
//	                       Privileged-operations runner workflow keeps it
//
// In the cluster dry run every step is skipped.
const (
	pkgAccessRunner = "services/accessrunner"
	runnerProof     = "TestRunnerAgainstKindAndKeycloak"
)

var (
	// The Resource gives each role its response and a token of no permitted role none; the guard
	// refuses a request beyond the token's scope before the Resource.
	zt48Participant = []string{applicationFeedTest}
	zt48Guard       = []string{testGuard}

	// The runner's rules: an approval signed by someone other than the caller, naming the caller, for
	// operations of one role, valid for at most eight hours and checked again just before the
	// operation starts; a caller token of the runner's login client only.
	zt48Runner = []string{"TestVerifyGrant", "TestGrantTimesAreBounded", "TestGrantIsRecheckedBeforeDispatch",
		"TestCallersAcceptOnlyTheRunnersAccessTokens"}
)

// runnerSteps are the parts of the runner's end-to-end proof the row needs, by the name of each
// sub-test and what it shows.
var runnerSteps = []struct{ name, shows string }{
	{"cluster-restart changes the annotation and nothing else", "an operator of the role cluster-operator restarts a deployment and changes only its annotation"},
	{"cluster-logs returns the pod's log", "the same role reads a pod's log"},
	{"user-admin lists, disables and enables a plain user", "an operator of the role user-admin administers a user"},
	{"refusals change nothing", "a call without the caller's token, with another caller's approval, with an approval the caller signed, for an operation outside the approval or beyond the operation's parameters is refused and changes nothing"},
	{"revocation is read on every call", "a revoked approval is refused, and so is every call while the list cannot be read"},
	{"a grant ends at its time, with the same caller token", "an approval stops working at its end while the caller's token is still valid"},
	{"the runner's ServiceAccount can do its operations and nothing else", "the runner's own identity holds its operations' rights and no other"},
	{"bootstrap closed: the bootstrap kubeconfig and Keycloak administrator are refused", "after bootstrap the cluster's administrator kubeconfig and Keycloak's bootstrap administrator are refused, no other standing cluster-admin binding than system:masters remains, and user administration needs an approval"},
	{"cluster-admin is refused without an approved grant", "cluster administration is refused without an approval, with one the caller signed, with another caller's, or with one of another role"},
	{"cluster-admin works during its grant and not after its end", "an approved cluster administrator's credential works during the approval and is rejected by the API server after its end"},
	{"cluster-admin ends when its grant is revoked", "a revoked approval's cluster administrator credential is rejected by the API server"},
}

var (
	runnerResult = regexp.MustCompile(`^\s*--- (PASS|FAIL|SKIP): (\S+) \(`)
	runnerOK     = regexp.MustCompile(`^ok\s+\S+/services/accessrunner\s`)
)

// decideRunnerLog decides the operators' half from the output of the runner's proof: the test and each
// part the row needs passed, nothing in the run failed or was skipped, and the package ended ok.
func decideRunnerLog(raw []byte) ([]string, error) {
	results := map[string]string{}
	ok := false
	var problems []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimRight(line, "\r")
		if m := runnerResult.FindStringSubmatch(line); m != nil {
			results[m[2]] = m[1]
			if m[1] != "PASS" {
				problems = append(problems, strings.TrimSpace(line))
			}
		}
		ok = ok || runnerOK.MatchString(line)
		if line == "FAIL" || strings.HasPrefix(line, "FAIL\t") {
			problems = append(problems, "the run ended FAIL")
		}
	}
	if results[runnerProof] != "PASS" {
		problems = append(problems, runnerProof+" did not pass")
	}
	var report []string
	for _, step := range runnerSteps {
		if results[runnerProof+"/"+strings.ReplaceAll(step.name, " ", "_")] != "PASS" {
			problems = append(problems, "no pass of: "+step.name)
			continue
		}
		report = append(report, step.shows)
	}
	if !ok {
		problems = append(problems, "the package did not end ok")
	}
	if len(problems) > 0 {
		return report, errors.New(strings.Join(problems, "; "))
	}
	return report, nil
}

func registerLeastPrivilegeRow(ctx *godog.ScenarioContext, dryRun bool) {
	p := &servicesProof{}
	var runnerLog []byte
	ctx.Before(func(c context.Context, _ *godog.Scenario) (context.Context, error) {
		*p = servicesProof{dryRun: dryRun}
		runnerLog = nil
		return c, nil
	})
	feed := func() string { return filepath.Join(p.evidence, "feed.json") }

	ctx.Step(exact("identities with different approved roles/attributes"), func() error {
		if err := p.setUpWith("bdd-zt-048", append([]string{"BDD_ACCESS_RUNNER_LOG"}, servicesInputs...)...); err != nil {
			return err
		}
		raw, err := os.ReadFile(recordDir("BDD_ACCESS_RUNNER_LOG"))
		if err != nil {
			return fmt.Errorf("%s: the record of scripts/verify-access-runner/verify.sh: %w", p.row, err)
		}
		runnerLog = raw
		return os.WriteFile(filepath.Join(p.evidence, "access-runner.log"), raw, 0o644)
	})
	ctx.Step(exact("they request functions with different privilege requirements"), func(c context.Context) error {
		for _, run := range []struct {
			pkg   string
			tests []string
			extra []string
		}{
			{pkgParticipant, zt48Participant, []string{"APPLICATION_FEED_RECORD=" + feed()}},
			{pkgResource, zt41Resource, nil},
			{pkgStoreServer, zt48Guard, []string{"GUARD_CATALOGUE_OUT=" + p.evidence}},
			{pkgAccessRunner, zt48Runner, nil},
		} {
			if err := p.run(c, run.pkg, run.tests, run.extra...); err != nil {
				return err
			}
		}
		return nil
	})
	ctx.Step(exact("each receives only the minimum permitted access and any privileged entitlement is time-bound/explicitly approved AND requests beyond the granted privilege are denied."), func() error {
		if p.dryRun {
			return godog.ErrSkip
		}
		var all []string
		for _, tests := range [][]string{zt48Participant, zt41Resource, zt48Guard, zt48Runner} {
			all = append(all, tests...)
		}
		if err := p.passed(all...); err != nil {
			return err
		}
		// Participants: each role its response, the outsider refused with the scope reason.
		raw, err := os.ReadFile(feed())
		if err != nil {
			return fmt.Errorf("%s: the participant test wrote no feed: %w", p.row, err)
		}
		var events []hook.Event
		if err := json.Unmarshal(raw, &events); err != nil {
			return err
		}
		if err := checkApplicationFeed(events); err != nil {
			return fmt.Errorf("%s: %w; record %s", p.row, err, feed())
		}
		cases, err := p.catalogue()
		if err != nil {
			return err
		}
		if _, err := allowedControl(cases); err != nil {
			return err
		}
		if err := denied(cases, "insufficient scope", 403, hook.ReasonRuleDeny); err != nil {
			return err
		}
		// Operators: the runner's proof on kind with Keycloak.
		report, err := decideRunnerLog(runnerLog)
		decision := "ZT-48, operators: " + strings.Join(report, "; ") + "\n"
		if werr := os.WriteFile(filepath.Join(p.evidence, "decision.txt"), []byte(decision), 0o644); werr != nil {
			return werr
		}
		if err != nil {
			return fmt.Errorf("%s: %w; record %s", p.row, err, filepath.Join(p.evidence, "access-runner.log"))
		}
		return nil
	})
}
