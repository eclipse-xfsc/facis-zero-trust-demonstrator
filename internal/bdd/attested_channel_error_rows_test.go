package bdd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/cucumber/godog"
)

// The attested-channel row ZT-33, Error Message (docs/attested-channel.md, "The error message on
// the wire"). It is a strict-mode row, like ZT-29, ZT-30 and ZT-32: the steps run the wire tests of
// internal/atls, in which a real listener and a real dialer meet the error cases of the attestation
// exchange with a hand-made peer that reads the raw frames. No cluster and no record is involved.
//
// The row is pending and these steps are not bound: the generated pending registration matches its
// clauses and it gives no result. To switch it on:
//
//  1. Record the approval of every departure that has none, in zt33Departures below and in the
//     ZT-33 row of docs/specifications.md, with who approved it and when. Update the departures
//     the decider's test expects to be without one (zt33AwaitingApproval).
//  2. Set the row's status to "implemented" in features/annex/annex-a.json.
//  3. Run `go run ./cmd/bddpack`, which regenerates the feature file, the pending list and the
//     catalogue page.
//
// Steps 2 and 3 alone bind the steps, and the row is then refused: the decider names every
// departure without a recorded approval.

// The clauses of ZT-33 (features/annex/annex-a.json, BDD-ZT-033).
const (
	zt33Given = "an error occurs at any defined step of the attestation protocol"
	zt33When  = "the peer handles the error"
	zt33Then  = "it emits a machine-readable error containing a useful human-readable diagnostic and closes the TLS connection AND no application-layer communication continues after the error."
)

// zt33Tests are the wire tests of the error message, by name. TestErrorMessageResponseRace runs the
// first path of N5 and TestOneSidedModeLimitations the peer that claims success under N11.
var zt33Tests = []string{
	"TestErrorMessageFromListener", "TestErrorMessageFromDialer",
	"TestErrorMessageListenerSilentPeer", "TestErrorMessageDialerSilentPeer",
	"TestErrorMessageDialerSilentPeerFreesSlot", "TestErrorMessageDialerClosesOnSilentPeer",
	"TestErrorMessageReceived", "TestErrorMessageOwnAttesterDown", "TestErrorMessageRelaysPeerText",
	"TestErrorMessageSilentCloses", "TestErrorMessageResponseRace",
	"TestDialerClosesAfterRefusal", "TestDialerWireUnchanged", "TestMutualBothRunListenerSide",
	"TestCMCFindingN6ErrorBeforeRequest", "TestCMCFindingN8DialerKeepsConnection",
	"TestOneSidedDialerKeepsConnection", "TestOneSidedModeLimitations", "TestRaceStreamAccounting",
}

// zt33ErrorCases are the error cases of the exchange, as the wire tests name them. Each must have
// passed as a subtest at both ends, so a case taken out of the tests is noticed here.
var zt33ErrorCases = []string{
	"request not JSON", "request of another version", "request of an unknown mode", "request of another mode",
	"response not JSON", "response of another version", "response without the report", "report that is not a report",
	"report relayed from another session", "report with a broken signature",
	"warn verdict", "expired evidence", "TRAIN measurement mismatch",
}

// zt33Ends are the tests that run every error case at one end.
var zt33Ends = []struct{ end, test string }{
	{"listener", "TestErrorMessageFromListener"},
	{"dialer", "TestErrorMessageFromDialer"},
}

// departure is one point where the attested channel departs from ZT-33 as written.
type departure struct {
	id   string // how the decision and a refusal name it
	what string
	// tests pin the departure: tests or subtests, as the -json log names them. Empty where no test does.
	tests []string
	// approval says who approved the departure and when. Empty while no approval is recorded.
	approval string
}

// zt33Departures are the departures of the row, declared in docs/specifications.md. The row is
// refused while one of them has no recorded approval. An approval is written here only once it is
// recorded there.
var zt33Departures = []departure{
	{
		id:       "N6",
		what:     "an end whose own attester fails before it sends its request sends the error message where the request belongs, and the peer reads it as a request, not as an error",
		tests:    []string{"TestCMCFindingN6ErrorBeforeRequest"},
		approval: "approved by the project lead on 8 December 2026",
	},
	{
		id:       "closes without a message",
		what:     "a handshake timeout, at either end, and a listener's connection whose validity ends before it is accepted close the connection with no error message",
		tests:    []string{"TestErrorMessageSilentCloses"},
		approval: "approved by the project lead on 8 December 2026",
	},
	{
		id:       "unbounded relayed text",
		what:     "text relayed from the peer (an error in its response, the version string of its request) is repeated in the error message without a bound",
		tests:    []string{"TestErrorMessageRelaysPeerText"},
		approval: "approved by the project lead on 8 December 2026",
	},
	{
		id:       "error message sometimes not sent",
		what:     "an error message that is sometimes not sent; no test pins it",
		approval: "approved by the project lead on 8 December 2026",
	},
	{
		id: "N5",
		what: "where CMC v0.9.15 returns before the end's own response is sent, the error message races that response and can arrive swapped with it, without it or interleaved with it. " +
			"Two paths: the peer's response carries an error (attestedtls/attestation.go:188-190; TestErrorMessageResponseRace), and, found on 17 December 2026, " +
			"the peer's response cannot be read or is of another version (attestedtls/attestation.go:183-186; no test pins it)",
		tests: []string{"TestErrorMessageResponseRace"},
	},
	{
		id: "N11",
		what: "an end that cannot produce its own report states the error only in its response and says success true; a peer that claims success anyway gets a channel. " +
			"Shown by tests in the one-sided modes only. " +
			"A correction in the wrapper is accepted by the project lead on branch dec/zt70-own-report (83d4837a): the wrapper refuses at the failing end, so a peer that claims success gets no channel. " +
			"It is not yet integrated in this branch, where that peer still gets a channel; the departure N11 remains without approval",
		tests: []string{"TestErrorMessageOwnAttesterDown", "TestOneSidedModeLimitations/own_attester_down"},
	},
}

// zt33OutsideDeparture is said in every decision and decides nothing. N8 is a limitation of the
// one-sided modes, documented as outside the departure declared for this row and not approved. It
// is not a condition here because no approval of it is asked for: no gateway uses those modes.
const zt33OutsideDeparture = "outside the declared departure, not approved, not a condition of this decision: " +
	"N8, the dialer of the one-sided modes keeps the connection open after a failed attestation; a documented limitation of modes no gateway uses"

const noApproval = "no approval recorded"

// unapproved names the departures without a recorded approval.
func unapproved(table []departure) []string {
	var ids []string
	for _, d := range table {
		if strings.TrimSpace(d.approval) == "" {
			ids = append(ids, d.id)
		}
	}
	return ids
}

// departureLines are the decision's lines: every departure with its approval state.
func departureLines(table []departure) []string {
	lines := make([]string, 0, len(table)+1)
	for _, d := range table {
		approval := strings.TrimSpace(d.approval)
		if approval == "" {
			approval = noApproval
		}
		lines = append(lines, fmt.Sprintf("departure %s, %s: %s", d.id, approval, d.what))
	}
	return append(lines, zt33OutsideDeparture)
}

// testResults reads a -json test log: the result of every test and subtest. A test that failed or
// was skipped once stays so. Lines that are not test events are passed over.
func testResults(log []byte) (map[string]string, error) {
	results := map[string]string{}
	s := bufio.NewScanner(bytes.NewReader(log))
	s.Buffer(make([]byte, 1<<20), 1<<24)
	for s.Scan() {
		var e struct{ Action, Test string }
		if json.Unmarshal(s.Bytes(), &e) != nil || e.Test == "" {
			continue
		}
		if (e.Action == "pass" || e.Action == "fail" || e.Action == "skip") && (results[e.Test] == "" || results[e.Test] == "pass") {
			results[e.Test] = e.Action
		}
	}
	return results, s.Err()
}

// decideErrorMessage decides ZT-33 from the -json log of its wire tests and the departures. It
// refuses unless every listed test passed, with no subtest failed or skipped; every error case
// passed at the listener and at the dialer; the tests that pin a departure passed; and every
// departure has a recorded approval. A refusal names what is missing.
func decideErrorMessage(row string, log []byte, table []departure) error {
	results, err := testResults(log)
	if err != nil {
		return fmt.Errorf("%s: the test log cannot be read: %w", row, err)
	}
	got := func(test string) string {
		if r := results[test]; r != "" {
			return r
		}
		return "no result"
	}

	var bad []string
	for _, test := range zt33Tests {
		if got(test) != "pass" {
			bad = append(bad, test+" "+got(test))
		}
	}
	var subtests []string
	for name, result := range results {
		if parent, _, sub := strings.Cut(name, "/"); sub && result != "pass" && slices.Contains(zt33Tests, parent) {
			subtests = append(subtests, name+" "+result)
		}
	}
	slices.Sort(subtests)
	if bad = append(bad, subtests...); len(bad) > 0 {
		return fmt.Errorf("%s: the tests did not all pass: %s", row, strings.Join(bad, ", "))
	}

	var missing []string
	for _, end := range zt33Ends {
		for _, name := range zt33ErrorCases {
			if test := end.test + "/" + strings.ReplaceAll(name, " ", "_"); got(test) != "pass" {
				missing = append(missing, fmt.Sprintf("%q at the %s (%s %s)", name, end.end, test, got(test)))
			}
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%s: error cases without a passed test: %s", row, strings.Join(missing, ", "))
	}

	for _, d := range table {
		for _, test := range d.tests {
			if got(test) != "pass" {
				return fmt.Errorf("%s: the departure %q is not shown: %s %s", row, d.id, test, got(test))
			}
		}
	}
	if ids := unapproved(table); len(ids) > 0 {
		return fmt.Errorf("%s: %s for the departures %q; the row is refused until each has one", row, noApproval, ids)
	}
	return nil
}

// errorRows holds the state of the ZT-33 scenario.
type errorRows struct {
	channelRows
	// departures replaces zt33Departures. Only a unit test sets it; the suite never does.
	departures []departure
}

func (e *errorRows) table() []departure {
	if e.departures != nil {
		return e.departures
	}
	return zt33Departures
}

// errorMessageSetUp, errorMessageTests and errorMessageDecide are the steps of ZT-33: set up, run
// the wire tests, decide from their log and the departures. The decision lists the departures.
func (e *errorRows) errorMessageSetUp() error {
	return e.setUpWith("bdd-zt-033")
}

func (e *errorRows) errorMessageTests(cx context.Context) error {
	return e.run(cx, pkgATLS, zt33Tests)
}

func (e *errorRows) errorMessageDecide() error {
	if e.dryRun {
		return godog.ErrSkip
	}
	e.report = departureLines(e.table())
	return e.decide(func() error {
		if len(e.logs) != 1 {
			return fmt.Errorf("%s: %d test logs, want the one of %s", e.row, len(e.logs), pkgATLS)
		}
		log, err := os.ReadFile(e.logs[0])
		if err != nil {
			return errors.Join(fmt.Errorf("%s: no test log", e.row), err)
		}
		return decideErrorMessage(e.row, log, e.table())
	})
}

// registerErrorMessageRow registers the steps of ZT-33 once the row is implemented (implemented,
// attested_channel_rows_test.go). Until then the pending registration matches its clauses.
func registerErrorMessageRow(ctx stepRegistrar, e *errorRows, pending []string) {
	if !implemented(pending, zt33Given) {
		return
	}
	ctx.Step(exact(zt33Given), e.errorMessageSetUp)
	ctx.Step(exact(zt33When), e.errorMessageTests)
	ctx.Step(exact(zt33Then), e.errorMessageDecide)
}

func registerAttestedChannelErrorRow(ctx *godog.ScenarioContext, dryRun bool) {
	e := &errorRows{}
	ctx.Before(func(cx context.Context, _ *godog.Scenario) (context.Context, error) {
		*e = errorRows{channelRows: channelRows{servicesProof: servicesProof{dryRun: dryRun}}}
		return cx, nil
	})
	registerErrorMessageRow(ctx, e, pendingSteps)
}
