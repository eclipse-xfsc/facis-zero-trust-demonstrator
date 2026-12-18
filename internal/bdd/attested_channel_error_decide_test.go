package bdd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cucumber/godog"
)

// zt33AwaitingApproval are the departures of ZT-33 without a recorded approval today. Recording an
// approval in zt33Departures changes this list too: the two are edited together, on purpose.
var zt33AwaitingApproval = []string{"N5", "N11"}

// notAnApproval stands in for an approval in the tables these tests build. It approves nothing.
const notAnApproval = "set by a unit test, not an approval"

// allApprovedForTest is zt33Departures with every missing approval filled by the stand-in.
func allApprovedForTest() []departure {
	table := slices.Clone(zt33Departures)
	for i := range table {
		if strings.TrimSpace(table[i].approval) == "" {
			table[i].approval = notAnApproval
		}
	}
	return table
}

// errorMessageLog builds the -json log of a run in which every test of the row passed, with the
// error cases at both ends and the subtests that pin a departure. results changes or, with "",
// removes the result of a test or subtest, and adds the ones it names besides. Lines that are not test events are among them, as the
// build's and the tests' own output is in a real log.
func errorMessageLog(results map[string]string) []byte {
	const pkg = "example.test/internal/atls"
	var names []string
	for _, test := range zt33Tests {
		for _, end := range zt33Ends {
			if end.test == test {
				for _, name := range zt33ErrorCases {
					names = append(names, test+"/"+strings.ReplaceAll(name, " ", "_"))
				}
			}
		}
		for _, d := range zt33Departures {
			for _, pin := range d.tests {
				if strings.HasPrefix(pin, test+"/") {
					names = append(names, pin)
				}
			}
		}
		names = append(names, test)
	}
	var others []string
	for name := range results {
		if !slices.Contains(names, name) {
			others = append(others, name)
		}
	}
	slices.Sort(others)
	names = append(names, others...)
	var log strings.Builder
	log.WriteString("# a line that is not a test event\n")
	for _, name := range names {
		action := "pass"
		if changed, ok := results[name]; ok {
			action = changed
		}
		fmt.Fprintf(&log, `{"Action":"run","Package":%q,"Test":%q}`+"\n", pkg, name)
		fmt.Fprintf(&log, `{"Action":"output","Package":%q,"Test":%q,"Output":"=== RUN   %s\n"}`+"\n", pkg, name, name)
		if action != "" {
			fmt.Fprintf(&log, `{"Action":%q,"Package":%q,"Test":%q,"Elapsed":0.01}`+"\n", action, pkg, name)
		}
	}
	fmt.Fprintf(&log, `{"Action":"pass","Package":%q,"Elapsed":1}`+"\n", pkg)
	return []byte(log.String())
}

// ZT-33: the decider accepts a log in which everything passed only with every departure approved,
// and refuses, naming the cause: a listed test without a result, failed or skipped; an error case
// without a passed subtest at one end; a subtest failed or skipped under a passed test; a departure
// whose test did not pass; and each departure without a recorded approval.
func TestErrorMessageDecider(t *testing.T) {
	approved := allApprovedForTest()
	if err := decideErrorMessage("bdd-zt-033", errorMessageLog(nil), approved); err != nil {
		t.Fatalf("a full log with every departure approved was refused: %v", err)
	}
	refused := func(what string, log []byte, table []departure, want ...string) {
		t.Helper()
		err := decideErrorMessage("bdd-zt-033", log, table)
		if err == nil {
			t.Errorf("accepted %s", what)
			return
		}
		for _, w := range want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: the refusal does not name %q: %v", what, w, err)
			}
		}
	}

	for _, test := range zt33Tests {
		for action, said := range map[string]string{"": "no result", "fail": "fail", "skip": "skip"} {
			refused(test+" "+said, errorMessageLog(map[string]string{test: action}), approved, test+" "+said)
		}
	}
	for _, end := range zt33Ends {
		for _, name := range zt33ErrorCases {
			subtest := end.test + "/" + strings.ReplaceAll(name, " ", "_")
			refused("no "+subtest, errorMessageLog(map[string]string{subtest: ""}), approved,
				fmt.Sprintf("%q at the %s", name, end.end), subtest+" no result")
			// The parent still says pass in these two logs: the subtest alone is the cause.
			for _, action := range []string{"fail", "skip"} {
				refused(subtest+" "+action, errorMessageLog(map[string]string{subtest: action}), approved, subtest+" "+action)
			}
		}
	}
	// One case at one end is the only thing the refusal names.
	if err := decideErrorMessage("bdd-zt-033", errorMessageLog(map[string]string{"TestErrorMessageFromDialer/expired_evidence": ""}), approved); err == nil ||
		strings.Count(err.Error(), " at the ") != 1 {
		t.Errorf("one case missing at the dialer: %v", err)
	}
	refused("an unrelated subtest skipped under a listed test", errorMessageLog(map[string]string{"TestErrorMessageReceived/dialer": "skip"}), approved,
		"TestErrorMessageReceived/dialer skip")
	refused("no subtest for N11", errorMessageLog(map[string]string{"TestOneSidedModeLimitations/own_attester_down": ""}), approved,
		`"N11"`, "TestOneSidedModeLimitations/own_attester_down no result")
	refused("an empty log", nil, approved, "no result")
	refused("a log with a line too long to read", []byte(strings.Repeat("x", 1<<24+1)), approved, "cannot be read")

	// A result once failed stays failed.
	twice := append(errorMessageLog(map[string]string{"TestRaceStreamAccounting": "fail"}), errorMessageLog(nil)...)
	refused("a test that failed and then passed", twice, approved, "TestRaceStreamAccounting fail")

	for i, d := range zt33Departures {
		for _, blank := range []string{"", " \t"} {
			table := allApprovedForTest()
			table[i].approval = blank
			if got := unapproved(table); !slices.Equal(got, []string{d.id}) {
				t.Errorf("%s without an approval: unapproved %q", d.id, got)
			}
			refused(d.id+" without an approval", errorMessageLog(nil), table, fmt.Sprintf("departures [%q]", d.id), noApproval)
		}
	}
	refused("two departures without an approval", errorMessageLog(nil), func() []departure {
		table := allApprovedForTest()
		table[0].approval, table[len(table)-1].approval = "", ""
		return table
	}(), fmt.Sprintf("departures [%q %q]", zt33Departures[0].id, zt33Departures[len(zt33Departures)-1].id))
}

// ZT-33: the table as committed. The departures without a recorded approval are the ones named
// here, the decider refuses a full log naming each of them, the stand-in of the tests is nowhere in
// it, and the row is not marked implemented while one is left.
func TestErrorMessageDeparturesAsCommitted(t *testing.T) {
	ids := map[string]bool{}
	for _, d := range zt33Departures {
		if d.id == "" || d.what == "" || ids[d.id] {
			t.Errorf("departure %q: no id, no text, or named twice", d.id)
		}
		ids[d.id] = true
		if d.approval == notAnApproval {
			t.Errorf("departure %q carries the tests' stand-in as its approval", d.id)
		}
		for _, pin := range d.tests {
			if parent, _, _ := strings.Cut(pin, "/"); !slices.Contains(zt33Tests, parent) {
				t.Errorf("departure %q is pinned by %s, which the row does not run", d.id, pin)
			}
		}
	}
	awaiting := unapproved(zt33Departures)
	if !slices.Equal(awaiting, zt33AwaitingApproval) {
		t.Fatalf("departures without a recorded approval: %q, want %q", awaiting, zt33AwaitingApproval)
	}
	err := decideErrorMessage("bdd-zt-033", errorMessageLog(nil), zt33Departures)
	switch {
	case len(awaiting) == 0 && err != nil:
		t.Errorf("every departure approved and a full log refused: %v", err)
	case len(awaiting) > 0 && err == nil:
		t.Errorf("accepted a full log with %q not approved", awaiting)
	}
	for _, id := range awaiting {
		if !strings.Contains(err.Error(), fmt.Sprintf("%q", id)) {
			t.Errorf("the refusal does not name %q: %v", id, err)
		}
	}
	if len(awaiting) > 0 && implemented(pendingSteps, zt33Given) {
		t.Errorf("the row is marked implemented while %q have no recorded approval", awaiting)
	}

	lines := departureLines(zt33Departures)
	if len(lines) != len(zt33Departures)+1 || lines[len(lines)-1] != zt33OutsideDeparture || !strings.Contains(zt33OutsideDeparture, "N8") {
		t.Fatalf("the decision's lines: %q", lines)
	}
	for i, d := range zt33Departures {
		state := d.approval
		if slices.Contains(awaiting, d.id) {
			state = noApproval
		}
		if want := "departure " + d.id + ", " + state + ": "; !strings.HasPrefix(lines[i], want) {
			t.Errorf("the decision's line of %q does not start with %q: %s", d.id, want, lines[i])
		}
	}
}

// ZT-33: the row's three steps, called in order outside godog. The second step runs the wire tests,
// once. The third step, with the table as committed, refuses while a departure has no recorded
// approval and names each one; with a table of this test in which every departure carries a
// stand-in, it decides passed from the same log and lists the departures. In the cluster dry run
// every step is skipped. The decision is written under a target of its own and removed afterwards:
// it is never evidence, and bundles/bdd is uploaded by the release workflow.
func TestErrorMessageSteps(t *testing.T) {
	t.Setenv("BDD_TARGET", "fixture-not-evidence")
	t.Setenv("BDD_RUN_ID", "TestErrorMessageSteps")
	target := repoPath("bundles/bdd/evidence/bdd-zt-033/fixture-not-evidence")
	t.Cleanup(func() {
		if t.Failed() {
			quoteFailingLines(t, target)
		}
		_ = os.RemoveAll(target)
		_ = os.Remove(filepath.Dir(target)) // only when nothing else is in it
	})
	decision := func(e *errorRows) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(e.evidence, "decision.txt"))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	holds := func(text string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(text, w) {
				t.Errorf("decision.txt holds no %q:\n%s", w, text)
			}
		}
	}

	e := &errorRows{}
	if err := e.errorMessageSetUp(); err != nil {
		t.Fatal(err)
	}
	if err := e.errorMessageTests(context.Background()); err != nil {
		t.Fatal(err)
	}
	log := "test logs: " + filepath.Join(e.evidence, "internal_atls.jsonl")

	awaiting := unapproved(zt33Departures)
	err := e.errorMessageDecide()
	if len(awaiting) == 0 {
		if err != nil {
			t.Fatalf("every departure approved, and the third step returned %v", err)
		}
	} else {
		if err == nil {
			t.Fatalf("the third step passed with %q not approved", awaiting)
		}
		if want := fmt.Sprintf("%s for the departures %q", noApproval, awaiting); !strings.Contains(err.Error(), want) {
			t.Fatalf("the third step's refusal holds no %q: %v", want, err)
		}
		text := decision(e)
		holds(text, "bdd-zt-033 failed: ", log, zt33OutsideDeparture)
		for _, id := range awaiting {
			holds(text, "departure "+id+", "+noApproval+": ")
		}
		if strings.Contains(text, "bdd-zt-033 passed") {
			t.Errorf("a refused decision says passed:\n%s", text)
		}
	}

	e.departures = allApprovedForTest()
	if err := e.errorMessageDecide(); err != nil {
		t.Fatalf("with every departure approved in this test's table: %v", err)
	}
	text := decision(e)
	holds(text, "bdd-zt-033 passed\n", log, zt33OutsideDeparture)
	for _, d := range e.departures {
		holds(text, "departure "+d.id+", "+d.approval+": "+d.what+"\n")
	}
	if n := strings.Count(text, "\ndeparture "); n != len(zt33Departures) {
		t.Errorf("decision.txt lists %d departures, want %d:\n%s", n, len(zt33Departures), text)
	}

	dry := &errorRows{channelRows: channelRows{servicesProof: servicesProof{dryRun: true}}}
	for name, step := range map[string]func() error{
		"set up": dry.errorMessageSetUp,
		"tests":  func() error { return dry.errorMessageTests(context.Background()) },
		"decide": dry.errorMessageDecide,
	} {
		if err := step(); !errors.Is(err, godog.ErrSkip) {
			t.Errorf("dry run, %s: %v, not skipped", name, err)
		}
	}
}

// ZT-33: the row's steps are registered exactly when the generated pending list lacks its clauses:
// not while the row is pending, and with no other edit once it is marked implemented and the files
// are regenerated. The clauses are the feature file's.
func TestErrorMessageRowBoundOnceImplemented(t *testing.T) {
	feature, err := os.ReadFile(repoPath("features/go/attested-channel.feature"))
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"Given " + zt33Given, "When " + zt33When, "Then " + zt33Then} {
		if !strings.Contains(string(feature), "    "+step+"\n") {
			t.Fatalf("features/go/attested-channel.feature holds no step %q", step)
		}
	}
	clauses := []string{exact(zt33Given), exact(zt33When), exact(zt33Then)}
	without := slices.DeleteFunc(slices.Clone(pendingSteps), func(p string) bool { return slices.Contains(clauses, p) })
	with := append(slices.Clone(without), clauses...)
	for name, list := range map[string][]string{"the generated list": pendingSteps, "a list holding the clauses": with, "a list lacking them": without} {
		var got stepPatterns
		registerErrorMessageRow(&got, &errorRows{}, list)
		want := clauses
		if slices.Contains(list, exact(zt33Given)) {
			want = nil
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: registered %v, want %v", name, got, want)
		}
	}
}
