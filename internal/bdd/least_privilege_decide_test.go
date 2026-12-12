package bdd

import (
	"os"
	"strings"
	"testing"
)

// runnerLogFile is the output of the runner's proof of the ZT-48 run kept in the repository.
const runnerLogFile = "docs/evidences/bdd-quality-rows-2026-12-07/zt-48/access-runner.log"

// The operators' half of ZT-48 accepts the committed output of the runner's proof and refuses a copy
// of it in which a part failed, was skipped or did not run, or whose run did not end ok.
func TestRunnerLogDecider(t *testing.T) {
	raw, err := os.ReadFile(repoPath(runnerLogFile))
	if err != nil {
		t.Fatal(err)
	}
	good := string(raw)
	report, err := decideRunnerLog(raw)
	if err != nil || len(report) != len(runnerSteps) {
		t.Fatalf("the committed run was refused: %v (%d parts)", err, len(report))
	}

	// The line of the part that shows an approval ending at its time.
	ended := ""
	for _, line := range strings.SplitAfter(good, "\n") {
		if strings.Contains(line, "--- PASS: "+runnerProof+"/a_grant_ends_at_its_time,_with_the_same_caller_token (") {
			ended = line
		}
	}
	top := "--- PASS: " + runnerProof + " ("
	end := "PASS\nok  \t"
	if ended == "" || strings.Count(good, top) != 1 || strings.Count(good, end) != 1 {
		t.Fatal("the committed run lacks a line the cases below change")
	}
	for name, log := range map[string]string{
		"a part that failed":        strings.Replace(good, ended, strings.Replace(ended, "PASS", "FAIL", 1), 1),
		"a part that did not run":   strings.Replace(good, ended, "", 1),
		"a part that was skipped":   strings.Replace(good, ended, strings.Replace(ended, "PASS", "SKIP", 1), 1),
		"the proof skipped":         "=== RUN   " + runnerProof + "\n--- SKIP: " + runnerProof + " (0.00s)\nPASS\nok  \tx/services/accessrunner\t0.3s\n",
		"the proof failed":          strings.Replace(good, top, "--- FAIL: "+runnerProof+" (", 1),
		"the package ended FAIL":    strings.Replace(good, end, "FAIL\nFAIL\t", 1),
		"no end of the package":     strings.Split(good, end)[0],
		"another package ended ok":  strings.Replace(good, "/services/accessrunner\t", "/services/participant\t", 1),
		"another test failed there": good + "--- FAIL: TestVerifyGrant (0.00s)\n",
		"an empty record":           "",
		"not a test output":         "the runner is fine\n",
	} {
		if _, err := decideRunnerLog([]byte(log)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
