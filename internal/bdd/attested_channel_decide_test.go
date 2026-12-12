package bdd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cucumber/godog"
)

// The deciders of the attested-channel rows accept the committed two-zone records and refuse each
// one with the fact a row rests on taken out.
const (
	gatewayRecordDir = "docs/evidences/attestation-provisioning-kind-2026-11-30"
	tamperRecordDir  = "docs/evidences/atls-train-tamper-kind-2026-12-04"
	// verdictRecordDir is the first tamper record with zone B's side of the refused handshakes
	// (ZT-68), its two-zone proof in gateway/.
	verdictRecordDir = "docs/evidences/atls-verdict-on-wire-kind-2026-12-03"
	// zoneRecordFixture is a fixture in the format of a record of the attested channel on the zones,
	// written by scripts/verify-atls-gateway/zone-record_test.sh: made-up values, not a run on the zones.
	zoneRecordFixture = "internal/bdd/testdata/attested-channel-zones"
)

// mutated copies a record (a repository path, or an absolute one) to a temporary directory and
// replaces every old with new in one file.
func mutated(t *testing.T, src, file, old, new string) string {
	t.Helper()
	dir := t.TempDir()
	if !filepath.IsAbs(src) {
		src = repoPath(src)
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if e.Name() == file {
			if !strings.Contains(string(raw), old) {
				t.Fatalf("%s holds no %q", file, old)
			}
			raw = []byte(strings.ReplaceAll(string(raw), old, new))
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func gatewayDecides(dir string) error {
	r, err := readGatewayRecord(dir)
	if err != nil {
		return err
	}
	for _, check := range []func() error{r.started, r.channels, r.refusals} {
		if err := check(); err != nil {
			return err
		}
	}
	return nil
}

func tamperDecides(dir string) error {
	r, err := readTamperRecord(dir)
	if err != nil {
		return err
	}
	if err := r.carried(); err != nil {
		return err
	}
	return r.refused()
}

func TestGatewayRecordDecider(t *testing.T) {
	for _, dir := range []string{gatewayRecordDir, "docs/evidences/atls-gateway-kind-2026-11-25", verdictRecordDir + "/gateway"} {
		if err := gatewayDecides(repoPath(dir)); err != nil {
			t.Fatalf("%s: %v", dir, err)
		}
	}
	for name, m := range map[string][3]string{
		"a failed check":            {"verdict.txt", "PASS  zone A: with its attester back", "FAIL  zone A: with its attester back"},
		"a dirty tree":              {"environment.json", `"dirty": false`, `"dirty": true`},
		"no verified start":         {"decisions-b-egress.jsonl", `"reason":"evidence_verified"`, `"reason":"evidence_unverified"`},
		"the ends' bindings differ": {"decisions-b-ingress.jsonl", `"binding":"`, `"binding":"0`},
		"TLS 1.2":                   {"decisions-a-egress.jsonl", `"tlsVersion":772}`, `"tlsVersion":771}`},
		"no answer":                 {"calls.txt", "zone b -> zone a: 200 from-zone-b", "zone b -> zone a: 000"},
		"the stranger answered":     {"calls.txt", "status=000pod ztd-stranger", "status=200pod ztd-stranger"},
		"no stranger refusal":       {"decisions-b-ingress.jsonl", "peer certificate identity rejected", "peer accepted"},
		"no attester refusal":       {"decisions-a-egress.jsonl", "local attester unavailable", "local attester ready"},
		"no tampered start refused": {"tampered-ingress-a.log", `"reason":"evidence_rejected"`, `"reason":"evidence_verified"`},
	} {
		if err := gatewayDecides(mutated(t, gatewayRecordDir, m[0], m[1], m[2])); err == nil {
			t.Errorf("accepted a record with %s", name)
		}
	}
	if err := gatewayDecides(""); err == nil {
		t.Error("accepted no record")
	}
}

func TestTamperRecordDecider(t *testing.T) {
	if err := tamperDecides(repoPath(tamperRecordDir)); err != nil {
		t.Fatal(err)
	}
	for name, m := range map[string][3]string{
		"another proof":             {"environment.json", `"verify-atls-gateway/train-tamper"`, `"verify-atls-gateway"`},
		"the tampered call carried": {"echo-b.log", "restored-5be28bee7c89", "tampered-5be28bee7c89"},
		"an answered tampered call": {"calls.txt", "tampered value published: 000", "tampered value published: 200 x"},
		"no measurement refusal":    {"refused-tampered.json", "CHAN-MEASUREMENT-MISMATCH", "CHAN-TRUST-UNREACHABLE"},
		"no ingress refusal":        {"refused-tampered-ingress.json", `"decision":"refused"`, `"decision":"established"`},
		"an unlogged accepted call": {"echo-b.log", "accepted-24432a5d83d4", "accepted-000000000000"},
		"no TRAIN on the channel":   {"established-restored.json", `,"train":{`, `,"untrained":{`},
	} {
		if err := tamperDecides(mutated(t, tamperRecordDir, m[0], m[1], m[2])); err == nil {
			t.Errorf("accepted a record with %s", name)
		}
	}
}

// ZT-68: the record is accepted only where both of zone B's roles were refused as not attested,
// with no channel. The record from before the verdict was sent on the wire holds no such refusal.
func TestToldRecordDecider(t *testing.T) {
	told := func(dir string) error {
		r, err := readTamperRecord(dir)
		if err != nil {
			return err
		}
		return r.told()
	}
	if err := tamperDecides(repoPath(verdictRecordDir)); err != nil {
		t.Fatal(err)
	}
	if err := told(repoPath(verdictRecordDir)); err != nil {
		t.Fatal(err)
	}
	if err := told(repoPath(tamperRecordDir)); err == nil {
		t.Error("accepted the record from before the verdict was sent on the wire")
	}
	for name, m := range map[string][3]string{
		"zone B's ingress established":      {"refused-tampered-b-ingress.json", `"decision":"refused"`, `"decision":"established"`},
		"zone B's egress refused otherwise": {"refused-tampered-b-egress.json", "atls: peer not attested", "atls: peer left before the attestation exchange completed"},
		"zone B's channel not checked":      {"verdict.txt", "PASS  tamper: zone B's egress", "PASS  tamper: zone b's egress"},
	} {
		if err := told(mutated(t, verdictRecordDir, m[0], m[1], m[2])); err == nil {
			t.Errorf("accepted a record with %s", name)
		}
	}
}

func zoneDecides(dir string) error {
	r, err := readZoneRecord(dir)
	if err != nil {
		return err
	}
	return r.channel()
}

// ZT-31: the zone record's decider accepts the fixture (made-up values, not a run on the zones) and
// refuses a copy with any one fact the row rests on changed, naming the fact; a record of the
// two-zone run on kind is not a zone record. The decider passes the fixture here; the row's steps
// refuse it unless the caller allows it (TestReportFormatSteps).
func TestZoneRecordDecider(t *testing.T) {
	if err := zoneDecides(repoPath(zoneRecordFixture)); err != nil {
		t.Fatalf("the fixture %s was refused: %v", zoneRecordFixture, err)
	}
	const pattern = "0123456789abcdef"
	for name, m := range map[string][4]string{
		"a binding at one end":       {"decisions-b-ingress.jsonl", `"binding":"` + pattern, `"binding":"fedcba9876543210`, "binding"},
		"the TLS version":            {"decisions-a-egress.jsonl", `"tlsVersion":772`, `"tlsVersion":771`, "TLS 1.3"},
		"the reason":                 {"decisions-b-ingress.jsonl", `"reason":"mutual_attestation"`, `"reason":"server_attestation"`, "reason"},
		"the peer":                   {"decisions-a-egress.jsonl", `"peer":"spiffe://zone-b.`, `"peer":"spiffe://zone-c.`, "peer"},
		"the TRAIN entry removed":    {"decisions-b-ingress.jsonl", `,"train":{`, `,"untrained":{`, "TRAIN"},
		"an image digest removed":    {"environment.json", `"zone-b": "sha256:`, `"zone-b": "`, "image digest"},
		"a FAIL line in the verdict": {"verdict.txt", "PASS  zone B ingress", "FAIL  zone B ingress", "FAIL line"},
		"the kind run's proof name":  {"environment.json", `"attested-channel-zones"`, `"verify-atls-gateway"`, "proof"},
		"a failure counted":          {"environment.json", `"failures": 0`, `"failures": 1`, "failures"},
		"the verdict not passed":     {"verdict.txt", "verdict: all checks passed", "verdict: 1 check(s) failed", "did not pass"},
		"no channel at zone A's end": {"decisions-a-egress.jsonl", `"decision":"established"`, `"decision":"refused"`, "no established decision"},
	} {
		err := zoneDecides(mutated(t, zoneRecordFixture, m[0], m[1], m[2]))
		if err == nil {
			t.Errorf("accepted the fixture with %s", name)
		} else if !strings.Contains(err.Error(), m[3]) {
			t.Errorf("%s: the refusal does not name %q: %v", name, m[3], err)
		}
	}
	// The same binding at both ends, 16 bytes instead of 32: only the length check refuses it.
	full, short := `"binding":"`+pattern+pattern+pattern+pattern, `"binding":"`+pattern+pattern
	both := mutated(t, mutated(t, zoneRecordFixture, "decisions-a-egress.jsonl", full, short), "decisions-b-ingress.jsonl", full, short)
	if err := zoneDecides(both); err == nil {
		t.Error("accepted the fixture with a 16-byte binding at both ends")
	} else if !strings.Contains(err.Error(), "not 32 bytes") {
		t.Errorf("a 16-byte binding at both ends: the refusal does not name the length: %v", err)
	}
	if err := zoneDecides(repoPath(gatewayRecordDir)); err == nil {
		t.Error("accepted a record of the two-zone run on kind as a zone record")
	}
	if err := zoneDecides(""); err == nil || !strings.Contains(err.Error(), "BDD_ATLS_ZONE_RECORD") {
		t.Errorf("no record: %v", err)
	}
}

// ZT-31: the row's three steps, called in order outside godog with the fixture named and allowed
// (this test passes a fixture, never evidence), decide passed and name the record and the tests'
// logs; with the fixture named but not allowed, as in a run of the row, the first step refuses it as
// a fixture; without a record the first step fails naming the variable; in the cluster dry run every
// step is skipped. The second step runs the wire tests. The
// decision is written under a target of its own and removed afterwards: a decision on the fixture is
// never evidence, and bundles/bdd is uploaded by the release workflow.
func TestReportFormatSteps(t *testing.T) {
	t.Setenv("BDD_ATLS_ZONE_RECORD", zoneRecordFixture)
	t.Setenv("BDD_TARGET", "fixture-not-evidence")
	t.Setenv("BDD_RUN_ID", "TestReportFormatSteps")
	// On a failure the run's decision and failing test lines are quoted before the steps below reset
	// the evidence directory, or here when a step stopped the test first.
	quoted := false
	quote := func() {
		if t.Failed() && !quoted {
			quoted = true
			quoteFailingLines(t, repoPath("bundles/bdd/evidence/bdd-zt-031/fixture-not-evidence"))
		}
	}
	t.Cleanup(func() {
		quote()
		_ = os.RemoveAll(repoPath("bundles/bdd/evidence/bdd-zt-031/fixture-not-evidence"))
		_ = os.Remove(repoPath("bundles/bdd/evidence/bdd-zt-031")) // only when nothing else is in it
	})
	if err := (&channelRows{}).reportFormatSetUp(); err == nil || !strings.Contains(err.Error(), "is a fixture") {
		t.Fatalf("the fixture named without being allowed: the first step returned %v", err)
	}
	c := &channelRows{fixtureAllowed: true}
	if err := c.reportFormatSetUp(); err != nil {
		t.Fatal(err)
	}
	if err := c.reportFormatTests(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.reportFormatDecide(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(c.evidence, "decision.txt"))
	if err != nil {
		t.Fatal(err)
	}
	decision := string(raw)
	for _, want := range []string{"bdd-zt-031 passed\n", "zone record: " + repoPath(zoneRecordFixture) + "\n", "test logs: " + filepath.Join(c.evidence, "internal_atls.jsonl")} {
		if !strings.Contains(decision, want) {
			t.Errorf("decision.txt holds no %q:\n%s", want, decision)
		}
	}

	quote()
	t.Setenv("BDD_ATLS_ZONE_RECORD", "")
	if err := (&channelRows{}).reportFormatSetUp(); err == nil || !strings.Contains(err.Error(), "BDD_ATLS_ZONE_RECORD") {
		t.Errorf("without a record the first step returned %v", err)
	}

	dry := &channelRows{servicesProof: servicesProof{dryRun: true}}
	for name, step := range map[string]func() error{
		"set up": dry.reportFormatSetUp,
		"tests":  func() error { return dry.reportFormatTests(context.Background()) },
		"decide": dry.reportFormatDecide,
	} {
		if err := step(); !errors.Is(err, godog.ErrSkip) {
			t.Errorf("dry run, %s: %v, not skipped", name, err)
		}
	}
}

// stepPatterns collects the step patterns a row registers.
type stepPatterns []string

func (s *stepPatterns) Step(expr, _ interface{}) { *s = append(*s, fmt.Sprint(expr)) }

// ZT-31: the row's steps are registered exactly when the generated pending list lacks its clauses:
// not while the row is pending, and with no other edit once it is marked implemented and the files
// are regenerated. The clauses are the feature file's.
func TestReportFormatRowBoundOnceImplemented(t *testing.T) {
	feature, err := os.ReadFile(repoPath("features/go/attested-channel.feature"))
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"Given " + zt31Given, "When " + zt31When, "Then " + zt31Then} {
		if !strings.Contains(string(feature), "    "+step+"\n") {
			t.Fatalf("features/go/attested-channel.feature holds no step %q", step)
		}
	}
	clauses := []string{exact(zt31Given), exact(zt31When), exact(zt31Then)}
	without := slices.DeleteFunc(slices.Clone(pendingSteps), func(p string) bool { return slices.Contains(clauses, p) })
	with := append(slices.Clone(without), clauses...)
	for name, list := range map[string][]string{"the generated list": pendingSteps, "a list holding the clauses": with, "a list lacking them": without} {
		var got stepPatterns
		registerReportFormatRow(&got, &channelRows{}, list)
		want := clauses
		if slices.Contains(list, exact(zt31Given)) {
			want = nil
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: registered %v, want %v", name, got, want)
		}
	}
}

// quoteFailingLines logs, before the evidence directory dir is removed, the lines of its decision and
// of its tests' -json logs that tell why a run failed: the decision, and every test output line that
// names a failure or a test file's line.
func quoteFailingLines(t *testing.T, dir string) {
	t.Helper()
	logs, _ := filepath.Glob(filepath.Join(dir, "*", "*.jsonl"))
	decisions, _ := filepath.Glob(filepath.Join(dir, "*", "decision.txt"))
	for _, path := range append(decisions, logs...) {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			var event struct{ Output string }
			if json.Unmarshal([]byte(line), &event) == nil && event.Output != "" {
				line = strings.TrimRight(event.Output, "\n")
			}
			if strings.HasSuffix(path, "decision.txt") || strings.Contains(line, "FAIL") || strings.Contains(line, "_test.go:") {
				t.Logf("%s: %s", filepath.Base(path), line)
			}
		}
	}
}
