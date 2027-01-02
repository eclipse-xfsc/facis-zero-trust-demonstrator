package bdd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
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
	// reportRecordDir is the two-zone run on kind ZT-31 is decided from.
	reportRecordDir = "docs/evidences/atls-gateway-kind-2026-12-17"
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
	for _, dir := range []string{gatewayRecordDir, "docs/evidences/atls-gateway-kind-2026-11-25", verdictRecordDir + "/gateway", reportRecordDir} {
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

func reportDecides(dir string) error {
	r, err := readGatewayRecord(dir)
	if err != nil {
		return err
	}
	if _, err := r.revision(); err != nil {
		return err
	}
	if _, err := r.measurements(); err != nil {
		return err
	}
	_, err = r.reportChannels()
	return err
}

// ZT-31: the decider accepts the committed two-zone run on kind and refuses a copy with any one fact
// the row rests on changed, naming the fact.
func TestReportFormatDecider(t *testing.T) {
	if err := reportDecides(repoPath(reportRecordDir)); err != nil {
		t.Fatalf("%s: %v", reportRecordDir, err)
	}
	const (
		first  = "e5424755084b72d9422a44b3af0e4c11fe9564ce0334f0b591aef7c155303c18" // the first channel A -> B
		commit = "8bb23e88b6cd031b10be9692fefa24f4a2dab071"
		entryA = "3724e47e-2289-597c-83c3-d7762614cc2a" // vouched for zone A's gateway
		entryB = "4989e45c-b9d1-56bd-8794-1a77faaba939" // vouched for zone B's gateway
		// The verdict's lines of the measurements published and of the calls after their republication.
		publishedB = "PASS  zone a: the publisher wrote and read back zone b's gateway measurement (bd01a285e5fc…) under spiffe://zone-b/gateway"
		publishedA = "PASS  zone b: the publisher wrote and read back zone a's gateway measurement (bd01a285e5fc…) under spiffe://zone-a/gateway"
		againAB    = "PASS  zone a -> zone b: with the measurement published again the call went through"
		againBA    = "PASS  zone b -> zone a: with the measurement published again the call went through"
	)
	for name, m := range map[string][4]string{
		"a dirty tree":                 {"environment.json", `"dirty": false`, `"dirty": true`, "not a clean passed run"},
		"a FAIL line in the verdict":   {"verdict.txt", "PASS  zone A: with its attester back", "FAIL  zone A: with its attester back", "FAIL  zone A"},
		"another proof":                {"environment.json", `"verify-atls-gateway"`, `"attested-channel-zones"`, "not a clean passed run"},
		"no TRAIN entry at an end":     {"decisions-b-ingress.jsonl", `,"train":{`, `,"untrained":{`, "no TRAIN entry"},
		"an empty TRAIN entry":         {"decisions-a-egress.jsonl", `"entryUUID":"4989e45c-b9d1-56bd-8794-1a77faaba939"`, `"entryUUID":""`, "no TRAIN entry"},
		"TLS 1.2 at an end":            {"decisions-a-egress.jsonl", `"tlsVersion":772`, `"tlsVersion":771`, "not TLS 1.3"},
		"the wrong peer at an end":     {"decisions-a-egress.jsonl", `"peer":"spiffe://zone-b/gateway"`, `"peer":"spiffe://zone-c/gateway"`, "not spiffe://zone-b/gateway"},
		"another reason at an end":     {"decisions-b-egress.jsonl", `"reason":"mutual_attestation"`, `"reason":"server_attestation"`, "not mutual_attestation"},
		"no channel at zone B's entry": {"decisions-b-ingress.jsonl", `"decision":"established"`, `"decision":"refused"`, "no established decision"},
		"a short commit":               {"environment.json", `"commit": "` + commit + `"`, `"commit": "` + commit[:8] + `"`, "not a full lowercase hex commit"},
		"an uppercase commit":          {"environment.json", `"commit": "` + commit + `"`, `"commit": "` + strings.ToUpper(commit) + `"`, "not a full lowercase hex commit"},
		"a commit not in hex":          {"environment.json", `"commit": "` + commit + `"`, `"commit": "` + commit[:39] + `z"`, "not a full lowercase hex commit"},
		"no atls-gateway image":        {"environment.json", `"atls-gateway": "sha256:`, `"atls-gw": "sha256:`, "no atls-gateway image digest"},
		"a short image digest":         {"environment.json", `"atls-gateway": "sha256:ecf0d3093c42a67a`, `"atls-gateway": "sha256:ecf0d3093c42a67`, "no atls-gateway image digest"},
		"a TRAIN entry not a UUID":     {"decisions-a-egress.jsonl", `"entryUUID":"` + entryB + `"`, `"entryUUID":"4989e45c"`, "not a UUID"},
		"two expected values":          {"decisions-a-egress.jsonl", `"expectedCount":1`, `"expectedCount":2`, "expectedCount 2, not 1"},
		"zone B vouched for otherwise": {"decisions-a-ingress.jsonl", `"entryUUID":"` + entryB + `"`, `"entryUUID":"` + entryB[:35] + `0"`, "not one TRAIN entry for zone B's gateway"},
		"no measurement of zone B's":   {"verdict.txt", publishedB + "\n", "", "zone b's gateway measurement under spiffe://zone-b/gateway"},
		"no measurement of zone A's":   {"verdict.txt", publishedA + "\n", "", "zone a's gateway measurement under spiffe://zone-a/gateway"},
		"zone B's measurement failed":  {"verdict.txt", publishedB, "FAIL" + publishedB[4:], "FAIL  zone a: the publisher"},
		"two measurements of zone B's": {"verdict.txt", publishedB, publishedB + "\n" + strings.Replace(publishedB, "bd01a285e5fc", "ce01a285e5fc", 1), "two measurements of zone b's gateway"},
		"zone A's measurement failed":  {"verdict.txt", publishedA, "FAIL" + publishedA[4:], "FAIL  zone b: the publisher"},
		"no call A -> B republished":   {"verdict.txt", againAB + "\n", "", "published again"},
		"no call B -> A republished":   {"verdict.txt", againBA + "\n", "", "published again"},
		"the call A -> B failed":       {"verdict.txt", againAB, "FAIL" + againAB[4:], "FAIL  zone a -> zone b: with the measurement"},
		"the call B -> A failed":       {"verdict.txt", againBA, "FAIL" + againBA[4:], "FAIL  zone b -> zone a: with the measurement"},
	} {
		err := reportDecides(mutated(t, reportRecordDir, m[0], m[1], m[2]))
		if err == nil {
			t.Errorf("accepted the record with %s", name)
		} else if !strings.Contains(err.Error(), m[3]) {
			t.Errorf("%s: the refusal does not name %q: %v", name, m[3], err)
		}
	}
	// Zone A's gateway vouched for by zone B's entry, at both of zone B's ends: one entry for both zones.
	same := mutated(t, mutated(t, reportRecordDir, "decisions-b-egress.jsonl", entryA, entryB), "decisions-b-ingress.jsonl", entryA, entryB)
	if err := reportDecides(same); err == nil {
		t.Error("accepted the record with one TRAIN entry for both zones")
	} else if !strings.Contains(err.Error(), "the same TRAIN entry") {
		t.Errorf("one TRAIN entry for both zones: the refusal does not name it: %v", err)
	}
	// Every binding at zone B's ingress changed, still 32 bytes: the two ends share none.
	// An unchanged copy (the replace is a no-op); the bindings are rewritten below.
	differ := mutated(t, reportRecordDir, "verdict.txt", "verdict", "verdict")
	path := filepath.Join(differ, "decisions-b-ingress.jsonl")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	flipped := regexp.MustCompile(`"binding":"[0-9a-f]`).ReplaceAllStringFunc(string(raw), func(m string) string {
		return m[:len(m)-1] + map[bool]string{true: "1", false: "0"}[m[len(m)-1] == '0']
	})
	if err := os.WriteFile(path, []byte(flipped), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reportDecides(differ); err == nil {
		t.Error("accepted the record with the bindings differing")
	} else if !strings.Contains(err.Error(), "the binding differs") {
		t.Errorf("the bindings differing: the refusal does not name the binding: %v", err)
	}
	// One channel A -> B with the binding cut to 16 bytes at both ends, the other channels at zone B's
	// ingress changed so that this is the only one left: only the length check refuses it.
	short := mutated(t, mutated(t, reportRecordDir, "decisions-a-egress.jsonl", first, first[:32]), "decisions-b-ingress.jsonl", first, first[:32])
	for _, f := range []string{"decisions-a-egress.jsonl", "decisions-b-ingress.jsonl"} {
		raw, err := os.ReadFile(filepath.Join(short, f))
		if err != nil {
			t.Fatal(err)
		}
		var kept []string
		for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
			if !strings.Contains(line, `"established"`) || strings.Contains(line, `"binding":"`+first[:32]+`"`) {
				kept = append(kept, line)
			}
		}
		if err := os.WriteFile(filepath.Join(short, f), []byte(strings.Join(kept, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := reportDecides(short); err == nil {
		t.Error("accepted a 16-byte binding at both ends")
	} else if !strings.Contains(err.Error(), "not 32 bytes") {
		t.Errorf("a 16-byte binding at both ends: the refusal does not name the length: %v", err)
	}
	if err := reportDecides(""); err == nil || !strings.Contains(err.Error(), "BDD_ATLS_GATEWAY_RECORD") {
		t.Errorf("no record: %v", err)
	}
}

func zoneDecides(dir string) error {
	r, err := readZoneRecord(dir)
	if err != nil {
		return err
	}
	_, err = r.channel()
	return err
}

// ZT-31: a record of the zones is refused as a test record when its channels read a trust list that
// is not the zones' TRAIN, the fixture's included with its fixture note removed; the same record with
// the zones' trust list is not.
func TestZoneRecordTrustList(t *testing.T) {
	const (
		note    = `  "fixture": "made-up values written by scripts/verify-atls-gateway/zone-record_test.sh, not a run on the zones",` + "\n"
		fixture = "https://tspa.example/tspa-service/tspa/v1/trust.facis.cloud/trust-list"
		zones   = "https://tspa.facis.cloud/tspa-service/tspa/v1/trust.facis.cloud/trust-list"
	)
	unnoted := mutated(t, zoneRecordFixture, "environment.json", note, "")
	trustList := func(dir string) (string, error) {
		r, err := readZoneRecord(dir)
		if err != nil {
			return "", err
		}
		if r.fixture != "" {
			t.Fatalf("%s still carries the fixture note", dir)
		}
		return r.zonesTrustList()
	}
	if _, err := trustList(unnoted); err == nil || !strings.Contains(err.Error(), "the trust list \""+fixture+"\" is not the zones' TRAIN") {
		t.Errorf("the fixture without its note: %v", err)
	}
	withList := func(list string) string {
		return mutated(t, mutated(t, unnoted, "decisions-a-egress.jsonl", fixture, list), "decisions-b-ingress.jsonl", fixture, list)
	}
	if got, err := trustList(withList(zones)); err != nil || got != zones {
		t.Errorf("the zones' trust list: %q, %v", got, err)
	}
	for name, list := range map[string]string{
		"plain http":                   "http://tspa.facis.cloud/tspa-service/tspa/v1/trust.facis.cloud/trust-list",
		"the test framework":           "https://tspa.facis.cloud/tspa-service/tspa/v1/train.test/trust-list",
		"a loopback address":           "https://127.0.0.1/tspa-service/tspa/v1/trust.facis.cloud/trust-list",
		"a private address":            "https://10.0.0.1/tspa-service/tspa/v1/trust.facis.cloud/trust-list",
		"a port":                       "https://tspa.facis.cloud:16003/tspa-service/tspa/v1/trust.facis.cloud/trust-list",
		"localhost":                    "https://localhost/tspa-service/tspa/v1/trust.facis.cloud/trust-list",
		"a host under .invalid":        "https://tspa.invalid/tspa-service/tspa/v1/trust.facis.cloud/trust-list",
		"a host the zones not use":     "https://tspa.facis.cloud.test/tspa-service/tspa/v1/trust.facis.cloud/trust-list",
		"another host the zones reach": "https://www.w3.org/tspa-service/tspa/v1/trust.facis.cloud/trust-list",
		"a fragment":                   "https://tspa.facis.cloud/tspa-service/tspa/v1/trust.facis.cloud/trust-list#x",
		"an escaped path":              "https://tspa.facis.cloud/tspa-service/tspa/v1/trust.facis.cloud/trust%2Dlist",
	} {
		if _, err := trustList(withList(list)); err == nil || !strings.Contains(err.Error(), "not the zones' TRAIN") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The row's first step refuses the fixture without its note, naming the trust list.
	t.Setenv("BDD_ATLS_ZONE_RECORD", unnoted)
	if err := (&channelRows{}).loadZone(); err == nil || !strings.Contains(err.Error(), fixture) {
		t.Errorf("the row's step on the fixture without its note: %v", err)
	}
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
		"a TRAIN entry not a UUID":   {"decisions-b-ingress.jsonl", `"entryUUID":"00000000-0000-5000-8000-000000000001"`, `"entryUUID":"zone-a"`, "not a UUID"},
		"two expected values":        {"decisions-a-egress.jsonl", `"expectedCount":1`, `"expectedCount":2`, "expectedCount 2, not 1"},
		"one entry for both zones":   {"decisions-b-ingress.jsonl", `"entryUUID":"00000000-0000-5000-8000-000000000001"`, `"entryUUID":"00000000-0000-5000-8000-000000000002"`, "the same TRAIN entry"},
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

// ZT-31: the row's three steps, called in order outside godog, decide passed from either record and
// name it, which record it is, what it was checked on and the tests' logs: the committed kind record
// (local), and the zones' fixture when the caller allows it (this test passes a fixture, never
// evidence). With the fixture named but not allowed, as in a run of the row, the first step refuses it
// as a fixture; with both records named or neither it fails naming both variables; in the cluster dry
// run every step is skipped. The second step runs the wire tests. The decisions are written under a
// target of their own and removed afterwards: a unit test's decision is not the row's evidence, and
// bundles/bdd is uploaded by the release workflow.
func TestReportFormatSteps(t *testing.T) {
	t.Setenv("BDD_TARGET", "unit-test-not-evidence")
	t.Setenv("BDD_RUN_ID", "TestReportFormatSteps")
	// On a failure the run's decision and failing test lines are quoted before the steps below reset
	// the evidence directory, or here when a step stopped the test first.
	quoted := false
	quote := func() {
		if t.Failed() && !quoted {
			quoted = true
			quoteFailingLines(t, repoPath("bundles/bdd/evidence/bdd-zt-031/unit-test-not-evidence"))
		}
	}
	t.Cleanup(func() {
		quote()
		_ = os.RemoveAll(repoPath("bundles/bdd/evidence/bdd-zt-031/unit-test-not-evidence"))
		_ = os.Remove(repoPath("bundles/bdd/evidence/bdd-zt-031")) // only when nothing else is in it
	})
	decides := func(c *channelRows, want ...string) {
		t.Helper()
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
		for _, w := range append(want, "bdd-zt-031 passed\n", "test logs: "+filepath.Join(c.evidence, "internal_atls.jsonl")) {
			if !strings.Contains(decision, w) {
				t.Errorf("decision.txt holds no %q:\n%s", w, decision)
			}
		}
		quote()
	}

	t.Setenv("BDD_ATLS_ZONE_RECORD", "")
	t.Setenv("BDD_ATLS_GATEWAY_RECORD", reportRecordDir)
	decides(&channelRows{}, "gateway record: "+repoPath(reportRecordDir)+"\n", localRecord+"\n",
		"revision: commit 8bb23e88b6cd031b10be9692fefa24f4a2dab071, atls-gateway image sha256:ecf0d3093c42a67a72420ecf533c37a37e54d33444114424b44f939a6ca25798\n",
		"TRAIN entries, zone A -> zone B: zone B's gateway 4989e45c-b9d1-56bd-8794-1a77faaba939 (zone A's egress), zone A's gateway 3724e47e-2289-597c-83c3-d7762614cc2a (zone B's ingress)\n",
		"TRAIN entries, zone B -> zone A: zone A's gateway 3724e47e-2289-597c-83c3-d7762614cc2a (zone B's egress), zone B's gateway 4989e45c-b9d1-56bd-8794-1a77faaba939 (zone A's ingress)\n",
		"measurements, zone A -> zone B: zone B's gateway bd01a285e5fc…, zone A's gateway bd01a285e5fc… (verdict.txt: published and read back)\n",
		"measurements, zone B -> zone A: zone A's gateway bd01a285e5fc…, zone B's gateway bd01a285e5fc… (verdict.txt: published and read back)\n")

	t.Setenv("BDD_ATLS_GATEWAY_RECORD", "")
	t.Setenv("BDD_ATLS_ZONE_RECORD", zoneRecordFixture)
	if err := (&channelRows{}).reportFormatSetUp(); err == nil || !strings.Contains(err.Error(), "is a fixture") {
		t.Fatalf("the fixture named without being allowed: the first step returned %v", err)
	}
	decides(&channelRows{fixtureAllowed: true}, "zone record: "+repoPath(zoneRecordFixture)+"\n", zonesRecord+"\n",
		"TRAIN entries, zone A -> zone B: zone B's gateway 00000000-0000-5000-8000-000000000002 (zone A's egress), zone A's gateway 00000000-0000-5000-8000-000000000001 (zone B's ingress)\n")

	for name, both := range map[string]bool{"both records named": true, "no record named": false} {
		zones, kind := "", ""
		if both {
			zones, kind = zoneRecordFixture, reportRecordDir
		}
		t.Setenv("BDD_ATLS_ZONE_RECORD", zones)
		t.Setenv("BDD_ATLS_GATEWAY_RECORD", kind)
		err := (&channelRows{fixtureAllowed: true}).reportFormatSetUp()
		if err == nil || !strings.Contains(err.Error(), "BDD_ATLS_ZONE_RECORD") || !strings.Contains(err.Error(), "BDD_ATLS_GATEWAY_RECORD") {
			t.Errorf("%s: the first step returned %v", name, err)
		}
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

// zoneRecordDir is the record of the attested channel captured on the participant zones, A -> B.
const zoneRecordDir = "docs/evidences/attested-channel-zones-a-to-b-2026-12-16/zone-record-2026-12-15"

// markedFixture is a copy of a committed record with a fixture note added to its environment.json,
// the one change, and the refusal the readers must give it.
func markedFixture(t *testing.T, dir, proof string) (marked, refusal string) {
	t.Helper()
	const note = "made-up values, not a run on kind"
	marked = mutated(t, dir, "environment.json", "{\n  \"proof\"", "{\n  \"fixture\": \""+note+"\",\n  \"proof\"")
	return marked, marked + " is a fixture (" + note + "), not a run of " + proof
}

// noFixtureNote fails the test when a committed record carries a fixture note: such a record is test
// data, and the rows decided from it would rest on none.
func noFixtureNote(t *testing.T, dir string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoPath(dir), "environment.json"))
	if err != nil {
		t.Fatal(err)
	}
	var env map[string]any
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("%s/environment.json: %v", dir, err)
	}
	if note, ok := env["fixture"]; ok {
		t.Fatalf("%s carries a fixture note: %v", dir, note)
	}
}

// ZT-31, ZT-63 and ZT-65 to ZT-70: the common readers of the two-zone kind records refuse a record
// marked as test data, through the decider and through the step that every row reading the record
// binds. Each committed record the rows are decided from carries no fixture note and is read as a
// run; the same record with the note added, the one change, is refused, naming the record and the
// note. The record of the participant zones has a reader of its own, which refuses the fixture in
// the row's step; the committed one carries no note and is read there.
func TestKindRecordReadersRefuseFixture(t *testing.T) {
	t.Setenv("BDD_ATLS_ZONE_RECORD", "")
	for _, r := range []struct {
		name, variable, dir, proof string
		decides                    func(string) error
		step                       func(*channelRows) error
	}{
		{"the gateway record", "BDD_ATLS_GATEWAY_RECORD", reportRecordDir, "verify-atls-gateway", gatewayDecides, (*channelRows).loadGateway},
		{"the tamper record", "BDD_ATLS_TAMPER_RECORD", tamperRecordDir, "verify-atls-gateway/train-tamper", tamperDecides, (*channelRows).loadTamper},
	} {
		t.Run(r.name, func(t *testing.T) {
			noFixtureNote(t, r.dir)
			if err := r.decides(repoPath(r.dir)); err != nil {
				t.Fatalf("%s: %v", r.dir, err)
			}
			t.Setenv(r.variable, r.dir)
			if err := r.step(&channelRows{}); err != nil {
				t.Fatalf("the step on %s: %v", r.dir, err)
			}
			marked, refusal := markedFixture(t, r.dir, r.proof)
			if err := r.decides(marked); err == nil || !strings.Contains(err.Error(), refusal) {
				t.Errorf("the decider on the record marked as a fixture: %v", err)
			}
			t.Setenv(r.variable, marked)
			if err := r.step(&channelRows{}); err == nil || !strings.Contains(err.Error(), refusal) {
				t.Errorf("the step on the record marked as a fixture: %v", err)
			}
		})
	}
	t.Run("the zone record", func(t *testing.T) {
		noFixtureNote(t, zoneRecordDir)
		t.Setenv("BDD_ATLS_ZONE_RECORD", zoneRecordDir)
		if err := (&channelRows{}).loadZone(); err != nil {
			t.Fatalf("the step on %s: %v", zoneRecordDir, err)
		}
	})
}

// ZT-31: the row's first step, on the kind record, refuses it marked as test data through the common
// reader; the committed run on kind of 17 December 2026 is otherwise the same record.
func TestReportFormatRefusesKindFixture(t *testing.T) {
	t.Setenv("BDD_TARGET", "unit-test-not-evidence")
	t.Setenv("BDD_RUN_ID", "TestReportFormatRefusesKindFixture")
	t.Cleanup(func() {
		_ = os.RemoveAll(repoPath("bundles/bdd/evidence/bdd-zt-031/unit-test-not-evidence/TestReportFormatRefusesKindFixture"))
		_ = os.Remove(repoPath("bundles/bdd/evidence/bdd-zt-031/unit-test-not-evidence")) // only when nothing else is in it
		_ = os.Remove(repoPath("bundles/bdd/evidence/bdd-zt-031"))
	})
	t.Setenv("BDD_ATLS_ZONE_RECORD", "")

	marked, refusal := markedFixture(t, reportRecordDir, "verify-atls-gateway")
	t.Setenv("BDD_ATLS_GATEWAY_RECORD", marked)
	if err := (&channelRows{}).reportFormatSetUp(); err == nil || !strings.Contains(err.Error(), refusal) {
		t.Fatalf("the kind record marked as a fixture: the first step returned %v", err)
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
