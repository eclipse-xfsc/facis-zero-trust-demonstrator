package bdd

import (
	"errors"
	"strings"
	"testing"
)

const planeRecords = "docs/evidences/plane-separation-zones-2026-12-04"

func microSegmentationDecide(dir string) error {
	r, err := readPlaneRecord(dir)
	if err != nil {
		return err
	}
	return errors.Join(r.authorized(), r.blockedAndLogged())
}

// The ZT-49 decider accepts zone B's second run of 4 Dec, refuses the two superseded runs (zone A's
// failed probes, its callers not scheduled; zone B's first run, one failed check: the zone file had no
// lane for the TRAIN writer), and refuses a copy of the accepted record with any one fact taken out.
func TestMicroSegmentationRecordDecider(t *testing.T) {
	held := planeRecords + "/zone-b-r2"
	if err := microSegmentationDecide(repoPath(held)); err != nil {
		t.Fatal(err)
	}
	for dir, want := range map[string]string{
		planeRecords + "/zone-a": "a check failed",
		planeRecords + "/zone-b": "train-writer-to-openbao: the umbrella rendered no NetworkPolicy pair",
	} {
		if err := microSegmentationDecide(repoPath(dir)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want an error naming %q", dir, err, want)
		}
	}
	for name, m := range map[string][3]string{
		"a failed check":              {"evidence.md", "- PASS: the admission policy is put back", "- **FAIL**: the admission policy is put back"},
		"a dirty tree":                {"environment.json", `"dirty": false`, `"dirty": true`},
		"an interim trust domain":     {"environment.json", `"trustDomainInterim": false`, `"trustDomainInterim": true`},
		"a network refusal served":    {"matrix.csv", `"denied(28)","network"`, `"200","network"`},
		"no legitimate caller served": {"matrix.csv", `"control channel","the caller's proxy counted`, `"control channel","the caller's proxy saw`},
		"no impostor denial line":     {"matrix.csv", `rbac_access_denied`, `allowed`},
		"no Hubble drop":              {"matrix.csv", "Policy denied DROPPED", "FORWARDED"},
		"no STRICT reset":             {"matrix.csv", `"denied(56)","mesh"`, `"denied(7)","mesh"`},
		"no management -> data line":  {"matrix.csv", `"management-to-data"`, `"catch-all"`},
	} {
		if err := microSegmentationDecide(mutated(t, held, m[0], m[1], m[2])); err == nil {
			t.Errorf("accepted a record with %s", name)
		}
	}
}
