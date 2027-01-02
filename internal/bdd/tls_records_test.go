package bdd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/tlsversion"
)

// The decider of TDR-BDD-07 (TLS 1.3 runtime validation) from the records of
// scripts/verify-tls-endpoints/verify.sh, one per zone and one of the demonstrator cluster. It judges the recorded handshakes again instead
// of trusting the run's own verdict, against the endpoint list and the declared deviations of this checkout.
// The row is still pending: its steps are registered here once the conditions in docs/bdd.md hold, two of
// which (the public ingress on IONOS, the decision on the provider's listeners) this decider does not read.

type tlsListEntry struct {
	Name        string   `yaml:"name"`
	Service     string   `yaml:"service"`
	Port        int      `yaml:"port"`
	Zones       []string `yaml:"zones"`
	Deviation   string   `yaml:"deviation"`
	NotRelevant string   `yaml:"notRelevant"`
}

func readTLSList() ([]tlsListEntry, error) {
	raw, err := os.ReadFile(repoPath("scripts/verify-tls-endpoints/endpoints.yaml"))
	if err != nil {
		return nil, err
	}
	var list struct {
		Endpoints []tlsListEntry `yaml:"endpoints"`
	}
	if err := yaml.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	if len(list.Endpoints) == 0 {
		return nil, errors.New("the TLS endpoint list is empty")
	}
	return list.Endpoints, nil
}

type tlsRecord struct {
	dir string
	env struct {
		Proof       string `json:"proof"`
		Target      string `json:"target"`
		Dirty       *bool  `json:"dirty"`
		Failures    *int   `json:"failures"`
		MeshMinimum string `json:"meshMinimum"`
	}
	endpoints []struct {
		Name     string             `json:"name"`
		Service  string             `json:"service"`
		Port     int                `json:"port"`
		Instance string             `json:"instance"`
		State    string             `json:"state"`
		Result   *tlsversion.Result `json:"result"`
	}
}

func readTLSRecord(dir string) (*tlsRecord, error) {
	r := &tlsRecord{dir: dir}
	for name, v := range map[string]any{"environment.json": &r.env, "endpoints.json": &r.endpoints} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, v); err != nil {
			return nil, fmt.Errorf("%s/%s: %w", dir, name, err)
		}
	}
	return r, nil
}

// deviationDecision returns the last cell, the decision, of the one row of the specification changes with
// this anchor, when the row declares the endpoint: its second cell has the name in backquotes.
func deviationDecision(specifications, anchor, endpoint string) (string, error) {
	lines, err := readLines(specifications)
	if err != nil {
		return "", err
	}
	var rows []string
	for _, line := range lines {
		if strings.HasPrefix(line, `| <a id="`+anchor+`"></a>`) {
			rows = append(rows, line)
		}
	}
	if len(rows) != 1 {
		return "", fmt.Errorf("deviation %s: %d rows", anchor, len(rows))
	}
	cells := strings.Split(strings.Trim(rows[0], "| "), " | ")
	if len(cells) != 4 {
		return "", fmt.Errorf("deviation %s: %d cells, want 4", anchor, len(cells))
	}
	if !strings.Contains(cells[1], "`"+endpoint+"`") {
		return "", fmt.Errorf("deviation %s does not name `%s`", anchor, endpoint)
	}
	return cells[3], nil
}

// deviationApproval starts the decision of an approved deviation; the date and a full stop follow. The words
// are fixed, so an approval by one of the two, or for one endpoint, does not count.
const deviationApproval = "Approved for both endpoints by the Technical Design Authority and the Project Leader on "

// deviationApproved reports whether the deviation declares the endpoint and is recorded as approved.
func deviationApproved(specifications, anchor, endpoint string) error {
	decision, err := deviationDecision(specifications, anchor, endpoint)
	if err != nil {
		return err
	}
	rest, ok := strings.CutPrefix(decision, deviationApproval)
	date, _, stop := strings.Cut(rest, ".")
	if _, err := time.Parse("2 January 2006", date); !ok || !stop || err != nil {
		return fmt.Errorf("deviation %s is not approved: %s", anchor, decision)
	}
	return nil
}

// tls12AtMost is what a deviation can allow: TLS 1.3 and 1.2 accepted, everything older refused.
func tls12AtMost(r tlsversion.Result) bool {
	if len(r.Attempts) < 2 || r.Attempts[1].Outcome != tlsversion.Accepted {
		return false
	}
	r.Attempts = slices.Clone(r.Attempts)
	r.Attempts[1].Outcome = tlsversion.Refused
	return r.TLS13Only()
}

func (r *tlsRecord) decide(list []tlsListEntry, specifications string) error {
	var errs []error
	fail := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf(r.env.Target+": "+format, args...))
	}
	if r.env.Dirty == nil || *r.env.Dirty || r.env.Failures == nil || *r.env.Failures != 0 {
		fail("the run failed or came from a modified tree")
	}
	if r.env.Proof != "verify-tls-endpoints" {
		fail("the record is of %q", r.env.Proof)
	}
	if r.env.MeshMinimum != "TLSV1_3" {
		fail("the mesh minimum is %q", r.env.MeshMinimum)
	}
	for _, entry := range list {
		if !slices.Contains(entry.Zones, r.env.Target) {
			continue
		}
		seen := false
		for _, e := range r.endpoints {
			if e.Name != entry.Name {
				continue
			}
			seen = true
			switch {
			case e.Service != entry.Service || e.Port != entry.Port:
				fail("%s: the record is of %s:%d, the list names %s:%d", e.Name, e.Service, e.Port, entry.Service, entry.Port)
			case entry.NotRelevant != "":
			case e.Result == nil:
				fail("%s %s was not probed (%s)", e.Name, e.Instance, e.State)
			case e.Result.TLS13Only():
			case entry.Deviation == "":
				fail("%s %s is not TLS 1.3 only: %v", e.Name, e.Instance, e.Result.Attempts)
			case !tls12AtMost(*e.Result):
				fail("%s %s does more than accept TLS 1.2 beside 1.3: %v", e.Name, e.Instance, e.Result.Attempts)
			default:
				if err := deviationApproved(specifications, entry.Deviation, entry.Name); err != nil {
					fail("%s %s accepts an older version: %w", e.Name, e.Instance, err)
				}
			}
		}
		if !seen {
			fail("%s is not in the record", entry.Name)
		}
	}
	return errors.Join(errs...)
}

// tlsTargets are the clusters TDR-BDD-07 covers, by the target a record names: the two zones and the
// demonstrator cluster.
var tlsTargets = []string{"ionos", "zone-a", "zone-b"}

// decideTLS needs exactly one record of each of tlsTargets; a kind record decides nothing.
func decideTLS(dirs []string, specifications string) error {
	list, err := readTLSList()
	if err != nil {
		return err
	}
	var errs []error
	var targets []string
	for _, dir := range dirs {
		r, err := readTLSRecord(dir)
		if err != nil {
			return err
		}
		targets = append(targets, r.env.Target)
		errs = append(errs, r.decide(list, specifications))
	}
	slices.Sort(targets)
	if !slices.Equal(targets, tlsTargets) {
		errs = append(errs, fmt.Errorf("records of %v, want one of each of %v", targets, tlsTargets))
	}
	return errors.Join(errs...)
}
