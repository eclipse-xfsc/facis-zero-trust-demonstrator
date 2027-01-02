package bdd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	tls13Only = `{"attempts":[{"version":"TLS 1.3","outcome":"accepted"},{"version":"TLS 1.2","outcome":"refused"},{"version":"TLS 1.1","outcome":"refused"},{"version":"TLS 1.0","outcome":"refused"}]}`
	tls12Too  = `{"attempts":[{"version":"TLS 1.3","outcome":"accepted"},{"version":"TLS 1.2","outcome":"accepted"},{"version":"TLS 1.1","outcome":"refused"},{"version":"TLS 1.0","outcome":"refused"}]}`
	tls11Too  = `{"attempts":[{"version":"TLS 1.3","outcome":"accepted"},{"version":"TLS 1.2","outcome":"accepted"},{"version":"TLS 1.1","outcome":"accepted"},{"version":"TLS 1.0","outcome":"refused"}]}`
	tlsReset  = `{"attempts":[{"version":"TLS 1.3","outcome":"accepted"},{"version":"TLS 1.2","outcome":"failed"},{"version":"TLS 1.1","outcome":"refused"},{"version":"TLS 1.0","outcome":"refused"}]}`
)

// tlsFixture writes the record a passing run on a zone leaves: every endpoint the list names for it,
// the declared ones accepting TLS 1.2. results replaces the result of an endpoint; "" leaves it out.
func tlsFixture(t *testing.T, target, environment string, results map[string]string) string {
	t.Helper()
	list, err := readTLSList()
	if err != nil {
		t.Fatal(err)
	}
	type line struct {
		Name    string          `json:"name"`
		Service string          `json:"service"`
		Port    int             `json:"port"`
		Result  json.RawMessage `json:"result"`
	}
	var lines []line
	for _, e := range list {
		if !slices.Contains(e.Zones, target) && target != "kind" {
			continue
		}
		result := tls13Only
		if e.Deviation != "" {
			result = tls12Too
		}
		if e.NotRelevant != "" {
			result = "null"
		}
		if r, ok := results[e.Name]; ok {
			if r == "" {
				continue
			}
			result = r
		}
		lines = append(lines, line{e.Name, e.Service, e.Port, json.RawMessage(result)})
	}
	raw, err := json.Marshal(lines)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, text := range map[string]string{
		"endpoints.json":   string(raw),
		"environment.json": strings.ReplaceAll(environment, "TARGET", target),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// The decider accepts a passing record of each zone and of the demonstrator cluster, and refuses a set
// with one fact changed.
func TestTLSRecordDecider(t *testing.T) {
	const passed = `{"proof":"verify-tls-endpoints","target":"TARGET","dirty":false,"failures":0,"meshMinimum":"TLSV1_3"}`
	page := func(lines ...string) string {
		file := filepath.Join(t.TempDir(), "specifications.md")
		if err := os.WriteFile(file, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	row := func(endpoints, decision string) string {
		return `| <a id="tls-1-2-endpoints"></a>TLS 1.3 | ` + endpoints + " | `istiod-xds` is no part of it | " + decision + " |"
	}
	const both, approval = "`api-server` and `estserver`", deviationApproval + "14 December 2026. Ends later"
	approved := page(row(both, approval))
	a, b, d := tlsFixture(t, "zone-a", passed, nil), tlsFixture(t, "zone-b", passed, nil), tlsFixture(t, "ionos", passed, nil)
	all := []string{a, b, d}
	if err := decideTLS(all, approved); err != nil {
		t.Fatal(err)
	}
	zoneB := func(environment string, results map[string]string) []string {
		return []string{a, tlsFixture(t, "zone-b", environment, results), d}
	}
	hosted := func(results map[string]string) []string {
		return []string{a, b, tlsFixture(t, "ionos", passed, results)}
	}
	// The record of a listener the list no longer names under that endpoint.
	moved := tlsFixture(t, "zone-b", passed, nil)
	raw, err := os.ReadFile(filepath.Join(moved, "endpoints.json"))
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(strings.Replace(string(raw), `"spire-system/spire-server"`, `"spire-system/old"`, 1))
	if err := os.WriteFile(filepath.Join(moved, "endpoints.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		dirs []string
		page string
		want string
	}{
		"one zone only":                 {[]string{a}, approved, "want one of each of [ionos zone-a zone-b]"},
		"no demonstrator record":        {[]string{a, b}, approved, "want one of each of [ionos zone-a zone-b]"},
		"a kind record":                 {[]string{a, b, tlsFixture(t, "kind", passed, nil)}, approved, "want one of each of"},
		"two records of one zone":       {[]string{a, b, d, tlsFixture(t, "zone-a", passed, nil)}, approved, "want one of each of"},
		"TLS 1.2 on the hosted istiod":  {hosted(map[string]string{"istiod-xds": tls12Too}), approved, "ionos: istiod-xds  is not TLS 1.3 only"},
		"the hosted entry left out":     {hosted(map[string]string{"telemetry-entry-zone-b": ""}), approved, "ionos: telemetry-entry-zone-b is not in the record"},
		"a deviation not approved":      {all, page(row(both, "Not approved yet")), "is not approved"},
		"an approval without a date":    {all, page(row(both, deviationApproval+"a later day. Ends later")), "is not approved"},
		"an approval with a condition":  {all, page(row(both, deviationApproval+"14 December 2026, for the zones. Ends later")), "is not approved"},
		"an approval by one of the two": {all, page(row(both, "Approved for both endpoints by the Project Leader on 14 December 2026. Awaiting the other")), "is not approved"},
		"an approval for one endpoint":  {all, page(row(both, strings.Replace(approval, "both endpoints", "`estserver`", 1))), "is not approved"},
		"an approval further on":        {all, page(row(both, "Not yet "+approval)), "is not approved"},
		"another row's approval":        {all, page(row(both, "Not approved yet"), "| TLS | "+both+" | - | "+approval+" |"), "is not approved"},
		"no deviation":                  {all, page("| TLS | " + both + " | - | " + approval + " |"), "0 rows"},
		"two rows of the deviation":     {all, page(row(both, approval), row(both, approval)), "2 rows"},
		"an endpoint it leaves out":     {all, page(row("`api-server`", approval)), "does not name `estserver`"},
		"a modified tree":               {zoneB(strings.Replace(passed, "false", "true", 1), nil), approved, "modified tree"},
		"a failed run":                  {zoneB(strings.Replace(passed, `"failures":0`, `"failures":1`, 1), nil), approved, "the run failed"},
		"no failure count":              {zoneB(strings.Replace(passed, `"failures":0,`, "", 1), nil), approved, "the run failed"},
		"a mesh minimum of 1.2":         {zoneB(strings.Replace(passed, "TLSV1_3", "TLSV1_2", 1), nil), approved, "mesh minimum"},
		"TLS 1.2 on istiod":             {zoneB(passed, map[string]string{"istiod-xds": tls12Too}), approved, "istiod-xds  is not TLS 1.3 only"},
		"a reset on istiod":             {zoneB(passed, map[string]string{"istiod-xds": tlsReset}), approved, "istiod-xds  is not TLS 1.3 only"},
		"a reset on a declared one":     {zoneB(passed, map[string]string{"api-server": tlsReset}), approved, "does more than accept TLS 1.2"},
		"TLS 1.1 on a declared one":     {zoneB(passed, map[string]string{"api-server": tls11Too}), approved, "does more than accept TLS 1.2"},
		"another proof's record":        {zoneB(strings.Replace(passed, "verify-tls-endpoints", "verify-tls13", 1), nil), approved, "the record is of"},
		"another Service's record":      {[]string{a, moved, d}, approved, "the list names spire-system/spire-server:443"},
		"an endpoint not probed":        {zoneB(passed, map[string]string{"tspa": "null"}), approved, "tspa  was not probed"},
		"an endpoint left out":          {zoneB(passed, map[string]string{"spire-server": ""}), approved, "spire-server is not in the record"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := decideTLS(c.dirs, c.page); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("got %v, want an error with %q", err, c.want)
			}
		})
	}
}

// Only the managed API server and the enrolment server are marked with a deviation, the page declares both
// by name, and every entry is well formed.
func TestTLSEndpointList(t *testing.T) {
	list, err := readTLSList()
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	var declared []string
	for _, e := range list {
		if e.Name == "" || names[e.Name] || len(e.Zones) == 0 {
			t.Errorf("entry %q: no name, a second one, or no zone", e.Name)
		}
		names[e.Name] = true
		if e.Deviation == "" {
			continue
		}
		declared = append(declared, e.Name)
		if _, err := deviationDecision(repoPath("docs/specifications.md"), e.Deviation, e.Name); err != nil {
			t.Errorf("%s: %v", e.Name, err)
		}
	}
	if !slices.Equal(declared, []string{"api-server", "estserver"}) {
		t.Errorf("endpoints marked with a deviation: %v", declared)
	}
}
