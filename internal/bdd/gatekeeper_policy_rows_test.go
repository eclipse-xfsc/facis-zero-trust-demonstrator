package bdd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/cucumber/godog"
	"go.yaml.in/yaml/v3"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/gatekeeperload"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/tsabundle"
)

// ZT-36 is decided from the record of scripts/verify-tsa-policy/admission.sh, which submits real
// workloads to a kind cluster where Gatekeeper enforces the policy the TSA policy service holds:
//
//	BDD_GATEKEEPER_TSA_RECORD  the --out directory of one run (docs/evidences/gatekeeper-tsa-policy-kind-…)
//
// A missing record fails the scenario and is named; in the cluster dry run every step is skipped.
type gatekeeperPolicyRecord struct {
	attempts []admissionAttempt
	// What the TSA served and what Gatekeeper was given, by revision.
	sources   map[string]tsabundle.Source
	templates map[string]gatekeeperObject
	// The constraint under each revision, and "" for the one the run left.
	constraints map[string]gatekeeperObject
	// The policy only the TSA took, as Gatekeeper was asked about it; the template with a policy it took as a
	// candidate and had not confirmed yet; and the template once a policy that refuses nothing was put in it by hand.
	candidate, unconfirmed, planted gatekeeperObject
	// The same once more with the TSA there on v1: the template in force and the candidate as changed by hand, the
	// candidate with the TSA's policy written to it, which no pod had reported, and the template once that policy
	// was in force again.
	plantedAgain, plantedCandidate, pendingCandidate, loadedAgain gatekeeperObject
	// The template in force each time the loader blocked, by the file it is in (blockTemplates).
	blocks map[string]gatekeeperObject
	// The signed bundle published as each revision, and what the bundle sidecar and the loader logged.
	bundles         map[string]string
	sidecar, loader []tsaEvent
	// The TSA's pods right before the loader was started without it, over the planted policy.
	tsaGone     []struct{ Pod string }
	permissions json.RawMessage
	pods        map[string]json.RawMessage
	checks      []string
	images      struct{ TSA, Gatekeeper string }
}

// gatekeeperObject is an object as the API server held it: who wrote each field, and what each
// Gatekeeper pod reported of it.
type gatekeeperObject struct {
	Kind     string
	Metadata struct {
		Name, UID     string
		Generation    int64
		Annotations   map[string]string
		ManagedFields []struct {
			Manager  string
			Time     time.Time
			FieldsV1 map[string]any
		}
	}
	Spec   json.RawMessage
	Status struct{ ByPod []gatekeeperReport }
}

type gatekeeperReport struct {
	ID, TemplateUID, ConstraintUID string
	ObservedGeneration             int64
	Operations                     []string
	Enforced                       bool
	Errors                         []struct{ Message string }
}

// tsaEvent is one line of the bundle sidecar's or the loader's log.
type tsaEvent struct {
	Time                                        time.Time
	Msg, Bundle, Revision, Reason, Policy, Code string
}

// admissionAttempt is one line of attempts.jsonl: a workload submitted to the API server, what the
// server answered, and the TSA's decision on the same object (null when the run did not ask it: the TSA was
// not there, had no policy, or had one active that refuses the workload too while the block was in force).
type admissionAttempt struct {
	Stage, Case, Namespace string
	Admitted               *bool
	Message                string
	TSA                    *struct {
		Allow      *bool
		Revision   string `json:"bundle_revision"`
		Violations []string
	}
}

// admissionCases are the workloads and the reason each is refused for by a revision that covers it.
var admissionCases = map[string]string{"compliant": "", "privileged": "ADM-PRIVILEGED", "privileged-deployment": "ADM-PRIVILEGED",
	"host-network": "ADM-HOST-NAMESPACE", "host-path": "ADM-HOST-PATH", "may-run-as-root": "ADM-RUN-AS-ROOT"}

// expectedAttempt is what the run must have seen: the revision the TSA decided under, "" when the run did
// not ask it, and the one Gatekeeper refused under, "" for a workload that was admitted and noPolicy for one
// the loader's block refused.
type expectedAttempt struct{ stage, name, tsa, refusedBy string }

// noPolicy is the revision the loader's block names: no policy of the TSA is in force.
const noPolicy = gatekeeperload.BlockedRevision

// otherwise: the TSA decided the other way, because the policy it had active was not in force: the block was,
// or the policy put in the template by hand while the TSA was there.
func (e expectedAttempt) otherwise() bool {
	return e.tsa != "" && (e.refusedBy == noPolicy || e.stage == "planted-with-tsa")
}

// reason is the code the workload is refused for: its own under a policy, and the block's whatever it is.
func (e expectedAttempt) reason() string {
	if e.refusedBy == noPolicy {
		return gatekeeperload.BlockedCode
	}
	return admissionCases[e.name]
}

// admissionRun is the run, attempt by attempt. v1 leaves running as root to the zone; v2 does not.
var admissionRun = []expectedAttempt{
	// The control: without the loader the same workload is admitted, so nothing else refuses it.
	{"before", "privileged", "", ""},
	// The loader started and no policy of the TSA yet: its block refuses whatever the constraint selects,
	// and in a namespace without the admission label Gatekeeper is not asked.
	{"no-policy", "compliant", "", noPolicy}, {"no-policy", "privileged", "", noPolicy},
	{"no-policy", "privileged", "", ""},
	{"v1", "compliant", "v1", ""}, {"v1", "may-run-as-root", "v1", ""},
	{"v1", "privileged", "v1", "v1"}, {"v1", "host-network", "v1", "v1"}, {"v1", "host-path", "v1", "v1"}, {"v1", "privileged-deployment", "v1", "v1"},
	{"v1", "privileged", "v1", ""},
	{"v2", "compliant", "v2", ""},
	{"v2", "may-run-as-root", "v2", "v2"}, {"v2", "privileged", "v2", "v2"}, {"v2", "host-network", "v2", "v2"}, {"v2", "host-path", "v2", "v2"}, {"v2", "privileged-deployment", "v2", "v2"},
	// A bundle of another key is loaded by neither; without the TSA, Gatekeeper keeps enforcing v2, which this
	// loader loaded.
	{"other-key", "may-run-as-root", "v2", "v2"},
	{"tsa-gone", "compliant", "", ""}, {"tsa-gone", "privileged", "", "v2"},
	{"tsa-gone-by-hand", "privileged", "", "v2"},
	// v5 admits the first two; Gatekeeper did not confirm it, and the loader does not go back to v2: it blocks.
	{"not-confirmed", "compliant", "v5", noPolicy}, {"not-confirmed", "may-run-as-root", "v5", noPolicy}, {"not-confirmed", "privileged", "", noPolicy},
	// The control of what follows: with the loader and the TSA stopped, a policy that refuses nothing, put in
	// the template by hand, does open admission.
	{"planted", "privileged", "", ""},
	// A loader started then, without the TSA, takes nothing of it and blocks; with the TSA back, v5 is loaded.
	{"restarted-without-tsa", "privileged", "", noPolicy}, {"restarted-without-tsa", "compliant", "", noPolicy},
	{"tsa-back", "may-run-as-root", "v5", ""}, {"tsa-back", "privileged", "v5", "v5"},
	// v4 is active in the TSA, which admits the first; Gatekeeper refused it, so the block is in force.
	{"refused-by-gatekeeper", "compliant", "v4", noPolicy}, {"refused-by-gatekeeper", "privileged", "", noPolicy},
	{"new-loader", "privileged", "", noPolicy},
	{"new-webhooks", "compliant", "v4", noPolicy}, {"new-webhooks", "privileged", "", noPolicy},
	{"rollback", "may-run-as-root", "v1", ""}, {"rollback", "privileged", "v1", "v1"},
	{"by-hand", "privileged", "v1", "v1"},
	// The control once more, with the TSA there on v1: the planted policy admits what the TSA refuses.
	{"planted-with-tsa", "privileged", "v1", ""},
	// A loader started then blocks from its first write: while Gatekeeper has not taken v1 as a candidate, and
	// still after the loader said so a minute later, the block refuses what the TSA admits. Once Gatekeeper
	// has taken it, v1 decides again.
	{"started-with-tsa", "compliant", "v1", noPolicy}, {"started-with-tsa", "privileged", "", noPolicy},
	{"still-pending", "compliant", "v1", noPolicy},
	{"candidate-taken", "may-run-as-root", "v1", ""}, {"candidate-taken", "privileged", "v1", "v1"},
}

// admissionChecks are the run's checks that are not an attempt, by how their line starts.
var admissionChecks = []string{
	"no-policy: the loader has no policy of the TSA, and both webhook pods enforce its block",
	"v1: active in the TSA and enforced by both webhook pods", "v1: Gatekeeper's policy is the repository's, as the TSA holds it",
	"v2: active in the TSA and enforced by both webhook pods", "v2: Gatekeeper's policy is the repository's, as the TSA holds it",
	"v2: no pod of the TSA, the loader or Gatekeeper was replaced or restarted",
	"other-key: refused before the TSA (ADM-UNSIGNED: ",
	"tsa-gone: the loader is not ready, and Gatekeeper stays on v2", `tsa-gone: excludedNamespaces ["*"] was taken out again`, "tsa-gone: the TSA back",
	"not-confirmed: v5 passed as a candidate and was written, no webhook pod reported it (" + unreported + "), and the loader did not go back to v2: it blocks",
	"planted: with no loader and no TSA, the template in force was given by hand a policy that refuses nothing, named v2, and both webhook pods took it",
	"restarted-without-tsa: with no TSA pod, the loader started anew took nothing of the planted policy and blocks",
	"restarted-without-tsa: that loader loaded no policy and said why it blocks (" + unanswered + ")",
	"v5: the TSA back: its active policy is loaded, and the block is gone", "v5: Gatekeeper's policy is the repository's, as the TSA holds it",
	"v2: declared again, active in the TSA and enforced by both webhook pods",
	"refused-by-gatekeeper: revision v4: refused by Gatekeeper: ", "refused-by-gatekeeper: a loader started anew was refused v4 too, and blocks",
	"refused-by-gatekeeper: both webhook pods replaced while v4 is declared, and the new ones enforce the block",
	"v1: declared again", "v1: Gatekeeper's policy is the repository's, as the TSA holds it",
	"by-hand: enforcementAction dryrun was put back to deny", `by-hand: excludedNamespaces ["*"] was taken out again`,
	"loader: its account writes its own templates and constraint, reads none of them, and does nothing else",
	"planted-with-tsa: with no loader and the TSA there on v1, the template in force and the candidate were given by hand a policy that refuses nothing, named v1, and both webhook pods took them",
	"started-with-tsa: with the TSA there on v1, the loader started anew wrote its block over the planted policy, and both webhook pods enforce it",
	"started-with-tsa: that loader said first that it started blocking, wrote its block no later, by the second, than v1 to the candidate, loaded no policy while no webhook pod reported the candidate, and said why it goes on blocking (" + pendingV1 + ")",
	"v1: Gatekeeper's answer on the candidate let through: the TSA's policy is loaded, and the block is gone",
	"candidate-taken: the template in force is v1's again, two changes after the planted policy: the block, and v1 over it",
}

// What the loader says when Gatekeeper's pods do not report a policy in time, when the TSA is not there to ask,
// and when it goes on blocking because no pod reported v1 as a candidate.
const (
	unreported = "no report by Gatekeeper's webhook pods in time"
	unanswered = "the TSA policy service did not answer"
	pendingV1  = "revision v1: " + unreported
)

// The attempts in the namespace without the label, by their index: the ones whose outcome is not Gatekeeper's.
var unlabelledAttempts = []int{3, 10}

// blockTemplates are the files with the template in force while the loader blocked, and how many changes
// of the template after v2 each is: before the first policy (the template as it was made), after v5 was
// not confirmed, after the loader was started without the TSA over the planted policy, after v4 was refused,
// and after the loader was started with the TSA there over the planted policy.
var blockTemplates = map[string]int64{"no-policy": 0, "not-confirmed": 2, "without-tsa": 4, "refused": 7, "started-with-tsa": 10}

// plantedRego is the policy the run puts in the template by hand: it refuses nothing.
const plantedRego = "package facis.admission\n\nviolation[{\"msg\": \"never\"}] { false }\n"

func readGatekeeperPolicyRecord(dir string) (*gatekeeperPolicyRecord, error) {
	if dir == "" {
		return nil, errors.New("BDD_GATEKEEPER_TSA_RECORD names no record of scripts/verify-tsa-policy/admission.sh")
	}
	if err := passedRun(dir, "verify-tsa-admission"); err != nil {
		return nil, err
	}
	r := &gatekeeperPolicyRecord{sources: map[string]tsabundle.Source{}, templates: map[string]gatekeeperObject{},
		constraints: map[string]gatekeeperObject{}, blocks: map[string]gatekeeperObject{}, bundles: map[string]string{}, pods: map[string]json.RawMessage{}}
	read := func(name string, v any) error {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err == nil {
			err = json.Unmarshal(raw, v)
		}
		if err != nil {
			return fmt.Errorf("%s/%s: %w", dir, name, err)
		}
		return nil
	}
	for _, revision := range []string{"v1", "v2", "v5"} {
		var s tsabundle.Source
		var t, c gatekeeperObject
		if err := errors.Join(read("source-"+revision+".json", &s), read("template-"+revision+".json", &t), read("constraint-"+revision+".json", &c)); err != nil {
			return nil, err
		}
		r.sources[revision], r.templates[revision], r.constraints[revision] = s, t, c
	}
	// The pods were listed before and after the one change that must replace none.
	for _, revision := range []string{"v1", "v2"} {
		var pods json.RawMessage
		if err := read("pods-"+revision+".json", &pods); err != nil {
			return nil, err
		}
		r.pods[revision] = pods
	}
	for name := range blockTemplates {
		var t gatekeeperObject
		if err := read("template-"+name+".json", &t); err != nil {
			return nil, err
		}
		r.blocks[name] = t
	}
	var left gatekeeperObject
	if err := errors.Join(read("environment.json", &r.images), read("constraint.json", &left), read("candidate-v4.json", &r.candidate), read("template-unconfirmed.json", &r.unconfirmed), read("template-planted.json", &r.planted), read("tsa-pods-gone.json", &r.tsaGone), read("loader-permissions.json", &r.permissions),
		read("template-planted-with-tsa.json", &r.plantedAgain), read("candidate-planted.json", &r.plantedCandidate),
		read("candidate-pending.json", &r.pendingCandidate), read("template-taken-with-tsa.json", &r.loadedAgain)); err != nil {
		return nil, err
	}
	r.constraints[""] = left
	published, err := readLines(filepath.Join(dir, "bundles.txt"))
	if err != nil {
		return nil, err
	}
	for _, line := range published {
		revision, bundle, _ := strings.Cut(line, " ")
		r.bundles[revision] = bundle
	}
	if r.checks, err = readLines(filepath.Join(dir, "verdict.txt")); err != nil {
		return nil, err
	}
	if r.sidecar, err = readJSONLines[tsaEvent](filepath.Join(dir, "bundle-sidecar.log")); err != nil {
		return nil, err
	}
	if r.loader, err = readJSONLines[tsaEvent](filepath.Join(dir, "loader.log")); err != nil {
		return nil, err
	}
	r.attempts, err = readJSONLines[admissionAttempt](filepath.Join(dir, "attempts.jsonl"))
	return r, err
}

func readJSONLines[T any](path string) ([]T, error) {
	lines, err := readLines(path)
	if err != nil {
		return nil, err
	}
	out := make([]T, len(lines))
	for i, line := range lines {
		if err := json.Unmarshal([]byte(line), &out[i]); err != nil {
			return nil, fmt.Errorf("%s, line %d: %w", path, i+1, err)
		}
	}
	return out, nil
}

var bundleReference = regexp.MustCompile(`^[^@/]+/[^@]+@sha256:[0-9a-f]{64}$`)

// loadedThroughTheTSA: under each revision the template on the cluster is the one the loader makes of
// the policy the TSA served, and names the signed bundle it came from; v1 and v2 are different policies.
// Whenever the loader held no policy of the TSA that Gatekeeper confirmed, its block was in force.
func (r *gatekeeperPolicyRecord) loadedThroughTheTSA() error {
	for revision, s := range r.sources {
		want, err := gatekeeperload.Template(s)
		if err != nil {
			return fmt.Errorf("%s: %w", revision, err)
		}
		var w gatekeeperObject
		raw, _ := json.Marshal(want)
		if err := json.Unmarshal(raw, &w); err != nil {
			return err
		}
		got := r.templates[revision]
		if s.Version != revision || !bundleReference.MatchString(s.Bundle) || s.Bundle != r.bundles[revision] {
			return fmt.Errorf("%s: the TSA served revision %q of %q", revision, s.Version, s.Bundle)
		}
		if got.Kind != w.Kind || got.Metadata.Name != w.Metadata.Name || !sameJSON(withoutDefaults(got.Spec), w.Spec) {
			return fmt.Errorf("%s: the template Gatekeeper was given is not the policy the TSA served", revision)
		}
		for k, v := range w.Metadata.Annotations {
			if got.Metadata.Annotations[k] != v {
				return fmt.Errorf("%s: the template's %s is %q, not %q", revision, k, got.Metadata.Annotations[k], v)
			}
		}
		if err := errors.Join(got.writtenByTheLoader(), got.taken()); err != nil {
			return fmt.Errorf("%s, template: %w", revision, err)
		}
	}
	if a, b := r.sources["v1"], r.sources["v2"]; a.Bundle == b.Bundle || sameJSON(a.Data, b.Data) {
		return errors.New("the two revisions are one policy")
	}
	want, err := chartConstraint()
	if err != nil {
		return err
	}
	for revision, c := range r.constraints {
		if c.Kind != "TsaFacisAdmission" || c.Metadata.Name != "tsa-facis-admission" || !sameJSON(c.Spec, want) {
			return fmt.Errorf("the constraint %s %s under %q is not the chart's: %s", c.Kind, c.Metadata.Name, revision, c.Spec)
		}
		if err := errors.Join(c.writtenByTheLoader(), c.taken()); err != nil {
			return fmt.Errorf("constraint under %q: %w", revision, err)
		}
	}
	return errors.Join(r.logged(), r.blocked(), r.otherFacts())
}

// chartConstraint is the constraint's spec as the chart has it when nobody sets another.
func chartConstraint() (json.RawMessage, error) {
	raw, err := os.ReadFile(repoPath("deployment/helm/tsa-policy/values.yaml"))
	if err != nil {
		return nil, err
	}
	var values struct {
		Gatekeeper struct{ Constraint map[string]any }
	}
	if err := yaml.Unmarshal(raw, &values); err != nil || values.Gatekeeper.Constraint["enforcementAction"] != "deny" {
		return nil, fmt.Errorf("the chart's constraint does not deny: %w", err)
	}
	return json.Marshal(values.Gatekeeper.Constraint)
}

// writtenByTheLoader: by the API server's note, every field of the object's spec was written under the
// loader's name. A client chooses that name, so this stands beside the logs and not in their place.
func (o gatekeeperObject) writtenByTheLoader() error {
	writers := []string{}
	for _, m := range o.Metadata.ManagedFields {
		if m.FieldsV1["f:spec"] != nil && !slices.Contains(writers, m.Manager) {
			writers = append(writers, m.Manager)
		}
	}
	if !slices.Equal(writers, []string{"tsa-policy-loader"}) {
		return fmt.Errorf("its spec was written by %q", writers)
	}
	return nil
}

// rego is the Rego of the template's one target, "" for anything else.
func (o gatekeeperObject) rego() string {
	var spec struct{ Targets []struct{ Rego string } }
	if json.Unmarshal(o.Spec, &spec) != nil || len(spec.Targets) != 1 {
		return ""
	}
	return spec.Targets[0].Rego
}

// written is when the object's spec was last written under the loader's name, or else under any other.
func (o gatekeeperObject) written(byTheLoader bool) (at time.Time) {
	for _, m := range o.Metadata.ManagedFields {
		if m.FieldsV1["f:spec"] != nil && (m.Manager == "tsa-policy-loader") == byTheLoader && m.Time.After(at) {
			at = m.Time
		}
	}
	return at
}

// taken: two webhook pods or more reported the object as it is, each without an error, and of a
// constraint that they enforce it.
func (o gatekeeperObject) taken() error {
	webhooks := 0
	for _, p := range o.Status.ByPod {
		if !slices.Contains(p.Operations, "webhook") || p.ObservedGeneration != o.Metadata.Generation {
			continue
		}
		if p.TemplateUID+p.ConstraintUID != o.Metadata.UID || len(p.Errors) > 0 || (p.TemplateUID == "" && !p.Enforced) {
			return errors.New("a webhook pod did not take it")
		}
		webhooks++
	}
	if o.Metadata.UID == "" || webhooks < 2 {
		return fmt.Errorf("%d webhook pods took it", webhooks)
	}
	return nil
}

// block is the loader's block of this policy as an object of the cluster: the policy's own template, with
// the loader's Rego that refuses everything in it.
func (r *gatekeeperPolicyRecord) block() (b gatekeeperObject, err error) {
	want, err := gatekeeperload.Blocked(r.sources["v1"].Coordinates)
	if err != nil {
		return b, err
	}
	raw, _ := json.Marshal(want)
	return b, json.Unmarshal(raw, &b)
}

// loaderEvents are the run's loaders in order, each by the policies it loaded, was refused or did not see
// confirmed: the first loader; the one started without the TSA over the planted policy; the one started while
// v4 was declared; and the one started with the TSA there over the planted policy.
var loaderEvents = [][]string{
	{"loaded v1", "loaded v2", "unconfirmed v5"},
	{"loaded v5", "loaded v2", "refused v4"},
	{"refused v4", "loaded v1"},
	{"loaded v1"},
}

// loaderRun is what one loader said from the line in which it started blocking: every line of it, the same but
// for what it could not load at a poll, and its events. An event that only repeats the one before it counts
// once: a loader says again that it loaded a revision after a poll that failed, and that it was refused one when
// it tries it again.
type loaderRun struct {
	lines, said []tsaEvent
	events      []string
}

// loaders is the loader's log, loader by loader.
func (r *gatekeeperPolicyRecord) loaders() ([]loaderRun, error) {
	of := r.sources["v1"]
	policy := of.Repository + "/" + of.Group + "/" + of.Name
	var runs []loaderRun
	for _, e := range r.loader {
		if e.Msg == "started blocking" {
			runs = append(runs, loaderRun{})
		}
		// What a loader could not load at a poll is no line of its story. Before a start it is that start's write
		// that failed and was tried again, and it stays with the loader before, or with none.
		if e.Msg == "policy not loaded" {
			if len(runs) > 0 {
				runs[len(runs)-1].lines = append(runs[len(runs)-1].lines, e)
			}
			continue
		}
		if len(runs) == 0 {
			return nil, errors.New("the record does not show that the first loader blocked from its start: it said something else first")
		}
		run, event := &runs[len(runs)-1], ""
		run.lines, run.said = append(run.lines, e), append(run.said, e)
		switch e.Msg {
		case "started blocking", "admissions blocked":
			if e.Code != gatekeeperload.BlockedCode || e.Policy != policy {
				return nil, fmt.Errorf("the loader said %q with the code %q, of the policy %q", e.Msg, e.Code, e.Policy)
			}
		case "policy loaded":
			event = "loaded " + e.Revision
		case "policy refused":
			if event = "refused " + e.Revision; !strings.HasPrefix(e.Reason, "refused by Gatekeeper: ") {
				return nil, fmt.Errorf("the loader was refused %s for %q", e.Revision, e.Reason)
			}
		case "policy not confirmed in force":
			if event = "unconfirmed " + e.Revision; !strings.HasPrefix(e.Reason, unreported) {
				return nil, fmt.Errorf("the loader did not see %s confirmed for %q", e.Revision, e.Reason)
			}
		}
		if event == "" {
			continue
		}
		if e.Bundle == "" || e.Bundle != r.bundles[e.Revision] {
			return nil, fmt.Errorf("the loader said %q of %s as %s", e.Msg, e.Bundle, e.Revision)
		}
		if n := len(run.events); n == 0 || run.events[n-1] != event {
			run.events = append(run.events, event)
		}
	}
	return runs, nil
}

// blocksAfter: once a policy failed in the line i, the loader blocks and has said so: in the next line, for that
// reason, or in a line before, with no policy loaded since.
func (run loaderRun) blocksAfter(i int, reason string) bool {
	if i+1 < len(run.said) && run.said[i+1].Msg == "admissions blocked" && strings.HasPrefix(run.said[i+1].Reason, reason) {
		return true
	}
	for j := i - 1; j > 0 && run.said[j].Msg != "policy loaded"; j-- {
		if run.said[j].Msg == "admissions blocked" {
			return true
		}
	}
	return false
}

// last is the time of the last line the loader said.
func (run loaderRun) last() time.Time { return run.said[len(run.said)-1].Time }

// loaded is the time of the first line in which the loader loaded a policy.
func (run loaderRun) loaded() (at time.Time) {
	if i := slices.IndexFunc(run.said, func(e tsaEvent) bool { return e.Msg == "policy loaded" }); i >= 0 {
		at = run.said[i].Time
	}
	return at
}

// goesOn is when the loader first said, with no policy loaded yet, that it blocks for that reason: in the line
// in which it blocked, or, when it blocked already because its first request of the TSA had failed, in the line
// of what it could not load. The reason may be the first of several: the loader joins to it what else failed.
func (run loaderRun) goesOn(reason string) (at time.Time, said bool) {
	for _, e := range run.lines {
		if e.Msg == "policy loaded" {
			break
		}
		if (e.Msg == "admissions blocked" || e.Msg == "policy not loaded") && strings.HasPrefix(e.Reason, reason) {
			return e.Time, true
		}
	}
	return at, false
}

// startedOver: the policy was planted by hand after the loader before had said its last; and the next one's
// block was written over it after that, and no later than the line in which that loader said that it started
// blocking. So the plant is before that line too. The API server keeps the time of a write by the second, and a
// policy nobody wrote by hand has no such time: it is before every loader.
func startedOver(planted, block gatekeeperObject, before, started loaderRun) error {
	plant, start, back := planted.written(false), started.said[0].Time, block.written(true)
	if plant.Before(before.last().Truncate(time.Second)) {
		return errors.New("the record does not show that the policy was planted by hand after the loader before had said its last")
	}
	// The next rule refuses such a block as well: this one says what is missing.
	if back.IsZero() {
		return errors.New("the record does not show a block written under the loader's name")
	}
	if back.Before(plant) || back.After(start) {
		return fmt.Errorf("the block was written %s before the loader said that it started blocking, and %s after the policy was planted", start.Sub(back), back.Sub(plant))
	}
	return nil
}

// logged: the sidecar verified and activated the bundles the loader then loaded, and refused for its signature
// the one of another key that it was given while it ran. Each of the run's four loaders said first that it
// started blocking, and then loaded, was refused and did not see confirmed what the run had declared, in that
// order: none went back to a policy of before. Whenever a policy failed, the loader said that it blocks, or
// blocked already. The two loaders started over a planted policy wrote their block over it before they said
// that they started: one without the TSA, one with the TSA there and Gatekeeper's answer on the candidate held,
// and that one no later than it wrote the TSA's policy to the candidate.
func (r *gatekeeperPolicyRecord) logged() error {
	count := func(msg, revision, reason string) (n int) {
		for _, e := range r.sidecar {
			if e.Msg == msg && e.Revision == revision && e.Bundle == r.bundles[revision] && strings.HasPrefix(e.Reason, reason) {
				n++
			}
		}
		return n
	}
	for _, revision := range []string{"v1", "v2", "v4", "v5"} {
		if count("bundle activated", revision, "") == 0 {
			return fmt.Errorf("the sidecar did not activate %s", revision)
		}
	}
	if count("bundle refused", "v3", "ADM-UNSIGNED: ") == 0 || count("bundle activated", "v3", "") != 0 || count("bundle activated", "v0", "") != 0 {
		return errors.New("the bundle of another key was not refused for its signature")
	}
	runs, err := r.loaders()
	if err != nil {
		return err
	}
	if len(runs) != len(loaderEvents) {
		return fmt.Errorf("the record shows %d loaders that started blocking, not %d", len(runs), len(loaderEvents))
	}
	for n, run := range runs {
		if !slices.Equal(run.events, loaderEvents[n]) {
			return fmt.Errorf("loader %d loaded, was refused or did not see confirmed %q, not %q", n+1, run.events, loaderEvents[n])
		}
		for i, e := range run.said {
			if e.Msg == "policy refused" && !run.blocksAfter(i, "revision "+e.Revision+": refused by Gatekeeper: ") {
				return fmt.Errorf("the record does not show that the loader blocked once Gatekeeper refused %s", e.Revision)
			}
			if e.Msg == "policy not confirmed in force" && !run.blocksAfter(i, "revision "+e.Revision+": not confirmed in force: "+unreported) {
				return errors.New("the record does not show that the loader blocked for a policy that Gatekeeper did not confirm in force")
			}
		}
	}
	first, withoutTSA, refused, withTSA := runs[0], runs[1], runs[2], runs[3]
	// The first loader said why it blocks before it had a policy, and the one started without the TSA that the
	// TSA did not answer: each in its second line, so with no policy loaded before.
	if len(first.said) < 2 || first.said[1].Msg != "admissions blocked" {
		return errors.New("the record does not show that the first loader said why it blocks before it had a policy of the TSA")
	}
	if len(withoutTSA.said) < 2 || withoutTSA.said[1].Msg != "admissions blocked" || withoutTSA.said[1].Reason != unanswered {
		return errors.New("the record does not show a loader started without the TSA that said it blocks (" + unanswered + ") and loaded no policy until the TSA's")
	}
	if err := startedOver(r.planted, r.blocks["without-tsa"], first, withoutTSA); err != nil {
		return fmt.Errorf("without the TSA: %w", err)
	}
	// The TSA had no pod when that loader was started, and the sidecar of the one started afterwards activated v5
	// only once the block was written, and before the loader loaded v5.
	back := r.blocks["without-tsa"].written(true).Add(time.Second)
	if r.tsaGone == nil || len(r.tsaGone) != 0 || !slices.ContainsFunc(r.sidecar, func(e tsaEvent) bool {
		return e.Msg == "bundle activated" && e.Revision == "v5" && e.Bundle == r.bundles["v5"] && !e.Time.Before(back) && e.Time.Before(withoutTSA.loaded())
	}) {
		return errors.New("the record does not show that the TSA had no pod from the loader's start until its block was written, and was back before v5 was loaded")
	}
	// The last loader was started with the TSA there, over the planted policy too, and after the candidate was
	// changed by hand as well.
	if err := startedOver(r.plantedAgain, r.blocks["started-with-tsa"], refused, withTSA); err != nil {
		return fmt.Errorf("with the TSA there: %w", err)
	}
	if c := r.plantedCandidate.written(false); c.Before(refused.last().Truncate(time.Second)) || withTSA.said[0].Time.Before(c) {
		return errors.New("with the TSA there: the record does not show that the candidate was changed by hand between the end of one loader and the start of the next")
	}
	// Its block was written no later than v1 to the candidate: a loader that gave Gatekeeper the candidate first,
	// and blocked only once the wait for the answer was over, wrote the candidate a minute before its block. The
	// API server keeps the time of a write by the second: the order within one second is not in the record.
	if r.blocks["started-with-tsa"].written(true).After(r.pendingCandidate.written(true)) {
		return errors.New("with the TSA there: the record does not show the block of the start written no later, by the second, than v1 to the candidate")
	}
	// Its second line is that it blocks; and with no policy loaded yet it said that it goes on blocking because no
	// pod had reported the candidate: in that line, or, when its first request of the TSA had failed and it blocked
	// for that, in the line of what it could not load. Only after that was the TSA's policy written over the block,
	// and before the line in which the loader loaded it.
	pending, said := withTSA.goesOn(pendingV1)
	if len(withTSA.said) < 2 || withTSA.said[1].Msg != "admissions blocked" || !said {
		return errors.New("with the TSA there: the record does not show that the loader said it goes on blocking while no pod had reported the candidate (" + pendingV1 + ")")
	}
	if over := r.loadedAgain.written(true); over.Before(pending.Truncate(time.Second)) || over.After(withTSA.loaded()) {
		return errors.New("with the TSA there: the record does not show the TSA's policy written over the block after the loader said that it goes on blocking, and before it said that it loaded it")
	}
	return nil
}

// blocked: each time the loader held no policy of the TSA that Gatekeeper confirmed, the template in force
// was its block and nothing else, written under its name and reported by the webhook pods; and the block
// replaced a policy put in the template by hand, of which it kept no policy.
func (r *gatekeeperPolicyRecord) blocked() error {
	want, err := r.block()
	if err != nil {
		return err
	}
	v2 := r.templates["v2"].Metadata
	at := func(o gatekeeperObject, changes int64) bool {
		return o.Metadata.UID == v2.UID && o.Metadata.Generation == v2.Generation+changes
	}
	for name, changes := range blockTemplates {
		b, what := r.blocks[name], "template-"+name
		// The first block is the template as the loader made it; the others are changes of the one v2 was in.
		if b.Kind != want.Kind || b.Metadata.Name != want.Metadata.Name || b.Metadata.UID != v2.UID ||
			(changes == 0 && b.Metadata.Generation != 1) || (changes != 0 && !at(b, changes)) {
			return fmt.Errorf("%s is not the template in force at that point of the run", what)
		}
		if want.rego() == "" || !sameJSON(withoutDefaults(b.Spec), want.Spec) {
			return fmt.Errorf("%s: the template in force is not the loader's block: %s", what, b.rego())
		}
		for k, v := range want.Metadata.Annotations {
			if b.Metadata.Annotations[k] != v {
				return fmt.Errorf("%s: the template's %s is %q, not %q", what, k, b.Metadata.Annotations[k], v)
			}
		}
		if err := errors.Join(b.writtenByTheLoader(), b.taken()); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
	}
	// The planted policy: not the loader's and not the block, under v2's name, written by hand over the block of
	// before, and taken by Gatekeeper's webhook pods. The attempt of that stage shows that it opened admission.
	p := r.planted
	if !at(p, blockTemplates["without-tsa"]-1) || p.rego() != plantedRego || p.rego() == r.templates["v2"].rego() || p.rego() == want.rego() ||
		p.Metadata.Annotations[gatekeeperload.RevisionAnnotation] != "v2" || p.Metadata.Annotations[gatekeeperload.BundleAnnotation] != r.bundles["v2"] ||
		p.taken() != nil {
		return errors.New("the record does not show a policy that refuses nothing, put by hand in the template in force under v2's name and taken by Gatekeeper")
	}
	// The policies that replaced a block did so in one change: v5 the one written without the TSA, v1 the last.
	if !at(r.templates["v5"], blockTemplates["without-tsa"]+1) || !at(r.templates["v1"], blockTemplates["refused"]+1) {
		return errors.New("the record does not show the TSA's policy written right over the block")
	}
	// The same with the TSA there, where v1 was the policy in force: the planted policy is one change after v1
	// and the one before the block, under v1's name.
	again := blockTemplates["started-with-tsa"]
	if p := r.plantedAgain; !at(p, again-1) || p.rego() != plantedRego ||
		p.Metadata.Annotations[gatekeeperload.RevisionAnnotation] != "v1" || p.Metadata.Annotations[gatekeeperload.BundleAnnotation] != r.bundles["v1"] ||
		p.taken() != nil {
		return errors.New("the record does not show, with the TSA there, a policy that refuses nothing put by hand in the template in force under v1's name and taken by Gatekeeper")
	}
	// The candidate was changed by hand too, so that the TSA's policy written to it is a change Gatekeeper has to
	// report: it is the candidate v4 was refused in, with the planted policy, taken by Gatekeeper.
	c := r.plantedCandidate
	if c.Metadata.UID != r.candidate.Metadata.UID || c.rego() != plantedRego || c.taken() != nil {
		return errors.New("the record does not show the candidate changed by hand, and taken by Gatekeeper, before the loader was started with the TSA there")
	}
	// While that loader blocked, the candidate was v1 as the loader makes a candidate of it, one change after the
	// one by hand, written under the loader's name, and no pod had reported that change.
	made, err := gatekeeperload.Candidate(r.sources["v1"])
	if err != nil {
		return err
	}
	var v1 gatekeeperObject
	raw, _ := json.Marshal(made)
	if err := json.Unmarshal(raw, &v1); err != nil {
		return err
	}
	if q := r.pendingCandidate; q.Metadata.UID != c.Metadata.UID || q.Metadata.Generation != c.Metadata.Generation+1 || !sameJSON(withoutDefaults(q.Spec), v1.Spec) ||
		q.Metadata.Annotations[gatekeeperload.RevisionAnnotation] != "v1" || q.writtenByTheLoader() != nil ||
		slices.ContainsFunc(q.Status.ByPod, func(p gatekeeperReport) bool { return p.ObservedGeneration == q.Metadata.Generation }) {
		return errors.New("the record does not show v1 written to the candidate by the loader and reported by no pod while that loader blocked")
	}
	// Once Gatekeeper had taken the candidate, v1 was written over the block in one change, as it was before the
	// plant, under the loader's name, and Gatekeeper took it.
	if l := r.loadedAgain; !at(l, again+1) || !sameJSON(l.Spec, r.templates["v1"].Spec) || l.Metadata.Annotations[gatekeeperload.RevisionAnnotation] != "v1" ||
		l.Metadata.Annotations[gatekeeperload.BundleAnnotation] != r.bundles["v1"] || l.writtenByTheLoader() != nil || l.taken() != nil {
		return errors.New("the record does not show the TSA's policy written right over the block once Gatekeeper had taken it as a candidate")
	}
	return nil
}

// pinnedImages: the run used the TSA policy service and the Gatekeeper this repository pins.
func (r *gatekeeperPolicyRecord) pinnedImages() error {
	pins, err := readLines(repoPath("scripts/tools/pins.env"))
	if err != nil {
		return err
	}
	for name, image := range map[string]string{"TSA_POLICY_IMAGE": r.images.TSA, "GATEKEEPER_IMAGE": r.images.Gatekeeper} {
		if image == "" || !slices.Contains(pins, name+"="+image) {
			return fmt.Errorf("the run used %q, not the pinned %s", image, name)
		}
	}
	return nil
}

const loaderPermissions = `[
	{"apiGroups": ["templates.gatekeeper.sh"], "resources": ["constrainttemplates"], "resourceNames": ["tsafacisadmission", "tsafacisadmissioncandidate"], "verbs": ["patch", "create"]},
	{"apiGroups": ["constraints.gatekeeper.sh"], "resources": ["tsafacisadmission"], "resourceNames": ["tsa-facis-admission"], "verbs": ["patch", "create"]}]`

// otherFacts: the policy Gatekeeper refused was only ever a candidate, the policy changed with every pod
// in place, the loader's account is held to its objects and reads none of them, and the run made every check.
func (r *gatekeeperPolicyRecord) otherFacts() error {
	// A webhook pod reported an error on the candidate, and it is the one the loader was refused v4 for. Every
	// template of the record is held to another policy or to the block, so v4 was never the one in force.
	refused := slices.ContainsFunc(r.candidate.Status.ByPod, func(p gatekeeperReport) bool {
		return slices.Contains(p.Operations, "webhook") && len(p.Errors) > 0 && p.Errors[0].Message != "" && slices.ContainsFunc(r.loader, func(e tsaEvent) bool {
			return e.Msg == "policy refused" && e.Revision == "v4" && strings.Contains(e.Reason, p.Errors[0].Message)
		})
	})
	if c := r.candidate.Metadata; !refused || c.Name != "tsafacisadmissioncandidate" || c.UID == r.templates["v2"].Metadata.UID ||
		c.Annotations[gatekeeperload.BundleAnnotation] != r.bundles["v4"] || c.Annotations[gatekeeperload.RevisionAnnotation] != "v4" {
		return errors.New("the record does not show Gatekeeper refusing v4 as a candidate")
	}
	// v5 was written over v2, in one change and under the loader's name, and no pod had reported that change.
	v2, v5 := r.templates["v2"], r.templates["v5"]
	if u := r.unconfirmed; u.Metadata.UID != v2.Metadata.UID || u.Metadata.Generation != v2.Metadata.Generation+1 ||
		u.Metadata.Annotations[gatekeeperload.BundleAnnotation] != r.bundles["v5"] || u.Metadata.Annotations[gatekeeperload.RevisionAnnotation] != "v5" ||
		sameJSON(u.Spec, v2.Spec) || !sameJSON(u.Spec, v5.Spec) || u.writtenByTheLoader() != nil ||
		slices.ContainsFunc(u.Status.ByPod, func(p gatekeeperReport) bool { return p.ObservedGeneration == u.Metadata.Generation }) {
		return errors.New("the record does not show a policy in force that Gatekeeper had not confirmed")
	}
	var pods []struct{ Pod, UID string }
	if json.Unmarshal(r.pods["v1"], &pods) != nil || len(pods) < 5 || !sameJSON(r.pods["v1"], r.pods["v2"]) {
		return errors.New("the pods under v1 and v2 are not the same")
	}
	for _, report := range r.constraints[""].Status.ByPod {
		if slices.Contains(report.Operations, "webhook") && slices.ContainsFunc(pods, func(p struct{ Pod, UID string }) bool { return p.Pod == report.ID }) {
			return fmt.Errorf("the webhook pod %s was not replaced", report.ID)
		}
	}
	if err := r.pinnedImages(); err != nil {
		return err
	}
	if !sameJSON(r.permissions, json.RawMessage(loaderPermissions)) {
		return fmt.Errorf("the loader's account may %s", r.permissions)
	}
	checks := slices.Clone(r.checks)
	for _, want := range admissionChecks {
		i := slices.IndexFunc(checks, func(line string) bool { return strings.HasPrefix(line, "PASS  "+want) })
		if i < 0 {
			return fmt.Errorf("the run did not check %q", want)
		}
		checks = slices.Delete(checks, i, i+1)
	}
	if len(checks) != len(admissionRun)+1 {
		return fmt.Errorf("the verdict holds %d lines that are no check of this run", len(checks)-len(admissionRun)-1)
	}
	return nil
}

// withoutDefaults is a template's spec without the one value the API server adds to it, a constraint
// schema left empty. A schema that says anything stays, and then the spec is not the loader's.
func withoutDefaults(spec json.RawMessage) json.RawMessage {
	var s map[string]any
	if json.Unmarshal(spec, &s) != nil {
		return spec
	}
	crd, _ := s["crd"].(map[string]any)
	inner, _ := crd["spec"].(map[string]any)
	if !reflect.DeepEqual(inner["validation"], map[string]any{"legacySchema": false}) {
		return spec
	}
	delete(inner, "validation")
	raw, _ := json.Marshal(s)
	return raw
}

func sameJSON(a, b json.RawMessage) bool {
	var x, y any
	return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && reflect.DeepEqual(x, y)
}

// enforced: the run's attempts, all of them and in their order, each with the outcome its revision
// gives: a violating workload was denied by Gatekeeper, in the policy's words and for the TSA's own
// reasons, and every other was admitted. Under the block every workload the constraint selects was
// denied, under the revision none and for the block's one reason.
func (r *gatekeeperPolicyRecord) enforced() error {
	if len(r.attempts) != len(admissionRun) {
		return fmt.Errorf("the record holds %d attempts, not %d", len(r.attempts), len(admissionRun))
	}
	block, err := r.block()
	if err != nil {
		return err
	}
	for i, want := range admissionRun {
		a, what := r.attempts[i], fmt.Sprintf("attempt %d (%s, %s)", i+1, want.stage, want.name)
		unlabelled := slices.Contains(unlabelledAttempts, i)
		if a.Stage != want.stage || a.Case != want.name || a.Namespace != map[bool]string{true: "unlabelled", false: "admission-proof"}[unlabelled] {
			return fmt.Errorf("%s: the record holds %s, %s in %s", what, a.Stage, a.Case, a.Namespace)
		}
		if a.Admitted == nil || *a.Admitted != (want.refusedBy == "") {
			return fmt.Errorf("%s: not the outcome of that revision: %s", what, a.Message)
		}
		if want.refusedBy != "" {
			if err := a.deniedBy(want.refusedBy, want.reason()); err != nil {
				return fmt.Errorf("%s: %w", what, err)
			}
		}
		// A denial by the block is in the block's own words, whatever the workload.
		if want.refusedBy == noPolicy && !strings.Contains(block.rego(), `"`+strings.TrimPrefix(a.said(), "[tsa-facis-admission] ")+`"`) {
			return fmt.Errorf("%s: not denied in the words of the loader's block: %s", what, a.Message)
		}
		if err := a.decidedByTheTSA(want, unlabelled); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
	}
	return nil
}

func suffix(revision string) string { return " (policy facis/admission, revision " + revision + ")" }

// said is what Gatekeeper's webhook denied the request with, "" when it did not.
func (a admissionAttempt) said() string {
	_, said, _ := strings.Cut(a.Message, `admission webhook "validation.gatekeeper.sh" denied the request: `)
	return strings.TrimSpace(said)
}

// deniedBy: Gatekeeper's webhook denied it, by this policy's constraint and no other, for the one reason.
func (a admissionAttempt) deniedBy(revision, reason string) error {
	said := a.said()
	if said == "" || !strings.HasPrefix(said, "[tsa-facis-admission] "+reason+": ") || !strings.HasSuffix(said, suffix(revision)) || strings.Contains(said, "\n") {
		return fmt.Errorf("not denied by the policy of %s for %s: %s", revision, reason, a.Message)
	}
	return nil
}

// decidedByTheTSA: the TSA, asked about the same object, decided as Gatekeeper did and for the same
// reason, each naming its own revision; under the block, the TSA allowed what Gatekeeper denied. Where
// Gatekeeper was not asked, and under the policy put in the template by hand, the workload was admitted
// although the TSA refuses it, for the workload's own reason: that is what makes the attempt a control.
func (a admissionAttempt) decidedByTheTSA(want expectedAttempt, unlabelled bool) error {
	if want.tsa == "" {
		if a.TSA != nil {
			return errors.New("a decision of the TSA, where the run asks it for none")
		}
		return nil
	}
	if a.TSA == nil || a.TSA.Allow == nil || a.TSA.Revision != want.tsa {
		return fmt.Errorf("no decision of the TSA under %s", want.tsa)
	}
	if *a.TSA.Allow != (len(a.TSA.Violations) == 0) {
		return fmt.Errorf("the TSA decided %t with %q", *a.TSA.Allow, a.TSA.Violations)
	}
	if unlabelled || (want.otherwise() && want.refusedBy == "") {
		if len(a.TSA.Violations) != 1 || !strings.HasPrefix(a.TSA.Violations[0], admissionCases[want.name]+": ") ||
			!strings.HasSuffix(a.TSA.Violations[0], suffix(want.tsa)) {
			return fmt.Errorf("the TSA does not refuse it for %s under %s: %q", admissionCases[want.name], want.tsa, a.TSA.Violations)
		}
		return nil
	}
	if (*a.TSA.Allow != *a.Admitted) != want.otherwise() {
		return fmt.Errorf("the TSA decided %t with %q", *a.TSA.Allow, a.TSA.Violations)
	}
	if want.otherwise() {
		return nil
	}
	if want.refusedBy != "" && (len(a.TSA.Violations) != 1 ||
		!strings.Contains(a.Message, strings.TrimSuffix(a.TSA.Violations[0], suffix(want.tsa))+suffix(want.refusedBy))) {
		return fmt.Errorf("the TSA's reason is %q, Gatekeeper's %s", a.TSA.Violations, a.Message)
	}
	return nil
}

type gatekeeperPolicyRow struct {
	dryRun bool
	record *gatekeeperPolicyRecord
}

func registerGatekeeperPolicyRow(ctx *godog.ScenarioContext, dryRun bool) {
	g := &gatekeeperPolicyRow{dryRun: dryRun}
	step := func(text string, run func() error) {
		ctx.Step(exact(text), func() error {
			if g.dryRun {
				return godog.ErrSkip
			}
			return run()
		})
	}
	step("OPA Gatekeeper deployed together with the XFSC TSA Policy Service and a published Rego policy package", func() (err error) {
		g.record, err = readGatekeeperPolicyRecord(recordDir("BDD_GATEKEEPER_TSA_RECORD"))
		return err
	})
	step("a workload subject to that policy is submitted for admission", func() error {
		if !slices.ContainsFunc(g.record.attempts, func(a admissionAttempt) bool { return a.Stage == "v1" }) {
			return errors.New("the record holds no workload submitted under the loaded policy")
		}
		return nil
	})
	step("Gatekeeper loads the policy through the TSA Policy Service and enforces the decision AND a workload violating the policy is denied at admission.", func() error {
		return errors.Join(g.record.loadedThroughTheTSA(), g.record.enforced())
	})
}
