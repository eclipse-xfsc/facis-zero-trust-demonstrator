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
	// The policy only the TSA took, as Gatekeeper was asked about it, and the template in force after one it
	// took as a candidate and did not confirm: while that one waited, once a loader started without the TSA
	// had put the last confirmed one back, and after the TSA was back and the policy was taken back once more.
	candidate, unconfirmed, withoutTSA, givenBack gatekeeperObject
	// The signed bundle published as each revision, and what the bundle sidecar and the loader logged.
	bundles         map[string]string
	sidecar, loader []tsaEvent
	// The TSA's pods right before the loader was started without it, and once it was started again, after that
	// loader had put the policy back.
	tsaGone []struct{ Pod string }
	tsaBack []struct {
		Pod, UID string
		Created  time.Time
	}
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
	Time                          time.Time
	Msg, Bundle, Revision, Reason string
}

// admissionAttempt is one line of attempts.jsonl: a workload submitted to the API server, what the
// server answered, and the TSA's decision on the same object (null when it was not there to ask).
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

// expectedAttempt is what the run must have seen: the revision the TSA decided under, and the one
// Gatekeeper refused under, "" for a workload that was admitted.
type expectedAttempt struct{ stage, name, tsa, refusedBy string }

// otherwise: the TSA decided the other way, because the policy it had active was not the one in force.
func (e expectedAttempt) otherwise() bool {
	return e.stage == "not-confirmed" && e.name == "may-run-as-root"
}

// admissionRun is the run, attempt by attempt. v1 leaves running as root to the zone; v2 does not.
var admissionRun = []expectedAttempt{
	// The control: without the policy the same workload is admitted, so nothing else refuses it.
	{"before", "privileged", "", ""},
	{"v1", "compliant", "v1", ""}, {"v1", "may-run-as-root", "v1", ""},
	{"v1", "privileged", "v1", "v1"}, {"v1", "host-network", "v1", "v1"}, {"v1", "host-path", "v1", "v1"}, {"v1", "privileged-deployment", "v1", "v1"},
	// In a namespace without the admission label Gatekeeper is not asked.
	{"v1", "privileged", "v1", ""},
	{"v2", "compliant", "v2", ""},
	{"v2", "may-run-as-root", "v2", "v2"}, {"v2", "privileged", "v2", "v2"}, {"v2", "host-network", "v2", "v2"}, {"v2", "host-path", "v2", "v2"}, {"v2", "privileged-deployment", "v2", "v2"},
	// A bundle of another key is loaded by neither; without the TSA, and with a bundle only the TSA
	// takes, Gatekeeper keeps enforcing v2.
	{"other-key", "may-run-as-root", "v2", "v2"},
	{"tsa-gone", "compliant", "", ""}, {"tsa-gone", "privileged", "", "v2"},
	{"tsa-gone-by-hand", "privileged", "", "v2"},
	// v5 admits the first; Gatekeeper did not confirm it, so v2 is in force: put back by a loader started
	// without the TSA, which is not there to ask, and in force still once the TSA is back and says v5.
	{"restarted-without-tsa", "may-run-as-root", "", "v2"}, {"restarted-without-tsa", "compliant", "", ""}, {"restarted-without-tsa", "privileged", "", "v2"},
	{"not-confirmed", "may-run-as-root", "v5", "v2"}, {"not-confirmed", "compliant", "v5", ""}, {"not-confirmed", "privileged", "v5", "v2"},
	{"refused-by-gatekeeper", "compliant", "v4", ""}, {"refused-by-gatekeeper", "privileged", "v4", "v2"},
	{"new-loader", "privileged", "v4", "v2"},
	{"new-webhooks", "compliant", "v4", ""}, {"new-webhooks", "privileged", "v4", "v2"},
	{"rollback", "may-run-as-root", "v1", ""}, {"rollback", "privileged", "v1", "v1"},
	{"by-hand", "privileged", "v1", "v1"},
}

// admissionChecks are the run's checks that are not an attempt, by how their line starts.
var admissionChecks = []string{
	"v1: active in the TSA and enforced by both webhook pods", "v1: Gatekeeper's policy is the repository's, as the TSA holds it",
	"v2: active in the TSA and enforced by both webhook pods", "v2: Gatekeeper's policy is the repository's, as the TSA holds it",
	"v2: no pod of the TSA, the loader or Gatekeeper was replaced",
	"other-key: refused before the TSA (ADM-UNSIGNED: ",
	"tsa-gone: the loader is not ready, and Gatekeeper stays on v2", `tsa-gone: excludedNamespaces ["*"] was taken out again`, "tsa-gone: the TSA back",
	"stopped-half-way: v5 passed as a candidate and is written, no webhook pod has reported it, the template names v2 as the last one confirmed, and the loader is stopped",
	"restarted-without-tsa: with no TSA pod, the loader started anew found v2 as the last one confirmed and put it back, as both webhook pods report; it could not ask the TSA (" + unanswered + ") and is not ready",
	"not-confirmed: the TSA back with v5, it was not confirmed to the loader started anew either (" + unreported + ")", "not-confirmed: v2 declared again",
	"refused-by-gatekeeper: revision v4: refused by Gatekeeper: ", "refused-by-gatekeeper: a loader started anew", "refused-by-gatekeeper: both webhook pods replaced",
	"v1: declared again", "v1: Gatekeeper's policy is the repository's, as the TSA holds it",
	"by-hand: enforcementAction dryrun was put back to deny", `by-hand: excludedNamespaces ["*"] was taken out again`,
	"loader: its account changes its own templates and constraint, and nothing else",
}

// What the loader says when Gatekeeper's pods do not report a policy in time, and when the TSA is not there to ask.
const (
	unreported = "no report by Gatekeeper's webhook pods in time"
	unanswered = "the TSA policy service did not answer"
)

// The index of the attempt in the namespace without the label, the one whose outcome is not the TSA's.
const unlabelledAttempt = 7

func readGatekeeperPolicyRecord(dir string) (*gatekeeperPolicyRecord, error) {
	if dir == "" {
		return nil, errors.New("BDD_GATEKEEPER_TSA_RECORD names no record of scripts/verify-tsa-policy/admission.sh")
	}
	if err := passedRun(dir, "verify-tsa-admission"); err != nil {
		return nil, err
	}
	r := &gatekeeperPolicyRecord{sources: map[string]tsabundle.Source{}, templates: map[string]gatekeeperObject{},
		constraints: map[string]gatekeeperObject{}, bundles: map[string]string{}, pods: map[string]json.RawMessage{}}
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
	for _, revision := range []string{"v1", "v2"} {
		var s tsabundle.Source
		var t, c gatekeeperObject
		var pods json.RawMessage
		if err := errors.Join(read("source-"+revision+".json", &s), read("template-"+revision+".json", &t),
			read("constraint-"+revision+".json", &c), read("pods-"+revision+".json", &pods)); err != nil {
			return nil, err
		}
		r.sources[revision], r.templates[revision], r.constraints[revision], r.pods[revision] = s, t, c, pods
	}
	var left gatekeeperObject
	if err := errors.Join(read("environment.json", &r.images), read("constraint.json", &left), read("candidate-v4.json", &r.candidate), read("template-unconfirmed.json", &r.unconfirmed), read("template-without-tsa.json", &r.withoutTSA), read("template-given-back.json", &r.givenBack), read("tsa-pods-gone.json", &r.tsaGone), read("tsa-pods-back.json", &r.tsaBack), read("loader-permissions.json", &r.permissions)); err != nil {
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
// the policy the TSA served, and names the signed bundle it came from; the two are different policies.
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
	return errors.Join(r.logged(), r.otherFacts())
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

// names: the template says that the other one's policy was the last Gatekeeper confirmed.
func (o gatekeeperObject) names(other gatekeeperObject) bool {
	var last struct{ Bundle, Revision, Rego string }
	var spec struct{ Targets []struct{ Rego string } }
	return json.Unmarshal([]byte(o.Metadata.Annotations[gatekeeperload.ConfirmedAnnotation]), &last) == nil && json.Unmarshal(other.Spec, &spec) == nil &&
		len(spec.Targets) == 1 && last.Rego != "" && last.Rego == spec.Targets[0].Rego &&
		last.Bundle == other.Metadata.Annotations[gatekeeperload.BundleAnnotation] && last.Revision == other.Metadata.Annotations[gatekeeperload.RevisionAnnotation]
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

// logged: the sidecar verified and activated the bundles the loader then loaded, v1, v2 and v1 again,
// refused the one of another key for its signature, and the loader was refused the one only the TSA took.
func (r *gatekeeperPolicyRecord) logged() error {
	count := func(log []tsaEvent, msg, revision, reason string) (n int) {
		for _, e := range log {
			if e.Msg == msg && e.Revision == revision && e.Bundle == r.bundles[revision] && strings.HasPrefix(e.Reason, reason) {
				n++
			}
		}
		return n
	}
	for _, revision := range []string{"v1", "v2", "v4", "v5"} {
		if count(r.sidecar, "bundle activated", revision, "") == 0 {
			return fmt.Errorf("the sidecar did not activate %s", revision)
		}
	}
	if count(r.sidecar, "bundle refused", "v3", "ADM-UNSIGNED: ") == 0 || count(r.sidecar, "bundle activated", "v3", "") != 0 {
		return errors.New("the bundle of another key was not refused for its signature")
	}
	if count(r.loader, "policy refused", "v4", "refused by Gatekeeper: ") < 2 {
		return errors.New("Gatekeeper did not refuse v4 to the loader and to the one started after it")
	}
	// The loader that gave v5 up had found v2 on the cluster and loaded nothing itself: that line comes right before,
	// but for what it could not load at a poll.
	said := slices.DeleteFunc(slices.Clone(r.loader), func(e tsaEvent) bool { return e.Msg == "policy not loaded" })
	i := slices.IndexFunc(said, func(e tsaEvent) bool { return e.Msg == "policy not confirmed in force" })
	if count(r.loader, "policy not confirmed in force", "v5", unreported) != 1 || i < 1 || said[i-1].Msg != "last confirmed policy found" ||
		said[i-1].Revision != "v2" || said[i-1].Bundle != r.bundles["v2"] {
		return errors.New("the record does not show a policy that Gatekeeper did not confirm in force to a loader started anew")
	}
	// That loader was started without the TSA. The first thing it said after finding v2 on the cluster is that it could
	// not ask the TSA, and it says so only once v2 is back and reported to it: within ten seconds of finding it.
	// That it writes before it asks is not for this record to show: a request to a TSA with no pod may fail at
	// once or stay open. The loader's own test, with a TSA that holds the request, shows it.
	gaveUp := slices.IndexFunc(r.loader, func(e tsaEvent) bool { return e.Msg == "policy not confirmed in force" })
	found := gaveUp - 1
	for r.loader[found].Msg == "policy not loaded" {
		found--
	}
	if found+1 == gaveUp || r.loader[found+1].Reason != unanswered {
		return errors.New("the record does not show that the loader started anew could not ask the TSA")
	}
	var back time.Time
	for _, m := range r.withoutTSA.Metadata.ManagedFields {
		if m.Manager == "tsa-policy-loader" && m.Time.After(back) {
			back = m.Time
		}
	}
	// The API server keeps the time of a change by the second.
	if after := back.Sub(r.loader[found].Time.Truncate(time.Second)); after < 0 || after >= 10*time.Second {
		return fmt.Errorf("without the TSA, the last confirmed policy was put back %s after the loader found it", after)
	}
	// The TSA had no pod when the loader was started, and the one there is afterwards did not exist yet when the
	// policy was back.
	if r.tsaGone == nil || len(r.tsaGone) != 0 || len(r.tsaBack) != 1 || r.tsaBack[0].UID == "" || !r.tsaBack[0].Created.After(back) {
		return errors.New("the record does not show that the TSA had no pod from the loader's start until the last confirmed policy was back")
	}
	var loaded []string
	for _, e := range r.loader {
		if e.Msg != "policy loaded" {
			continue
		}
		if e.Bundle == "" || e.Bundle != r.bundles[e.Revision] {
			return fmt.Errorf("the loader loaded %s as %s", e.Bundle, e.Revision)
		}
		if len(loaded) == 0 || loaded[len(loaded)-1] != e.Revision {
			loaded = append(loaded, e.Revision)
		}
	}
	if !slices.Equal(loaded, []string{"v1", "v2", "v1"}) {
		return fmt.Errorf("the loader loaded %q", loaded)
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
	{"apiGroups": ["templates.gatekeeper.sh"], "resources": ["constrainttemplates"], "resourceNames": ["tsafacisadmission", "tsafacisadmissioncandidate"], "verbs": ["get", "patch", "create"]},
	{"apiGroups": ["constraints.gatekeeper.sh"], "resources": ["tsafacisadmission"], "resourceNames": ["tsa-facis-admission"], "verbs": ["patch", "create"]}]`

// otherFacts: the policy Gatekeeper refused was only ever a candidate, the policy changed with every pod
// in place, the loader's account is held to its objects, and the run made every check.
func (r *gatekeeperPolicyRecord) otherFacts() error {
	refused := slices.ContainsFunc(r.candidate.Status.ByPod, func(p gatekeeperReport) bool {
		return slices.Contains(p.Operations, "webhook") && len(p.Errors) > 0
	})
	if c := r.candidate.Metadata; !refused || c.Name != "tsafacisadmissioncandidate" || c.Annotations[gatekeeperload.BundleAnnotation] != r.bundles["v4"] {
		return errors.New("the record does not show Gatekeeper refusing v4 as a candidate")
	}
	// v5 was written over v2 and nobody had reported it when the first loader was stopped.
	v2 := r.templates["v2"]
	if u := r.unconfirmed; u.Metadata.UID != v2.Metadata.UID || u.Metadata.Generation != v2.Metadata.Generation+1 ||
		u.Metadata.Annotations[gatekeeperload.BundleAnnotation] != r.bundles["v5"] || sameJSON(u.Spec, v2.Spec) || u.taken() == nil || !u.names(v2) {
		return errors.New("the record does not show a policy in force that Gatekeeper had not confirmed")
	}
	// The next one, started without the TSA, put v2 back, and Gatekeeper's webhook pods report it in force.
	if w := r.withoutTSA; w.Metadata.UID != v2.Metadata.UID || w.Metadata.Generation != v2.Metadata.Generation+2 ||
		w.Metadata.Annotations[gatekeeperload.RevisionAnnotation] != "v2" || !sameJSON(w.Spec, v2.Spec) || !w.names(v2) || w.writtenByTheLoader() != nil || w.taken() != nil {
		return errors.New("without the TSA, a loader started anew did not put the last confirmed policy back")
	}
	// With the TSA back it wrote v5 and v2 again: four generations on, the policy is v2's once more.
	if b := r.givenBack; b.Metadata.UID != v2.Metadata.UID || b.Metadata.Generation != v2.Metadata.Generation+4 ||
		b.Metadata.Annotations[gatekeeperload.RevisionAnnotation] != "v2" || !sameJSON(b.Spec, v2.Spec) || b.writtenByTheLoader() != nil || b.taken() != nil {
		return errors.New("after a policy Gatekeeper did not confirm, the last one confirmed is not in force")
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
// reasons, and every other was admitted.
func (r *gatekeeperPolicyRecord) enforced() error {
	if len(r.attempts) != len(admissionRun) {
		return fmt.Errorf("the record holds %d attempts, not %d", len(r.attempts), len(admissionRun))
	}
	for i, want := range admissionRun {
		a, what := r.attempts[i], fmt.Sprintf("attempt %d (%s, %s)", i+1, want.stage, want.name)
		if a.Stage != want.stage || a.Case != want.name || (a.Namespace == "unlabelled") != (i == unlabelledAttempt) {
			return fmt.Errorf("%s: the record holds %s, %s in %s", what, a.Stage, a.Case, a.Namespace)
		}
		if a.Admitted == nil || *a.Admitted != (want.refusedBy == "") {
			return fmt.Errorf("%s: not the outcome of that revision: %s", what, a.Message)
		}
		if want.refusedBy != "" {
			if err := a.deniedBy(want.refusedBy, admissionCases[want.name]); err != nil {
				return fmt.Errorf("%s: %w", what, err)
			}
		}
		if err := a.decidedByTheTSA(want, i == unlabelledAttempt); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
	}
	return nil
}

func suffix(revision string) string { return " (policy facis/admission, revision " + revision + ")" }

// deniedBy: Gatekeeper's webhook denied it, by this policy's constraint and no other, for the one reason.
func (a admissionAttempt) deniedBy(revision, reason string) error {
	_, said, ok := strings.Cut(a.Message, `admission webhook "validation.gatekeeper.sh" denied the request: `)
	said = strings.TrimSpace(said)
	if !ok || !strings.HasPrefix(said, "[tsa-facis-admission] "+reason+": ") || !strings.HasSuffix(said, suffix(revision)) || strings.Contains(said, "\n") {
		return fmt.Errorf("not denied by the policy of %s for %s: %s", revision, reason, a.Message)
	}
	return nil
}

// decidedByTheTSA: the TSA, asked about the same object, decided as Gatekeeper did and for the same
// reason, each naming its own revision.
func (a admissionAttempt) decidedByTheTSA(want expectedAttempt, unlabelled bool) error {
	if want.tsa == "" {
		if a.TSA != nil {
			return errors.New("the TSA was not there to decide")
		}
		return nil
	}
	if a.TSA == nil || a.TSA.Allow == nil || a.TSA.Revision != want.tsa {
		return fmt.Errorf("no decision of the TSA under %s", want.tsa)
	}
	if *a.TSA.Allow != (len(a.TSA.Violations) == 0) || (!unlabelled && (*a.TSA.Allow != *a.Admitted) != want.otherwise()) {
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
