package bdd

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const gatekeeperPolicyRecordDir = "docs/evidences/gatekeeper-tsa-policy-kind-2026-12-30"

func decideGatekeeperPolicy(dir string) error {
	r, err := readGatekeeperPolicyRecord(dir)
	if err != nil {
		return err
	}
	if err := r.loadedThroughTheTSA(); err != nil {
		return err
	}
	return r.enforced()
}

// The committed record is accepted, and refused with each of the changes below, one at a time: an attempt
// with another outcome, stage, workload, namespace, reason or decision of the TSA, and the objects, logs and
// checks of the record made less than what the row rests on. A change that changes nothing of the record is a
// failure of this test. What a correct run can also leave, such as a line a loader says twice, is accepted.
func TestGatekeeperPolicyRecordDecider(t *testing.T) {
	if err := decideGatekeeperPolicy(repoPath(gatekeeperPolicyRecordDir)); err != nil {
		t.Fatal(err)
	}
	read := func() *gatekeeperPolicyRecord {
		r, err := readGatekeeperPolicyRecord(repoPath(gatekeeperPolicyRecordDir))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	changed := func(r *gatekeeperPolicyRecord, what string) {
		t.Helper()
		if reflect.DeepEqual(r, read()) {
			t.Errorf("%s: the change changes nothing of the record", what)
		}
	}
	// starts are the lines in which the run's loaders said that they started blocking, loader by loader.
	starts := func(r *gatekeeperPolicyRecord) (at []int) {
		for i, e := range r.loader {
			if e.Msg == "started blocking" {
				at = append(at, i)
			}
		}
		if len(at) != len(loaderEvents) {
			t.Fatalf("the loader's log holds %d starts, not %d", len(at), len(loaderEvents))
		}
		return at
	}
	// line is the first line from the line i on in which the loader said msg, for a reason that starts so.
	line := func(r *gatekeeperPolicyRecord, i int, msg, reason string) int {
		for ; i < len(r.loader); i++ {
			if r.loader[i].Msg == msg && strings.HasPrefix(r.loader[i].Reason, reason) {
				return i
			}
		}
		t.Fatalf("the loader's log holds no %q for %q", msg, reason)
		return -1
	}
	// startedWithoutTSA is the line in which the loader started without the TSA, over the planted policy, says
	// why it blocks. The first loader says the same when the TSA is not up yet.
	startedWithoutTSA := func(r *gatekeeperPolicyRecord) int { return line(r, starts(r)[1], "admissions blocked", "") }
	// shift moves the times of an object's writes, the loader's or everybody else's, by d.
	shift := func(o *gatekeeperObject, byTheLoader bool, d time.Duration) {
		for i, m := range o.Metadata.ManagedFields {
			if (m.Manager == "tsa-policy-loader") == byTheLoader {
				o.Metadata.ManagedFields[i].Time = m.Time.Add(d)
			}
		}
	}
	by := func(o *gatekeeperObject, from, to string) {
		for i, m := range o.Metadata.ManagedFields {
			if m.Manager == from || from == "" {
				o.Metadata.ManagedFields[i].Manager = to
			}
		}
	}
	reported := func(o *gatekeeperObject, d int64) {
		for i := range o.Status.ByPod {
			o.Status.ByPod[i].ObservedGeneration += d
		}
	}
	loadedV := func(r *gatekeeperPolicyRecord, at time.Time, revision string) tsaEvent {
		return tsaEvent{Time: at, Msg: "policy loaded", Bundle: r.bundles[revision], Revision: revision}
	}
	for i, want := range admissionRun {
		changes := map[string]func(*admissionAttempt){
			"with the other outcome": func(a *admissionAttempt) { *a.Admitted = !*a.Admitted },
			"without an outcome":     func(a *admissionAttempt) { a.Admitted = nil },
			"of another stage":       func(a *admissionAttempt) { a.Stage = "other" },
			"of another workload":    func(a *admissionAttempt) { a.Case = "other" },
			"in another namespace": func(a *admissionAttempt) {
				a.Namespace = map[bool]string{true: "admission-proof", false: "unlabelled"}[a.Namespace == "unlabelled"]
			},
			"in a third namespace": func(a *admissionAttempt) { a.Namespace = "default" },
		}
		if want.tsa != "" {
			changes["without the TSA's decision"] = func(a *admissionAttempt) { a.TSA = nil }
			changes["decided under another revision"] = func(a *admissionAttempt) { a.TSA.Revision = "v9" }
			changes["with the TSA deciding otherwise"] = func(a *admissionAttempt) { *a.TSA.Allow = !*a.TSA.Allow }
			changes["with the TSA deciding otherwise, and saying why"] = func(a *admissionAttempt) {
				if *a.TSA.Allow = !*a.TSA.Allow; *a.TSA.Allow {
					a.TSA.Violations = nil
				} else {
					a.TSA.Violations = []string{"ADM-PRIVILEGED: other" + suffix(want.tsa)}
				}
			}
		} else {
			changes["with a decision of the TSA, where the run asks it for none"] = func(a *admissionAttempt) { a.TSA = read().attempts[4].TSA }
		}
		// Admitted although the TSA refuses it: where Gatekeeper is not asked, and under the planted policy.
		if want.tsa != "" && (slices.Contains(unlabelledAttempts, i) || (want.otherwise() && want.refusedBy == "")) {
			changes["that the TSA refuses for another reason"] = func(a *admissionAttempt) { a.TSA.Violations[0] = "ADM-KIND: other" + suffix(want.tsa) }
			changes["that the TSA refuses under another revision's name"] = func(a *admissionAttempt) {
				a.TSA.Violations[0] = strings.Replace(a.TSA.Violations[0], suffix(want.tsa), suffix("v9"), 1)
			}
			changes["that the TSA refuses for two reasons"] = func(a *admissionAttempt) { a.TSA.Violations = append(a.TSA.Violations, a.TSA.Violations[0]) }
		}
		if want.refusedBy != "" {
			changes["refused under another revision"] = func(a *admissionAttempt) {
				a.Message = strings.ReplaceAll(a.Message, "revision "+want.refusedBy, "revision v9")
			}
			changes["refused by another constraint"] = func(a *admissionAttempt) {
				a.Message = strings.ReplaceAll(a.Message, "[tsa-facis-admission]", "[ztd-image-digest]")
			}
			changes["refused by something else"] = func(a *admissionAttempt) { a.Message = "pods is forbidden: exceeded quota" }
			changes["refused for another reason"] = func(a *admissionAttempt) {
				a.Message = strings.ReplaceAll(a.Message, want.reason(), "ADM-KIND")
			}
			changes["refused for two reasons"] = func(a *admissionAttempt) { a.Message += "\n[tsa-facis-admission] another" + suffix(want.refusedBy) }
			if want.tsa != "" && !want.otherwise() {
				changes["refused by the TSA for another reason"] = func(a *admissionAttempt) { a.TSA.Violations[0] = "ADM-KIND: other" + suffix(want.tsa) }
			}
		}
		if want.refusedBy == noPolicy {
			// A denial by the block counts as the block's only: not as an admission, not under a policy's revision,
			// not for a policy's reason, and not in other words.
			changes["admitted under the block"] = func(a *admissionAttempt) {
				*a.Admitted, a.Message = true, "pod/"+a.Case+" created"
			}
			changes["refused by the block under a policy's revision"] = func(a *admissionAttempt) {
				a.Message = strings.ReplaceAll(a.Message, "revision "+noPolicy, "revision v2")
			}
			changes["refused by the block for the workload's own reason"] = func(a *admissionAttempt) {
				a.Message = strings.ReplaceAll(a.Message, want.reason(), "ADM-PRIVILEGED")
			}
			changes["refused by the block in other words"] = func(a *admissionAttempt) {
				a.Message = strings.ReplaceAll(a.Message, "is in force", "was confirmed")
			}
			if want.otherwise() {
				changes["refused by the block and by the TSA"] = func(a *admissionAttempt) {
					*a.TSA.Allow, a.TSA.Violations = false, []string{"ADM-KIND: other" + suffix(want.tsa)}
				}
			}
		}
		if want.stage == "planted" || want.stage == "planted-with-tsa" {
			// The control: without an admission here, the planted policy is not shown to open anything.
			changes["refused by the block, so that the plant opened nothing"] = func(a *admissionAttempt) {
				*a.Admitted, a.Message = false, read().attempts[i+1].Message
			}
		}
		for what, do := range changes {
			r := read()
			do(&r.attempts[i])
			changed(r, what)
			if r.enforced() == nil {
				t.Errorf("accepted attempt %d (%s, %s) %s", i+1, want.stage, want.name, what)
			}
		}
		r := read()
		r.attempts = append(r.attempts[:i], r.attempts[i+1:]...)
		if r.enforced() == nil {
			t.Errorf("accepted without attempt %d (%s, %s)", i+1, want.stage, want.name)
		}
	}
	records := map[string]func(*gatekeeperPolicyRecord){
		"another policy on the cluster": func(r *gatekeeperPolicyRecord) {
			x := r.templates["v1"]
			x.Spec = json.RawMessage(strings.ReplaceAll(string(x.Spec), "ADM-PRIVILEGED", "ADM-OTHER"))
			r.templates["v1"] = x
		},
		"another policy in the TSA": func(r *gatekeeperPolicyRecord) {
			s := r.sources["v2"]
			s.Rego += "\n# changed"
			r.sources["v2"] = s
		},
		"other data in the TSA": func(r *gatekeeperPolicyRecord) {
			s := r.sources["v2"]
			s.Data = json.RawMessage(`{"bundle":{"revision":"v2"},"config":{}}`)
			r.sources["v2"] = s
		},
		"a template of another bundle": func(r *gatekeeperPolicyRecord) {
			r.templates["v1"].Metadata.Annotations["ztd.facis.io/tsa-bundle"] = r.sources["v2"].Bundle
		},
		"a template of another revision": func(r *gatekeeperPolicyRecord) {
			r.templates["v1"].Metadata.Annotations["ztd.facis.io/tsa-revision"] = "v2"
		},
		"a bundle without a digest": func(r *gatekeeperPolicyRecord) {
			s, x := r.sources["v1"], r.templates["v1"]
			s.Bundle = "registry/bundles:v1"
			x.Metadata.Annotations["ztd.facis.io/tsa-bundle"] = s.Bundle
			r.sources["v1"] = s
		},
		"one policy for both": func(r *gatekeeperPolicyRecord) {
			r.sources["v2"], r.templates["v2"] = r.sources["v1"], r.templates["v1"]
		},
		"a constraint that only warns": func(r *gatekeeperPolicyRecord) {
			c := r.constraints["v1"]
			c.Spec = json.RawMessage(strings.Replace(string(c.Spec), `"deny"`, `"warn"`, 1))
			r.constraints["v1"] = c
		},
		"a constraint that excludes every namespace": func(r *gatekeeperPolicyRecord) {
			c := r.constraints[""]
			c.Spec = json.RawMessage(strings.Replace(string(c.Spec), `"match": {`, `"match": {"excludedNamespaces": ["*"],`, 1))
			r.constraints[""] = c
		},
		"a constraint one webhook pod enforces": func(r *gatekeeperPolicyRecord) {
			for i, p := range r.constraints["v2"].Status.ByPod {
				if slices.Contains(p.Operations, "webhook") {
					r.constraints["v2"].Status.ByPod[i].Operations = nil
					return
				}
			}
		},
		"a constraint Gatekeeper reported before its last change": func(r *gatekeeperPolicyRecord) {
			c := r.constraints["v1"]
			c.Metadata.Generation++
			r.constraints["v1"] = c
		},
		"a template somebody else wrote": func(r *gatekeeperPolicyRecord) {
			for i := range r.templates["v1"].Metadata.ManagedFields {
				r.templates["v1"].Metadata.ManagedFields[i].Manager = "kubectl"
			}
		},
		"a template nobody is known to have written": func(r *gatekeeperPolicyRecord) {
			x := r.templates["v2"]
			x.Metadata.ManagedFields = nil
			r.templates["v2"] = x
		},
		"a template a webhook pod reported an error on": func(r *gatekeeperPolicyRecord) {
			for i := range r.templates["v1"].Status.ByPod {
				r.templates["v1"].Status.ByPod[i].Errors = []struct{ Message string }{{"refused"}}
			}
		},
		"bundles that were not published": func(r *gatekeeperPolicyRecord) { r.bundles["v1"] = r.bundles["v3"] },
		"no log of the loader":            func(r *gatekeeperPolicyRecord) { r.loader = nil },
		"no log of the sidecar":           func(r *gatekeeperPolicyRecord) { r.sidecar = nil },
		"a loader that loaded v4": func(r *gatekeeperPolicyRecord) {
			r.loader = append(r.loader, tsaEvent{Msg: "policy loaded", Bundle: r.bundles["v4"], Revision: "v4"})
		},
		"a last loader that never loaded v1": func(r *gatekeeperPolicyRecord) {
			from := starts(r)[3]
			r.loader = append(r.loader[:from:from], slices.DeleteFunc(slices.Clone(r.loader[from:]), func(e tsaEvent) bool { return e.Msg == "policy loaded" })...)
		},
		"a loader that went back to v2 once v4 was refused": func(r *gatekeeperPolicyRecord) {
			i := line(r, starts(r)[1], "admissions blocked", "revision v4: ") + 1
			r.loader = slices.Insert(r.loader, i, loadedV(r, r.loader[i-1].Time, "v2"))
		},
		"a loader started anew that loaded v2 before it was refused v4": func(r *gatekeeperPolicyRecord) {
			i := starts(r)[2] + 1
			r.loader = slices.Insert(r.loader, i, loadedV(r, r.loader[i-1].Time, "v2"))
		},
		"v1 written two changes after the block": func(r *gatekeeperPolicyRecord) {
			x := r.templates["v1"]
			x.Metadata.Generation++
			reported(&x, 1)
			r.templates["v1"] = x
		},
		"a template whose reports are of another template": func(r *gatekeeperPolicyRecord) {
			for i := range r.templates["v1"].Status.ByPod {
				r.templates["v1"].Status.ByPod[i].TemplateUID = "0"
			}
		},
		"a constraint the webhook pods do not enforce": func(r *gatekeeperPolicyRecord) {
			for i := range r.constraints["v2"].Status.ByPod {
				r.constraints["v2"].Status.ByPod[i].Enforced = false
			}
		},
		"a loader that never loaded v5": func(r *gatekeeperPolicyRecord) {
			r.loader = slices.DeleteFunc(r.loader, func(e tsaEvent) bool { return e.Msg == "policy loaded" && e.Revision == "v5" })
		},
		"the other key's bundle activated": func(r *gatekeeperPolicyRecord) {
			r.sidecar = append(r.sidecar, tsaEvent{Msg: "bundle activated", Bundle: r.bundles["v3"], Revision: "v3"})
		},
		"the other key's first bundle activated": func(r *gatekeeperPolicyRecord) {
			r.sidecar = append(r.sidecar, tsaEvent{Msg: "bundle activated", Bundle: r.bundles["v0"], Revision: "v0"})
		},
		"the other key's bundle refused by the registry": func(r *gatekeeperPolicyRecord) {
			for i := range r.sidecar {
				r.sidecar[i].Reason = strings.Replace(r.sidecar[i].Reason, "ADM-UNSIGNED", "ADM-REGISTRY", 1)
			}
		},
		"a candidate Gatekeeper took": func(r *gatekeeperPolicyRecord) {
			for i := range r.candidate.Status.ByPod {
				r.candidate.Status.ByPod[i].Errors = nil
			}
		},
		"a candidate refused for something the loader did not say": func(r *gatekeeperPolicyRecord) {
			for i, p := range r.candidate.Status.ByPod {
				if len(p.Errors) > 0 {
					r.candidate.Status.ByPod[i].Errors = []struct{ Message string }{{"another error"}}
				}
			}
		},
		"a candidate of another revision": func(r *gatekeeperPolicyRecord) {
			r.candidate.Metadata.Annotations["ztd.facis.io/tsa-revision"] = "v2"
		},
		"the refused policy in the template in force": func(r *gatekeeperPolicyRecord) {
			r.candidate.Metadata.UID = r.templates["v2"].Metadata.UID
		},
		"the refused policy in force, and no block": func(r *gatekeeperPolicyRecord) {
			x := r.blocks["refused"]
			x.Spec, x.Metadata.Annotations = r.candidate.Spec, r.candidate.Metadata.Annotations
			r.blocks["refused"] = x
		},
		"no policy left unconfirmed": func(r *gatekeeperPolicyRecord) {
			r.loader = slices.DeleteFunc(r.loader, func(e tsaEvent) bool { return e.Msg == "policy not confirmed in force" })
		},
		"a policy left unconfirmed once more before the loader said that it blocks": func(r *gatekeeperPolicyRecord) {
			i := slices.IndexFunc(r.loader, func(e tsaEvent) bool { return e.Msg == "policy not confirmed in force" })
			r.loader = slices.Insert(r.loader, i, r.loader[i])
		},
		"a policy the API refused": func(r *gatekeeperPolicyRecord) {
			for i, e := range r.loader {
				if e.Msg == "policy not confirmed in force" {
					r.loader[i].Reason = "the Kubernetes API answered 403: forbidden"
				}
			}
		},
		"no block after the policy left unconfirmed": func(r *gatekeeperPolicyRecord) {
			r.loader = slices.DeleteFunc(r.loader, func(e tsaEvent) bool {
				return e.Msg == "admissions blocked" && strings.HasPrefix(e.Reason, "revision v5: ")
			})
		},
		"no block after one refusal by Gatekeeper": func(r *gatekeeperPolicyRecord) {
			i := line(r, 0, "admissions blocked", "revision v4: ")
			r.loader = slices.Delete(r.loader, i, i+1)
		},
		"no block after the refusal of the loader started anew": func(r *gatekeeperPolicyRecord) {
			i := line(r, starts(r)[2], "admissions blocked", "revision v4: ")
			r.loader = slices.Delete(r.loader, i, i+1)
		},
		"a first loader that did not say why it blocks": func(r *gatekeeperPolicyRecord) {
			i := line(r, 0, "admissions blocked", "")
			r.loader = slices.Delete(r.loader, i, i+1)
		},
		"a block after a refusal, for another reason": func(r *gatekeeperPolicyRecord) {
			r.loader[line(r, 0, "admissions blocked", "revision v4: ")].Reason = unanswered
		},
		"a block after the policy left unconfirmed, for another reason": func(r *gatekeeperPolicyRecord) {
			r.loader[line(r, 0, "admissions blocked", "revision v5: ")].Reason = unanswered
		},
		"a block after a refusal, with another code": func(r *gatekeeperPolicyRecord) {
			for i, e := range r.loader {
				if e.Msg == "admissions blocked" && strings.HasPrefix(e.Reason, "revision v4: ") {
					r.loader[i].Code = "ADM-KIND"
				}
			}
		},
		"a loader that had a policy before it blocked": func(r *gatekeeperPolicyRecord) {
			r.loader = append([]tsaEvent{{Msg: "policy loaded", Bundle: r.bundles["v1"], Revision: "v1"}}, r.loader...)
		},
		"a block of another policy at the start":   func(r *gatekeeperPolicyRecord) { r.loader[0].Policy = "policies/facis/other" },
		"the loader stopped before v5 was written": func(r *gatekeeperPolicyRecord) { r.unconfirmed = r.templates["v2"] },
		"the loader stopped once v5 was reported": func(r *gatekeeperPolicyRecord) {
			for i := range r.unconfirmed.Status.ByPod {
				r.unconfirmed.Status.ByPod[i].ObservedGeneration = r.unconfirmed.Metadata.Generation
			}
		},
		"v5 reported by the audit pod alone": func(r *gatekeeperPolicyRecord) {
			for i, p := range r.unconfirmed.Status.ByPod {
				if !slices.Contains(p.Operations, "webhook") {
					r.unconfirmed.Status.ByPod[i].ObservedGeneration = r.unconfirmed.Metadata.Generation
				}
			}
		},
		"the unconfirmed policy two changes after v2": func(r *gatekeeperPolicyRecord) { r.unconfirmed.Metadata.Generation++ },
		"an unconfirmed policy that is not v5's": func(r *gatekeeperPolicyRecord) {
			r.unconfirmed.Spec = json.RawMessage(strings.ReplaceAll(string(r.unconfirmed.Spec), "ADM-PRIVILEGED", "ADM-OTHER"))
		},
		"an unconfirmed policy named v2": func(r *gatekeeperPolicyRecord) {
			r.unconfirmed.Metadata.Annotations["ztd.facis.io/tsa-revision"] = "v2"
		},
		"an unconfirmed policy written by hand": func(r *gatekeeperPolicyRecord) {
			for i := range r.unconfirmed.Metadata.ManagedFields {
				r.unconfirmed.Metadata.ManagedFields[i].Manager = "kubectl-edit"
			}
		},
		// The planted policy, and the loader started over it without the TSA.
		"the planted policy left in force without the TSA": func(r *gatekeeperPolicyRecord) { r.blocks["without-tsa"] = r.planted },
		"the planted Rego in the template without the TSA": func(r *gatekeeperPolicyRecord) {
			x := r.blocks["without-tsa"]
			x.Spec = r.planted.Spec
			r.blocks["without-tsa"] = x
		},
		"the planted Rego beside the block without the TSA": func(r *gatekeeperPolicyRecord) {
			x := r.blocks["without-tsa"]
			x.Spec = json.RawMessage(strings.Replace(string(x.Spec), `"targets": [`, `"targets": [{"target": "admission.k8s.gatekeeper.sh", "rego": "package facis.admission\n\nviolation[{\"msg\": \"never\"}] { false }\n"},`, 1))
			r.blocks["without-tsa"] = x
		},
		"v2 put back without the TSA": func(r *gatekeeperPolicyRecord) {
			x := r.blocks["without-tsa"]
			x.Spec, x.Metadata.Annotations = r.templates["v2"].Spec, r.templates["v2"].Metadata.Annotations
			r.blocks["without-tsa"] = x
		},
		"a planted policy that is the loader's v2": func(r *gatekeeperPolicyRecord) { r.planted.Spec = r.templates["v2"].Spec },
		"a planted policy that is the block":       func(r *gatekeeperPolicyRecord) { r.planted.Spec = r.blocks["not-confirmed"].Spec },
		"a planted policy that refuses something": func(r *gatekeeperPolicyRecord) {
			r.planted.Spec = json.RawMessage(strings.Replace(string(r.planted.Spec), "{ false }", "{ true }", 1))
		},
		"a planted policy not named v2": func(r *gatekeeperPolicyRecord) {
			r.planted.Metadata.Annotations["ztd.facis.io/tsa-revision"] = "none"
		},
		"a planted policy of another bundle": func(r *gatekeeperPolicyRecord) {
			r.planted.Metadata.Annotations["ztd.facis.io/tsa-bundle"] = r.bundles["v1"]
		},
		"a planted policy the loader wrote": func(r *gatekeeperPolicyRecord) {
			for i := range r.planted.Metadata.ManagedFields {
				if r.planted.Metadata.ManagedFields[i].Manager == "kubectl-patch" {
					r.planted.Metadata.ManagedFields[i].Manager = "tsa-policy-loader"
				}
			}
		},
		"a planted policy Gatekeeper did not report": func(r *gatekeeperPolicyRecord) {
			for i := range r.planted.Status.ByPod {
				r.planted.Status.ByPod[i].ObservedGeneration--
			}
		},
		"a planted policy that is not the change before the block": func(r *gatekeeperPolicyRecord) { r.planted.Metadata.Generation-- },
		"a policy planted before the loader blocked for v5": func(r *gatekeeperPolicyRecord) {
			for i := range r.planted.Metadata.ManagedFields {
				if r.planted.Metadata.ManagedFields[i].Manager == "kubectl-patch" {
					r.planted.Metadata.ManagedFields[i].Time = r.planted.Metadata.ManagedFields[i].Time.Add(-time.Minute)
				}
			}
		},
		"a policy planted after the loader was started": func(r *gatekeeperPolicyRecord) {
			for i := range r.planted.Metadata.ManagedFields {
				if r.planted.Metadata.ManagedFields[i].Manager == "kubectl-patch" {
					r.planted.Metadata.ManagedFields[i].Time = r.planted.Metadata.ManagedFields[i].Time.Add(time.Minute)
				}
			}
		},
		"a policy loaded by the loader started without the TSA": func(r *gatekeeperPolicyRecord) {
			i := startedWithoutTSA(r) + 1
			r.loader = slices.Insert(r.loader, i, tsaEvent{Time: r.loader[i].Time, Msg: "policy loaded", Bundle: r.bundles["v2"], Revision: "v2"})
		},
		"a policy loaded right before the loader started without the TSA says it blocks": func(r *gatekeeperPolicyRecord) {
			i := startedWithoutTSA(r)
			r.loader = slices.Insert(r.loader, i, tsaEvent{Time: r.loader[i].Time, Msg: "policy loaded", Bundle: r.bundles["v2"], Revision: "v2"})
		},
		"a loader started without the TSA that does not say it blocks": func(r *gatekeeperPolicyRecord) {
			i := startedWithoutTSA(r)
			r.loader = slices.Delete(r.loader, i, i+1)
		},
		"a loader started without the TSA that blocks for another reason": func(r *gatekeeperPolicyRecord) {
			r.loader[startedWithoutTSA(r)].Reason = "the TSA policy service answered 503"
		},
		"a loader started without the TSA that blocks for a longer reason": func(r *gatekeeperPolicyRecord) {
			r.loader[startedWithoutTSA(r)].Reason += ", and then it did"
		},
		"a loader started without the TSA that blocks with another code": func(r *gatekeeperPolicyRecord) {
			r.loader[startedWithoutTSA(r)].Code = "ADM-KIND"
		},
		"a loader started without the TSA that blocks with no code": func(r *gatekeeperPolicyRecord) {
			r.loader[startedWithoutTSA(r)].Code = ""
		},
		"a loader started without the TSA that only could not load": func(r *gatekeeperPolicyRecord) {
			r.loader[startedWithoutTSA(r)].Msg = "policy not loaded"
		},
		// The same with the TSA there: the planted policy, the candidate changed by hand, the candidate while the
		// loader blocked, and v1 over the block.
		"with the TSA there, a planted policy that is the loader's v1": func(r *gatekeeperPolicyRecord) { r.plantedAgain.Spec = r.templates["v1"].Spec },
		"with the TSA there, a planted policy that refuses something": func(r *gatekeeperPolicyRecord) {
			r.plantedAgain.Spec = json.RawMessage(strings.Replace(string(r.plantedAgain.Spec), "{ false }", "{ true }", 1))
		},
		"with the TSA there, a planted policy not named v1": func(r *gatekeeperPolicyRecord) {
			r.plantedAgain.Metadata.Annotations["ztd.facis.io/tsa-revision"] = "none"
		},
		"with the TSA there, a planted policy of another bundle": func(r *gatekeeperPolicyRecord) {
			r.plantedAgain.Metadata.Annotations["ztd.facis.io/tsa-bundle"] = r.bundles["v2"]
		},
		"with the TSA there, a planted policy the loader wrote":          func(r *gatekeeperPolicyRecord) { by(&r.plantedAgain, "kubectl-patch", "tsa-policy-loader") },
		"with the TSA there, a planted policy Gatekeeper did not report": func(r *gatekeeperPolicyRecord) { reported(&r.plantedAgain, -1) },
		"with the TSA there, a planted policy that is not the change before the block": func(r *gatekeeperPolicyRecord) {
			r.plantedAgain.Metadata.Generation--
			reported(&r.plantedAgain, -1)
		},
		"another template in the candidate's place, changed by hand and then written by the loader": func(r *gatekeeperPolicyRecord) {
			for _, o := range []*gatekeeperObject{&r.plantedCandidate, &r.pendingCandidate} {
				o.Metadata.UID = "0"
				for i := range o.Status.ByPod {
					o.Status.ByPod[i].TemplateUID = "0"
				}
			}
		},
		"v1 over the block of the start, written by hand as well": func(r *gatekeeperPolicyRecord) {
			for _, m := range r.loadedAgain.Metadata.ManagedFields {
				if m.Manager == "tsa-policy-loader" && m.FieldsV1["f:spec"] != nil {
					m.Manager = "kubectl-edit"
					r.loadedAgain.Metadata.ManagedFields = append(r.loadedAgain.Metadata.ManagedFields, m)
					return
				}
			}
		},
		"a loader started without the TSA whose second line is not that it blocks": func(r *gatekeeperPolicyRecord) {
			r.loader[startedWithoutTSA(r)].Msg = "noted"
		},
		"a loader started with the TSA there whose second line is not that it blocks": func(r *gatekeeperPolicyRecord) {
			r.loader[line(r, starts(r)[3], "admissions blocked", "")].Msg = "noted"
		},
		"a policy refused to the loader, and not by Gatekeeper": func(r *gatekeeperPolicyRecord) {
			r.loader[line(r, 0, "policy refused", "")].Reason = "refused by the TSA policy service"
		},
		"a policy the loader loaded as another bundle": func(r *gatekeeperPolicyRecord) {
			r.loader[line(r, 0, "policy loaded", "")].Bundle = r.bundles["v2"]
		},
		"a policy the loader loaded without naming its bundle": func(r *gatekeeperPolicyRecord) {
			r.loader[line(r, 0, "policy loaded", "")].Bundle = ""
		},
		"a TSA that activated v5 only after the loader said that it loaded it": func(r *gatekeeperPolicyRecord) {
			start := starts(r)[1]
			loaded := r.loader[line(r, start, "policy loaded", "")].Time
			for i, e := range r.sidecar {
				if e.Revision == "v5" && e.Time.After(r.loader[start].Time) {
					r.sidecar[i].Time = loaded.Add(time.Second)
				}
			}
		},
		"a candidate left as the loader wrote it":                    func(r *gatekeeperPolicyRecord) { r.plantedCandidate.Spec = r.pendingCandidate.Spec },
		"another template changed by hand in the candidate's place":  func(r *gatekeeperPolicyRecord) { r.plantedCandidate.Metadata.UID = "0" },
		"a candidate changed by hand that Gatekeeper did not report": func(r *gatekeeperPolicyRecord) { reported(&r.plantedCandidate, -1) },
		"a candidate the loader changed, and nobody by hand": func(r *gatekeeperPolicyRecord) {
			by(&r.plantedCandidate, "kubectl-patch", "tsa-policy-loader")
		},
		"a candidate with v1 that a pod reported while the loader blocked": func(r *gatekeeperPolicyRecord) {
			r.pendingCandidate.Status.ByPod = append(r.pendingCandidate.Status.ByPod, gatekeeperReport{ObservedGeneration: r.pendingCandidate.Metadata.Generation})
		},
		"a candidate with v1 two changes after the one by hand": func(r *gatekeeperPolicyRecord) { r.pendingCandidate.Metadata.Generation++ },
		"a candidate that is not v1's while the loader blocked": func(r *gatekeeperPolicyRecord) {
			r.pendingCandidate.Spec = json.RawMessage(strings.ReplaceAll(string(r.pendingCandidate.Spec), "ADM-PRIVILEGED", "ADM-OTHER"))
		},
		"a candidate named v2 while the loader blocked": func(r *gatekeeperPolicyRecord) {
			r.pendingCandidate.Metadata.Annotations["ztd.facis.io/tsa-revision"] = "v2"
		},
		"a candidate written by hand while the loader blocked":         func(r *gatekeeperPolicyRecord) { by(&r.pendingCandidate, "", "kubectl-edit") },
		"another template than the candidate while the loader blocked": func(r *gatekeeperPolicyRecord) { r.pendingCandidate.Metadata.UID = "0" },
		"v1 written two changes after the block of the start": func(r *gatekeeperPolicyRecord) {
			r.loadedAgain.Metadata.Generation++
			reported(&r.loadedAgain, 1)
		},
		"another policy than v1 written over the block of the start": func(r *gatekeeperPolicyRecord) {
			r.loadedAgain.Spec = json.RawMessage(strings.ReplaceAll(string(r.loadedAgain.Spec), "ADM-PRIVILEGED", "ADM-OTHER"))
		},
		"a policy named v2 written over the block of the start": func(r *gatekeeperPolicyRecord) {
			r.loadedAgain.Metadata.Annotations["ztd.facis.io/tsa-revision"] = "v2"
		},
		"a policy of another bundle written over the block of the start": func(r *gatekeeperPolicyRecord) {
			r.loadedAgain.Metadata.Annotations["ztd.facis.io/tsa-bundle"] = r.bundles["v2"]
		},
		"a policy written by hand over the block of the start": func(r *gatekeeperPolicyRecord) { by(&r.loadedAgain, "", "kubectl-edit") },
		"a policy over the block of the start that a webhook pod reported an error on": func(r *gatekeeperPolicyRecord) {
			for i := range r.loadedAgain.Status.ByPod {
				r.loadedAgain.Status.ByPod[i].Errors = []struct{ Message string }{{"refused"}}
			}
		},
		"a loader started with the TSA there that does not say why it goes on blocking": func(r *gatekeeperPolicyRecord) {
			i := line(r, starts(r)[3], "admissions blocked", "")
			r.loader = slices.Delete(r.loader, i, i+1)
		},
		"a loader started with the TSA there that goes on blocking for another reason": func(r *gatekeeperPolicyRecord) {
			for i := starts(r)[3]; i < len(r.loader); i++ {
				if r.loader[i].Reason == pendingV1 {
					r.loader[i].Reason = unanswered
				}
			}
		},
		"a loader started with the TSA there that said why it goes on blocking only once it had loaded v1": func(r *gatekeeperPolicyRecord) {
			from := starts(r)[3]
			said := r.loader[line(r, from, "policy not loaded", pendingV1)]
			said.Time = r.loadedAgain.written(true)
			r.loader = append(r.loader[:from:from], slices.DeleteFunc(slices.Clone(r.loader[from:]), func(e tsaEvent) bool { return e.Msg == "policy not loaded" })...)
			r.loader[line(r, from, "admissions blocked", "")].Reason = unanswered
			r.loader = slices.Insert(r.loader, line(r, from, "policy loaded", "")+1, said)
		},
		"v1 in the candidate while the loader blocked, written by hand as well": func(r *gatekeeperPolicyRecord) {
			for _, m := range r.pendingCandidate.Metadata.ManagedFields {
				if m.Manager == "tsa-policy-loader" && m.FieldsV1["f:spec"] != nil {
					m.Manager = "kubectl-edit"
					r.pendingCandidate.Metadata.ManagedFields = append(r.pendingCandidate.Metadata.ManagedFields, m)
					return
				}
			}
		},
		"v1 written to the candidate a second before the block of the start": func(r *gatekeeperPolicyRecord) {
			shift(&r.pendingCandidate, true, -(r.pendingCandidate.written(true).Sub(r.blocks["started-with-tsa"].written(true)) + time.Second))
		},
		"a fifth loader": func(r *gatekeeperPolicyRecord) {
			one := r.loader[starts(r)[3]]
			one.Time = r.loader[len(r.loader)-1].Time.Add(time.Second)
			r.loader = append(r.loader, one)
		},
		"a policy loaded by the loader started with the TSA there before it said that it goes on blocking": func(r *gatekeeperPolicyRecord) {
			i := starts(r)[3] + 1
			r.loader = slices.Insert(r.loader, i, loadedV(r, r.loader[i-1].Time, "v1"))
		},
		"v1 written over the block of the start before the loader said that it goes on blocking": func(r *gatekeeperPolicyRecord) {
			said := r.loader[line(r, starts(r)[3], "admissions blocked", "")].Time
			shift(&r.loadedAgain, true, -(r.loadedAgain.written(true).Sub(said) + 2*time.Second))
		},
		"v1 written over the block of the start after the loader said that it loaded it": func(r *gatekeeperPolicyRecord) {
			shift(&r.loadedAgain, true, 2*time.Minute)
		},
		"no list of the TSA's pods before the loader was started": func(r *gatekeeperPolicyRecord) { r.tsaGone = nil },
		"a TSA pod there when the loader was started": func(r *gatekeeperPolicyRecord) {
			r.tsaGone = append(r.tsaGone, struct{ Pod string }{"tsa-policy-engine-0"})
		},
		"a TSA that was not back before v5 was loaded": func(r *gatekeeperPolicyRecord) {
			started := r.loader[startedWithoutTSA(r)].Time
			r.sidecar = slices.DeleteFunc(r.sidecar, func(e tsaEvent) bool { return e.Revision == "v5" && e.Time.After(started) })
		},
		"a TSA that was back in the second the block was written": func(r *gatekeeperPolicyRecord) {
			started, written := r.loader[startedWithoutTSA(r)].Time, r.blocks["without-tsa"].written(true)
			for i, e := range r.sidecar {
				if e.Revision == "v5" && e.Time.After(started) {
					r.sidecar[i].Time = written.Add(time.Second - time.Millisecond)
				}
			}
		},
		"v5 written two changes after the block": func(r *gatekeeperPolicyRecord) {
			x := r.templates["v5"]
			x.Metadata.Generation++
			for i := range x.Status.ByPod {
				x.Status.ByPod[i].ObservedGeneration++
			}
			r.templates["v5"] = x
		},
		"other pods under v2": func(r *gatekeeperPolicyRecord) {
			r.pods["v2"] = json.RawMessage(strings.Replace(string(r.pods["v2"]), `"uid":"`, `"uid":"0`, 1))
		},
		"a loader that may delete": func(r *gatekeeperPolicyRecord) {
			r.permissions = json.RawMessage(strings.Replace(string(r.permissions), `"create"`, `"create", "delete"`, 1))
		},
		"a loader that may read its templates": func(r *gatekeeperPolicyRecord) {
			r.permissions = json.RawMessage(strings.Replace(string(r.permissions), `"patch"`, `"get", "patch"`, 1))
		},
		"a loader that may read its constraint": func(r *gatekeeperPolicyRecord) {
			i := strings.LastIndex(string(r.permissions), `"patch"`)
			r.permissions = json.RawMessage(string(r.permissions[:i]) + `"get", ` + string(r.permissions[i:]))
		},
		"another TSA":   func(r *gatekeeperPolicyRecord) { r.images.TSA = "registry/tsa/policy:1@sha256:0" },
		"no Gatekeeper": func(r *gatekeeperPolicyRecord) { r.images.Gatekeeper = "" },
		"the webhook pods never replaced": func(r *gatekeeperPolicyRecord) {
			c := r.constraints[""]
			c.Status.ByPod = slices.Clone(r.constraints["v2"].Status.ByPod)
			for i := range c.Status.ByPod {
				c.Status.ByPod[i].ObservedGeneration = c.Metadata.Generation
			}
			r.constraints[""] = c
		},
		"one loader refused": func(r *gatekeeperPolicyRecord) {
			i := slices.IndexFunc(r.loader, func(e tsaEvent) bool { return e.Msg == "policy refused" })
			r.loader = slices.Delete(r.loader, i, i+1)
		},
		"a check of something else": func(r *gatekeeperPolicyRecord) { r.checks = append(r.checks, "PASS  nothing was checked") },
	}
	// Each of the run's loaders, without the line in which it started blocking.
	for n := range loaderEvents {
		records[fmt.Sprintf("loader %d that did not say that it started blocking", n+1)] = func(r *gatekeeperPolicyRecord) {
			i := starts(r)[n]
			r.loader = slices.Delete(r.loader, i, i+1)
		}
	}
	// Each of the two loaders started over a planted policy, with the times of its start changed; and what was
	// planted with the TSA there, at another time.
	for n, stage := range map[int]string{1: "without-tsa", 3: "started-with-tsa"} {
		planted := func(r *gatekeeperPolicyRecord) *gatekeeperObject {
			if n == 1 {
				return &r.planted
			}
			return &r.plantedAgain
		}
		records[stage+": the block of the start written after the loader said that it started blocking"] = func(r *gatekeeperPolicyRecord) {
			// One second after the one in which the loader said so: nothing else of the record is then out of order.
			x := r.blocks[stage]
			shift(&x, true, r.loader[starts(r)[n]].Time.Truncate(time.Second).Add(time.Second).Sub(x.written(true)))
		}
		records[stage+": the block of the start written before the policy was planted"] = func(r *gatekeeperPolicyRecord) {
			x := r.blocks[stage]
			shift(&x, true, -(x.written(true).Sub(planted(r).written(false)) + time.Second))
		}
	}
	for what, planted := range map[string]func(*gatekeeperPolicyRecord) *gatekeeperObject{
		"with the TSA there, the policy planted": func(r *gatekeeperPolicyRecord) *gatekeeperObject { return &r.plantedAgain },
		"the candidate changed by hand":          func(r *gatekeeperPolicyRecord) *gatekeeperObject { return &r.plantedCandidate },
	} {
		records[what+" before the loader before it had said its last"] = func(r *gatekeeperPolicyRecord) { shift(planted(r), false, -time.Hour) }
		records[what+" after the next loader was started"] = func(r *gatekeeperPolicyRecord) { shift(planted(r), false, time.Minute) }
	}
	// Each of the five blocks, changed in each way that makes it less than the loader's block in force.
	for name := range blockTemplates {
		block := func(do func(x *gatekeeperObject)) func(*gatekeeperPolicyRecord) {
			return func(r *gatekeeperPolicyRecord) {
				x := r.blocks[name]
				do(&x)
				r.blocks[name] = x
			}
		}
		for what, do := range map[string]func(x *gatekeeperObject){
			"whose Rego differs by one character": func(x *gatekeeperObject) {
				x.Spec = json.RawMessage(strings.Replace(string(x.Spec), "is in force", "is in forcf", 1))
			},
			"that refuses under another code": func(x *gatekeeperObject) {
				x.Spec = json.RawMessage(strings.Replace(string(x.Spec), "ADM-NO-POLICY", "ADM-KIND", 1))
			},
			"with a rule that admits": func(x *gatekeeperObject) {
				x.Spec = json.RawMessage(strings.Replace(string(x.Spec), `{\n\tmsg := `, `{\n\tfalse\n\tmsg := `, 1))
			},
			"named after a revision": func(x *gatekeeperObject) { x.Metadata.Annotations["ztd.facis.io/tsa-revision"] = "v2" },
			"named after a bundle": func(x *gatekeeperObject) {
				x.Metadata.Annotations["ztd.facis.io/tsa-bundle"] = "registry/bundles@sha256:0"
			},
			"that v2 is in instead": func(x *gatekeeperObject) {
				x.Spec, x.Metadata.Annotations = read().templates["v2"].Spec, read().templates["v2"].Metadata.Annotations
			},
			"one webhook pod reports": func(x *gatekeeperObject) {
				for i, p := range x.Status.ByPod {
					if slices.Contains(p.Operations, "webhook") {
						x.Status.ByPod[i].Operations = nil
						return
					}
				}
			},
			"no webhook pod reports at its generation": func(x *gatekeeperObject) {
				for i := range x.Status.ByPod {
					x.Status.ByPod[i].ObservedGeneration--
				}
			},
			"a webhook pod reported an error on": func(x *gatekeeperObject) {
				for i := range x.Status.ByPod {
					x.Status.ByPod[i].Errors = []struct{ Message string }{{"refused"}}
				}
			},
			"written by hand": func(x *gatekeeperObject) {
				for i := range x.Metadata.ManagedFields {
					x.Metadata.ManagedFields[i].Manager = "kubectl-edit"
				}
			},
			"nobody is known to have written": func(x *gatekeeperObject) { x.Metadata.ManagedFields = nil },
			"of another template":             func(x *gatekeeperObject) { x.Metadata.UID = "0" },
			"at another change of the template": func(x *gatekeeperObject) {
				x.Metadata.Generation++
				for i := range x.Status.ByPod {
					x.Status.ByPod[i].ObservedGeneration++
				}
			},
		} {
			records["template-"+name+": a block "+what] = block(do)
		}
	}
	// Each check of the run that is not an attempt, missing.
	for _, check := range admissionChecks {
		records["without the check "+check] = func(r *gatekeeperPolicyRecord) {
			if i := slices.IndexFunc(r.checks, func(line string) bool { return strings.HasPrefix(line, "PASS  "+check) }); i >= 0 {
				r.checks = slices.Delete(r.checks, i, i+1)
			}
		}
	}
	for what, do := range records {
		r := read()
		do(r)
		changed(r, what)
		if r.loadedThroughTheTSA() == nil {
			t.Errorf("accepted %s", what)
		}
	}
	// What a correct run can also leave: a loader says a line again, blocks already when a policy fails, finds
	// the TSA up without a policy at first, has its first write or its first request fail, says that it started
	// a while after its block was written, or is started right after the policy was planted.
	again := func(r *gatekeeperPolicyRecord, i, after int) {
		r.loader = slices.Insert(r.loader, after+1, r.loader[i])
	}
	also := map[string]func(*gatekeeperPolicyRecord){
		"a failed poll after the last policy was loaded": func(r *gatekeeperPolicyRecord) {
			r.loader = append(r.loader, tsaEvent{Time: r.loader[len(r.loader)-1].Time, Msg: "policy not loaded", Reason: unanswered})
		},
		"v1 said loaded once more by the last loader": func(r *gatekeeperPolicyRecord) {
			again(r, line(r, starts(r)[3], "policy loaded", ""), len(r.loader)-1)
		},
		"v4 refused once more to a loader that blocks already": func(r *gatekeeperPolicyRecord) {
			i := line(r, starts(r)[2], "policy refused", "")
			again(r, i, line(r, i, "admissions blocked", ""))
		},
		"v5 not confirmed once more by a loader that blocks already": func(r *gatekeeperPolicyRecord) {
			i := line(r, 0, "policy not confirmed in force", "")
			again(r, i, line(r, i, "admissions blocked", ""))
		},
		"a loader whose first request of the TSA failed before it was refused v4": func(r *gatekeeperPolicyRecord) {
			start := starts(r)[2]
			i := line(r, start, "admissions blocked", "revision v4: ")
			said := r.loader[i]
			said.Time, said.Reason = r.loader[start].Time, unanswered
			r.loader = slices.Insert(slices.Delete(r.loader, i, i+1), start+1, said)
		},
		"a first loader that found the TSA up, without a policy": func(r *gatekeeperPolicyRecord) {
			r.loader[line(r, 0, "admissions blocked", "")].Reason = "the TSA policy service answered 503"
		},
		"loaders that said that they started blocking a minute after their block was written": func(r *gatekeeperPolicyRecord) {
			r.loader[starts(r)[1]].Time = r.blocks["without-tsa"].written(true).Add(time.Minute)
			r.loader[starts(r)[3]].Time = r.blocks["started-with-tsa"].written(true).Add(time.Minute)
		},
		"a poll that failed between a loader's start and the line in which it says why it blocks": func(r *gatekeeperPolicyRecord) {
			for _, n := range []int{3, 1} {
				i := starts(r)[n]
				r.loader = slices.Insert(r.loader, i+1, tsaEvent{Time: r.loader[i].Time, Msg: "policy not loaded", Reason: unanswered})
			}
		},
		"loaders whose first write of their block failed": func(r *gatekeeperPolicyRecord) {
			for _, i := range []int{starts(r)[3], 0} {
				r.loader = slices.Insert(r.loader, i, tsaEvent{Time: r.loader[i].Time, Msg: "policy not loaded", Reason: "the block of the loader's start is not written: etcd"})
			}
		},
		"a policy planted with the TSA there in the second in which the loader before said its last": func(r *gatekeeperPolicyRecord) {
			i := starts(r)[3] - 1
			for r.loader[i].Msg == "policy not loaded" {
				i--
			}
			shift(&r.plantedAgain, false, -r.plantedAgain.written(false).Sub(r.loader[i].Time.Truncate(time.Second)))
		},
	}
	// A loader started with the TSA there whose first request of the TSA failed says why it goes on blocking in the
	// line of what it could not load, and not in the line of its block. These rows are for a record that is not that
	// already: two make it so, and the third takes away the lines such a record needs.
	if r := read(); slices.ContainsFunc(r.loader[starts(r)[3]:], func(e tsaEvent) bool { return e.Msg == "admissions blocked" && e.Reason == pendingV1 }) {
		also["a loader started with the TSA there whose first request of the TSA failed"] = func(r *gatekeeperPolicyRecord) {
			start := starts(r)[3]
			i := line(r, start, "admissions blocked", pendingV1)
			r.loader[i].Time, r.loader[i].Reason = r.loader[start].Time, unanswered
		}
		also["a loader started with the TSA there whose first request of the TSA failed, and whose block was not confirmed either"] = func(r *gatekeeperPolicyRecord) {
			start := starts(r)[3]
			i := line(r, start, "admissions blocked", pendingV1)
			r.loader[i].Time, r.loader[i].Reason = r.loader[start].Time, unanswered
			r.loader[line(r, start, "policy not loaded", pendingV1)].Reason += "\nthe block is not confirmed in force: " + unreported
		}
		also["no line of what a loader could not load at a poll"] = func(r *gatekeeperPolicyRecord) {
			r.loader = slices.DeleteFunc(r.loader, func(e tsaEvent) bool { return e.Msg == "policy not loaded" })
		}
	}
	// The block of the start and v1 to the candidate written in one second, when the record is not that already.
	if d := read().pendingCandidate.written(true).Sub(read().blocks["started-with-tsa"].written(true)); d != 0 {
		also["v1 written to the candidate in the second in which the block of the start was written"] = func(r *gatekeeperPolicyRecord) {
			shift(&r.pendingCandidate, true, -d)
		}
	}
	for what, do := range also {
		r := read()
		do(r)
		changed(r, what)
		if err := errors.Join(r.loadedThroughTheTSA(), r.enforced()); err != nil {
			t.Errorf("refused %s: %v", what, err)
		}
	}
	for name, m := range map[string][3]string{
		"a failed check":  {"verdict.txt", "PASS  v1, privileged:", "FAIL  v1, privileged:"},
		"a dirty tree":    {"environment.json", `"dirty": false`, `"dirty": true`},
		"another proof":   {"environment.json", `"verify-tsa-admission"`, `"verify-tsa-policy"`},
		"a failure":       {"environment.json", `"failures": 0`, `"failures": 1`},
		"a broken line":   {"attempts.jsonl", `{"stage":"v2"`, `{"stage":"v2`},
		"a broken source": {"source-v1.json", `"rego"`, `"code"`},
	} {
		if decideGatekeeperPolicy(mutated(t, gatekeeperPolicyRecordDir, m[0], m[1], m[2])) == nil {
			t.Errorf("accepted a record with %s", name)
		}
	}
	if _, err := readGatekeeperPolicyRecord(""); err == nil || !strings.Contains(err.Error(), "BDD_GATEKEEPER_TSA_RECORD") {
		t.Errorf("no record: %v", err)
	}
}
