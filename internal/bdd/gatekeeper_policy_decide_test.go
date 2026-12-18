package bdd

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

const gatekeeperPolicyRecordDir = "docs/evidences/gatekeeper-tsa-policy-kind-2026-12-18"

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

// The committed record is accepted, and refused with any one fact the row rests on changed, the refusal
// naming what is wrong.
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
	for i, want := range admissionRun {
		changes := map[string]func(*admissionAttempt){
			"with the other outcome": func(a *admissionAttempt) { *a.Admitted = !*a.Admitted },
			"without an outcome":     func(a *admissionAttempt) { a.Admitted = nil },
			"of another stage":       func(a *admissionAttempt) { a.Stage = "other" },
			"of another workload":    func(a *admissionAttempt) { a.Case = "other" },
			"in another namespace": func(a *admissionAttempt) {
				a.Namespace = map[bool]string{true: "admission-proof", false: "unlabelled"}[a.Namespace == "unlabelled"]
			},
		}
		if want.tsa != "" {
			changes["without the TSA's decision"] = func(a *admissionAttempt) { a.TSA = nil }
			changes["decided under another revision"] = func(a *admissionAttempt) { a.TSA.Revision = "v9" }
			changes["with the TSA deciding otherwise"] = func(a *admissionAttempt) { *a.TSA.Allow = !*a.TSA.Allow }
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
				a.Message = strings.ReplaceAll(a.Message, admissionCases[want.name], "ADM-KIND")
			}
			changes["refused for two reasons"] = func(a *admissionAttempt) { a.Message += "\n[tsa-facis-admission] another" + suffix(want.refusedBy) }
			if want.tsa != "" && !want.otherwise() {
				changes["refused by the TSA for another reason"] = func(a *admissionAttempt) { a.TSA.Violations[0] = "ADM-KIND: other" + suffix(want.tsa) }
			}
		}
		for what, do := range changes {
			r := read()
			do(&r.attempts[i])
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
	for what, do := range map[string]func(*gatekeeperPolicyRecord){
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
		"a loader that never came back to v1": func(r *gatekeeperPolicyRecord) {
			r.loader = slices.DeleteFunc(r.loader, func(e tsaEvent) bool { return e.Msg == "policy loaded" && e.Revision == "v1" })
			r.loader = append([]tsaEvent{{Msg: "policy loaded", Bundle: r.bundles["v1"], Revision: "v1"}}, r.loader...)
		},
		"the other key's bundle activated": func(r *gatekeeperPolicyRecord) {
			r.sidecar = append(r.sidecar, tsaEvent{Msg: "bundle activated", Bundle: r.bundles["v3"], Revision: "v3"})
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
		"no policy left unconfirmed": func(r *gatekeeperPolicyRecord) {
			r.loader = slices.DeleteFunc(r.loader, func(e tsaEvent) bool { return e.Msg == "policy not confirmed in force" })
		},
		"a policy the API refused": func(r *gatekeeperPolicyRecord) {
			for i, e := range r.loader {
				if e.Msg == "policy not confirmed in force" {
					r.loader[i].Reason = "the Kubernetes API answered 403: forbidden"
				}
			}
		},
		"no last confirmed policy found": func(r *gatekeeperPolicyRecord) {
			r.loader = slices.DeleteFunc(r.loader, func(e tsaEvent) bool { return e.Msg == "last confirmed policy found" })
		},
		"the last confirmed policy found by the third loader only": func(r *gatekeeperPolicyRecord) {
			i := slices.IndexFunc(r.loader, func(e tsaEvent) bool { return e.Msg == "last confirmed policy found" })
			r.loader = slices.Delete(r.loader, i, i+1)
		},
		"a template that names no confirmed policy": func(r *gatekeeperPolicyRecord) {
			delete(r.unconfirmed.Metadata.Annotations, "ztd.facis.io/tsa-confirmed")
		},
		"a template that names another confirmed policy": func(r *gatekeeperPolicyRecord) {
			r.unconfirmed.Metadata.Annotations["ztd.facis.io/tsa-confirmed"] = r.templates["v1"].Metadata.Annotations["ztd.facis.io/tsa-confirmed"]
		},
		"the loader stopped before v5 was written": func(r *gatekeeperPolicyRecord) { r.unconfirmed = r.templates["v2"] },
		"the loader stopped once v5 was reported": func(r *gatekeeperPolicyRecord) {
			for i := range r.unconfirmed.Status.ByPod {
				r.unconfirmed.Status.ByPod[i].ObservedGeneration = r.unconfirmed.Metadata.Generation
			}
		},
		"the unconfirmed policy left in force":                 func(r *gatekeeperPolicyRecord) { r.givenBack.Spec = r.templates["v1"].Spec },
		"the unconfirmed policy left in force without the TSA": func(r *gatekeeperPolicyRecord) { r.withoutTSA = r.unconfirmed },
		"the confirmed policy back without the TSA, and no report of it": func(r *gatekeeperPolicyRecord) {
			for i := range r.withoutTSA.Status.ByPod {
				r.withoutTSA.Status.ByPod[i].ObservedGeneration--
			}
		},
		"the confirmed policy put back by hand": func(r *gatekeeperPolicyRecord) {
			for i := range r.withoutTSA.Metadata.ManagedFields {
				r.withoutTSA.Metadata.ManagedFields[i].Manager = "kubectl-edit"
			}
		},
		"the confirmed policy back only with the TSA": func(r *gatekeeperPolicyRecord) { r.withoutTSA = r.givenBack },
		"a loader started anew that could ask the TSA": func(r *gatekeeperPolicyRecord) {
			i := slices.IndexFunc(r.loader, func(e tsaEvent) bool { return e.Msg == "last confirmed policy found" }) + 1
			for ; r.loader[i].Msg == "policy not loaded" && r.loader[i].Reason == unanswered; i++ {
				r.loader[i].Reason = "the TSA policy service answered 503"
			}
		},
		"a loader started anew that asked the TSA at once": func(r *gatekeeperPolicyRecord) {
			i := slices.IndexFunc(r.loader, func(e tsaEvent) bool { return e.Msg == "last confirmed policy found" }) + 1
			for r.loader[i].Msg == "policy not loaded" {
				r.loader = slices.Delete(r.loader, i, i+1)
			}
		},
		"the confirmed policy back ten seconds after the loader found it": func(r *gatekeeperPolicyRecord) {
			i := slices.IndexFunc(r.loader, func(e tsaEvent) bool { return e.Msg == "last confirmed policy found" })
			r.loader[i].Time = r.loader[i].Time.Add(-11 * time.Second)
		},
		"a TSA pod that was there all along": func(r *gatekeeperPolicyRecord) {
			r.tsaBack[0].Created = r.tsaBack[0].Created.Add(-time.Minute)
		},
		"a TSA pod made in the second the policy was back": func(r *gatekeeperPolicyRecord) {
			var back time.Time
			for _, m := range r.withoutTSA.Metadata.ManagedFields {
				if m.Manager == "tsa-policy-loader" && m.Time.After(back) {
					back = m.Time
				}
			}
			r.tsaBack[0].Created = back
		},
		"no list of the TSA's pods before the loader was started": func(r *gatekeeperPolicyRecord) { r.tsaGone = nil },
		"a TSA pod there when the loader was started": func(r *gatekeeperPolicyRecord) {
			r.tsaGone = append(r.tsaGone, struct{ Pod string }{r.tsaBack[0].Pod})
		},
		"two TSA pods":        func(r *gatekeeperPolicyRecord) { r.tsaBack = append(r.tsaBack, r.tsaBack[0]) },
		"no TSA pod recorded": func(r *gatekeeperPolicyRecord) { r.tsaBack = nil },
		"the confirmed policy back before the loader found it": func(r *gatekeeperPolicyRecord) {
			i := slices.IndexFunc(r.loader, func(e tsaEvent) bool { return e.Msg == "last confirmed policy found" })
			r.loader[i].Time = r.loader[i].Time.Add(time.Minute)
		},
		"the unconfirmed policy never written": func(r *gatekeeperPolicyRecord) {
			r.givenBack = r.templates["v2"]
		},
		"other pods under v2": func(r *gatekeeperPolicyRecord) {
			r.pods["v2"] = json.RawMessage(strings.Replace(string(r.pods["v2"]), `"uid":"`, `"uid":"0`, 1))
		},
		"a loader that may delete": func(r *gatekeeperPolicyRecord) {
			r.permissions = json.RawMessage(strings.Replace(string(r.permissions), `"create"`, `"create", "delete"`, 1))
		},
		"another TSA":   func(r *gatekeeperPolicyRecord) { r.images.TSA = "registry/tsa/policy:1@sha256:0" },
		"no Gatekeeper": func(r *gatekeeperPolicyRecord) { r.images.Gatekeeper = "" },
		"the webhook pods never replaced": func(r *gatekeeperPolicyRecord) {
			c := r.constraints[""]
			c.Status = r.constraints["v2"].Status
			for i := range c.Status.ByPod {
				c.Status.ByPod[i].ObservedGeneration = c.Metadata.Generation
			}
			r.constraints[""] = c
		},
		"one loader refused": func(r *gatekeeperPolicyRecord) {
			i := slices.IndexFunc(r.loader, func(e tsaEvent) bool { return e.Msg == "policy refused" })
			r.loader = slices.Delete(r.loader, i, i+1)
		},
		"one check less": func(r *gatekeeperPolicyRecord) {
			r.checks = slices.DeleteFunc(r.checks, func(line string) bool { return strings.Contains(line, "by-hand: ") })
		},
		"a check of something else": func(r *gatekeeperPolicyRecord) { r.checks = append(r.checks, "PASS  nothing was checked") },
	} {
		r := read()
		do(r)
		if r.loadedThroughTheTSA() == nil {
			t.Errorf("accepted %s", what)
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
