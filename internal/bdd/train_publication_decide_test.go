package bdd

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// ZT-35's two records: the deployment that waits for TRAIN, and the two-zone run whose gateways resolve
// the peer's measurement from TRAIN.
const (
	publicationRecordDir = "docs/evidences/atls-train-publication-kind-2026-12-17"
	resolvedRecordDir    = "docs/evidences/atls-gateway-publication-kind-2026-12-17"
)

func readPublication(t *testing.T) []publicationAttempt {
	t.Helper()
	r, err := readPublicationRecord(repoPath(publicationRecordDir))
	if err != nil {
		t.Fatal(err)
	}
	return r.attempts
}

// ask adds a question to TRAIN to the run, with its outcome.
func (a *publicationAttempt) ask(outcome string) {
	a.TrainOutcomes = append(slices.Clone(a.TrainOutcomes), outcome)
	a.TrainPublications = append(slices.Clone(a.TrainPublications), "other")
}

// renumber gives the attempt's publication another id wherever the line says it.
func (a *publicationAttempt) renumber(id string) {
	replace := func(s string) string { return strings.ReplaceAll(s, a.PublicationGiven, id) }
	p := &a.Train.Publication
	for _, ids := range [][]string{a.TrainPublications, p.Before, p.Listed} {
		for i := range ids {
			ids[i] = replace(ids[i])
		}
	}
	p.Record, a.Message, a.PublicationGiven = replace(p.Record), replace(a.Message), id
}

// The deployment half: the committed record is accepted, and refused with any one fact the row rests
// on changed, the refusal naming what is wrong.
func TestPublicationRecordDecider(t *testing.T) {
	committed, err := readPublicationRecord(repoPath(publicationRecordDir))
	if err != nil {
		t.Fatal(err)
	}
	if err := committed.publishedBeforeDeployed(); err != nil {
		t.Fatal(err)
	}
	at := func(attempts []publicationAttempt, form, stage, name string) int {
		i := slices.IndexFunc(attempts, func(a publicationAttempt) bool { return a.Form == form && a.Stage == stage && a.Case == name })
		if i < 0 {
			t.Fatalf("the record holds no %s, %s, %s", form, stage, name)
		}
		return i
	}
	// refused: the record with the change is refused, and for that.
	refused := func(what, say string, change func([]publicationAttempt) []publicationAttempt) {
		t.Helper()
		r := &publicationRecord{change(readPublication(t)), committed.versions}
		if err := r.publishedBeforeDeployed(); err == nil || !strings.Contains(err.Error(), say) {
			t.Errorf("%s: %v, want a refusal with %q", what, err, say)
		}
	}
	zeros := strings.Repeat("0", 64)
	newPod := gatewayPod{Role: "cmcd", UID: "new", Ready: true}
	none, unread := "", "unverified"
	// other: the measurement of the version the attester did not give before.
	otherThan := func(given string) *string {
		v := committed.versions["upgrade"].Measurement.Value
		if given == v {
			v = committed.versions["install"].Measurement.Value
		}
		return &v
	}
	other := func(a *publicationAttempt) *string { return otherThan(*a.Presented.Before) }
	type change struct {
		at, name, say string
		do            func(*publicationAttempt)
	}
	changes := []change{
		{"read-diverges", "a refusal that left a new revision", "as they were", func(a *publicationAttempt) { *a.Release.After++ }},
		{"read-diverges", "a refusal that left a new pod", "as they were", func(a *publicationAttempt) { a.Pods.After = append(slices.Clone(a.Pods.After), newPod) }},
		{"read-diverges", "a refusal that left a new attester", "attester", func(a *publicationAttempt) { a.Attester.After = append(slices.Clone(a.Attester.After), newPod) }},
		{"read-diverges", "a refusal that left new material", "material as they were", func(a *publicationAttempt) {
			a.Material.After = append(slices.Clone(a.Material.After), materialObject{"cmcd-material", "new", "new"})
		}},
		{"read-diverges", "a refusal from other pods than the attempt before it left", "does not start from", func(a *publicationAttempt) {
			a.Attester.Before = append(slices.Clone(a.Attester.Before), newPod)
			a.Attester.After = a.Attester.Before
		}},
		{"read-diverges", "a refusal about another image", "not about the version", func(a *publicationAttempt) { a.Train.Image = "registry/x@sha256:0" }},
		{"read-diverges", "a refusal about another zone's gateway", "not about the version", func(a *publicationAttempt) { a.Train.ServiceTypeIdentifier = "spiffe://zone-b/gateway" }},
		{"read-diverges", "a refusal for another reason", "outcome", func(a *publicationAttempt) { a.Train.Outcome = "verified" }},
		{"read-diverges", "a refusal before TRAIN was asked", "outcome", func(a *publicationAttempt) { a.Train = nil }},
		{"read-diverges", "a refusal about another list", "another entry of TRAIN", func(a *publicationAttempt) { a.Train.Framework = "other.test" }},
		{"confirmed", "a proof in another entry", "another entry of TRAIN", func(a *publicationAttempt) { a.Train.UUID = "other" }},
		{"no-record", "a refusal that does not say the release's state", "not recorded", func(a *publicationAttempt) { a.Release.Before, a.Release.After = nil, nil }},
		{"no-record", "a refusal that does not say the pods", "not recorded", func(a *publicationAttempt) { a.Pods = beforeAfter{} }},
		{"no-record", "a refusal that does not say the attester", "not recorded", func(a *publicationAttempt) { a.Attester = beforeAfter{} }},
		{"no-record", "a refusal that does not say the material", "not recorded", func(a *publicationAttempt) { a.Material.Before, a.Material.After = nil, nil }},
		{"read-diverges", "a refusal after which the gateway presents another measurement", "presents", func(a *publicationAttempt) { a.Presented.After = other(a) }},
		{"read-diverges", "a report nobody could read", "was not read", func(a *publicationAttempt) { a.Presented.After = &unread }},
		{"read-diverges", "a run that asked TRAIN again", "questions", func(a *publicationAttempt) { a.ask("verified") }},
		{"no-record", "a refusal that does not say what the attester gives", "not recorded", func(a *publicationAttempt) { a.Presented.Before = nil }},
		{"no-record", "a refusal that does not say TRAIN's answers", "not recorded", func(a *publicationAttempt) { a.TrainOutcomes = nil }},
		{"record-of-another-identity", "a run that asked TRAIN about it", "questions", func(a *publicationAttempt) { a.ask("verified") }},
		{"second-question-lost", "a second question that was answered", "questions", func(a *publicationAttempt) { a.TrainOutcomes[1] = a.TrainOutcomes[0] }},
		{"second-question-lost", "a second question never asked", "questions", func(a *publicationAttempt) {
			a.TrainOutcomes, a.TrainPublications = a.TrainOutcomes[:1], a.TrainPublications[:1]
		}},
		{"second-question-lost", "a first question answered without the measurement", "first question", func(a *publicationAttempt) { a.Train.After = []string{zeros} }},
		{"second-question-lost", "new material after it", "material as they were", func(a *publicationAttempt) {
			a.Material.After = append(slices.Clone(a.Material.After), materialObject{"cmcd-material", "new", "new"})
		}},
		{"second-question-lost", "an attester started again after it", "attester", func(a *publicationAttempt) { a.Attester.After = append(slices.Clone(a.Attester.After), newPod) }},
		{"second-question-lost", "another measurement presented after it", "presents", func(a *publicationAttempt) { a.Presented.After = other(a) }},
		{"read-diverges", "a refusal that used a publication", "used a publication", func(a *publicationAttempt) { a.Used.After = append(slices.Clone(a.Used.After), "other") }},
		{"no-record", "other publications used than the deployments before it", "publications used before it", func(a *publicationAttempt) {
			a.Used.Before = append(slices.Clone(a.Used.Before), "other")
			a.Used.After = a.Used.Before
		}},
		{"no-record", "a refusal that does not say the publications used", "not recorded", func(a *publicationAttempt) { a.Used.Before, a.Used.After = nil, nil }},
		{"confirmed", "a run that does not say the publications it asked for", "not recorded", func(a *publicationAttempt) { a.TrainPublications = nil }},
		{"confirmed", "a question about no publication", "asked for publications", func(a *publicationAttempt) { a.TrainPublications[1] = "" }},
		{"confirmed", "a list that held another publication", "did not hold the publication", func(a *publicationAttempt) { a.Train.Publication.Listed = []string{"other"} }},
		{"confirmed", "a list that held no publication", "did not hold the publication", func(a *publicationAttempt) { a.Train.Publication.Listed = nil }},
		{"confirmed", "a list that does not say the version", "did not hold the publication", func(a *publicationAttempt) {
			a.Train.Publication.Record, a.Train.Publication.Listed = a.TrainPublications[0], a.TrainPublications[:1]
		}},
		{"confirmed", "a publication of another image", "did not hold the publication", func(a *publicationAttempt) {
			p, digest := &a.Train.Publication, a.Train.Image[strings.LastIndex(a.Train.Image, ":")+1:]
			p.Record = strings.ReplaceAll(p.Record, digest, zeros)
			p.Listed = []string{p.Record}
		}},
		{"confirmed", "evidence of another publication", "did not hold the publication", func(a *publicationAttempt) { a.Train.Publication.Record = "other" }},
		{"confirmed", "a deployment that used no publication", "did not use its own", func(a *publicationAttempt) { a.Used.After = a.Used.Before }},
		{"confirmed", "a deployment that used another publication", "did not use its own", func(a *publicationAttempt) { a.Used.After = append(slices.Clone(a.Used.Before), "other") }},
		{"confirmed", "a proof asked for once", "two questions", func(a *publicationAttempt) {
			a.TrainOutcomes, a.TrainPublications = a.TrainOutcomes[:1], a.TrainPublications[:1]
		}},
		{"confirmed", "pods that say nothing of their own entry", "own entry", func(a *publicationAttempt) { a.Started = []gatewayStart{} }},
		{"confirmed", "a pod that says nothing of its own entry", "own entry", func(a *publicationAttempt) { a.Started = a.Started[1:] }},
		{"confirmed", "a pod that started under another identity", "own entry", func(a *publicationAttempt) { a.Started[0].Identity = "spiffe://elsewhere.example/gateway" }},
		{"confirmed", "a pod that started on another entry", "own entry", func(a *publicationAttempt) { a.Started[0].Entry = "other" }},
		{"confirmed", "a pod that started without an entry", "own entry", func(a *publicationAttempt) { a.Started[0].Entry = "" }},
		{"confirmed", "a pod that started on an empty entry", "own entry", func(a *publicationAttempt) { a.Started[0].Expected = 0 }},
		{"confirmed", "another measurement presented after it", "present the version", func(a *publicationAttempt) { a.Presented.After = otherThan(*a.Presented.After) }},
		{"no-record", "a refusal without a reason", "not a refusal", func(a *publicationAttempt) { a.Message = "" }},
		{"no-record", "a refusal without an exit status", "not a refusal", func(a *publicationAttempt) { a.Exit = nil }},
		{"no-record", "a refusal nobody declared", "not a refusal", func(a *publicationAttempt) { a.Case = "something-else" }},
		{"no-record", "a form nobody declared", "not an attempt of the run", func(a *publicationAttempt) { a.Form = "helm" }},
		{"no-record", "a stage nobody declared", "not an attempt of the run", func(a *publicationAttempt) { a.Stage = "reinstall" }},
		{"confirmed", "a deployment without the proof", "proof", func(a *publicationAttempt) { a.Train = nil }},
		{"confirmed", "a deployment the publisher refused", "proof", func(a *publicationAttempt) { a.Train.Outcome = "not-published" }},
		{"confirmed", "a proof that read nothing back", "proof", func(a *publicationAttempt) { a.Train.After = nil }},
		{"confirmed", "a proof of another measurement", "proof", func(a *publicationAttempt) { a.Train.After = []string{zeros} }},
		{"confirmed", "a deployment that failed", "proof", func(a *publicationAttempt) { *a.Exit = 1 }},
		{"confirmed", "a deployment without an exit status", "proof", func(a *publicationAttempt) { a.Exit = nil }},
		{"confirmed", "a proof of another image", "not about the version", func(a *publicationAttempt) { a.Train.Image = "registry/x@sha256:0" }},
		{"confirmed", "a proof under another identity", "not about the version", func(a *publicationAttempt) { a.Train.ServiceTypeIdentifier = "spiffe://zone-b/gateway" }},
		{"confirmed", "a proof by another action", "not about the version", func(a *publicationAttempt) { a.Train.Action = "prune" }},
		{"confirmed", "a deployment that changed nothing", "revision", func(a *publicationAttempt) { a.Release.After = a.Release.Before }},
		{"confirmed", "a deployment with the old pods", "pod", func(a *publicationAttempt) { a.Pods.After = a.Pods.Before }},
		{"confirmed", "a pod that is not ready", "not a ready pod", func(a *publicationAttempt) { a.Pods.After[0].Ready = false }},
		{"confirmed", "a pod whose image names no digest", "ready pod of the image", func(a *publicationAttempt) { a.Pods.After[0].Image = "latest" }},
		{"confirmed", "a pod of another image", "ready pod of the image", func(a *publicationAttempt) { a.Pods.After[0].Image = "sha256:" + zeros }},
		{"confirmed", "one role only", "not of [egress ingress]", func(a *publicationAttempt) { a.Pods.After = a.Pods.After[:1] }},
		{"confirmed", "the attester left on the old", "attester", func(a *publicationAttempt) { a.Attester.After = a.Attester.Before }},
		{"confirmed", "the attester without its server", "not of [cmcd estserver]", func(a *publicationAttempt) { a.Attester.After = a.Attester.After[:1] }},
		{"confirmed", "the material left on the old", "material is not new", func(a *publicationAttempt) { a.Material.After = a.Material.Before }},
		{"confirmed", "a revision nobody left as a base", "not an attempt", func(a *publicationAttempt) { *a.Release.Before += 2; *a.Release.After += 2 }},
	}
	// never: a case whose publication was never made, with the measurement there by an earlier one.
	never := func(name string) []change {
		say := "by an earlier publication alone"
		return []change{
			{name, "the measurement not in the list before", say, func(a *publicationAttempt) { a.Train.Before = nil }},
			{name, "its own publication in the list", say, func(a *publicationAttempt) { a.Train.Publication.Listed = []string{a.Train.Publication.Record} }},
			{name, "no publication in the list", say, func(a *publicationAttempt) { a.Train.Publication.Listed = nil }},
			{name, "another publication in the list by then", say, func(a *publicationAttempt) { a.Train.Publication.Before = []string{"other"} }},
			{name, "no publication asked for", say, func(a *publicationAttempt) { a.Train.Publication.Record = "" }},
			{name, "a measurement that is simply not there", "outcome", func(a *publicationAttempt) { a.Train.Outcome = "not-published" }},
		}
	}
	forms := map[string][]change{
		"publish": {
			{"write-refused", "a write that failed otherwise", "did not answer", func(a *publicationAttempt) { *a.Train.TSPA.Status = 500 }},
			{"read-diverges", "a write the server did not accept", "did not answer", func(a *publicationAttempt) { *a.Train.TSPA.Status = 500 }},
			{"read-diverges", "a write that was never sent", "did not answer", func(a *publicationAttempt) { a.Train.TSPA.Status = nil }},
			{"read-diverges", "a refusal with the measurement in the list before", "with the measurement in the list", func(a *publicationAttempt) { a.Train.Before = a.Train.After }},
			{neverStored, "a write the server did not accept", "did not answer", func(a *publicationAttempt) { *a.Train.TSPA.Status = 500 }},
			{neverStored, "a write that was never sent", "did not answer", func(a *publicationAttempt) { a.Train.TSPA.Status = nil }},
			{neverStored, "the publication its record names", "by an earlier publication alone", func(a *publicationAttempt) { a.PublicationGiven = a.TrainPublications[0] }},
			{"confirmed", "one publication for both questions", "asked for publications", func(a *publicationAttempt) { a.TrainPublications[1] = a.TrainPublications[0] }},
			{"confirmed", "a publication that was there before", "did not hold the publication", func(a *publicationAttempt) { a.Train.Publication.Before = a.Train.Publication.Listed }},
			{"confirmed", "a measurement already in the list", "before this deployment published it", func(a *publicationAttempt) { a.Train.Before = a.Train.After }},
		},
		"verify": {
			{"not-published-yet", "a refusal with the measurement in the list", "with the measurement in the list", func(a *publicationAttempt) {
				a.Train.After = []string{committed.versions[a.Stage].Measurement.Value}
			}},
			{neverMade, "a deployment that wrote to the list", "did not answer", func(a *publicationAttempt) { a.Train.TSPA.Status = new(int) }},
			{neverMade, "another publication than its record's", "by an earlier publication alone", func(a *publicationAttempt) { a.PublicationGiven = "other" }},
			{neverMade, "a publication an earlier deployment used", "by an earlier publication alone", func(a *publicationAttempt) {
				a.renumber(a.Used.Before[0])
			}},
			{usedBefore, "a publication no deployment used", "had not been used", func(a *publicationAttempt) {
				a.Message = strings.ReplaceAll(a.Message, a.PublicationGiven, "other")
				a.PublicationGiven = "other"
			}},
			{usedBefore, "a refusal that names another", "had not been used", func(a *publicationAttempt) {
				a.Message = strings.ReplaceAll(a.Message, a.PublicationGiven, "other")
			}},
			{usedBefore, "a run that asked TRAIN about it", "questions", func(a *publicationAttempt) { a.ask("verified") }},
			{"confirmed", "another publication for the second question", "asked for publications", func(a *publicationAttempt) { a.TrainPublications[1] = "other" }},
			{"confirmed", "another publication than its record's", "asked for publications", func(a *publicationAttempt) { a.PublicationGiven = "other" }},
			{"confirmed", "a deployment that wrote to the list", "wrote to the list", func(a *publicationAttempt) { a.Train.TSPA.Status = new(int) }},
		},
	}
	// The last publication used, given again once the gateway's namespace is deleted.
	for what, c := range map[string]struct {
		say string
		do  func(*publicationAttempt)
	}{
		"left out":                         {"lacks refusals", nil},
		"deployed":                         {"not a refusal", func(a *publicationAttempt) { *a.Exit = 0 }},
		"refused for another reason":       {"not a refusal", func(a *publicationAttempt) { a.Message = "the cluster could not be reached" }},
		"in the namespace from before":     {"of the attempts before it", func(a *publicationAttempt) { a.NamespaceUID = readPublication(t)[0].NamespaceUID }},
		"in a namespace nobody read":       {"not recorded", func(a *publicationAttempt) { a.NamespaceUID = "" }},
		"with the gateway still installed": {"with the gateway gone", func(a *publicationAttempt) { *a.Release.Before = 1; *a.Release.After = 1 }},
		"with pods of the gateway left":    {"with the gateway gone", func(a *publicationAttempt) { a.Pods.Before = []gatewayPod{newPod}; a.Pods.After = a.Pods.Before }},
		"with another attester":            {"with the gateway gone", func(a *publicationAttempt) { a.Attester.Before = []gatewayPod{}; a.Attester.After = a.Attester.Before }},
		"another publication than the last": {"with the gateway gone", func(a *publicationAttempt) {
			earlier := a.Used.Before[0]
			if earlier == a.PublicationGiven {
				earlier = a.Used.Before[1]
			}
			a.Message = strings.ReplaceAll(a.Message, a.PublicationGiven, earlier)
			a.PublicationGiven = earlier
		}},
		"the used publications forgotten": {"used before it", func(a *publicationAttempt) { a.Used.Before = []string{}; a.Used.After = []string{} }},
		"a publication used by then":      {"used a publication", func(a *publicationAttempt) { a.Used.After = append(slices.Clone(a.Used.After), "other") }},
		"TRAIN asked about it":            {"questions", func(a *publicationAttempt) { a.ask("verified") }},
	} {
		refused("the publication of the last deployment, its namespace deleted: "+what, c.say, func(attempts []publicationAttempt) []publicationAttempt {
			i := at(attempts, "verify", namespaceDeleted, usedBefore)
			if c.do == nil {
				return slices.Delete(attempts, i, i+1)
			}
			c.do(&attempts[i])
			return attempts
		})
	}
	refused("the namespace deleted before the last deployment", "out of its order", func(attempts []publicationAttempt) []publicationAttempt {
		i, j := at(attempts, "verify", namespaceDeleted, usedBefore), at(attempts, "verify", "upgrade", "confirmed")
		attempts[i], attempts[j] = attempts[j], attempts[i]
		return attempts
	})
	refused("another namespace between two attempts", "of the attempts before it", func(attempts []publicationAttempt) []publicationAttempt {
		attempts[1].NamespaceUID = "other"
		return attempts
	})
	// An upgrade with both versions in the list: each refused on the publication made for the other, and the new
	// one built again on the new one's.
	for _, name := range []string{ofTheOlder, ofTheNewer, ofTheSame} {
		say := "with a publication of the other one"
		only := func(value string) func(*publicationAttempt) {
			return func(a *publicationAttempt) {
				a.Train.Publication.Before, a.Train.Publication.Listed = []string{value}, []string{value}
			}
		}
		for what, c := range map[string]struct {
			say string
			do  func(*publicationAttempt)
		}{
			"one version in the list":               {say, func(a *publicationAttempt) { a.Train.Before = a.Train.Before[:1] }},
			"one version in the list after it":      {say, func(a *publicationAttempt) { a.Train.After = a.Train.After[:1] }},
			"its own publication in the list":       {say, func(a *publicationAttempt) { only(a.Train.Publication.Record)(a) }},
			"a publication that says no version":    {say, func(a *publicationAttempt) { only(a.PublicationGiven)(a) }},
			"another publication in the list":       {say, only("other")},
			"no publication in the list":            {say, func(a *publicationAttempt) { a.Train.Publication.Listed = nil }},
			"evidence that says no version":         {say, func(a *publicationAttempt) { a.Train.Publication.Record = a.PublicationGiven }},
			"another publication than its record's": {say, func(a *publicationAttempt) { a.PublicationGiven = "other" }},
			"a publication used before":             {say, func(a *publicationAttempt) { a.renumber(a.Used.Before[0]) }},
			"a message without the version": {"does not say which version", func(a *publicationAttempt) {
				a.Message = "not proven published in TRAIN (outcome: publication-of-another-version); nothing was created"
			}},
			"the version asked about the other one": {"not about the version", func(a *publicationAttempt) { a.Train.Image = "registry/x@sha256:0" }},
			"a publication used by then":            {"used a publication", func(a *publicationAttempt) { a.Used.After = append(slices.Clone(a.Used.After), "other") }},
			"a deployment that wrote to the list":   {"did not answer", func(a *publicationAttempt) { a.Train.TSPA.Status = new(int) }},
		} {
			refused(name+": "+what, c.say, func(attempts []publicationAttempt) []publicationAttempt {
				c.do(&attempts[at(attempts, "verify", "upgrade", name)])
				return attempts
			})
		}
	}
	for _, stage := range []string{"upgrade", rollback} {
		refused(stage+": the version before it gone from the list", "not both versions in the list", func(attempts []publicationAttempt) []publicationAttempt {
			a := &attempts[at(attempts, "verify", stage, "confirmed")]
			a.Train.After = []string{*a.Presented.After}
			return attempts
		})
	}
	refused("the new version deployed on another publication than the one refused to the old", "on the same publication", func(attempts []publicationAttempt) []publicationAttempt {
		attempts[at(attempts, "verify", "upgrade", ofTheNewer)].renumber("other")
		return attempts
	})
	refused("a cluster without the namespace of the marks, and TRAIN asked", "questions", func(attempts []publicationAttempt) []publicationAttempt {
		attempts[at(attempts, "publish", "install", marksMissing)].ask("published")
		return attempts
	})
	// The way back to the first version.
	refused("no way back", "out of its order", func(attempts []publicationAttempt) []publicationAttempt {
		i := at(attempts, "verify", rollback, "confirmed")
		return slices.Delete(attempts, i, i+1)
	})
	for what, c := range map[string]struct {
		say string
		do  func(*publicationAttempt)
	}{
		"to the second version": {"not about the version", func(a *publicationAttempt) { a.Train.Image = committed.versions["upgrade"].Image }},
		"from no gateway":       {"not an attempt at the rollback", func(a *publicationAttempt) { *a.Release.Before = 0 }},
		"on a publication of the second version": {"did not hold the publication", func(a *publicationAttempt) {
			a.Train.Publication.Listed = []string{committed.versions["upgrade"].published(a.PublicationGiven)}
		}},
		"on the publication of an earlier rollout":   {"did not use its own", func(a *publicationAttempt) { a.renumber(a.Used.Before[0]) }},
		"with the pods of the second version left":   {"ready pod of the image", func(a *publicationAttempt) { a.Pods.After[0].Image = committed.versions["upgrade"].digest() }},
		"with the second version's measurement left": {"present the version", func(a *publicationAttempt) { a.Presented.After = a.Presented.Before }},
	} {
		refused("back "+what, c.say, func(attempts []publicationAttempt) []publicationAttempt {
			c.do(&attempts[at(attempts, "verify", rollback, "confirmed")])
			return attempts
		})
	}
	forms["publish"] = append(forms["publish"], never(neverStored)...)
	forms["verify"] = append(forms["verify"], never(neverMade)...)
	for form, more := range forms {
		for stage := range publicationVersions {
			for _, c := range append(slices.Clone(changes), more...) {
				refused(form+", "+stage+", "+c.name, c.say, func(attempts []publicationAttempt) []publicationAttempt {
					c.do(&attempts[at(attempts, form, stage, c.at)])
					return attempts
				})
			}
			// Every refusal of the form is needed, as a refusal, and for what that case is refused for.
			for name := range publicationRefusals[form] {
				if only := caseOf[name]; only != "" && only != stage {
					continue
				}
				what := form + ", " + stage + ", " + name
				refused(what+" left out", name, func(attempts []publicationAttempt) []publicationAttempt {
					i := at(attempts, form, stage, name)
					return slices.Delete(attempts, i, i+1)
				})
				refused(what+" deployed", "not a refusal", func(attempts []publicationAttempt) []publicationAttempt {
					*attempts[at(attempts, form, stage, name)].Exit = 0
					return attempts
				})
				refused(what+" for another reason", "not a refusal", func(attempts []publicationAttempt) []publicationAttempt {
					attempts[at(attempts, form, stage, name)].Message = "the cluster could not be reached"
					return attempts
				})
			}
			refused(form+", "+stage+" without the deployment", "", func(attempts []publicationAttempt) []publicationAttempt {
				i := at(attempts, form, stage, "confirmed")
				return slices.Delete(attempts, i, i+1)
			})
			// A refusal after the deployment shows nothing about the deployment.
			refused(form+", "+stage+" with a refusal after the deployment", "out of its order", func(attempts []publicationAttempt) []publicationAttempt {
				i, j := at(attempts, form, stage, "confirmed"), at(attempts, form, stage, "no-record")
				return append(attempts[:i+1:i+1], append([]publicationAttempt{attempts[j]}, attempts[i+1:]...)...)
			})
		}
		// The upgrade where TRAIN holds the measurement under another identity by the time the pods ask, and the
		// pod of the version in service that starts again after it.
		for what, c := range map[string]change{
			"left out": {entryMoved, "not an attempt at the upgrade", "", nil},
			"a failure the installer called a deployment": {entryMoved, "", "not a deployment that failed", func(a *publicationAttempt) { *a.Exit = 0 }},
			"a failure before the second proof": {entryMoved, "", "not a deployment that failed", func(a *publicationAttempt) {
				a.TrainOutcomes, a.TrainPublications = a.TrainOutcomes[:1], a.TrainPublications[:1]
			}},
			"a proof of another image": {entryMoved, "", "not about the version", func(a *publicationAttempt) { a.Train.Image = "registry/x@sha256:0" }},
			"no pod that asked":        {entryMoved, "", "not of both roles", func(a *publicationAttempt) { a.RefusedStarts = []gatewayStart{} }},
			"one role that asked": {entryMoved, "", "not of both roles", func(a *publicationAttempt) {
				a.RefusedStarts = slices.DeleteFunc(a.RefusedStarts, func(s gatewayStart) bool { return s.Role == "egress" })
			}},
			"a pod that failed for its evidence":   {entryMoved, "", "found no entry", func(a *publicationAttempt) { a.RefusedStarts[0].Reason = "evidence_rejected" }},
			"a pod that got no answer":             {entryMoved, "", "found no entry", func(a *publicationAttempt) { a.RefusedStarts[0].Code = "CHAN-TRUST-UNREACHABLE" }},
			"a pod that asked as another":          {entryMoved, "", "found no entry", func(a *publicationAttempt) { a.RefusedStarts[0].Identity = "spiffe://elsewhere.example/gateway" }},
			"a pod that was there before":          {entryMoved, "", "found no entry", func(a *publicationAttempt) { a.RefusedStarts[0].UID = a.Pods.Before[0].UID }},
			"a pod that served":                    {entryMoved, "", "a new pod served", func(a *publicationAttempt) { a.Started = []gatewayStart{{Role: "egress", UID: "new"}} }},
			"a release that was not rolled back":   {entryMoved, "", "not rolled back", func(a *publicationAttempt) { a.Release.After = a.Release.Before }},
			"other pods in service":                {entryMoved, "", "not the ones from before", func(a *publicationAttempt) { a.Pods.After = a.Pods.After[:1] }},
			"the new material left":                {entryMoved, "", "does not hold", func(a *publicationAttempt) { a.Material.After[0].Content = zeros }},
			"material nobody read":                 {entryMoved, "", "does not hold", func(a *publicationAttempt) { a.Material.After[0].Content = "" }},
			"the new measurement still presented":  {entryMoved, "", "presenting another", func(a *publicationAttempt) { a.Presented.After = other(a) }},
			"a proof without the measurement":      {entryMoved, "", "proved its measurement twice", func(a *publicationAttempt) { a.Train.After = nil }},
			"a failure for another reason":         {entryMoved, "", "proved its measurement twice", func(a *publicationAttempt) { a.Message = "the cluster could not be reached" }},
			"starts nobody read":                   {entryMoved, "", "not recorded", func(a *publicationAttempt) { a.Started = nil }},
			"a release left failed":                {entryMoved, "", "not rolled back", func(a *publicationAttempt) { *a.Release.After-- }},
			"attester releases that never changed": {entryMoved, "", "changed and put back", func(a *publicationAttempt) { a.AttesterReleases.After = a.AttesterReleases.Before }},
			"attester releases left upgraded": {entryMoved, "", "changed and put back", func(a *publicationAttempt) {
				a.AttesterReleases.After = map[string]int{"ztd-cmcd": a.AttesterReleases.Before["ztd-cmcd"] + 1, "ztd-estserver": a.AttesterReleases.Before["ztd-estserver"] + 1}
			}},
			"another entry that moved":               {entryMoved, "", "under another identity", func(a *publicationAttempt) { a.EntryMovedTo.UUID = "other" }},
			"an entry nobody read":                   {entryMoved, "", "under another identity", func(a *publicationAttempt) { a.EntryMovedTo = nil }},
			"the entry under its own identity":       {entryMoved, "", "under another identity", func(a *publicationAttempt) { a.EntryMovedTo.Identity = a.Train.ServiceTypeIdentifier }},
			"an entry without the measurement":       {entryMoved, "", "under another identity", func(a *publicationAttempt) { a.EntryMovedTo.Values = nil }},
			"an attester that never changed":         {entryMoved, "", "changed and put back", func(a *publicationAttempt) { a.Attester.After = a.Attester.Before }},
			"material that was never written":        {entryMoved, "", "changed and put back", func(a *publicationAttempt) { a.Material.After = a.Material.Before }},
			"a publication left unused":              {entryMoved, "", "did not use its own", func(a *publicationAttempt) { a.Used.After = a.Used.Before }},
			"an attester nobody put back":            {entryMoved, "", "changed and put back", func(a *publicationAttempt) { a.AttesterPutBack = false }},
			"no attester left":                       {entryMoved, "", "put back", func(a *publicationAttempt) { a.Attester.After = []gatewayPod{} }},
			"a serving version that never restarted": {startsAgain, "does not start from", "", nil},
			"a pod that did not come back":           {startsAgain, "", "more than a pod", func(a *publicationAttempt) { *a.Exit = 1 }},
			"a publication used by then":             {startsAgain, "", "more than a pod", func(a *publicationAttempt) { a.Used.After = append(slices.Clone(a.Used.After), "other") }},
			"another release by then":                {startsAgain, "", "more than a pod", func(a *publicationAttempt) { *a.Release.After++ }},
			"another measurement by then":            {startsAgain, "", "was not read", func(a *publicationAttempt) { a.Presented.After = &none }},
			"no pod that started again":              {startsAgain, "", "new pod(s)", func(a *publicationAttempt) { a.Pods.After = a.Pods.Before }},
			"a pod of the new version":               {startsAgain, "", "ready pod of the image", func(a *publicationAttempt) { a.Pods.After[0].Image = "sha256:" + zeros }},
			"a pod that says nothing of its entry":   {startsAgain, "", "own entry", func(a *publicationAttempt) { a.Started = []gatewayStart{} }},
			"a pod on another entry":                 {startsAgain, "", "own entry", func(a *publicationAttempt) { a.Started[0].Entry = "other" }},
		} {
			say := c.say
			if c.do == nil {
				say = c.name
			}
			refused(form+", upgrade, "+c.at+": "+what, say, func(attempts []publicationAttempt) []publicationAttempt {
				i := at(attempts, form, "upgrade", c.at)
				if c.do == nil {
					// Without the line; what followed it starts from what the line before it left.
					return slices.Delete(attempts, i, i+1)
				}
				c.do(&attempts[i])
				return attempts
			})
		}
		refused(form+": an upgrade from a gateway that presents another measurement", "does not start from", func(attempts []publicationAttempt) []publicationAttempt {
			a := &attempts[at(attempts, form, "upgrade", "no-record")]
			a.Presented.Before = other(a)
			a.Presented.After = a.Presented.Before
			return attempts
		})
		refused(form+": the upgrade before the install", "out of its order", func(attempts []publicationAttempt) []publicationAttempt {
			slices.SortStableFunc(attempts, func(a, b publicationAttempt) int { return strings.Compare(b.Stage, a.Stage) })
			return attempts
		})
		// The upgrade starts from both roles on the first version, the attester ready; the install from no gateway.
		for what, do := range map[string]func(*publicationAttempt){
			"one role":                   func(a *publicationAttempt) { a.Pods.Before = a.Pods.Before[:1] },
			"the gateway not ready":      func(a *publicationAttempt) { a.Pods.Before[0].Ready = false },
			"no attester":                func(a *publicationAttempt) { a.Attester.Before = nil },
			"an attester that is not up": func(a *publicationAttempt) { a.Attester.Before[0].Ready = false },
		} {
			refused(form+": an upgrade from "+what, "", func(attempts []publicationAttempt) []publicationAttempt {
				a := &attempts[at(attempts, form, "upgrade", "no-record")]
				do(a)
				a.Pods.After, a.Attester.After = a.Pods.Before, a.Attester.Before
				return attempts
			})
		}
		refused(form+": a first install with the gateway there", "already there", func(attempts []publicationAttempt) []publicationAttempt {
			a := &attempts[at(attempts, form, "install", "no-record")]
			a.Pods.Before = []gatewayPod{{Role: "egress", UID: "left", Ready: true}}
			a.Pods.After = a.Pods.Before
			return attempts
		})
	}
	first := committed.versions["install"]
	for name, m := range map[string][3]string{
		"a failed check":                {"verdict.txt", "PASS  publish, install, confirmed", "FAIL  publish, install, confirmed"},
		"an attempt without a verdict":  {"verdict.txt", "PASS  publish, install, confirmed", "PASS  publish, install, something"},
		"a dirty tree":                  {"environment.json", `"dirty": false`, `"dirty": true`},
		"another proof":                 {"environment.json", `"verify-train-publication"`, `"verify-atls-gateway"`},
		"another commit":                {"environment.json", first.Source.Commit, zeros[:40]},
		"another gateway image":         {"environment.json", first.digest(), "sha256:" + zeros},
		"a broken line":                 {"publication.jsonl", `{"form":"verify"`, `{"form":"verify`},
		"no image":                      {"record-2.json", `"image"`, `"picture"`},
		"another component":             {"record-1.json", `"component": "atls-gateway"`, `"component": "connector"`},
		"another zone's identity":       {"record-1.json", "spiffe://zone-a/gateway", "spiffe://zone-b/gateway"},
		"another configuration":         {"record-1.json", first.Measurement.ConfigSha256, zeros},
		"a value that is not measured":  {"record-2.json", committed.versions["upgrade"].Measurement.Value, zeros},
		"one image for both versions":   {"record-2.json", committed.versions["upgrade"].Image, first.Image},
		"one image built once":          {"record-3.json", committed.versions[rebuilt].Image, committed.versions["upgrade"].Image},
		"an image of another zone":      {"record-3.json", `"zone": "zone-a"`, `"zone": "zone-b"`},
		"a rebuilt image's measurement": {"record-3.json", committed.versions[rebuilt].Measurement.RootfsSha256, zeros},
		"one image under two names": {"record-2.json", committed.versions["upgrade"].Image,
			"registry.test/other@" + first.digest()},
		"a list nobody read behind the stale answer": {"verdict.txt", "verify, upgrade, read-diverges: the write was stored", "verify, upgrade, read-diverges: the write"},
	} {
		if _, err := readPublicationRecord(mutated(t, publicationRecordDir, m[0], m[1], m[2])); err == nil {
			t.Errorf("accepted a record with %s", name)
		}
	}
	if _, err := readPublicationRecord(""); err == nil || !strings.Contains(err.Error(), "BDD_ATLS_PUBLICATION_RECORD") {
		t.Errorf("no record: %v", err)
	}
}

// The handshake half: the peer's measurement comes from TRAIN and decides the channel.
func TestResolvedFromTRAINDecider(t *testing.T) {
	decides := func(dir string) error {
		r, err := readGatewayRecord(dir)
		if err != nil {
			return err
		}
		return errors.Join(r.publishedByDeployment(), r.resolvedFromTRAIN(), r.refusedByTRAIN())
	}
	if err := decides(repoPath(resolvedRecordDir)); err != nil {
		t.Fatal(err)
	}
	if err := decides(repoPath(gatewayRecordDir)); err == nil {
		t.Error("accepted the record from before the gateways asked TRAIN")
	}
	if err := decides(repoPath("docs/evidences/atls-gateway-kind-2026-12-08")); err == nil {
		t.Error("accepted the record from before each gateway's deployment published it")
	}
	const entryA, entryB = "3724e47e-2289-597c-83c3-d7762614cc2a", "4989e45c-b9d1-56bd-8794-1a77faaba939"
	for name, m := range map[string][3]string{
		"a channel without its entry":          {"decisions-a-ingress.jsonl", `,"train":{`, `,"untrained":{`},
		"an entry without an expected value":   {"decisions-a-egress.jsonl", `"expectedCount":1`, `"expectedCount":0`},
		"no mismatch refusal":                  {"decisions-b-ingress.jsonl", "CHAN-MEASUREMENT-MISMATCH", "CHAN-TRUST-UNREACHABLE"},
		"no refusal of a missing value":        {"decisions-b-egress.jsonl", "CHAN-MEASUREMENT-UNPUBLISHED", "CHAN-TRUST-UNREACHABLE"},
		"an answered mismatch":                 {"calls.txt", "zone a -> zone b, mismatch: 000", "zone a -> zone b, mismatch: 200 x"},
		"a channel on the zone's own entry":    {"decisions-a-egress.jsonl", entryB, entryA},
		"a channel with another peer":          {"decisions-b-ingress.jsonl", `"peer":"spiffe://zone-a/gateway"`, `"peer":"spiffe://zone-c/gateway"`},
		"no start":                             {"decisions-b-egress.jsonl", `"decision":"started"`, `"decision":"begun"`},
		"a start under another identity":       {"decisions-a-egress.jsonl", `"identity":"spiffe://zone-a/gateway"`, `"identity":"spiffe://zone-b/gateway"`},
		"a zone's roles on two entries":        {"decisions-a-ingress.jsonl", entryA, entryB},
		"another image than the one deployed":  {"environment.json", `"atls-gateway": "sha256:`, `"atls-gateway": "sha256:0`},
		"a refusal that let a request through": {"verdict.txt", "zone a -> zone b, mismatch: zone B's ingress refused (CHAN-MEASUREMENT-MISMATCH), established nothing, the caller got no answer and the echo no request", "zone a -> zone b, mismatch: zone B's ingress refused"},
		"a publication that failed":            {"train-publish-a.txt", `"outcome":"published"`, `"outcome":"write-rejected"`},
		"another gateway's publication":        {"train-publish-b.txt", `"serviceTypeIdentifier":"spiffe://zone-a/gateway"`, `"serviceTypeIdentifier":"spiffe://zone-a/connector"`},
		"a list that does not read back":       {"train-publish-a.txt", `"listed":["`, `"listed":["other`},
		"a measurement there before":           {"train-publish-b.txt", `"before":[],"after"`, `"before":["x"],"after"`},
		"a gateway deployed before it":         {"verdict.txt", "read back, before it rolled out, under spiffe://zone-b", "read back, under spiffe://zone-b"},
		"a mismatch refused and then answered": {"calls.txt", "zone a -> zone b, mismatch: 000", "zone a -> zone b, mismatch: 000\nzone a -> zone b, mismatch: 200 x"},
		"an answered unpublished peer":         {"calls.txt", "zone b -> zone a, unpublished: 000", "zone b -> zone a, unpublished: 200 x"},
	} {
		if err := decides(mutated(t, resolvedRecordDir, m[0], m[1], m[2])); err == nil {
			t.Errorf("accepted a record with %s", name)
		}
	}
}
