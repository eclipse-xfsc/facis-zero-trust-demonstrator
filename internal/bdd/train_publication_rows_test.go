package bdd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
)

// ZT-35 has two halves, each decided from its own record on kind:
//
//	BDD_ATLS_PUBLICATION_RECORD  the --out directory of scripts/verify-atls-gateway/verify.sh --kind
//	                             --publication: the deployment of the gateway, both roles, waits for its
//	                             measurement in TRAIN under the identity of its certificate, by a publication
//	                             made for its image and its measurement and used once, on an install, on an
//	                             upgrade and back, and so does the attester, whose new material changes what a
//	                             running gateway presents; a role that does not find its own measurement there
//	                             does not serve
//	BDD_ATLS_GATEWAY_RECORD      the two-zone proof: at the connection each gateway resolves the peer's
//	                             measurement from TRAIN, and zone B's, in both roles, refuse one that is
//	                             missing or differs
//
// A missing record fails the scenario and is named.

// publicationAttempt is one line of publication.jsonl: one run of the installer's command for the
// gateway's release, with the release, the pods of both roles, the attester's pods, its material and the
// measurement it gives (which is what a gateway in service presents) before and after it. Train is the run's
// first question to TRAIN, TrainOutcomes the answer to each. In the line serving-version-starts-again there is
// no installer: a pod of the version in service was deleted.
type publicationAttempt struct {
	Form    string
	Stage   string
	Case    string
	Exit    *int
	Message string
	Train   *struct {
		Action, Outcome, Image, UUID, Framework string
		ServiceTypeIdentifier                   string
		Before, After                           []string
		Publication                             struct {
			Record         string
			Before, Listed []string
		}
		TSPA struct{ Status *int }
	}
	Release  struct{ Before, After *int } `json:"release_revision"`
	Pods     beforeAfter                  `json:"pods"`
	Attester beforeAfter                  `json:"attester"`
	Material struct{ Before, After []materialObject }

	// PublicationGiven is the id of the publication the deployment's record names; TrainPublications the one each
	// of the run's questions asked for, the record's or, where the deployment publishes, the run's own; Used those
	// that deployments have used, as the cluster holds them. Train.Publication has them as the list does, each
	// with the version it was made for (publicationVersion.published).
	PublicationGiven  string                           `json:"publication_given"`
	NamespaceUID      string                           `json:"namespace_uid"` // of the gateway's namespace
	TrainPublications []string                         `json:"train_publications"`
	Used              struct{ Before, After []string } `json:"publications_used"`

	TrainOutcomes []string                        `json:"train_outcomes"`
	Presented     struct{ Before, After *string } `json:"presented"`
	Started       []gatewayStart                  `json:"started"`
	RefusedStarts []gatewayStart                  `json:"refused_starts"`

	// EntryMovedTo is the gateway's entry in the list while the new pods of entryMoved started, and
	// AttesterPutBack that the installer said it put the attester back.
	EntryMovedTo *struct {
		UUID, Identity string
		Values         []string
	} `json:"entry_moved_to"`
	AttesterPutBack bool `json:"attester_put_back"`

	// AttesterReleases are the revisions of the attester's two releases, by name.
	AttesterReleases struct{ Before, After map[string]int } `json:"attester_releases"`
}

// upgradedAndBack: both releases of the attester went on one revision and back on another.
func (a publicationAttempt) upgradedAndBack() bool {
	for _, name := range []string{"ztd-cmcd", "ztd-estserver"} {
		if before := a.AttesterReleases.Before[name]; before == 0 || a.AttesterReleases.After[name] != before+2 {
			return false
		}
	}
	return true
}

// read: what the attester gives is one of the versions' measurements, and nothing only where there is no
// attester. A report nobody could read, or of neither version, is not the same as before.
func (a publicationAttempt) read(versions map[string]publicationVersion) bool {
	known := func(value string, attester []gatewayPod) bool {
		return (value == "" && len(attester) == 0) || value == versions["install"].Measurement.Value || value == versions["upgrade"].Measurement.Value
	}
	return known(*a.Presented.Before, a.Attester.Before) && known(*a.Presented.After, a.Attester.After)
}

// gatewayStart is what a pod recorded of its own start: served or not, the identity of its certificate and,
// served, the TRAIN entry that holds its own measurement under that identity.
type gatewayStart struct {
	Role, UID, Reason, Code, Identity, Entry string
	Expected                                 int
}

// recorded: the line holds the state before and after. "Nothing there" is written as 0 and as an empty
// list; a state nobody read is absent, and absent is not the same as before.
func (a publicationAttempt) recorded() bool {
	return a.Release.Before != nil && a.Release.After != nil && a.Pods.Before != nil && a.Pods.After != nil &&
		a.Attester.Before != nil && a.Attester.After != nil && a.Material.Before != nil && a.Material.After != nil &&
		a.Presented.Before != nil && a.Presented.After != nil && a.TrainOutcomes != nil &&
		a.Used.Before != nil && a.Used.After != nil && a.NamespaceUID != "" && len(a.TrainPublications) == len(a.TrainOutcomes) &&
		a.AttesterReleases.Before != nil && a.AttesterReleases.After != nil && a.Started != nil && a.RefusedStarts != nil
}

type beforeAfter struct{ Before, After []gatewayPod }

// materialObject is the Secret or the ConfigMap of the attester's material: every write is another version,
// and Content the digest of what it holds.
type materialObject struct{ Name, Version, Content string }

// contents: what each object holds, whichever write put it there.
func contents(objects []materialObject) map[string]string {
	held := map[string]string{}
	for _, m := range objects {
		held[m.Name] = m.Content
	}
	return held
}

type gatewayPod struct {
	Role, UID, Name, Image string
	Ready                  bool
}

func (a publicationAttempt) name() string { return a.Form + ", " + a.Stage + ", " + a.Case }

// publicationRefusal is why a case must have been refused: words of the installer's message and, where the
// step got as far as asking TRAIN, the publisher's outcome and the status the list's server answered the
// write with, one of those given (none: nothing was written).
type publicationRefusal struct {
	says, outcome string
	status        []int
}

// publicationRefusals are the cases of each form that must have been refused.
var publicationRefusals = func() map[string]map[string]publicationRefusal {
	unproven := func(outcome string, status ...int) publicationRefusal {
		return publicationRefusal{"not proven published in TRAIN (outcome: " + outcome + ")", outcome, status}
	}
	noRecord := publicationRefusal{says: "deployed only with its measurement in TRAIN"}
	image := publicationRefusal{says: "not of the image this release runs"}
	configuration := publicationRefusal{says: "not of the attestation material this run delivers"}
	identity := publicationRefusal{says: "the identity its peers look up"}
	another, ofAnother := "not-published-for-this-deployment", "publication-of-another-version"
	// TRAIN proves the measurement before the run's first release and is gone at the gateway's own step.
	lost := func(first string) publicationRefusal {
		return publicationRefusal{says: "not proven published in TRAIN (outcome: ", outcome: first}
	}
	return map[string]map[string]publicationRefusal{
		"publish": {
			"no-record": noRecord, "record-of-another-image": image, "record-of-another-configuration": configuration,
			"record-of-another-identity": identity,
			"train-unreachable":          unproven("transport-failure"), "write-refused": unproven("write-rejected", 403),
			"write-ignored": unproven("write-unconfirmed", 200), "read-diverges": unproven("not-published", 200, 201),
			"second-question-lost": lost("published"), neverStored: unproven(another, 200),
			marksMissing: {says: "create namespace ztd-publications); if it was there before, the marks are gone with it"},
		},
		"verify": {
			"no-record": noRecord, "record-of-another-image": image, "record-of-another-configuration": configuration,
			"record-of-another-identity": identity,
			"train-unreachable":          unproven("transport-failure"), "not-published-yet": unproven("not-published"),
			"read-diverges": unproven("not-published"), "second-question-lost": lost("verified"),
			neverMade: unproven(another), usedBefore: {says: "has already served a deployment"},
			ofTheOlder: unproven(ofAnother), ofTheNewer: unproven(ofAnother), ofTheSame: unproven(ofAnother),
		},
	}
}()

// publicationLost are the outcomes of a question TRAIN did not answer: the form that writes asks for its token first.
var publicationLost = map[string][]string{"publish": {"token-failed", "transport-failure"}, "verify": {"transport-failure"}}

// The measurement is in TRAIN since an earlier publication, and this deployment's own never was: its write was
// answered and not stored, or the list's writer never made it. And a publication made, used by an earlier deployment.
const (
	neverStored = "write-never-stored"
	neverMade   = "publication-omitted"
	usedBefore  = "publication-used-before"
)

// During an upgrade, the list holding both versions: the new version with the publication made for the one in
// service, and the version in service with the one made for the new version, which nobody has deployed yet. And
// the new version built again, the same measurement in another image, with the publication made for the new one.
const (
	ofTheOlder = "publication-of-the-older-version"
	ofTheNewer = "publication-of-the-newer-version"
	ofTheSame  = "publication-of-the-same-measurement"
)

// marksMissing: the cluster has no namespace for the marks of used publications yet.
const marksMissing = "marks-namespace-missing"

// caseOf: the one stage of its form that has the case; the other cases are in both.
var caseOf = map[string]string{marksMissing: "install", ofTheOlder: "upgrade", ofTheNewer: "upgrade", ofTheSame: "upgrade"}

// rollback is the stage after the upgrade of the form whose list another writer keeps: the first version again,
// with a publication of its own.
const rollback = "rollback"

// namespaceDeleted is the stage after the last one: the gateway uninstalled, its namespace deleted with every
// object in it and made again, and the publication of the last deployment given again (usedBefore).
const namespaceDeleted = "namespace-deleted"

// The two lines of each upgrade where TRAIN proved the measurement and then held it under another identity:
// the new pods do not serve, and the version in service still does.
const (
	entryMoved  = "entry-under-another-identity"
	startsAgain = "serving-version-starts-again"
)

// publicationProof is the outcome that lets a form's deployment go ahead.
var publicationProof = map[string]string{"publish": "published", "verify": "verified"}

// publicationVersions are the two versions the run deploys: the first installed, the second the upgrade.
var publicationVersions = map[string]string{"install": "record-1.json", "upgrade": "record-2.json"}

// rebuilt is the second version built again, which the run tries and never deploys.
const rebuilt = "rebuilt"

// publicationVersion is a version's measurement record: what runs, and its measurement under test.
type publicationVersion struct {
	Component, Zone, ServiceTypeIdentifier, Image string
	Measurement                                   struct{ Value, ConfigSha256, RootfsSha256 string }
	Source                                        struct{ Commit string }
}

func (v publicationVersion) digest() string { return v.Image[strings.LastIndex(v.Image, "@")+1:] }

// named is the version as a publication in the list says it, and published that publication of it.
func (v publicationVersion) named() string {
	return "image-digest=" + v.digest() + ";TEEM-sha256=" + v.Measurement.Value
}

func (v publicationVersion) published(id string) string { return id + ";" + v.named() }

// measured: the value is the one its configuration and root file system give (sha256 of the two digests).
func (v publicationVersion) measured() bool {
	raw, err := hex.DecodeString(v.Measurement.ConfigSha256 + v.Measurement.RootfsSha256)
	return err == nil && len(raw) == 2*sha256.Size && fmt.Sprintf("%x", sha256.Sum256(raw)) == v.Measurement.Value
}

func readPublicationVersions(dir string) (map[string]publicationVersion, error) {
	versions := map[string]publicationVersion{}
	records := maps.Clone(publicationVersions)
	records[rebuilt] = "record-3.json"
	for stage, name := range records {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		var v publicationVersion
		if err := json.Unmarshal(raw, &v); err != nil {
			return nil, fmt.Errorf("%s/%s: %w", dir, name, err)
		}
		if i := strings.LastIndex(v.Image, "@"); i < 0 || !imageDigest.MatchString(v.Image[i+1:]) || !v.measured() {
			return nil, fmt.Errorf("%s/%s: no image by digest, or a measurement that is not its configuration's", dir, name)
		}
		if v.Component != "atls-gateway" || v.Zone == "" || v.ServiceTypeIdentifier != "spiffe://"+v.Zone+"/gateway" || v.Source.Commit == "" {
			return nil, fmt.Errorf("%s/%s: not the record of a zone's gateway", dir, name)
		}
		versions[stage] = v
	}
	a, b := versions["install"], versions["upgrade"]
	if a.digest() == b.digest() || a.Measurement.Value == b.Measurement.Value {
		return nil, fmt.Errorf("%s: the upgrade is to the same image or the same measurement", dir)
	}
	c := versions[rebuilt]
	if c.digest() == a.digest() || c.digest() == b.digest() || c.Measurement != b.Measurement {
		return nil, fmt.Errorf("%s: the second version built again is not another image of the same measurement", dir)
	}
	if a.Zone != b.Zone || a.Source != b.Source || c.Zone != b.Zone || c.Source != b.Source {
		return nil, fmt.Errorf("%s: the versions are not of one zone and one commit", dir)
	}
	return versions, nil
}

// publicationRecord is the committed run: its attempts in order, and the version of each stage.
type publicationRecord struct {
	attempts []publicationAttempt
	versions map[string]publicationVersion
}

func readPublicationRecord(dir string) (*publicationRecord, error) {
	if dir == "" {
		return nil, errors.New("the row needs BDD_ATLS_PUBLICATION_RECORD, the --out directory of scripts/verify-atls-gateway/verify.sh --kind --publication")
	}
	if err := passedRun(dir, "verify-train-publication"); err != nil {
		return nil, err
	}
	lines, err := readLines(filepath.Join(dir, "publication.jsonl"))
	if err != nil {
		return nil, err
	}
	attempts := make([]publicationAttempt, len(lines))
	for i, line := range lines {
		if err := json.Unmarshal([]byte(line), &attempts[i]); err != nil {
			return nil, fmt.Errorf("%s/publication.jsonl, line %d: %w", dir, i+1, err)
		}
	}
	versions, err := readPublicationVersions(dir)
	if err != nil {
		return nil, err
	}
	// The run's own verdict names every attempt, and its environment the commit the records were made at.
	verdict, err := os.ReadFile(filepath.Join(dir, "verdict.txt"))
	if err != nil {
		return nil, err
	}
	for _, a := range attempts {
		if !strings.Contains(string(verdict), "\nPASS  "+a.name()) {
			return nil, fmt.Errorf("%s/verdict.txt: no line of %s", dir, a.name())
		}
		// What the list held while its readers were given another answer is only in the verdict.
		if a.Case == "read-diverges" && !strings.Contains(string(verdict), "\nPASS  "+a.name()+": the write was stored and readers were still given") {
			return nil, fmt.Errorf("%s/verdict.txt: %s without the list that held the write", dir, a.name())
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "environment.json"))
	if err != nil {
		return nil, err
	}
	var env struct {
		Commit string
		Images map[string]string
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("%s/environment.json: %w", dir, err)
	}
	if v := versions["install"]; env.Commit != v.Source.Commit || !strings.HasSuffix(v.Image, "@"+env.Images["atls-gateway"]) {
		return nil, fmt.Errorf("%s: environment.json is of another commit or image than the records", dir)
	}
	return &publicationRecord{attempts, versions}, nil
}

// publishedBeforeDeployed decides the record: in each form, a first install and then an upgrade of the
// gateway's release went ahead exactly once, on the publisher's proof of that version's measurement, after
// every refusal of the form had left the release, the pods of both roles, the attester, its material and what it
// gives as they were, and then, where another writer keeps the list, the first version again; and each upgrade shows the new pods refusing to serve while TRAIN holds their
// measurement under another identity, with the version in service still presenting its own.
func (r *publicationRecord) publishedBeforeDeployed() error {
	type stage struct{ form, name string }
	left := map[stage]map[string]bool{}
	for form, refusals := range publicationRefusals {
		for name := range publicationVersions {
			left[stage{form, name}] = map[string]bool{}
			for refusal := range refusals {
				if only := caseOf[refusal]; only == "" || only == name {
					left[stage{form, name}][refusal] = true
				}
			}
			if name == "upgrade" {
				left[stage{form, name}][entryMoved], left[stage{form, name}][startsAgain] = true, true
			}
		}
	}
	back, again := stage{"verify", rollback}, stage{"verify", namespaceDeleted}
	left[back], left[again] = map[string]bool{}, map[string]bool{usedBefore: true}
	last := map[string]publicationAttempt{} // the form's attempt before this one
	deployed := map[stage]bool{}
	entry, namespace := "", "" // the one entry of the one list every attempt asks about, and the gateway's namespace
	var used []string          // the publications used so far: no uninstall takes one back
	for _, a := range r.attempts {
		at, install := stage{a.Form, a.Stage}, stage{a.Form, "install"}
		if left[at] == nil || deployed[at] || (a.Stage == "upgrade" && !deployed[install]) || (at == back && !deployed[stage{a.Form, "upgrade"}]) || (at == again && len(deployed) != 5) {
			return fmt.Errorf("%s: not an attempt of the run, or out of its order", a.name())
		}
		if !a.recorded() {
			return fmt.Errorf("%s: the state before or after it is not recorded", a.name())
		}
		if err := a.startsFrom(last[a.Form], r.versions); err != nil {
			return err
		}
		if !a.read(r.versions) {
			return fmt.Errorf("%s: what the attester gives was not read (%q, %q)", a.name(), *a.Presented.Before, *a.Presented.After)
		}
		if a.Train != nil {
			if asked := a.Train.Framework + " " + a.Train.UUID; entry == "" {
				entry = asked
			} else if asked != entry {
				return fmt.Errorf("%s: asked about another entry of TRAIN (%s) than the attempts before it (%s)", a.name(), asked, entry)
			}
		}
		if !slices.Equal(a.Used.Before, used) {
			return fmt.Errorf("%s: the publications used before it are %v, not the ones the deployments before it used %v", a.name(), a.Used.Before, used)
		}
		used = a.Used.After
		if namespace == "" {
			namespace = a.NamespaceUID
		}
		if (a.NamespaceUID == namespace) == (at == again) {
			return fmt.Errorf("%s: in the namespace %s, of the attempts before it %s", a.name(), a.NamespaceUID, namespace)
		}
		version, other := r.versions["install"], r.versions["upgrade"]
		if a.Stage == "upgrade" && a.Case != ofTheNewer {
			version, other = other, version
		}
		if a.Case == ofTheSame {
			version, other = r.versions[rebuilt], r.versions["upgrade"]
		}
		var err error
		switch a.Case {
		case "confirmed":
			err, deployed[at] = a.wentAhead(version), true
			if l := last[a.Form]; err == nil && a.Form == "verify" && a.Stage == "upgrade" && (l.Case != ofTheNewer || l.PublicationGiven != a.PublicationGiven) {
				return fmt.Errorf("%s: not right after %s, on the same publication", a.name(), ofTheNewer)
			}
		case entryMoved:
			err = a.notServed(version)
		case startsAgain:
			if last[a.Form].Case != entryMoved {
				return fmt.Errorf("%s: not right after %s", a.name(), entryMoved)
			}
			err = a.servesAgain(r.versions["install"], entry)
		default:
			err = a.refusedAsItWas(version, other)
		}
		if err != nil {
			return err
		}
		// While one version replaces the other the list holds both, before the attempt and after it.
		if ofOther := a.Case == ofTheOlder || a.Case == ofTheNewer || a.Case == ofTheSame; ofOther || (a.Case == "confirmed" && a.Stage != "install") {
			for _, v := range r.versions {
				if !slices.Contains(a.Train.After, v.Measurement.Value) || (ofOther && !slices.Contains(a.Train.Before, v.Measurement.Value)) {
					return fmt.Errorf("%s: not both versions in the list with a publication of the other one, or of its own: %v to %v", a.name(), a.Train.Before, a.Train.After)
				}
			}
		}
		delete(left[at], a.Case)
		last[a.Form] = a
	}
	for at, refusals := range left {
		if (!deployed[at] && at != again) || len(refusals) > 0 {
			return fmt.Errorf("%s, %s: the record holds no confirmed deployment (%t) or lacks refusals %v", at.form, at.name, deployed[at], refusals)
		}
	}
	return nil
}

// startsFrom: the first install starts with no pod of the gateway, the upgrade with both roles on the first
// version and the attester, the way back with them on the second, and every attempt from what the form's attempt before it left.
func (a publicationAttempt) startsFrom(last publicationAttempt, versions map[string]publicationVersion) error {
	if a.Stage == namespaceDeleted {
		// No gateway any more, the attester as the last deployment left it, and that deployment's own publication.
		if *a.Release.Before != 0 || len(a.Pods.Before) != 0 || *last.Presented.After != *a.Presented.Before || !samePods(last.Attester.After, a.Attester.Before) ||
			!reflect.DeepEqual(last.Material.After, a.Material.Before) || !maps.Equal(last.AttesterReleases.After, a.AttesterReleases.Before) ||
			last.Case != "confirmed" || a.PublicationGiven != last.PublicationGiven {
			return fmt.Errorf("%s: not the last deployment's publication %s again, with the gateway gone: %s", a.name(), last.PublicationGiven, a.PublicationGiven)
		}
		return nil
	}
	if install := a.Stage == "install"; install != (*a.Release.Before == 0) || (last.Form != "" && *a.Release.Before != *last.Release.After) {
		return fmt.Errorf("%s: not an attempt at the %s, from revision %d", a.name(), a.Stage, *a.Release.Before)
	}
	if last.Form != "" && (*last.Presented.After != *a.Presented.Before || !samePods(last.Pods.After, a.Pods.Before) || !samePods(last.Attester.After, a.Attester.Before) || !reflect.DeepEqual(last.Material.After, a.Material.Before) ||
		!maps.Equal(last.AttesterReleases.After, a.AttesterReleases.Before)) {
		return fmt.Errorf("%s: does not start from what %s left", a.name(), last.name())
	}
	if a.Stage == "install" {
		if len(a.Pods.Before) != 0 {
			return fmt.Errorf("%s: a first install with the gateway already there", a.name())
		}
		return nil
	}
	serving := versions["install"]
	if a.Stage == rollback {
		serving = versions["upgrade"]
	}
	if err := podsOf(a.Pods.Before, serving.Image, "egress", "ingress"); err != nil {
		return fmt.Errorf("%s: before the %s: %w", a.name(), a.Stage, err)
	}
	if err := podsOf(a.Attester.Before, "", "cmcd", "estserver"); err != nil {
		return fmt.Errorf("%s: before the %s, the attester: %w", a.name(), a.Stage, err)
	}
	return nil
}

// samePods: the same pods, whether or not they are ready at that moment.
func samePods(a, b []gatewayPod) bool {
	return slices.EqualFunc(a, b, func(p, q gatewayPod) bool { return p.UID == q.UID && p.Role == q.Role && p.Image == q.Image })
}

// podsOf: ready pods of the roles and no other, each of the image when one is given.
func podsOf(pods []gatewayPod, image string, roles ...string) error {
	found := map[string]bool{}
	for _, p := range pods {
		if p.UID == "" || !p.Ready || (image != "" && (!imageDigest.MatchString(p.Image) || !strings.HasSuffix(image, "@"+p.Image))) {
			return fmt.Errorf("pod %s is not a ready pod of the image %s", p.Name, image)
		}
		found[p.Role] = true
	}
	if got := slices.Sorted(maps.Keys(found)); !slices.Equal(got, roles) {
		return fmt.Errorf("the pods are of %v, not of %v", got, roles)
	}
	return nil
}

// asked: the publisher's line is of this form's action, on the version's image, under the gateway's identity.
func (a publicationAttempt) asked(version publicationVersion) error {
	if t := a.Train; t.Action != a.Form || t.Image != version.Image || t.ServiceTypeIdentifier != version.ServiceTypeIdentifier || t.UUID == "" || t.Framework == "" {
		return fmt.Errorf("%s: TRAIN was asked to %s %s of %s, not about the version", a.name(), t.Action, t.Image, t.ServiceTypeIdentifier)
	}
	return nil
}

// onItsOwn: the questions of a run that used a publication asked for one made for it, which no deployment had
// used, and the list held that one, of this version; it is the only one used since. The form that publishes makes one for
// each question; the other asks for its record's both times.
func (a publicationAttempt) onItsOwn(version publicationVersion) error {
	ids := a.TrainPublications
	if len(ids) != 2 || slices.Contains(ids, "") || (ids[0] == ids[1]) != (a.Form == "verify") || (a.PublicationGiven == ids[0]) != (a.Form == "verify") {
		return fmt.Errorf("%s: asked for publications %v, given %q", a.name(), ids, a.PublicationGiven)
	}
	if p, own := a.Train.Publication, version.published(ids[0]); p.Record != own || !slices.Equal(p.Listed, []string{own}) || (a.Form == "publish" && slices.Contains(p.Before, own)) {
		return fmt.Errorf("%s: the list did not hold the publication made for this deployment: %v", a.name(), p)
	}
	if slices.Contains(a.Used.Before, ids[1]) || !slices.Equal(a.Used.After, slices.Sorted(slices.Values(append(slices.Clone(a.Used.Before), ids[1])))) {
		return fmt.Errorf("%s: did not use its own publication %s alone: %v to %v", a.name(), ids[1], a.Used.Before, a.Used.After)
	}
	return nil
}

// answered: the list's server answered the publisher's write with one of the statuses; none given, nothing
// was written.
func (a publicationAttempt) answered(statuses ...int) bool {
	if got := a.Train.TSPA.Status; got != nil {
		return slices.Contains(statuses, *got)
	}
	return len(statuses) == 0
}

// refusedAsItWas: the attempt to deploy the version was refused for what its case is about, and changed nothing.
// The other version is the one whose publication the cases of another version are given.
func (a publicationAttempt) refusedAsItWas(version, other publicationVersion) error {
	want, known := publicationRefusals[a.Form][a.Case]
	got, outcomes := "", []string{}
	if a.Train != nil {
		got = a.Train.Outcome
	}
	if want.outcome != "" {
		outcomes = append(outcomes, want.outcome)
	}
	if a.Case == "second-question-lost" {
		second := publicationLost[a.Form][0]
		if len(a.TrainOutcomes) == 2 && slices.Contains(publicationLost[a.Form], a.TrainOutcomes[1]) {
			second = a.TrainOutcomes[1]
		}
		outcomes = append(outcomes, second)
		want.says += second + ")"
	}
	switch {
	case !known || a.Exit == nil || *a.Exit == 0 || !strings.Contains(a.Message, want.says):
		return fmt.Errorf("%s: not a refusal the row knows (%q)", a.name(), a.Message)
	case got != want.outcome:
		return fmt.Errorf("%s: the publisher's outcome is %q, not %q", a.name(), got, want.outcome)
	case !slices.Equal(a.TrainOutcomes, outcomes):
		return fmt.Errorf("%s: TRAIN answered the run's questions with %v, not %v", a.name(), a.TrainOutcomes, outcomes)
	case *a.Release.Before != *a.Release.After || !reflect.DeepEqual(a.Pods.Before, a.Pods.After):
		return fmt.Errorf("%s: the refusal did not leave the release and its pods as they were", a.name())
	case !reflect.DeepEqual(a.Attester.Before, a.Attester.After) || !reflect.DeepEqual(a.Material.Before, a.Material.After) || !maps.Equal(a.AttesterReleases.Before, a.AttesterReleases.After):
		return fmt.Errorf("%s: the refusal did not leave the attester and its material as they were", a.name())
	case *a.Presented.Before != *a.Presented.After:
		return fmt.Errorf("%s: the refusal changed the measurement the gateway in service presents", a.name())
	case !slices.Equal(a.Used.Before, a.Used.After):
		return fmt.Errorf("%s: the refusal used a publication", a.name())
	}
	if a.Case == usedBefore && (!slices.Contains(a.Used.Before, a.PublicationGiven) || !strings.Contains(a.Message, a.PublicationGiven)) {
		return fmt.Errorf("%s: publication %q had not been used by a deployment before", a.name(), a.PublicationGiven)
	}
	if a.Train == nil {
		return nil
	}
	if err := a.asked(version); err != nil {
		return err
	}
	if a.Case == "second-question-lost" {
		// The measurement is in the list: what was lost is the second answer.
		if !slices.Contains(a.Train.After, version.Measurement.Value) {
			return fmt.Errorf("%s: the first question was not answered with the measurement", a.name())
		}
		return nil
	}
	if a.Case != "train-unreachable" && !a.answered(want.status...) {
		return fmt.Errorf("%s: the list's server did not answer the write as the case needs (%v)", a.name(), want.status)
	}
	// The publication this deployment asked for, and the one the list held before and after.
	p, id, held := a.Train.Publication, a.TrainPublications[0], ""
	if len(p.Listed) == 1 && slices.Equal(p.Before, p.Listed) {
		held = p.Listed[0]
	}
	if a.Case == ofTheOlder || a.Case == ofTheNewer || a.Case == ofTheSame {
		// Both versions were in the list, and the one publication there was the other version's, used by nobody.
		if !slices.Contains(a.Train.Before, version.Measurement.Value) || !slices.Contains(a.Train.Before, other.Measurement.Value) || id == "" || id != a.PublicationGiven ||
			p.Record != version.published(id) || held != other.published(id) || slices.Contains(a.Used.Before, id) {
			return fmt.Errorf("%s: not both versions in the list with a publication of the other one: %v", a.name(), p)
		}
		if !strings.Contains(a.Message, "the publication "+id+" was made for "+other.named()+", and this deployment is of "+version.named()) {
			return fmt.Errorf("%s: the refusal does not say which version the publication is of (%q)", a.name(), a.Message)
		}
		return nil
	}
	if a.Case == neverStored || a.Case == neverMade {
		// The measurement was there, by another publication than the one this deployment asked for.
		if !slices.Contains(a.Train.Before, version.Measurement.Value) || id == "" || p.Record != version.published(id) || held == p.Record || !strings.HasSuffix(held, ";"+version.named()) ||
			slices.Contains(a.Used.Before, id) || (a.PublicationGiven == id) != (a.Form == "verify") {
			return fmt.Errorf("%s: not a measurement in the list by an earlier publication alone: %v", a.name(), p)
		}
		return nil
	}
	// What was refused is a measurement readers of the list were not given.
	if slices.Contains(a.Train.Before, version.Measurement.Value) || (a.Form == "verify" && slices.Contains(a.Train.After, version.Measurement.Value)) {
		return fmt.Errorf("%s: refused with the measurement in the list", a.name())
	}
	return nil
}

// notServed: TRAIN proved the measurement to the run's two questions and the attester was brought to it; by the
// time the new pods asked, the entry was under another identity than the one of their certificate. Neither
// role served, the pods in service stayed, and the attester gives the measurement of the version they run again.
func (a publicationAttempt) notServed(version publicationVersion) error {
	proof := publicationProof[a.Form]
	if a.Exit == nil || *a.Exit == 0 || a.Train == nil || a.Train.Outcome != proof || !slices.Equal(a.TrainOutcomes, []string{proof, proof}) ||
		!strings.Contains(a.Message, "rolled it back") || !slices.Contains(a.Train.After, version.Measurement.Value) {
		return fmt.Errorf("%s: not a deployment that failed after TRAIN proved its measurement twice: %v", a.name(), a.TrainOutcomes)
	}
	if err := errors.Join(a.asked(version), a.onItsOwn(version)); err != nil {
		return err
	}
	roles := map[string]bool{}
	for _, s := range a.RefusedStarts {
		if s.Reason != "own_measurement_refused" || s.Code != "CHAN-MEASUREMENT-UNPUBLISHED" || s.Identity != version.ServiceTypeIdentifier ||
			s.UID == "" || slices.ContainsFunc(a.Pods.Before, func(p gatewayPod) bool { return p.UID == s.UID }) {
			return fmt.Errorf("%s: %v is not a new pod that found no entry of its own", a.name(), s)
		}
		roles[s.Role] = true
	}
	switch {
	case !roles["egress"] || !roles["ingress"] || len(roles) != 2:
		return fmt.Errorf("%s: the starts refused are not of both roles: %v", a.name(), a.RefusedStarts)
	case len(a.Started) > 0 || *a.Release.After != *a.Release.Before+2:
		return fmt.Errorf("%s: a new pod served, or the release was not rolled back (revision %d to %d)", a.name(), *a.Release.Before, *a.Release.After)
	case !reflect.DeepEqual(a.Pods.Before, a.Pods.After):
		return fmt.Errorf("%s: the pods in service are not the ones from before", a.name())
	case len(a.Material.After) != 2 || !reflect.DeepEqual(contents(a.Material.Before), contents(a.Material.After)) || slices.ContainsFunc(a.Material.After, func(m materialObject) bool { return m.Content == "" }):
		return fmt.Errorf("%s: the attester's material does not hold what it held", a.name())
	case *a.Presented.Before != *a.Presented.After:
		return fmt.Errorf("%s: the gateway in service was left presenting another measurement", a.name())
	}
	if m := a.EntryMovedTo; m == nil || m.UUID != a.Train.UUID || m.Identity == "" || m.Identity == version.ServiceTypeIdentifier || !slices.Contains(m.Values, version.Measurement.Value) {
		return fmt.Errorf("%s: the list did not hold the measurement under another identity: %v", a.name(), m)
	}
	// The attester had been on the new material, and was put back: other writes, other pods, and said.
	written := !slices.ContainsFunc(a.Material.After, func(m materialObject) bool { return slices.Contains(a.Material.Before, m) })
	replaced := !slices.ContainsFunc(a.Attester.After, func(p gatewayPod) bool {
		return slices.ContainsFunc(a.Attester.Before, func(b gatewayPod) bool { return b.UID == p.UID })
	})
	if !written || !replaced || !a.upgradedAndBack() || !a.AttesterPutBack {
		return fmt.Errorf("%s: the attester was not changed and put back", a.name())
	}
	if err := podsOf(a.Attester.After, "", "cmcd", "estserver"); err != nil {
		return fmt.Errorf("%s: the attester put back: %w", a.name(), err)
	}
	return nil
}

// servesAgain: after that failure a pod of the version in service, deleted, came back: ready, on that
// version's own measurement, found in TRAIN under its own identity. Nothing else changed.
func (a publicationAttempt) servesAgain(serving publicationVersion, entry string) error {
	if a.Exit == nil || *a.Exit != 0 || a.Train != nil || *a.Release.Before != *a.Release.After || *a.Presented.Before != *a.Presented.After ||
		!reflect.DeepEqual(a.Attester.Before, a.Attester.After) || !reflect.DeepEqual(a.Material.Before, a.Material.After) || !maps.Equal(a.AttesterReleases.Before, a.AttesterReleases.After) ||
		!slices.Equal(a.Used.Before, a.Used.After) {
		return fmt.Errorf("%s: more than a pod changed", a.name())
	}
	isNew := func(p gatewayPod) bool {
		return !slices.ContainsFunc(a.Pods.Before, func(b gatewayPod) bool { return b.UID == p.UID })
	}
	if n := len(slices.DeleteFunc(slices.Clone(a.Pods.After), func(p gatewayPod) bool { return !isNew(p) })); n != 1 || len(a.Pods.After) != len(a.Pods.Before) {
		return fmt.Errorf("%s: %d new pod(s), not the one that replaced the deleted", a.name(), n)
	}
	if err := podsOf(a.Pods.After, serving.Image, "egress", "ingress"); err != nil {
		return fmt.Errorf("%s: %w", a.name(), err)
	}
	return a.startedOnOwn(serving, entry, slices.DeleteFunc(slices.Clone(a.Pods.After), func(p gatewayPod) bool { return !isNew(p) }))
}

// startedOnOwn: each of the pods recorded that it serves, on evidence it verified and on the entry of TRAIN
// that holds its own measurement under the identity of its certificate.
func (a publicationAttempt) startedOnOwn(version publicationVersion, entry string, pods []gatewayPod) error {
	for _, p := range pods {
		if !slices.ContainsFunc(a.Started, func(s gatewayStart) bool {
			return s.UID == p.UID && s.Role == p.Role && s.Reason == "evidence_verified" && s.Identity == version.ServiceTypeIdentifier && s.Expected > 0 &&
				s.Entry != "" && (entry == s.Entry || strings.HasSuffix(entry, " "+s.Entry))
		}) {
			return fmt.Errorf("%s: %s pod %s did not start on its own entry in TRAIN: %v", a.name(), p.Role, p.Name, a.Started)
		}
	}
	return nil
}

func (a publicationAttempt) wentAhead(version publicationVersion) error {
	proof, value := publicationProof[a.Form], version.Measurement.Value
	if a.Exit == nil || *a.Exit != 0 || a.Train == nil || a.Train.Outcome != proof || !slices.Contains(a.Train.After, value) {
		return fmt.Errorf("%s: without the publisher's proof %q of the version's measurement", a.name(), proof)
	}
	if err := a.asked(version); err != nil {
		return err
	}
	if !slices.Equal(a.TrainOutcomes, []string{proof, proof}) {
		return fmt.Errorf("%s: TRAIN answered the run's two questions with %v", a.name(), a.TrainOutcomes)
	}
	if err := a.onItsOwn(version); err != nil {
		return err
	}
	if a.Form == "publish" && (slices.Contains(a.Train.Before, value) || !a.answered(200, 201)) {
		return fmt.Errorf("%s: the measurement was in the list before this deployment published it", a.name())
	}
	if a.Form == "verify" && !a.answered() {
		return fmt.Errorf("%s: the deployment wrote to the list another writer keeps", a.name())
	}
	if *a.Release.After != *a.Release.Before+1 {
		return fmt.Errorf("%s: revision %d to %d", a.name(), *a.Release.Before, *a.Release.After)
	}
	// The run that went ahead is the one that brings the attester to the new material: what the refusals
	// left alone is what this one changed.
	for what, pods := range map[string]beforeAfter{"gateway": a.Pods, "attester": a.Attester} {
		for _, p := range pods.After {
			if slices.ContainsFunc(pods.Before, func(b gatewayPod) bool { return b.UID == p.UID }) {
				return fmt.Errorf("%s: %s pod %s is not a new pod", a.name(), what, p.Name)
			}
		}
	}
	if len(a.Material.After) != 2 || slices.ContainsFunc(a.Material.After, func(m materialObject) bool { return m.Version == "" || slices.Contains(a.Material.Before, m) }) {
		return fmt.Errorf("%s: the attester's material is not new: %v", a.name(), a.Material)
	}
	if err := podsOf(a.Attester.After, "", "cmcd", "estserver"); err != nil {
		return fmt.Errorf("%s: after the deployment, the attester: %w", a.name(), err)
	}
	if err := podsOf(a.Pods.After, version.Image, "egress", "ingress"); err != nil {
		return fmt.Errorf("%s: after the deployment: %w", a.name(), err)
	}
	if *a.Presented.After != value {
		return fmt.Errorf("%s: the gateway does not present the version's measurement after the deployment", a.name())
	}
	return a.startedOnOwn(version, a.Train.UUID, a.Pods.After)
}

// ownEntries: the TRAIN entry each zone's gateway found itself under when it started, the same in both its roles.
func (r *gatewayRecord) ownEntries() (map[string]string, error) {
	own := map[string]string{}
	for _, key := range []string{"a-egress", "a-ingress", "b-egress", "b-ingress"} {
		zone, started := key[:1], 0
		for _, e := range r.decisions[key] {
			if e.Decision != "started" {
				continue
			}
			if e.Train == nil || e.Train.EntryUUID == "" || e.Train.ExpectedCount < 1 || e.Identity != "spiffe://zone-"+zone+"/gateway" {
				return nil, fmt.Errorf("%s/decisions-%s.jsonl: a start without the gateway's own TRAIN entry", r.dir, key)
			}
			if own[zone] == "" {
				own[zone] = e.Train.EntryUUID
			}
			if started++; own[zone] != e.Train.EntryUUID {
				return nil, fmt.Errorf("%s/decisions-%s.jsonl: zone %s's gateway started on two entries", r.dir, key, zone)
			}
		}
		if started == 0 {
			return nil, fmt.Errorf("%s/decisions-%s.jsonl: no start", r.dir, key)
		}
	}
	if own["a"] == own["b"] {
		return nil, fmt.Errorf("%s: both zones' gateways started on one entry", r.dir)
	}
	return own, nil
}

// peerZone is the other zone of the run, whose list holds a zone's gateway.
var peerZone = map[string]string{"a": "b", "b": "a"}

// publishedByDeployment: the first the publisher wrote of each zone's gateway in the other zone's list is by its own
// deployment, read back as that deployment's publication, of the image of the run, before it rolled out.
func (r *gatewayRecord) publishedByDeployment() error {
	own, err := r.ownEntries()
	if err != nil {
		return err
	}
	var env struct{ Images map[string]string }
	raw, err := os.ReadFile(filepath.Join(r.dir, "environment.json"))
	if err == nil {
		err = json.Unmarshal(raw, &env)
	}
	if err != nil {
		return fmt.Errorf("%s/environment.json: %w", r.dir, err)
	}
	verdict, err := os.ReadFile(filepath.Join(r.dir, "verdict.txt"))
	if err != nil {
		return err
	}
	for zone, list := range peerZone {
		name, identity := "train-publish-"+list+".txt", "spiffe://zone-"+zone+"/gateway"
		lines, err := readLines(filepath.Join(r.dir, name))
		if err != nil {
			return err
		}
		if len(lines) == 0 {
			return fmt.Errorf("%s/%s: no publication", r.dir, name)
		}
		var e struct {
			Action, Outcome, UUID, Image, ServiceTypeIdentifier string
			Before, After                                       []string
			Publication                                         struct {
				Record string
				Listed []string
			}
		}
		if first, ok := strings.CutPrefix(lines[0], "EVENT_JSON="); !ok || json.Unmarshal([]byte(first), &e) != nil {
			return fmt.Errorf("%s/%s: the first line is no evidence of a publisher", r.dir, name)
		}
		digest := env.Images["atls-gateway"]
		if e.Action != "publish" || e.Outcome != "published" || e.UUID != own[zone] || e.ServiceTypeIdentifier != identity || digest == "" ||
			!strings.HasSuffix(e.Image, "@"+digest) || len(e.Before) != 0 || len(e.After) != 1 {
			return fmt.Errorf("%s/%s: not the first publication of zone %s's gateway", r.dir, name, zone)
		}
		id, version, _ := strings.Cut(e.Publication.Record, ";")
		if id == "" || version != "image-digest="+digest+";TEEM-sha256="+e.After[0] || !slices.Equal(e.Publication.Listed, []string{e.Publication.Record}) {
			return fmt.Errorf("%s/%s: the list read back does not hold the publication of that deployment", r.dir, name)
		}
		if said := fmt.Sprintf("\nPASS  zone %s: the gateway's deployment published its measurement (%.12s…) into zone %s's list, read back, before it rolled out, under %s\n",
			zone, e.After[0], list, identity); !strings.Contains(string(verdict), said) {
			return fmt.Errorf("%s/verdict.txt: zone %s's gateway was not published before it rolled out", r.dir, zone)
		}
	}
	return nil
}

// resolvedFromTRAIN: each channel recorded at either end names the TRAIN entry whose measurement vouched for the
// peer, which is the one the peer's gateway started on.
func (r *gatewayRecord) resolvedFromTRAIN() error {
	own, err := r.ownEntries()
	if err != nil {
		return err
	}
	for key, events := range r.decisions {
		n, peer := 0, peerZone[key[:1]]
		for _, e := range events {
			if e.Decision != "established" {
				continue
			}
			if n++; e.Train == nil || e.Train.TrustList == "" || e.Train.ExpectedCount < 1 || e.Train.EntryUUID != own[peer] || e.Peer != "spiffe://zone-"+peer+"/gateway" {
				return fmt.Errorf("%s/decisions-%s.jsonl: a channel without the TRAIN entry of its peer", r.dir, key)
			}
		}
		if n == 0 {
			return fmt.Errorf("%s/decisions-%s.jsonl: no channel", r.dir, key)
		}
	}
	return nil
}

// refusedByTRAIN: with the peer's published measurement another one, and with none published, both of
// zone B's roles refused the peer and neither caller got an answer.
func (r *gatewayRecord) refusedByTRAIN() error {
	verdict, err := os.ReadFile(filepath.Join(r.dir, "verdict.txt"))
	if err != nil {
		return err
	}
	for what, code := range map[string]string{"mismatch": "CHAN-MEASUREMENT-MISMATCH", "unpublished": "CHAN-MEASUREMENT-UNPUBLISHED"} {
		for key, direction := range map[string]string{"b-ingress": "zone a -> zone b", "b-egress": "zone b -> zone a"} {
			refused := false
			for _, e := range r.decisions[key] {
				refused = refused || (e.Decision == "refused" && e.Code == code && e.Peer == "spiffe://zone-a/gateway")
			}
			if !refused {
				return fmt.Errorf("%s/decisions-%s.jsonl: no refusal %s of zone A's gateway", r.dir, key, code)
			}
			calls := 0
			for _, line := range r.calls {
				if got, ok := strings.CutPrefix(line, direction+", "+what+": "); ok {
					if calls++; !strings.HasPrefix(got, "000") {
						return fmt.Errorf("%s: %s, %s: the caller was answered %q", r.dir, direction, what, got)
					}
				}
			}
			if calls == 0 {
				return fmt.Errorf("%s: %s, %s: no call", r.dir, direction, what)
			}
			// That nothing was established and nothing reached the echo is only in the verdict.
			if said := "\nPASS  " + direction + ", " + what + ": zone B's " + key[2:] + " refused (" + code + "), established nothing, the caller got no answer and the echo no request\n"; !strings.Contains(string(verdict), said) {
				return fmt.Errorf("%s/verdict.txt: %s, %s: no line of a refusal that let nothing through", r.dir, direction, what)
			}
		}
	}
	return nil
}

func (c *channelRows) loadPublication() error {
	return c.check(func() error {
		dir := recordDir("BDD_ATLS_PUBLICATION_RECORD")
		c.report = append(c.report, "publication record: "+dir)
		r, err := readPublicationRecord(dir)
		if err != nil {
			return err
		}
		c.publication = r
		return r.publishedBeforeDeployed()
	})
}
