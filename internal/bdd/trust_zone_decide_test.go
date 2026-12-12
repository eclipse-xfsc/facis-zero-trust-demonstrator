package bdd

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// trustZoneRecords is the run of scripts/train-resolve/trust-zone-read.sh on zones A and B of
// 9 December 2026.
const trustZoneRecords = "docs/evidences/bdd-zt-003-2026-12-09"

func trustZoneDecide(dirs ...string) error {
	var records []*trustZoneRecord
	for _, dir := range dirs {
		r, err := readTrustZoneRecord(dir)
		if err != nil {
			return err
		}
		records = append(records, r)
	}
	return decideTrustZone(records)
}

type jsonObject = map[string]any

// recordCopy is a copy of a zone's record with every file passed through change, which returns nil
// to leave a file out.
func recordCopy(t *testing.T, src string, change func(name string, raw []byte) []byte) string {
	t.Helper()
	dir := t.TempDir()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if raw = change(e.Name(), raw); raw == nil {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// withEnvironment is a copy of a zone's record with its environment.json edited.
func withEnvironment(t *testing.T, src string, edit func(env jsonObject)) string {
	t.Helper()
	return recordCopy(t, src, func(name string, raw []byte) []byte {
		if name != "environment.json" {
			return raw
		}
		var env jsonObject
		if err := json.Unmarshal(raw, &env); err != nil {
			t.Fatal(err)
		}
		edit(env)
		out, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		return out
	})
}

// withProbes is a copy of a zone's record with probe.jsonl rewritten: edit is given every
// verification in order and returns the lines that take its place.
func withProbes(t *testing.T, src string, edit func(p jsonObject) []jsonObject) string {
	t.Helper()
	return recordCopy(t, src, func(name string, raw []byte) []byte {
		if name != "probe.jsonl" {
			return raw
		}
		out := []byte{}
		for line := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
			var p jsonObject
			if err := json.Unmarshal([]byte(line), &p); err != nil {
				t.Fatal(err)
			}
			for _, q := range edit(p) {
				b, err := json.Marshal(q)
				if err != nil {
					t.Fatal(err)
				}
				out = append(append(out, b...), '\n')
			}
		}
		return out
	})
}

// The ZT-03 decider accepts the two zones' records of 9 December, and refuses them when either half
// of the Then is missing, when the two records do not come from two cluster contexts, and with any
// other fact the row is decided from taken out. Every case changes one fact of a copy of the record
// and names the refusal that fact must cause.
func TestTrustZoneRecordDecider(t *testing.T) {
	a, b := repoPath(trustZoneRecords+"/zone-a"), repoPath(trustZoneRecords+"/zone-b")
	if err := trustZoneDecide(a, b); err != nil {
		t.Fatal(err)
	}
	if err := trustZoneDecide(b, a); err != nil {
		t.Fatalf("the two zones given in the other order: %v", err)
	}
	ra, err := readTrustZoneRecord(a)
	if err != nil {
		t.Fatal(err)
	}
	peerOfA, _ := ra.peerRead()

	// The single-zone reads of 5 and 8 December name no cluster and are not one run.
	earlier := trustZoneDecide(repoPath("docs/evidences/train-read-zone-a-2026-12-08"), repoPath("docs/evidences/train-read-zone-b-2026-12-05"))
	for _, want := range []string{"does not name its cluster", "one cluster context", "two commits", "of each other"} {
		if earlier == nil || !strings.Contains(earlier.Error(), want) {
			t.Errorf("the earlier single-zone records: %v, want an error naming %q", earlier, want)
		}
	}

	// One edit of a JSON object.
	set := func(key string, value any) func(jsonObject) { return func(o jsonObject) { o[key] = value } }
	drop := func(keys ...string) func(jsonObject) {
		return func(o jsonObject) {
			for _, key := range keys {
				delete(o, key)
			}
		}
	}
	in := func(section string, edit func(jsonObject)) func(jsonObject) {
		return func(o jsonObject) { edit(o[section].(jsonObject)) }
	}
	env := func(src string, edit func(jsonObject)) string { return withEnvironment(t, src, edit) }
	// probe changes the verifications of one case: one attempt, or every attempt with 0.
	probe := func(src, name string, attempt int, edits ...func(jsonObject)) string {
		t.Helper()
		found := false
		dir := withProbes(t, src, func(p jsonObject) []jsonObject {
			if p["case"] == name && (attempt == 0 || p["attempt"] == float64(attempt)) {
				found = true
				for _, edit := range edits {
					edit(p)
				}
			}
			return []jsonObject{p}
		})
		if !found {
			t.Fatalf("the record holds no verification %s, attempt %d", name, attempt)
		}
		return dir
	}
	// added appends a changed copy of one verification under a case of its own.
	added := func(src, name string, attempt int, edits ...func(jsonObject)) string {
		return withProbes(t, src, func(p jsonObject) []jsonObject {
			if p["case"] != name || p["attempt"] != float64(attempt) {
				return []jsonObject{p}
			}
			q := maps.Clone(p)
			q["case"] = "added"
			for _, edit := range edits {
				edit(q)
			}
			return []jsonObject{p, q}
		})
	}
	// text replaces a text of one file; without leaves a file out; only keeps one text of a file.
	text := func(src, file, old, replacement string) string { return mutated(t, src, file, old, replacement) }
	without := func(src, file string) string {
		return recordCopy(t, src, func(name string, raw []byte) []byte {
			if name == file {
				return nil
			}
			return raw
		})
	}
	only := func(src, file, content string) string {
		return recordCopy(t, src, func(name string, raw []byte) []byte {
			if name == file {
				return []byte(content)
			}
			return raw
		})
	}
	// at is a verification's time moved by d.
	at := func(ts string, d time.Duration) string {
		parsed, err := time.Parse(time.RFC3339, ts)
		if err != nil {
			t.Fatal(err)
		}
		return parsed.Add(d).Format(time.RFC3339Nano)
	}

	const (
		domainA        = "zone-a.trust.facis.cloud"
		domainB        = "zone-b.trust.facis.cloud"
		outsideDomain  = "zone-c.trust.example"
		outsideGateway = "spiffe://" + outsideDomain + "/gateway"
		unreachable    = "CHAN-TRUST-UNREACHABLE"
		unpublished    = "CHAN-MEASUREMENT-UNPUBLISHED"
		anEntry        = "00000000-0000-5000-8000-000000000000"
		readPassed     = "0 check(s) failed"
		outside        = "(outside the relationship)"
		notFresh       = "without a fresh resolution"
		notReady       = "resolver is not ready"
		notClean       = "not a run on a clean commit"
		notOneRead     = "not the start and the finish of one read"
		notDeclared    = "not the zones the repository declares"
		notTheGateway  = "not for zone b's gateway"
	)
	accepted := []func(jsonObject){set("outcome", "accepted"), drop("code", "reason"), set("expectedCount", 1), set("entryUUID", anEntry), set("trustList", peerOfA.TrustList)}

	for _, c := range []struct {
		name string
		dirs []string
		want string
	}{
		// The record itself.
		{"no verdict", []string{without(a, "verdict.txt"), b}, "verdict.txt"},
		{"no environment", []string{a, without(b, "environment.json")}, "environment.json"},
		{"no file of verifications", []string{without(a, "probe.jsonl"), b}, "probe.jsonl"},
		{"a failed check", []string{text(a, "verdict.txt", readPassed, "1 check(s) failed"), b}, "did not pass"},
		{"a failed check line", []string{a, text(b, "verdict.txt", "PASS  a gateway in a zone outside", "  FAIL  a gateway in a zone outside")}, "FAIL  a gateway in a zone outside"},
		{"a verdict with no passed check", []string{only(a, "verdict.txt", readPassed+"\n"), b}, "no passed check"},
		{"a verification that is not a record", []string{text(a, "probe.jsonl", `{"case":"mismatch",`, `{"case":"mismatch"`), b}, "probe.jsonl line 3"},
		{"a verification recorded twice", []string{withProbes(t, a, func(p jsonObject) []jsonObject {
			if p["case"] != "accepted" || p["attempt"] != float64(1) {
				return []jsonObject{p}
			}
			q := maps.Clone(p)
			q["outcome"], q["code"] = "refused", unreachable
			return []jsonObject{p, q}
		}), b}, "two verifications of the case"},
		{"a framework the repository does not declare", []string{a, env(b, set("framework", "other.example"))}, "declares no framework other.example"},
		{"a framework named by a path", []string{env(a, set("framework", "../trust-lists/trust.facis.cloud")), env(b, set("framework", "../trust-lists/trust.facis.cloud"))}, "is not a framework's name"},

		// The Given: two zones, separate participants, in two cluster contexts.
		{"one zone alone", []string{a}, "two records, one per zone: 1 given"},
		{"no record", nil, "two records, one per zone: 0 given"},
		{"one zone's record twice", []string{a, a}, "not two zones that name each other"},
		{"two clusters that are both zone A", []string{a, env(a, in("cluster", func(c jsonObject) { c["context"], c["uid"] = "zerotrust-c", anEntry }))}, "not two zones that name each other"},
		{"both records from one cluster context", []string{a, env(b, in("cluster", set("context", ra.env.Cluster.Context)))}, "one cluster context"},
		{"both records from one cluster", []string{a, env(b, in("cluster", set("uid", ra.env.Cluster.UID)))}, "one cluster (kube-system UID"},
		{"a record that names no cluster", []string{env(a, in("cluster", set("uid", ""))), b}, "does not name its cluster"},
		{"a record that names no context", []string{a, env(b, in("cluster", set("context", "")))}, "does not name its cluster"},
		{"a record that names no run", []string{env(a, set("run", "")), env(b, set("run", ""))}, "names no run"},
		{"a zone that is its own peer", []string{env(a, set("peer", "a")), b}, "not one zone's read of its peer"},
		{"a zone the repository does not declare", []string{env(a, set("zone", "c")), b}, "two domains are needed"},
		{"another framework of the repository", []string{a, env(b, set("framework", "facis-ztd.local"))}, notDeclared},
		{"zone B read under another framework of the repository", []string{a, env(b, func(e jsonObject) {
			e["framework"] = "facis-ztd.local"
			e["relationship"].(jsonObject)["zones"] = []jsonObject{{"name": "a", "domain": "zone-a.facis-ztd.local"}, {"name": "b", "domain": "zone-b.facis-ztd.local"}}
			e["cluster"].(jsonObject)["trustDomain"] = "zone-b.facis-ztd.local"
		})}, "two frameworks"},
		{"zones the repository does not declare", []string{env(a, in("relationship", set("zones", []jsonObject{{"name": "a", "domain": domainA}, {"name": "b", "domain": "zone-unknown.trust.facis.cloud"}}))), b}, notDeclared},
		{"a cluster that is not the zone", []string{env(a, in("cluster", set("trustDomain", domainB))), b}, "mesh trust domain"},
		{"a resolver that is not ready", []string{a, env(b, in("resolver", set("ready", "0/1")))}, notReady},
		{"a resolver with no ready count", []string{a, env(b, in("resolver", set("ready", "/1")))}, notReady},
		{"a resolver with no replica wanted", []string{env(a, in("resolver", set("ready", "0/0"))), b}, notReady},
		{"a readiness that is not a count", []string{env(a, in("resolver", set("ready", "1/1/0"))), b}, notReady},
		{"a dirty tree", []string{env(a, set("uncommittedFiles", 2)), b}, notClean},
		{"a tree whose state is not recorded", []string{a, env(b, drop("uncommittedFiles"))}, notClean},
		{"a record that names no commit", []string{env(a, set("commit", "")), env(b, set("commit", ""))}, notClean},
		{"two runs", []string{a, env(b, set("run", "another"))}, "two runs"},
		{"two commits", []string{a, env(b, set("commit", strings.Repeat("0", 40)))}, "two commits"},
		{"reads hours apart", []string{a, env(b, set("finishedAt", "2026-12-09T23:59:59Z"))}, "of each other"},
		{"a record that does not say when it finished", []string{env(a, set("finishedAt", "soon")), b}, notOneRead},
		{"a record that does not say when it started", []string{a, env(b, drop("startedAt"))}, notOneRead},
		{"a read that finished before it started", []string{env(a, set("startedAt", "2026-12-09T13:00:00Z")), b}, notOneRead},
		{"a verification dated before the read", []string{probe(a, "mismatch", 1, set("ts", "2026-12-08T12:46:31Z")), b}, "outside the read"},
		{"a verification dated after the read", []string{a, probe(b, "mismatch", 1, set("ts", "2026-12-09T12:50:00Z"))}, "outside the read"},
		{"a verification without a date", []string{probe(a, "mismatch", 1, drop("ts")), b}, "outside the read"},

		// The When: the relationship is exercised.
		{"no verification", []string{only(a, "probe.jsonl", ""), b}, "no answered verification of zone b's name"},
		{"no name outside the relationship asked", []string{a, withProbes(t, b, func(p jsonObject) []jsonObject {
			if p["case"] == "unknown-zone" || p["case"] == "outside-framework" {
				return nil
			}
			return []jsonObject{p}
		})}, "no answered verification of a name outside the relationship"},

		// The first half of the Then: each zone resolves the other.
		{"zone A's read of zone B missing", []string{withProbes(t, a, func(p jsonObject) []jsonObject {
			if p["case"] == "accepted" && p["attempt"] == float64(1) {
				return nil
			}
			return []jsonObject{p}
		}), b}, "zone a did not ask for zone b"},
		{"zone A not resolving zone B", []string{probe(a, "accepted", 1, set("outcome", "refused"), set("code", unreachable)), b}, "zone a did not resolve zone b"},
		{"zone B not resolving zone A", []string{a, probe(b, "accepted", 1, set("outcome", "refused"), set("code", unpublished))}, "zone b did not resolve zone a"},
		{"zone A answered from the cache only", []string{probe(a, "accepted", 1, set("fromCache", true)), b}, notFresh},
		{"zone B accepting with no expected value", []string{a, probe(b, "accepted", 1, set("expectedCount", 0))}, notFresh},
		{"zone B accepting without an entry", []string{a, probe(b, "accepted", 1, drop("entryUUID"))}, notFresh},
		{"zone A accepting without a trust list", []string{probe(a, "accepted", 1, drop("trustList")), b}, notFresh},
		{"zone A asking for another identity of zone B's domain", []string{probe(a, "accepted", 1, set("identity", "spiffe://"+domainB+"/anything")), b}, notTheGateway},
		{"zone A asking through a second name", []string{probe(a, "accepted", 1, set("pointers", []string{domainB, domainA})), b}, notTheGateway},
		{"zone A asking for a zone next to zone B", []string{probe(a, "accepted", 1, set("identity", "spiffe://zone-x.trust.facis.cloud/gateway"), set("pointers", []string{"zone-x.trust.facis.cloud"})), b}, notTheGateway},
		{"zone A refused at the second attempt", []string{probe(a, "accepted", 2, set("outcome", "refused"), set("code", unpublished)), b}, "attempt 2 of the accepted case"},
		{"zone B's name unknown in another verification", []string{added(a, "accepted", 1, set("outcome", "refused"), set("code", zoneUnknown), set("expectedCount", 0), drop("entryUUID", "trustList")), b}, "a name of the relationship"},
		{"zone A's name not asked in another verification", []string{a, probe(b, "unpublished", 1, set("code", unreachable))}, "a name of the relationship"},
		{"the zones reading two trust lists", []string{a, probe(b, "accepted", 0, set("trustList", "https://other.example/tspa/v1/trust.facis.cloud/trust-list"))}, "one trust list"},
		{"a trust list of another framework", []string{
			probe(a, "accepted", 0, set("trustList", "https://tspa.facis.cloud/tspa-service/tspa/v1/other.example/trust-list")),
			probe(b, "accepted", 0, set("trustList", "https://tspa.facis.cloud/tspa-service/tspa/v1/other.example/trust-list")),
		}, "not a trust list of trust.facis.cloud"},
		{"both zones finding one entry", []string{a, probe(b, "accepted", 0, set("entryUUID", peerOfA.EntryUUID))}, "one trust-list entry"},

		// The second half of the Then: a zone outside the relationship is not resolvable.
		{"an undeclared zone resolved by zone A", []string{probe(a, "unknown-zone", 1, accepted...), b}, outside},
		{"a foreign zone resolved by zone B", []string{a, probe(b, "outside-framework", 1, accepted...)}, outside},
		{"an outside zone not refused", []string{probe(a, "outside-framework", 1, set("outcome", "accepted")), b}, outside},
		{"an outside zone that could not be asked", []string{probe(a, "outside-framework", 1, set("code", unreachable)), b}, outside},
		{"an outside zone refused from the cache", []string{a, probe(b, "unknown-zone", 1, set("fromCache", true))}, outside},
		{"an outside zone with an expected value", []string{probe(a, "unknown-zone", 1, set("expectedCount", 1)), b}, outside},
		{"an outside zone with an entry found", []string{a, probe(b, "unknown-zone", 1, set("entryUUID", anEntry))}, outside},
		{"an outside zone with a trust list found", []string{a, probe(b, "outside-framework", 1, set("trustList", peerOfA.TrustList))}, outside},
		{"an outside identity accepted with no name asked", []string{added(a, "accepted", 1, set("identity", outsideGateway), drop("pointers")), b}, outside},
		{"an outside identity accepted through zone B's name", []string{added(a, "accepted", 1, set("identity", outsideGateway)), b}, outside},
		{"an outside identity accepted through two names", []string{added(a, "accepted", 1, set("identity", outsideGateway), set("pointers", []string{outsideDomain, domainB})), b}, outside},
		{"zone A's gateway accepted through an outside name", []string{a, added(b, "accepted", 1, set("pointers", []string{outsideDomain}))}, outside},
		{"no undeclared zone of the framework", []string{probe(a, "unknown-zone", 1, set("identity", "spiffe://zone-unknown.trust.example/gateway"), set("pointers", []string{"zone-unknown.trust.example"})), b}, "that the framework does not declare"},
		{"an undeclared zone not asked through its name", []string{probe(a, "unknown-zone", 1, drop("pointers")), b}, "that the framework does not declare"},
		{"no zone of another domain", []string{a, probe(b, "outside-framework", 1, set("identity", "spiffe://zone-c.trust.facis.cloud/gateway"), set("pointers", []string{"zone-c.trust.facis.cloud"}))}, "of a domain outside"},
		{"an outside zone refused before the peer was resolved", []string{probe(a, "outside-framework", 1, set("ts", at(peerOfA.TS, -time.Second))), b}, "after it resolved zone b"},
		{"an outside zone refused long after the peer was resolved", []string{
			env(probe(a, "outside-framework", 1, set("ts", at(peerOfA.TS, 2*time.Minute))), set("finishedAt", at(ra.env.FinishedAt, 3*time.Minute))), b,
		}, "after it resolved zone b"},
	} {
		switch err := trustZoneDecide(c.dirs...); {
		case err == nil:
			t.Errorf("%s: accepted", c.name)
		case !strings.Contains(err.Error(), c.want):
			t.Errorf("%s: refused, but not for %q: %v", c.name, c.want, err)
		}
	}
}
