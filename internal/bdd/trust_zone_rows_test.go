package bdd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ZT-03 (Trust Zone), decided from the record of one run of scripts/train-resolve/trust-zone-read.sh:
// scripts/train-resolve/zone-read.sh on zone A and on zone B under one run identifier, each zone's
// own Trust Content Resolver asked through the gateway's verifier. The two zones' directories of the
// run are the row's input, one per zone.
//
// What the row is decided against comes from the repository, never from the record. The trust
// relationship is the one the framework's trust-list file declares
// (deployment/train/trust-lists/<framework>.json, `zones`): a name is inside it when it is a declared
// zone domain, outside it otherwise. A record whose own copy of those zones differs was not read
// against the relationship the repository declares, and is refused. The participant each zone must
// resolve is the peer's gateway: the identity /gateway in the trust domain the peer's zone file
// states (deployment/helm/ztd/zones, zoneGateway).
//
//   - Given, two zones deployed as separate participants in isolated cluster contexts: two records of
//     one run on one clean commit, of two zones that name each other as the peer, read from two
//     kubectl contexts and two clusters (the UID each cluster gave for its kube-system namespace),
//     each cluster stating as its mesh trust domain the domain declared for its zone, each with its
//     own resolver ready, every verification dated inside its record's read;
//   - When, the relationship is exercised: each record holds an answered verification of the peer
//     zone's name and of names outside the relationship;
//   - Then, each zone resolves the other as an explicitly configured participant: in each record the
//     verification of the peer's gateway, through the name declared for the peer zone and no other,
//     was accepted from a fresh resolution (not the cache) that found the peer's trust-list entry in a
//     trust list of the framework; the two zones in one trust list, each finding an entry of its own;
//     and no verification of a name of the relationship says the zone is unknown to TRAIN or that
//     TRAIN could not be asked;
//   - and a zone outside the relationship is not resolvable as a participant: in each record every
//     verification that names a zone outside the relationship, in its identity or in a name it was
//     resolved through, was refused as CHAN-ZONE-UNKNOWN with nothing found, for a zone under the
//     framework's own domain that the framework does not declare and for a zone of another domain,
//     each within trustZoneControlWindow after the zone resolved its peer.
//
// A refusal with another code does not count: CHAN-TRUST-UNREACHABLE says TRAIN could not be asked,
// not that the zone is absent from it.

// trustZoneRunWindow bounds the time between the two zones' reads of one run.
const trustZoneRunWindow = 15 * time.Minute

// trustZoneControlWindow bounds the time between a zone's fresh resolution of its peer and its
// refusal of a name outside the relationship. The refusal's code does not tell a name TRAIN does
// not know from a name the resolver could not validate: the verifier answers CHAN-ZONE-UNKNOWN to
// both (internal/trainresolve, a pointer with an error or with no DID). What tells them apart is the
// same resolver resolving the peer's name just before, so the refusal counts only that close to it.
const trustZoneControlWindow = time.Minute

const (
	zoneUnknown      = "CHAN-ZONE-UNKNOWN"
	trainUnreachable = "CHAN-TRUST-UNREACHABLE"
)

// trustZoneProbe is one verification of the record's probe.jsonl (cmd/train-resolve-probe's record,
// with the case zone-read.sh ran it under).
type trustZoneProbe struct {
	Case          string   `json:"case"`
	TS            string   `json:"ts"`
	Attempt       int      `json:"attempt"`
	Identity      string   `json:"identity"`
	Pointers      []string `json:"pointers"`
	Outcome       string   `json:"outcome"`
	Code          string   `json:"code"`
	FromCache     bool     `json:"fromCache"`
	ExpectedCount int      `json:"expectedCount"`
	EntryUUID     string   `json:"entryUUID"`
	TrustList     string   `json:"trustList"`
}

type declaredZone struct {
	Name   string `json:"name"`
	Domain string `json:"domain"`
}

// frameworkName is what a trust-list file of the repository can be named after.
var frameworkName = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)

// declaredZones is the relationship as the repository declares it: the zones of the framework's
// trust-list file, never the record's copy of them.
func declaredZones(framework string) ([]declaredZone, error) {
	if !frameworkName.MatchString(framework) {
		return nil, fmt.Errorf("%q is not a framework's name", framework)
	}
	file := "deployment/train/trust-lists/" + framework + ".json"
	raw, err := os.ReadFile(repoPath(file))
	if err != nil {
		return nil, fmt.Errorf("the repository declares no framework %s: %w", framework, err)
	}
	var list struct {
		Zones []declaredZone `json:"zones"`
	}
	if err := json.Unmarshal(raw, &list); err != nil || len(list.Zones) == 0 {
		return nil, fmt.Errorf("%s declares no zones (%v)", file, err)
	}
	return list.Zones, nil
}

// zoneOf is the trust domain of a SPIFFE identity, "" when it is not one.
func zoneOf(identity string) string {
	rest, ok := strings.CutPrefix(identity, "spiffe://")
	if !ok {
		return ""
	}
	domain, _, _ := strings.Cut(rest, "/")
	return domain
}

// trustZoneRecord is zone-read.sh's record of one zone.
type trustZoneRecord struct {
	dir string
	// zones is the relationship the repository declares for the record's framework.
	zones []declaredZone
	env   struct {
		Run       string `json:"run"`
		Zone      string `json:"zone"`
		Peer      string `json:"peer"`
		Framework string `json:"framework"`
		Cluster   struct {
			Context     string `json:"context"`
			UID         string `json:"uid"`
			TrustDomain string `json:"trustDomain"`
		} `json:"cluster"`
		Relationship struct {
			Zones []declaredZone `json:"zones"`
		} `json:"relationship"`
		Resolver struct {
			Ready string `json:"ready"`
		} `json:"resolver"`
		Commit           string `json:"commit"`
		UncommittedFiles *int   `json:"uncommittedFiles"`
		StartedAt        string `json:"startedAt"`
		FinishedAt       string `json:"finishedAt"`
	}
	probes []trustZoneProbe
}

// readTrustZoneRecord reads one zone's record and refuses one whose own checks did not all pass, and
// one that holds two verifications under one case and attempt: the row would be decided from one of
// them and the other would say something else.
func readTrustZoneRecord(dir string) (*trustZoneRecord, error) {
	r := &trustZoneRecord{dir: dir}
	verdict, err := readLines(filepath.Join(dir, "verdict.txt"))
	if err != nil {
		return nil, err
	}
	if len(verdict) == 0 || verdict[len(verdict)-1] != "0 check(s) failed" {
		return nil, fmt.Errorf("%s: the zone read did not pass", dir)
	}
	passed := 0
	for _, line := range verdict {
		if strings.Contains(line, "FAIL") {
			return nil, fmt.Errorf("%s: %s", dir, strings.TrimSpace(line))
		}
		if strings.HasPrefix(line, "PASS") {
			passed++
		}
	}
	if passed == 0 {
		return nil, fmt.Errorf("%s: the zone read's verdict holds no passed check", dir)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "environment.json"))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &r.env); err != nil {
		return nil, fmt.Errorf("%s/environment.json: %w", dir, err)
	}
	if r.zones, err = declaredZones(r.env.Framework); err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	lines, err := readLines(filepath.Join(dir, "probe.jsonl"))
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for i, line := range lines {
		var p trustZoneProbe
		if err := json.Unmarshal([]byte(line), &p); err != nil {
			return nil, fmt.Errorf("%s/probe.jsonl line %d: %w", dir, i+1, err)
		}
		key := p.Case + "#" + strconv.Itoa(p.Attempt)
		if seen[key] {
			return nil, fmt.Errorf("%s/probe.jsonl holds two verifications of the case %q, attempt %d", dir, p.Case, p.Attempt)
		}
		seen[key] = true
		r.probes = append(r.probes, p)
	}
	return r, nil
}

// domain is the zone domain the repository declares for a zone name, "" when it declares none.
func (r *trustZoneRecord) domain(zone string) string {
	for _, z := range r.zones {
		if z.Name == zone {
			return z.Domain
		}
	}
	return ""
}

// declared says whether a name is a zone domain of the relationship.
func (r *trustZoneRecord) declared(name string) bool {
	return slices.ContainsFunc(r.zones, func(z declaredZone) bool { return z.Domain == name })
}

// outside says whether a verification names a zone outside the relationship: the zone of its
// identity, or a name it was resolved through, is not a declared zone domain.
func (r *trustZoneRecord) outside(p trustZoneProbe) bool {
	return !r.declared(zoneOf(p.Identity)) || slices.ContainsFunc(p.Pointers, func(name string) bool { return !r.declared(name) })
}

// span is the read's start and finish as the record states them.
func (r *trustZoneRecord) span() (started, finished time.Time, err error) {
	started, errS := time.Parse(time.RFC3339, r.env.StartedAt)
	finished, errF := time.Parse(time.RFC3339, r.env.FinishedAt)
	if errS != nil || errF != nil || finished.Before(started) {
		return started, finished, fmt.Errorf("%s: started %q, finished %q: not the start and the finish of one read", r.dir, r.env.StartedAt, r.env.FinishedAt)
	}
	return started, finished, nil
}

// participant: the record is one zone's, read from a named cluster that states the zone's declared
// domain as its own, with its resolver ready, on a clean commit, every verification inside the read.
func (r *trustZoneRecord) participant() error {
	e := r.env
	own, peer := r.domain(e.Zone), r.domain(e.Peer)
	// The resolver's readiness is "<ready>/<wanted>"; a part that is not a number counts as 0.
	have, wanted, _ := strings.Cut(e.Resolver.Ready, "/")
	ready, _ := strconv.Atoi(have)
	want, _ := strconv.Atoi(wanted)
	switch {
	case e.Zone == "" || e.Peer == "" || e.Zone == e.Peer || e.Framework == "":
		return fmt.Errorf("%s: zone %q, peer %q, framework %q: not one zone's read of its peer", r.dir, e.Zone, e.Peer, e.Framework)
	case e.Cluster.Context == "" || e.Cluster.UID == "":
		return fmt.Errorf("%s: the record does not name its cluster (context %q, kube-system UID %q)", r.dir, e.Cluster.Context, e.Cluster.UID)
	case e.Run == "":
		return fmt.Errorf("%s: the record names no run", r.dir)
	case !slices.Equal(e.Relationship.Zones, r.zones):
		return fmt.Errorf("%s: the record was read against the zones %v, not the zones the repository declares for %s (%v)", r.dir, e.Relationship.Zones, e.Framework, r.zones)
	case own == "" || peer == "" || own == peer:
		return fmt.Errorf("%s: the repository declares %q for zone %s and %q for zone %s: two domains are needed", r.dir, own, e.Zone, peer, e.Peer)
	case e.Cluster.TrustDomain != own:
		return fmt.Errorf("%s: the cluster's mesh trust domain is %q, not %q, the domain declared for zone %s", r.dir, e.Cluster.TrustDomain, own, e.Zone)
	case want < 1 || ready != want:
		return fmt.Errorf("%s: the zone's resolver is not ready (%q)", r.dir, e.Resolver.Ready)
	case e.Commit == "" || e.UncommittedFiles == nil || *e.UncommittedFiles != 0:
		return fmt.Errorf("%s: not a run on a clean commit", r.dir)
	}
	started, finished, err := r.span()
	if err != nil {
		return err
	}
	// The record states whole seconds and a verification does not: one second of margin at the end.
	for _, p := range r.probes {
		at, err := time.Parse(time.RFC3339, p.TS)
		if err != nil || at.Before(started) || at.After(finished.Add(time.Second)) {
			return fmt.Errorf("%s: the verification %s, attempt %d, is dated %q, outside the read (%s to %s)", r.dir, p.Case, p.Attempt, p.TS, e.StartedAt, e.FinishedAt)
		}
	}
	return nil
}

// peerRead is the fresh verification of the peer zone's name: the first of the accepted case.
func (r *trustZoneRecord) peerRead() (trustZoneProbe, bool) {
	i := slices.IndexFunc(r.probes, func(p trustZoneProbe) bool { return p.Case == "accepted" && p.Attempt == 1 })
	if i < 0 {
		return trustZoneProbe{}, false
	}
	return r.probes[i], true
}

// exercised: the record holds an answered verification of the peer's name and of an outside name.
func (r *trustZoneRecord) exercised() error {
	p, ok := r.peerRead()
	if !ok || p.Outcome == "" {
		return fmt.Errorf("%s: no answered verification of zone %s's name", r.dir, r.env.Peer)
	}
	if !slices.ContainsFunc(r.probes, func(p trustZoneProbe) bool { return r.outside(p) && p.Outcome != "" }) {
		return fmt.Errorf("%s: no answered verification of a name outside the relationship", r.dir)
	}
	return nil
}

// resolvesPeer: the peer's gateway, asked through the name declared for the peer zone, was accepted
// from a fresh resolution that found its entry in a trust list of the framework, and nothing else in
// the record says otherwise about a name of the relationship.
func (r *trustZoneRecord) resolvesPeer() error {
	zone, peer, name := r.env.Zone, r.env.Peer, r.domain(r.env.Peer)
	gateway, err := zoneGateway("zone-" + peer)
	if err != nil {
		return fmt.Errorf("%s: %w", r.dir, err)
	}
	var errs []error
	p, ok := r.peerRead()
	switch {
	case !ok:
		errs = append(errs, fmt.Errorf("%s: zone %s did not ask for zone %s", r.dir, zone, peer))
	case p.Identity != gateway || !slices.Equal(p.Pointers, []string{name}):
		errs = append(errs, fmt.Errorf("%s: zone %s asked for %s through %v, not for zone %s's gateway (%s) through the name declared for it (%s)", r.dir, zone, p.Identity, p.Pointers, peer, gateway, name))
	case p.Outcome != "accepted":
		errs = append(errs, fmt.Errorf("%s: zone %s did not resolve zone %s: %s %s", r.dir, zone, peer, p.Outcome, p.Code))
	case p.FromCache || p.ExpectedCount < 1 || p.EntryUUID == "" || p.TrustList == "":
		errs = append(errs, fmt.Errorf("%s: zone %s accepted zone %s without a fresh resolution of its trust-list entry (from the cache %v, %d expected value(s), entry %q, list %q)",
			r.dir, zone, peer, p.FromCache, p.ExpectedCount, p.EntryUUID, p.TrustList))
	case !strings.Contains(p.TrustList, "/"+r.env.Framework+"/"):
		errs = append(errs, fmt.Errorf("%s: zone %s found zone %s in %s, not a trust list of %s", r.dir, zone, peer, p.TrustList, r.env.Framework))
	}
	for _, q := range r.probes {
		if q.Case == "accepted" && q.Attempt != 1 && q.Outcome != "accepted" {
			errs = append(errs, fmt.Errorf("%s: zone %s, attempt %d of the accepted case: %s %s", r.dir, zone, q.Attempt, q.Outcome, q.Code))
		}
		if !r.outside(q) && (q.Code == zoneUnknown || q.Code == trainUnreachable) {
			errs = append(errs, fmt.Errorf("%s: zone %s, %s (a name of the relationship): %s %s", r.dir, zone, q.Identity, q.Outcome, q.Code))
		}
	}
	return errors.Join(errs...)
}

// refusesOutside: every verification that names a zone outside the relationship was refused as a
// zone unknown to TRAIN with nothing found, while the zone resolved its peer; one of them asked a
// zone under the framework's own domain through its name, and one a zone of another domain.
func (r *trustZoneRecord) refusesOutside() error {
	var errs []error
	var resolved time.Time
	if p, ok := r.peerRead(); ok {
		resolved, _ = time.Parse(time.RFC3339, p.TS)
	}
	undeclared, foreign := 0, 0
	for _, p := range r.probes {
		if !r.outside(p) {
			continue
		}
		if p.Outcome != "refused" || p.Code != zoneUnknown || p.FromCache || p.ExpectedCount != 0 || p.EntryUUID != "" || p.TrustList != "" {
			errs = append(errs, fmt.Errorf("%s: zone %s, %s through %v (outside the relationship): %s %s, from the cache %v, %d expected value(s), entry %q, list %q; want refused %s from a fresh resolution with nothing found",
				r.dir, r.env.Zone, p.Identity, p.Pointers, p.Outcome, p.Code, p.FromCache, p.ExpectedCount, p.EntryUUID, p.TrustList, zoneUnknown))
			continue
		}
		at, err := time.Parse(time.RFC3339, p.TS)
		if err != nil || resolved.IsZero() || at.Before(resolved) || at.Sub(resolved) > trustZoneControlWindow {
			errs = append(errs, fmt.Errorf("%s: zone %s refused %s at %q, not within %s after it resolved zone %s (%s)", r.dir, r.env.Zone, p.Identity, p.TS, trustZoneControlWindow, r.env.Peer, resolved.Format(time.RFC3339Nano)))
			continue
		}
		// The two kinds the row needs count when the zone was asked through its own name.
		name := zoneOf(p.Identity)
		switch {
		case !slices.Equal(p.Pointers, []string{name}):
		case strings.HasSuffix(name, "."+r.env.Framework):
			undeclared++
		default:
			foreign++
		}
	}
	if undeclared == 0 {
		errs = append(errs, fmt.Errorf("%s: zone %s refused no zone under %s that the framework does not declare", r.dir, r.env.Zone, r.env.Framework))
	}
	if foreign == 0 {
		errs = append(errs, fmt.Errorf("%s: zone %s refused no zone of a domain outside %s", r.dir, r.env.Zone, r.env.Framework))
	}
	return errors.Join(errs...)
}

// separateParticipants decides the Given: the two records are the two zones of one relationship,
// read in one run from two cluster contexts.
func separateParticipants(records []*trustZoneRecord) error {
	if len(records) != 2 {
		return fmt.Errorf("the row needs two records, one per zone: %d given", len(records))
	}
	a, b := records[0], records[1]
	errs := []error{a.participant(), b.participant()}
	if a.env.Zone == b.env.Zone || a.env.Peer != b.env.Zone || b.env.Peer != a.env.Zone {
		errs = append(errs, fmt.Errorf("the records are of zone %q (peer %q) and zone %q (peer %q): not two zones that name each other", a.env.Zone, a.env.Peer, b.env.Zone, b.env.Peer))
	}
	if a.env.Cluster.Context == b.env.Cluster.Context {
		errs = append(errs, fmt.Errorf("both records come from one cluster context (%q)", a.env.Cluster.Context))
	}
	if a.env.Cluster.UID == b.env.Cluster.UID {
		errs = append(errs, fmt.Errorf("both records come from one cluster (kube-system UID %q)", a.env.Cluster.UID))
	}
	if a.env.Framework != b.env.Framework {
		errs = append(errs, fmt.Errorf("the two records are of two frameworks (%q and %q)", a.env.Framework, b.env.Framework))
	}
	if a.env.Run != b.env.Run {
		errs = append(errs, fmt.Errorf("the two records are of two runs (%q and %q)", a.env.Run, b.env.Run))
	}
	if a.env.Commit != b.env.Commit {
		errs = append(errs, fmt.Errorf("the two records are of two commits (%q and %q)", a.env.Commit, b.env.Commit))
	}
	_, at, errA := a.span()
	_, bt, errB := b.span()
	if errA != nil || errB != nil || at.Sub(bt).Abs() > trustZoneRunWindow {
		errs = append(errs, fmt.Errorf("the two zones were not read within %s of each other (%q and %q)", trustZoneRunWindow, a.env.FinishedAt, b.env.FinishedAt))
	}
	return errors.Join(errs...)
}

// relationshipExercised decides the When.
func relationshipExercised(records []*trustZoneRecord) error {
	var errs []error
	for _, r := range records {
		errs = append(errs, r.exercised())
	}
	return errors.Join(errs...)
}

// eachResolvesTheOther decides the first half of the Then.
func eachResolvesTheOther(records []*trustZoneRecord) error {
	var errs []error
	lists, entries, reads := map[string]bool{}, map[string]bool{}, 0
	for _, r := range records {
		errs = append(errs, r.resolvesPeer())
		if p, ok := r.peerRead(); ok {
			lists[p.TrustList], entries[p.EntryUUID] = true, true
			reads++
		}
	}
	if len(lists) != 1 {
		errs = append(errs, fmt.Errorf("the zones did not resolve each other in one trust list (%d seen)", len(lists)))
	}
	if reads == 2 && len(entries) == 1 {
		errs = append(errs, errors.New("the two zones found one trust-list entry: each zone's gateway has an entry of its own"))
	}
	return errors.Join(errs...)
}

// outsideNotResolvable decides the second half of the Then.
func outsideNotResolvable(records []*trustZoneRecord) error {
	var errs []error
	for _, r := range records {
		errs = append(errs, r.refusesOutside())
	}
	return errors.Join(errs...)
}

// decideTrustZone decides the row from the two zones' records.
func decideTrustZone(records []*trustZoneRecord) error {
	if err := separateParticipants(records); err != nil {
		return err
	}
	return errors.Join(relationshipExercised(records), eachResolvesTheOther(records), outsideNotResolvable(records))
}
