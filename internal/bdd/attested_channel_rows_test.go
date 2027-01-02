package bdd

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/cucumber/godog"
	"go.yaml.in/yaml/v3"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/connectorgateway"
)

// The attested-channel rows (docs/attested-channel.md).
//
// ZT-29, ZT-30 and ZT-32 are the handshake's messages. They run in the strict
// mode: the steps run the wire tests of internal/atls, which drive CMC v0.9.15 through a stand-in
// cmcd over gRPC and a hand-made peer that reads and writes the attestation messages itself. No
// cluster is involved, and none is needed to see a message on the wire.
//
// ZT-63, ZT-65, ZT-66, ZT-68, ZT-69 and ZT-70 are between two Connectors in two clusters. They run in the
// cluster mode and are decided from the records of the two-zone runs on kind, named by
//
//	BDD_ATLS_GATEWAY_RECORD  the --out directory of scripts/verify-atls-gateway/verify.sh --kind
//	BDD_ATLS_TAMPER_RECORD   the records of scripts/verify-atls-gateway/train-tamper.sh (ZT-68, ZT-69, ZT-70)
//
//	BDD_ATLS_PUBLICATION_RECORD  verify.sh --kind --publication (ZT-35, train_publication_rows_test.go)
//
// and, where the record cannot show a message, by the same wire tests. A missing record fails the
// scenario and is named, and so does a record marked as a fixture (test data) in its
// environment.json; in the cluster dry run every step is skipped.
//
// ZT-31 is decided from the wire tests of the report and exactly one of two records of the attested
// channel:
//
//	BDD_ATLS_ZONE_RECORD     the --out directory of scripts/verify-atls-gateway/zone-record.sh, run
//	                         against the participant zones
//	BDD_ATLS_GATEWAY_RECORD  the --out directory of scripts/verify-atls-gateway/verify.sh --kind, a
//	                         local run on two kind zones
//
// Both named, or neither, is refused, and so is either record marked as a fixture (test data) in its
// environment.json. The decision says which record decided it. Its steps are bound only while the
// row is implemented (registerReportFormatRow).
const pkgATLS = "internal/atls"

var (
	zt29Tests = []string{"TestClientModeOnTheWire", "TestModeOnTheWire", "TestModesMustMatch", "TestMalformedRequestDoesNotAdvance", "TestMalformedFirstMessageGetsNoReport"}
	zt30Tests = []string{"TestModeOnTheWire", "TestClientModeOnTheWire", "TestMalformedResponseRejected"}
	zt32Tests = []string{"TestListenerVerdictOnTheWire", "TestDialerVerdictOnTheWire", "TestMalformedRequestDoesNotAdvance", "TestMalformedResponseRejected"}
	zt68Tests = []string{"TestDialerVerdictOnTheWire", "TestListenerVerdictOnTheWire"}
	zt65Tests = []string{"TestClientModeOnTheWire"}
	zt66Tests = []string{"TestModeOnTheWire", "TestHandshakeInEachMode"}
	zt70Tests = []string{"TestRelayedReportRefused", "TestReportWithInvalidSignatureRefused", "TestMalformedResponseRejected"}
	zt31Tests = []string{"TestMutualHandshake", "TestHandshakeInEachMode", "TestRelayedReportRefused", "TestReportWithInvalidSignatureRefused",
		"TestReportSignaturesVerifyWithOpenSSL", "TestReportVerifiesFromBoundedInputs"}
)

// exact is a step pattern matching the Annex clause and nothing else: clauses hold "/", "(" and ".".
func exact(clause string) string { return "^" + regexp.QuoteMeta(clause) + "$" }

// recordDir is the directory an environment variable names; a relative path is the repository's,
// since the test binary runs in its package directory.
func recordDir(name string) string {
	dir := strings.TrimSpace(os.Getenv(name))
	if dir != "" && !filepath.IsAbs(dir) {
		dir = repoPath(dir)
	}
	return dir
}

// readLines returns the lines of a record file.
func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var lines []string
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 1<<20), 1<<20)
	for s.Scan() {
		lines = append(lines, s.Text())
	}
	return lines, s.Err()
}

// passedRun checks a proof's own verdict and environment: every check passed, none failed, a clean tree,
// and no fixture note. The note is the mark of test data, which the proofs never write: a record that
// carries it is refused, whichever row reads it.
func passedRun(dir, proof string) error {
	verdict, err := readLines(filepath.Join(dir, "verdict.txt"))
	if err != nil {
		return err
	}
	if len(verdict) == 0 || verdict[len(verdict)-1] != "verdict: all checks passed" {
		return fmt.Errorf("%s: the proof did not pass", dir)
	}
	for _, line := range verdict {
		if strings.HasPrefix(line, "FAIL") {
			return fmt.Errorf("%s: %s", dir, line)
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "environment.json"))
	if err != nil {
		return err
	}
	var env struct {
		Fixture  string
		Proof    string
		Dirty    *bool
		Failures *int
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("%s/environment.json: %w", dir, err)
	}
	if env.Fixture != "" {
		return fmt.Errorf("%s is a fixture (%s), not a run of %s", dir, env.Fixture, proof)
	}
	if env.Proof != proof || env.Dirty == nil || *env.Dirty || env.Failures == nil || *env.Failures != 0 {
		return fmt.Errorf("%s: environment.json is not a clean passed run of %s", dir, proof)
	}
	return nil
}

// gatewayRecord is the record of one run of the two-zone proof of the attested gateway.
type gatewayRecord struct {
	dir       string
	calls     []string
	decisions map[string][]connectorgateway.Event // by zone and role: "a-egress", "b-ingress", ...
}

func readGatewayRecord(dir string) (*gatewayRecord, error) {
	if dir == "" {
		return nil, errors.New("the row needs BDD_ATLS_GATEWAY_RECORD, the --out directory of scripts/verify-atls-gateway/verify.sh --kind")
	}
	if err := passedRun(dir, "verify-atls-gateway"); err != nil {
		return nil, err
	}
	r := &gatewayRecord{dir: dir, decisions: map[string][]connectorgateway.Event{}}
	calls, err := readLines(filepath.Join(dir, "calls.txt"))
	if err != nil {
		return nil, err
	}
	// The stranger's curl writes its error and then its status on a line of its own.
	for _, line := range calls {
		if strings.HasPrefix(line, "status=") && len(r.calls) > 0 {
			r.calls[len(r.calls)-1] += " " + line
			continue
		}
		r.calls = append(r.calls, line)
	}
	for _, key := range []string{"a-egress", "a-ingress", "b-egress", "b-ingress"} {
		lines, err := readLines(filepath.Join(dir, "decisions-"+key+".jsonl"))
		if err != nil {
			return nil, err
		}
		for _, line := range lines {
			var e connectorgateway.Event
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				return nil, fmt.Errorf("decisions-%s.jsonl: %w", key, err)
			}
			r.decisions[key] = append(r.decisions[key], e)
		}
	}
	return r, nil
}

// call is the recorded outcome of the first call whose line starts with prefix.
func (r *gatewayRecord) call(prefix string) string {
	for _, line := range r.calls {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimPrefix(line, prefix)
		}
	}
	return ""
}

func (r *gatewayRecord) has(key, decision, reason string) bool {
	for _, e := range r.decisions[key] {
		if e.Decision == decision && e.Reason == reason {
			return true
		}
	}
	return false
}

// started: each of the four gateway roles verified its zone's own evidence before it served.
func (r *gatewayRecord) started() error {
	for _, key := range []string{"a-egress", "a-ingress", "b-egress", "b-ingress"} {
		if !r.has(key, "started", "evidence_verified") {
			return fmt.Errorf("%s: zone %s's %s recorded no start on verified evidence", r.dir, key[:1], key[2:])
		}
	}
	return nil
}

// channels: in each direction a caller's request was answered by the peer zone's echo, and the
// connector that dialled and the one that accepted recorded one channel, mutually attested, TLS 1.3,
// each with the peer identity it expected and the same channel binding.
func (r *gatewayRecord) channels() error {
	for _, d := range [][2]string{{"a", "b"}, {"b", "a"}} {
		from, to := d[0], d[1]
		if got := r.call("zone " + from + " -> zone " + to + ": "); got != "200 from-zone-"+from {
			return fmt.Errorf("%s: zone %s -> zone %s answered %q", r.dir, from, to, got)
		}
		bindings := map[string]bool{}
		for _, e := range r.decisions[from+"-egress"] {
			if e.Decision == "established" && e.Reason == "mutual_attestation" && e.Peer == "spiffe://zone-"+to+"/gateway" && e.TLSVersion == tls.VersionTLS13 {
				bindings[e.Binding] = true
			}
		}
		matched := false
		for _, e := range r.decisions[to+"-ingress"] {
			matched = matched || (e.Decision == "established" && e.Reason == "mutual_attestation" && e.Peer == "spiffe://zone-"+from+"/gateway" &&
				e.TLSVersion == tls.VersionTLS13 && len(e.Binding) == 64 && bindings[e.Binding])
		}
		if !matched {
			return fmt.Errorf("%s: no mutually attested TLS 1.3 channel recorded at both ends from zone %s to zone %s", r.dir, from, to)
		}
	}
	return nil
}

// refusals: a peer without a zone identity, a zone whose attester is away and a gateway whose
// configuration no longer matches its evidence get no channel, and the callers no answer.
func (r *gatewayRecord) refusals() error {
	switch {
	case !r.has("b-ingress", "refused", "atls: peer certificate identity rejected") || !strings.Contains(r.call("stranger: "), "status=000"):
		return fmt.Errorf("%s: the stranger at zone B's entry was not refused, or got an answer", r.dir)
	case !r.has("a-egress", "refused", "atls: local attester unavailable") || !strings.HasPrefix(r.call("zone a -> zone b with A's cmcd away: "), "000"):
		return fmt.Errorf("%s: with zone A's attester away a channel or an answer was recorded", r.dir)
	case !r.has("a-ingress", "refused", "evidence_rejected"):
		return fmt.Errorf("%s: zone A's ingress did not refuse to start on a configuration its evidence does not match", r.dir)
	}
	log, err := os.ReadFile(filepath.Join(r.dir, "tampered-ingress-a.log"))
	if err != nil {
		return err
	}
	if !strings.Contains(string(log), `{"role":"ingress","decision":"refused","reason":"evidence_rejected"}`) {
		return fmt.Errorf("%s: the tampered pod's log holds no refused start", r.dir)
	}
	return nil
}

// tamperRecord is the record of the tampered-measurement scenario on the kept two-zone run.
type tamperRecord struct {
	dir   string
	calls []string
}

func readTamperRecord(dir string) (*tamperRecord, error) {
	if dir == "" {
		return nil, errors.New("the row needs BDD_ATLS_TAMPER_RECORD, the records of scripts/verify-atls-gateway/train-tamper.sh")
	}
	if err := passedRun(dir, "verify-atls-gateway/train-tamper"); err != nil {
		return nil, err
	}
	calls, err := readLines(filepath.Join(dir, "calls.txt"))
	if err != nil {
		return nil, err
	}
	return &tamperRecord{dir: dir, calls: calls}, nil
}

func (r *tamperRecord) event(name string) (connectorgateway.Event, error) {
	var e connectorgateway.Event
	raw, err := os.ReadFile(filepath.Join(r.dir, name))
	if err != nil {
		return e, err
	}
	return e, json.Unmarshal(raw, &e)
}

// refused: with zone B's published measurement tampered, both of zone A's roles refused zone B's
// gateway with CHAN-MEASUREMENT-MISMATCH after the attestation, both callers got no answer, and
// neither echo logged a tampered call: nothing offered on a refused handshake was carried.
func (r *tamperRecord) refused() error {
	for name, role := range map[string]string{"refused-tampered.json": "egress", "refused-tampered-ingress.json": "ingress"} {
		e, err := r.event(name)
		if err != nil {
			return err
		}
		if e.Role != role || e.Decision != "refused" || e.Code != "CHAN-MEASUREMENT-MISMATCH" || e.Peer != "spiffe://zone-b/gateway" {
			return fmt.Errorf("%s/%s: %+v is not zone A's %s refusing zone B's gateway on its measurement", r.dir, name, e, role)
		}
	}
	for _, prefix := range []string{"zone a -> zone b, tampered value published: ", "zone b -> zone a, zone B's value tampered: "} {
		got := ""
		for _, line := range r.calls {
			if strings.HasPrefix(line, prefix) {
				got = strings.TrimPrefix(line, prefix)
			}
		}
		if !strings.HasPrefix(got, "000") {
			return fmt.Errorf("%s: %q answered %q", r.dir, strings.TrimSuffix(prefix, ": "), got)
		}
	}
	for _, echo := range []string{"echo-a.log", "echo-b.log"} {
		lines, err := readLines(filepath.Join(r.dir, echo))
		if err != nil {
			return err
		}
		for _, line := range lines {
			if strings.Contains(line, "tampered-") {
				return fmt.Errorf("%s/%s: a call offered on a refused handshake reached the echo: %s", r.dir, echo, line)
			}
		}
	}
	return nil
}

// carried: the calls answered 200 around the tamper are the calls the echo logged, so the echo log
// is a record of what the channel carried and the refusal's silence in it means something.
func (r *tamperRecord) carried() error {
	logged, err := os.ReadFile(filepath.Join(r.dir, "echo-b.log"))
	if err != nil {
		return err
	}
	n := 0
	for _, prefix := range []string{"zone a -> zone b, baseline published: 200 ", "zone a -> zone b, baseline restored: 200 "} {
		for _, line := range r.calls {
			if msg, ok := strings.CutPrefix(line, prefix); ok && strings.Contains(string(logged), "msg="+msg+"&") {
				n++
			}
		}
	}
	if n != 2 {
		return fmt.Errorf("%s: the answered calls to zone B are not both in its echo log", r.dir)
	}
	for _, name := range []string{"established-accepted.json", "established-restored.json"} {
		e, err := r.event(name)
		if err != nil {
			return err
		}
		if e.Decision != "established" || e.Reason != "mutual_attestation" || e.Train == nil {
			return fmt.Errorf("%s/%s: not a channel TRAIN accepted", r.dir, name)
		}
	}
	return nil
}

// told: the ends zone A refused, zone B's ingress (the A -> B call) and egress (the B -> A call),
// verified zone A's genuine gateway and were refused anyway, as not attested, with no channel: zone
// A's handshake-complete message told them the attestation failed. Before the verdict was sent on
// the wire they recorded a channel that zone A then closed.
func (r *tamperRecord) told() error {
	for _, name := range []string{"refused-tampered-b-ingress.json", "refused-tampered-b-egress.json"} {
		e, err := r.event(name)
		if err != nil {
			return err
		}
		if e.Decision != "refused" || e.Reason != "atls: peer not attested" {
			return fmt.Errorf("%s/%s: %+v is not zone B refused as not attested", r.dir, name, e)
		}
	}
	verdict, err := readLines(filepath.Join(r.dir, "verdict.txt"))
	if err != nil {
		return err
	}
	n := 0
	for _, line := range verdict {
		if strings.HasPrefix(line, "PASS  tamper: zone B's") {
			n++
		}
	}
	if n != 2 {
		return fmt.Errorf("%s: the proof did not check that both of zone B's roles recorded no channel", r.dir)
	}
	return nil
}

// zoneRecord is a record of the attested channel on the zones, as zone-record.sh writes it: the
// decisions of zone A's attested egress and zone B's attested ingress, the images, the verdict.
type zoneRecord struct {
	dir       string
	decisions map[string][]connectorgateway.Event // "a-egress", "b-ingress"
	// fixture is environment.json's fixture note: set on the committed fixture of made-up values,
	// which zone-record.sh never writes.
	fixture string
	images  map[string]string // each zone's attested gateway image digest
}

var imageDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// readZoneRecord reads a zone record and checks its own verdict: every check passed, no failure
// counted, the proof's name, an attested gateway image digest for each zone. It does not use
// passedRun: on the zones nothing is built from a working tree, so there is no commit or dirty tree.
func readZoneRecord(dir string) (*zoneRecord, error) {
	if dir == "" {
		return nil, errors.New("the row needs BDD_ATLS_ZONE_RECORD, the --out directory of scripts/verify-atls-gateway/zone-record.sh run against the zones")
	}
	verdict, err := readLines(filepath.Join(dir, "verdict.txt"))
	if err != nil {
		return nil, err
	}
	for _, line := range verdict {
		if strings.HasPrefix(line, "FAIL") {
			return nil, fmt.Errorf("%s: the verdict holds a FAIL line: %s", dir, line)
		}
	}
	if len(verdict) == 0 || verdict[len(verdict)-1] != "verdict: all checks passed" {
		return nil, fmt.Errorf("%s: the capture did not pass", dir)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "environment.json"))
	if err != nil {
		return nil, err
	}
	var env struct {
		Fixture  string
		Proof    string
		Failures *int
		Images   map[string]string
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("%s/environment.json: %w", dir, err)
	}
	if env.Proof != "attested-channel-zones" {
		return nil, fmt.Errorf("%s: environment.json names the proof %q, not a record of the zones (attested-channel-zones)", dir, env.Proof)
	}
	if env.Failures == nil || *env.Failures != 0 {
		return nil, fmt.Errorf("%s: environment.json does not count zero failures", dir)
	}
	for _, zone := range []string{"zone-a", "zone-b"} {
		if !imageDigest.MatchString(env.Images[zone]) {
			return nil, fmt.Errorf("%s: environment.json names no attested gateway image digest for %s", dir, zone)
		}
	}
	r := &zoneRecord{dir: dir, decisions: map[string][]connectorgateway.Event{}, fixture: env.Fixture, images: env.Images}
	for _, key := range []string{"a-egress", "b-ingress"} {
		lines, err := readLines(filepath.Join(dir, "decisions-"+key+".jsonl"))
		if err != nil {
			return nil, err
		}
		for _, line := range lines {
			var e connectorgateway.Event
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				return nil, fmt.Errorf("decisions-%s.jsonl: %w", key, err)
			}
			r.decisions[key] = append(r.decisions[key], e)
		}
	}
	return r, nil
}

// zoneGateway is the identity of a zone's attested gateway, from the zone file in the repository
// (deployment/helm/ztd/zones), never from the record.
func zoneGateway(zone string) (string, error) {
	raw, err := os.ReadFile(repoPath("deployment/helm/ztd/zones/" + zone + ".yaml"))
	if err != nil {
		return "", err
	}
	var f struct {
		Zone struct {
			TrustDomain string `yaml:"trustDomain"`
		} `yaml:"zone"`
	}
	if err := yaml.Unmarshal(raw, &f); err != nil || f.Zone.TrustDomain == "" {
		return "", fmt.Errorf("%s: no zone.trustDomain (%v)", zone, err)
	}
	return "spiffe://" + f.Zone.TrustDomain + "/gateway", nil
}

var binding32 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// channelFacts lists what an established decision lacks for the row: mutual attestation, TLS 1.3,
// the expected peer, a 32-byte binding, the TRAIN entry that vouched for the peer.
func channelFacts(e connectorgateway.Event, peer string) []string {
	var missing []string
	if e.Reason != "mutual_attestation" {
		missing = append(missing, fmt.Sprintf("reason %q, not mutual_attestation", e.Reason))
	}
	if e.TLSVersion != tls.VersionTLS13 {
		missing = append(missing, fmt.Sprintf("TLS version %#x, not TLS 1.3", e.TLSVersion))
	}
	if e.Peer != peer {
		missing = append(missing, fmt.Sprintf("peer %q, not %s", e.Peer, peer))
	}
	if !binding32.MatchString(e.Binding) {
		missing = append(missing, fmt.Sprintf("binding %q, not 32 bytes in hex", e.Binding))
	}
	if e.Train == nil || e.Train.EntryUUID == "" {
		missing = append(missing, "no TRAIN entry")
	}
	return missing
}

var entryUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// reportFacts lists what an established decision lacks for ZT-31: channelFacts, and a TRAIN entry
// that is a UUID and vouched with exactly one expected value.
func reportFacts(e connectorgateway.Event, peer string) []string {
	missing := channelFacts(e, peer)
	// channelFacts already refuses a decision without a TRAIN entry; these add to a present one.
	if e.Train != nil && e.Train.EntryUUID != "" {
		if !entryUUID.MatchString(e.Train.EntryUUID) {
			missing = append(missing, fmt.Sprintf("TRAIN entry %q, not a UUID", e.Train.EntryUUID))
		}
		if e.Train.ExpectedCount != 1 {
			missing = append(missing, fmt.Sprintf("TRAIN expectedCount %d, not 1", e.Train.ExpectedCount))
		}
	}
	return missing
}

// channelEnd is one end of a channel in a record: its decisions' key, its name, the peer it must
// name and the zone that peer is.
type channelEnd struct{ key, name, peer, peerZone string }

// trainEntries is, per zone, the TRAIN entries that vouched for its gateway and the ends that
// recorded each.
type trainEntries map[string]map[string][]string

// pairChannel checks one channel of a record: each end recorded a channel ZT-31 accepts
// (reportFacts), and one such channel carries the same binding at both ends. Every accepted
// decision's TRAIN entry is added to entries under its peer's zone.
func pairChannel(dir string, decisions map[string][]connectorgateway.Event, ends [2]channelEnd, entries trainEntries) error {
	var bindings [2]map[string]bool
	for i, end := range ends {
		bindings[i] = map[string]bool{}
		var lacks []string
		for _, e := range decisions[end.key] {
			if e.Decision != "established" {
				continue
			}
			if missing := reportFacts(e, end.peer); len(missing) > 0 {
				lacks = append(lacks, strings.Join(missing, ", "))
				continue
			}
			bindings[i][e.Binding] = true
			if entries[end.peerZone] == nil {
				entries[end.peerZone] = map[string][]string{}
			}
			if !slices.Contains(entries[end.peerZone][e.Train.EntryUUID], end.name) {
				entries[end.peerZone][e.Train.EntryUUID] = append(entries[end.peerZone][e.Train.EntryUUID], end.name)
			}
		}
		if len(bindings[i]) == 0 {
			if len(lacks) == 0 {
				lacks = []string{"no established decision"}
			}
			return fmt.Errorf("%s: %s recorded no channel the row accepts: %s", dir, end.name, strings.Join(lacks, "; "))
		}
	}
	for b := range bindings[0] {
		if bindings[1][b] {
			return nil
		}
	}
	return fmt.Errorf("%s: the binding differs: no channel binding recorded at both %s and %s", dir, ends[0].name, ends[1].name)
}

// entryPerZone checks that one TRAIN entry vouched for each zone's gateway wherever that zone was
// the peer, and that the two zones' entries differ; it returns each zone's entry. A limit: a run in
// which a zone's entry was republished under a new UUID is refused, though each channel had an entry.
func (entries trainEntries) entryPerZone(dir string) (map[string]string, error) {
	one := map[string]string{}
	for _, zone := range []string{"a", "b"} {
		if len(entries[zone]) != 1 {
			var seen []string
			for entry, ends := range entries[zone] {
				seen = append(seen, entry+" ("+strings.Join(ends, ", ")+")")
			}
			slices.Sort(seen)
			return nil, fmt.Errorf("%s: not one TRAIN entry for zone %s's gateway wherever it was the peer: %s", dir, strings.ToUpper(zone), strings.Join(seen, "; "))
		}
		for entry := range entries[zone] {
			one[zone] = entry
		}
	}
	if one["a"] == one["b"] {
		return nil, fmt.Errorf("%s: the same TRAIN entry %s vouched for both zones' gateways", dir, one["a"])
	}
	return one, nil
}

// channel: zone A's egress and zone B's ingress each recorded a channel established after mutual
// attestation, TLS 1.3, with the other zone's gateway (from the zone files) as peer and the TRAIN
// entry that vouched for it (a UUID, one expected value), one such channel carries the same binding
// at both ends, and the two ends' entries differ. It returns the lines the decision names: the
// images and the entries.
func (r *zoneRecord) channel() ([]string, error) {
	peerA, err := zoneGateway("zone-a")
	if err != nil {
		return nil, err
	}
	peerB, err := zoneGateway("zone-b")
	if err != nil {
		return nil, err
	}
	entries := trainEntries{}
	if err := pairChannel(r.dir, r.decisions, [2]channelEnd{{"a-egress", "zone A's egress", peerB, "b"}, {"b-ingress", "zone B's ingress", peerA, "a"}}, entries); err != nil {
		return nil, err
	}
	one, err := entries.entryPerZone(r.dir)
	if err != nil {
		return nil, err
	}
	return []string{
		"attested gateway images: zone A " + r.images["zone-a"] + ", zone B " + r.images["zone-b"],
		"TRAIN entries, zone A -> zone B: zone B's gateway " + one["b"] + " (zone A's egress), zone A's gateway " + one["a"] + " (zone B's ingress)",
	}, nil
}

// zonesTrust is the TRAIN the zone files configure: the trust framework, the zones' trust domain
// without its zone label (zone.trustDomain, zone-a.<framework>), and the host of the zones' TRAIN
// instance (deployment/helm/tspa-public/zones/zone-b.yaml), which both zones' resolvers must reach
// over HTTPS (tcr.values.egress.httpsHosts).
func zonesTrust() (framework string, hosts []string, err error) {
	for _, zone := range []string{"zone-a", "zone-b"} {
		raw, err := os.ReadFile(repoPath("deployment/helm/ztd/zones/" + zone + ".yaml"))
		if err != nil {
			return "", nil, err
		}
		var f struct {
			Zone struct {
				TrustDomain string `yaml:"trustDomain"`
			} `yaml:"zone"`
			TCR struct {
				Values struct {
					Egress struct {
						HTTPSHosts []string `yaml:"httpsHosts"`
					} `yaml:"egress"`
				} `yaml:"values"`
			} `yaml:"tcr"`
		}
		if err := yaml.Unmarshal(raw, &f); err != nil {
			return "", nil, fmt.Errorf("%s: %w", zone, err)
		}
		fw, ok := strings.CutPrefix(f.Zone.TrustDomain, zone+".")
		if !ok || fw == "" || (framework != "" && fw != framework) {
			return "", nil, fmt.Errorf("%s: zone.trustDomain %q is not %s.<the trust framework of both zones>", zone, f.Zone.TrustDomain, zone)
		}
		framework = fw
		if hosts == nil {
			hosts = f.TCR.Values.Egress.HTTPSHosts
		} else {
			hosts = slices.DeleteFunc(hosts, func(h string) bool { return !slices.Contains(f.TCR.Values.Egress.HTTPSHosts, h) })
		}
	}
	raw, err := os.ReadFile(repoPath("deployment/helm/tspa-public/zones/zone-b.yaml"))
	if err != nil {
		return "", nil, err
	}
	var train struct {
		Host string `yaml:"host"`
	}
	if err := yaml.Unmarshal(raw, &train); err != nil {
		return "", nil, fmt.Errorf("the zones' TRAIN instance: %w", err)
	}
	if train.Host == "" || !slices.Contains(hosts, train.Host) {
		return "", nil, fmt.Errorf("the zones' TRAIN host %q is not among the hosts both zones' resolvers reach (%s)", train.Host, strings.Join(hosts, ", "))
	}
	return framework, []string{train.Host}, nil
}

// testHost reports a host no record of the zones reads its trust list from: a reserved test name or
// a loopback, private or link-local address.
func testHost(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, suffix := range []string{".example", ".invalid", ".test", ".localhost"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return host == "localhost" || host == "example" || host == "invalid" || host == "test"
}

// zonesTrustList refuses a record of the zones whose channels did not read the zones' TRAIN: every
// established decision's trust list must be https on the zones' TRAIN host, not a test host, under
// /tspa-service/tspa/v1/<the zones' trust framework>/trust-list, with no port, user, query, fragment
// or escaped character. This holds a test record off the row whether or not it carries the fixture
// note. It returns the one trust list read.
func (r *zoneRecord) zonesTrustList() (string, error) {
	framework, hosts, err := zonesTrust()
	if err != nil {
		return "", err
	}
	lists := map[string]bool{}
	for _, key := range []string{"a-egress", "b-ingress"} {
		for _, e := range r.decisions[key] {
			if e.Decision != "established" || e.Train == nil {
				continue
			}
			u, err := url.Parse(e.Train.TrustList)
			if err != nil || u.Scheme != "https" || u.Port() != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || testHost(u.Hostname()) ||
				!slices.Contains(hosts, u.Hostname()) || u.Path != "/tspa-service/tspa/v1/"+framework+"/trust-list" {
				return "", fmt.Errorf("%s: the trust list %q is not the zones' TRAIN (https on %s, trust framework %s): a test record, not a record of the zones",
					r.dir, e.Train.TrustList, strings.Join(hosts, ", "), framework)
			}
			lists[e.Train.TrustList] = true
		}
	}
	if len(lists) != 1 {
		return "", fmt.Errorf("%s: not one trust list in the established decisions (%d)", r.dir, len(lists))
	}
	for list := range lists {
		return list, nil
	}
	return "", nil
}

var measurementPrefix = regexp.MustCompile(`^PASS  zone ([ab]): the publisher wrote and read back zone ([ab])'s gateway measurement \(([0-9a-f]{8,64})…?\) under spiffe://zone-([ab])/gateway$`)

// measurements: the run's verdict holds, for each zone's gateway, the PASS line of the measurement
// the run published under the gateway's identity and read back, and, when the run republished the
// measurements after its TRAIN refusals, the PASS line of the call that went through afterwards in
// both directions. It returns the lines the decision names: each pair's measurements, as the
// verdict gives their prefixes.
func (r *gatewayRecord) measurements() ([]string, error) {
	verdict, err := readLines(filepath.Join(r.dir, "verdict.txt"))
	if err != nil {
		return nil, err
	}
	published := map[string]string{} // the zone whose gateway it is -> the measurement's prefix
	republished, passed := false, map[string]bool{}
	for _, line := range verdict {
		if m := measurementPrefix.FindStringSubmatch(line); m != nil && m[1] != m[2] && m[2] == m[4] {
			if prev, ok := published[m[2]]; ok && prev != m[3] {
				return nil, fmt.Errorf("%s: two measurements of zone %s's gateway in verdict.txt (%s…, %s…)", r.dir, m[2], prev, m[3])
			}
			published[m[2]] = m[3]
		}
		// A FAIL line of the same step cannot sit beside its PASS line here: passedRun refuses any.
		for _, d := range []string{"a -> zone b", "b -> zone a"} {
			if strings.Contains(line, "zone "+d+": with the measurement published again") {
				republished = true
				passed[d] = passed[d] || line == "PASS  zone "+d+": with the measurement published again the call went through"
			}
		}
	}
	for _, zone := range []string{"a", "b"} {
		if published[zone] == "" {
			other := map[string]string{"a": "b", "b": "a"}[zone]
			return nil, fmt.Errorf("%s: the verdict holds no PASS line of zone %s's publisher writing and reading back zone %s's gateway measurement under spiffe://zone-%s/gateway", r.dir, other, zone, zone)
		}
	}
	if republished && (!passed["a -> zone b"] || !passed["b -> zone a"]) {
		return nil, fmt.Errorf("%s: the verdict does not hold, for both directions, the PASS line of the call that went through with the measurement published again", r.dir)
	}
	return []string{
		"measurements, zone A -> zone B: zone B's gateway " + published["b"] + "…, zone A's gateway " + published["a"] + "… (verdict.txt: published and read back)",
		"measurements, zone B -> zone A: zone A's gateway " + published["a"] + "…, zone B's gateway " + published["b"] + "… (verdict.txt: published and read back)",
	}, nil
}

var fullCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)

// revision: the record names the commit it was built from in full and the digest of the attested
// gateway image it ran. It returns the line the decision names.
func (r *gatewayRecord) revision() (string, error) {
	raw, err := os.ReadFile(filepath.Join(r.dir, "environment.json"))
	if err != nil {
		return "", err
	}
	var env struct {
		Commit string
		Images map[string]string
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return "", fmt.Errorf("%s/environment.json: %w", r.dir, err)
	}
	if !fullCommit.MatchString(env.Commit) {
		return "", fmt.Errorf("%s: environment.json's commit %q is not a full lowercase hex commit", r.dir, env.Commit)
	}
	if !imageDigest.MatchString(env.Images["atls-gateway"]) {
		return "", fmt.Errorf("%s: environment.json names no atls-gateway image digest (%q)", r.dir, env.Images["atls-gateway"])
	}
	return "revision: commit " + env.Commit + ", atls-gateway image " + env.Images["atls-gateway"], nil
}

// reportChannels: in each direction the dialling zone's egress and the accepting zone's ingress each
// recorded a channel ZT-31 accepts (reportFacts) with the other kind zone's gateway as peer, and one
// such channel carries the same binding at both ends; one TRAIN entry vouched for each zone's
// gateway in both directions, and the zones' entries differ. The peers are the kind zones'
// (spiffe://zone-a and zone-b), as channels() names them, not the participant zones' of
// deployment/helm/ztd/zones. It returns the lines the decision names: each pair's entries.
func (r *gatewayRecord) reportChannels() ([]string, error) {
	entries := trainEntries{}
	for _, d := range [][2]string{{"a", "b"}, {"b", "a"}} {
		from, to := d[0], d[1]
		ends := [2]channelEnd{
			{from + "-egress", "zone " + strings.ToUpper(from) + "'s egress", "spiffe://zone-" + to + "/gateway", to},
			{to + "-ingress", "zone " + strings.ToUpper(to) + "'s ingress", "spiffe://zone-" + from + "/gateway", from},
		}
		if err := pairChannel(r.dir, r.decisions, ends, entries); err != nil {
			return nil, err
		}
	}
	one, err := entries.entryPerZone(r.dir)
	if err != nil {
		return nil, err
	}
	return []string{
		"TRAIN entries, zone A -> zone B: zone B's gateway " + one["b"] + " (zone A's egress), zone A's gateway " + one["a"] + " (zone B's ingress)",
		"TRAIN entries, zone B -> zone A: zone A's gateway " + one["a"] + " (zone B's egress), zone B's gateway " + one["b"] + " (zone A's ingress)",
	}, nil
}

// channelRows holds one scenario's state: its test runs and the records it reads.
type channelRows struct {
	servicesProof
	gateway *gatewayRecord
	tamper  *tamperRecord
	zone    *zoneRecord
	// publication is the record of ZT-35's first half (train_publication_rows_test.go).
	publication *publicationRecord
	report      []string
	// fixtureAllowed lets the zone record be the committed fixture. Only a unit test that says it
	// passes the fixture sets it; the suite never does, so a run of the row refuses the fixture.
	fixtureAllowed bool
}

func (c *channelRows) loadGateway() error {
	if c.dryRun {
		return godog.ErrSkip
	}
	r, err := readGatewayRecord(recordDir("BDD_ATLS_GATEWAY_RECORD"))
	c.gateway = r
	c.report = append(c.report, "gateway record: "+recordDir("BDD_ATLS_GATEWAY_RECORD"))
	return err
}

func (c *channelRows) loadTamper() error {
	if c.dryRun {
		return godog.ErrSkip
	}
	r, err := readTamperRecord(recordDir("BDD_ATLS_TAMPER_RECORD"))
	c.tamper = r
	c.report = append(c.report, "tamper record: "+recordDir("BDD_ATLS_TAMPER_RECORD"))
	return err
}

func (c *channelRows) loadZone() error {
	if c.dryRun {
		return godog.ErrSkip
	}
	r, err := readZoneRecord(recordDir("BDD_ATLS_ZONE_RECORD"))
	c.zone = r
	c.report = append(c.report, "zone record: "+recordDir("BDD_ATLS_ZONE_RECORD"))
	if err == nil && !c.fixtureAllowed {
		if r.fixture != "" {
			return fmt.Errorf("%s is a fixture (%s), not a record of the zones", r.dir, r.fixture)
		}
		var list string
		if list, err = r.zonesTrustList(); err == nil {
			c.report = append(c.report, "trust list: "+list)
		}
	}
	return err
}

// check runs one check outside the cluster dry run.
func (c *channelRows) check(f func() error) error {
	if c.dryRun {
		return godog.ErrSkip
	}
	return f()
}

// decide runs the checks in order, then writes the decision with the records it read.
func (c *channelRows) decide(checks ...func() error) error {
	if c.dryRun {
		return godog.ErrSkip
	}
	var err error
	for _, check := range checks {
		if err = check(); err != nil {
			break
		}
	}
	verdict := "passed"
	if err != nil {
		verdict = "failed: " + err.Error()
	}
	lines := append(append([]string{c.row + " " + verdict}, c.report...), "test logs: "+strings.Join(c.logs, " "))
	if werr := os.WriteFile(filepath.Join(c.evidence, "decision.txt"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); werr != nil && err == nil {
		err = werr
	}
	return err
}

// The clauses of ZT-31 (features/annex/annex-a.json, BDD-ZT-031).
const (
	zt31Given = "an attestation report received during the TLS handshake"
	zt31When  = "the peer verifies it"
	zt31Then  = "the report signature is cryptographically verifiable, required supporting information is available, and the TLS-exporter channel binding matches the active TLS channel AND a report with invalid signature or channel binding is rejected."
)

// The lines of ZT-31's decision that say which record decided it.
const (
	zonesRecord = "record: the participant zones (scripts/verify-atls-gateway/zone-record.sh)"
	localRecord = "record: local, two kind zones (scripts/verify-atls-gateway/verify.sh --kind), not the participant zones"
)

// reportFormatSetUp, reportFormatTests and reportFormatDecide are the steps of ZT-31: set up and load
// the one record named, run the wire tests of the report, decide from the tests and the record.
func (c *channelRows) reportFormatSetUp() error {
	if err := c.setUpWith("bdd-zt-031"); err != nil {
		return err
	}
	zones, kind := recordDir("BDD_ATLS_ZONE_RECORD"), recordDir("BDD_ATLS_GATEWAY_RECORD")
	switch {
	case zones != "" && kind != "":
		return errors.New("the row takes one record, not both: BDD_ATLS_ZONE_RECORD (the participant zones, scripts/verify-atls-gateway/zone-record.sh) or BDD_ATLS_GATEWAY_RECORD (two kind zones, scripts/verify-atls-gateway/verify.sh --kind)")
	case zones == "" && kind == "":
		return errors.New("the row needs one record: BDD_ATLS_ZONE_RECORD (the participant zones, scripts/verify-atls-gateway/zone-record.sh) or BDD_ATLS_GATEWAY_RECORD (two kind zones, scripts/verify-atls-gateway/verify.sh --kind)")
	case zones != "":
		if err := c.loadZone(); err != nil {
			return err
		}
		c.report = append(c.report, zonesRecord)
	default:
		if err := c.loadGateway(); err != nil {
			return err
		}
		c.report = append(c.report, localRecord)
	}
	return nil
}

func (c *channelRows) reportFormatTests(cx context.Context) error {
	return c.run(cx, pkgATLS, zt31Tests)
}

func (c *channelRows) reportFormatDecide() error {
	named := func(lines []string, err error) error {
		c.report = append(c.report, lines...)
		return err
	}
	tests := func() error { return c.passed(zt31Tests...) }
	if c.zone != nil {
		return c.decide(tests, func() error { return named(c.zone.channel()) })
	}
	return c.decide(tests,
		func() error {
			line, err := c.gateway.revision()
			if err != nil {
				return err
			}
			return named([]string{line}, nil)
		},
		func() error { return named(c.gateway.measurements()) },
		func() error { return named(c.gateway.reportChannels()) })
}

// stepRegistrar is the part of godog's ScenarioContext that registers a step.
type stepRegistrar interface {
	Step(expr, stepFunc interface{})
}

// implemented reports whether a row whose Given clause is given is bound by its own steps: the
// generated pendingSteps (cmd/bddpack, from the row's status in features/annex/annex-a.json) holds
// every clause of a pending row, matched there by the pending registration; a second registration
// of the same clause would be ambiguous. Marking the row implemented and regenerating is the edit
// that binds its steps.
func implemented(pending []string, given string) bool {
	return !slices.Contains(pending, exact(given))
}

// registerReportFormatRow registers the steps of ZT-31 while the row is implemented. It is a cluster
// row: the wire tests passed, then the record named, of the participant zones or of two kind zones,
// shows an attested channel with the same binding at both ends, TLS 1.3, each end naming the other
// zone's gateway and the TRAIN entry that vouched for it, one entry per zone; the kind record also
// in the other direction and with its revision. Refusals of a relayed report and a broken signature
// are shown by the wire tests.
func registerReportFormatRow(ctx stepRegistrar, c *channelRows, pending []string) {
	if !implemented(pending, zt31Given) {
		return
	}
	ctx.Step(exact(zt31Given), c.reportFormatSetUp)
	ctx.Step(exact(zt31When), c.reportFormatTests)
	ctx.Step(exact(zt31Then), c.reportFormatDecide)
}

func registerAttestedChannelRows(ctx *godog.ScenarioContext, dryRun bool) {
	c := &channelRows{}
	ctx.Before(func(cx context.Context, _ *godog.Scenario) (context.Context, error) {
		*c = channelRows{servicesProof: servicesProof{dryRun: dryRun}}
		return cx, nil
	})
	tests := func(names []string) func(context.Context) error {
		return func(cx context.Context) error { return c.run(cx, pkgATLS, names) }
	}
	passed := func(names []string) func() error { return func() error { return c.passed(names...) } }
	setUp := func(row string, load ...func() error) func() error {
		return func() error {
			if err := c.setUpWith(row); err != nil {
				return err
			}
			for _, l := range load {
				if err := l(); err != nil {
					return err
				}
			}
			return nil
		}
	}

	// ZT-29: the dialer's and the listener's requests are JSON stating the mode; a peer of another
	// mode is refused at both ends; a malformed request, an unknown version or mode, or a request for
	// no attestation gets no report and a failed handshake-complete message, and no channel.
	ctx.Step(exact("a Connector initiates an attested-TLS handshake"), setUp("bdd-zt-029"))
	zt29Size := []string{"TestFirstRequestSize"}
	ctx.Step(exact("it creates an attestation request"), func(cx context.Context) error {
		if err := c.run(cx, pkgATLS, zt29Tests); err != nil {
			return err
		}
		return c.run(cx, pkgATLS+"/atlstest", zt29Size)
	})
	ctx.Step(exact("the request is machine-readable and states the requested server-side, client-side or mutual attestation mode AND malformed requests or unsupported required attestation information do not advance the handshake."),
		func() error { return c.decide(passed(zt29Tests), passed(zt29Size)) })

	// ZT-30: each end's response carries a report exactly where the mode asks for one, and an empty
	// one elsewhere; what it carries besides the report is smaller than the report (or 64 bytes
	// without one); a response that does not parse, has another version, lacks the report or carries
	// one that is not a report is rejected with a failed handshake-complete message and no channel.
	ctx.Step(exact("a valid machine-readable attestation request"), setUp("bdd-zt-030"))
	ctx.Step(exact("the peer creates its response"), tests(zt30Tests))
	ctx.Step(exact("the response contains the required attestation report (or an empty/null report where none was requested) and respects the specified size constraint AND malformed responses are rejected by the receiving protocol flow."),
		func() error { return c.decide(passed(zt30Tests)) })

	// ZT-32: a listener and a dialer that refuse a peer after CMC's verification passed (a warn
	// verdict, evidence past its validity, a TRAIN measurement mismatch) send a handshake-complete
	// message with success false and an error, and keep no channel; a peer they accept gets success
	// true. A malformed request or response gets success false too. The message is JSON.
	ctx.Step(exact("a peer has completed attestation-report verification"), setUp("bdd-zt-032"))
	ctx.Step(exact("it sends the verification-result message"), tests(zt32Tests))
	ctx.Step(exact("the message is machine-readable and affirmative only after successful verification AND a failed verification never produces an affirmative result."),
		func() error { return c.decide(passed(zt32Tests)) })

	// ZT-31: the report's signatures verify with OpenSSL alone, the receiver needs nothing besides
	// the report, its trust root, TRAIN and its own session, one binding at both ends, a relayed
	// report and a broken signature refused (the wire tests), and the attested channel recorded at
	// both ends on the participant zones (BDD_ATLS_ZONE_RECORD) or, a local record, in both
	// directions by the two-zone run on kind (BDD_ATLS_GATEWAY_RECORD). Its steps are bound while the
	// row is marked implemented; put back to pending and regenerated, the pending registration
	// matches its clauses instead.
	registerReportFormatRow(ctx, c, pendingSteps)

	// ZT-35: the deployment of the gateway, both roles, waits for its measurement in TRAIN, on an install
	// and on an upgrade; then, in the two-zone run, each channel names the TRAIN entry that vouched for
	// the peer, and a peer whose published measurement differs or is missing gets no channel.
	ctx.Step(exact("each attested-TLS endpoint has published its expected launch digest/measurement to TRAIN"), setUp("bdd-zt-035", c.loadPublication, c.loadGateway))
	ctx.Step(exact("a peer connection is established"), func() error { return c.check(func() error { return c.gateway.channels() }) })
	ctx.Step(exact("the remote expected hash is resolved from TRAIN and compared with the received attestation report AND a missing or mismatching trusted hash prevents connection establishment."),
		func() error {
			return c.decide(c.publication.publishedBeforeDeployed, c.gateway.publishedByDeployment, c.gateway.resolvedFromTRAIN, c.gateway.refusedByTRAIN)
		})

	// ZT-63: every gateway role started only on its zone's mock evidence verified against Git; that
	// material carried mutually attested channels both ways; evidence that no longer matches the
	// configuration (the tampered start) and an attester that is away are not accepted.
	ctx.Step(exact("the demonstrator remote-attestation environment"), setUp("bdd-zt-063", c.loadGateway))
	ctx.Step(exact("the TEE mock is started"), func() error { return c.check(func() error { return c.gateway.started() }) })
	ctx.Step(exact("it produces the defined mock measurement/attestation material in the format required by the attested-TLS flow AND malformed/unavailable mock attestation material is not accepted as trusted evidence."),
		func() error { return c.decide(c.gateway.started, c.gateway.channels, c.gateway.refusals) })

	// ZT-65: the dialling Connector's request on the wire (JSON, the mode stated), and in the two-zone
	// run both dialling Connectors completed the mutual attestation flow with the peer they expected.
	ctx.Step(exact("Connector 1 is configured to establish an attested connection to Connector 2"), setUp("bdd-zt-065", c.loadGateway))
	ctx.Step(exact("the connection starts"), tests(zt65Tests))
	ctx.Step(exact("Connector 1 sends the required machine-readable attestation request and the handshake enters the attestation flow."),
		func() error { return c.decide(passed(zt65Tests), c.gateway.channels) })

	// ZT-66: the accepting Connector's response carries its report in mutual and server-side mode,
	// produced by its own cmcd; in the two-zone run each dialling Connector verified the accepting
	// one's report (mutual_attestation at both ends, one binding).
	ctx.Step(exact("Connector 2 receives a valid attestation request"), setUp("bdd-zt-066", c.loadGateway))
	ctx.Step(exact("it performs remote attestation"), tests(zt66Tests))
	ctx.Step(exact("it creates the required attestation report and sends it to Connector 1 in the protocol response."),
		func() error { return c.decide(passed(zt66Tests), c.gateway.channels) })

	// ZT-68: the dialling Connector's handshake-complete message carries its verdict (the wire tests);
	// in the two-zone run the Connectors that accepted each other recorded the channel at both ends,
	// and with zone B's measurement tampered, zone B's gateway, refused by zone A's, recorded the
	// refusal it was told and no channel.
	ctx.Step(exact("Connector 1 has completed verification of Connector 2's attestation report"), setUp("bdd-zt-068", c.loadGateway, c.loadTamper))
	ctx.Step(exact("it issues the verification-result message"), tests(zt68Tests))
	ctx.Step(exact("Connector 2 receives a machine-readable result reflecting the actual outcome AND a failed verification is reported as failure, never as success."),
		func() error { return c.decide(passed(zt68Tests), c.gateway.channels, c.tamper.told) })

	// ZT-69: requests both ways answered by the peer zone over one recorded channel; with the
	// handshake refused after attestation (tampered measurement) the calls offered got no answer and
	// reached no echo, while the calls before and after it were carried and logged.
	ctx.Step(exact("a successful attested-TLS handshake between two Connectors"), setUp("bdd-zt-069", c.loadGateway, c.loadTamper))
	ctx.Step(exact("application traffic is sent over the established channel"), func() error { return c.check(func() error { return c.gateway.channels() }) })
	ctx.Step(exact("the traffic is carried end to end over that channel AND traffic offered before the handshake completes is not carried."),
		func() error { return c.decide(c.gateway.channels, c.tamper.carried, c.tamper.refused) })

	// ZT-70: a tampered measurement, a peer without a zone identity, evidence that no longer matches,
	// a relayed report and a report with a broken signature each end the handshake with no channel;
	// nothing offered was answered or reached the far side.
	ctx.Step(exact("the peer attestation report or handshake is invalid"), setUp("bdd-zt-070", c.loadGateway, c.loadTamper))
	ctx.Step(exact("the inter-cluster connection is established"), tests(zt70Tests))
	ctx.Step(exact("the protocol terminates and no application-layer communication is possible."),
		func() error { return c.decide(passed(zt70Tests), c.tamper.refused, c.gateway.refusals) })
}
