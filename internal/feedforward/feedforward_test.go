package feedforward

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/feedbridge"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/policyhook/contractpath"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/policyhook/hook"
)

func approvals(t *testing.T, specs ...string) Approvals {
	t.Helper()
	a := Approvals{}
	for _, s := range specs {
		if err := a.ParseApproval(s); err != nil {
			t.Fatal(err)
		}
	}
	return a
}

// events are n valid v2 event lines of one producer run, seq 0..n-1, through the real sink.
func events(source, run string, n int) []string {
	var buf bytes.Buffer
	sink := hook.NewLogSinkV2(&buf, source, run)
	for i := 0; i < n; i++ {
		sink.Emit("corr", hook.EventPayload{State: "denied", ReasonCode: "TOK-MISSING", Resource: "POST https://guard.test/demo"})
	}
	return strings.Split(strings.TrimSpace(buf.String()), "\n")
}

// record is one record line of the entry's file as the node collector stamps it: the bodies as log
// records of one resource.
func record(zone, namespace string, bodies ...string) string {
	attrs := [][2]string{{"k8s.namespace.name", namespace}, {StampKey, StampValue}}
	if zone != "" {
		attrs = append(attrs, [2]string{"zone", zone})
	}
	return resource(attrs, bodies...)
}

// resource is one record line of the entry's file: the bodies as log records of one resource with
// these string attributes, in order.
func resource(attributes [][2]string, bodies ...string) string {
	str := func(s string) map[string]any { return map[string]any{"stringValue": s} }
	var lrs []any
	for _, b := range bodies {
		lrs = append(lrs, map[string]any{"timeUnixNano": "1796292000123456789", "body": str(b)})
	}
	var attrs []any
	for _, kv := range attributes {
		attrs = append(attrs, map[string]any{"key": kv[0], "value": str(kv[1])})
	}
	raw, _ := json.Marshal(map[string]any{"resourceLogs": []any{map[string]any{
		"resource": map[string]any{"attributes": attrs}, "scopeLogs": []any{map[string]any{"scope": map[string]any{}, "logRecords": lrs}}}}})
	return string(raw) + "\n"
}

func TestTheCollectorsRecordsPassOnlyWhenReadFromAPodsLogFile(t *testing.T) {
	// The entry's file of zone A as the pinned collector (0.162.0) wrote it, with the rendered
	// pipelines of this repository chained as on the route (scripts/verify-if01-central-feed/stamp.sh):
	// line 1, three guard-a events pushed over OTLP to the zone gateway, each claiming namespace
	// ztd-data (one with ztd.source=collector, one with it twice and the namespace twice, one without);
	// line 2, a guard-a event the node collector read from a pod's log file in ztd-data.
	raw, err := os.ReadFile("testdata/collector-0.162.0-zone-a.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
	if len(lines) != 2 {
		t.Fatalf("%d lines", len(lines))
	}
	a := approvals(t, "zone-a=guard-a@ztd-data")
	got, refused, err := a.Extract("zone-a", lines[0])
	if err != nil || len(got) != 0 || len(refused) != 3 {
		t.Fatalf("pushed: events %q, refused %v, err %v", got, refused, err)
	}
	for _, r := range refused {
		if r.Reason != Unstamped || r.Source != "guard-a" {
			t.Fatalf("pushed: refused %+v", r)
		}
	}
	got, refused, err = a.Extract("zone-a", lines[1])
	if err != nil || len(refused) != 0 || len(got) != 1 {
		t.Fatalf("read from the log file: events %d, refused %v, err %v", len(got), refused, err)
	}
	if !bytes.HasPrefix(got[0], []byte(`{"version":2,"run_id":"stamp-node","seq":0,"ts":"2026-12-03T10:00:00.000Z","source":"guard-a"`)) {
		t.Fatalf("event %s", got[0])
	}
}

func TestARecordWithoutTheCollectorsStampIsRefused(t *testing.T) {
	a := approvals(t, "zone-a=guard-a@ztd-data,verification")
	guardA, verif := events("guard-a", "ra", 1)[0], events("verification", "rv", 1)[0]
	ns, zone := [2]string{"k8s.namespace.name", "ztd-data"}, [2]string{"zone", "zone-a"}
	stamp := [2]string{StampKey, StampValue}
	for _, c := range []struct {
		name  string
		attrs [][2]string
		body  string
	}{
		{"no stamp", [][2]string{ns, zone}, guardA},
		{"no stamp, approved from any namespace", [][2]string{zone}, verif},
		{"stamped workload", [][2]string{ns, zone, {StampKey, "workload"}}, guardA},
		{"stamp twice", [][2]string{stamp, ns, zone, stamp}, guardA},
		{"workload stamp, then the collector's", [][2]string{{StampKey, "workload"}, ns, zone, stamp}, guardA},
		{"namespace twice", [][2]string{{"k8s.namespace.name", "ztd-apps"}, ns, zone, stamp}, guardA},
		{"zone twice", [][2]string{ns, zone, stamp, zone}, guardA},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, refused, err := a.Extract("zone-a", []byte(strings.TrimSpace(resource(c.attrs, c.body))))
			if err != nil || len(got) != 0 || len(refused) != 1 || refused[0].Reason != Unstamped {
				t.Fatalf("want %s, got %q, refused %v, err %v", Unstamped, got, refused, err)
			}
		})
	}
}

func TestEveryEventIsBoundToTheZoneOfItsFile(t *testing.T) {
	a := approvals(t, "zone-a=guard-a@ztd-data,verification", "zone-b=guard-b@ztd-data")
	guardA, guardB, conn := events("guard-a", "ra", 1)[0], events("guard-b", "rb", 1)[0], events("connector-a", "rc", 1)[0]
	verif := events("verification", "rv", 1)[0]
	for _, c := range []struct {
		name, file, zone, namespace, body, reason string
	}{
		{"approved", "zone-a", "zone-a", "ztd-data", guardA, ""},
		{"approved from any namespace", "zone-a", "zone-a", "elsewhere", verif, ""},
		{"zone attribute of another zone", "zone-a", "zone-b", "ztd-data", guardA, ZoneAttributeMismatch},
		{"no zone attribute", "zone-a", "", "ztd-data", guardA, ZoneAttributeMismatch},
		{"claims the other zone", "zone-b", "zone-b", "ztd-data", guardA, ZoneMismatch},
		{"approved nowhere", "zone-a", "zone-a", "ztd-data", conn, UnapprovedSource},
		{"from another namespace", "zone-b", "zone-b", "ztd-apps", guardB, NamespaceMismatch},
	} {
		t.Run(c.name, func(t *testing.T) {
			line := strings.TrimSpace(record(c.zone, c.namespace, c.body, "plain text", `{"json":"but no IF-01"}`))
			got, refused, err := a.Extract(c.file, []byte(line))
			if err != nil {
				t.Fatal(err)
			}
			if c.reason == "" && (len(got) != 1 || string(got[0]) != c.body || len(refused) != 0) {
				t.Fatalf("want the event alone, got %q, refused %v", got, refused)
			}
			if c.reason != "" && (len(got) != 0 || len(refused) != 1 || refused[0].Reason != c.reason) {
				t.Fatalf("want %s, got %q, refused %v", c.reason, got, refused)
			}
		})
	}
}

func TestApprovalsAreRefusedWhenMalformed(t *testing.T) {
	for _, spec := range []string{"zone-a", "Zone=guard-a", "zone-a=", "zone-a=guard-a,,x"} {
		if (Approvals{}).ParseApproval(spec) == nil {
			t.Errorf("%q accepted", spec)
		}
	}
}

// rig is a real bridge behind a test server that can be restarted, and a forwarder on a temporary
// directory of zone files.
type rig struct {
	t      *testing.T
	dir    string
	bridge atomic.Pointer[feedbridge.Bridge]
	fail   atomic.Int32 // the next posts answered 503
	srv    *httptest.Server
}

func newRig(t *testing.T) *rig {
	r := &rig{t: t, dir: t.TempDir()}
	r.restartBridge()
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/ingest" && r.fail.Load() > 0 {
			r.fail.Add(-1)
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		r.bridge.Load().ServeHTTP(w, req)
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *rig) restartBridge() {
	b, err := feedbridge.New(contractpath.Contracts(r.t))
	if err != nil {
		r.t.Fatal(err)
	}
	r.bridge.Store(b)
}

func (r *rig) forwarder() *Forwarder {
	f := &Forwarder{Dir: r.dir, Approvals: approvals(r.t, "zone-a=guard-a", "zone-b=guard-b"), Bridge: r.srv.URL,
		Checkpoint: filepath.Join(r.dir, "checkpoint.json"), Client: r.srv.Client(), Log: slog.New(slog.NewJSONHandler(io.Discard, nil)),
		MaxLine: 1 << 20, BatchBytes: 600, Backoff: time.Millisecond, MaxBackoff: 4 * time.Millisecond}
	if err := f.Load(); err != nil {
		r.t.Fatal(err)
	}
	return f
}

func (r *rig) cycle(f *Forwarder) {
	r.t.Helper()
	if err := f.Cycle(context.Background()); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) append(name, text string) {
	r.t.Helper()
	h, err := os.OpenFile(filepath.Join(r.dir, name), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := h.WriteString(text); err != nil {
		r.t.Fatal(err)
	}
	_ = h.Close()
}

// rotate renames the current file to a backup, as the entry's file exporter does.
func (r *rig) rotate(zone, stamp string) {
	r.t.Helper()
	if err := os.Rename(filepath.Join(r.dir, zone+".jsonl"), filepath.Join(r.dir, zone+"-"+stamp+".jsonl")); err != nil {
		r.t.Fatal(err)
	}
}

// seqs are the seqs the bridge serves for the run, in order; a gap event shows as -1.
func (r *rig) seqs(run string) []int {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, r.srv.URL+"/v2/events?run_id="+run+"&from_seq=0", nil)
	resp, err := r.srv.Client().Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	raw, _ := io.ReadAll(resp.Body) // ends at the deadline
	var out []int
	for _, l := range strings.Split(string(raw), "\n") {
		if d, ok := strings.CutPrefix(l, "data: "); ok {
			var e struct {
				Seq  int    `json:"seq"`
				Kind string `json:"kind"`
			}
			_ = json.Unmarshal([]byte(d), &e)
			if e.Kind == "gap" {
				e.Seq = -1
			}
			out = append(out, e.Seq)
		}
	}
	return out
}

func want(t *testing.T, got []int, n int) {
	t.Helper()
	if len(got) != n {
		t.Fatalf("seqs %v, want 0..%d", got, n-1)
	}
	for i, s := range got {
		if s != i {
			t.Fatalf("seqs %v, want 0..%d in order", got, n-1)
		}
	}
}

func TestOnlyApprovedEventsReachTheBridgeAndRefusalsAreCounted(t *testing.T) {
	r := newRig(t)
	a := events("guard-a", "run-a", 3)
	r.append("zone-a.jsonl", record("zone-a", "ztd-data", a[0], a[1])+record("zone-a", "ztd-data", a[2]))
	r.append("zone-b.jsonl", record("zone-b", "ztd-data", events("guard-a", "impostor", 1)[0], events("connector-b", "unapproved", 1)[0]))
	r.append("zone-a.jsonl", resource([][2]string{{"k8s.namespace.name", "ztd-data"}, {"zone", "zone-a"}, {StampKey, "workload"}}, events("guard-a", "pushed", 1)[0]))
	f := r.forwarder()
	r.cycle(f)
	want(t, r.seqs("run-a"), 3)
	if r.seqs("impostor") != nil || r.seqs("unapproved") != nil || r.seqs("pushed") != nil {
		t.Fatal("a refused event reached the bridge")
	}
	c := f.Counts()
	if c.Accepted != 3 || c.Refused[ZoneMismatch] != 1 || c.Refused[UnapprovedSource] != 1 || c.Refused[Unstamped] != 1 {
		t.Fatalf("counters %+v", c)
	}
}

func TestARestartResumesAtTheCheckpoint(t *testing.T) {
	r := newRig(t)
	a := events("guard-a", "run-a", 4)
	r.append("zone-a.jsonl", record("zone-a", "ztd-data", a[0], a[1]))
	r.cycle(r.forwarder())
	r.append("zone-a.jsonl", record("zone-a", "ztd-data", a[2], a[3]))
	f := r.forwarder() // restarted: the same bridge, the checkpoint on disk
	r.cycle(f)
	if c := f.Counts(); c.Accepted != 2 || c.Replays != 0 {
		t.Fatalf("after the restart %+v, want the two new events only", c)
	}
	want(t, r.seqs("run-a"), 4)
}

func TestAnUnterminatedLineWaitsUntilItIsComplete(t *testing.T) {
	r := newRig(t)
	a := events("guard-a", "run-a", 2)
	first, second := record("zone-a", "ztd-data", a[0]), record("zone-a", "ztd-data", a[1])
	r.append("zone-a.jsonl", first+second[:20])
	f := r.forwarder()
	r.cycle(f)
	want(t, r.seqs("run-a"), 1)
	r.append("zone-a.jsonl", second[20:])
	r.cycle(f)
	want(t, r.seqs("run-a"), 2)
	if c := f.Counts(); c.Skipped != 0 {
		t.Fatalf("counters %+v", c)
	}
}

func TestRotationIsFollowedInOrderAcrossARestart(t *testing.T) {
	r := newRig(t)
	a := events("guard-a", "run-a", 6)
	r.append("zone-a.jsonl", record("zone-a", "ztd-data", a[0]))
	r.cycle(r.forwarder())
	// While the forwarder is down: more lines, two rotations, and a new current file.
	r.append("zone-a.jsonl", record("zone-a", "ztd-data", a[1]))
	r.rotate("zone-a", "2026-12-03T10-00-00.000")
	r.append("zone-a.jsonl", record("zone-a", "ztd-data", a[2], a[3]))
	r.rotate("zone-a", "2026-12-03T10-05-00.000")
	r.append("zone-a.jsonl", record("zone-a", "ztd-data", a[4]))
	f := r.forwarder()
	r.cycle(f)
	if c := f.Counts(); c.Accepted != 4 {
		t.Fatalf("counters %+v, want the four events after the checkpoint", c)
	}
	// And while it runs.
	r.rotate("zone-a", "2026-12-03T10-10-00.000")
	r.append("zone-a.jsonl", record("zone-a", "ztd-data", a[5]))
	r.cycle(f)
	want(t, r.seqs("run-a"), 6)
}

func TestACheckpointedFileRotatedOutLeavesTheNewerFilesWhole(t *testing.T) {
	r := newRig(t)
	a := events("guard-a", "run-a", 3)
	r.append("zone-a.jsonl", record("zone-a", "ztd-data", a[0]))
	r.cycle(r.forwarder())
	r.rotate("zone-a", "2026-12-03T10-00-00.000")
	if err := os.Remove(filepath.Join(r.dir, "zone-a-2026-12-03T10-00-00.000.jsonl")); err != nil {
		t.Fatal(err)
	}
	r.append("zone-a.jsonl", record("zone-a", "ztd-data", a[1], a[2]))
	f := r.forwarder()
	r.cycle(f)
	if c := f.Counts(); c.Accepted != 2 {
		t.Fatalf("counters %+v", c)
	}
	want(t, r.seqs("run-a"), 3)
}

func TestARestartedBridgeIsFilledAgainFromTheOldestFile(t *testing.T) {
	r := newRig(t)
	a := events("guard-a", "run-a", 3)
	r.append("zone-a-2026-12-03T10-00-00.000.jsonl", record("zone-a", "ztd-data", a[0]))
	r.append("zone-a.jsonl", record("zone-a", "ztd-data", a[1]))
	f := r.forwarder()
	r.cycle(f)
	r.restartBridge()
	r.append("zone-a.jsonl", record("zone-a", "ztd-data", a[2]))
	r.cycle(f)
	want(t, r.seqs("run-a"), 3)
	if c := f.Counts(); c.Replays != 1 {
		t.Fatalf("counters %+v", c)
	}
}

func TestAFailedPostIsRetriedAndNothingIsLost(t *testing.T) {
	r := newRig(t)
	a := events("guard-a", "run-a", 2)
	r.append("zone-a.jsonl", record("zone-a", "ztd-data", a[0], a[1]))
	r.fail.Store(3)
	f := r.forwarder()
	r.cycle(f)
	want(t, r.seqs("run-a"), 2)
	if c := f.Counts(); c.Retried != 3 || c.Accepted != 2 {
		t.Fatalf("counters %+v", c)
	}
}

func TestLargeRecordsArePostedInBoundedRequestsInOrder(t *testing.T) {
	r := newRig(t)
	a := events("guard-a", "run-a", 20) // about 300 bytes each, BatchBytes 600: several requests
	r.append("zone-a.jsonl", record("zone-a", "ztd-data", a...))
	f := r.forwarder()
	r.cycle(f)
	want(t, r.seqs("run-a"), 20)
}

func TestALineLongerThanTheLimitIsSkippedAndCounted(t *testing.T) {
	r := newRig(t)
	a := events("guard-a", "run-a", 1)
	r.append("zone-a.jsonl", record("zone-a", "ztd-data", strings.Repeat("x", 2<<20))+record("zone-a", "ztd-data", a[0]))
	f := r.forwarder()
	r.cycle(f)
	want(t, r.seqs("run-a"), 1)
	if c := f.Counts(); c.Skipped != 1 {
		t.Fatalf("counters %+v", c)
	}
}

// An approved event the bridge would not take as one line is refused here and counted, and the events
// after it are posted: it never reaches the bridge, so no request can grow past what the bridge
// reads (one event alone is at most MaxEvent, a batch at most BatchBytes).
func TestAnEventTheBridgeCannotTakeIsRefusedAndTheFeedGoesOn(t *testing.T) {
	if MaxEvent != feedbridge.MaxLine {
		t.Fatalf("MaxEvent %d, the bridge's MaxLine %d", MaxEvent, feedbridge.MaxLine)
	}
	r := newRig(t)
	big := `{"schema_version":2,"run_id":"run-big","seq":0,"source":"guard-a","pad":"` + strings.Repeat("x", MaxEvent) + `"}`
	a := events("guard-a", "run-a", 2)
	r.append("zone-a.jsonl", record("zone-a", "ztd-data", a[0])+record("zone-a", "ztd-data", big)+record("zone-a", "ztd-data", a[1]))
	f := r.forwarder()
	r.cycle(f)
	want(t, r.seqs("run-a"), 2)
	if got := r.seqs("run-big"); len(got) != 0 {
		t.Fatalf("the oversized event reached the bridge: %v", got)
	}
	if c := f.Counts(); c.Refused[Oversized] != 1 || c.Rejected != 0 || c.Retried != 0 {
		t.Fatalf("counters %+v", c)
	}
}

// An approved event written over several lines is refused: the bridge reads one event a line, and a
// line of such an event can be another event that was never approved.
func TestAnEventOverSeveralLinesIsRefused(t *testing.T) {
	a := approvals(t, "zone-a=guard-a@ztd-data")
	guardA, unapproved := events("guard-a", "ra", 1)[0], events("connector-a", "rc", 1)[0]
	for name, body := range map[string]string{
		"a newline between members":     strings.Replace(guardA, ",", ",\n", 1),
		"another event on a line of it": strings.TrimSuffix(guardA, "}") + `,"x":` + "\n" + unapproved + "\n}",
	} {
		t.Run(name, func(t *testing.T) {
			if !json.Valid([]byte(body)) {
				t.Fatalf("the case is no JSON object: %q", body)
			}
			got, refused, err := a.Extract("zone-a", []byte(strings.TrimSpace(record("zone-a", "ztd-data", body))))
			if err != nil || len(got) != 0 || len(refused) != 1 || refused[0].Reason != NotOneLine {
				t.Fatalf("want %s, got %q, refused %v, err %v", NotOneLine, got, refused, err)
			}
		})
	}
}

// TestLogEventsNamesEachEventTheBridgeTook: with LogEvents the forwarder records the run, seq, source
// and correlation id of every event of a request the bridge took whole, and nothing of refused ones.
func TestLogEventsNamesEachEventTheBridgeTook(t *testing.T) {
	r := newRig(t)
	a := events("guard-a", "run-a", 2)
	r.append("zone-a.jsonl", record("zone-a", "ztd-data", a[0], a[1], events("connector-a", "unapproved", 1)[0]))
	var out bytes.Buffer
	f := r.forwarder()
	f.Log, f.LogEvents = slog.New(slog.NewJSONHandler(&out, nil)), true
	r.cycle(f)
	var got []string
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var e struct {
			Msg   string `json:"msg"`
			RunID string `json:"run_id"`
			Event struct {
				RunID string `json:"run_id"`
				Seq   int    `json:"seq"`
			} `json:"event"`
		}
		if json.Unmarshal([]byte(l), &e) == nil && e.Msg == "event forwarded" {
			if e.RunID != "" {
				t.Fatalf("a receipt carries a top-level run_id: %s", l)
			}
			got = append(got, fmt.Sprintf("%s/%d", e.Event.RunID, e.Event.Seq))
		}
	}
	if strings.Join(got, " ") != "run-a/0 run-a/1" {
		t.Fatalf("event lines %v\n%s", got, out.String())
	}
	f2 := r.forwarder()
	out.Reset()
	f2.Log = slog.New(slog.NewJSONHandler(&out, nil))
	r.append("zone-a.jsonl", record("zone-a", "ztd-data", events("guard-a", "run-b", 1)[0]))
	r.cycle(f2)
	if strings.Contains(out.String(), "event forwarded") {
		t.Fatal("event lines without LogEvents")
	}
}
