// Package feedforward is the IF-01 feed forwarder of the demonstrator cluster: it reads the log
// files the central observability entry writes, one per participant zone (docs/adr/0017), takes the
// IF-01 events out of them and posts them to the feed bridge's /ingest (cmd/feed-forwarder).
//
// The entry writes each zone's records to <dir>/<zone>.jsonl, one OTLP JSON logs request per line,
// and rotates the file by size to <zone>-<UTC time>.jsonl backups. The zone of a file is the
// entry's: the listener a zone's client certificate opened sets it, never the client. An IF-01
// event is a record whose body is the producer's JSON line, kept verbatim by the zone's node
// collector; the forwarder posts that line as it is, so its ts, run_id and seq are the producer's.
//
// An event is posted only from a record the zone's node collector read from a pod's log file, and
// only when its source is approved for the zone of the file it was found in and, where the approval
// names one, for the namespace of that pod:
//
//   - unstamped: the record's resource does not carry ztd.source=collector exactly once, or carries
//     zone or k8s.namespace.name more than once. The node collector stamps what it reads from the
//     pods' log files on its node, whose namespace, pod and container come from the file's path; the
//     zone gateway's OTLP logs pipeline, open to every data-plane workload, removes any ztd.source a
//     client sent and sets workload (deployment/helm/values/otel-node.yaml, otel-gateway.yaml). So a
//     workload cannot push a record that claims another pod's namespace and passes;
//   - zone_attribute_mismatch: the record's resource zone is not the file's zone;
//   - zone_mismatch: the source is approved for another zone only (an event claiming that zone);
//   - unapproved_source: the source is approved for no zone;
//   - namespace_mismatch: the source is approved for this zone, from another namespace.
//
// An approved event is still not posted, so that what reaches the bridge is the event approved and
// one the bridge takes, when it is
//
//   - oversized: longer than MaxEvent, the longest line the bridge takes;
//   - not_one_line: written over more than one line. The bridge reads one event a line, and the parts
//     of such an event could read there as other events, which were never approved.
//
// Files are read in order, oldest backup first, and a batch is posted before the next is read, so
// each producer's events reach the bridge in the order the entry wrote them. The read position of
// each zone (the file's inode, a digest of its first line and the offset after the last record
// line posted) is checkpointed after every accepted post; a restart resumes there. A checkpointed
// file that is gone was rotated out: every remaining file is newer and is read from its start.
// When the bridge restarts (another Feed-Bridge-Instance), its memory is empty, so every zone is
// read again from its oldest file; the bridge drops what it already holds by (run_id, seq).
package feedforward

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// InstanceHeader names the bridge's process (internal/feedbridge.InstanceHeader).
const InstanceHeader = "Feed-Bridge-Instance"

// Refusal reasons, as counted and logged.
const (
	ZoneAttributeMismatch = "zone_attribute_mismatch"
	ZoneMismatch          = "zone_mismatch"
	UnapprovedSource      = "unapproved_source"
	NamespaceMismatch     = "namespace_mismatch"
	Unstamped             = "unstamped"
	Oversized             = "oversized"
	NotOneLine            = "not_one_line"
)

// MaxEvent is the longest event posted, the longest line the bridge takes
// (internal/feedbridge.MaxLine).
const MaxEvent = 64 * 1024

// Stamp is the resource attribute, and its value, of a record read from a pod's log file by the
// zone's node collector.
const (
	StampKey   = "ztd.source"
	StampValue = "collector"
)

// Approvals is, per zone, the approved sources and the namespace each must come from ("" for any).
type Approvals map[string]map[string]string

var zoneName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// ParseApproval reads one zone's approvals, "zone=source[@namespace],source[@namespace]...", into a.
func (a Approvals) ParseApproval(spec string) error {
	zone, list, ok := strings.Cut(spec, "=")
	if !ok || !zoneName.MatchString(zone) {
		return fmt.Errorf("approval %q: want comma-separated zone=source[@namespace]", spec)
	}
	if a[zone] == nil {
		a[zone] = map[string]string{}
	}
	for _, item := range strings.Split(list, ",") {
		source, ns, _ := strings.Cut(strings.TrimSpace(item), "@")
		if source == "" {
			return fmt.Errorf("approval %q: empty source", spec)
		}
		a[zone][source] = ns
	}
	return nil
}

// check is the refusal reason for an event of source from namespace found in zone, or "".
func (a Approvals) check(zone, source, namespace string) string {
	if ns, ok := a[zone][source]; ok {
		if ns != "" && ns != namespace {
			return NamespaceMismatch
		}
		return ""
	}
	for z, sources := range a {
		if _, ok := sources[source]; ok && z != zone {
			return ZoneMismatch
		}
	}
	return UnapprovedSource
}

// Refusal is one event not posted.
type Refusal struct {
	Reason, Source, RunID string
}

type anyValue struct {
	StringValue *string `json:"stringValue"`
}

type attribute struct {
	Key   string   `json:"key"`
	Value anyValue `json:"value"`
}

type logsRequest struct {
	ResourceLogs []struct {
		Resource struct {
			Attributes []attribute `json:"attributes"`
		} `json:"resource"`
		ScopeLogs []struct {
			LogRecords []struct {
				Body anyValue `json:"body"`
			} `json:"logRecords"`
		} `json:"scopeLogs"`
	} `json:"resourceLogs"`
}

// Extract takes one record line of zone's file: the IF-01 event lines approved for the zone, in
// record order, and the events refused. A record whose body is not a JSON object with a run_id and
// a seq is no IF-01 event and is skipped; a line that is not an OTLP logs request is an error.
func (a Approvals) Extract(zone string, line []byte) (events [][]byte, refused []Refusal, err error) {
	var req logsRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return nil, nil, err
	}
	for _, rl := range req.ResourceLogs {
		// A client can send a key twice, and the collectors' set overwrites the first only: a key read
		// here more than once makes the record unstamped, whatever its values.
		var resZone, ns, stamp string
		seen := map[string]int{}
		for _, at := range rl.Resource.Attributes {
			seen[at.Key]++
			v := ""
			if at.Value.StringValue != nil {
				v = *at.Value.StringValue
			}
			switch at.Key {
			case "zone":
				resZone = v
			case "k8s.namespace.name":
				ns = v
			case StampKey:
				stamp = v
			}
		}
		stamped := stamp == StampValue && seen[StampKey] == 1 && seen["zone"] <= 1 && seen["k8s.namespace.name"] <= 1
		for _, sl := range rl.ScopeLogs {
			for _, lr := range sl.LogRecords {
				if lr.Body.StringValue == nil {
					continue
				}
				body := bytes.TrimSpace([]byte(*lr.Body.StringValue))
				var ev struct {
					RunID  *string          `json:"run_id"`
					Seq    *json.RawMessage `json:"seq"`
					Source string           `json:"source"`
				}
				if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &ev) != nil || ev.RunID == nil || ev.Seq == nil {
					continue
				}
				reason := ""
				switch {
				case !stamped:
					reason = Unstamped
				case resZone != zone:
					reason = ZoneAttributeMismatch
				default:
					reason = a.check(zone, ev.Source, ns)
				}
				switch {
				case reason != "":
				case len(body) > MaxEvent:
					reason = Oversized
				case bytes.IndexByte(body, '\n') >= 0:
					reason = NotOneLine
				}
				if reason != "" {
					refused = append(refused, Refusal{Reason: reason, Source: ev.Source, RunID: *ev.RunID})
					continue
				}
				events = append(events, body)
			}
		}
	}
	return events, refused, nil
}

// Position is where a zone's reading stands: the file (inode and digest of its first line) and the
// offset after the last record line posted.
type Position struct {
	Inode  uint64 `json:"inode"`
	First  string `json:"first"`
	Offset int64  `json:"offset"`
}

// Checkpoint is the forwarder's durable state.
type Checkpoint struct {
	Bridge string              `json:"bridge"` // the bridge instance the positions were posted to
	Zones  map[string]Position `json:"zones"`
}

// Counters are the forwarder's totals since it started.
type Counters struct {
	Accepted int            `json:"accepted"` // events posted and taken by the bridge (its duplicates included)
	Refused  map[string]int `json:"refused"`  // events not posted, by reason
	Rejected int            `json:"rejected"` // events posted and refused by the bridge (not IF-01)
	Retried  int            `json:"retried"`  // posts that failed and were tried again
	Skipped  int            `json:"skipped"`  // record lines that are no OTLP logs request, or too long
	Replays  int            `json:"replays"`  // bridge restarts that started every zone again
}

// Forwarder reads the zones' files and posts their approved events.
type Forwarder struct {
	Dir        string
	Approvals  Approvals
	Bridge     string // base URL of the bridge, http://127.0.0.1:8090
	Checkpoint string // file of the checkpoint
	Client     *http.Client
	Log        *slog.Logger
	MaxLine    int           // longest record line read; a longer one is skipped and counted
	BatchBytes int           // bytes of events posted at most in one request
	Backoff    time.Duration // first retry delay, doubled up to MaxBackoff
	MaxBackoff time.Duration
	LogEvents  bool // log the run, seq, source and correlation id of each event of a request the bridge took whole

	mu    sync.Mutex
	cp    Checkpoint
	count Counters
	first map[string]map[uint64]string // per zone, the first-line digests of its present files, by inode
}

// Counts returns a copy of the counters.
func (f *Forwarder) Counts() Counters {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.count
	c.Refused = map[string]int{}
	for k, v := range f.count.Refused {
		c.Refused[k] = v
	}
	return c
}

// Load reads the checkpoint; a missing file is a fresh start.
func (f *Forwarder) Load() error {
	f.cp = Checkpoint{Zones: map[string]Position{}}
	f.count.Refused = map[string]int{}
	f.first = map[string]map[uint64]string{}
	raw, err := os.ReadFile(f.Checkpoint)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &f.cp); err != nil {
		return fmt.Errorf("checkpoint %s: %w", f.Checkpoint, err)
	}
	if f.cp.Zones == nil {
		f.cp.Zones = map[string]Position{}
	}
	return nil
}

func (f *Forwarder) save() error {
	raw, _ := json.Marshal(f.cp)
	tmp := f.Checkpoint + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.Checkpoint)
}

// Run reads every zone each interval until ctx ends, and logs the counters whenever they changed.
func (f *Forwarder) Run(ctx context.Context, interval time.Duration) error {
	last := ""
	for {
		if err := f.Cycle(ctx); err != nil && ctx.Err() == nil {
			f.Log.Warn("feed forwarder cycle", "reason", err.Error())
		}
		c := f.Counts()
		if raw, _ := json.Marshal(c); string(raw) != last {
			last = string(raw)
			f.Log.Info("feed forwarder counters", "counters", c)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}

var errReplay = errors.New("the bridge restarted")

// Cycle reads what is new in every zone's files and posts it. It first asks the bridge for its
// instance, so that a restarted bridge is filled again from the oldest files.
func (f *Forwarder) Cycle(ctx context.Context) error {
	instance, err := f.instance(ctx)
	if err != nil {
		return err
	}
	if instance != f.cp.Bridge {
		f.replay(instance)
	}
	zones := make([]string, 0, len(f.Approvals))
	for z := range f.Approvals {
		zones = append(zones, z)
	}
	sort.Strings(zones)
	for _, z := range zones {
		if err := f.zone(ctx, z); err != nil {
			if errors.Is(err, errReplay) {
				return f.Cycle(ctx)
			}
			return fmt.Errorf("zone %s: %w", z, err)
		}
	}
	return nil
}

func (f *Forwarder) replay(instance string) {
	if f.cp.Bridge != "" {
		f.mu.Lock()
		f.count.Replays++
		f.mu.Unlock()
		f.Log.Info("feed bridge restarted: every zone is read again from its oldest file")
	}
	f.cp = Checkpoint{Bridge: instance, Zones: map[string]Position{}}
}

func (f *Forwarder) instance(ctx context.Context) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, f.Bridge+"/healthz", nil)
	resp, err := f.Client.Do(req)
	if err != nil {
		return "", fmt.Errorf("bridge unreachable")
	}
	_ = resp.Body.Close()
	id := resp.Header.Get(InstanceHeader)
	if resp.StatusCode != http.StatusOK || id == "" {
		return "", fmt.Errorf("bridge not ready (%d)", resp.StatusCode)
	}
	return id, nil
}

type file struct {
	path  string
	inode uint64
}

// files are the zone's backups, oldest first, then its current file.
func (f *Forwarder) files(zone string) ([]file, error) {
	entries, err := os.ReadDir(f.Dir)
	if err != nil {
		return nil, err
	}
	backup := regexp.MustCompile(`^` + regexp.QuoteMeta(zone) + `-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}(\.\d+)?\.jsonl$`)
	var names []string
	for _, e := range entries {
		if backup.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names) // the backup time is UTC, so names sort by age
	names = append(names, zone+".jsonl")
	var out []file
	for _, n := range names {
		p := filepath.Join(f.Dir, n)
		fi, err := os.Stat(p)
		if err != nil {
			continue // not there (yet), or rotated away since the listing
		}
		out = append(out, file{path: p, inode: inode(fi)})
	}
	return out, nil
}

func inode(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}

// firstLine is the digest of the file's first complete line, "" while it has none.
func (f *Forwarder) firstLine(zone string, fl file) string {
	if d, ok := f.first[zone][fl.inode]; ok {
		return d
	}
	h, err := os.Open(fl.path)
	if err != nil {
		return ""
	}
	defer func() { _ = h.Close() }()
	sum := sha256.New()
	r := bufio.NewReader(h)
	for {
		chunk, err := r.ReadSlice('\n')
		sum.Write(chunk)
		if err == nil {
			d := hex.EncodeToString(sum.Sum(nil))
			f.first[zone][fl.inode] = d
			return d
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return ""
		}
	}
}

func (f *Forwarder) zone(ctx context.Context, zone string) error {
	files, err := f.files(zone)
	if err != nil || len(files) == 0 {
		return err
	}
	// Digests of files no longer listed are dropped, so that a reused inode is never taken for them.
	seen := map[uint64]string{}
	for _, fl := range files {
		if d, ok := f.first[zone][fl.inode]; ok {
			seen[fl.inode] = d
		}
	}
	f.first[zone] = seen
	start, offset := 0, int64(0)
	if pos, ok := f.cp.Zones[zone]; ok {
		found := false
		for i, fl := range files {
			if fl.inode == pos.Inode && f.firstLine(zone, fl) == pos.First {
				start, offset, found = i, pos.Offset, true
				break
			}
		}
		if !found {
			f.Log.Warn("checkpointed file rotated out: reading every remaining file from its start", "zone", zone)
		}
	}
	for i := start; i < len(files); i++ {
		if err := f.read(ctx, zone, files[i], offset, i == len(files)-1); err != nil {
			return err
		}
		offset = 0
	}
	return nil
}

// read posts the approved events of the file from offset on, checkpointing after each post. In the
// current file an unterminated last line is still being written and is left for the next cycle; in
// a backup it is complete.
func (f *Forwarder) read(ctx context.Context, zone string, fl file, offset int64, current bool) error {
	h, err := os.Open(fl.path)
	if err != nil {
		return nil // rotated away since the listing: the next cycle finds it under its new name
	}
	defer func() { _ = h.Close() }()
	if fi, err := h.Stat(); err != nil || inode(fi) != fl.inode {
		return nil
	}
	if _, err := h.Seek(offset, io.SeekStart); err != nil {
		return err
	}
	r := bufio.NewReaderSize(h, 64*1024)
	var batch [][]byte
	size, pos := 0, offset
	flush := func() error {
		if len(batch) > 0 {
			if err := f.post(ctx, batch); err != nil {
				return err
			}
		}
		f.cp.Zones[zone] = Position{Inode: fl.inode, First: f.firstLine(zone, fl), Offset: pos}
		batch, size = nil, 0
		return f.save()
	}
	for {
		line, n, complete, err := readLine(r, f.MaxLine)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if n == 0 && err != nil {
			break
		}
		if !complete && current && errors.Is(err, io.EOF) {
			break // being written
		}
		pos += int64(n)
		if line == nil {
			f.mu.Lock()
			f.count.Skipped++
			f.mu.Unlock()
			f.Log.Warn("record line too long, skipped", "zone", zone, "bytes", n)
			continue
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		events, refused, err := f.Approvals.Extract(zone, line)
		if err != nil {
			f.mu.Lock()
			f.count.Skipped++
			f.mu.Unlock()
			f.Log.Warn("record line is no OTLP logs request, skipped", "zone", zone)
			continue
		}
		for _, x := range refused {
			f.mu.Lock()
			f.count.Refused[x.Reason]++
			f.mu.Unlock()
			f.Log.Warn("event refused", "zone", zone, "reason", x.Reason, "source", x.Source, "run_id", x.RunID)
		}
		for _, e := range events {
			batch = append(batch, e)
			size += len(e) + 1
		}
		if size >= f.BatchBytes {
			if err := flush(); err != nil {
				return err
			}
		}
		if err != nil {
			break
		}
	}
	if pos == offset && len(batch) == 0 {
		return nil
	}
	return flush()
}

// readLine reads one line of at most max bytes: the line without its newline (nil when longer than
// max, which is drained), the bytes consumed, and whether it ended in a newline.
func readLine(r *bufio.Reader, max int) (line []byte, n int, complete bool, err error) {
	var buf []byte
	tooLong := false
	for {
		chunk, err := r.ReadSlice('\n')
		n += len(chunk)
		if !tooLong {
			if len(buf)+len(chunk) > max+1 {
				tooLong, buf = true, nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		complete = err == nil
		if tooLong {
			return nil, n, complete, err
		}
		return bytes.TrimSuffix(buf, []byte("\n")), n, complete, err
	}
}

// post sends the events to /ingest in requests of at most BatchBytes (the bridge takes 8 MiB), in
// order, each retried with backoff until the bridge takes it or ctx ends.
func (f *Forwarder) post(ctx context.Context, events [][]byte) error {
	for len(events) > 0 {
		n, size := 0, 0
		for n < len(events) && (n == 0 || size+len(events[n])+1 <= f.BatchBytes) {
			size += len(events[n]) + 1
			n++
		}
		if err := f.postOnce(ctx, events[:n]); err != nil {
			return err
		}
		events = events[n:]
	}
	return nil
}

// logEvents records which events a request carried, by their identifiers only (no payload).
func (f *Forwarder) logEvents(events [][]byte) {
	for _, e := range events {
		var id struct {
			RunID         string `json:"run_id"`
			Seq           uint64 `json:"seq"`
			Source        string `json:"source"`
			CorrelationID string `json:"correlation_id"`
		}
		if json.Unmarshal(e, &id) == nil {
			// Nested under "event": a receipt has no top-level run_id and seq, so the node collector,
			// which reads this log too, never marks it as an IF-01 event.
			f.Log.Info("event forwarded", slog.Group("event", "run_id", id.RunID, "seq", id.Seq, "source", id.Source,
				"correlation_id", id.CorrelationID))
		}
	}
}

// postOnce sends one request. A bridge that restarted since the cycle began holds none of the
// earlier events: errReplay, and every zone is read again. The request just taken reached the new
// bridge first, so its runs keep their events from there on (the bridge drops a lower seq as a
// duplicate); a restart between the cycle's instance check and a post is that narrow.
func (f *Forwarder) postOnce(ctx context.Context, events [][]byte) error {
	body := append(bytes.Join(events, []byte("\n")), '\n')
	delay := f.Backoff
	for {
		taken, instance, err := f.ingest(ctx, body)
		if err == nil {
			if instance != f.cp.Bridge {
				f.replay(instance)
				return errReplay
			}
			f.mu.Lock()
			f.count.Accepted += taken.Accepted
			f.count.Rejected += taken.Refused + taken.Oversized
			f.mu.Unlock()
			f.Log.Info("events forwarded", "posted", len(events), "accepted", taken.Accepted)
			if f.LogEvents && taken.Refused+taken.Oversized == 0 {
				f.logEvents(events)
			}
			return nil
		}
		f.mu.Lock()
		f.count.Retried++
		f.mu.Unlock()
		f.Log.Warn("post to the bridge failed, retrying", "reason", err.Error(), "in", delay.String())
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		delay = min(2*delay, f.MaxBackoff)
	}
}

type ingested struct {
	Accepted  int `json:"accepted"`
	Refused   int `json:"refused"`
	Oversized int `json:"oversized"`
}

func (f *Forwarder) ingest(ctx context.Context, body []byte) (ingested, string, error) {
	var out ingested
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, f.Bridge+"/ingest", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/x-ndjson")
	resp, err := f.Client.Do(req)
	if err != nil {
		return out, "", errors.New("bridge unreachable")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return out, "", fmt.Errorf("bridge answered %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&out); err != nil {
		return out, "", errors.New("bridge answer unreadable")
	}
	return out, resp.Header.Get(InstanceHeader), nil
}
