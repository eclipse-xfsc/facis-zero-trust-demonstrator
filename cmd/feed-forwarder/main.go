// Command feed-forwarder posts the IF-01 events of the central observability entry's log files to
// the feed bridge (internal/feedforward). It runs beside the bridge, in its pod, and posts to the
// bridge's loopback address: /ingest never crosses the network (deployment/helm/feed-bridge,
// exposure tls-proxy). With --probe URL it only checks that URL answers 200, as an exec probe of a
// container whose image has no shell.
package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/feedforward"
)

type approvals struct{ a feedforward.Approvals }

func (v approvals) String() string     { return "" }
func (v approvals) Set(s string) error { return v.a.ParseApproval(s) }

func main() {
	a := approvals{feedforward.Approvals{}}
	dir := flag.String("dir", "/var/lib/ztd-logs", "directory of the entry's log files, <zone>.jsonl and their backups")
	flag.Var(a, "approve", "zone=source[@namespace],...: the sources approved for a zone (repeat per zone)")
	bridge := flag.String("bridge", "http://127.0.0.1:8090", "base URL of the feed bridge")
	checkpoint := flag.String("checkpoint", "/var/lib/feed-forwarder/checkpoint.json", "file of the read positions")
	interval := flag.Duration("interval", time.Second, "time between two reads of the files")
	maxLine := flag.Int("max-line-bytes", 32<<20, "longest record line read; a longer one is skipped and counted")
	batch := flag.Int("batch-bytes", 1<<20, "bytes of events posted at most in one request (the bridge takes 8 MiB)")
	logEvents := flag.Bool("log-events", false, "log the identifiers of each event the bridge took (run, seq, source, correlation id)")
	probe := flag.String("probe", "", "only check that this URL answers 200, and exit")
	flag.Parse()
	client := &http.Client{Timeout: 10 * time.Second}
	if *probe != "" {
		resp, err := client.Get(*probe)
		if err != nil || resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		return
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if len(a.a) == 0 || !strings.HasPrefix(*bridge, "http://127.0.0.1:") || *batch < 1 || *batch > 4<<20 {
		log.Error("feed forwarder", "reason", "an --approve per zone, a loopback --bridge and --batch-bytes up to 4 MiB are required")
		os.Exit(2)
	}
	f := &feedforward.Forwarder{Dir: *dir, Approvals: a.a, Bridge: *bridge, Checkpoint: *checkpoint, Client: client,
		Log: log, MaxLine: *maxLine, BatchBytes: *batch, Backoff: time.Second, MaxBackoff: 30 * time.Second, LogEvents: *logEvents}
	if err := f.Load(); err != nil {
		log.Error("feed forwarder", "reason", err.Error())
		os.Exit(1)
	}
	log.Info("feed forwarder started", "zones", a.a, "checkpoint", *checkpoint)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	_ = f.Run(ctx, *interval)
}
