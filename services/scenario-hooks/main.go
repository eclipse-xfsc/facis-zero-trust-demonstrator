// Command scenario-hooks is zone A's scenario-hook runner: the backend ORCE calls, step by step, when
// an operator resets the demonstrator or revokes the seeded credential (docs/scenarios.md, "Scenario
// hooks"; docs/scenario-hooks.md). It runs in the data plane, executes one named step per call
// against the zone's own services and returns the value the step read back. The scenario lock, the
// operator check and the run record stay in ORCE; the runner keeps every call it received, by
// request id, so a retried call returns the first answer and a call older than the newest
// generation it has seen is refused.
//
//	scenario-hooks serve   run until SIGTERM; JSON records on stdout
//
// Every flag defaults to the SCENARIO_HOOKS_* variable of the same name (upper case, dashes as
// underscores). The bearer token and the database URL are never logged.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/if03"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/verificationclient"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/verificationclient/fixtureholder"
)

const usage = `usage:
  scenario-hooks serve   run until SIGTERM; JSON records on stdout

flags (each defaults to SCENARIO_HOOKS_<NAME>, e.g. --database-url and SCENARIO_HOOKS_DATABASE_URL):
  --addr ADDR                API listener, TLS 1.3 only (default :8443)
  --ops-addr ADDR            /healthz and /readyz, plain HTTP inside the pod network (default :9090)
  --tls-cert-file PATH       certificate chain of the public name
  --tls-key-file PATH        its private key
  --bearer-file PATH         file holding the bearer token ORCE presents, read on every call
  --database-url URL         PostgreSQL: the calls received, by request id
  --participant-url URL      the zone's Participant (POST /reset, GET /state)
  --resource-url URL         the zone's Protected Resource (POST /reset)
  --status-list-seconds N    the shortest status-list cache wait accepted (default 60)
  --bootstrap-timeout D      how long observe-bootstrap waits for "ready" (default 120s)

revocation (all or none; without them the status, retire, verify and acquire steps answer 503):
  --profile NAME             the one profile a revoke may name (participant-reader)
  --status-list-url URL      the status-list service, e.g. http://status-list.ztd-mgmt.svc.cluster.local:8080
  --status-list-name NAME    the list the seeded credential names
  --status-list-index N      its index
  --issuer URI               the seeded credential's issuer (the list's iss)
  --issuer-keys-file PATH    that issuer's keys, if03 trust-set JSON
  --verification-url URL     the verification service
  --outcome-keys-file PATH   the verification service's outcome key, if03 trust-set JSON
  --holder-credential-file P the seeded credential (the token store's holder Secret)
  --holder-key-file PATH     its holder key
  --probe-audience URL       audience of the revocation probe's challenge
  --token-store-url URL      the token store's API
  --route NAME               the seeded profile's token-store route

rotation (optional, with the revocation flags; without it rotate-credential answers 503):
  --rotation-url URL         the rotation endpoint of seed-credential serve, in the management plane
`

type options struct {
	addr, opsAddr, tlsCert, tlsKey, bearerFile, databaseURL, participantURL, resourceURL string
	rotationURL                                                                          string
	statusListSeconds                                                                    int
	bootstrapTimeout                                                                     time.Duration
	rev                                                                                  revocationOptions
}

type revocationOptions struct {
	profile, statusURL, listName, issuer, issuerKeysFile, verificationURL, outcomeKeysFile string
	credentialFile, holderKeyFile, probeAudience, tokenStoreURL, route                     string
	listIndex                                                                              int
}

// set reports whether any revocation flag was given; complete whether all were.
func (r revocationOptions) set() bool {
	return r.profile+r.statusURL+r.listName+r.issuer+r.issuerKeysFile+r.verificationURL+r.outcomeKeysFile+
		r.credentialFile+r.holderKeyFile+r.probeAudience+r.tokenStoreURL+r.route != ""
}

func (r revocationOptions) complete() bool {
	for _, v := range []string{r.profile, r.statusURL, r.listName, r.issuer, r.issuerKeysFile, r.verificationURL,
		r.outcomeKeysFile, r.credentialFile, r.holderKeyFile, r.probeAudience, r.tokenStoreURL, r.route} {
		if v == "" {
			return false
		}
	}
	return r.listIndex >= 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stderr))
}

func run(args []string, env func(string) string, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "serve" {
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	o, err := parse(args[1:], env, stderr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scenario-hooks: %v\n", err)
		return 2
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := serve(ctx, o, logger); err != nil {
		logger.Error("scenario-hooks stopped", slog.String("error", err.Error()))
		return 1
	}
	return 0
}

func parse(args []string, env func(string) string, stderr io.Writer) (options, error) {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	def := func(name, fallback string) string {
		if v := env("SCENARIO_HOOKS_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))); v != "" {
			return v
		}
		return fallback
	}
	var o options
	var statusFlag, timeoutFlag string
	fs.StringVar(&o.addr, "addr", def("addr", ":8443"), "")
	fs.StringVar(&o.opsAddr, "ops-addr", def("ops-addr", ":9090"), "")
	fs.StringVar(&o.tlsCert, "tls-cert-file", def("tls-cert-file", ""), "")
	fs.StringVar(&o.tlsKey, "tls-key-file", def("tls-key-file", ""), "")
	fs.StringVar(&o.bearerFile, "bearer-file", def("bearer-file", ""), "")
	fs.StringVar(&o.databaseURL, "database-url", def("database-url", ""), "")
	fs.StringVar(&o.participantURL, "participant-url", def("participant-url", ""), "")
	fs.StringVar(&o.resourceURL, "resource-url", def("resource-url", ""), "")
	fs.StringVar(&o.rotationURL, "rotation-url", def("rotation-url", ""), "")
	fs.StringVar(&statusFlag, "status-list-seconds", def("status-list-seconds", "60"), "")
	fs.StringVar(&timeoutFlag, "bootstrap-timeout", def("bootstrap-timeout", "120s"), "")
	var indexFlag string
	for _, f := range []struct {
		dst  *string
		name string
	}{
		{&o.rev.profile, "profile"}, {&o.rev.statusURL, "status-list-url"}, {&o.rev.listName, "status-list-name"},
		{&o.rev.issuer, "issuer"}, {&o.rev.issuerKeysFile, "issuer-keys-file"}, {&o.rev.verificationURL, "verification-url"},
		{&o.rev.outcomeKeysFile, "outcome-keys-file"}, {&o.rev.credentialFile, "holder-credential-file"},
		{&o.rev.holderKeyFile, "holder-key-file"}, {&o.rev.probeAudience, "probe-audience"},
		{&o.rev.tokenStoreURL, "token-store-url"}, {&o.rev.route, "route"}, {&indexFlag, "status-list-index"},
	} {
		fs.StringVar(f.dst, f.name, def(f.name, ""), "")
	}
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if _, err := fmt.Sscanf(statusFlag, "%d", &o.statusListSeconds); err != nil || o.statusListSeconds < 1 {
		return o, errors.New("--status-list-seconds must be a positive integer")
	}
	d, err := time.ParseDuration(timeoutFlag)
	if err != nil || d <= 0 {
		return o, errors.New("--bootstrap-timeout must be a positive duration")
	}
	o.bootstrapTimeout = d
	o.rev.listIndex = -1
	if indexFlag != "" {
		if _, err := fmt.Sscanf(indexFlag, "%d", &o.rev.listIndex); err != nil || o.rev.listIndex < 0 {
			return o, errors.New("--status-list-index must be a non-negative integer")
		}
	}
	if o.rev.set() && !o.rev.complete() {
		return o, errors.New("the revocation flags are all or none: --profile, --status-list-url, --status-list-name, --status-list-index, --issuer, --issuer-keys-file, --verification-url, --outcome-keys-file, --holder-credential-file, --holder-key-file, --probe-audience, --token-store-url, --route")
	}
	if o.rotationURL != "" && !o.rev.set() {
		return o, errors.New("--rotation-url needs the revocation flags: the runner checks the new credential against them")
	}
	for _, req := range []struct{ name, v string }{
		{"--tls-cert-file", o.tlsCert}, {"--tls-key-file", o.tlsKey}, {"--bearer-file", o.bearerFile},
		{"--database-url", o.databaseURL}, {"--participant-url", o.participantURL}, {"--resource-url", o.resourceURL},
	} {
		if req.v == "" {
			return o, fmt.Errorf("%s is required", req.name)
		}
	}
	return o, nil
}

func serve(ctx context.Context, o options, logger *slog.Logger) error {
	pool, err := pgxpool.New(ctx, o.databaseURL)
	if err != nil {
		return errors.New("database: invalid URL")
	}
	defer pool.Close()
	db := pgLedger{db: pool}
	if err := db.migrate(ctx); err != nil {
		return fmt.Errorf("database: %w", err)
	}
	backends := backendClient(http.DefaultTransport)
	st := steps{
		client: backends, participantURL: strings.TrimRight(o.participantURL, "/"),
		resourceURL: strings.TrimRight(o.resourceURL, "/"), minStatusSeconds: o.statusListSeconds,
		rotationURL: strings.TrimRight(o.rotationURL, "/"), bootstrapTimeout: o.bootstrapTimeout, poll: time.Second, sleep: sleepCtx,
	}
	if o.rev.set() {
		rev, err := newRevocation(o.rev, backends)
		if err != nil {
			return err
		}
		st.revocation = rev
		logger.Info("revocation steps configured", slog.String("route", o.rev.route), slog.String("list", o.rev.listName))
	}
	s := &server{ledger: db, logger: logger, bearer: fileBearer(o.bearerFile), now: time.Now, steps: st}
	api := &http.Server{
		Addr: o.addr, Handler: s.routes(),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		// A step may wait out a cache (up to maxWaitSeconds) or a bootstrap before it answers.
		WriteTimeout: 12 * time.Minute, IdleTimeout: 60 * time.Second,
	}
	ops := &http.Server{Addr: o.opsAddr, Handler: opsRoutes(pool), ReadHeaderTimeout: 5 * time.Second}
	errs := make(chan error, 2)
	go func() { errs <- api.ListenAndServeTLS(o.tlsCert, o.tlsKey) }()
	go func() { errs <- ops.ListenAndServe() }()
	logger.Info("scenario-hooks serving", slog.String("addr", o.addr), slog.String("ops", o.opsAddr))
	select {
	case <-ctx.Done():
	case err := <-errs:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = api.Shutdown(shutdown)
	_ = ops.Shutdown(shutdown)
	return nil
}

// fileBearer reads the token at every call, so a rotated Secret takes effect without a restart.
func fileBearer(path string) func() (string, error) {
	return func() (string, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		t := strings.TrimSpace(string(b))
		if len(t) < 32 {
			return "", errors.New("bearer token shorter than 32 characters")
		}
		return t, nil
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// newRevocation reads the two trust sets once at start: a wrong file stops the runner rather than
// failing a step later.
func newRevocation(o revocationOptions, client *http.Client) (*revocation, error) {
	read := func(path, what string) (if03.Issuers, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", what, err)
		}
		set, err := if03.ParseIssuers(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", what, err)
		}
		return set, nil
	}
	issuerKeys, err := read(o.issuerKeysFile, "--issuer-keys-file")
	if err != nil {
		return nil, err
	}
	if _, ok := issuerKeys[o.issuer]; !ok {
		return nil, fmt.Errorf("--issuer-keys-file has no keys for --issuer %s", o.issuer)
	}
	outcomeKeys, err := read(o.outcomeKeysFile, "--outcome-keys-file")
	if err != nil {
		return nil, err
	}
	return &revocation{
		profile: o.profile, statusBase: strings.TrimRight(o.statusURL, "/"), listName: o.listName, listIndex: o.listIndex,
		issuer: o.issuer, issuerKeys: issuerKeys, outcomeKeys: outcomeKeys, probeAudience: o.probeAudience,
		tokenStore: strings.TrimRight(o.tokenStoreURL, "/"), route: o.route, newChallenge: randomChallenge, now: time.Now,
		credential: o.credentialFile,
		verifier: &verificationclient.Client{BaseURL: o.verificationURL, HTTP: client,
			Holder: fixtureholder.Files{CredentialFile: o.credentialFile, KeyFile: o.holderKeyFile}},
	}, nil
}
