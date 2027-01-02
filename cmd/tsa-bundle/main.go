// Command tsa-bundle publishes and activates Rego bundles for the XFSC TSA policy service.
//
//	tsa-bundle pack  -src policies/tsa/facis/guard/1.0 [-data zone.json] -revision R -out DIR
//	tsa-bundle seal  -in DIR -signature sig.b64 -key cosign.pub -out bundle.zip
//	tsa-bundle serve -config /etc/tsa-bundle/config.json
//	tsa-bundle gatekeeper -config /etc/tsa-gatekeeper/config.json
//
// pack writes DIR/policy_bundle.zip and DIR/signing-input.bin (what `cosign sign-blob` signs); seal
// checks the signature and writes the bundle the TSA imports. scripts/supplychain/publish-tsa-bundle.sh
// runs both around cosign. serve is the sidecar in the TSA pod: it keeps the TSA on the bundle Git
// declares, verifying each one before import, serves the trust root to the TSA and exposes only the
// policy's evaluation path and, when configured, the active policy's source. gatekeeper is the loader
// that reads that source and has OPA Gatekeeper enforce the same policy at admission.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/gatekeeperload"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/ociclient"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/tsabundle"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: tsa-bundle pack|seal|serve|gatekeeper [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "pack":
		err = pack(os.Args[2:])
	case "seal":
		err = seal(os.Args[2:])
	case "serve":
		err = serve(os.Args[2:])
	case "gatekeeper":
		err = gatekeeper(os.Args[2:])
	default:
		err = errors.New("unknown command " + os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "tsa-bundle:", err)
		os.Exit(1)
	}
}

func pack(args []string) error {
	fs := flag.NewFlagSet("pack", flag.ExitOnError)
	src := fs.String("src", "", "policy directory {group}/{name}/{version} holding policy.rego and data.json")
	data := fs.String("data", "", "data.json to use instead of the directory's (a zone's configuration)")
	repository := fs.String("repository", "policies", "TSA repository name")
	revision := fs.String("revision", "", "bundle revision, recorded in every decision")
	out := fs.String("out", "", "output directory")
	_ = fs.Parse(args)
	if *src == "" || *out == "" {
		return errors.New("pack needs -src, -revision and -out")
	}
	dir := filepath.Clean(*src)
	c := tsabundle.Coordinates{Repository: *repository, Group: filepath.Base(filepath.Dir(filepath.Dir(dir))),
		Name: filepath.Base(filepath.Dir(dir)), Version: filepath.Base(dir)}
	inner, err := tsabundle.Pack(dir, *data, c, *revision, time.Now())
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "policy_bundle.zip"), inner, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(*out, "signing-input.bin"), tsabundle.SigningInput(inner), 0o644)
}

func seal(args []string) error {
	fs := flag.NewFlagSet("seal", flag.ExitOnError)
	in := fs.String("in", "", "directory pack wrote")
	sigFile := fs.String("signature", "", "base64 signature of signing-input.bin (cosign sign-blob)")
	keyFile := fs.String("key", "", "public key the signature must verify with")
	out := fs.String("out", "", "bundle file to write")
	_ = fs.Parse(args)
	inner, err := os.ReadFile(filepath.Join(*in, "policy_bundle.zip"))
	if err != nil {
		return err
	}
	b64, err := os.ReadFile(*sigFile)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b64)))
	if err != nil {
		return errors.New("signature is not base64")
	}
	pemData, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	key, err := tsabundle.TrustRoot(pemData)
	if err != nil {
		return err
	}
	outer, err := tsabundle.Seal(inner, sig, key, time.Now())
	if err != nil {
		return err
	}
	return os.WriteFile(*out, outer, 0o644)
}

type config struct {
	TSAURL     string                `json:"tsa_url"`
	TrustRoot  string                `json:"trust_root"`
	Desired    string                `json:"desired"`
	Repository string                `json:"repository"`
	PlainHTTP  []string              `json:"plain_http_registries"`
	PollSecs   int                   `json:"poll_seconds"`
	Policy     tsabundle.Coordinates `json:"policy"`
	StateDir   string                `json:"state_dir"`
	// ServeSource opens the active policy's source to the pod's callers (a Gatekeeper loader).
	ServeSource bool `json:"serve_source"`
}

func readJSON(path string, v any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	dec := json.NewDecoder(io.LimitReader(f, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	file := fs.String("config", "/etc/tsa-bundle/config.json", "sidecar configuration")
	_ = fs.Parse(args)
	var cfg config
	if err := readJSON(*file, &cfg); err != nil {
		return err
	}
	tsa, err := url.Parse(cfg.TSAURL)
	if err != nil || tsa.Host == "" || cfg.Repository == "" || cfg.PollSecs < 1 || cfg.StateDir == "" || cfg.Policy.Validate() != nil {
		return errors.New("configuration incomplete")
	}
	pemData, err := os.ReadFile(cfg.TrustRoot)
	if err != nil {
		return err
	}
	key, err := tsabundle.TrustRoot(pemData)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("component", "tsa-bundle")
	client := &http.Client{Timeout: 10 * time.Second}
	s := &tsabundle.Syncer{TSA: strings.TrimRight(cfg.TSAURL, "/"), Policy: cfg.Policy, Key: key, HTTP: client, Log: log, Dir: cfg.StateDir,
		Fetch: tsabundle.RegistryFetch(ociclient.New(ociclient.Options{HTTPClient: client, PlainHTTP: cfg.PlainHTTP}), key, cfg.Repository)}

	evaluation := cfg.Policy.EvaluationPath()
	jwks := tsabundle.JWKS(key)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if s.Active() == "" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /trust-root.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwks)
	})
	// Only the policy's evaluation leaves the pod, forwarded to the active revision's key; import,
	// lock, export and admin stay on loopback.
	mux.Handle("POST "+evaluation, s.Gate())
	if cfg.ServeSource {
		mux.Handle("GET "+cfg.Policy.SourcePath(), s.ServeSource())
	}
	server := &http.Server{Addr: ":8080", Handler: mux, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second}

	return run(server, func(ctx context.Context) {
		// The ledger survives a restart of this container; until the TSA answers there is nothing to do.
		for err := s.Open(ctx); err != nil; err = s.Open(ctx) {
			log.Error("ledger not opened", "reason", err.Error())
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
		s.Run(ctx, time.Duration(cfg.PollSecs)*time.Second, func() (tsabundle.Desired, error) {
			var d tsabundle.Desired
			return d, readJSON(cfg.Desired, &d)
		})
	})
}

type gatekeeperConfig struct {
	SourceURL  string          `json:"source_url"`
	PollSecs   int             `json:"poll_seconds"`
	Webhooks   int             `json:"webhooks"`
	Constraint json.RawMessage `json:"constraint"`
}

func gatekeeper(args []string) error {
	fs := flag.NewFlagSet("gatekeeper", flag.ExitOnError)
	file := fs.String("config", "/etc/tsa-gatekeeper/config.json", "loader configuration")
	_ = fs.Parse(args)
	var cfg gatekeeperConfig
	if err := readJSON(*file, &cfg); err != nil {
		return err
	}
	if source, err := url.Parse(cfg.SourceURL); err != nil || source.Host == "" || cfg.PollSecs < 1 || cfg.Webhooks < 1 || len(cfg.Constraint) == 0 {
		return errors.New("configuration incomplete")
	}
	// The loader names its template, and the block, by the policy the source URL names.
	of, err := tsabundle.SourceCoordinates(cfg.SourceURL)
	if err == nil {
		_, err = gatekeeperload.Kind(of)
	}
	if err != nil {
		return fmt.Errorf("source_url: %w", err)
	}
	// The loader blocks with this spec and the action deny. A spec it could write no block with stops it here,
	// before anything is written.
	if _, err := gatekeeperload.Blocking(of, cfg.Constraint); err != nil {
		return fmt.Errorf("constraint: %w", err)
	}
	api, err := gatekeeperload.InCluster()
	if err != nil {
		return err
	}
	l := &gatekeeperload.Loader{Source: cfg.SourceURL, HTTP: &http.Client{Timeout: 10 * time.Second}, API: api, Constraint: cfg.Constraint,
		Webhooks: cfg.Webhooks, Log: slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("component", "tsa-gatekeeper")}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	// Ready while Gatekeeper enforces the revision the TSA has active.
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if l.Loaded() == "" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	server := &http.Server{Addr: ":8080", Handler: mux, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second}
	return run(server, func(ctx context.Context) { l.Run(ctx, time.Duration(cfg.PollSecs)*time.Second) })
}

// run serves until a signal or a server that fails, with work beside it.
func run(server *http.Server, work func(context.Context)) (err error) {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	failed := make(chan error, 1)
	go func() { failed <- server.ListenAndServe() }()
	go work(ctx)
	select {
	case <-ctx.Done():
	case err = <-failed:
	}
	shutdown, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	_ = server.Shutdown(shutdown)
	return err
}
