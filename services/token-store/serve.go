package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/transit"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/token-store/internal/acquire"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/token-store/internal/server"
)

type serveOptions struct {
	cfg   server.Config
	level slog.Level
	// acquireConfig and openBaoTokenFile (or openBaoAuthRole) enable substitution (and renewal): the
	// routes file, read at start, and the OpenBao token, read on every call (or from a login).
	acquireConfig, openBaoTokenFile string
	// Kubernetes auth instead of the token file: set by the role (exclusive with the file).
	openBaoAuthRole, openBaoAuthMount, openBaoJWTFile string
}

// parseServe reads the serve flags. The environment fills what the command line did not set,
// after parsing: a flag always wins, a malformed variable only matters when its flag is absent,
// and no environment value, the connection URL above all, is ever part of the usage text the flag
// package prints on an error. It is separate from the run so the argument handling is tested
// without binding a port.
func parseServe(args []string, env func(string) string, stderr io.Writer) (serveOptions, error) {
	opts := serveOptions{level: slog.LevelInfo}
	fs := flag.NewFlagSet("token-store serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.cfg.Addr, "addr", ":8080", "API listener address ($TOKEN_STORE_ADDR)")
	fs.StringVar(&opts.cfg.OpsAddr, "ops-addr", ":9090", "ops listener address, /healthz and /readyz for the kubelet ($TOKEN_STORE_OPS_ADDR)")
	fs.StringVar(&opts.cfg.DatabaseURL, "database-url", "", "PostgreSQL connection URL ($TOKEN_STORE_DATABASE_URL)")
	fs.StringVar(&opts.cfg.OpenBaoURL, "openbao-url", "", "key-value store URL, http(s)://host[:port] ($TOKEN_STORE_OPENBAO_URL)")
	fs.DurationVar(&opts.cfg.ReadinessTimeout, "readiness-timeout", 2*time.Second, "budget of one /readyz evaluation ($TOKEN_STORE_READINESS_TIMEOUT)")
	fs.DurationVar(&opts.cfg.DrainDelay, "drain-delay", 5*time.Second, "time /readyz answers 503 before the listeners close on SIGTERM ($TOKEN_STORE_DRAIN_DELAY)")
	fs.DurationVar(&opts.cfg.ShutdownTimeout, "shutdown-timeout", 10*time.Second, "drain of the listeners on SIGTERM ($TOKEN_STORE_SHUTDOWN_TIMEOUT)")
	replayCallers := fs.String("replay-callers", "", "comma-separated SPIFFE IDs allowed to call /internal/replay-check ($TOKEN_STORE_REPLAY_CALLERS)")
	retireCallers := fs.String("retire-callers", "", "comma-separated SPIFFE IDs allowed to call /internal/retire ($TOKEN_STORE_RETIRE_CALLERS)")
	acquireCallers := fs.String("acquire-callers", "", "comma-separated SPIFFE IDs allowed to call /internal/acquire ($TOKEN_STORE_ACQUIRE_CALLERS)")
	level := fs.String("log-level", "info", "debug, info, warn or error ($TOKEN_STORE_LOG_LEVEL)")
	fs.StringVar(&opts.acquireConfig, "acquire-config", "", "routes file, JSON: enables /internal/substitute and renewal ($TOKEN_STORE_ACQUIRE_CONFIG)")
	fs.StringVar(&opts.openBaoTokenFile, "openbao-token-file", "", "file holding the OpenBao token, read on every call ($TOKEN_STORE_OPENBAO_TOKEN_FILE)")
	fs.StringVar(&opts.openBaoAuthRole, "openbao-auth-role", "", "OpenBao Kubernetes auth role; log in with the projected service-account token instead of a token file ($TOKEN_STORE_OPENBAO_AUTH_ROLE)")
	fs.StringVar(&opts.openBaoAuthMount, "openbao-auth-mount", "kubernetes", "OpenBao Kubernetes auth mount ($TOKEN_STORE_OPENBAO_AUTH_MOUNT)")
	fs.StringVar(&opts.openBaoJWTFile, "openbao-jwt-file", "/var/run/secrets/openbao/token", "projected service-account token for the Kubernetes auth login, reread at every login ($TOKEN_STORE_OPENBAO_JWT_FILE)")
	if err := fs.Parse(args); err != nil {
		return opts, err
	}
	if fs.NArg() > 0 {
		return opts, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	fromEnv := func(name, variable string, dst *string) {
		if !set[name] {
			if v := env(variable); v != "" {
				*dst = v
			}
		}
	}
	fromEnv("addr", "TOKEN_STORE_ADDR", &opts.cfg.Addr)
	fromEnv("ops-addr", "TOKEN_STORE_OPS_ADDR", &opts.cfg.OpsAddr)
	fromEnv("database-url", "TOKEN_STORE_DATABASE_URL", &opts.cfg.DatabaseURL)
	fromEnv("openbao-url", "TOKEN_STORE_OPENBAO_URL", &opts.cfg.OpenBaoURL)
	fromEnv("log-level", "TOKEN_STORE_LOG_LEVEL", level)
	fromEnv("replay-callers", "TOKEN_STORE_REPLAY_CALLERS", replayCallers)
	fromEnv("retire-callers", "TOKEN_STORE_RETIRE_CALLERS", retireCallers)
	fromEnv("acquire-callers", "TOKEN_STORE_ACQUIRE_CALLERS", acquireCallers)
	fromEnv("acquire-config", "TOKEN_STORE_ACQUIRE_CONFIG", &opts.acquireConfig)
	fromEnv("openbao-token-file", "TOKEN_STORE_OPENBAO_TOKEN_FILE", &opts.openBaoTokenFile)
	fromEnv("openbao-auth-role", "TOKEN_STORE_OPENBAO_AUTH_ROLE", &opts.openBaoAuthRole)
	fromEnv("openbao-auth-mount", "TOKEN_STORE_OPENBAO_AUTH_MOUNT", &opts.openBaoAuthMount)
	fromEnv("openbao-jwt-file", "TOKEN_STORE_OPENBAO_JWT_FILE", &opts.openBaoJWTFile)
	for _, id := range strings.Split(*replayCallers, ",") {
		if id = strings.TrimSpace(id); id != "" {
			opts.cfg.ReplayCallers = append(opts.cfg.ReplayCallers, id)
		}
	}
	for _, id := range strings.Split(*retireCallers, ",") {
		if id = strings.TrimSpace(id); id != "" {
			opts.cfg.RetireCallers = append(opts.cfg.RetireCallers, id)
		}
	}
	for _, id := range strings.Split(*acquireCallers, ",") {
		if id = strings.TrimSpace(id); id != "" {
			opts.cfg.AcquireCallers = append(opts.cfg.AcquireCallers, id)
		}
	}
	for _, d := range []struct {
		name, variable string
		dst            *time.Duration
	}{
		{"readiness-timeout", "TOKEN_STORE_READINESS_TIMEOUT", &opts.cfg.ReadinessTimeout},
		{"drain-delay", "TOKEN_STORE_DRAIN_DELAY", &opts.cfg.DrainDelay},
		{"shutdown-timeout", "TOKEN_STORE_SHUTDOWN_TIMEOUT", &opts.cfg.ShutdownTimeout},
	} {
		if set[d.name] {
			continue
		}
		v := env(d.variable)
		if v == "" {
			continue
		}
		parsed, err := time.ParseDuration(v)
		if err != nil {
			return opts, fmt.Errorf("%s: %w", d.variable, err)
		}
		*d.dst = parsed
	}
	if err := opts.level.UnmarshalText([]byte(*level)); err != nil {
		return opts, fmt.Errorf("--log-level: %w", err)
	}
	if opts.cfg.DatabaseURL == "" {
		return opts, errors.New("no database: set --database-url or TOKEN_STORE_DATABASE_URL")
	}
	if opts.cfg.OpenBaoURL == "" {
		return opts, errors.New("no key-value store: set --openbao-url or TOKEN_STORE_OPENBAO_URL")
	}
	if opts.acquireConfig != "" && opts.openBaoTokenFile == "" && opts.openBaoAuthRole == "" {
		return opts, errors.New("--acquire-config needs --openbao-token-file or TOKEN_STORE_OPENBAO_TOKEN_FILE, or --openbao-auth-role or TOKEN_STORE_OPENBAO_AUTH_ROLE")
	}
	if opts.openBaoTokenFile != "" && opts.openBaoAuthRole != "" {
		return opts, errors.New("set only one of --openbao-token-file and --openbao-auth-role")
	}
	if opts.openBaoAuthRole != "" && transit.ValidMount(opts.openBaoAuthMount) != nil {
		return opts, errors.New("--openbao-auth-mount must be a mount path: segments of 1-128 characters from A-Z, a-z, 0-9, '.', '_' and '-', joined by '/'")
	}
	if err := opts.cfg.Validate(); err != nil {
		return opts, err
	}
	return opts, nil
}

// loadAcquisition reads the routes file and makes the OpenBao client substitution signs and reads
// with. A holder of kind "transit" gets a client of its own engine with the same address and token
// source. Errors name the field, never a value.
func (o *serveOptions) loadAcquisition() error {
	if o.acquireConfig == "" {
		return nil
	}
	token := transit.FileToken(o.openBaoTokenFile)
	if o.openBaoAuthRole != "" {
		token = (&transit.KubernetesAuth{Addr: o.cfg.OpenBaoURL, Mount: o.openBaoAuthMount,
			Role: o.openBaoAuthRole, JWTFile: o.openBaoJWTFile}).Token
	}
	// The store's own client first: an address it refuses is an OpenBao error, not a holder's.
	bao, err := transit.New(transit.Config{Addr: o.cfg.OpenBaoURL, Token: token})
	if err != nil {
		return err
	}
	loaded, err := acquire.LoadConfig(o.acquireConfig, acquire.OpenBaoKeys(o.cfg.OpenBaoURL, token))
	if err != nil {
		return err
	}
	o.cfg.Acquisition, o.cfg.OpenBao = &loaded, bao
	return nil
}

// serve runs the service until SIGTERM or SIGINT, then drains and exits 0. Its records go to
// stdout as JSON, every one naming the service and the instance, and every one written while a
// request is handled naming that request's correlation id. The URLs are never logged.
func serve(args []string, stdout, stderr io.Writer) int {
	opts, err := parseServe(args, os.Getenv, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		slog.New(slog.NewJSONHandler(stderr, nil)).Error("token-store configuration rejected", "err", err.Error())
		return exitUsage
	}
	if err := opts.loadAcquisition(); err != nil {
		slog.New(slog.NewJSONHandler(stderr, nil)).Error("token-store configuration rejected", "err", err.Error())
		return exitUsage
	}
	hostname, _ := os.Hostname()
	opts.cfg.Instance = hostname
	log := slog.New(server.NewHandler(slog.NewJSONHandler(stdout, &slog.HandlerOptions{Level: opts.level}))).
		With("service", "token-store", "instance", hostname)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()

	s, err := server.New(ctx, opts.cfg, log)
	if err != nil {
		log.ErrorContext(ctx, "starting the token store", "err", err)
		return exitFailed
	}
	log.InfoContext(ctx, "token store listening", "addr", s.Addr().String(), "ops_addr", s.OpsAddr().String())
	if err := s.Serve(ctx); err != nil {
		log.ErrorContext(ctx, "token store stopped with an error", "err", err)
		return exitFailed
	}
	log.InfoContext(ctx, "token store stopped")
	return exitOK
}
