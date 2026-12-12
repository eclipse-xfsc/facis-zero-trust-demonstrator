package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/transit"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/token-store/internal/acquire"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/token-store/internal/keys"
)

type acquireOptions struct {
	databaseURL, openBaoURL, openBaoTokenFile, configFile, route string
	timeout                                                      time.Duration
}

// parseAcquire reads the flags of acquire (sweep is true for sweep-orphans and the keys commands,
// which take no route). As for serve, the environment fills in after parsing, so no value is ever
// in the usage text.
func parseAcquire(name string, sweep bool, args []string, env func(string) string, stderr io.Writer) (acquireOptions, error) {
	var o acquireOptions
	fs := flag.NewFlagSet("token-store "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	strs := []struct {
		flag, variable, help string
		dst                  *string
	}{
		{"database-url", "TOKEN_STORE_DATABASE_URL", "PostgreSQL connection URL", &o.databaseURL},
		{"openbao-url", "TOKEN_STORE_OPENBAO_URL", "OpenBao URL, http(s)://host[:port]", &o.openBaoURL},
		{"openbao-token-file", "TOKEN_STORE_OPENBAO_TOKEN_FILE", "file holding the OpenBao token, read on every call", &o.openBaoTokenFile},
		{"acquire-config", "TOKEN_STORE_ACQUIRE_CONFIG", "acquisition configuration file (JSON)", &o.configFile},
	}
	for _, s := range strs {
		fs.StringVar(s.dst, s.flag, "", s.help+" ($"+s.variable+")")
	}
	if !sweep {
		fs.StringVar(&o.route, "route", "", "name of the route to acquire a token for")
	}
	timeout := time.Minute
	if sweep {
		timeout = acquire.OrphanAge + 5*time.Minute // two sweeps OrphanAge apart
	}
	fs.DurationVar(&o.timeout, "timeout", timeout, "deadline for the whole run")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if fs.NArg() > 0 {
		return o, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	for _, s := range strs {
		if !set[s.flag] && *s.dst == "" {
			*s.dst = env(s.variable)
		}
		if *s.dst == "" {
			return o, fmt.Errorf("missing: set --%s or %s", s.flag, s.variable)
		}
	}
	if !sweep && o.route == "" {
		return o, errors.New("missing: --route")
	}
	if o.timeout <= 0 {
		return o, errors.New("--timeout must be longer than 0")
	}
	return o, nil
}

// store is what a one-shot command opens: the acquisition configuration, the transit client
// reading the token file on every call, and the connection pool. what names the step that failed,
// for the record; the error itself never carries a URL or a token.
type store struct {
	cfg  acquire.Loaded
	tc   *transit.Client
	pool *pgxpool.Pool
	what string
}

func openStore(ctx context.Context, o acquireOptions) (store, error) {
	var st store
	token := transit.FileToken(o.openBaoTokenFile)
	// The store's own client first: an address it refuses is an OpenBao error, not a holder's.
	tc, err := transit.New(transit.Config{Addr: o.openBaoURL, Token: token})
	if err != nil {
		st.what = "OpenBao client"
		return st, err
	}
	cfg, err := acquire.LoadConfig(o.configFile, acquire.OpenBaoKeys(o.openBaoURL, token))
	if err != nil {
		st.what = "loading the acquisition config"
		return st, err
	}
	pool, err := pgxpool.New(ctx, o.databaseURL)
	if err != nil {
		// pgx redacts the password of a URL it cannot parse; the message still stays generic.
		st.what = "invalid database configuration"
		return st, errors.New("the database URL could not be parsed")
	}
	return store{cfg: cfg, tc: tc, pool: pool}, nil
}

// acquireCmd runs acquire --route NAME, or sweep-orphans, once. acquire prints the activated
// token's id and expiry as JSON, never the token.
func acquireCmd(name string, args []string, stdout, stderr io.Writer) int {
	sweep := name == "sweep-orphans"
	o, err := parseAcquire(name, sweep, args, os.Getenv, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		_, _ = fmt.Fprintf(stderr, "token-store: %v\n", err)
		return exitUsage
	}
	log := slog.New(slog.NewJSONHandler(stderr, nil)).With("service", "token-store")
	ctx, cancel := context.WithTimeout(context.Background(), o.timeout)
	defer cancel()
	st, err := openStore(ctx, o)
	if err != nil {
		log.ErrorContext(ctx, st.what, "err", err)
		return exitFailed
	}
	defer st.pool.Close()
	cfg, tc, pool := st.cfg, st.tc, st.pool
	route, ok := cfg.Routes[o.route]
	if !sweep && !ok {
		log.ErrorContext(ctx, "no such route", "route", o.route)
		return exitUsage
	}
	// As the service, acquire signs through a signer that never creates a key: a missing key is
	// reported (keys ensure registers one), never made on the way to a grant.
	a := &acquire.Acquirer{DB: pool, Signer: keys.ReadOnly{Lister: tc}, Secrets: tc, KeyName: cfg.SigningKey,
		Trusted: cfg.Trusted, Log: log, Prefix: cfg.KVPrefix}

	if sweep {
		// The first sweep only records what no token can use; the second, OrphanAge later by this
		// process's clock, deletes what is still unused.
		n, err := a.SweepOrphans(ctx)
		if err == nil {
			select {
			case <-ctx.Done():
				err = ctx.Err()
			case <-time.After(acquire.OrphanAge + time.Second):
				var m int
				m, err = a.SweepOrphans(ctx)
				n += m
			}
		}
		if err != nil {
			log.ErrorContext(ctx, "orphan sweep failed", "deleted", n, "err", err)
			return exitFailed
		}
		_ = json.NewEncoder(stdout).Encode(map[string]int{"deleted": n})
		return exitOK
	}
	tok, err := a.Acquire(ctx, route)
	if err != nil {
		_ = json.NewEncoder(stdout).Encode(acquisitionFailure(route.Name, err))
		return exitFailed
	}
	_ = json.NewEncoder(stdout).Encode(map[string]any{"route": route.Name, "token_id": tok.ID, "expires_at": tok.ExpiresAt.UTC()})
	return exitOK
}

// acquisitionFailure is what a failed acquisition prints: the route and the reason code, and the
// cause when the store refused a signed outcome that says why (acquire.Error's Cause). An error
// that is not an acquisition's has no code.
func acquisitionFailure(route string, err error) map[string]string {
	out := map[string]string{"route": route, "reason_code": ""}
	var e *acquire.Error
	if errors.As(err, &e) {
		out["reason_code"] = e.Code
		if e.Cause != "" {
			out["cause"] = e.Cause
		}
	}
	return out
}

// retireCmd runs retire --route NAME once: the route's live upstream token is retired
// (acquire.RetireRoute) and the retired ids are printed. It needs the database and the routes file,
// not OpenBao: no value is read or deleted.
func retireCmd(args []string, env func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("token-store retire", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var databaseURL, configFile, route, actor string
	fs.StringVar(&databaseURL, "database-url", "", "PostgreSQL connection URL ($TOKEN_STORE_DATABASE_URL)")
	fs.StringVar(&configFile, "acquire-config", "", "acquisition configuration file (JSON) ($TOKEN_STORE_ACQUIRE_CONFIG)")
	fs.StringVar(&route, "route", "", "name of the route to retire")
	fs.StringVar(&actor, "actor", "", "who asked, recorded with the retirement")
	timeout := fs.Duration("timeout", time.Minute, "deadline for the whole run")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if databaseURL == "" {
		databaseURL = env("TOKEN_STORE_DATABASE_URL")
	}
	if configFile == "" {
		configFile = env("TOKEN_STORE_ACQUIRE_CONFIG")
	}
	if fs.NArg() > 0 || databaseURL == "" || configFile == "" || route == "" || *timeout <= 0 {
		_, _ = fmt.Fprintln(stderr, "token-store: retire needs --route, the database URL and the acquisition config")
		return exitUsage
	}
	log := slog.New(slog.NewJSONHandler(stderr, nil)).With("service", "token-store")
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	cfg, err := acquire.LoadConfig(configFile, acquire.RoutesOnly)
	if err != nil {
		log.ErrorContext(ctx, "loading the acquisition config", "err", err)
		return exitFailed
	}
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		log.ErrorContext(ctx, "invalid database configuration")
		return exitFailed
	}
	defer pool.Close()
	out, err := acquire.RetireRoute(ctx, pool, cfg.Routes, acquire.RetireRequest{Route: route, Actor: actor}, time.Now())
	if errors.Is(err, acquire.ErrUnknownRoute) {
		log.ErrorContext(ctx, "no such route", "route", route)
		return exitUsage
	}
	if err != nil {
		log.ErrorContext(ctx, "retirement failed", "route", route, "err", err)
		return exitFailed
	}
	_ = json.NewEncoder(stdout).Encode(out)
	return exitOK
}
