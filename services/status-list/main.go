// Command status-list is the demonstrator issuer's status-list service on zone A: it serves each
// configured Token Status List (draft-ietf-oauth-status-list, 1 bit per entry), signed per request
// in OpenBao transit, and lets the scenario-hook runner set an entry (docs/status-list.md).
//
//	status-list serve        run until SIGTERM; JSON records on stdout
//	status-list init         create a list's state, every entry 0; refused if it exists
//	status-list issuer-key   print {"<issuer>": {"keys": [<JWK>]}} for the verifier's issuer-keys file
//
// Every flag defaults to the STATUS_LIST_* variable of the same name (upper case, dashes as
// underscores). The OpenBao token is never logged.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/jose"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/meshcaller"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/transit"
)

const usage = `usage:
  status-list serve                      run until SIGTERM; JSON records on stdout
  status-list init --list NAME --size N [--keep-existing]
                                         create the list's state, every entry 0; refused if it exists,
                                         or, with --keep-existing, kept when its size matches
  status-list issuer-key                 print {"<issuer>": {"keys": [<issuer JWK>]}}

flags (each defaults to STATUS_LIST_<NAME>, e.g. --openbao-url and STATUS_LIST_OPENBAO_URL):
  --addr ADDR               API listener (default :8080)
  --ops-addr ADDR           /healthz and /readyz (default :9090)
  --public-base-url URL     base of the canonical list URIs: <URL>/lists/<name>.jwt
  --issuer URI              iss of the lists, the issuer of the credentials they cover
  --signing-key NAME        transit key that signs the lists (init and issuer-key create it if missing)
  --key-version N           pin that key version (default: the latest at start)
  --openbao-url URL         OpenBao, http(s)://host[:port]
  --openbao-token-file PATH file holding the OpenBao token, read on every call
  --openbao-auth-role ROLE  OpenBao Kubernetes auth role: log in with the projected service-account
                            token instead of a token file
  --openbao-auth-mount PATH OpenBao Kubernetes auth mount (default kubernetes)
  --openbao-jwt-file PATH   projected service-account token, reread at every login
                            (default /var/run/secrets/openbao/token)
  --lists LIST              comma-separated name:size of the lists served
  --writers IDS             comma-separated SPIFFE IDs allowed to set entries (the scenario-hook runner)
  --header-jwk true|false   write the signing key beside the kid, for verifiers that take it from the
                            header (the W-Stack's sd-jwt-service) (default false)
`

type options struct {
	addr, opsAddr, publicBase, issuer, signingKey, openBaoURL, tokenFile string
	openBaoAuthRole, openBaoAuthMount, openBaoJWTFile                    string
	keyVersion                                                           int
	lists                                                                map[string]int
	writers                                                              []string
	initList                                                             string
	initSize                                                             int
	keepExisting, headerJWK                                              bool
}

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(args []string, env func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "serve" && args[0] != "init" && args[0] != "issuer-key") {
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	o, err := parse(args[0], args[1:], env, stderr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "status-list: %v\n", err)
		return 2
	}
	log := slog.New(slog.NewJSONHandler(stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	kv, err := transit.New(transit.Config{Addr: o.openBaoURL, Token: o.openBaoToken()})
	if err != nil {
		log.Error("openbao", "err", err)
		return 1
	}
	switch args[0] {
	case "init":
		if _, err := kv.EnsureKey(ctx, o.signingKey); err != nil {
			log.Error("signing key not available", "err", err)
			return 1
		}
		err := initList(ctx, kv, o.initList, o.initSize)
		if errors.Is(err, errExists) && o.keepExisting {
			// The chart's hook runs this on every upgrade: an existing list of the same size is kept
			// as it is (its entries are the scenario's state), one of another size is refused.
			st, _, _, rerr := readState(ctx, kv, o.initList)
			if rerr != nil || st.Size != o.initSize {
				log.Error("existing list differs from the configured size", "list", o.initList, "stored", st.Size)
				return 1
			}
			log.Info("list already initialised, kept", "list", o.initList)
			return 0
		}
		if err != nil {
			log.Error("list not initialised", "list", o.initList, "err", err)
			return 1
		}
		log.Info("list initialised", "list", o.initList, "size", o.initSize)
		return 0
	case "issuer-key":
		key, err := kv.EnsureKey(ctx, o.signingKey)
		if err != nil {
			log.Error("signing key not available", "err", err)
			return 1
		}
		key, err = pin(ctx, kv, o, key)
		if err != nil {
			log.Error("signing key version", "err", err)
			return 1
		}
		pub, err := kv.PublicKey(ctx, key)
		if err != nil {
			log.Error("signing key not read", "err", err)
			return 1
		}
		jwk := jose.PublicJWK(pub)
		jwk.Kid = kidOf(key)
		_ = json.NewEncoder(stdout).Encode(map[string]any{o.issuer: map[string]any{"keys": []jose.JWK{jwk}}})
		return 0
	}
	writers, err := meshcaller.NewXFCC(o.writers)
	if err != nil {
		log.Error("writers", "err", err)
		return 2
	}
	// The key is resolved on first use, not here: on a fresh install the server starts before the
	// init Job created it, and reports not ready (and answers 503) until it exists.
	resolve := func(ctx context.Context) (transit.KeyVersion, error) {
		k, err := kv.LatestKey(ctx, o.signingKey)
		if err != nil {
			return transit.KeyVersion{}, err
		}
		return pin(ctx, kv, o, k)
	}
	s := &server{kv: kv, resolve: resolve, issuer: o.issuer, base: strings.TrimRight(o.publicBase, "/"),
		lists: o.lists, writers: writers, log: log, now: time.Now, headerJWK: o.headerJWK}
	return serve(ctx, o, s)
}

func kidOf(k transit.KeyVersion) string { return fmt.Sprintf("%s-v%d", k.Name, k.Version) }

// pin replaces the latest version with the one --key-version names, which must exist.
func pin(ctx context.Context, kv *transit.Client, o options, latest transit.KeyVersion) (transit.KeyVersion, error) {
	if o.keyVersion == 0 {
		return latest, nil
	}
	if o.keyVersion > latest.Version {
		return transit.KeyVersion{}, fmt.Errorf("--key-version %d is newer than the key's latest %d", o.keyVersion, latest.Version)
	}
	k := transit.KeyVersion{Name: latest.Name, Version: o.keyVersion}
	if _, err := kv.PublicKey(ctx, k); err != nil {
		return transit.KeyVersion{}, err
	}
	return k, nil
}

func serve(ctx context.Context, o options, s *server) int {
	api := &http.Server{Addr: o.addr, Handler: s.routes(), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second}
	ops := &http.Server{Addr: o.opsAddr, Handler: s.opsRoutes(), ReadHeaderTimeout: 5 * time.Second}
	errs := make(chan error, 2)
	go func() { errs <- api.ListenAndServe() }()
	go func() { errs <- ops.ListenAndServe() }()
	s.log.Info("status-list serving", "addr", o.addr, "lists", len(s.lists))
	code := 0
	select {
	case <-ctx.Done():
	case err := <-errs:
		if !errors.Is(err, http.ErrServerClosed) {
			s.log.Error("listener", "err", err)
			code = 1
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = api.Shutdown(shutdown)
	_ = ops.Shutdown(shutdown)
	return code
}

// openBaoToken is the token file or, given a role, the Kubernetes auth login.
func (o options) openBaoToken() transit.TokenSource {
	if o.openBaoAuthRole != "" {
		return (&transit.KubernetesAuth{Addr: o.openBaoURL, Mount: o.openBaoAuthMount,
			Role: o.openBaoAuthRole, JWTFile: o.openBaoJWTFile}).Token
	}
	return tokenFile(o.tokenFile)
}

// defaultJWTFile is where the chart projects the service-account token for the Kubernetes auth login.
const defaultJWTFile = "/var/run/secrets/openbao/token"

func tokenFile(path string) transit.TokenSource {
	return func(context.Context) (string, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", errors.New("openbao token file not readable")
		}
		return strings.TrimSpace(string(b)), nil
	}
}

func parse(cmd string, args []string, env func(string) string, stderr io.Writer) (options, error) {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	def := func(name, fallback string) string {
		if v := env("STATUS_LIST_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))); v != "" {
			return v
		}
		return fallback
	}
	var o options
	var lists, writers, version, size, headerJWK string
	fs.StringVar(&o.addr, "addr", def("addr", ":8080"), "")
	fs.StringVar(&o.opsAddr, "ops-addr", def("ops-addr", ":9090"), "")
	fs.StringVar(&o.publicBase, "public-base-url", def("public-base-url", ""), "")
	fs.StringVar(&o.issuer, "issuer", def("issuer", ""), "")
	fs.StringVar(&o.signingKey, "signing-key", def("signing-key", ""), "")
	fs.StringVar(&version, "key-version", def("key-version", "0"), "")
	fs.StringVar(&o.openBaoURL, "openbao-url", def("openbao-url", ""), "")
	fs.StringVar(&o.tokenFile, "openbao-token-file", def("openbao-token-file", ""), "")
	fs.StringVar(&o.openBaoAuthRole, "openbao-auth-role", def("openbao-auth-role", ""), "")
	fs.StringVar(&o.openBaoAuthMount, "openbao-auth-mount", def("openbao-auth-mount", "kubernetes"), "")
	fs.StringVar(&o.openBaoJWTFile, "openbao-jwt-file", def("openbao-jwt-file", defaultJWTFile), "")
	fs.StringVar(&lists, "lists", def("lists", ""), "")
	fs.StringVar(&writers, "writers", def("writers", ""), "")
	fs.StringVar(&o.initList, "list", "", "")
	fs.StringVar(&size, "size", "0", "")
	fs.BoolVar(&o.keepExisting, "keep-existing", false, "")
	fs.StringVar(&headerJWK, "header-jwk", def("header-jwk", "false"), "")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	switch headerJWK {
	case "true", "false":
		o.headerJWK = headerJWK == "true"
	default:
		return o, errors.New("--header-jwk must be true or false")
	}
	var err error
	if o.keyVersion, err = strconv.Atoi(version); err != nil || o.keyVersion < 0 {
		return o, errors.New("--key-version must be a non-negative integer")
	}
	need := []struct{ name, v string }{{"--signing-key", o.signingKey}, {"--openbao-url", o.openBaoURL}}
	switch cmd {
	case "init":
		if o.initSize, err = strconv.Atoi(size); err != nil || o.initSize < 1 || o.initSize > maxSize {
			return o, fmt.Errorf("--size must be 1..%d", maxSize)
		}
		if !namePattern.MatchString(o.initList) {
			return o, errors.New("--list must be a list name ([a-z0-9-]{1,63})")
		}
	case "issuer-key":
		need = append(need, struct{ name, v string }{"--issuer", o.issuer})
	case "serve":
		need = append(need, struct{ name, v string }{"--issuer", o.issuer}, struct{ name, v string }{"--public-base-url", o.publicBase})
		if o.lists, err = parseLists(lists); err != nil {
			return o, err
		}
		for _, w := range strings.Split(writers, ",") {
			if w = strings.TrimSpace(w); w != "" {
				o.writers = append(o.writers, w)
			}
		}
		if len(o.writers) == 0 {
			return o, errors.New("--writers is required")
		}
	}
	for _, n := range need {
		if n.v == "" {
			return o, fmt.Errorf("%s is required", n.name)
		}
	}
	if (o.tokenFile == "") == (o.openBaoAuthRole == "") {
		return o, errors.New("set exactly one of --openbao-token-file (STATUS_LIST_OPENBAO_TOKEN_FILE) and --openbao-auth-role (STATUS_LIST_OPENBAO_AUTH_ROLE)")
	}
	if o.openBaoAuthRole != "" && transit.ValidMount(o.openBaoAuthMount) != nil {
		return o, errors.New("--openbao-auth-mount must be a mount path: segments of 1-128 characters from A-Z, a-z, 0-9, '.', '_' and '-', joined by '/'")
	}
	if o.openBaoAuthRole != "" && o.openBaoJWTFile == "" {
		return o, errors.New("--openbao-jwt-file is required with --openbao-auth-role")
	}
	return o, nil
}

func parseLists(s string) (map[string]int, error) {
	out := map[string]int{}
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		name, size, ok := strings.Cut(part, ":")
		n, err := strconv.Atoi(size)
		if !ok || !namePattern.MatchString(name) || err != nil || n < 1 || n > maxSize {
			return nil, fmt.Errorf("--lists entry %q: want name:size, size 1..%d", part, maxSize)
		}
		out[name] = n
	}
	if len(out) == 0 {
		return nil, errors.New("--lists is required")
	}
	return out, nil
}
