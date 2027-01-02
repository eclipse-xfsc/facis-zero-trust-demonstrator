package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/meshcaller"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/statuslist"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/statuslist/statuslistfixture"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/transit"
)

const (
	maxSize      = 1 << 16
	listTTL      = 30 * time.Second
	listLifetime = 5 * time.Minute
	casAttempts  = 5
	// codeUninitialised: the list's state is absent. It is never recreated as valid by the service;
	// `status-list init` creates it, once.
	codeUninitialised = "STATUS-LIST-UNINITIALISED"
)

var namePattern = regexp.MustCompile(`^[a-z0-9-]{1,63}$`)

// vault is the part of the OpenBao client the service uses (transit.Client).
type vault interface {
	Sign(ctx context.Context, key transit.KeyVersion, signingInput []byte) ([]byte, error)
	PublicKey(ctx context.Context, key transit.KeyVersion) (*ecdsa.PublicKey, error)
	ReadVersion(ctx context.Context, path string) ([]byte, int, error)
	Update(ctx context.Context, path string, value []byte, version int) error
}

// state is a list's entries as kept in KV v2: 1 bit each, entry i at bit i%8 of byte i/8, the
// encoding statuslistfixture writes.
type state struct {
	Size int    `json:"size"`
	Bits string `json:"bits"` // base64 of ceil(size/8) bytes
}

func kvPath(name string) string { return "status-list/" + name }

func (st state) bytes() ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(st.Bits)
	if err != nil || len(b) != (st.Size+7)/8 {
		return nil, errors.New("status-list: stored state is malformed")
	}
	return b, nil
}

var (
	errUninitialised = errors.New("status-list: list not initialised")
	errExists        = errors.New("status-list: the list already exists; it is never re-initialised")
)

func readState(ctx context.Context, kv vault, name string) (state, []byte, int, error) {
	raw, version, err := kv.ReadVersion(ctx, kvPath(name))
	if errors.Is(err, transit.ErrNotFound) {
		return state{}, nil, 0, errUninitialised
	}
	if err != nil {
		return state{}, nil, 0, err
	}
	var st state
	if err := json.Unmarshal(raw, &st); err != nil {
		return state{}, nil, 0, errors.New("status-list: stored state is malformed")
	}
	b, err := st.bytes()
	return st, b, version, err
}

// initList creates the state, all entries 0, with a create-only write: an existing list is refused.
func initList(ctx context.Context, kv vault, name string, size int) error {
	raw, _ := json.Marshal(state{Size: size, Bits: base64.StdEncoding.EncodeToString(make([]byte, (size+7)/8))})
	if err := kv.Update(ctx, kvPath(name), raw, 0); errors.Is(err, transit.ErrVersionConflict) {
		return errExists
	} else if err != nil {
		return err
	}
	return nil
}

type server struct {
	kv vault
	// resolve finds the signing key (latest or pinned version) when it is not known yet: the server
	// starts before the init Job has created the key, and is not ready until it exists.
	resolve func(context.Context) (transit.KeyVersion, error)
	mu      sync.Mutex
	key     transit.KeyVersion
	kid     string
	// headerJWK writes the signing key beside the kid (for the W-Stack's sd-jwt-service); pub is
	// that key, read once.
	headerJWK bool
	pub       *ecdsa.PublicKey
	issuer    string
	base      string
	lists     map[string]int
	writers   meshcaller.Authenticator
	log       *slog.Logger
	now       func() time.Time
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /lists/{file}", s.get)
	mux.HandleFunc("PUT /lists/{name}/entries/{idx}", s.put)
	return mux
}

func (s *server) opsRoutes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		key, _, err := s.signingKey(ctx)
		if err == nil {
			_, err = s.kv.PublicKey(ctx, key)
		}
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	return mux
}

// signingKey returns the key once it is known, resolving it on first use.
func (s *server) signingKey(ctx context.Context) (transit.KeyVersion, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.kid == "" {
		if s.resolve == nil {
			return transit.KeyVersion{}, "", errors.New("status-list: no signing key")
		}
		k, err := s.resolve(ctx)
		if err != nil {
			return transit.KeyVersion{}, "", err
		}
		s.key, s.kid = k, kidOf(k)
		s.log.InfoContext(ctx, "signing key resolved", "kid", s.kid)
	}
	return s.key, s.kid, nil
}

// publicKey is the signing key's public key, read from OpenBao once.
func (s *server) publicKey(ctx context.Context, key transit.KeyVersion) (*ecdsa.PublicKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pub == nil {
		pub, err := s.kv.PublicKey(ctx, key)
		if err != nil {
			return nil, err
		}
		s.pub = pub
	}
	return s.pub, nil
}

func (s *server) uri(name string) string { return s.base + "/lists/" + name + ".jwt" }

// get signs the list at its current state, per request.
func (s *server) get(w http.ResponseWriter, r *http.Request) {
	file := r.PathValue("file")
	name, ok := cutSuffix(file, ".jwt")
	if !ok || s.lists[name] == 0 {
		answer(w, http.StatusNotFound, map[string]string{"error": "unknown list"})
		return
	}
	st, b, _, err := readState(r.Context(), s.kv, name)
	if e := s.stateError(w, r, name, st, err); e {
		return
	}
	set := map[int]statuslist.Status{}
	for i := 0; i < st.Size; i++ {
		if b[i/8]>>(uint(i)%8)&1 == 1 {
			set[i] = statuslist.Invalid
		}
	}
	key, kid, err := s.signingKey(r.Context())
	if err != nil {
		s.log.ErrorContext(r.Context(), "signing key not available", "err", err)
		answer(w, http.StatusServiceUnavailable, map[string]string{"error": "signer unavailable"})
		return
	}
	var pub *ecdsa.PublicKey
	if s.headerJWK {
		if pub, err = s.publicKey(r.Context(), key); err != nil {
			s.log.ErrorContext(r.Context(), "signing key not read", "err", err)
			answer(w, http.StatusServiceUnavailable, map[string]string{"error": "signer unavailable"})
			return
		}
	}
	now := s.now()
	jwt, err := statuslistfixture.Sign(r.Context(), statuslistfixture.Options{
		Signer: func(ctx context.Context, in []byte) ([]byte, error) { return s.kv.Sign(ctx, key, in) },
		Kid:    kid, HeaderJWK: pub, Issuer: s.issuer, Subject: s.uri(name), Bits: 1, Size: st.Size, Set: set,
		IssuedAt: now, ExpiresAt: now.Add(listLifetime), TTL: listTTL,
	})
	if err != nil {
		s.log.ErrorContext(r.Context(), "list not signed", "list", name, "err", err)
		answer(w, http.StatusServiceUnavailable, map[string]string{"error": "signer unavailable"})
		return
	}
	w.Header().Set("Content-Type", "application/statuslist+jwt")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, jwt)
}

// put sets one entry to 0 or 1 with a check-and-set write, and answers only once it is written.
func (s *server) put(w http.ResponseWriter, r *http.Request) {
	caller, err := s.writers.Authenticate(r)
	if err != nil {
		s.log.WarnContext(r.Context(), "writer refused", "path", r.URL.Path)
		answer(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	name := r.PathValue("name")
	size := s.lists[name]
	if size == 0 {
		answer(w, http.StatusNotFound, map[string]string{"error": "unknown list"})
		return
	}
	idx, err := strconv.Atoi(r.PathValue("idx"))
	if err != nil || idx < 0 || idx >= size || strconv.Itoa(idx) != r.PathValue("idx") {
		answer(w, http.StatusBadRequest, map[string]string{"error": "index out of range"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 8))
	value := string(bytes.TrimSpace(body))
	if err != nil || (value != "0" && value != "1") {
		answer(w, http.StatusBadRequest, map[string]string{"error": `body must be "0" or "1"`})
		return
	}
	for attempt := 1; attempt <= casAttempts; attempt++ {
		st, b, version, err := readState(r.Context(), s.kv, name)
		if e := s.stateError(w, r, name, st, err); e {
			return
		}
		if value == "1" {
			b[idx/8] |= 1 << (uint(idx) % 8)
		} else {
			b[idx/8] &^= 1 << (uint(idx) % 8)
		}
		raw, _ := json.Marshal(state{Size: st.Size, Bits: base64.StdEncoding.EncodeToString(b)})
		err = s.kv.Update(r.Context(), kvPath(name), raw, version)
		if errors.Is(err, transit.ErrVersionConflict) {
			continue
		}
		if err != nil {
			s.log.ErrorContext(r.Context(), "entry not written", "list", name, "err", err)
			answer(w, http.StatusServiceUnavailable, map[string]string{"error": "state not written"})
			return
		}
		s.log.InfoContext(r.Context(), "entry set", "list", name, "index", idx, "value", value, "writer", caller.SPIFFEID, "version", version+1)
		v, _ := strconv.Atoi(value)
		answer(w, http.StatusOK, map[string]int{"index": idx, "value": v, "version": version + 1})
		return
	}
	answer(w, http.StatusConflict, map[string]string{"error": "the list kept changing; read and retry"})
}

// stateError answers a missing, malformed or size-mismatched state; it reports whether it did.
func (s *server) stateError(w http.ResponseWriter, r *http.Request, name string, st state, err error) bool {
	switch {
	case errors.Is(err, errUninitialised):
		answer(w, http.StatusServiceUnavailable, map[string]string{"error": codeUninitialised})
	case err != nil:
		s.log.ErrorContext(r.Context(), "state not read", "list", name, "err", err)
		answer(w, http.StatusServiceUnavailable, map[string]string{"error": "state unavailable"})
	case st.Size != s.lists[name]:
		s.log.ErrorContext(r.Context(), "stored size differs from the configured size", "list", name, "stored", st.Size)
		answer(w, http.StatusServiceUnavailable, map[string]string{"error": "state unavailable"})
	default:
		return false
	}
	return true
}

func cutSuffix(s, suffix string) (string, bool) {
	if len(s) <= len(suffix) || s[len(s)-len(suffix):] != suffix {
		return "", false
	}
	return s[:len(s)-len(suffix)], true
}

func answer(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
