package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/meshcaller"
)

// rotation is what a rotated credential is known by outside this service: the digest of the Secret's
// new value and its issue date, never the credential or its key.
type rotation struct {
	Digest   string    `json:"credentialDigest"`
	IssuedAt time.Time `json:"issuedAt"`
}

// rotationHandler answers POST /rotate, for the callers the authenticator admits, by running rotate.
// The request names nothing: what is issued is this release's configuration.
func rotationHandler(callers meshcaller.Authenticator, rotate func(context.Context) (rotation, error), log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /rotate", func(w http.ResponseWriter, r *http.Request) {
		id := slog.String("request_id", r.Header.Get("X-Request-Id"))
		answer := func(status int, v any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(v)
		}
		caller, err := callers.Authenticate(r)
		if err != nil {
			log.Warn("rotation refused", id, "reason_code", "SEED-CALLER-DENIED", "err", err)
			answer(http.StatusForbidden, map[string]string{"code": "SEED-CALLER-DENIED"})
			return
		}
		done, err := rotate(r.Context())
		if err != nil {
			log.Error("rotation failed", id, "caller", caller.SPIFFEID, "reason_code", "SEED-ROTATION-FAILED", "err", err)
			answer(http.StatusServiceUnavailable, map[string]string{"code": "SEED-ROTATION-FAILED"})
			return
		}
		log.Info("credential rotated", id, "caller", caller.SPIFFEID, "credential_digest", done.Digest)
		answer(http.StatusOK, done)
	})
	return mux
}

// written is a secretStore that remembers what it last wrote, so the receipt of a rotation is of its own
// write: a read after it could fail, or find another writer's credential.
type written struct {
	secretStore
	data map[string][]byte
}

func (w *written) write(ctx context.Context, version string, data map[string][]byte) error {
	if err := w.secretStore.write(ctx, version, data); err != nil {
		return err
	}
	w.data = data
	return nil
}

// rotateOnce issues a new credential as `issue --rotate` does and describes the one it wrote.
func rotateOnce(ctx context.Context, o options) (rotation, error) {
	o.rotate = true
	now := time.Now()
	out, err := issueOnce(ctx, o, now)
	if err != nil {
		return rotation{}, err
	}
	return describe(o, out.store, now)
}

func describe(o options, w *written, issued time.Time) (rotation, error) {
	if len(w.data[o.credentialKey]) == 0 {
		return rotation{}, errors.New("no credential was written")
	}
	sum := sha256.Sum256(w.data[o.credentialKey])
	return rotation{Digest: "sha256:" + hex.EncodeToString(sum[:]), IssuedAt: issued.UTC().Truncate(time.Second)}, nil
}

// serve runs the rotation endpoint until ctx ends. Plain HTTP inside the pod: the sidecar holds the
// mesh's mutual TLS and forwards the caller's identity, which is checked here again.
func serve(ctx context.Context, o options, log *slog.Logger) error {
	callers, err := meshcaller.NewXFCC([]string{o.caller})
	if err != nil {
		return err
	}
	api := &http.Server{Addr: o.addr, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second,
		Handler: rotationHandler(callers, func(ctx context.Context) (rotation, error) { return rotateOnce(ctx, o) }, log)}
	health := http.NewServeMux()
	health.HandleFunc("GET /healthz", func(http.ResponseWriter, *http.Request) {})
	ops := &http.Server{Addr: o.opsAddr, ReadHeaderTimeout: 5 * time.Second, Handler: health}
	errs := make(chan error, 2)
	go func() { errs <- api.ListenAndServe() }()
	go func() { errs <- ops.ListenAndServe() }()
	log.Info("rotation endpoint serving", "addr", o.addr, "ops", o.opsAddr, "caller", o.caller)
	select {
	case <-ctx.Done():
	case err := <-errs:
		return err
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = ops.Shutdown(shutdown)
	return api.Shutdown(shutdown)
}
