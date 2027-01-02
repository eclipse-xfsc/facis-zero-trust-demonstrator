package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/meshcaller"
)

const runnerID = "spiffe://zone-a.test/ns/ztd-data/sa/scenario-hooks"

func TestRotateAdmitsItsOneCallerAndNeverShowsTheCredential(t *testing.T) {
	iss, _ := testIssuer(t)
	o := testOptions("https://status.zone-a.test/lists/participant.jwt")
	store := &memSecret{}
	if _, err := seed(t.Context(), o, iss, nil, store, time.Now()); err != nil {
		t.Fatal(err)
	}
	before := string(store.data[o.credentialKey])
	fails := false
	rotate := func(ctx context.Context) (rotation, error) {
		if fails {
			return rotation{}, errors.New("openbao: no answer")
		}
		now := time.Now()
		w := &written{secretStore: store}
		if _, err := seed(ctx, testOptionsRotated(o), iss, nil, w, now); err != nil {
			return rotation{}, err
		}
		mine := store.data
		store.data = map[string][]byte{o.credentialKey: []byte("another writer's")}
		defer func() { store.data = mine }()
		return describe(o, w, now)
	}
	callers, err := meshcaller.NewXFCC([]string{runnerID})
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	srv := httptest.NewServer(rotationHandler(callers, rotate, slog.New(slog.NewJSONHandler(&logs, nil))))
	t.Cleanup(srv.Close)
	var answers strings.Builder
	post := func(method, caller string) (int, string) {
		req, _ := http.NewRequest(method, srv.URL+"/rotate", nil)
		req.Header.Set("X-Request-Id", "req-1")
		if caller != "" {
			req.Header.Set("X-Forwarded-Client-Cert", "By=spiffe://zone-a.test/ns/ztd-mgmt/sa/seed-credential;Hash=00;URI="+caller)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		answers.Write(b)
		return resp.StatusCode, string(b)
	}
	for _, other := range []string{"", "spiffe://zone-a.test/ns/ztd-data/sa/ztd-participant", runnerID + "-2"} {
		if code, body := post(http.MethodPost, other); code != http.StatusForbidden || !strings.Contains(body, "SEED-CALLER-DENIED") {
			t.Fatalf("caller %q: %d %s", other, code, body)
		}
	}
	if code, _ := post(http.MethodGet, runnerID); code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /rotate: %d", code)
	}
	if string(store.data[o.credentialKey]) != before {
		t.Fatal("a refused call changed the credential")
	}
	code, body := post(http.MethodPost, runnerID)
	after := string(store.data[o.credentialKey])
	if code != http.StatusOK || after == before || !strings.Contains(body, `"credentialDigest":"sha256:`) {
		t.Fatalf("rotation: %d %s, changed %v", code, body, after != before)
	}
	fails = true
	if code, body := post(http.MethodPost, runnerID); code != http.StatusServiceUnavailable || strings.Contains(body, "openbao") {
		t.Fatalf("failed rotation: %d %s", code, body)
	}
	for _, secret := range []string{after, strings.Split(after, "~")[0], string(store.data[o.holderKeyKey])} {
		if strings.Contains(answers.String()+logs.String(), secret) {
			t.Fatal("the credential or its key is in an answer or a log")
		}
	}
	if !strings.Contains(logs.String(), `"request_id":"req-1"`) {
		t.Fatal("the request id is not in the log")
	}
}

func TestServeNeedsItsCaller(t *testing.T) {
	args := []string{"--openbao-url", "http://bao:8200", "--openbao-auth-role", "r", "--signing-key", "k", "--issuer", "https://i.test",
		"--jti", "j", "--status-uri", "https://s.test/l", "--namespace", "n", "--secret", "s"}
	none := func(string) string { return "" }
	if _, err := parse("serve", args, none, io.Discard); err == nil || !strings.Contains(err.Error(), "--caller") {
		t.Fatalf("without --caller: %v", err)
	}
	if _, err := parse("serve", append(args, "--caller", runnerID), none, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := parse("issue", args, none, io.Discard); err != nil {
		t.Fatalf("issue now needs more: %v", err)
	}
}

// The API server's success stands when its answer is cut short: the Secret is written.
func TestKubeWriteStandsWhenItsAnswerIsCutShort(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = io.WriteString(w, "{")
	}))
	t.Cleanup(srv.Close)
	s := kubeSecret{kube: &kubeClient{base: srv.URL, token: "t", http: srv.Client()}, namespace: "ns", name: "holder"}
	if err := s.write(t.Context(), "1", map[string][]byte{"credential.sdjwt": []byte("x")}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.read(t.Context()); err == nil {
		t.Fatal("a read cut short passed")
	}
}
