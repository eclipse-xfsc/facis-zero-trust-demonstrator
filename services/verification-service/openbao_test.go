package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// serveArgs is a complete serve command line but for the OpenBao authentication.
var serveArgs = []string{"--openbao-url", "http://bao:8200", "--signing-key", "k", "--issuer", "https://v.test",
	"--public-url", "https://v.test", "--database-url", "postgres://x", "--callers", "spiffe://td/ns/a/sa/b",
	"--issuer-keys-file", "/k", "--accepted-vct", "urn:vct", "--status-prefixes", "https://status.test/",
	"--trust-list-file", "/l"}

func TestParseTakesExactlyOneOpenBaoAuthentication(t *testing.T) {
	for _, c := range []struct {
		name    string
		cmd     string
		args    []string
		env     map[string]string
		wantErr string
		check   func(options) bool
	}{
		{name: "token file", cmd: "serve", args: []string{"--openbao-token-file", "/t"},
			check: func(o options) bool { return o.openBaoTokenFile == "/t" && o.openBaoAuthRole == "" }},
		{name: "Kubernetes auth with the defaults", cmd: "serve", args: []string{"--openbao-auth-role", "verification-service"},
			check: func(o options) bool {
				return o.openBaoAuthRole == "verification-service" && o.openBaoAuthMount == "kubernetes" &&
					o.openBaoJWTFile == defaultJWTFile && o.openBaoTokenFile == ""
			}},
		{name: "Kubernetes auth from the environment", cmd: "serve",
			env: map[string]string{"VERIFICATION_SERVICE_OPENBAO_AUTH_ROLE": "r", "VERIFICATION_SERVICE_OPENBAO_AUTH_MOUNT": "kube-a",
				"VERIFICATION_SERVICE_OPENBAO_JWT_FILE": "/run/jwt"},
			check: func(o options) bool {
				return o.openBaoAuthRole == "r" && o.openBaoAuthMount == "kube-a" && o.openBaoJWTFile == "/run/jwt"
			}},
		{name: "a flag wins over the environment", cmd: "serve", args: []string{"--openbao-auth-role", "flag"},
			env:   map[string]string{"VERIFICATION_SERVICE_OPENBAO_AUTH_ROLE": "env"},
			check: func(o options) bool { return o.openBaoAuthRole == "flag" }},
		{name: "trust-set with Kubernetes auth", cmd: "trust-set", args: []string{"--openbao-auth-role", "r"},
			check: func(o options) bool { return o.openBaoAuthRole == "r" }},
		{name: "an empty login mount on the command line", cmd: "serve", args: []string{"--openbao-auth-role", "r", "--openbao-auth-mount", ""}, wantErr: "--openbao-auth-mount must be a mount path"},
		{name: "an empty login mount in the environment means the default", cmd: "serve", args: []string{"--openbao-auth-role", "r"},
			env: map[string]string{"VERIFICATION_SERVICE_OPENBAO_AUTH_MOUNT": ""}, check: func(o options) bool { return o.openBaoAuthMount == "kubernetes" }},
		{name: "a login mount that is no mount path", cmd: "serve", args: []string{"--openbao-auth-role", "r", "--openbao-auth-mount", "../sys"}, wantErr: "--openbao-auth-mount must be a mount path"},
		{name: "a login mount from the environment that is no mount path", cmd: "trust-set", args: []string{"--openbao-auth-role", "r"},
			env: map[string]string{"VERIFICATION_SERVICE_OPENBAO_AUTH_MOUNT": "/kubernetes"}, wantErr: "--openbao-auth-mount must be a mount path"},
		{name: "neither", cmd: "serve", wantErr: "exactly one"},
		{name: "neither for trust-set", cmd: "trust-set", wantErr: "exactly one"},
		{name: "token file and Kubernetes auth together", cmd: "serve", args: []string{"--openbao-token-file", "/t", "--openbao-auth-role", "r"}, wantErr: "exactly one"},
		{name: "token file flag and role from the environment", cmd: "serve", args: []string{"--openbao-token-file", "/t"},
			env: map[string]string{"VERIFICATION_SERVICE_OPENBAO_AUTH_ROLE": "r"}, wantErr: "exactly one"},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, err := parse(c.cmd, append(append([]string{}, serveArgs...), c.args...), func(k string) string { return c.env[k] }, io.Discard)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("err = %v, want one naming %q", err, c.wantErr)
				}
				return
			}
			if err != nil || !c.check(o) {
				t.Fatalf("%+v %v", o, err)
			}
		})
	}
}

// With a role, the outcome key is read with the token of a Kubernetes auth login (the projected
// service-account token, for that role, on that mount), and an existing key is only read: a role
// whose policy reads and signs the key, and may not create it, is enough.
func TestKubernetesAuthLogsInAndAnExistingKeyIsOnlyRead(t *testing.T) {
	jwt := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(jwt, []byte("projected-sa-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen []string
	bao := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/kube-a/login":
			var in map[string]string
			if json.NewDecoder(r.Body).Decode(&in) != nil || in["role"] != "verification-service" || in["jwt"] != "projected-sa-token" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, `{"auth":{"client_token":"role-token","lease_duration":3600}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/transit/keys/outcome":
			if r.Header.Get("X-Vault-Token") != "role-token" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_, _ = io.WriteString(w, `{"data":{"type":"ecdsa-p256","exportable":false,"allow_plaintext_backup":false,"latest_version":2,"keys":{}}}`)
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer bao.Close()

	o, err := parse("trust-set", []string{"--openbao-url", bao.URL, "--signing-key", "outcome", "--issuer", "https://v.test",
		"--openbao-auth-role", "verification-service", "--openbao-auth-mount", "kube-a", "--openbao-jwt-file", jwt},
		func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	kv, err := o.openBao()
	if err != nil {
		t.Fatal(err)
	}
	key, err := kv.EnsureKey(context.Background(), o.signingKey)
	if err != nil || key.Name != "outcome" || key.Version != 2 {
		t.Fatalf("%+v %v", key, err)
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{"POST /v1/auth/kube-a/login", "GET /v1/transit/keys/outcome"}
	if strings.Join(seen, ",") != strings.Join(want, ",") {
		t.Errorf("requests %v, want %v", seen, want)
	}
}

// trust-set, run as the chart's Job runs it with a role: it logs in, reads the outcome key and
// prints its public half as the consumers' trust-set entry, and exits 0.
func TestTrustSetRunsWithKubernetesAuth(t *testing.T) {
	jwt := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(jwt, []byte("projected-sa-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	bao := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/kubernetes/login":
			var in map[string]string
			if json.NewDecoder(r.Body).Decode(&in) != nil || in["role"] != "verification-service" || in["jwt"] != "projected-sa-token" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, `{"auth":{"client_token":"role-token","lease_duration":3600}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/transit/keys/outcome" && r.Header.Get("X-Vault-Token") == "role-token":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": "ecdsa-p256", "exportable": false,
				"allow_plaintext_backup": false, "latest_version": 1, "keys": map[string]any{"1": map[string]any{"public_key": pubPEM}}}})
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer bao.Close()

	var stdout, stderr bytes.Buffer
	code := run([]string{"trust-set", "--openbao-url", bao.URL, "--signing-key", "outcome", "--issuer", "https://v.test",
		"--openbao-auth-role", "verification-service", "--openbao-jwt-file", jwt}, func(string) string { return "" }, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit %d: %s %s", code, stdout.String(), stderr.String())
	}
	var set map[string]struct {
		Keys []struct{ Kid, Kty, Crv, X, Y string } `json:"keys"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &set); err != nil {
		t.Fatalf("%q: %v", stdout.String(), err)
	}
	keys := set["https://v.test"].Keys
	if len(set) != 1 || len(keys) != 1 || keys[0].Kid != "outcome-v1" || keys[0].Kty != "EC" || keys[0].Crv != "P-256" || keys[0].X == "" {
		t.Errorf("trust set %s", stdout.String())
	}
	if strings.Contains(stdout.String()+stderr.String(), "role-token") || strings.Contains(stdout.String()+stderr.String(), "projected-sa-token") {
		t.Error("a token was printed")
	}
}
