package main

import (
	"bytes"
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
	"testing"
)

func TestParseTakesExactlyOneOpenBaoAuthentication(t *testing.T) {
	base := []string{"--openbao-url", "http://bao:8200", "--signing-key", "k", "--issuer", "https://i.test"}
	for _, c := range []struct {
		name    string
		args    []string
		env     map[string]string
		wantErr string
		want    [4]string // token file, role, mount, service-account token file
	}{
		{name: "token file", args: []string{"--openbao-token-file", "/t"}, want: [4]string{"/t", "", "kubernetes", defaultJWTFile}},
		{name: "a role with the defaults", args: []string{"--openbao-auth-role", "r"}, want: [4]string{"", "r", "kubernetes", defaultJWTFile}},
		{name: "a role from the environment", env: map[string]string{"SEED_CREDENTIAL_OPENBAO_AUTH_ROLE": "r", "SEED_CREDENTIAL_OPENBAO_AUTH_MOUNT": "kube-a", "SEED_CREDENTIAL_OPENBAO_JWT_FILE": "/run/jwt"},
			want: [4]string{"", "r", "kube-a", "/run/jwt"}},
		{name: "neither", wantErr: "exactly one"},
		{name: "both", args: []string{"--openbao-token-file", "/t", "--openbao-auth-role", "r"}, wantErr: "exactly one"},
		{name: "a token file and a role from the environment", args: []string{"--openbao-token-file", "/t"},
			env: map[string]string{"SEED_CREDENTIAL_OPENBAO_AUTH_ROLE": "r"}, wantErr: "exactly one"},
		{name: "an empty mount", args: []string{"--openbao-auth-role", "r", "--openbao-auth-mount", ""}, wantErr: "--openbao-auth-mount must be a mount path"},
		{name: "a mount that is no path", args: []string{"--openbao-auth-role", "r", "--openbao-auth-mount", "../sys"}, wantErr: "--openbao-auth-mount must be a mount path"},
		{name: "an empty service-account token file", args: []string{"--openbao-auth-role", "r", "--openbao-jwt-file", ""}, wantErr: "--openbao-jwt-file is required"},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, err := parse("issuer-key", append(append([]string{}, base...), c.args...), func(k string) string { return c.env[k] }, io.Discard)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("err = %v, want one naming %q", err, c.wantErr)
				}
				return
			}
			if got := [4]string{o.openBaoTokenFile, o.openBaoAuthRole, o.openBaoAuthMount, o.openBaoJWTFile}; err != nil || got != c.want {
				t.Fatalf("%v %v, want %v", got, err, c.want)
			}
		})
	}
}

// issuer-key, run with a role: it logs in with the projected service-account token, only reads the
// existing key, and prints no token. A refused login ends it with an error.
func TestIssuerKeyRunsWithKubernetesAuth(t *testing.T) {
	jwt := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(jwt, []byte("projected-sa-token\n"), 0o600); err != nil {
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
		case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/kube-a/login":
			var in map[string]string
			if json.NewDecoder(r.Body).Decode(&in) != nil || in["role"] != "good" || in["jwt"] != "projected-sa-token" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, `{"auth":{"client_token":"role-token","lease_duration":3600}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/transit/keys/k" && r.Header.Get("X-Vault-Token") == "role-token":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": "ecdsa-p256", "exportable": false,
				"allow_plaintext_backup": false, "latest_version": 1, "keys": map[string]any{"1": map[string]any{"public_key": pubPEM}}}})
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer bao.Close()
	for role, want := range map[string]int{"good": 0, "other": 1} {
		var stdout, stderr bytes.Buffer
		code := run([]string{"issuer-key", "--openbao-url", bao.URL, "--signing-key", "k", "--issuer", "https://i.test",
			"--openbao-auth-role", role, "--openbao-auth-mount", "kube-a", "--openbao-jwt-file", jwt}, func(string) string { return "" }, &stdout, &stderr)
		out := stdout.String() + stderr.String()
		if code != want || (want == 0) != strings.Contains(stdout.String(), `"k-v1"`) {
			t.Errorf("role %s: exit %d: %s", role, code, out)
		}
		if strings.Contains(out, "role-token") || strings.Contains(out, "projected-sa-token") {
			t.Error("a token was printed")
		}
	}
}
