package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/if03"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/jose"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/sdjwt"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/sdjwt/sdjwtfixture"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/statuslist"
)

const committed = "../../features/fixtures/oid4vp"

// TestCommittedTreeIsCurrent regenerates the fixtures into a temporary directory and compares
// everything but signature bytes with the committed tree: the trust set, the status lists, the
// cases with their expectations, claims and digests, and the README's case table. A generator
// change without a regeneration fails here. The tree is committed, so its absence is a defect.
func TestCommittedTreeIsCurrent(t *testing.T) {
	now, _ := time.Parse(time.RFC3339, DefaultNow)
	dir := t.TempDir()
	n, err := Generate(context.Background(), dir, Params{StatusURI: DefaultURI, Audience: DefaultAud, Nonce: DefaultNonce, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	a, b := readFile(t, filepath.Join(committed, "trusted-issuers.json")), readFile(t, filepath.Join(dir, "trusted-issuers.json"))
	if !bytes.Equal(a, b) {
		t.Errorf("trusted-issuers.json differs from the committed one:\n committed %s\n generated %s", a, b)
	}
	for _, name := range statusLists {
		path := filepath.Join("status-lists", name+".jwt")
		a, b := payloadOf(t, strings.TrimSpace(string(readFile(t, filepath.Join(committed, path))))), payloadOf(t, strings.TrimSpace(string(readFile(t, filepath.Join(dir, path)))))
		if a != b {
			t.Errorf("%s differs from the committed one (apart from the signature):\n committed %s\n generated %s", path, a, b)
		}
	}
	want := names(t, filepath.Join(committed, "cases"))
	got := names(t, filepath.Join(dir, "cases"))
	if strings.Join(want, ",") != strings.Join(got, ",") {
		t.Fatalf("cases differ:\n committed %v\n generated %v", want, got)
	}
	if len(got) != n {
		t.Errorf("Generate reported %d cases, wrote %d", n, len(got))
	}
	readme := string(readFile(t, filepath.Join(committed, "README.md")))
	for _, name := range want {
		var a, b Case
		read(t, filepath.Join(committed, "cases", name), &a)
		read(t, filepath.Join(dir, "cases", name), &b)
		a.Input.VPToken, b.Input.VPToken = stripSignatures(a.Input.VPToken), stripSignatures(b.Input.VPToken)
		ja, _ := json.MarshalIndent(a, "", " ")
		jb, _ := json.MarshalIndent(b, "", " ")
		if !bytes.Equal(ja, jb) {
			t.Errorf("%s differs from the committed one (apart from signatures):\n committed %s\n generated %s", name, ja, jb)
		}
		if row := "| `" + strings.TrimSuffix(name, ".json") + "` |"; !strings.Contains(readme, row) {
			t.Errorf("README.md has no row for case %s", name)
		}
	}
}

func TestRun_Usage(t *testing.T) {
	var stderr bytes.Buffer
	for name, args := range map[string][]string{
		"no args":                {},
		"missing --out":          {"regenerate"},
		"unknown mode":           {"other"},
		"empty nonce":            {"regenerate", "--out", t.TempDir(), "--nonce", ""},
		"whitespace nonce":       {"regenerate", "--out", t.TempDir(), "--nonce", "  "},
		"empty listen":           {"serve-status", "--dir", t.TempDir(), "--listen", ""},
		"relative status uri":    {"regenerate", "--out", t.TempDir(), "--status-uri", "lists/1.jwt"},
		"audience without host":  {"regenerate", "--out", t.TempDir(), "--audience", "https:///x"},
		"bad now":                {"regenerate", "--out", t.TempDir(), "--now", "yesterday"},
		"missing --dir":          {"serve-status"},
		"--dir not a directory":  {"serve-status", "--dir", filepath.Join(t.TempDir(), "absent")},
		"unknown regenerate arg": {"regenerate", "--nope"},
	} {
		stderr.Reset()
		if code := run(args, &stderr); code != 2 {
			t.Errorf("%s: exit %d, stderr %q", name, code, stderr.String())
		}
	}
	for _, args := range [][]string{{"-h"}, {"regenerate", "-h"}, {"serve-status", "--help"}} {
		if code := run(args, &stderr); code != 0 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	stderr.Reset()
	out := t.TempDir()
	if code := run([]string{"regenerate", "--out", out}, &stderr); code != 0 || !strings.Contains(stderr.String(), "wrote the trust set") {
		t.Errorf("regenerate: exit %d, stderr %q", code, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(out, "cases", "valid.json")); err != nil {
		t.Error(err)
	}
}

// TestIssueBindsACredentialToTheGivenKey: the credential issue writes verifies against the
// committed trust set, is bound to the JWK it was given and carries what the flags say.
func TestIssueBindsACredentialToTheGivenKey(t *testing.T) {
	dir := t.TempDir()
	holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := jose.PublicJWK(&holder.PublicKey)
	jwk.Kid = "did:web:wallet.zone-a.test#wallet-acme"
	raw, _ := json.Marshal(map[string]any{"kty": jwk.Kty, "crv": jwk.Crv, "x": jwk.X, "y": jwk.Y, "kid": jwk.Kid, "alg": "ES256", "use": "sig"})
	jwkFile := filepath.Join(dir, "holder.jwk")
	if err := os.WriteFile(jwkFile, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "holder-credential.sd-jwt")
	if err := os.WriteFile(out, []byte("an older credential, readable by all"), 0o644); err != nil {
		t.Fatal(err)
	}
	var trustSet map[string]struct {
		Keys []jose.JWK `json:"keys"`
	}
	read(t, filepath.Join(committed, "trusted-issuers.json"), &trustSet)
	trusted := if03.Issuers{}
	for issuer, set := range trustSet {
		trusted[issuer] = map[string]*ecdsa.PublicKey{}
		for _, k := range set.Keys {
			pub, err := k.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			trusted[issuer][k.Kid] = pub
		}
	}
	// issue refuses a credential already expired, so the clock is the real one (to the second, as --now is).
	now := time.Now().UTC().Truncate(time.Second)
	issueTo := func(extra ...string) sdjwt.Verified {
		t.Helper()
		var stderr bytes.Buffer
		args := append([]string{"issue", "--holder-jwk", jwkFile, "--out", out, "--role", "participant-operator",
			"--status-uri", "https://status.zone-b.test/lists/participant.jwt", "--status-index", "7",
			"--now", now.Format(time.RFC3339), "--valid-for", "24h"}, extra...)
		if code := run(args, &stderr); code != 0 {
			t.Fatalf("issue: exit %d, stderr %q", code, stderr.String())
		}
		info, err := os.Stat(out)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("the credential file: %v, %v", info.Mode(), err)
		}
		credential := string(readFile(t, out))
		if !strings.HasSuffix(credential, "~") || strings.Contains(stderr.String(), credential[:40]) {
			t.Fatalf("credential %q, stderr %q", credential, stderr.String())
		}
		if _, err := sdjwt.Inspect(credential, now); err != nil {
			t.Fatalf("a holder refuses it: %v", err)
		}
		vp, err := sdjwtfixture.Present(t.Context(), credential, holder, DefaultNonce, DefaultAud, now)
		if err != nil {
			t.Fatal(err)
		}
		p, err := sdjwt.Parse(vp)
		if err != nil {
			t.Fatal(err)
		}
		v, err := sdjwt.Verify(p, trusted, map[string]bool{VCT: true, "https://facis.example/credentials/operator": true},
			sdjwt.Expect{Nonce: DefaultNonce, Audience: DefaultAud, Now: now})
		if err != nil {
			t.Fatalf("the verifier refuses it: %v", err)
		}
		if bound, err := v.Holder.PublicKey(); err != nil || !bound.Equal(&holder.PublicKey) {
			t.Errorf("cnf %+v is not the given key: %v", v.Holder, err)
		}
		return v
	}

	v := issueTo("--entitlement", "write")
	if v.Issuer != Issuer || v.Kid != IssuerKid || v.VCT != VCT || !strings.HasPrefix(v.JTI, "urn:uuid:") ||
		v.Status == nil || *v.Status != (sdjwt.StatusRef{URI: "https://status.zone-b.test/lists/participant.jwt", Index: 7}) ||
		!v.NotBefore.Equal(now) || !v.ExpiresAt.Equal(now.Add(24*time.Hour)) {
		t.Errorf("credential %+v", v)
	}
	if string(v.Claims["role"]) != `"participant-operator"` || string(v.Claims["entitlement"]) != `"write"` {
		t.Errorf("claims %s", v.Claims)
	}
	first := v.JTI
	v = issueTo("--vct", "https://facis.example/credentials/operator")
	if v.VCT != "https://facis.example/credentials/operator" || v.Claims["entitlement"] != nil || v.JTI == first {
		t.Errorf("a second credential without an entitlement: %+v", v)
	}
	if h := headerOf(t, strings.SplitN(string(readFile(t, out)), "~", 2)[0]); h["jwk"] != nil {
		t.Errorf("a header jwk without --header-jwk: %v", h)
	}
	issueTo("--header-jwk")
	h := headerOf(t, strings.SplitN(string(readFile(t, out)), "~", 2)[0])
	if h["kid"] != IssuerKid || !sameJWK(t, h["jwk"], &sdjwtfixture.TestIssuerKey().PublicKey) {
		t.Errorf("with --header-jwk the header is %v, not the kid with the issuer's public key", h)
	}
}

// With --header-jwk, regenerate writes the issuer's public key beside the kid in every status
// list's header; without it, in none.
func TestRegenerateHeaderJWK(t *testing.T) {
	for _, with := range []bool{false, true} {
		dir := t.TempDir()
		args := []string{"regenerate", "--out", dir, "--status-uri", "http://status.test/lists/a.jwt"}
		if with {
			args = append(args, "--header-jwk")
		}
		var stderr bytes.Buffer
		if code := run(args, &stderr); code != 0 {
			t.Fatalf("regenerate %v: exit %d, %s", with, code, stderr.String())
		}
		for _, name := range statusLists {
			h := headerOf(t, strings.TrimSpace(string(readFile(t, filepath.Join(dir, "status-lists", name+".jwt")))))
			if with != (h["jwk"] != nil) || h["kid"] != IssuerKid {
				t.Errorf("--header-jwk %v: list %s header %v", with, name, h)
			}
			if with && !sameJWK(t, h["jwk"], &sdjwtfixture.TestIssuerKey().PublicKey) {
				t.Errorf("list %s: the header jwk is not the issuer's public key", name)
			}
			now, _ := time.Parse(time.RFC3339, DefaultNow)
			trusted := if03.Issuers{Issuer: {IssuerKid: &sdjwtfixture.TestIssuerKey().PublicKey}}
			if _, err := statuslist.Parse(strings.TrimSpace(string(readFile(t, filepath.Join(dir, "status-lists", name+".jwt")))),
				trusted, Issuer, "http://status.test/lists/a.jwt", now); (err != nil) != (name == "expired") {
				t.Errorf("list %s read by the verifier: %v", name, err)
			}
		}
	}
}

func headerOf(t *testing.T, jws string) map[string]any {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.SplitN(jws, ".", 2)[0])
	if err != nil {
		t.Fatal(err)
	}
	var h map[string]any
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	return h
}

func sameJWK(t *testing.T, v any, want *ecdsa.PublicKey) bool {
	t.Helper()
	raw, _ := json.Marshal(v)
	var k jose.JWK
	if err := json.Unmarshal(raw, &k); err != nil {
		return false
	}
	var members map[string]any
	_ = json.Unmarshal(raw, &members)
	pub, err := k.PublicKey()
	return err == nil && pub.Equal(want) && members["d"] == nil
}

func TestIssueRefusesWhatItCannotBind(t *testing.T) {
	dir := t.TempDir()
	holder, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	jwk := jose.PublicJWK(&holder.PublicKey)
	d, err := holder.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	secret := jose.B64(d)
	write := func(name string, v any) string {
		raw, _ := json.Marshal(v)
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	public := write("public.jwk", jwk)
	private := write("private.jwk", map[string]string{"kty": "EC", "crv": "P-256", "x": jwk.X, "y": jwk.Y, "d": secret})
	x, _ := p384.PublicKey.Bytes()
	other := write("p384.jwk", map[string]string{"kty": "EC", "crv": "P-384", "x": jose.B64(x[1:49]), "y": jose.B64(x[49:])})
	notJSON := write("garbage.jwk", "not a jwk")
	out := filepath.Join(dir, "credential")
	flags := func(jwkFile string, extra ...string) []string {
		return append([]string{"issue", "--holder-jwk", jwkFile, "--out", out, "--role", "participant-operator",
			"--status-uri", "https://status.zone-b.test/lists/participant.jwt"}, extra...)
	}
	var stderr bytes.Buffer
	for name, args := range map[string][]string{
		"a private JWK":                 flags(private),
		"a P-384 JWK":                   flags(other),
		"not a JWK":                     flags(notJSON),
		"no JWK file":                   flags(filepath.Join(dir, "absent")),
		"no --holder-jwk":               {"issue", "--out", out, "--role", "r", "--status-uri", "https://s.test/l.jwt"},
		"no --out":                      {"issue", "--holder-jwk", public, "--role", "r", "--status-uri", "https://s.test/l.jwt"},
		"no --role":                     {"issue", "--holder-jwk", public, "--out", out, "--status-uri", "https://s.test/l.jwt"},
		"no --status-uri":               {"issue", "--holder-jwk", public, "--out", out, "--role", "r"},
		"relative status uri":           flags(public, "--status-uri", "lists/1.jwt"),
		"negative status index":         flags(public, "--status-index", "-1"),
		"no validity":                   flags(public, "--valid-for", "0s"),
		"under a second":                flags(public, "--valid-for", "500ms"),
		"an index beyond a status list": flags(public, "--status-index", "3000000000"),
		"a status uri over 2048 chars":  flags(public, "--status-uri", "https://status.zone-b.test/"+strings.Repeat("l", 2048)),
		"a status uri not http(s)":      flags(public, "--status-uri", "ftp://status.zone-b.test/l.jwt"),
		"a status uri with user info":   flags(public, "--status-uri", "https://u:p@status.zone-b.test/l.jwt"),
		"already expired":               flags(public, "--now", "2020-01-01T00:00:00Z", "--valid-for", "24h"),
		"now at the epoch":              flags(public, "--now", "1970-01-01T00:00:00Z"),
		"past the year 9999":            flags(public, "--now", "9999-12-31T23:59:59Z"),
		"bad now":                       flags(public, "--now", "today"),
		"role with whitespace":          flags(public, "--role", " r"),
		"empty vct":                     flags(public, "--vct", ""),
		"an argument left over":         flags(public, "extra"),
		"unknown flag":                  flags(public, "--holder-key", public),
	} {
		stderr.Reset()
		if code := run(args, &stderr); code != 2 {
			t.Errorf("%s: exit %d, stderr %q", name, code, stderr.String())
		}
		if strings.Contains(stderr.String(), secret) || strings.Contains(stderr.String(), jwk.X) {
			t.Errorf("%s: stderr repeats the JWK: %q", name, stderr.String())
		}
		if _, err := os.Stat(out); err == nil {
			t.Fatalf("%s: a credential was written", name)
		}
	}
	// The base every refusal above changes one thing of: it is written.
	stderr.Reset()
	if code := run(flags(public), &stderr); code != 0 {
		t.Fatalf("the base: exit %d, %q", code, stderr.String())
	}
	if err := os.Remove(out); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	if code := run(flags(private), &stderr); code != 2 || !strings.Contains(stderr.String(), "private key (d)") {
		t.Errorf("the private JWK's refusal does not say why: %q", stderr.String())
	}
	if code := run([]string{"issue", "-h"}, &stderr); code != 0 {
		t.Errorf("issue -h: exit %d", code)
	}
}

func TestStatusHandler(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "clear.jwt"), []byte("a.b.c\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	h := statusHandler(dir, &stderr)
	get := func(method, path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		return rec
	}
	if rec := get(http.MethodGet, "/clear.jwt"); rec.Code != http.StatusOK || rec.Body.String() != "a.b.c\n" ||
		rec.Header().Get("Content-Type") != statuslist.MediaType || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("clear.jwt: %d %q %v", rec.Code, rec.Body.String(), rec.Header())
	}
	for _, path := range []string{"/missing.jwt", "/clear.txt", "/clear.jwt/", "/../clear.jwt", "/a/clear.jwt", "/", "/..%2fclear.jwt"} {
		if rec := get(http.MethodGet, path); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s: %d", path, rec.Code)
		}
	}
	if rec := get(http.MethodPost, "/clear.jwt"); rec.Code != http.StatusNotFound {
		t.Errorf("POST: %d", rec.Code)
	}
	// One line per request, the path quoted so a crafted path cannot forge a line.
	stderr.Reset()
	get(http.MethodGet, "/x%0aforged.jwt")
	if lines := strings.Count(stderr.String(), "\n"); lines != 1 || !strings.Contains(stderr.String(), `"/x\nforged.jwt" 404`) {
		t.Errorf("log: %q", stderr.String())
	}
}

// TestServe_StartsAndStops: the server loop binds, reports, and leaves on a cancelled context.
func TestServe_StartsAndStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var stderr bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- serve(ctx, t.TempDir(), "127.0.0.1:0", &stderr) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	if code := <-done; code != 0 || !strings.Contains(stderr.String(), "serving") || !strings.Contains(stderr.String(), "stopped") {
		t.Errorf("serve: exit %d, stderr %q", code, stderr.String())
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return data
}

// payloadOf is a JWT's decoded payload: what is compared when only the signature may differ.
func payloadOf(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", token)
	}
	payload, err := jose.DecodeB64(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	return string(payload)
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

func read(t *testing.T, path string, v any) {
	t.Helper()
	if err := json.Unmarshal(readFile(t, path), v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

// stripSignatures blanks what legitimately changes between regenerations: the signature of every
// JWT in the presentation, and the key binding's sd_hash, which covers the issuer signature.
func stripSignatures(vp string) string {
	parts := strings.Split(vp, "~")
	for i, part := range parts {
		dots := strings.Split(part, ".")
		if len(dots) != 3 {
			continue
		}
		dots[2] = ""
		if i == len(parts)-1 { // the key binding
			payload, err := jose.DecodeB64(dots[1])
			if err == nil {
				var m map[string]json.RawMessage
				if json.Unmarshal(payload, &m) == nil {
					delete(m, "sd_hash")
					canon, _ := json.Marshal(m)
					dots[1] = jose.B64(canon)
				}
			}
		}
		parts[i] = strings.Join(dots, ".")
	}
	return strings.Join(parts, "~")
}

// --out is replaced through a rename: a symlink there is not followed, and its target keeps its
// content and mode; nothing is left beside the credential.
func TestIssueReplacesTheOutputFileAndNeverFollowsALink(t *testing.T) {
	dir := t.TempDir()
	holder, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	raw, _ := json.Marshal(jose.PublicJWK(&holder.PublicKey))
	jwkFile := filepath.Join(dir, "holder.jwk")
	if err := os.WriteFile(jwkFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("keep me"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "credential")
	if err := os.Symlink(target, out); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if code := run([]string{"issue", "--holder-jwk", jwkFile, "--out", out, "--role", "r",
		"--status-uri", "https://status.zone-b.test/lists/participant.jwt"}, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "keep me" {
		t.Errorf("the link's target changed: %q %v", b, err)
	}
	if info, err := os.Stat(target); err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("the link's target mode changed: %v", err)
	}
	info, err := os.Lstat(out)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("--out is %v, %v; want a regular file, mode 0600", info, err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 3 {
		t.Errorf("files left in the directory: %d, want holder.jwk, target and credential", len(entries))
	}
}
