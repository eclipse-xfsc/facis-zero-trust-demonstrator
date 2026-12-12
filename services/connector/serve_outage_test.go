package main

import (
	"bytes"
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/connector/internal/dpoptest"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/connector/internal/oauth2provider"
)

// fakeOpenBao answers what the connector asks of OpenBao: its health, the pinned key's public half
// (transit/keys/connector-at, version 1) and transit signatures with an in-process P-256 key. With
// hangs set a signature never comes back: the handler waits until the caller gives up.
type fakeOpenBao struct {
	key   *ecdsa.PrivateKey
	hangs atomic.Bool
	signs atomic.Int64
}

func (f *fakeOpenBao) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reply := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/sys/health":
		reply(map[string]bool{"initialized": true, "sealed": false})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/transit/keys/connector-at":
		der, _ := x509.MarshalPKIXPublicKey(&f.key.PublicKey)
		public := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
		reply(map[string]any{"data": map[string]any{"type": "ecdsa-p256", "exportable": false, "allow_plaintext_backup": false,
			"latest_version": 1, "keys": map[string]any{"1": map[string]string{"public_key": public}}}})
	case r.Method == http.MethodPost && r.URL.Path == "/v1/transit/sign/connector-at":
		f.signs.Add(1)
		var body struct {
			Input string `json:"input"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if f.hangs.Load() {
			// The body is read, so the server notices the caller hanging up and ends the context.
			<-r.Context().Done()
			return
		}
		input, err := base64.StdEncoding.DecodeString(body.Input)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		digest := sha256.Sum256(input)
		sr, ss, err := ecdsa.Sign(rand.Reader, f.key, digest[:])
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		signature := append(sr.FillBytes(make([]byte, 32)), ss.FillBytes(make([]byte, 32))...)
		reply(map[string]any{"data": map[string]string{"signature": "vault:v1:" + base64.RawURLEncoding.EncodeToString(signature)}})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// cuttable is a TCP proxy to target that can be cut, closing its listener and every connection
// through it, and restored on the same address: a dependency partitioned from the connector and
// back again, while the dependency itself and the connector's process stay as they are.
type cuttable struct {
	t      *testing.T
	target string
	addr   string

	mu    sync.Mutex
	ln    net.Listener
	conns []net.Conn
}

func newCuttable(t *testing.T, target string) *cuttable {
	t.Helper()
	c := &cuttable{t: t, target: target}
	c.listen("127.0.0.1:0")
	t.Cleanup(c.cut)
	return c
}

func (c *cuttable) listen(addr string) {
	c.t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		c.t.Fatal(err)
	}
	c.mu.Lock()
	c.ln, c.addr = ln, ln.Addr().String()
	c.mu.Unlock()
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", c.target)
			if err != nil {
				_ = in.Close()
				continue
			}
			c.mu.Lock()
			if c.ln != ln {
				c.mu.Unlock()
				_, _ = in.Close(), out.Close()
				return
			}
			c.conns = append(c.conns, in, out)
			c.mu.Unlock()
			go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
			go func() { _, _ = io.Copy(in, out); _ = in.Close() }()
		}
	}()
}

func (c *cuttable) cut() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ln != nil {
		_ = c.ln.Close()
		c.ln = nil
	}
	for _, conn := range c.conns {
		_ = conn.Close()
	}
	c.conns = nil
}

func (c *cuttable) restore() { c.listen(c.addr) }

// The connector fails closed when PostgreSQL or OpenBao is lost after it started, and recovers
// without a restart when the dependency comes back. While PostgreSQL is cut, readiness names it; a
// token request and a challenge request are refused 401 invalid_client (the client cannot be read,
// which the library answers as a failed client authentication), a registration 500 server_error,
// and connector register exits 1 refused its registrar token, with no token, challenge or client
// row written. While OpenBao is cut, readiness names it and the signing key; a token request is
// refused 500 server_error (TOK-SERVER-ERROR) with no token and no token row, and connector register
// exits 3 on that answer; a token request whose signature never comes back is cut by the request
// deadline and refused the same way. Each time the same process is ready again once the dependency
// is back and issues a token. scripts/verify-connector runs the token request, connector register
// and the recovery on kind.
func TestServeFailsClosedWhenADependencyIsLostAfterStart(t *testing.T) {
	dsn, pool := connectorDatabase(t)
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	// The proxy dials the database's own address; a URL without a port means PostgreSQL's.
	pg := newCuttable(t, net.JoinHostPort(u.Hostname(), cmp.Or(u.Port(), "5432")))
	u.Host = pg.addr
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeOpenBao{key: key}
	baoServer := httptest.NewServer(fake)
	t.Cleanup(baoServer.Close)
	bao := newCuttable(t, strings.TrimPrefix(baoServer.URL, "http://"))

	apiAddr := freeAddr(t)
	endpoint := "http://" + apiAddr + "/oauth2/register"
	_, jwk := testJWK(t, "verifier-key-1")
	r := start(t, append(baseArgs(t, u.String(), "http://"+bao.addr), "--addr", apiAddr,
		"--registration-endpoint", endpoint, "--registrar-audiences", endpoint+","+resourceAudience,
		"--vp-trusted-issuers-file", writeFile(t, "issuers.json", `{"`+vpIssuer+`":{"keys":[`+jwk+`]}}`),
		"--vp-scope-map-file", writeFile(t, "scopes.json", `[{"role":"operator","scopes":["`+vpScope+`"]}]`),
		"--registrar-delegable-scopes", vpScope))
	// A check that stops the test early still stops serve, whose SIGTERM handler would otherwise
	// stay registered for the rest of the package. A serve that has returned by itself has none:
	// the signal would then end the test binary.
	stopped := false
	t.Cleanup(func() {
		if !stopped && !r.returned.Load() {
			_ = r.stop(t)
		}
	})
	waitFor(t, r, `"ready":true`)

	var proofs []string
	registrarKey := dpoptest.NewKey(t)
	registrarScope := oauth2provider.RegistrationScope + " " + scope
	registrarToken := token(t, &proofs, apiAddr, "registrar", canaryRegistrarSecret, registrarKey, registrarScope, endpoint+" "+resourceAudience)
	// A client of the verified-presentation grant, for the challenge endpoint.
	credentials := filepath.Join(t.TempDir(), "vp.json")
	var registerOut bytes.Buffer
	if code := run([]string{"register", "--connector", "http://" + apiAddr, "--registrar-id", "registrar",
		"--registrar-secret-file", writeFile(t, "registrar-secret", canaryRegistrarSecret), "--client-name", "vp participant",
		"--scope", vpScope, "--audience", resourceAudience, "--grant-types", oauth2provider.VerifiedPresentationGrantType,
		"--delegable-scopes", vpScope, "--out", credentials}, &registerOut, &registerOut); code != exitOK {
		t.Fatalf("registering a client of the grant: exit %d\n%s", code, registerOut.String())
	}
	var vpClient struct {
		ID     string `json:"client_id"`
		Secret string `json:"client_secret"`
	}
	if raw, err := os.ReadFile(credentials); err != nil || json.Unmarshal(raw, &vpClient) != nil {
		t.Fatalf("credentials: %v", err)
	}

	count := func(table string) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM `+table).Scan(&n); err != nil {
			t.Fatalf("reading %s: %v", table, err)
		}
		return n
	}
	// refusedToken asks for a token as the registrar and wants status and reason with no token in
	// the answer and no token row written.
	refusedToken := func(name, rid string, status int, reason oauth2provider.Code) {
		t.Helper()
		before := count("oauth2_token")
		resp, body := tokenCall(t, &proofs, apiAddr, rid, "registrar", canaryRegistrarSecret, dpoptest.NewKey(t), registrarScope, resourceAudience)
		var answer map[string]any
		_ = json.Unmarshal(body, &answer)
		if resp.StatusCode != status || answer[oauth2provider.ReasonField] != string(reason) || answer["access_token"] != nil {
			t.Errorf("%s: token %d %s, want %d with reason %s and no token", name, resp.StatusCode, body, status, reason)
		}
		if n := count("oauth2_token"); n != before {
			t.Errorf("%s: %d token rows written", name, n-before)
		}
	}
	// refusedRegistration registers a client with the registrar's token and wants status and reason
	// with no credentials in the answer and no client row written.
	refusedRegistration := func(name, rid string, status int, reason oauth2provider.Code) {
		t.Helper()
		before := count("oauth2_client")
		metadata, _ := json.Marshal(map[string]any{"client_name": name, "grant_types": []string{"client_credentials"},
			"token_endpoint_auth_method": "client_secret_basic", "scope": scope,
			"dpop_bound_access_tokens": true, "audience": []string{resourceAudience}})
		resp, body := dpopCall(t, &proofs, func(nonce string) (*http.Request, string) {
			req, _ := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(metadata))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Request-Id", rid)
			req.Header.Set("Authorization", "DPoP "+registrarToken)
			return req, dpoptest.Mint(t, registrarKey, dpoptest.Proof{Method: http.MethodPost, URL: endpoint, AccessToken: registrarToken, Nonce: nonce})
		})
		var answer map[string]any
		_ = json.Unmarshal(body, &answer)
		if resp.StatusCode != status || answer[oauth2provider.ReasonField] != string(reason) || answer["client_secret"] != nil {
			t.Errorf("%s: registration %d %s, want %d with reason %s and no credentials", name, resp.StatusCode, body, status, reason)
		}
		if n := count("oauth2_client"); n != before {
			t.Errorf("%s: %d client rows written", name, n-before)
		}
	}
	// refusedChallenge asks for a challenge as the client of the grant and wants status and reason
	// with no challenge in the answer and no challenge row written.
	refusedChallenge := func(name, rid string, status int, reason oauth2provider.Code) {
		t.Helper()
		before := count("oauth2_challenge")
		req, _ := http.NewRequest(http.MethodPost, "http://"+apiAddr+"/oauth2/challenge", strings.NewReader(url.Values{"audience": {resourceAudience}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Request-Id", rid)
		req.SetBasicAuth(url.QueryEscape(vpClient.ID), url.QueryEscape(vpClient.Secret))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var answer map[string]any
		_ = json.Unmarshal(body, &answer)
		if resp.StatusCode != status || answer[oauth2provider.ReasonField] != string(reason) || answer["challenge"] != nil {
			t.Errorf("%s: challenge %d %s, want %d with reason %s and no challenge", name, resp.StatusCode, body, status, reason)
		}
		if n := count("oauth2_challenge"); n != before {
			t.Errorf("%s: %d challenge rows written", name, n-before)
		}
	}
	// refusedRegister runs connector register, as the kind proof does, and wants it refused at its
	// registrar token with exit code and line, and no client row written.
	refusedRegister := func(name string, exit int, line string) {
		t.Helper()
		before := count("oauth2_client")
		var output bytes.Buffer
		code := run([]string{"register", "--connector", "http://" + apiAddr, "--registrar-id", "registrar",
			"--registrar-secret-file", writeFile(t, "registrar-secret", canaryRegistrarSecret), "--client-name", name,
			"--scope", scope, "--audience", resourceAudience, "--out", filepath.Join(t.TempDir(), "credentials.json")}, &output, &output)
		if code != exit || !strings.Contains(output.String(), line) {
			t.Errorf("%s: connector register exit %d: %s; want exit %d with %q", name, code, output.String(), exit, line)
		}
		if n := count("oauth2_client"); n != before {
			t.Errorf("%s: %d client rows written", name, n-before)
		}
	}
	// recovered wants the same process ready again and issuing a token.
	recovered := func(name string) {
		t.Helper()
		waitFor(t, r, `"ready":true`)
		before := count("oauth2_token")
		if resp, body := tokenCall(t, &proofs, apiAddr, name+"-back", "registrar", canaryRegistrarSecret, dpoptest.NewKey(t), registrarScope, resourceAudience); resp.StatusCode != http.StatusOK {
			t.Errorf("%s back: token %d %s", name, resp.StatusCode, body)
		}
		if n := count("oauth2_token"); n != before+1 {
			t.Errorf("%s back: %d token rows written, want 1", name, n-before)
		}
		select {
		case code := <-r.exit:
			t.Fatalf("%s: serve exited with %d", name, code)
		default:
		}
	}

	pg.cut()
	body := waitFor(t, r, `"postgres":"unreachable"`)
	if !strings.Contains(body, `"ready":false`) || !strings.Contains(body, `"openbao":"ok"`) || !strings.Contains(body, `"signing_key":"ok"`) {
		t.Errorf("readyz without PostgreSQL: %s", body)
	}
	refusedToken("PostgreSQL cut", "postgres-down", http.StatusUnauthorized, oauth2provider.CodeInvalidClient)
	refusedChallenge("PostgreSQL cut", "postgres-down-challenge", http.StatusUnauthorized, oauth2provider.CodeInvalidClient)
	refusedRegistration("PostgreSQL cut", "postgres-down-registration", http.StatusInternalServerError, oauth2provider.CodeServerError)
	refusedRegister("PostgreSQL cut", exitRefused, "registrar token refused: invalid_client (401)")
	pg.restore()
	recovered("postgres")

	bao.cut()
	body = waitFor(t, r, `"openbao":"unreachable"`)
	if !strings.Contains(body, `"ready":false`) || !strings.Contains(body, `"signing_key":"unreachable"`) || !strings.Contains(body, `"postgres":"ok"`) {
		t.Errorf("readyz without OpenBao: %s", body)
	}
	refusedToken("OpenBao cut", "openbao-down", http.StatusInternalServerError, oauth2provider.CodeServerError)
	refusedRegister("OpenBao cut", exitUnreachable, "registrar token: connectorclient: server error from the peer (500)")
	bao.restore()
	recovered("openbao")

	fake.hangs.Store(true)
	signs := fake.signs.Load()
	started := time.Now()
	refusedToken("OpenBao hangs", "openbao-hangs", http.StatusInternalServerError, oauth2provider.CodeServerError)
	if took := time.Since(started); took > requestTimeout+3*time.Second || fake.signs.Load() == signs {
		t.Errorf("a hanging signature: answered after %s, %d signature requests", took, fake.signs.Load()-signs)
	}
	fake.hangs.Store(false)
	recovered("signer")

	stopped = true
	if code := r.stop(t); code != exitOK {
		t.Errorf("exit %d after SIGTERM", code)
	}
	// Every refusal left its request record, under the caller's request id, with the status it was
	// answered.
	logs := r.out.String() + r.errOut.String()
	statuses := map[string]int{}
	for _, line := range strings.Split(logs, "\n") {
		var record struct {
			Msg           string `json:"msg"`
			CorrelationID string `json:"correlation_id"`
			Status        int    `json:"status"`
		}
		if json.Unmarshal([]byte(line), &record) == nil && record.Msg == "request" {
			statuses[record.CorrelationID] = record.Status
		}
	}
	for rid, status := range map[string]int{"postgres-down": http.StatusUnauthorized, "postgres-down-challenge": http.StatusUnauthorized,
		"postgres-down-registration": http.StatusInternalServerError, "openbao-down": http.StatusInternalServerError,
		"openbao-hangs": http.StatusInternalServerError} {
		if statuses[rid] != status {
			t.Errorf("request record of %s: status %d, want %d", rid, statuses[rid], status)
		}
	}
	noCanary(t, logs, map[string]string{"registrar secret": canaryRegistrarSecret, "registrar token": registrarToken})
}
