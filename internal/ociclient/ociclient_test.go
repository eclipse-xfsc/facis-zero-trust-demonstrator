package ociclient

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// fakeNet serves named hosts from in-process TLS servers. Certificates are not verified: the tests
// are about the client's protocol decisions, not about TLS.
type fakeNet struct {
	addrs map[string]string // host:443 -> listener address
}

func (f *fakeNet) client() *http.Client {
	dialer := &net.Dialer{}
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if real, ok := f.addrs[addr]; ok {
				addr = real
			}
			return dialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test servers only
	}}
}

func (f *fakeNet) serve(t *testing.T, host string, h http.HandlerFunc) {
	t.Helper()
	ts := httptest.NewTLSServer(h)
	t.Cleanup(ts.Close)
	f.addrs[host+":443"] = ts.Listener.Addr().String()
}

func newNet() *fakeNet { return &fakeNet{addrs: map[string]string{}} }

func TestManifestAndBlobVerified(t *testing.T) {
	manifest := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}`)
	blob := []byte("layer content")
	n := newNet()
	n.serve(t, "registry.test", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/team/app/manifests/" + digestOf(manifest), "/v2/team/app/manifests/v1":
			w.Header().Set("Content-Type", MediaTypeOCIManifest)
			_, _ = w.Write(manifest)
		case "/v2/team/app/blobs/" + digestOf(blob):
			_, _ = w.Write(blob)
		case "/v2/team/app/blobs/" + digestOf([]byte("other")):
			_, _ = w.Write(blob) // lies about its content
		default:
			http.NotFound(w, r)
		}
	})
	c := New(Options{HTTPClient: n.client()})
	ctx := context.Background()

	m, err := c.ManifestByDigest(ctx, "registry.test", "team/app", digestOf(manifest))
	if err != nil || m.MediaType != MediaTypeOCIManifest || m.Digest != digestOf(manifest) {
		t.Fatalf("ManifestByDigest = %+v, %v", m, err)
	}
	if m, err := c.ManifestByTag(ctx, "registry.test", "team/app", "v1"); err != nil || m.Digest != digestOf(manifest) {
		t.Fatalf("ManifestByTag = %+v, %v", m, err)
	}
	if b, err := c.Blob(ctx, "registry.test", "team/app", digestOf(blob)); err != nil || string(b) != string(blob) {
		t.Fatalf("Blob = %q, %v", b, err)
	}
	if _, err := c.Blob(ctx, "registry.test", "team/app", digestOf([]byte("other"))); !errors.Is(err, ErrDigestMismatch) {
		t.Errorf("lying blob: err = %v, want ErrDigestMismatch", err)
	}
	if _, err := c.ManifestByDigest(ctx, "registry.test", "team/app", digestOf([]byte("absent"))); !errors.Is(err, ErrNotFound) {
		t.Errorf("absent manifest: err = %v, want ErrNotFound", err)
	}
}

func TestManifestDigestMismatch(t *testing.T) {
	n := newNet()
	n.serve(t, "registry.test", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"schemaVersion":2}`)) })
	c := New(Options{HTTPClient: n.client()})
	_, err := c.ManifestByDigest(context.Background(), "registry.test", "app", digestOf([]byte("expected")))
	if !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("err = %v, want ErrDigestMismatch", err)
	}
}

func TestBounds(t *testing.T) {
	big := strings.Repeat("x", 2048)
	n := newNet()
	n.serve(t, "registry.test", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/blobs/") {
			w.Header().Set("Content-Length", "2048")
		} else {
			w.(http.Flusher).Flush() // chunked: no Content-Length, the reader must stop by itself
		}
		_, _ = w.Write([]byte(big))
	})
	c := New(Options{HTTPClient: n.client(), MaxManifestBytes: 1024, MaxBlobBytes: 1024})
	ctx := context.Background()
	if _, err := c.ManifestByTag(ctx, "registry.test", "app", "v1"); !errors.Is(err, ErrTooLarge) {
		t.Errorf("manifest: err = %v, want ErrTooLarge", err)
	}
	if _, err := c.Blob(ctx, "registry.test", "app", digestOf([]byte(big))); !errors.Is(err, ErrTooLarge) {
		t.Errorf("blob: err = %v, want ErrTooLarge", err)
	}
}

func TestInputValidation(t *testing.T) {
	c := New(Options{})
	ctx := context.Background()
	cases := []struct{ registry, repo, ref string }{
		{"registry.test", "app", "sha256:short"},
		{"registry.test", "App/Upper", "v1"},
		{"registry.test", "../escape", "v1"},
		{"user@registry.test", "app", "v1"},
		{"registry.test/path", "app", "v1"},
		{"registry.test", "app", "bad tag"},
	}
	for _, tc := range cases {
		if _, err := c.ManifestByTag(ctx, tc.registry, tc.repo, tc.ref); err == nil {
			t.Errorf("%+v: accepted", tc)
		}
	}
	if _, err := c.ManifestByDigest(ctx, "registry.test", "app", "sha256:"+strings.Repeat("A", 64)); err == nil {
		t.Error("upper-case digest accepted")
	}
}

func TestBearerChallenge(t *testing.T) {
	var tokenQuery, tokenAuth string
	n := newNet()
	n.serve(t, "registry.test", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			tokenQuery, tokenAuth = r.URL.RawQuery, r.Header.Get("Authorization")
			_, _ = w.Write([]byte(`{"token":"t0k"}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer t0k" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="https://registry.test/token",service="registry.test",scope="repository:team/app:pull"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"schemaVersion":2}`))
	})
	c := New(Options{HTTPClient: n.client(), Credentials: map[string]Credential{"registry.test": {"user", "secret"}}})
	if _, err := c.ManifestByTag(context.Background(), "registry.test", "team/app", "v1"); err != nil {
		t.Fatalf("ManifestByTag: %v", err)
	}
	if !strings.Contains(tokenQuery, "scope=repository%3Ateam%2Fapp%3Apull") || !strings.Contains(tokenQuery, "service=registry.test") {
		t.Errorf("token query = %q", tokenQuery)
	}
	if !strings.HasPrefix(tokenAuth, "Basic ") {
		t.Errorf("token request without the registry's credentials: %q", tokenAuth)
	}
}

func TestTokenCacheBounded(t *testing.T) {
	n := newNet()
	n.serve(t, "registry.test", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = fmt.Fprintf(w, `{"token":%q}`, r.URL.Query().Get("scope"))
			return
		}
		if r.Header.Get("Authorization") == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="https://registry.test/token"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	c := New(Options{HTTPClient: n.client()})
	for i := 0; i < maxTokens+10; i++ {
		_, _ = c.ManifestByTag(context.Background(), "registry.test", fmt.Sprintf("app%d", i), "v1")
	}
	if len(c.tokens) > maxTokens {
		t.Errorf("token cache holds %d tokens, cap %d", len(c.tokens), maxTokens)
	}
}

func TestConcurrentLoginsSurviveEviction(t *testing.T) {
	// Many scopes past the cap, logging in at once: a cache reset by one request must not take away
	// the token another request has just fetched for its retry.
	n := newNet()
	n.serve(t, "registry.test", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = fmt.Fprintf(w, `{"token":%q}`, r.URL.Query().Get("scope"))
			return
		}
		repo := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v2/"), "/manifests/v1")
		if r.Header.Get("Authorization") != "Bearer repository:"+repo+":pull" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="https://registry.test/token"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{}`))
	})
	c := New(Options{HTTPClient: n.client()})
	var wg sync.WaitGroup
	errs := make(chan error, 8*maxTokens)
	next := make(chan int)
	for w := 0; w < 32; w++ { // bounded, so the test server's accept backlog is not the failure
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				if _, err := c.ManifestByTag(context.Background(), "registry.test", fmt.Sprintf("app%d", i), "v1"); err != nil {
					errs <- err
				}
			}
		}()
	}
	for i := 0; i < 8*maxTokens; i++ {
		next <- i
	}
	close(next)
	wg.Wait()
	close(errs)
	if err, failed := <-errs; failed {
		t.Errorf("%d logins failed, first: %v", len(errs)+1, err)
	}
}

func TestOversizedTokenRefused(t *testing.T) {
	n := newNet()
	n.serve(t, "registry.test", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = fmt.Fprintf(w, `{"token":%q}`, strings.Repeat("x", maxTokenBytes+1))
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="https://registry.test/token"`)
		w.WriteHeader(http.StatusUnauthorized)
	})
	c := New(Options{HTTPClient: n.client()})
	if _, err := c.ManifestByTag(context.Background(), "registry.test", "app", "v1"); err == nil || len(c.tokens) != 0 {
		t.Errorf("oversized token: err = %v, cached %d", err, len(c.tokens))
	}
}

// A token is asked of the registry itself and of nobody it names: neither a realm on another host nor a
// redirect of the token request is followed, not even to a host listed for the registry's blobs.
func TestTokenIssuerIsTheRegistry(t *testing.T) {
	for name, tc := range map[string]struct{ realm, refusal string }{
		"realm on another host":            {"https://auth.test/token", "token realm on another host"},
		"realm on an internal address":     {"https://10.0.0.1/token", "token realm on another host"},
		"realm on another port":            {"https://registry.test:8443/token", "token realm on another host"},
		"realm on a subdomain":             {"https://auth.registry.test/token", "token realm on another host"},
		"realm with the registry as user":  {"https://registry.test@auth.test/token", "token realm on another host"},
		"realm with user information":      {"https://user:pw@registry.test/token", "token realm with user information"},
		"token redirected to another host": {"https://registry.test/moved", "redirect to another host"},
	} {
		t.Run(name, func(t *testing.T) {
			asked := false
			n := newNet()
			for _, host := range []string{"auth.test", "auth.registry.test", "10.0.0.1"} {
				n.serve(t, host, func(w http.ResponseWriter, _ *http.Request) {
					asked = true
					_, _ = w.Write([]byte(`{"token":"t0k"}`))
				})
			}
			n.serve(t, "registry.test", func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/moved" {
					http.Redirect(w, r, "https://auth.test/token", http.StatusTemporaryRedirect)
					return
				}
				if r.Header.Get("Authorization") == "Bearer t0k" {
					t.Error("a token of another issuer reached the registry")
				}
				w.Header().Set("WWW-Authenticate", `Bearer realm="`+tc.realm+`"`)
				w.WriteHeader(http.StatusUnauthorized)
			})
			c := New(Options{HTTPClient: n.client(), Credentials: map[string]Credential{"registry.test": {"user", "secret"}},
				RedirectHosts: map[string][]string{"registry.test": {"auth.test"}}})
			_, err := c.ManifestByTag(context.Background(), "registry.test", "app", "v1")
			if err == nil || !strings.Contains(err.Error(), tc.refusal) {
				t.Errorf("err = %v, want %q", err, tc.refusal)
			}
			if err != nil && strings.Contains(strings.ReplaceAll(err.Error(), "ociclient: registry.test: ", ""), "test") || strings.Contains(fmt.Sprint(err), "10.0.0.1") {
				t.Errorf("the realm received is in the error: %v", err)
			}
			if asked {
				t.Error("the other host was asked")
			}
		})
	}
}

func TestPlainTextRealmRefused(t *testing.T) {
	n := newNet()
	n.serve(t, "registry.test", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="http://registry.test/token"`)
		w.WriteHeader(http.StatusUnauthorized)
	})
	c := New(Options{HTTPClient: n.client(), Credentials: map[string]Credential{"registry.test": {"user", "secret"}}})
	_, err := c.ManifestByTag(context.Background(), "registry.test", "app", "v1")
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("err = %v, want refusal of a plain-text realm", err)
	}
}

func TestRedirects(t *testing.T) {
	blob := []byte("layer")
	sub := []byte("subdomain layer")
	var cdnAuth, subAuth string
	n := newNet()
	n.serve(t, "cdn.test", func(w http.ResponseWriter, r *http.Request) {
		cdnAuth = r.Header.Get("Authorization")
		_, _ = w.Write(blob)
	})
	n.serve(t, "blobs.registry.test", func(w http.ResponseWriter, r *http.Request) {
		subAuth = r.Header.Get("Authorization")
		_, _ = w.Write(sub)
	})
	n.serve(t, "registry.test", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/app/blobs/"+digestOf(sub) {
			http.Redirect(w, r, "https://blobs.registry.test/blob", http.StatusTemporaryRedirect)
			return
		}
		if r.URL.Path == "/v2/app/blobs/"+digestOf([]byte("plain")) {
			http.Redirect(w, r, "http://cdn.test/blob", http.StatusTemporaryRedirect)
			return
		}
		http.Redirect(w, r, "https://cdn.test/blob", http.StatusTemporaryRedirect)
	})
	creds := map[string]Credential{"registry.test": {"user", "secret"}}
	c := New(Options{HTTPClient: n.client(), Credentials: creds,
		RedirectHosts: map[string][]string{"registry.test": {"cdn.test", "blobs.registry.test"}}})
	ctx := context.Background()

	if b, err := c.Blob(ctx, "registry.test", "app", digestOf(blob)); err != nil || string(b) != "layer" {
		t.Fatalf("Blob via https redirect = %q, %v", b, err)
	}
	if cdnAuth != "" {
		t.Errorf("credentials forwarded to another host: %q", cdnAuth)
	}
	// net/http keeps Authorization on a redirect to a subdomain; the client must not.
	if _, err := c.Blob(ctx, "registry.test", "app", digestOf(sub)); err != nil {
		t.Fatalf("Blob via subdomain redirect: %v", err)
	}
	if subAuth != "" {
		t.Errorf("credentials forwarded to a subdomain: %q", subAuth)
	}
	if _, err := c.Blob(ctx, "registry.test", "app", digestOf([]byte("plain"))); err == nil || !strings.Contains(err.Error(), "redirect away from https refused") {
		t.Errorf("redirect to http: err = %v", err)
	}

	// A host nobody listed for this registry is not asked, whether listed for another one or a subdomain.
	cdnAuth, subAuth = "not asked", "not asked"
	c = New(Options{HTTPClient: n.client(), Credentials: creds, RedirectHosts: map[string][]string{"other.test": {"cdn.test"}}})
	for _, b := range [][]byte{blob, sub} {
		if _, err := c.Blob(ctx, "registry.test", "app", digestOf(b)); err == nil || !strings.Contains(err.Error(), "redirect to another host") {
			t.Errorf("redirect to a host not listed: err = %v", err)
		}
	}
	if cdnAuth != "not asked" || subAuth != "not asked" {
		t.Errorf("a host not listed was asked: cdn %q, subdomain %q", cdnAuth, subAuth)
	}
}

// Every redirect of a chain is held to the registry first asked, and a listed host is that host alone.
func TestRedirectChain(t *testing.T) {
	blob := []byte("layer")
	for name, tc := range map[string]struct {
		hops    []string
		refusal string
	}{
		"to a listed host":                 {[]string{"https://cdn.test/1"}, ""},
		"to a listed host and back":        {[]string{"https://cdn.test/1", "https://registry.test/2"}, ""},
		"to a listed host, then another":   {[]string{"https://cdn.test/1", "https://other.test/2"}, "redirect to another host"},
		"within a host that is not listed": {[]string{"https://other.test/1", "https://other.test/2"}, "redirect to another host"},
		"to a listed host's other port":    {[]string{"https://cdn.test:8443/1"}, "redirect to another host"},
		"to a listed host's subdomain":     {[]string{"https://a.cdn.test/1"}, "redirect to another host"},
		"to another registry's storage":    {[]string{"https://pkg-containers.githubusercontent.com/1"}, "redirect to another host"},
		"from a listed host to http":       {[]string{"https://cdn.test/1", "http://registry.test/2"}, "redirect away from https refused"},
		"to the registry, with a user":     {[]string{"https://user@registry.test/1"}, "redirect with user information"},
		"to a listed host, with a user":    {[]string{"https://user:pw@cdn.test/1"}, "redirect with user information"},
		"three in a row":                   {[]string{"https://registry.test/1", "https://registry.test/2", "https://registry.test/3"}, "too many redirects"},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNet()
			for _, host := range []string{"registry.test", "cdn.test", "a.cdn.test", "other.test", "pkg-containers.githubusercontent.com"} {
				n.serve(t, host, func(w http.ResponseWriter, r *http.Request) {
					if host != "registry.test" && r.Header.Get("Authorization") != "" {
						t.Errorf("credentials reached %s", host)
					}
					hop, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
					if hop < len(tc.hops) {
						http.Redirect(w, r, tc.hops[hop], http.StatusTemporaryRedirect)
						return
					}
					_, _ = w.Write(blob)
				})
			}
			n.addrs["cdn.test:8443"], n.addrs["registry.test:80"] = n.addrs["cdn.test:443"], n.addrs["registry.test:443"]
			c := New(Options{HTTPClient: n.client(), Credentials: map[string]Credential{"registry.test": {"user", "secret"}},
				RedirectHosts: map[string][]string{"registry.test": {"cdn.test"}}})
			_, err := c.Blob(context.Background(), "registry.test", "app", digestOf(blob))
			if (err == nil) != (tc.refusal == "") || err != nil && !strings.Contains(err.Error(), tc.refusal) {
				t.Errorf("err = %v, want %q", err, tc.refusal)
			}
		})
	}
}

// An error names the host and not the URL, whose query may be a signature, and keeps its cause.
func TestErrorsKeepTheURLOut(t *testing.T) {
	const signed = "?X-Amz-Signature=s3cr3t"
	for name, tc := range map[string]struct{ location, token, want string }{
		"redirect refused":       {"https://other.test/blob" + signed, "", "registry.test: redirect to another host refused"},
		"user information":       {"https://s3cr3t:s3cr3t@cdn.test/blob", "", "registry.test: redirect with user information refused"},
		"other scheme":           {"s3cr3t://cdn.test/blob", "", "registry.test: redirect away from https refused"},
		"address not readable":   {"https://cdn.test/%zz" + signed, "", "registry.test: the answer could not be read"},
		"token address likewise": {"", "https://registry.test/%zz" + signed, "registry.test: the answer could not be read"},
		"storage answers 403":    {"https://cdn.test/blob" + signed, "", "registry.test: status 403"},
		"token request refused":  {"", "https://other.test/token" + signed, "registry.test: redirect to another host refused"},
		"token request answered": {"", "https://registry.test/denied" + signed, "registry.test: status 403"},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNet()
			deny := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }
			n.serve(t, "cdn.test", deny)
			n.serve(t, "registry.test", func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/denied":
					deny(w, r)
				case r.URL.Path == "/token":
					http.Redirect(w, r, tc.token, http.StatusTemporaryRedirect)
				case tc.token != "":
					w.Header().Set("WWW-Authenticate", `Bearer realm="https://registry.test/token"`)
					w.WriteHeader(http.StatusUnauthorized)
				default:
					http.Redirect(w, r, tc.location, http.StatusTemporaryRedirect)
				}
			})
			c := New(Options{HTTPClient: n.client(), RedirectHosts: map[string][]string{"registry.test": {"cdn.test"}}})
			_, err := c.Blob(context.Background(), "registry.test", "app", digestOf(nil))
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "s3cr3t") || strings.Contains(err.Error(), "other.test") {
				t.Errorf("err = %v, want %q and nothing of the address", err, tc.want)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if _, err := c.Blob(ctx, "registry.test", "app", digestOf(nil)); !errors.Is(err, context.Canceled) {
				t.Errorf("a cancelled request: err = %v", err)
			}
		})
	}
}

// ghcr.io keeps its blobs on another host; without an option the client follows it there and nowhere else.
// What net/http quotes of an answer it cannot read stays out too: each answer here carries the address
// where the library reports it.
func TestErrorsKeepAMalformedAnswerOut(t *testing.T) {
	const address = "https://cdn.test/blob?X-Amz-Signature=s3cr3t"
	for name, answer := range map[string]string{
		"control character in the Location": "HTTP/1.1 307 x\r\nLocation: https://cdn.test/\x01blob?X-Amz-Signature=s3cr3t\r\nContent-Length: 0\r\n\r\n",
		"first header indented":             "HTTP/1.1 307 x\r\n Location: " + address + "\r\nContent-Length: 0\r\n\r\n",
		"status line":                       address + "\r\n\r\n",
		"status code":                       "HTTP/1.1 " + address + "\r\n\r\n",
		"content length":                    "HTTP/1.1 200 OK\r\nContent-Length: " + address + "\r\n\r\n",
		"transfer encoding":                 "HTTP/1.1 200 OK\r\nTransfer-Encoding: " + address + "\r\n\r\n",
		"trailer after the body":            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n Location: " + address + "\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			n := newNet()
			n.serve(t, "registry.test", func(w http.ResponseWriter, _ *http.Request) {
				conn, _, err := http.NewResponseController(w).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				_, _ = conn.Write([]byte(answer))
				_ = conn.Close()
			})
			c := New(Options{HTTPClient: n.client()})
			_, err := c.Blob(context.Background(), "registry.test", "app", digestOf(nil))
			if err == nil || strings.Contains(err.Error(), "s3cr3t") || strings.Contains(err.Error(), "cdn.test") {
				t.Errorf("err = %v, want an error with nothing of the answer", err)
			}
		})
	}
}

// Only the reasons this client words itself are told apart. Any other error, whatever it is and whoever
// made it, is one fixed sentence; a certificate's names and a resolver's question stay out of the known ones.
func TestReasonQuotesNothing(t *testing.T) {
	const unknown = "the answer could not be read"
	names := &x509.Certificate{DNSNames: []string{"s3cr3t.test"}, Subject: pkix.Name{CommonName: "s3cr3t"}}
	for want, errs := range map[string][]error{
		unknown: {
			errors.New(`http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=NO_ERROR, debug="s3cr3t"`),
			errors.New(`stream error: stream ID 1; PROTOCOL_ERROR; invalid header field name "https://cdn.test/blob?x-amz-signature=s3cr3t"`),
			errors.New(`malformed HTTP response "https://cdn.test/blob?x-amz-signature=s3cr3t"`),
			errors.New("s3cr3t"), // a proxy's status text
			io.ErrUnexpectedEOF,
			textproto.ProtocolError("malformed MIME header line: s3cr3t"),
		},
		"the host's certificate is for another name":               {x509.HostnameError{Certificate: names, Host: "s3cr3t"}},
		"the host's certificate is signed by an unknown authority": {x509.UnknownAuthorityError{Cert: names}},
		"the host's certificate has expired or is not yet valid":   {x509.CertificateInvalidError{Cert: names, Reason: x509.Expired, Detail: "s3cr3t"}},
		"the host's certificate was refused":                       {&tls.CertificateVerificationError{Err: errors.New("s3cr3t")}, &tls.CertificateVerificationError{Err: x509.CertificateInvalidError{Cert: names, Reason: x509.NotAuthorizedToSign, Detail: "s3cr3t"}}},
		"the host's name does not resolve":                         {&net.OpError{Op: "dial", Err: &net.DNSError{Name: "s3cr3t", Err: "no such host"}}},
		"connection refused":                                       {&net.OpError{Op: "dial", Addr: &net.UnixAddr{Name: "s3cr3t"}, Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}},
		"the host answers https with plain http":                   {http.ErrSchemeMismatch},
		"redirect to another host refused":                         {refusal("redirect to another host refused")},
		"no answer in time":                                        {&net.OpError{Op: "read", Addr: &net.UnixAddr{Name: "s3cr3t"}, Err: os.ErrDeadlineExceeded}},
		context.DeadlineExceeded.Error():                           {fmt.Errorf("s3cr3t: %w", context.DeadlineExceeded)},
		context.Canceled.Error():                                   {fmt.Errorf("s3cr3t: %w", context.Canceled)},
	} {
		for _, err := range errs {
			for _, e := range []error{err, &url.Error{Op: "Get", URL: "https://cdn.test/blob?sig=s3cr3t", Err: err}, fmt.Errorf("s3cr3t: %w", err)} {
				if got := transportError(context.Background(), "registry.test", e).Error(); got != "ociclient: registry.test: "+want {
					t.Errorf("%v: %q, want %q", e, got, want)
				}
			}
		}
	}
	if err := transportError(context.Background(), "r", &url.Error{Err: context.DeadlineExceeded}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the end of the context is lost: %v", err)
	}
}

// What a registry answers to a login, and what a manifest gives for a digest, is in no error either: each
// is compared whole.
func TestRefusalsQuoteNothing(t *testing.T) {
	const at = "ociclient: registry.test: "
	for name, tc := range map[string]struct{ challenge, token, want string }{
		"another scheme":         {`s3cr3t realm="s3cr3t"`, "", at + "unauthorized"},
		"realm not readable":     {`Bearer realm="https://registry.test/%zz?s3cr3t"`, "", at + "invalid token realm"},
		"realm without a host":   {`Bearer realm="s3cr3t"`, "", at + "invalid token realm"},
		"realm on another host":  {`Bearer realm="https://s3cr3t.test/token"`, "", at + "token realm on another host refused"},
		"realm with a user":      {`Bearer realm="https://s3cr3t@registry.test/token"`, "", at + "token realm with user information refused"},
		"realm over http":        {`Bearer realm="http://registry.test/s3cr3t"`, "", at + "token realm must use https"},
		"token not JSON":         {`Bearer realm="https://registry.test/token"`, "s3cr3t", at + "token response is not the JSON of a token"},
		"token of another type":  {`Bearer realm="https://registry.test/token"`, `{"token": {"s3cr3t": 1}}`, at + "token response is not the JSON of a token"},
		"token missing":          {`Bearer realm="https://registry.test/token"`, `{"s3cr3t": "s3cr3t"}`, at + "empty or oversized token"},
		"token past its bound":   {`Bearer realm="https://registry.test/token"`, `{"token": "` + strings.Repeat("s3cr3t", maxTokenBytes) + `"}`, at + "empty or oversized token"},
		"token cut off":          {`Bearer realm="https://registry.test/cut"`, "", at + "token: " + at + "the answer could not be read"},
		"blob cut off, no login": {"", "", at + "the answer could not be read"},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNet()
			n.serve(t, "registry.test", func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/token":
					_, _ = w.Write([]byte(tc.token))
				case r.URL.Path == "/cut" || tc.challenge == "":
					w.Header().Set("Content-Length", "100")
					_, _ = w.Write([]byte("s3cr3t"))
				default:
					w.Header().Set("WWW-Authenticate", tc.challenge)
					w.WriteHeader(http.StatusUnauthorized)
				}
			})
			_, err := New(Options{HTTPClient: n.client()}).Blob(context.Background(), "registry.test", "app", digestOf(nil))
			if err == nil || err.Error() != tc.want {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
	c := New(Options{})
	const digest, want = "https://cdn.test/blob?sig=s3cr3t", "ociclient: not a sha256 digest"
	if _, err := c.Blob(context.Background(), "registry.test", "app", digest); err == nil || err.Error() != want {
		t.Errorf("a blob of something that is no digest: err = %v", err)
	}
	if _, err := c.ManifestByDigest(context.Background(), "registry.test", "app", digest); err == nil || err.Error() != want {
		t.Errorf("a manifest of something that is no digest: err = %v", err)
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// brokenBody gives part of an answer and then fails as a lost connection does, or as ended makes it.
type brokenBody struct {
	sent  bool
	ended func()
}

func (b *brokenBody) Read(p []byte) (int, error) {
	if !b.sent {
		b.sent = true
		return copy(p, "{"), nil
	}
	if b.ended != nil {
		b.ended()
	}
	return 0, &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}
}

func (b *brokenBody) Close() error { return nil }

// A transport that does not fill Response.Request, which only net/http's own promises, gets an error like
// any other, for an answer other than 200 and for a body that cannot be read, of the registry or of its
// token endpoint; the caller's context is the one whose end is reported.
func TestAnAnswerWithoutItsRequest(t *testing.T) {
	for name, tc := range map[string]struct {
		status     int
		ended      bool
		want       string
		wantCancel bool
	}{
		"status other than 200":                     {status: http.StatusBadGateway, want: "registry.test: status 502"},
		"body that fails":                           {status: http.StatusOK, want: "registry.test: connection reset by peer"},
		"body that fails as the caller's ctx ended": {status: http.StatusOK, ended: true, want: "registry.test: context canceled", wantCancel: true},
	} {
		for _, at := range []string{"/v2/", "/token"} {
			t.Run(name+" at "+at, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				c := New(Options{HTTPClient: &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
					if !strings.HasPrefix(r.URL.Path, at) {
						return &http.Response{StatusCode: http.StatusUnauthorized, Body: http.NoBody,
							Header: http.Header{"Www-Authenticate": {`Bearer realm="https://registry.test/token"`}}}, nil
					}
					body := &brokenBody{}
					if tc.ended {
						body.ended = cancel
					}
					return &http.Response{StatusCode: tc.status, Header: http.Header{}, Body: body, ContentLength: -1}, nil
				})}})
				_, err := c.Blob(ctx, "registry.test", "app", digestOf(nil))
				if err == nil || !strings.HasSuffix(err.Error(), tc.want) || errors.Is(err, context.Canceled) != tc.wantCancel {
					t.Errorf("err = %v, want %q", err, tc.want)
				}
			})
		}
	}
}

// A context ended with a cause is still an ended context.
func TestAContextEndedWithACause(t *testing.T) {
	n := newNet()
	n.serve(t, "registry.test", func(http.ResponseWriter, *http.Request) {})
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(errors.New("s3cr3t"))
	if _, err := New(Options{HTTPClient: n.client()}).Blob(ctx, "registry.test", "app", digestOf(nil)); !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "s3cr3t") {
		t.Errorf("err = %v, want the end of the context", err)
	}
}

func TestKnownStorageHost(t *testing.T) {
	blob := []byte("layer")
	to := "https://pkg-containers.githubusercontent.com/blob"
	n := newNet()
	n.serve(t, "pkg-containers.githubusercontent.com", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(blob) })
	n.serve(t, "cdn.test", func(http.ResponseWriter, *http.Request) { t.Error("another host was asked") })
	n.serve(t, "ghcr.io", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, to, http.StatusTemporaryRedirect) })
	c := New(Options{HTTPClient: n.client()})
	if b, err := c.Blob(context.Background(), "ghcr.io", "app", digestOf(blob)); err != nil || string(b) != "layer" {
		t.Errorf("Blob from ghcr.io's storage host = %q, %v", b, err)
	}
	to = "https://cdn.test/blob"
	if _, err := c.Blob(context.Background(), "ghcr.io", "app", digestOf(blob)); err == nil {
		t.Error("ghcr.io redirected to another host and was followed")
	}
	to = "https://pkg-containers.githubusercontent.com/blob"
	c = New(Options{HTTPClient: n.client(), RedirectHosts: map[string][]string{"ghcr.io": {"mirror.test"}}})
	if _, err := c.Blob(context.Background(), "ghcr.io", "app", digestOf(blob)); err != nil {
		t.Errorf("a caller's list replaced the known storage host: %v", err)
	}
}

func TestPlainHTTPRegistry(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{}`)) }))
	defer ts.Close()
	host := strings.TrimPrefix(ts.URL, "http://")
	if _, err := New(Options{}).ManifestByTag(context.Background(), host, "app", "v1"); err == nil {
		t.Error("plain-http registry reached without being configured for it")
	}
	if _, err := New(Options{PlainHTTP: []string{host}}).ManifestByTag(context.Background(), host, "app", "v1"); err != nil {
		t.Errorf("configured plain-http registry: %v", err)
	}

	from := httptest.NewServer(http.RedirectHandler(ts.URL, http.StatusTemporaryRedirect))
	defer from.Close()
	origin := strings.TrimPrefix(from.URL, "http://")
	c := New(Options{PlainHTTP: []string{origin, host}, RedirectHosts: map[string][]string{origin: {host}}})
	if _, err := c.ManifestByTag(context.Background(), origin, "app", "v1"); err == nil || !strings.Contains(err.Error(), "redirect away from https refused") {
		t.Errorf("plain-http registry redirecting to another host over http: err = %v", err)
	}
}

// A registry spoken to over http may redirect within itself over http, until a hop is on https: from
// there no hop goes back to http, for a file or for a token.
func TestNoHopBackToHTTP(t *testing.T) {
	blob := []byte("layer")
	for name, tc := range map[string]struct {
		hops    []string // the file's, from http://plain.test
		realm   string   // when set, the token's realm, which redirects to http
		refusal string
	}{
		"http to http":                        {hops: []string{"http://plain.test/1"}},
		"http to https":                       {hops: []string{"https://plain.test/1"}},
		"http to https and back to http":      {hops: []string{"https://plain.test/1", "http://plain.test/2"}, refusal: "redirect away from https refused"},
		"http to the storage, back to http":   {hops: []string{"https://cdn.test/1", "http://plain.test/2"}, refusal: "redirect away from https refused"},
		"a token over http, moved to http":    {realm: "http://plain.test/token"},
		"a token over https, moved to http":   {realm: "https://plain.test/token", refusal: "redirect away from https refused"},
		"http to http, with user information": {hops: []string{"http://user@plain.test/1"}, refusal: "redirect with user information refused"},
	} {
		t.Run(name, func(t *testing.T) {
			answer := func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/token":
					http.Redirect(w, r, "http://plain.test/moved", http.StatusTemporaryRedirect)
					return
				case r.URL.Path == "/moved":
					_, _ = w.Write([]byte(`{"token":"t0k"}`))
					return
				case tc.realm != "" && r.Header.Get("Authorization") != "Bearer t0k":
					w.Header().Set("WWW-Authenticate", `Bearer realm="`+tc.realm+`"`)
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				hop, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
				if hop < len(tc.hops) {
					http.Redirect(w, r, tc.hops[hop], http.StatusTemporaryRedirect)
					return
				}
				_, _ = w.Write(blob)
			}
			n := newNet()
			n.serve(t, "plain.test", answer)
			n.serve(t, "cdn.test", answer)
			plain := httptest.NewServer(http.HandlerFunc(answer))
			defer plain.Close()
			n.addrs["plain.test:80"] = plain.Listener.Addr().String()
			c := New(Options{HTTPClient: n.client(), PlainHTTP: []string{"plain.test"}, RedirectHosts: map[string][]string{"plain.test": {"cdn.test"}}})
			_, err := c.Blob(context.Background(), "plain.test", "app", digestOf(blob))
			if (err == nil) != (tc.refusal == "") || err != nil && !strings.Contains(err.Error(), tc.refusal) {
				t.Errorf("err = %v, want %q", err, tc.refusal)
			}
		})
	}
}
