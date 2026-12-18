// Package ociclient is a minimal client for the OCI distribution API: manifests by digest or tag and
// blobs by digest, with anonymous bearer or basic authentication. It reads only; it verifies every
// digest it is given and bounds every response.
//
// ponytail: a first-party client instead of go-containerregistry, whose remote package pulls in about
// thirty modules (Docker CLI, OpenTelemetry, credential helpers) for the three calls needed here.
package ociclient

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
)

// Media types the client asks for. An index is fetched like a manifest; deciding whether it is
// acceptable is the caller's business.
const (
	MediaTypeOCIManifest    = "application/vnd.oci.image.manifest.v1+json"
	MediaTypeOCIIndex       = "application/vnd.oci.image.index.v1+json"
	MediaTypeDockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
	MediaTypeDockerList     = "application/vnd.docker.distribution.manifest.list.v2+json"
)

var acceptManifests = strings.Join([]string{MediaTypeOCIManifest, MediaTypeOCIIndex, MediaTypeDockerManifest, MediaTypeDockerList}, ", ")

var (
	// ErrNotFound: the registry answered 404.
	ErrNotFound = errors.New("ociclient: not found")
	// ErrDigestMismatch: the content does not hash to the requested digest.
	ErrDigestMismatch = errors.New("ociclient: digest mismatch")
	// ErrTooLarge: the response exceeds its bound.
	ErrTooLarge = errors.New("ociclient: response too large")

	// A digest is quoted in no error: a manifest nobody has verified yet may be where it comes from.
	errInvalidDigest = errors.New("ociclient: not a sha256 digest")
)

var (
	digestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	repoPattern   = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$`)
	tagPattern    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	hostPattern   = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$`)
)

// ValidDigest reports whether d is a sha256 digest in canonical form.
func ValidDigest(d string) bool { return digestPattern.MatchString(d) }

// Credential is a registry user name and password (or token).
type Credential struct{ Username, Password string }

// Client reads from OCI registries. The zero value is not usable; use New.
type Client struct {
	http          *http.Client // manifests and blobs
	tokenHTTP     *http.Client // token requests, which never leave the registry's host
	plainHTTP     map[string]bool
	redirectHosts map[string][]string
	credentials   map[string]Credential

	MaxManifestBytes int64
	MaxBlobBytes     int64

	mu     sync.Mutex
	tokens map[string]string // registry + scope -> bearer token
}

// Options configures a Client.
type Options struct {
	// HTTPClient defaults to a client with no timeout of its own; callers bound requests with the context.
	HTTPClient *http.Client
	// PlainHTTP lists registry hosts spoken to over http instead of https (a local test registry).
	PlainHTTP []string
	// Credentials by registry host. Registries without an entry are accessed anonymously.
	Credentials map[string]Credential
	// RedirectHosts lists, by registry host, the other hosts its manifests and blobs may be redirected
	// to. A registry without an entry may only redirect to itself; ghcr.io's storage host is known.
	RedirectHosts map[string][]string
	// Bounds; defaults 4 MiB for manifests and 32 MiB for blobs.
	MaxManifestBytes, MaxBlobBytes int64
}

// storageHosts are the registries known to keep their blobs on a host other than their own.
var storageHosts = map[string][]string{"ghcr.io": {"pkg-containers.githubusercontent.com"}}

// New returns a Client.
func New(o Options) *Client {
	base := o.HTTPClient
	if base == nil {
		base = &http.Client{}
	}
	plain := map[string]bool{}
	for _, h := range o.PlainHTTP {
		plain[h] = true
	}
	c := &Client{
		plainHTTP:        plain,
		credentials:      o.Credentials,
		MaxManifestBytes: 4 << 20,
		MaxBlobBytes:     32 << 20,
		redirectHosts:    map[string][]string{},
		tokens:           map[string]string{},
	}
	if o.MaxManifestBytes > 0 {
		c.MaxManifestBytes = o.MaxManifestBytes
	}
	if o.MaxBlobBytes > 0 {
		c.MaxBlobBytes = o.MaxBlobBytes
	}
	for _, known := range []map[string][]string{storageHosts, o.RedirectHosts} {
		for registry, hosts := range known {
			c.redirectHosts[registry] = append(c.redirectHosts[registry], hosts...)
		}
	}
	// Copies, so the caller's client keeps its own redirect policy.
	content, token := *base, *base
	content.CheckRedirect = c.redirectPolicy(c.redirectHosts)
	token.CheckRedirect = c.redirectPolicy(nil)
	c.http, c.tokenHTTP = &content, &token
	return c
}

// redirectPolicy follows a redirect within the host first asked or, for manifests and blobs, to a host
// listed for that registry: an answer of the registry, or of anyone who can speak for it, must not
// steer this client to a host nobody named. Redirects stay on https; only a registry configured for
// plain http may redirect within itself over http, and only a request that was not yet on https: no hop
// goes back from https to http. A redirect that carries user information is refused on any host, and the
// number of hops is limited. Credentials never leave the original host: net/http would keep the
// Authorization header on a redirect to a subdomain, so it is removed here. The refusals quote nothing of
// the address received.
func (c *Client) redirectPolicy(listed map[string][]string) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return refusal("too many redirects")
		}
		origin, previous := via[0].URL.Host, via[len(via)-1].URL.Scheme
		samePlainHost := req.URL.Scheme == "http" && previous == "http" && c.plainHTTP[origin] && req.URL.Host == origin
		if req.URL.Scheme != "https" && !samePlainHost {
			return refusal("redirect away from https refused")
		}
		if req.URL.User != nil {
			return refusal("redirect with user information refused")
		}
		if req.URL.Host != origin {
			if !slices.Contains(listed[origin], req.URL.Host) {
				return refusal("redirect to another host refused")
			}
			req.Header.Del("Authorization")
		}
		return nil
	}
}

// Manifest is a fetched manifest or index.
type Manifest struct {
	MediaType string
	Digest    string // sha256 of Body
	Body      []byte
}

// Descriptor is the part of an OCI descriptor the callers use.
type Descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// ImageManifest is the part of an image manifest the callers use.
type ImageManifest struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType"`
	Config        Descriptor   `json:"config"`
	Layers        []Descriptor `json:"layers"`
}

// ManifestByDigest fetches repository@digest and verifies the content hashes to digest.
func (c *Client) ManifestByDigest(ctx context.Context, registry, repository, digest string) (*Manifest, error) {
	if !ValidDigest(digest) {
		return nil, errInvalidDigest
	}
	m, err := c.manifest(ctx, registry, repository, digest)
	if err != nil {
		return nil, err
	}
	if m.Digest != digest {
		return nil, ErrDigestMismatch
	}
	return m, nil
}

// ManifestByTag fetches repository:tag. The content is unverified: a tag names no digest, so the
// caller must verify what it reads (for a signature tag, by its signature).
func (c *Client) ManifestByTag(ctx context.Context, registry, repository, tag string) (*Manifest, error) {
	if !tagPattern.MatchString(tag) {
		return nil, fmt.Errorf("ociclient: invalid tag %q", tag)
	}
	return c.manifest(ctx, registry, repository, tag)
}

func (c *Client) manifest(ctx context.Context, registry, repository, ref string) (*Manifest, error) {
	body, header, err := c.get(ctx, registry, repository, "manifests/"+ref, acceptManifests, c.MaxManifestBytes)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	mediaType := header.Get("Content-Type")
	if i := strings.IndexByte(mediaType, ';'); i >= 0 {
		mediaType = mediaType[:i]
	}
	// The body's own mediaType wins over the header when present.
	var probe struct {
		MediaType string `json:"mediaType"`
	}
	if json.Unmarshal(body, &probe) == nil && probe.MediaType != "" {
		mediaType = probe.MediaType
	}
	return &Manifest{MediaType: mediaType, Digest: "sha256:" + hex.EncodeToString(sum[:]), Body: body}, nil
}

// Blob fetches repository@digest and verifies the content hashes to digest.
func (c *Client) Blob(ctx context.Context, registry, repository, digest string) ([]byte, error) {
	if !ValidDigest(digest) {
		return nil, errInvalidDigest
	}
	body, _, err := c.get(ctx, registry, repository, "blobs/"+digest, "*/*", c.MaxBlobBytes)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	if "sha256:"+hex.EncodeToString(sum[:]) != digest {
		return nil, ErrDigestMismatch
	}
	return body, nil
}

func (c *Client) scheme(registry string) string {
	if c.plainHTTP[registry] {
		return "http"
	}
	return "https"
}

func (c *Client) get(ctx context.Context, registry, repository, path, accept string, limit int64) ([]byte, http.Header, error) {
	if !hostPattern.MatchString(registry) {
		return nil, nil, fmt.Errorf("ociclient: invalid registry %q", registry)
	}
	if !repoPattern.MatchString(repository) {
		return nil, nil, fmt.Errorf("ociclient: invalid repository %q", repository)
	}
	u := c.scheme(registry) + "://" + registry + "/v2/" + repository + "/" + path
	scope := "repository:" + repository + ":pull"

	token := "" // a token fetched by this request is used for its retry, whatever the cache holds
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("Accept", accept)
		c.authorize(req, registry, scope, token)

		resp, err := c.http.Do(req)
		if err != nil {
			return nil, nil, transportError(ctx, registry, err)
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			challenge := resp.Header.Get("WWW-Authenticate")
			drain(resp)
			if token, err = c.login(ctx, registry, scope, challenge); err != nil {
				return nil, nil, err
			}
			continue
		}
		body, err := readBounded(ctx, registry, resp, limit)
		if err != nil {
			return nil, nil, err
		}
		return body, resp.Header, nil
	}
}

// refusal is a reason in this client's own words.
type refusal string

func (r refusal) Error() string { return string(r) }

// transportError names the registry and the reason, and nothing received: the errors of net/http and of
// what it uses quote addresses, header names, status lines and a certificate's names, which are their
// sender's text and may hold a signed query.
func transportError(ctx context.Context, registry string, err error) error {
	return fmt.Errorf("ociclient: %s: %w", registry, reason(ctx, err))
}

// reason says why a request failed. Only what is listed here is told apart; the text of every other error
// is dropped, so an error nobody thought of quotes nothing. The end of a context keeps its identity,
// whatever cause it was ended with: net/http answers with the cause.
func reason(ctx context.Context, err error) error {
	var (
		own         refusal
		errno       syscall.Errno
		dns         *net.DNSError
		timeout     net.Error
		unknownCA   x509.UnknownAuthorityError
		wrongHost   x509.HostnameError
		invalid     x509.CertificateInvalidError
		certificate *tls.CertificateVerificationError
	)
	switch {
	case errors.As(err, &own):
		return own
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	case errors.As(err, &dns):
		return refusal("the host's name does not resolve")
	case errors.As(err, &timeout) && timeout.Timeout():
		return refusal("no answer in time")
	case errors.As(err, &errno):
		return refusal(errno.Error()) // the system's own words, such as "connection refused"
	case errors.As(err, &unknownCA):
		return refusal("the host's certificate is signed by an unknown authority")
	case errors.As(err, &wrongHost):
		return refusal("the host's certificate is for another name")
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return refusal("the host's certificate has expired or is not yet valid")
	case errors.As(err, &certificate):
		return refusal("the host's certificate was refused")
	case errors.Is(err, http.ErrSchemeMismatch):
		return refusal("the host answers https with plain http")
	}
	return refusal("the answer could not be read")
}

func (c *Client) authorize(req *http.Request, registry, scope, token string) {
	if token == "" {
		c.mu.Lock()
		token = c.tokens[registry+" "+scope]
		c.mu.Unlock()
	}
	switch {
	case token != "":
		req.Header.Set("Authorization", "Bearer "+token)
	case c.credentials[registry] != (Credential{}):
		cred := c.credentials[registry]
		req.SetBasicAuth(cred.Username, cred.Password)
	}
}

// login answers a Bearer challenge: fetches a token from the realm for the scope, with the
// registry's credentials. The realm must be on the registry's own host, without user information, and use
// https, unless it is the plain-http registry itself: the registry chooses the realm, and a token is sent
// back to it. The refusals quote nothing of the realm received.
//
// ponytail: a registry whose tokens another host issues (Docker Hub's auth.docker.io) is refused; a
// per-registry list of issuers is the upgrade path if one is ever read.
func (c *Client) login(ctx context.Context, registry, scope, challenge string) (string, error) {
	scheme, params := parseChallenge(challenge)
	if !strings.EqualFold(scheme, "bearer") {
		return "", fmt.Errorf("ociclient: %s: unauthorized", registry)
	}
	realm, err := url.Parse(params["realm"])
	if err != nil || realm.Host == "" {
		return "", fmt.Errorf("ociclient: %s: invalid token realm", registry)
	}
	if realm.Host != registry {
		return "", fmt.Errorf("ociclient: %s: token realm on another host refused", registry)
	}
	if realm.User != nil {
		return "", fmt.Errorf("ociclient: %s: token realm with user information refused", registry)
	}
	if realm.Scheme != "https" && (realm.Scheme != "http" || !c.plainHTTP[registry]) {
		return "", fmt.Errorf("ociclient: %s: token realm must use https", registry)
	}
	q := realm.Query()
	if s := params["service"]; s != "" {
		q.Set("service", s)
	}
	q.Set("scope", scope)
	realm.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return "", transportError(ctx, registry, err)
	}
	if cred := c.credentials[registry]; cred != (Credential{}) {
		req.SetBasicAuth(cred.Username, cred.Password)
	}
	resp, err := c.tokenHTTP.Do(req)
	if err != nil {
		return "", transportError(ctx, registry, err)
	}
	body, err := readBounded(ctx, registry, resp, 1<<20)
	if err != nil {
		return "", fmt.Errorf("ociclient: %s: token: %w", registry, err)
	}
	var t struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &t); err != nil {
		return "", fmt.Errorf("ociclient: %s: token response is not the JSON of a token", registry)
	}
	token := t.Token
	if token == "" {
		token = t.AccessToken
	}
	if token == "" || len(token) > maxTokenBytes {
		return "", fmt.Errorf("ociclient: %s: empty or oversized token", registry)
	}
	c.mu.Lock()
	// ponytail: at maxTokens the map is emptied and tokens are fetched again; per-entry expiry is the
	// upgrade path if re-login traffic ever matters.
	if len(c.tokens) >= maxTokens {
		c.tokens = map[string]string{}
	}
	c.tokens[registry+" "+scope] = token
	c.mu.Unlock()
	return token, nil
}

// Bounds on the bearer-token cache: every distinct repository scope adds a token.
const (
	maxTokens     = 256
	maxTokenBytes = 16 << 10
)

// parseChallenge parses `Scheme k="v", k2="v2"`.
func parseChallenge(h string) (string, map[string]string) {
	scheme, rest, _ := strings.Cut(strings.TrimSpace(h), " ")
	params := map[string]string{}
	for rest != "" {
		rest = strings.TrimLeft(rest, " ,")
		key, after, ok := strings.Cut(rest, "=")
		if !ok {
			break
		}
		var value string
		if strings.HasPrefix(after, `"`) {
			end := strings.IndexByte(after[1:], '"')
			if end < 0 {
				break
			}
			value, rest = after[1:end+1], after[end+2:]
		} else {
			value, rest, _ = strings.Cut(after, ",")
		}
		params[strings.ToLower(strings.TrimSpace(key))] = value
	}
	return scheme, params
}

// readBounded reads the answer to a request made of registry. The host and the context are the caller's:
// Response.Request is the transport's to fill, and after a redirect it is the last hop's.
func readBounded(ctx context.Context, registry string, resp *http.Response, limit int64) ([]byte, error) {
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, ErrNotFound
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("ociclient: %s: status %d", registry, resp.StatusCode)
	case resp.ContentLength > limit:
		return nil, ErrTooLarge
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, transportError(ctx, registry, err)
	}
	if int64(len(body)) > limit {
		return nil, ErrTooLarge
	}
	return body, nil
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
}
