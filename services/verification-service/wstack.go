package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// The OCM W-Stack's presentation verification: the signer's POST /v1/presentation/verify
// (crypto-provider-service 2.3.9, x-format dc+sd-jwt), which hands the presentation to the
// W-Stack's sd-jwt-service. It checks the issuer signature with the key the credential's header
// carries, the validity, the status list, and the key-binding JWT's nonce and aud; sd-jwt-service
// 1.2.14 checks neither the key-binding signature, the sd_hash nor the requested claims, and trusts
// whichever key the header carries. So it is a second check after the service's own policy, never
// instead of it: a presentation is verified only when both accept it (docs/verification-service.md).

// The W-Stack's answers.
const (
	wstackAccepted    = "accepted"
	wstackRefused     = "refused"
	wstackUnavailable = "unavailable"
)

const maxWStackAnswer = 64 << 10

// The W-Stack call's timeout. The caller's budget for the whole exchange, request to outcome, is
// verificationclient.DefaultTimeout (5 s, at most MaxTimeout, 10 s), and the policy's own status-list
// fetch may take 3 s of it: an answer later than that reaches no one.
const (
	defaultWStackTimeout = 2 * time.Second
	minWStackTimeout     = 100 * time.Millisecond
	maxWStackTimeout     = 8 * time.Second
)

type wstack struct {
	url  string // the signer's base URL, without a trailing slash
	http *http.Client
}

// newWStack checks the signer's base URL: http or https, a host name, no user, query, fragment or
// dot segment.
func newWStack(raw string, client *http.Client) (*wstack, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || hasDotSegment(u.Path) {
		return nil, errors.New("--wstack-url must be an http(s) URL with a host and no user, query, fragment or dot segment")
	}
	return &wstack{url: strings.TrimRight(u.String(), "/"), http: client}, nil
}

func hasDotSegment(path string) bool {
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// newWStackClient is the client the service calls the W-Stack with: the timeout bounds the whole
// call, and a redirect is not followed, so the presentation goes to the configured signer only (a
// 3xx is then an answer of another kind: unavailable).
func newWStackClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// verify asks the W-Stack to verify vpToken for nonce and aud, with role requested. It returns
// accepted, refused (the W-Stack answered and did not accept the presentation, with its reason) or
// unavailable (no answer it could read: transport, timeout, the caller gone, an answer of another
// shape, or the W-Stack failing to reach what it needs, such as the status list). The presentation
// is never logged here, and a refusal's reason is one of the known ones or "other".
func (w *wstack) verify(ctx context.Context, vpToken, nonce, aud string) (string, string) {
	body, err := json.Marshal(struct {
		Presentation    []byte   `json:"presentation"` // Goa bytes: base64 in JSON
		DisclosureFrame []string `json:"disclosureFrame"`
		Nonce           string   `json:"nonce"`
		Aud             string   `json:"aud"`
	}{[]byte(vpToken), []string{"role"}, nonce, aud})
	if err != nil {
		return wstackUnavailable, "request not encoded"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url+"/v1/presentation/verify", bytes.NewReader(body))
	if err != nil {
		return wstackUnavailable, "request not built"
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-format", "dc+sd-jwt")
	resp, err := w.http.Do(req)
	if err != nil {
		var ne net.Error
		switch {
		case ctx.Err() != nil:
			return wstackUnavailable, "caller gone"
		case errors.As(err, &ne) && ne.Timeout():
			return wstackUnavailable, "timeout"
		}
		return wstackUnavailable, "no answer"
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxWStackAnswer+1))
	if err != nil || len(raw) > maxWStackAnswer {
		return wstackUnavailable, "answer not read"
	}
	if resp.StatusCode == http.StatusOK {
		valid, ok := member(raw, "valid")
		switch {
		case ok && string(valid) == "true":
			return wstackAccepted, ""
		case ok && string(valid) == "false":
			return wstackRefused, "valid false"
		}
		return wstackUnavailable, "answer of another shape"
	}
	// A refusal comes back as the signer's error (crypto-provider-service 2.3.9, a 500 whatever
	// sd-jwt-service answered), whose message is either sd-jwt-service's answer,
	// {"message": "{\"error\":\"<reason>\"}"}, or the signer's own "<member>not valid" when a member
	// of a 200 answer was false. Anything else is not an answer about the presentation.
	message, ok := stringMember(raw, "message")
	if !ok {
		return wstackUnavailable, fmt.Sprintf("status %d", resp.StatusCode)
	}
	reason, ok := stringMember([]byte(message), "error")
	if !ok {
		if memberNotValid.MatchString(message) {
			return wstackRefused, "valid false"
		}
		return wstackUnavailable, fmt.Sprintf("status %d", resp.StatusCode)
	}
	// sd-jwt-service answers its own failures the same way: a status list it cannot fetch comes back
	// as axios's or Node's error text. That is the W-Stack unavailable, not the presentation refused.
	for _, p := range wstackFaults {
		if strings.HasPrefix(reason, p) {
			return wstackUnavailable, "the W-Stack could not fetch what it needs"
		}
	}
	return wstackRefused, knownReason(reason)
}

// member is the value of the member name of the JSON object raw is, and nothing after it: none when
// raw is not one object, or when name is there twice or in another case. Go's decoder would take
// either (a key matches whatever its case, and a later one replaces an earlier), so an answer could
// say "valid" twice and be read by its last word.
func member(raw []byte, name string) (json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}
	var found json.RawMessage
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, _ := tok.(string)
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, false
		}
		if strings.EqualFold(key, name) {
			if key != name || found != nil {
				return nil, false
			}
			found = value
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return found, found != nil
}

// stringMember is member when its value is a string.
func stringMember(raw []byte, name string) (string, bool) {
	value, ok := member(raw, name)
	if !ok || len(value) == 0 || value[0] != '"' {
		return "", false
	}
	var s string
	if json.Unmarshal(value, &s) != nil {
		return "", false
	}
	return s, true
}

// The signer's "<member>not valid" (verifySdJwt), for a false member of sd-jwt-service's answer.
var memberNotValid = regexp.MustCompile(`^[A-Za-z]{1,64}not valid$`)

// The beginnings of the errors axios 1.20 and Node give sd-jwt-service 1.2.14 when a fetch fails:
// an error answer, the network, a redirect loop, or the server's TLS certificate.
var wstackFaults = []string{
	"Request failed with status code", "socket hang up", "connect E", "getaddrinfo", "read E", "write E",
	"Client network socket disconnected", "Maximum number of redirects", "self-signed certificate",
	"self signed certificate", "unable to verify the first certificate", "unable to get local issuer certificate",
	"certificate has expired", "Hostname/IP does not match",
}

// The reasons sd-jwt-service 1.2.14 gives that a record may name. Any other text is "other": a
// parser's error can quote the input, and the input is the presentation.
var wstackReasons = []string{
	"Status is not valid", "Nonce not valid", "Audience not valid", "Key binding missing",
	"Verify Error: Invalid JWT Signature", "Verify Error: JWT is expired", "Verify Error: JWT is not yet valid",
	"Invalid issuer JWT", "nonce and aud required", "sdjwt required",
}

func knownReason(s string) string {
	for _, r := range wstackReasons {
		if s == r {
			return r
		}
	}
	return "other"
}
