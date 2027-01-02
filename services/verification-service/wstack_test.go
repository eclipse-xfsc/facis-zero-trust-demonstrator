package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeSigner answers POST /v1/presentation/verify as the W-Stack signer does, recording the request.
type fakeSigner struct {
	status int
	body   string
	delay  time.Duration
	onCall func() // run before answering
	got    struct {
		path, format, contentType string
		presentation              []byte
		nonce, aud                string
		frame                     []string
		calls                     int
	}
}

func (f *fakeSigner) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.got.calls++
	f.got.path, f.got.format, f.got.contentType = r.URL.Path, r.Header.Get("x-format"), r.Header.Get("Content-Type")
	var req struct {
		Presentation    []byte   `json:"presentation"`
		DisclosureFrame []string `json:"disclosureFrame"`
		Nonce           string   `json:"nonce"`
		Aud             string   `json:"aud"`
	}
	raw, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(raw, &req)
	f.got.presentation, f.got.nonce, f.got.aud, f.got.frame = req.Presentation, req.Nonce, req.Aud, req.DisclosureFrame
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	if f.onCall != nil {
		f.onCall()
	}
	w.WriteHeader(f.status)
	_, _ = io.WriteString(w, f.body)
}

func goaRefusal(reason string) string {
	inner, _ := json.Marshal(map[string]string{"error": reason})
	outer, _ := json.Marshal(map[string]any{"id": "x", "kind": 0, "message": string(inner)})
	return string(outer)
}

func TestWStackSendsThePresentationAsTheSignerReadsIt(t *testing.T) {
	f := &fakeSigner{status: 200, body: `{"valid":true,"disclosedCredential":{"role":"participant"}}`}
	srv := httptest.NewServer(f)
	defer srv.Close()
	w, err := newWStack(srv.URL+"/", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	vp := "eyJ.issuer.jwt~disclosure~eyJ.kb.jwt"
	if answer, why := w.verify(context.Background(), vp, "challenge-1", "https://api.zone-b.test"); answer != wstackAccepted || why != "" {
		t.Fatalf("accepted: %q %q", answer, why)
	}
	if f.got.path != "/v1/presentation/verify" || f.got.format != "dc+sd-jwt" || f.got.contentType != "application/json" {
		t.Fatalf("request: %+v", f.got)
	}
	if string(f.got.presentation) != vp || f.got.nonce != "challenge-1" || f.got.aud != "https://api.zone-b.test" ||
		len(f.got.frame) != 1 || f.got.frame[0] != "role" {
		t.Fatalf("body: %+v", f.got)
	}
	// Goa reads bytes as standard base64: the wire form must be that, not the compact text.
	raw, _ := json.Marshal(struct {
		P []byte `json:"p"`
	}{[]byte(vp)})
	if !strings.Contains(string(raw), base64.StdEncoding.EncodeToString([]byte(vp))) {
		t.Fatal("bytes are not standard base64 in JSON")
	}
}

func TestWStackAnswers(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    int
		body      string
		delay     time.Duration
		want, why string
	}{
		{"valid", 200, `{"valid":true}`, 0, wstackAccepted, ""},
		{"valid false", 200, `{"valid":false}`, 0, wstackRefused, "valid false"},
		{"revoked", 500, goaRefusal("Status is not valid"), 0, wstackRefused, "Status is not valid"},
		{"wrong nonce", 500, goaRefusal("Nonce not valid"), 0, wstackRefused, "Nonce not valid"},
		{"issuer signature", 500, goaRefusal("Verify Error: Invalid JWT Signature"), 0, wstackRefused, "Verify Error: Invalid JWT Signature"},
		{"a reason that may quote the input", 500, goaRefusal(`Unexpected token 'e', "eyJhbGciOi"... is not valid JSON`), 0, wstackRefused, "other"},
		{"200 of another shape", 200, `{"ok":true}`, 0, wstackUnavailable, "answer of another shape"},
		{"200 not JSON", 200, `<html>`, 0, wstackUnavailable, "answer of another shape"},
		{"valid in another case", 200, `{"Valid":true}`, 0, wstackUnavailable, "answer of another shape"},
		{"valid twice, the last true", 200, `{"valid":false,"valid":true}`, 0, wstackUnavailable, "answer of another shape"},
		{"valid in two cases", 200, `{"valid":false,"VALID":true}`, 0, wstackUnavailable, "answer of another shape"},
		{"valid null", 200, `{"valid":null}`, 0, wstackUnavailable, "answer of another shape"},
		{"valid a string", 200, `{"valid":"true"}`, 0, wstackUnavailable, "answer of another shape"},
		{"more after the answer", 200, `{"valid":true}{"valid":false}`, 0, wstackUnavailable, "answer of another shape"},
		{"other members beside valid", 200, `{"valid":true,"payload":{"valid":false}}`, 0, wstackAccepted, ""},
		{"the refusal's message twice", 500, `{"message":"{\"error\":\"Nonce not valid\"}","message":"x"}`, 0, wstackUnavailable, "status 500"},
		{"the refusal's error in another case", 500, `{"message":"{\"Error\":\"Nonce not valid\"}"}`, 0, wstackUnavailable, "status 500"},
		{"a member false, as the signer words it", 500, `{"id":"x","kind":0,"message":"isValidnot valid"}`, 0, wstackRefused, "valid false"},
		{"the status list not reached", 500, goaRefusal("connect ECONNREFUSED 10.0.0.1:8080"), 0, wstackUnavailable, "the W-Stack could not fetch what it needs"},
		{"the status list answering 503", 500, goaRefusal("Request failed with status code 503"), 0, wstackUnavailable, "the W-Stack could not fetch what it needs"},
		{"the status list name not resolved", 500, goaRefusal("getaddrinfo ENOTFOUND status-list"), 0, wstackUnavailable, "the W-Stack could not fetch what it needs"},
		{"the status list redirecting in a loop", 500, goaRefusal("Maximum number of redirects exceeded"), 0, wstackUnavailable, "the W-Stack could not fetch what it needs"},
		{"the status list's certificate refused", 500, goaRefusal("unable to verify the first certificate"), 0, wstackUnavailable, "the W-Stack could not fetch what it needs"},
		{"500 not a refusal", 500, `{"id":"x","message":"Post \"http://sdjwt:3000/verify\": connection refused"}`, 0, wstackUnavailable, "status 500"},
		{"502 from a proxy", 502, `upstream connect error`, 0, wstackUnavailable, "status 502"},
		{"a status without a name", 599, `{}`, 0, wstackUnavailable, "status 599"},
		{"400 of the signer", 400, `{"name":"invalid_enum_value","message":"x-format"}`, 0, wstackUnavailable, "status 400"},
		{"answer too long", 200, `{"valid":true,"pad":"` + strings.Repeat("a", maxWStackAnswer) + `"}`, 0, wstackUnavailable, "answer not read"},
		{"answer at the limit", 200, `{"valid":true,"pad":"` + strings.Repeat("a", maxWStackAnswer-len(`{"valid":true,"pad":""}`)) + `"}`, 0, wstackAccepted, ""},
		{"too slow", 200, `{"valid":true}`, 300 * time.Millisecond, wstackUnavailable, "timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(&fakeSigner{status: tc.status, body: tc.body, delay: tc.delay})
			defer srv.Close()
			client := srv.Client()
			client.Timeout = 100 * time.Millisecond
			w, err := newWStack(srv.URL, client)
			if err != nil {
				t.Fatal(err)
			}
			if answer, why := w.verify(context.Background(), "a~b~c", "n", "a"); answer != tc.want || why != tc.why {
				t.Fatalf("got %q %q, want %q %q", answer, why, tc.want, tc.why)
			}
		})
	}
	w, _ := newWStack("http://127.0.0.1:1", &http.Client{Timeout: time.Second})
	if answer, why := w.verify(context.Background(), "a~b~c", "n", "a"); answer != wstackUnavailable || why != "no answer" {
		t.Fatalf("nothing listening: %q %q", answer, why)
	}
}

// The service's own client: a redirect is an answer of another kind, never followed, so the
// presentation goes to the configured signer only; and a caller that gives up is told apart.
func TestWStackClient(t *testing.T) {
	var elsewhere int
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { elsewhere++ }))
	defer other.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/v1/presentation/verify", http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	w, err := newWStack(redirect.URL, newWStackClient(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if answer, why := w.verify(context.Background(), "a~b~c", "n", "a"); answer != wstackUnavailable || why != "status 307" || elsewhere != 0 {
		t.Fatalf("redirect: %q %q, %d requests elsewhere", answer, why, elsewhere)
	}

	slow := httptest.NewServer(&fakeSigner{status: 200, body: `{"valid":true}`, delay: 500 * time.Millisecond})
	defer slow.Close()
	if w, err = newWStack(slow.URL, newWStackClient(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if answer, why := w.verify(ctx, "a~b~c", "n", "a"); answer != wstackUnavailable || why != "caller gone" {
		t.Fatalf("caller gone: %q %q", answer, why)
	}
}

func TestWStackURL(t *testing.T) {
	for _, bad := range []string{"", "signer:8080", "ftp://signer", "http://", "http://u:p@signer:8080", "http://signer?x=1", "http://signer#f",
		"http://signer/?", "http://:8080", "http://signer/../x", "http://signer/a/./b"} {
		if _, err := newWStack(bad, nil); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	w, err := newWStack("http://ocm-wallet-signer.ztd-mgmt.svc:8080/", nil)
	if err != nil || w.url != "http://ocm-wallet-signer.ztd-mgmt.svc:8080" {
		t.Fatalf("%+v %v", w, err)
	}
}
