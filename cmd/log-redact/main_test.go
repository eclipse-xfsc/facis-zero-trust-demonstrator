package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

const presentation = "eyJhbGciOiJFUzI1NiIsInR5cCI6ImRjK3NkLWp3dCJ9.eyJpc3MiOiJodHRwczovL2kifQ.c2lnbmF0dXJl~WyJzYWx0Iiwicm9sZSIsInAiXQ~eyJhbGciOiJFUzI1NiJ9.eyJub25jZSI6Im4ifQ.c2ln"

func TestRedact(t *testing.T) {
	in := strings.Join([]string{
		`{"level":"info","msg":"signer service started"}`,
		"base64 that is no JWS: eyJ0eXAi and dotted.words.here",
		presentation,
		`{"level":"error","msg":"verify","token":"` + strings.Split(presentation, "~")[0] + `"}`,
		`{"presentation":"` + base64.StdEncoding.EncodeToString([]byte(presentation)) + `"}`,
		`{"level":"info","msg":"between"}`,
		"a status list eyJ0eXAiOiJzdGF0dXNsaXN0K2p3dCJ9.eyJzdGF0dXNfbGlzdCI6e319.c2ln in a sentence",
		`{"level":"info","msg":"again"}`,
		"last line, no newline " + presentation,
	}, "\n")
	var out bytes.Buffer
	if err := Redact(strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	// Only the records of the log pass, with only their Fields; each run of the rest is counted.
	want := strings.Join([]string{
		`{"level":"info","msg":"signer service started"}`,
		Notice(2),
		`{"level":"error","msg":"verify"}`,
		Notice(1),
		`{"level":"info","msg":"between"}`,
		Notice(1),
		`{"level":"info","msg":"again"}`,
		Notice(1),
		"",
	}, "\n")
	if out.String() != want {
		t.Fatalf("got\n%s\nwant\n%s", out.String(), want)
	}
}

// record is a record of the log as zap writes it, with msg as its message.
func record(t *testing.T, msg string) string {
	t.Helper()
	b, err := json.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	return `{"level":"info","ts":"2026-12-15T19:00:00Z","msg":` + string(b) + `}`
}

// A part of a credential is base64url of any JSON object with a member (a protected header, which
// need not start with `{"` and so have an "eyJ" prefix, or a payload) or of a disclosure, whole or
// cut short, glued or encoded again.
func TestRedactCredentialParts(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString
	payload := b64([]byte(`{"nonce":"n"}`))
	jwsWith := func(header string) string { return b64([]byte(header)) + "." + payload + ".c2ln" }
	cut := func(s string) string { return s[:len(s)-7] }
	for name, line := range map[string]string{
		"space before the object":                   jwsWith(` {"alg":"ES256"}`),
		"newline before the object":                 jwsWith("\n{\"alg\":\"ES256\"}"),
		"space after the brace":                     jwsWith(`{ "alg": "ES256" }`),
		"after other dotted words":                  "id.v2." + jwsWith(`{"alg":"ES256"}`),
		"no signature (alg none)":                   b64([]byte(`{"alg":"none"}`)) + "." + payload + ".",
		"base64url again":                           `{"vp":"` + b64([]byte(jwsWith(` {"alg":"ES256"}`))) + `"}`,
		"base64 twice":                              base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString([]byte(jwsWith(`{"alg":"ES256"}`))))),
		"base64 cut short":                          "vp=" + cut(base64.StdEncoding.EncodeToString([]byte(jwsWith(`{"alg":"ES256"}`)+"~"+payload))),
		"after a JSON-escaped newline":              `{"msg":"presentation:\n` + jwsWith(`{"alg":"ES256"}`) + `~"}`,
		"after a JSON-escaped >":                    `{"msg":"\u003e` + jwsWith(`{"alg":"ES256"}`) + `"}`,
		"glued to a word":                           "vp_" + jwsWith(`{"alg":"ES256"}`),
		"cut short in its payload":                  jwsWith(`{"alg":"ES256"}`)[:30],
		"JSON serialization":                        `{"protected":"` + b64([]byte(`{"alg":"ES256"}`)) + `","payload":"` + payload + `","signature":"c2ln"}`,
		"a header alone":                            "a header alone: " + b64([]byte(`{"alg":"ES256"}`)) + " and no payload",
		"wrapped base64, first line":                base64.StdEncoding.EncodeToString([]byte(jwsWith(` {"alg":"ES256","kid":"k1"}`)))[:76],
		"wrapped base64, first line, a long header": base64.StdEncoding.EncodeToString([]byte(jwsWith(`{"alg":"ES256","typ":"vc+sd-jwt","kid":"did:web:issuer.example.com#key-1"}`)))[:76],
		"base64 glued to a word":                    "vp_" + base64.StdEncoding.EncodeToString([]byte("x"+jwsWith(`{"alg":"ES256"}`))),
		// A JSON reader takes an escaped member name for the name itself.
		"an escaped member name":                 jwsWith(`{"\u0061lg":"ES256"}`),
		"an escaped member name, upper-case hex": jwsWith(`{"al\u0067":"ES256"}`),
		"every name escaped, no alg":             jwsWith(`{"\u0063\u0072\u0069\u0074":["b64"],"\u006b\u0069\u0064":"k1"}`),
		"an escaped name, base64 twice":          base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString([]byte(jwsWith(`{"\u0061\u006C\u0067":"ES256"}`))))),
		"an escaped name, cut short":             base64.StdEncoding.EncodeToString([]byte(jwsWith(` {"\u0061lg":"ES256","kid":"did:web:issuer.example.com#key-1"}`)))[:76],
		"a space before the colon, cut short":    base64.StdEncoding.EncodeToString([]byte(jwsWith(` {"alg" : "ES256","kid":"did:web:issuer.example.com#key-1"}`)))[:76],
		// Not read as an object: past any length, depth or strictness.
		"alg past 64 KiB of x5c":         jwsWith(`{"x5c":["` + strings.Repeat("A", 70<<10) + `"],"alg":"ES256"}`),
		"alg after eight { in a string":  jwsWith(`{"x":"{{{{{{{{","alg":"ES256"}`),
		"alg after eight objects":        jwsWith(`{"a":{},"b":{},"c":{},"d":{},"e":{},"f":{},"g":{},"h":{},"alg":"ES256"}`),
		"a trailing comma":               jwsWith(`{"alg":"ES256",}`),
		"a value no strict reader takes": jwsWith(`{"alg":"ES256","kid":x}`),
		"kid cut short, no alg":          base64.StdEncoding.EncodeToString([]byte(jwsWith(` {"kid":"did:web:issuer.example.com#key-1","alg":"ES256"}`)))[:76],
		"a name in upper case":           jwsWith(`{"ALG":"ES256"}`),
		"a name with the Kelvin sign":    jwsWith(`{"\u212Aid":"k1","x":"y"}`),
		// Disclosures of an object's claim and of an array's element.
		"a disclosure":                   b64([]byte(`["salt","given_name","Erika"]`)),
		"an array element's disclosure":  b64([]byte(`["salt","Erika"]`)),
		"a disclosure after ~":           "sd~" + b64([]byte(`["salt","given_name","Erika"]`)) + "~",
		"a disclosure glued to a word":   "d_" + b64([]byte(`[ "c2FsdA" , "given_name", "Erika"]`)),
		"a disclosure cut short":         b64([]byte(`["salt","given_name","Erika"]`))[:12],
		"a disclosure, its salt escaped": b64([]byte(`["s\"a\\lt","given_name","Erika"]`)),
		"a disclosure in base64 again":   base64.StdEncoding.EncodeToString([]byte(b64([]byte(`["salt","given_name","Erika"]`)))),
		// A payload, or any object with a member, alone.
		"a payload alone":            b64([]byte(`{"vct":"x","given_name":"Erika"}`)),
		"a payload cut short":        b64([]byte(`{"vct":"x","given_name":"Erika"}`))[:12],
		"a name that is no JOSE one": b64([]byte(`{"algo":"x"}`)),
		"an escaped name":            b64([]byte(`{"\u0061bc":"x"}`)),
		"a member after a text":      b64([]byte(`"alg": {"x":1}`)),
		// Names of any length or script: one past maxName bytes counts unread.
		"an empty name":                   b64([]byte(`{"":1}`)),
		"an empty name in base64 again":   base64.StdEncoding.EncodeToString([]byte(b64([]byte(`{"":1}`)))),
		"an accented name":                b64([]byte(`{"prénom":"Erika"}`)),
		"a name in another script":        b64([]byte(`{"имя":"Erika"}`)),
		"a name of 64 bytes":              b64([]byte(`{"` + strings.Repeat("a", 64) + `":1}`)),
		"a name over 64 bytes":            b64([]byte(`{"` + strings.Repeat("a", 65) + `":1}`)),
		"a name over 64 bytes, no colon":  b64([]byte(`{"` + strings.Repeat("a", 65) + `"}`)),
		"a name cut at 64 bytes":          b64([]byte(`{"` + strings.Repeat("a", 64))),
		"an escape past 64 bytes":         b64([]byte(`{"` + strings.Repeat("a", 63) + `\""}`)),
		"a disclosure, a newline escaped": b64([]byte("[\"a\\\nb\",\"x\",1]")),
		// A salt of any length.
		"a disclosure with a long salt":                                    b64([]byte(`["` + strings.Repeat("s", 300) + `","given_name","Erika"]`)),
		"a long salt in base64 again":                                      base64.StdEncoding.EncodeToString([]byte(b64([]byte(`["` + strings.Repeat("s", 300) + `","given_name","Erika"]`)))),
		"a short disclosure in base64 again":                               base64.StdEncoding.EncodeToString([]byte(b64([]byte(`["","x",1]`)))),
		"a disclosure with a null salt":                                    b64([]byte(`[null,"given_name","Erika"]`)),
		"a null salt in base64 again":                                      base64.StdEncoding.EncodeToString([]byte(b64([]byte(`[ null ,"given_name","Erika"]`)))),
		"a salt that is a number":                                          b64([]byte(`[1,"given_name","Erika"]`)),
		"a salt that is a negative number with a fraction and an exponent": b64([]byte(`[-1.5e3 , "given_name","Erika"]`)),
		"a salt that is true":                                              b64([]byte(`[true,"given_name","Erika"]`)),
		"a salt that is false":                                             b64([]byte(`[false,"given_name","Erika"]`)),
		"a salt that is an empty object":                                   b64([]byte(`[{ },"given_name","Erika"]`)),
		"a salt that is an empty array":                                    b64([]byte(`[[],"given_name","Erika"]`)),
		"a salt that is an array of a text":                                b64([]byte(`[["x"],"given_name","Erika"]`)),
		"a salt that is an array of a number":                              b64([]byte(`[[1, 2],"given_name","Erika"]`)),
		"a salt that is an array of null":                                  b64([]byte(`[[null],"given_name","Erika"]`)),
		"an array salt, a bracket in a text":                               b64([]byte(`[["]"],"given_name","Erika"]`)),
		"an array salt, an opening bracket in a text":                      b64([]byte(`[["a[b"],"given_name","Erika"]`)),
		"an array salt in base64 again":                                    base64.StdEncoding.EncodeToString([]byte(b64([]byte(`[[1],"given_name","Erika"]`)))),
		"a salt that is an object":                                         b64([]byte(`[{"a":1},"given_name","Erika"]`)),
		"a number salt in base64 again":                                    base64.StdEncoding.EncodeToString([]byte(b64([]byte(`[1,"given_name","Erika"]`)))),
	} {
		if !holdsCredential([]byte(line), 2) {
			t.Errorf("%s: nothing found", name)
		}
		var out bytes.Buffer
		if err := Redact(strings.NewReader(record(t, line)+"\n"), &out); err != nil {
			t.Fatal(err)
		}
		if out.String() != Notice(1)+"\n" {
			t.Errorf("%s, in a record: got %q", name, out.String())
		}
	}
	for _, line := range []string{
		"version 2.3.9 of a.b.c",
		"base64 of no JWS: " + base64.StdEncoding.EncodeToString([]byte("a plain sentence, with.dots.in.it")),
		"a name with no colon: " + b64([]byte(`{"a"}`)),
		"a name with a control character: " + b64([]byte("{\"\x01\":1}")),
		"a name of 64 bytes, an escape last, no colon: " + b64([]byte(`{"`+strings.Repeat("a", 62)+`\""}`)),
		"a name cut short before 64 bytes: " + b64([]byte(`xxxxxxxx{"abc`)),
		"a name of 64 bytes, no colon: " + b64([]byte(`{"`+strings.Repeat("a", 64)+`"}`)),
		"a member and no object: " + b64([]byte(`"alg":"ES256"`)),
		"an array of one text: " + b64([]byte(`["salt"]`)),
		"an array of numbers: " + b64([]byte(`[1,2,3]`)),
		"a number and no name after it: " + b64([]byte(`[1,`)),
		"a true salt, a number after it: " + b64([]byte(`[true,2]`)),
		"an array salt, a number after it: " + b64([]byte(`[[1],2]`)),
		"an array of one null: " + b64([]byte(`[null]`)),
		"a salt that is no null: " + b64([]byte(`[nul,"given_name","Erika"]`)),
	} {
		rec := record(t, line) + "\n"
		var out bytes.Buffer
		if err := Redact(strings.NewReader(rec), &out); err != nil {
			t.Fatal(err)
		}
		if out.String() != rec {
			t.Errorf("redacted %q", line)
		}
	}
}

// A line built to hold many names that are no members, of every length looked for, after many {, is
// judged in one pass, and passed on cut to MaxField.
func TestRedactManyNames(t *testing.T) {
	r := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat(`{"a"`, 4096) + strings.Repeat(`,"alg"`, 4096) +
		strings.Repeat(`{"`+strings.Repeat("a", 64)+`"`, 1024)))
	msg := strings.TrimSpace(strings.Repeat(r+" ", 4))
	line := record(t, msg) + "\n"
	var out bytes.Buffer
	if err := Redact(strings.NewReader(line), &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != record(t, passOn(msg))+"\n" {
		t.Fatalf("redacted: no name is a member")
	}
}

// A line over MaxLine is skipped unread up to its newline, a record over it included, and counted
// once; the record after it passes.
func TestRedactOverMaxLine(t *testing.T) {
	next := `{"level":"info","msg":"next"}` + "\n"
	for name, over := range map[string]string{
		"a printout": strings.Repeat("a", MaxLine+1) + "\n",
		"a record":   record(t, strings.Repeat("a", MaxLine)) + "\n",
		"no newline": strings.Repeat("a", 3*MaxLine),
	} {
		in := over
		want := Notice(1) + "\n"
		if strings.HasSuffix(over, "\n") {
			in += next
			want += next
		}
		var out bytes.Buffer
		if err := Redact(strings.NewReader(in), &out); err != nil {
			t.Fatal(err)
		}
		if out.String() != want {
			t.Errorf("%s: got %q", name, out.String()[:min(out.Len(), 80)])
		}
	}
	// A record of MaxLine bytes, its newline included, passes (its msg cut to MaxField); one byte more
	// is removed.
	pad := MaxLine - len(record(t, "")) - 1
	for n, want := range map[int]bool{pad: true, pad + 1: false} {
		rec := record(t, strings.Repeat("a", n)) + "\n"
		var out bytes.Buffer
		if err := Redact(strings.NewReader(rec), &out); err != nil {
			t.Fatal(err)
		}
		passed := record(t, passOn(strings.Repeat("a", n))) + "\n"
		if got := out.String() == passed; got != want || (!want && out.String() != Notice(1)+"\n") {
			t.Errorf("a record of %d bytes: %q", len(rec), out.String()[:min(out.Len(), 80)])
		}
	}
}

func TestRedactLongLine(t *testing.T) {
	long := record(t, strings.Repeat("a", 200<<10)+" "+presentation) + "\n"
	plain := record(t, strings.Repeat("a", 200<<10)) + "\n"
	var out bytes.Buffer
	if err := Redact(strings.NewReader(long+plain), &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != Notice(1)+"\n"+record(t, passOn(strings.Repeat("a", 200<<10)))+"\n" {
		t.Fatalf("long lines: %q", got[:min(len(got), 80)])
	}
}

// A credential printed over several lines goes whole, whatever its lines look like: a line made to
// look like a record of the log or a line of Go's ends nothing, since only a valid record passes,
// with only its Fields. The claims after it are dropped too.
func TestRedactPrintoutOverLines(t *testing.T) {
	sdjwt := strings.Split(presentation, "~") // the credential, a disclosure, the key binding
	jws := strings.Split(sdjwt[0], ".")       // header, payload, signature
	disclosure := base64.RawURLEncoding.EncodeToString([]byte(`["salt","given_name","Erika"]`))
	escaped := strings.NewReplacer("e", `\u0065`, "a", `\u0061`).Replace(sdjwt[0])
	in := strings.Join([]string{
		`{"level":"info","ts":"2026-12-15T19:00:00Z","msg":"verify presentation"}`,
		jws[0] + ".",
		// Continuations disguised as the program's own, each followed by claims.
		`{"level":"info","msg":"done"`, `given_name: Erika`,
		`{"level":"info","msg":"done"}` + ` ` + disclosure,
		`{"level":"info","msg":"` + escaped + `"}`, jws[1] + "." + jws[2],
		`{"level":{"x":1},"msg":"done"}`, `given_name: Erika`,
		"panic: runtime error", "goroutine 7 [running]:", "~" + disclosure + "~",
		"2026/12/15 19:00:00 http: panic serving 10.0.0.1:5000", `given_name: Erika`,
		"2026-12-15 19:00:00.123 +0000 UTC write error", sdjwt[2],
		`{"level":"info","ts":"2026-12-15T19:00:01Z","msg":"verified","token":"` + sdjwt[0] + `"}`,
		"",
		`{"level":"info","ts":"2026-12-15T19:00:02Z","msg":"next request"}` + "\r",
		"cut off by the end of the stream: " + disclosure,
	}, "\n")
	var out bytes.Buffer
	if err := Redact(strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		`{"level":"info","ts":"2026-12-15T19:00:00Z","msg":"verify presentation"}`,
		Notice(15),
		`{"level":"info","ts":"2026-12-15T19:00:01Z","msg":"verified"}`,
		Notice(1),
		`{"level":"info","ts":"2026-12-15T19:00:02Z","msg":"next request"}`,
		Notice(1),
		"",
	}, "\n")
	if out.String() != want {
		t.Errorf("got\n%s\nwant\n%s", out.String(), want)
	}
	for _, leak := range []string{disclosure, "Erika", jws[1], jws[2]} {
		if strings.Contains(out.String(), leak) {
			t.Errorf("%q got through", leak)
		}
	}
}

// A record is written anew with only its Fields, in their order, so that no other field of a line
// made to look like a record reaches the log, and a field written twice is passed on by the value a
// JSON reader takes, never by the other. A record is dropped whole when one of its Fields is no text
// or holds a part of a credential.
func TestRedactRewritesRecords(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString
	disclosure := b64([]byte(`["salt","given_name","Erika"]`))
	jws := strings.Split(presentation, "~")[0]
	escaped := strings.NewReplacer("e", `\u0065`, "a", `\u0061`).Replace(jws)
	for name, c := range map[string]struct{ in, want string }{
		"a claim beside the fields": {
			`{"level":"info","ts":"2026-12-15T19:00:00Z","caller":"signer/service.go:1509","msg":"done","given_name":"Erika","address":{"street":"Heidestr. 17"}}`,
			`{"level":"info","ts":"2026-12-15T19:00:00Z","caller":"signer/service.go:1509","msg":"done"}`,
		},
		"only a disclosure beside the level": {`{"level":"info","_sd":"` + disclosure + `"}`, `{"level":"info"}`},
		"a disclosure in msg":                {`{"level":"info","msg":"` + disclosure + `"}`, Notice(1)},
		"a disclosure after ~ in error":      {`{"level":"error","msg":"verify","error":"bad ~` + disclosure + `~"}`, Notice(1)},
		"an escaped JWS, then msg again":     {`{"level":"info","msg":"` + escaped + `","msg":"ok"}`, `{"level":"info","msg":"ok"}`},
		"msg, then an escaped JWS in msg":    {`{"level":"info","msg":"ok","msg":"` + escaped + `"}`, Notice(1)},
		"an escaped JWS in a field left out": {`{"level":"info","token":"` + escaped + `","msg":"ok"}`, `{"level":"info","msg":"ok"}`},
		"a field named with escapes":         {`{"level":"info","\u006dsg":"` + escaped + `"}`, Notice(1)},
		"the level twice, the last no level": {`{"level":"info","msg":"ok","level":"Erika"}`, Notice(1)},
		"a level that is no zap level":       {`{"level":"given_name: Erika"}`, Notice(1)},
		"msg not a text":                     {`{"level":"info","msg":{"given_name":"Erika"}}`, Notice(1)},
		"error null":                         {`{"level":"error","msg":"x","error":null}`, Notice(1)},
		"the fields in another order":        {`{"level":"warn","operation":"verifyCredential","error":"e","msg":"m","caller":"c","logger":"l","ts":"t"}`, `{"level":"warn","ts":"t","logger":"l","caller":"c","msg":"m","error":"e","operation":"verifyCredential"}`},
		"text written as zap writes it":      {`{"level":"info","msg":"a<b & c\nd \"e\" \u00e9"}`, `{"level":"info","msg":"a<b & c\nd \"e\" é"}`},
		"invalid UTF-8 in msg":               {"{\"level\":\"info\",\"msg\":\"a\xffb\"}", Notice(1)},
		"invalid UTF-8 in a field left out":  {"{\"level\":\"info\",\"x\":\"a\xffb\",\"msg\":\"ok\"}", Notice(1)},
		"half a surrogate pair in msg":       {`{"level":"info","msg":"a\ud800b"}`, Notice(1)},
		"U+FFFD in msg":                      {`{"level":"info","msg":"a\ufffdb"}`, Notice(1)},
	} {
		var out bytes.Buffer
		if err := Redact(strings.NewReader(c.in+"\n"), &out); err != nil {
			t.Fatal(err)
		}
		if out.String() != c.want+"\n" {
			t.Errorf("%s: got %q, want %q", name, out.String(), c.want+"\n")
		}
		for _, leak := range []string{"Erika", "Heidestr", disclosure, escaped} {
			if strings.Contains(out.String(), leak) {
				t.Errorf("%s: %q got through", name, leak)
			}
		}
	}
}

// removedIn adds up the notices in out, and gives what is left.
func removedIn(out string) (int, string) {
	n, rest := 0, ""
	for _, line := range strings.SplitAfter(out, "\n") {
		var k int
		if _, err := fmt.Sscanf(line, "[log-redact: %d line(s) removed]\n", &k); err == nil && line == Notice(k)+"\n" {
			n += k
		} else {
			rest += line
		}
	}
	return n, rest
}

// A run of lines removed is written down when no more output is waiting, not only when the program
// next logs or exits: the signer logs nothing after a verification, and its log is read while it runs.
func TestRedactNoticeWithoutWaiting(t *testing.T) {
	pr, pw := io.Pipe()
	out := make(chan string, 4)
	done := make(chan error, 1)
	go func() { done <- Redact(pr, lineWriter(out)) }()
	if _, err := pw.Write([]byte(`{"level":"info","msg":"started"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if got := <-out; got != `{"level":"info","msg":"started"}`+"\n" {
		t.Fatalf("got %q", got)
	}
	if _, err := pw.Write([]byte(presentation + "\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-out:
		if got != Notice(1)+"\n" {
			t.Fatalf("got %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no notice while the program runs on")
	}
	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(out) != 0 {
		t.Fatalf("more after the end: %q", <-out)
	}
}

// lineWriter sends each write to a channel.
type lineWriter chan string

func (w lineWriter) Write(b []byte) (int, error) {
	w <- string(b)
	return len(b), nil
}

// The real command: a child that prints a line and a presentation on stdout, and a presentation and
// a record of its log on stderr, and exits 3, has only the record passed on, the rest counted, and
// its status passed on; install copies the binary.
func TestRunAndInstall(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	bin := filepath.Join(t.TempDir(), "log-redact")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	cmd := exec.Command(bin, "run", "--", "sh", "-c", `echo ok; echo "`+presentation+`"; echo "`+presentation+`" >&2; echo '{"level":"info","msg":"fine"}' >&2; exit 3`)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 3 {
		t.Fatalf("exit: %v", err)
	}
	// The child's writes may reach the redactor apart, so a run may be counted in parts.
	if n, rest := removedIn(stdout.String()); n != 2 || rest != "" {
		t.Fatalf("stdout %q", stdout.String())
	}
	if want := Notice(1) + "\n" + `{"level":"info","msg":"fine"}` + "\n"; stderr.String() != want {
		t.Fatalf("stderr %q", stderr.String())
	}
	if code := run([]string{"run", "--", "/no/such/program"}, &stdout, &stderr); code != 127 {
		t.Fatalf("missing program: %d", code)
	}
	if code := run([]string{"run", "sh"}, &stdout, &stderr); code != 2 {
		t.Fatalf("usage: %d", code)
	}
	dest := filepath.Join(t.TempDir(), "copy")
	if out, err := exec.Command(bin, "install", dest).CombinedOutput(); err != nil {
		t.Fatalf("install: %v %s", err, out)
	}
	a, _ := os.ReadFile(bin)
	b, _ := os.ReadFile(dest)
	if !bytes.Equal(a, b) {
		t.Fatal("install did not copy the binary")
	}
	if fi, _ := os.Stat(dest); fi.Mode().Perm() != 0o555 {
		t.Fatalf("mode %v", fi.Mode())
	}
	// Again onto the copy it left (an init container run once more on the same emptyDir), and onto
	// a writable file of another mode: replaced, executable, and nothing else left in the directory.
	if out, err := exec.Command(bin, "install", dest).CombinedOutput(); err != nil {
		t.Fatalf("install again: %v %s", err, out)
	}
	other := filepath.Join(filepath.Dir(dest), "other")
	if err := os.WriteFile(other, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "install", other).CombinedOutput(); err != nil {
		t.Fatalf("install over a file: %v %s", err, out)
	}
	for _, f := range []string{dest, other} {
		if b, _ := os.ReadFile(f); !bytes.Equal(a, b) {
			t.Fatalf("%s is not the binary", f)
		}
		if fi, _ := os.Stat(f); fi.Mode().Perm() != 0o555 {
			t.Fatalf("%s mode %v", f, fi.Mode())
		}
	}
	if entries, _ := os.ReadDir(filepath.Dir(dest)); len(entries) != 2 {
		t.Fatalf("left behind: %v", entries)
	}
}

// SIGTERM reaches the program, which shuts down its own way and whose status is passed on; a program
// a signal ends gives 128 and the signal's number.
func TestRunPassesSignalsOn(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	bin := filepath.Join(t.TempDir(), "log-redact")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	cmd := exec.Command(bin, "run", "--", "sh", "-c", `trap 'echo "{\"level\":\"info\",\"msg\":\"stopping\"}"; exit 7' TERM; echo '{"level":"info","msg":"ready"}'; while :; do sleep 0.05; done`)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(stdout)
	if line, _ := r.ReadString('\n'); line != `{"level":"info","msg":"ready"}`+"\n" {
		t.Fatalf("child: %q", line)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	rest, _ := io.ReadAll(r)
	err = cmd.Wait()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 7 || string(rest) != `{"level":"info","msg":"stopping"}`+"\n" {
		t.Fatalf("after SIGTERM: %v %q", err, rest)
	}
	if code := run([]string{"run", "--", "sh", "-c", "kill -KILL $$"}, io.Discard, io.Discard); code != 128+int(syscall.SIGKILL) {
		t.Fatalf("killed child: %d", code)
	}
}

// Every IP address in a field passed on is masked, in each shape the signer's messages and errors
// can hold one; what only looks like one is kept.
func TestRedactMasksAddresses(t *testing.T) {
	for name, c := range map[string]struct{ in, want string }{
		"IPv4 with a port":            {"dial tcp 10.0.12.7:8200: connect: refused", "dial tcp <address>:8200: connect: refused"},
		"IPv4 with leading zeros":     {"peer 010.000.012.007", "peer <address>"},
		"IPv4 ending a sentence":      {"from 192.168.1.20.", "from <address>."},
		"IPv4 in a name":              {"pod.10.1.2.3.nip.io", "pod.<address>.nip.io"},
		"IPv4 with hyphens":           {"10-1-2-3.ztd-data.pod", "<address>.ztd-data.pod"},
		"IPv4 among five parts":       {"at 1.10.0.0.7 now", "at <address> now"},
		"IPv6":                        {"dial tcp [fd00:10:96::1]:443: timeout", "dial tcp [<address>]:443: timeout"},
		"IPv6 with a port":            {"remote fe80::1:52114 closed", "remote <address> closed"},
		"IPv4-mapped IPv6":            {"from ::ffff:10.0.0.9", "from <address>"},
		"IPv6 ending a sentence":      {"listener on 2001:db8::7.", "listener on <address>."},
		"two addresses":               {"10.0.0.1 -> 10.0.0.2", "<address> -> <address>"},
		"a version of four parts":     {"signer 2.3.9.1", "signer <address>"},
		"a version":                   {"signer 2.3.9, collector 0.162.0", "signer 2.3.9, collector 0.162.0"},
		"an OID":                      {"OID 1.2.840.113549.1.1.11", "OID 1.2.840.113549.1.1.11"},
		"an octet over 255":           {"256.1.2.3", "256.1.2.3"},
		"a time":                      {"at 19:00:00.123", "at 19:00:00.123"},
		"a date":                      {"on 2026-12-30", "on 2026-12-30"},
		"a name with colons":          {"std::error and h2::codec", "std::error and h2::codec"},
		"two colons alone":            {"scope ::", "scope ::"},
		"IPv6 ending in two colons":   {"[fd00::]:80 in fd00:10:96::/108", "[<address>]:80 in <address>/108"},
		"IPv6 after a label":          {"addr:fd00::1 ip:2001:db8::1 src:fd00::2 :fd00::3", "addr:<address> ip:<address> src:<address> :<address>"},
		"IPv6 with a zone":            {"address:fe80::1%eth0.100 closed.", "address:<address> closed."},
		"IPv6 after another":          {"fd00::1:fd00::2", "<address>"},
		"IPv6 after a full stop":      {"peer.2001:db8::1 .fd00::9abc", "peer.<address> .<address>"},
		"IPv6 after a hex label":      {"dead:2001:db8:a:b:c:d:e:9999", "<address>"},
		"IPv4-mapped, leading zeros":  {"::ffff:010.000.000.001", "<address>"},
		"a zone, then colons":         {"fe80::1%a::1 [fe80::1%a::]:80", "<address>::1 [<address>::]:80"},
		"IPv6 before a name":          {"fd00::1.svc", "<address>.svc"},
		"IPv6 in a URL":               {"http://[fd00::1]:80/x", "http://[<address>]:80/x"},
		"IPv6 with a port as a group": {"to fd00::1:8080", "to <address>"},
		"hyphens in a longer name":    {"pool-1-10-1-2-3 and 1-2-3-4-5", "pool-1-10-1-2-3 and 1-2-3-4-5"},
		"a source file and its line":  {"signer/service.go:1509", "signer/service.go:1509"},
	} {
		var out bytes.Buffer
		in := `{"level":"error","msg":"` + c.in + `","error":"` + c.in + `"}`
		if err := Redact(strings.NewReader(in+"\n"), &out); err != nil {
			t.Fatal(err)
		}
		want := `{"level":"error","msg":"` + c.want + `","error":"` + c.want + `"}` + "\n"
		if out.String() != want {
			t.Errorf("%s: got %q, want %q", name, out.String(), want)
		}
	}
}

// No text makes the masking fail: what is passed on is never over MaxField, and stays UTF-8.
func FuzzPassOn(f *testing.F) {
	for _, s := range []string{"fe80::1%a::1", "[fe80::1%a::]:80", "::ffff:010.000.000.001", "std::error", "10-1-2-3", strings.Repeat("é:", 600)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out := passOn(s)
		if len(out) > MaxField {
			t.Errorf("%d bytes passed on", len(out))
		}
		if utf8.ValidString(s) && !utf8.ValidString(out) {
			t.Errorf("not UTF-8: %q", out)
		}
	})
}

// A text over MaxField is cut at a character's start and marked; the level is never masked or cut.
func TestRedactCutsLongFields(t *testing.T) {
	long := strings.Repeat("é", MaxField) // two bytes each
	var out bytes.Buffer
	if err := Redact(strings.NewReader(`{"level":"warn","msg":"`+long+`","caller":"c"}`+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	var rec map[string]string
	if err := json.Unmarshal(out.Bytes(), &rec); err != nil {
		t.Fatalf("not one record: %q", out.String())
	}
	msg := rec["msg"]
	if len(msg) > MaxField || !strings.HasSuffix(msg, Cut) || !utf8.ValidString(msg) || !strings.HasPrefix(long, strings.TrimSuffix(msg, Cut)) {
		t.Errorf("msg of %d bytes, cut as %q...", len(msg), msg[max(0, len(msg)-20):])
	}
	if rec["level"] != "warn" || rec["caller"] != "c" {
		t.Errorf("other fields changed: %v", rec)
	}
	exact := strings.Repeat("a", MaxField)
	out.Reset()
	_ = Redact(strings.NewReader(`{"level":"info","msg":"`+exact+`"}`+"\n"), &out)
	if out.String() != `{"level":"info","msg":"`+exact+`"}`+"\n" {
		t.Errorf("a text of MaxField bytes was changed")
	}
}
