// Command log-redact runs a third-party program whose logs would carry credentials. Of the program's
// stdout and stderr it passes on only the records of its zap log (one JSON object a line, its level
// first), and of each only the fields named in Fields, written anew: no byte of the line read is
// passed on as it came. A record is dropped whole when it is not valid JSON or not valid UTF-8, when
// one of those fields is not a text or holds U+FFFD, or when one holds a part of a credential
// (base64url of a JSON object with a member, as a JWS's protected header or payload is, or of an
// SD-JWT disclosure), as it is or base64-encoded again (up to twice). In what is passed on, every IP
// address is replaced by Masked and a text over MaxField bytes is cut. A line over MaxLine is
// removed unread. Every other line is dropped, and each run of lines dropped is counted by a
// notice, written as soon as no more output is waiting. It is for the OCM W-Stack signer 2.3.9, whose presentation and
// credential verification print each presentation or credential they verify to stderr, as given,
// over one line or several; the signer's image has no shell, so the wallet chart copies this binary
// into the pod first.
//
//	log-redact install PATH      copy this binary to PATH (an emptyDir the program's container mounts),
//	                             replacing what is there, so that an init container may run again
//	log-redact run -- PROGRAM [ARG...]
//	                             run PROGRAM with its output redacted; SIGTERM and SIGINT are passed on,
//	                             and its exit status is this command's (128+N when signal N ended it)
//
// Exit status: install 0 done, 1 failed; run the program's, or 127 when it could not be started;
// 2 usage.
package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"unicode/utf8"
)

const usage = `usage:
  log-redact install PATH
  log-redact run -- PROGRAM [ARG...]
`

// Notice is the line written where n lines in a row were removed.
func Notice(n int) string { return fmt.Sprintf("[log-redact: %d line(s) removed]", n) }

// b64run is a run of the base64url alphabet: a JWS's protected header lies within one, between dots,
// quotes or any other character, and may be glued to what comes before or after it (`vp_eyJ…`, a
// JSON `\n` or `\u003e` before it).
var b64run = regexp.MustCompile(`[A-Za-z0-9_-]{8,}`)

// encoded is a run that may be a JWS base64-encoded again (standard or URL alphabet), as a JSON body
// carrying the presentation as bytes prints it.
var encoded = regexp.MustCompile(`[A-Za-z0-9+/_-]{8,}={0,2}`)

// holdsCredential says whether b holds a part of a credential: base64url of a JSON object with a
// member (a JWS's protected header or payload, whole or cut short, or the "protected" or "payload"
// member of one in JSON) or of an SD-JWT disclosure (a JSON array that starts with its salt, as
// disclosureIn reads it). Or either base64-encoded again, up to depth times, from any of the four
// alignments of a run.
func holdsCredential(b []byte, depth int) bool {
	for _, r := range b64run.FindAll(b, -1) {
		if holdsEncoded(r) {
			return true
		}
	}
	if depth == 0 {
		return false
	}
	for _, r := range encoded.FindAll(b, -1) {
		for shift := 0; shift < 4; shift++ {
			if holdsCredential(decode(r[shift:]), depth-1) {
				return true
			}
		}
	}
	return false
}

// maxName is the longest member name read, in bytes between its quotes, escapes included: a name
// that runs on past it is not read further, and counts as a member.
const maxName = 64

// A JSON string read where a member name may start: no name, a name (its closing quote found), or a
// name longer than maxName.
type nameKind int

const (
	notName nameKind = iota
	name
	longName
)

// readName reads the JSON string at the start of b (b[0] is its opening quote) as a member name: any
// bytes but a raw control character (which no JSON text holds), a \ escaping the byte after it, empty
// or not, ASCII or not. It gives the index of the closing quote for a name of up to maxName bytes;
// longName when the byte after maxName is no closing quote (an escape whose byte falls past maxName
// included), or b ends at or past maxName; notName for a control character, or when b ends sooner.
func readName(b []byte) (int, nameKind) {
	for j := 1; j < len(b); j++ {
		switch c := b[j]; {
		case c == '"':
			return j, name
		case c < 0x20:
			return 0, notName
		case j > maxName:
			return 0, longName
		case c == '\\':
			if j == maxName {
				return 0, longName
			}
			j++
		}
	}
	if len(b)-1 >= maxName {
		return 0, longName
	}
	return 0, notName
}

// holdsEncoded says whether a run holds a JSON object or a disclosure, wherever it starts: the run is
// decoded from each of its four alignments, so that one glued to what comes before it decodes too.
func holdsEncoded(r []byte) bool {
	for shift := 0; shift < 4 && shift < len(r); shift++ {
		s := r[shift:]
		if len(s)%4 == 1 {
			s = s[:len(s)-1]
		}
		decoded, err := base64.RawURLEncoding.DecodeString(string(s))
		if err == nil && (objectIn(decoded) || disclosureIn.Match(decoded)) {
			return true
		}
	}
	return false
}

// objectIn says whether b holds a member of a JSON object (a JWS's protected header or payload): a
// member name followed by its colon, after a {, or a name longer than maxName there. The object
// around it is not read: one cut short (on the first line of base64 wrapped over several), however
// long, however deep, or not valid JSON after the name, still counts. Each " is tried as a name's
// start, so that no misreading of what comes before a name hides it. Linear in len(b): each name is
// read up to maxName bytes.
func objectIn(b []byte) bool {
	first := bytes.IndexByte(b, '{')
	if first < 0 {
		return false
	}
	for from := first + 1; ; {
		i := bytes.IndexByte(b[from:], '"')
		if i < 0 {
			return false
		}
		at := from + i
		from = at + 1
		end, kind := readName(b[at:])
		if kind == longName {
			return true
		}
		if kind == notName {
			continue
		}
		rest := bytes.TrimLeft(b[at+end+1:], " \t\r\n")
		if len(rest) > 0 && rest[0] == ':' {
			return true
		}
	}
}

// disclosureIn finds the start of a disclosure, whole or cut short, as a reader that takes the salt
// as it comes would accept it: [, its salt and the comma after it, when the salt is a JSON text (a \
// escaping any byte after it, a newline too) or null; and when it is a number, true, false, an empty
// object or an array holding no array (its texts read as texts, brackets in them included), the
// name after the comma as well, starting as a text. A salt
// that is an object with a member is found by objectIn. Not looked for: a salt of arrays within
// arrays, and after a salt that is no text or null, a second element that is no text (an array
// element's disclosure, which this profile does not use). The verifier refuses every salt that is
// no text before the signer is asked.
var disclosureIn = regexp.MustCompile(`(?s)\[[ \t\r\n]*(?:(?:"(?:[^"\\]|\\.)*"|null)[ \t\r\n]*,|` +
	`(?:-?[0-9][0-9.eE+-]*|true|false|\{[ \t\r\n]*\}|\[(?:[^\[\]"]|"(?:[^"\\]|\\.)*")*\])[ \t\r\n]*,[ \t\r\n]*")`)

// decode reads run in either base64 alphabet, or both mixed, padded or not, up to its last whole
// character: a run cut short in a log line is read as far as it goes.
func decode(r []byte) []byte {
	s := strings.NewReplacer("-", "+", "_", "/").Replace(string(bytes.TrimRight(r, "=")))
	if len(s)%4 == 1 {
		s = s[:len(s)-1]
	}
	decoded, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return decoded
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	switch {
	case len(args) == 2 && args[0] == "install":
		if err := install(args[1]); err != nil {
			_, _ = fmt.Fprintf(stderr, "log-redact: %v\n", err)
			return 1
		}
		return 0
	case len(args) >= 3 && args[0] == "run" && args[1] == "--":
		return runProgram(args[2], args[3:], stdout, stderr)
	}
	_, _ = fmt.Fprint(stderr, usage)
	return 2
}

// install copies this binary to a new file beside dest and renames it over dest: a dest left by an
// earlier run (read-only, mode 0555) is replaced, and a failed copy never leaves a partial dest.
func install(dest string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	in, err := os.Open(self)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.CreateTemp(filepath.Dir(dest), ".log-redact-*")
	if err != nil {
		return err
	}
	tmp := out.Name()
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, 0o555)
	}
	if err == nil {
		err = os.Rename(tmp, dest)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// runProgram starts program with its stdout and stderr through Redact, passes SIGTERM and SIGINT
// on, and returns its exit status: 128+N when signal N ended it, 127 when it could not be started.
func runProgram(program string, args []string, stdout, stderr io.Writer) int {
	// Caught before the start, so that a signal in between is passed on rather than ending this
	// process (PID 1 in the container) without the program's own shutdown.
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(signals)
	cmd := exec.Command(program, args...)
	cmd.Stdin = os.Stdin
	outR, outW := io.Pipe()
	errR, errW := io.Pipe()
	cmd.Stdout, cmd.Stderr = outW, errW
	if err := cmd.Start(); err != nil {
		_, _ = fmt.Fprintf(stderr, "log-redact: %s not started: %v\n", program, err)
		return 127
	}
	var wg sync.WaitGroup
	for _, p := range []struct {
		r *io.PipeReader
		w io.Writer
	}{{outR, stdout}, {errR, stderr}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = Redact(p.r, p.w)
			_, _ = io.Copy(io.Discard, p.r) // never block the program on a failed writer
		}()
	}
	go func() {
		for s := range signals {
			_ = cmd.Process.Signal(s)
		}
	}()
	err := cmd.Wait()
	_ = outW.Close()
	_ = errW.Close()
	wg.Wait()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit) && exit.ExitCode() >= 0:
		return exit.ExitCode()
	case errors.As(err, &exit):
		if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
	}
	return 1
}

// Fields are the fields of a record passed on, in this order: those zap's production encoder writes
// for every record, and the signer's operation. Any other field is left out, whatever it holds.
var Fields = []string{"level", "ts", "logger", "caller", "msg", "error", "operation"}

// zapLevels are the levels zap's production encoder writes.
var zapLevels = map[string]bool{"debug": true, "info": true, "warn": true, "error": true, "dpanic": true, "panic": true, "fatal": true}

// rewrite gives the record line holds, written anew with only its Fields, or false when the line is
// to be dropped: not one JSON object on one line with its level first (zap's production encoder
// escapes newlines in values), not valid JSON or not valid UTF-8, its level not one of zap's, one of
// its Fields not a text, holding U+FFFD (what a JSON reader puts for a \u escape of half a surrogate
// pair, so that what is written would not be what was read), or holding a part of a credential. A
// field written twice counts by its last value, as it reads in JSON; the value left out is never
// passed on. Every field but the level is passed on masked and cut (passOn).
func rewrite(line []byte) ([]byte, bool) {
	line = bytes.TrimRight(line, "\r\n")
	if !bytes.HasPrefix(line, []byte(`{"level":`)) || !utf8.Valid(line) || !json.Valid(line) {
		return nil, false
	}
	var rec map[string]json.RawMessage
	if json.Unmarshal(line, &rec) != nil {
		return nil, false
	}
	var out bytes.Buffer
	out.WriteByte('{')
	for _, name := range Fields {
		raw, ok := rec[name]
		if !ok {
			continue
		}
		var value string
		if raw = bytes.TrimSpace(raw); len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil ||
			strings.ContainsRune(value, utf8.RuneError) || holdsCredential([]byte(value), 2) {
			return nil, false
		}
		if name == "level" && !zapLevels[value] {
			return nil, false
		}
		if name != "level" {
			value = passOn(value)
		}
		if out.Len() > 1 {
			out.WriteByte(',')
		}
		out.Write(jsonText(name))
		out.WriteByte(':')
		out.Write(jsonText(value))
	}
	out.WriteString("}\n")
	return out.Bytes(), true
}

// MaxField is the most bytes of a field's text passed on; a longer text is cut to fit, at a character's
// start, and ends with Cut. The signer's messages and errors are far shorter; what it prints of a
// request it could not read is not.
const MaxField = 1024

// Cut ends a text that was cut, and Masked stands for each IP address in a text passed on.
const (
	Cut    = " [cut]"
	Masked = "<address>"
)

// passOn gives value as it is passed on: its IP addresses masked, then cut to MaxField.
func passOn(value string) string {
	value = maskAddresses(value)
	if len(value) <= MaxField {
		return value
	}
	end := MaxField - len(Cut)
	for end > 0 && !utf8.RuneStart(value[end]) {
		end--
	}
	return value[:end] + Cut
}

var (
	// v6Run is a run of the characters of an IPv6 address with two colons at least (an IPv4-mapped
	// one included); v4Dotted four or more dotted numbers; v4Dashed four numbers joined by
	// hyphens, as in a pod's DNS name.
	v6Run    = regexp.MustCompile(`[0-9A-Fa-f.:]*:[0-9A-Fa-f.:]*:[0-9A-Fa-f.:]*`)
	v4Dotted = regexp.MustCompile(`[0-9]+(?:\.[0-9]+){3,}`)
	v4Dashed = regexp.MustCompile(`[0-9]{1,3}(?:-[0-9]{1,3}){3}`)
)

// maskAddresses replaces each IP address in s by Masked:
//   - IPv6, also with its last 32 bits dotted: a run of its characters is masked from the first
//     place where an address starts to the run's end (a port or more groups after the address
//     included, a colon or full stop ending a sentence not), with a zone after it; an address starts
//     at the run, when no letter, digit or underscore stands before it, or after one of the run's
//     colons or full stops (addr:fd00::1, peer.2001:db8::1), and ends where no letter, digit or
//     underscore follows (std::error is a name, and "::" alone is no address);
//   - IPv4, dotted with leading zeros or not, whatever stands next to it; a dotted number of five
//     parts or more is masked whole when four parts in a row make an address;
//   - IPv4 joined by hyphens (10-1-2-3), when no letter, digit or hyphen stands next to it.
//
// It masks rather more than less: an OID or a version whose four parts in a row are numbers up to
// 255, and a name such as dead::beef, read as addresses.
func maskAddresses(s string) string {
	s = maskV6(s)
	s = replaceMatches(s, v4Dotted, func(s string, i, j int) (int, int, bool) {
		parts := strings.Split(s[i:j], ".")
		for k := 0; k+4 <= len(parts); k++ {
			if v4Parts(parts[k : k+4]) {
				return i, j, true
			}
		}
		return 0, 0, false
	})
	return replaceMatches(s, v4Dashed, func(s string, i, j int) (int, int, bool) {
		if wordByte(s, i-1) || wordByte(s, j) || byteAt(s, i-1) == '-' || byteAt(s, j) == '-' {
			return 0, 0, false
		}
		return i, j, v4Parts(strings.Split(s[i:j], "-"))
	})
}

// maxV6 is the length of the longest IPv6 address text, an IPv4-mapped one, without a zone.
const maxV6 = len("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255")

// maskV6 replaces by Masked each IPv6 address in s, as maskAddresses describes.
func maskV6(s string) string {
	var b strings.Builder
	last := 0
	for _, m := range v6Run.FindAllStringIndex(s, -1) {
		i, j := m[0], m[1]
		for p := max(i, last); p < j; p++ {
			if p == i && wordByte(s, i-1) || p > i && s[p-1] != ':' && s[p-1] != '.' {
				continue
			}
			e := v6End(s, p, j)
			if e < 0 {
				continue
			}
			end := j
			for end > e && (s[end-1] == ':' || s[end-1] == '.') {
				end--
			}
			if end == j && byteAt(s, j) == '%' && zoneByte(s, j+1) {
				for end = j + 1; zoneByte(s, end); end++ {
				}
				for s[end-1] == '.' || s[end-1] == '-' {
					end--
				}
			}
			b.WriteString(s[last:p])
			b.WriteString(Masked)
			last = end
			break
		}
	}
	b.WriteString(s[last:])
	return b.String()
}

// zoneByte tells whether s holds at i a character of an IPv6 zone: a letter, a digit, an
// underscore, a hyphen or a full stop.
func zoneByte(s string, i int) bool {
	return wordByte(s, i) || byteAt(s, i) == '-' || byteAt(s, i) == '.'
}

// v6End is the end of the longest IPv6 address that starts at p in the run of s that ends at j, or
// -1 when there is none.
func v6End(s string, p, j int) int {
	for e := min(j, p+maxV6); e > p; e-- {
		if e < j && s[e] != ':' && s[e] != '.' || e == j && wordByte(s, j) {
			continue
		}
		if tok := s[p:e]; tok != "::" {
			if a, err := netip.ParseAddr(tok); err == nil && a.Is6() {
				return e
			}
		}
	}
	return -1
}

// replaceMatches replaces by Masked the part of each match of re in s that keep accepts.
func replaceMatches(s string, re *regexp.Regexp, keep func(s string, i, j int) (int, int, bool)) string {
	var b strings.Builder
	last := 0
	for _, m := range re.FindAllStringIndex(s, -1) {
		if i, j, ok := keep(s, m[0], m[1]); ok {
			b.WriteString(s[last:i])
			b.WriteString(Masked)
			last = j
		}
	}
	b.WriteString(s[last:])
	return b.String()
}

// v4Parts tells whether parts are the four numbers of an IPv4 address, leading zeros allowed.
func v4Parts(parts []string) bool {
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 3 || !allDigits(p) {
			return false
		}
		if atoi(p) > 255 {
			return false
		}
	}
	return true
}

func atoi(p string) int {
	n := 0
	for i := 0; i < len(p); i++ {
		n = n*10 + int(p[i]-'0')
	}
	return n
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

func byteAt(s string, i int) byte {
	if i < 0 || i >= len(s) {
		return 0
	}
	return s[i]
}

// wordByte tells whether s holds a letter, a digit or an underscore at i.
func wordByte(s string, i int) bool {
	c := byteAt(s, i)
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// jsonText writes s as a JSON text, with <, > and & as they are.
func jsonText(s string) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // a string always encodes
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// MaxLine is the longest line read, newline included: a longer one is not kept, only skipped up to
// its newline or the end of the output, and counted as one line removed. A record of the signer's
// log is far shorter; what it prints of a credential, as long as the signer's request limit lets it.
const MaxLine = 1 << 20

// readLine reads up to the next newline, or the end of r: the line, or long when it is over MaxLine.
func readLine(br *bufio.Reader) (line []byte, long bool, err error) {
	for {
		var part []byte
		part, err = br.ReadSlice('\n')
		if !long && len(line)+len(part) > MaxLine {
			long, line = true, nil
		}
		if !long {
			line = append(line, part...)
		}
		if err != bufio.ErrBufferFull {
			return line, long, err
		}
	}
}

// Redact copies r to w line by line, passing on the records of the program's log as rewrite writes
// them. Every other line is dropped, whatever it holds: what the signer prints of a credential or
// presentation, over one line or several, and Go's own output (its standard log, a panic and its
// goroutine stacks). A line of a printout made to look like a record passes as a record does, with
// only its Fields, and only if none holds a part of a credential. The lines dropped in a row are
// counted, and Notice gives their number before the next line that passes, when no more output is
// waiting to be read, and when the output ends; a run written over several writes may so be counted
// in parts. A last line without a newline is judged too; a line over MaxLine is removed unread.
func Redact(r io.Reader, w io.Writer) error {
	br := bufio.NewReaderSize(r, 64<<10)
	removed := 0
	notice := func() error {
		if removed == 0 {
			return nil
		}
		_, err := io.WriteString(w, Notice(removed)+"\n")
		removed = 0
		return err
	}
	for {
		line, long, err := readLine(br)
		if long || len(line) > 0 {
			rec, ok := []byte(nil), false
			if !long {
				rec, ok = rewrite(line)
			}
			if !ok {
				removed++
				// Nothing more waiting: the run is written down now, not when the program next logs,
				// which it may not do for long (the signer logs nothing after a verification).
				if br.Buffered() == 0 && err == nil {
					if nerr := notice(); nerr != nil {
						return nerr
					}
				}
			} else {
				if nerr := notice(); nerr != nil {
					return nerr
				}
				if _, werr := w.Write(rec); werr != nil {
					return werr
				}
			}
		}
		if err != nil {
			if nerr := notice(); nerr != nil {
				return nerr
			}
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}
