package atls_test

// Limitation N5 on the wire: when the peer's response carries an error, CMC v0.9.15 returns from
// the exchange without waiting for its own response to be sent (attestedtls attestation.go:188-190,
// the wait is at 196) and writes its handshake-complete message (attestation.go:240) while the
// goroutine of attestation.go:174-178 may still be writing the response. Each message is two writes,
// the length and the payload (backend.go:28-53). These tests drive that path with a peer that sends
// its response with an error at once, without reading first, as a CMC peer whose own attester fails
// does (attestation.go:159-178), keep every byte the real end sends after it, and name the outcome
// from the order of the four writes in those bytes (grep RACE in the -v output). A CMC peer reads the
// first frame as the response (attestation.go:182, Read at backend.go:57-83) and the second as the
// handshake-complete message (attestation.go:248):
//   - in order: it reads both, and the second states the failure (attestation.go:261-264);
//   - swapped: it reads the handshake-complete message as the response, whose error field it shares,
//     and refuses with that text (attestation.go:188-190); the response is then read as the second;
//   - no response (the handshake-complete message whole, then the end of the stream or the
//     response's length alone): as swapped, and the second read fails at the end of the stream;
//   - interleaved (the writes of the two messages mixed): the first frame takes its length from one
//     message and its body is not that message, so it is neither; the
//     read fails on the bytes (attestation.go:278-288) or waits for bytes that never come until the
//     end closes, and the end's error text is not read.
// The order is not pinned: every outcome is accepted. What holds in every outcome is pinned: the real
// end refuses and keeps no channel; the bytes after the peer's response are its own response and
// handshake-complete message, or one of them, each whole or the response cut after a length it could
// have, and nothing else (so no answer to the application bytes); and it closes within its bound.

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Fraunhofer-AISEC/cmc/attestedtls"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls"
)

// raceTimeout is the real end's HandshakeTimeout in these tests: the bound on its close when the
// peer cannot answer.
const raceTimeout = 3 * time.Second

// maxFrame caps a frame the racing peer accepts: a length read from the middle of a message body is
// usually far larger, and CMC's own reader would allocate it (backend.go:66,73).
const maxFrame = 1 << 20

// The outcomes of one run, named from the order of the real end's four writes in the stream.
const (
	raceInOrder     = "in order"    // the response, then the handshake-complete message
	raceSwapped     = "swapped"     // the handshake-complete message, then the response
	raceInterleaved = "interleaved" // the writes of the two messages mixed: the first frame is neither
	raceNoResponse  = "no response" // the handshake-complete message whole, then the end of the stream or the response's length alone
	raceNoComplete  = "no complete" // the response only, then the end of the stream
	raceNothing     = "nothing"     // the end of the stream before either message (or after the response's length alone)
)

// outcomeOf names the outcome of an order of writes that accounted matched.
func outcomeOf(order string) string {
	switch order {
	case "RL RP CL CP":
		return raceInOrder
	case "CL CP RL RP":
		return raceSwapped
	case "CL CP", "CL CP RL":
		return raceNoResponse
	case "RL RP":
		return raceNoComplete
	case "", "RL":
		return raceNothing
	}
	return raceInterleaved
}

// minResponse is the length of the smallest response CMC writes: the version alone, as in ModeClient.
// A response cut after its length must announce at least that many bytes, and at most maxFrame.
var minResponse = func() int {
	b, _ := json.Marshal(attestedtls.AtlsHandshakeResponse{Version: atlsVersion})
	return len(b)
}()

// rawFrame reads one length-prefixed frame. bad reports bytes that cannot be a frame: a zero
// length, one above maxFrame, or the stream ending inside the frame.
func rawFrame(c net.Conn, wait time.Duration) (msg []byte, bad bool, err error) {
	_ = c.SetReadDeadline(time.Now().Add(wait))
	var l [4]byte
	if n, err := io.ReadFull(c, l[:]); err != nil {
		return nil, n > 0, err
	}
	size := binary.BigEndian.Uint32(l[:])
	if size == 0 || size > maxFrame {
		return nil, true, nil
	}
	msg = make([]byte, size)
	if _, err := io.ReadFull(c, msg); err != nil {
		return nil, true, err
	}
	return msg, false, nil
}

// frameKind names a frame: a handshake-complete message carries "success", a response does not.
func frameKind(msg []byte) string {
	var m map[string]json.RawMessage
	if json.Unmarshal(msg, &m) != nil {
		return ""
	}
	if _, ok := m["version"]; !ok {
		return ""
	}
	if _, ok := m["success"]; ok {
		return "complete"
	}
	return "response"
}

// raceRun is what the racing peer saw of one handshake.
type raceRun struct {
	complete []byte // the real end's handshake-complete message, when it arrived whole
	stream   []byte // every byte the real end sent after the peer's response
	wire
}

// teeConn keeps every byte read through it.
type teeConn struct {
	net.Conn
	got []byte
}

func (c *teeConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.got = append(c.got, p[:n]...)
	return n, err
}

// stream is what accounted finds in the bytes the real end sent after the peer's response.
type stream struct {
	order    string // the writes in the order they arrived: RL, RP (response length, payload), CL, CP
	resp     []byte // the response's payload, nil when absent or cut
	complete []byte // the handshake-complete message's payload, nil when absent
	respLen  int    // the response's length prefix, 0 when absent
}

// cut reports a response whose length arrived without its payload.
func (s stream) cut() bool { return s.respLen > 0 && s.resp == nil }

// accounted splits b into the real end's two messages as CMC writes them: the response and the
// handshake-complete message, each a length write followed by a payload write (backend.go:34,43),
// the four writes in any order that keeps each length before its payload, or only one of the two
// messages, or none. The response is written by the goroutine (attestation.go:174-178), which the
// end's close can interrupt between its two writes: the response may then be its length alone (cut),
// which must lie between minResponse and maxFrame. ok is true when b is exactly that, with no byte
// left over; the response must parse as a response and the handshake-complete message as one.
func accounted(b []byte) (s stream, ok bool) {
	orders := []string{
		"RL RP CL CP", "CL CP RL RP", "RL CL RP CP", "RL CL CP RP", "CL RL RP CP", "CL RL CP RP",
		"RL RP", "CL CP", "",
		"RL CL CP", "CL CP RL", "RL", // the response cut after its length
	}
	for _, order := range orders {
		pos, lens, payload := 0, map[byte]int{}, map[byte][]byte{}
		fits := true
		for _, tok := range strings.Fields(order) {
			if tok[1] == 'L' {
				if pos+4 > len(b) {
					fits = false
					break
				}
				lens[tok[0]] = int(binary.BigEndian.Uint32(b[pos : pos+4]))
				pos += 4
				continue
			}
			n := lens[tok[0]]
			if n == 0 || pos+n > len(b) {
				fits = false
				break
			}
			payload[tok[0]] = b[pos : pos+n]
			pos += n
		}
		if !fits || pos != len(b) {
			continue
		}
		if r, has := payload['R']; has && frameKind(r) != "response" {
			continue
		}
		if c, has := payload['C']; has && frameKind(c) != "complete" {
			continue
		}
		if n, has := lens['R']; has && payload['R'] == nil && (n < minResponse || n > maxFrame) {
			continue
		}
		return stream{order: order, resp: payload['R'], complete: payload['C'], respLen: lens['R']}, true
	}
	return stream{}, false
}

// racingPeer reads the real end's request, sends its request and at once a response with an error,
// then reads the first frame as CMC reads the response, answers with a handshake-complete message
// stating its failure (as CMC does after a response it cannot use), reads the second frame and
// writes application bytes, then keeps every byte up to the end of the stream. The outcome is named
// by checkRace from those bytes. mode is the attestation mode of its request.
func racingPeer(c *tls.Conn, mode attestedtls.AttestSelect) (r raceRun) {
	if _, r.err = readFrame(c); r.err != nil { // the real end's request
		return r
	}
	req, _ := json.Marshal(attestedtls.AtlsHandshakeRequest{Version: atlsVersion, Attest: mode})
	if r.err = attestedtls.Write(req, c); r.err != nil {
		return r
	}
	resp, _ := json.Marshal(attestedtls.AtlsHandshakeResponse{Version: atlsVersion, Error: "internal error: prover: could not obtain own AR"})
	if r.err = attestedtls.Write(resp, c); r.err != nil {
		return r
	}
	tc := &teeConn{Conn: c}
	f1, b1, err1 := rawFrame(tc, wireWait)
	if err1 == nil && !b1 && frameKind(f1) == "complete" {
		r.complete = f1
	}
	mine := attestedtls.AtlsHandshakeComplete{Version: atlsVersion, Error: "atls response returned error"}
	_ = writeMsg(c, mine)
	last := time.Now()
	_, _ = c.Write(appData)
	if err1 == nil && !b1 {
		f2, b2, err2 := rawFrame(tc, wireWait)
		if err2 == nil && !b2 && frameKind(f2) == "complete" {
			r.complete = f2
		}
	}
	r.after, r.closed = afterLast(tc, wireWait)
	if r.closed {
		r.closeIn = time.Since(last)
	}
	r.stream = tc.got
	return r
}

// checkRace pins what holds in every outcome: no channel, a typed refusal, the stream after the
// peer's response made of the real end's own messages and nothing else, the connection closed within
// the timeout; and the handshake-complete message, wherever it lies in the stream, states the failure
// with an error.
func checkRace(t *testing.T, end string, r raceRun, conn net.Conn, err error) {
	t.Helper()
	if r.err != nil {
		t.Fatalf("the exchange broke off before the race: %v", r.err)
	}
	if conn != nil {
		t.Fatal("a channel was returned")
	}
	if !errors.Is(err, atls.ErrNotAttested) && !errors.Is(err, atls.ErrHandshakeTimeout) {
		t.Fatalf("got %v, want a refusal as not attested or a handshake timeout", err)
	}
	s, ok := accounted(r.stream)
	if !ok {
		t.Fatalf("the %d bytes after the peer's response are not the real end's response and handshake-complete message: %q", len(r.stream), r.stream)
	}
	if s.complete != nil {
		failureMessage(t, s.complete)
	}
	if r.complete != nil && !bytes.Equal(r.complete, s.complete) {
		t.Fatalf("the handshake-complete message read is not the one in the stream")
	}
	closedWithin(t, r.wire, raceTimeout+closeSlack)
	t.Logf("RACE %s | %s | refused %v | closed %v after the peer's last message | stream: %s | response %s, length %d | complete %v",
		end, outcomeOf(s.order), kindOf(err), r.closeIn.Round(100*time.Microsecond), orderName(s.order), presence(s), s.respLen, s.complete != nil)
}

// presence names how the response is in the stream: whole, cut after its length, or absent.
func presence(s stream) string {
	switch {
	case s.resp != nil:
		return "whole"
	case s.cut():
		return "cut"
	}
	return "absent"
}

// orderName spells an order of writes for the RACE line.
func orderName(order string) string {
	if order == "" {
		return "none"
	}
	return strings.ReplaceAll(order, " ", ",")
}

func kindOf(err error) string {
	switch {
	case errors.Is(err, atls.ErrHandshakeTimeout):
		return "ErrHandshakeTimeout"
	case errors.Is(err, atls.ErrNotAttested):
		return "ErrNotAttested"
	}
	return "other"
}

// TestErrorMessageResponseRace runs the peer-error path of N5 against a real listener and a real
// dialer in the mutual mode, and against a real listener in ModeClient (whose response is empty).
// Every outcome named above is accepted and logged, so this is not a regression pin of the order;
// the invariant of checkRace is not negotiable.
func TestErrorMessageResponseRace(t *testing.T) {
	t.Run("listener, mutual", func(t *testing.T) {
		f := newFixture(t)
		cfg := f.b.Config(t, f.a)
		cfg.HandshakeTimeout = raceTimeout
		ln := listen(t, cfg)
		acc := acceptOne(ln, 20*time.Second)
		c := fakeTLSClient(t, ln.Addr().String(), f.a)
		r := racingPeer(c, attestedtls.Attest_Mutual)
		a := <-acc
		var conn net.Conn
		if a.conn != nil {
			conn = a.conn
		}
		checkRace(t, "listener, mutual", r, conn, a.err)
	})
	t.Run("dialer, mutual", func(t *testing.T) {
		f := newFixture(t)
		cfg := f.a.Config(t, f.b)
		cfg.HandshakeTimeout = raceTimeout
		got := make(chan raceRun, 1)
		conns := make(chan *tls.Conn, 1)
		addr := fakeTLSServer(t, f.b, func(c *tls.Conn) {
			conns <- c
			got <- racingPeer(c, attestedtls.Attest_Mutual)
		})
		dc, err := dial(t, addr, cfg)
		var r raceRun
		select {
		case r = <-got:
		case <-time.After(3 * wireWait):
			t.Fatal("the hand-made server did not finish")
		}
		c := <-conns
		t.Cleanup(func() { _ = c.Close() })
		var conn net.Conn
		if dc != nil {
			conn = dc
		}
		checkRace(t, "dialer, mutual", r, conn, err)
	})
	t.Run("listener, ModeClient", func(t *testing.T) {
		f := newFixture(t)
		cfg := withMode(f.b.Config(t, f.a), atls.ModeClient)
		cfg.HandshakeTimeout = raceTimeout
		ln := listen(t, cfg)
		acc := acceptOne(ln, 20*time.Second)
		c := fakeTLSClient(t, ln.Addr().String(), f.a)
		r := racingPeer(c, attestedtls.Attest_Client)
		a := <-acc
		var conn net.Conn
		if a.conn != nil {
			conn = a.conn
		}
		checkRace(t, "listener, ModeClient", r, conn, a.err)
	})
}

// TestRaceStreamAccounting shows accounted is not vacuous: it takes each order of the four writes and
// names its outcome, and refuses application bytes after them, a message cut short, bytes that are not
// a message, and four bytes after the handshake-complete message that cannot be a response's length.
func TestRaceStreamAccounting(t *testing.T) {
	resp := []byte(`{"version":"1.2.0","report":"cmVwb3J0"}`)
	done := []byte(`{"version":"1.2.0","success":false,"error":"refused"}`)
	length := func(b []byte) []byte { return binary.BigEndian.AppendUint32(nil, uint32(len(b))) }
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	good := []struct {
		name, order, outcome, presence string
		b                              []byte
	}{
		{"in order", "RL RP CL CP", raceInOrder, "whole", cat(length(resp), resp, length(done), done)},
		{"swapped", "CL CP RL RP", raceSwapped, "whole", cat(length(done), done, length(resp), resp)},
		{"interleaved, RL CL RP CP", "RL CL RP CP", raceInterleaved, "whole", cat(length(resp), length(done), resp, done)},
		{"interleaved, RL CL CP RP", "RL CL CP RP", raceInterleaved, "whole", cat(length(resp), length(done), done, resp)},
		{"interleaved, CL RL RP CP", "CL RL RP CP", raceInterleaved, "whole", cat(length(done), length(resp), resp, done)},
		{"interleaved, CL RL CP RP", "CL RL CP RP", raceInterleaved, "whole", cat(length(done), length(resp), done, resp)},
		{"no response", "CL CP", raceNoResponse, "absent", cat(length(done), done)},
		{"no response, its length alone", "CL CP RL", raceNoResponse, "cut", cat(length(done), done, length(resp))},
		{"no complete", "RL RP", raceNoComplete, "whole", cat(length(resp), resp)},
		{"nothing", "", raceNothing, "absent", nil},
		{"the response's length alone", "RL", raceNothing, "cut", length(resp)},
		{"the response's length, then the complete", "RL CL CP", raceInterleaved, "cut", cat(length(resp), length(done), done)},
	}
	for _, g := range good {
		s, ok := accounted(g.b)
		if !ok {
			t.Errorf("%s: refused a stream of the real end's own messages", g.name)
			continue
		}
		if s.order != g.order {
			t.Errorf("%s: order %q, want %q", g.name, s.order, g.order)
		}
		if got := outcomeOf(s.order); got != g.outcome {
			t.Errorf("%s: outcome %q, want %q", g.name, got, g.outcome)
		}
		if got := presence(s); got != g.presence {
			t.Errorf("%s: response %q, want %q", g.name, got, g.presence)
		}
	}
	zero := make([]byte, 4)
	bad := map[string][]byte{
		"application bytes after":                    cat(length(resp), resp, length(done), done, appData),
		"a message cut short":                        cat(length(resp), resp, length(done), done[:10]),
		"not a message":                              cat(length(appData), appData),
		"complete cut short":                         cat(length(resp), resp, length(done)),
		"four application bytes":                     appData[:4],
		"complete, then four application bytes":      cat(length(done), done, appData[:4]),
		"four zero bytes":                            zero,
		"complete, then four zero bytes":             cat(length(done), done, zero),
		"complete, then a length below any response": cat(length(done), done, binary.BigEndian.AppendUint32(nil, uint32(minResponse-1))),
		"complete, then a length above any frame":    cat(length(done), done, binary.BigEndian.AppendUint32(nil, maxFrame+1)),
	}
	for name, b := range bad {
		if _, ok := accounted(b); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}
