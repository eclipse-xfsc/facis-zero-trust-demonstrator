#!/usr/bin/env python3
"""In-memory probes of the writer (README, "One writer", "Limits"):

  1. its HTTP call abandons a server that answers drop by drop (one byte every 0.25 s, 40 bytes) at the
     call's timeout, the whole answer included, and closes the connection: the server's next drop fails;
  2. a write whose deadline passes while the call is held between connecting and sending (a stall,
     played by a slow connect) is never sent: the server sees no request;
  3. a write before its deadline is sent;
  7. a receipt whose every string is 256 supplementary characters (four UTF-8 bytes, twelve escaped)
     is still stored in at most RECEIPT_LIMIT bytes; the key of a misplaced file with a very long path
     is at most 256 bytes;
  6. redirects: followed only where asked (the archive download), only to https, and without any
     credential header (Authorization, X-Vault-Token), whatever the host; a redirect to http, or one
     received without asking, is refused and its target sees nothing;
  5. a server that sends its status line and then its headers byte by byte is abandoned at the call's
     total timeout too (the deadline holds while the headers are parsed), and nothing of the call
     (no timer thread) outlives it;
  8. resolution is inside the total timeout: a resolver taking 3 s is abandoned at a 1 s timeout; a
     resolver failing for now (EAI_AGAIN) twice, then answering, is asked again and the call succeeds;
  4. a receipt is bounded (RECEIPT_LIMIT) however many measurements it carries.

  python3 scripts/train-writer/http_probe_test.py
"""
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import writer  # noqa: E402

seen, drip = [], {"closed_at": None}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):   # the slow drip; notes when the client has closed the connection
        self.send_response(200)
        self.send_header("Content-Length", "40")
        self.end_headers()
        try:
            for _ in range(40):
                self.wfile.write(b"x")
                self.wfile.flush()
                time.sleep(0.25)
        except (BrokenPipeError, ConnectionResetError):
            drip["closed_at"] = time.monotonic()

    def do_PUT(self):
        seen.append(self.path)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")


server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{server.server_address[1]}"
failures = 0


def check(ok, what):
    global failures
    print(("PASS  " if ok else "FAIL  ") + what)
    failures += 0 if ok else 1


def outcome(fn):
    try:
        fn()
        return "done"
    except TimeoutError:
        return "timeout"
    except writer.NotLeader:
        return "refused"
    except Exception as e:   # noqa: BLE001
        return f"{type(e).__name__}: {e}"


start = time.monotonic()
got = outcome(lambda: writer.http("GET", f"{base}/drip", raw=True, retry=False, timeout=2))
took = time.monotonic() - start
time.sleep(1)   # the server's next drops, after the client gave up
closed = drip["closed_at"] is not None and drip["closed_at"] - start < 3.5
check(got == "timeout" and took < 2.5, f"a 10 s drip abandoned at the 2 s timeout ({got} after {took:.1f} s)")
check(closed, "the connection closed with the call: the server's next drop fails")

# A stall between connecting and sending, longer than what is left before the deadline.
original = writer.connect


def slow_connect(*a, **k):
    sock = original(*a, **k)
    time.sleep(1.0)
    return sock


writer.connect = slow_connect
got = outcome(lambda: writer.http("PUT", f"{base}/late", {}, retry=False, timeout=5, deadline=time.monotonic() + 0.5))
writer.connect = original
time.sleep(0.2)
check(got == "refused" and "/late" not in seen, f"a write held past its deadline before the send is not sent ({got}; requests seen {seen})")

got = outcome(lambda: writer.http("PUT", f"{base}/write", {}, retry=False, timeout=2, deadline=time.monotonic() + 5))
check(got == "done" and "/write" in seen, f"a write before its deadline is sent ({got})")

big = {"framework": "f", "commit": "c" * 40, "outcome": "failure", "step": "x", "change_id": "chg", "operation": "add",
       "issuer_id": "i", "uuid": None, "mirror_pr": 1, "mirror_commit": "m" * 40, "writes": None, "list_sha256": None,
       "vc_hash": None, "observed_at": "2026-12-02T00:00:00Z", "mapped": True, "unmapped_reason": None,
       "measurements": [{"zone": f"zone-{i}", "component": "gateway", "actions": ["publish"], "outcome": "write-rejected",
                         "values": ["a" * 64] * 4, "detail": "d" * 500, "ok": False} for i in range(200)]}
bounded = writer.bound_receipt(big)
size = len(json.dumps(bounded, separators=(",", ":")))
check(size <= writer.RECEIPT_LIMIT and bounded["measurements_total"] == 200, f"a receipt with 200 measurements bounded to {size} bytes")

# The headers byte by byte: a status line, then one header byte every 0.1 s for 5 s.
import socketserver  # noqa: E402


class SlowHeaders(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.recv(65536)
        try:
            self.request.sendall(b"HTTP/1.1 200 OK\r\n")
            for _ in range(50):
                self.request.sendall(b"X")
                time.sleep(0.1)
        except OSError:
            pass


slow = socketserver.ThreadingTCPServer(("127.0.0.1", 0), SlowHeaders)
slow.daemon_threads = True
threading.Thread(target=slow.serve_forever, daemon=True).start()
start = time.monotonic()
got = outcome(lambda: writer.http("GET", f"http://127.0.0.1:{slow.server_address[1]}/", raw=True, retry=False, timeout=0.5))
took = time.monotonic() - start
check(got == "timeout" and took < 1.0, f"headers sent byte by byte abandoned at the 0.5 s total timeout ({got} after {took:.2f} s)")
timers = [t for t in threading.enumerate() if isinstance(t, threading.Timer) and t.is_alive()]
check(not timers, f"no timer thread of the call outlives it ({len(timers)} left)")

# Redirects, over https (a throw-away self-signed certificate for 127.0.0.1).
import ssl  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402

tls = tempfile.mkdtemp()
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=127.0.0.1",
                "-keyout", f"{tls}/key.pem", "-out", f"{tls}/cert.pem"], check=True, capture_output=True)
heard = {"target": [], "plain": []}


def serve(handler, secure):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    if secure:
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(f"{tls}/cert.pem", f"{tls}/key.pem")
        srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]


class Target(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        heard["target" if isinstance(self.connection, ssl.SSLSocket) else "plain"].append(dict(self.headers))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


target_port, plain_port = serve(Target, True), serve(Target, False)


class Redirector(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        to = {"/cross": f"https://127.0.0.1:{target_port}/archive", "/down": f"http://127.0.0.1:{plain_port}/archive"}[self.path]
        self.send_response(302)
        self.send_header("Location", to)
        self.send_header("Content-Length", "0")
        self.end_headers()


redir_port = serve(Redirector, True)
cctx = ssl._create_unverified_context()
creds = {"Authorization": "token secret-for-the-api", "X-Vault-Token": "secret-for-openbao"}
got = outcome(lambda: writer.http("GET", f"https://127.0.0.1:{redir_port}/cross", headers=creds, raw=True, ctx=cctx, retry=False, timeout=5, follow=True))
leaked = [k for h in heard["target"] for k in h if k.lower() in ("authorization", "x-vault-token")]
check(got == "done" and heard["target"] and not leaked, f"a followed redirect to another host carries no credential ({got}; leaked {leaked})")
got = outcome(lambda: writer.http("GET", f"https://127.0.0.1:{redir_port}/down", headers=creds, raw=True, ctx=cctx, retry=False, timeout=5, follow=True))
check(got.startswith("HTTPFailure") and not heard["plain"], f"a redirect from https to http is refused, its target sees nothing ({got})")
n = len(heard["target"])
got = outcome(lambda: writer.http("GET", f"https://127.0.0.1:{redir_port}/cross", headers=creds, raw=True, ctx=cctx, retry=False, timeout=5))
check(got.startswith("HTTPFailure") and len(heard["target"]) == n, f"a redirect not asked to be followed is refused ({got})")

# Bytes, not characters: 256 supplementary characters in every string of a receipt.
emoji = "\U0001F600" * 256
wide = {k: (emoji if isinstance(v, str) or v is None else v) for k, v in big.items()}
wide["measurements"] = [{"zone": emoji, "component": emoji, "outcome": emoji, "detail": emoji} for _ in range(50)]
bounded = writer.bound_receipt(wide)
size = len(json.dumps(bounded, separators=(",", ":")).encode())
check(size <= writer.RECEIPT_LIMIT, f"a receipt of 256 supplementary characters per string stored in {size} bytes")
w = writer.Writer.__new__(writer.Writer)
w.path, w.records = "deployment/train/trust-lists/f.json", "deployment/train/measurements/f/"
w.record_path = writer.re.compile(writer.re.escape(w.records) + r"([a-z][a-z0-9-]{0,62})/([a-z][a-z0-9-]{0,62})(\.previous)?\.json")
long_path = w.records + "x" * 2000 + ".json"
key = w.changes([{"filename": long_path}])[1][0][0]
check(len(json.dumps(key).encode()) <= 256, f"a misplaced file's key bounded to {len(json.dumps(key).encode())} bytes (its path {len(long_path)})")

# The resolver: slow, then failing for now.
real_getaddrinfo = writer.socket.getaddrinfo


def slow_resolver(*a, **k):
    time.sleep(3)
    return real_getaddrinfo(*a, **k)


writer.socket.getaddrinfo = slow_resolver
start = time.monotonic()
got = outcome(lambda: writer.http("GET", f"{base}/write", raw=True, retry=False, timeout=1))
took = time.monotonic() - start
writer.socket.getaddrinfo = real_getaddrinfo
check(got == "timeout" and took < 1.3, f"a 3 s resolution abandoned at the 1 s total timeout ({got} after {took:.2f} s)")
failures_left = {"n": 2}


def flaky_resolver(*a, **k):
    if failures_left["n"] > 0:
        failures_left["n"] -= 1
        raise writer.socket.gaierror(writer.socket.EAI_AGAIN, "Temporary failure in name resolution")
    return real_getaddrinfo(*a, **k)


writer.socket.getaddrinfo, writer.RETRY_BASE = flaky_resolver, 0.05
got = outcome(lambda: writer.http("PUT", f"{base}/flaky", {}, retry=True, timeout=2))
writer.socket.getaddrinfo = real_getaddrinfo
check(failures_left["n"] == 0 and got == "done" and "/flaky" in seen,
      f"EAI_AGAIN twice, then an answer: asked again, the call answered ({got})")

# A TLS handshake that never completes, though every read gets a byte: a record header announcing 16 KiB,
# then its body one byte every 0.1 s. Only the call's total deadline ends it.
class SlowHandshake(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.recv(65536)   # the ClientHello
            self.request.sendall(bytes([0x16, 0x03, 0x03, 0x40, 0x00]))
            for _ in range(60):
                self.request.sendall(b"\x00")
                time.sleep(0.1)
        except OSError:
            pass


class SlowConnect(writer.socket.socket):   # a TCP connect that takes 0.4 s of the 0.5 s budget
    def connect(self, address):
        time.sleep(0.4)
        super().connect(address)


hs = socketserver.ThreadingTCPServer(("127.0.0.1", 0), SlowHandshake)
hs.daemon_threads = True
threading.Thread(target=hs.serve_forever, daemon=True).start()
plain_socket = writer.socket.socket
writer.socket.socket = SlowConnect
try:
    start = time.monotonic()
    got = outcome(lambda: writer.http("GET", f"https://127.0.0.1:{hs.server_address[1]}/", raw=True, retry=False, timeout=0.5))
    took = time.monotonic() - start
finally:
    writer.socket.socket = plain_socket
check(got == "timeout" and took < 0.7,
      f"a slow TCP connect then a handshake fed byte by byte, together within the 0.5 s total timeout ({got} after {took:.2f} s)")

# A kernel without IPv6: the first address's socket cannot be created; the IPv4 one is used.
real_socket, real_resolve = writer.socket.socket, writer.resolve


def no_ipv6(family=writer.socket.AF_INET, *a, **k):
    if family == writer.socket.AF_INET6:
        raise OSError(97, "Address family not supported by protocol")
    return real_socket(family, *a, **k)


def v6_first(host, port, left):
    return [(writer.socket.AF_INET6, writer.socket.SOCK_STREAM, 6, "", ("::1", port, 0, 0))] + real_resolve(host, port, left)


writer.socket.socket, writer.resolve = no_ipv6, v6_first
try:
    got = outcome(lambda: writer.http("PUT", f"{base}/v4", {}, retry=False, timeout=2))
finally:
    writer.socket.socket, writer.resolve = real_socket, real_resolve
check(got == "done" and "/v4" in seen, f"an address family the kernel refuses moves on to the next address ({got})")

# The deadline cutting a TLS connection while the call is about to send: after a verified handshake,
# cut() and then the send. The send must fail, and the server must never see the request in plain text.
# (SSLSocket.shutdown() drops the TLS state first, so a send after it went out unencrypted.)
def plaintext_seen(cutter):
    raw = []
    lsock = socket_mod.socket()
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(1)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(f"{tls}/cert.pem", f"{tls}/key.pem")

    def accept():
        conn, _ = lsock.accept()
        tconn = sctx.wrap_socket(conn, server_side=True)   # handshake done here
        tconn.settimeout(2)
        try:
            while True:   # the bytes that reach the server, read below the TLS layer
                data = socket_mod.socket.recv(tconn, 4096)
                if not data:
                    break
                raw.append(data)
        except Exception:   # noqa: BLE001 - whatever the TLS layer says, only raw bytes matter
            pass
    t = threading.Thread(target=accept, daemon=True)
    t.start()
    cctx = ssl.create_default_context(cafile=f"{tls}/cert.pem")
    cctx.check_hostname = False   # the test certificate names 127.0.0.1 in its CN only; still CERT_REQUIRED
    c = cctx.wrap_socket(socket_mod.create_connection(lsock.getsockname()), server_hostname="127.0.0.1")
    cutter(c)
    sent = "sent"
    try:
        c.sendall(b"GET / HTTP/1.1\r\nAuthorization: Bearer secret-token\r\n\r\n")
    except (OSError, AttributeError, ValueError) as e:
        sent = type(e).__name__
    t.join(3)
    c.close()
    lsock.close()
    return sent, b"secret-token" in b"".join(raw)


import socket as socket_mod  # noqa: E402
sent, leaked = plaintext_seen(writer.cut)
check(sent != "sent" and not leaked, f"a send after the deadline's cut fails and nothing reaches the server in plain text ({sent}; leaked {leaked})")
# Control: the window inside SSLSocket.shutdown(), which sets _sslobj = None before the socket-level
# shutdown. A send landing there goes out in plain text: what the deadline must never cause.
sent, leaked = plaintext_seen(lambda c: setattr(c, "_sslobj", None))
check(leaked, f"control: a send inside SSLSocket.shutdown()'s window goes out unencrypted ({sent}; leaked {leaked})")

# cut() when the wrapper for the duplicate cannot be built: the duplicate descriptor is closed anyway.
pair = socket_mod.socketpair()
made = {}
real_dup, real_sock_cls = writer.os.dup, writer.socket.socket


def recording_dup(fd):
    made["fd"] = real_dup(fd)
    return made["fd"]


def refusing_socket(*a, **k):
    if "fileno" in k:
        raise OSError(88, "Socket operation on non-socket")
    return real_sock_cls(*a, **k)


writer.os.dup, writer.socket.socket = recording_dup, refusing_socket
try:
    try:
        writer.cut(pair[0])
    except OSError:
        pass
finally:
    writer.os.dup, writer.socket.socket = real_dup, real_sock_cls
try:
    os.fstat(made["fd"])
    still_open = True
except OSError:
    still_open = False
pair[0].close()
pair[1].close()
check("fd" in made and not still_open, f"cut()'s duplicate descriptor is closed when its wrapper cannot be built (open: {still_open})")

print("http_probe_test: " + ("all checks passed" if not failures else f"{failures} check(s) failed"))
sys.exit(1 if failures else 0)
