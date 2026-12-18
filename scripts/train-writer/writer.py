#!/usr/bin/env python3
"""The single writer of one framework's TRAIN trust list (docs/train-trust-lists.md, D1 to D4).

  writer.py once     one pass: bootstrap if there is no checkpoint, process the new upstream commits,
                     deliver the receipts waiting in the outbox
  writer.py run      a pass every TRAIN_WRITER_POLL seconds, for ever; exits 2 when the bootstrap is
                     refused, so the pod never becomes ready and an install waiting for it fails

A pass reads the upstream branch, walks its first-parent history back to the checkpoint and takes
every commit that changed deployment/train/trust-lists/<framework>.json or a measurement record
deployment/train/measurements/<framework>/<zone>/<component>.json (D17), oldest first, each pinned
to itself: the file is read from that commit's archive and handed to reconcile.sh apply, which
validates, writes the difference and reads it back; then each component whose records the commit
changed is made to follow them (D18, Git mirrors TRAIN): its entry accepts exactly the values of
<component>.json (current) and, during a rollout, <component>.previous.json, written with publish.sh
publish and prune and read back; both files gone, the entry is removed (publish.sh remove, with the
record as it was in the parent commit); a .previous.json without a current file is refused. Then
the checkpoint (ConfigMap
train-writer-<framework>, key state.json) advances to that commit and the commit's receipt enters
its outbox, in one update. Commits are never squashed: an add then a remove are two receipts.
A commit that is refused (the file, a 4xx answer other than 429, a read-back that differs) blocks the
framework: the checkpoint stays on it, marked, and nothing is applied again until a later commit
changes the file or a record. A transport failure (no answer, a timeout, a 5xx or 429 from the TSPA, the token
endpoint or GitHub) is asked again inside the pass, with exponential backoff, at most
TRAIN_WRITER_RETRY_ATTEMPTS times (5) and not past TRAIN_WRITER_RETRY_BUDGET seconds (120) of waiting
and trying, starting at TRAIN_WRITER_RETRY_BASE seconds (2: then 4, 8, 16); still failing, the commit
stays pending, not blocked: the checkpoint does not move and the next pass takes it again. A receipt is mapped when the upstream pull request that merged
the commit carries the change metadata (change_id, operation, issuer_id, mirror_pr, mirror_commit,
one "key: value" line each) and the mirror's pull request it names was merged as mirror_commit with
the same change_id; a mapped receipt is delivered as a check run on mirror_commit through the
receipt App, and stays in the outbox until GitHub accepts it. Every receipt is printed as
RECEIPT_JSON=<json>; nothing else of a pass is a record.
With TRAIN_WRITER_RESIGN=1 a pass ends by re-signing the list when its VC is due (resign below).

The walk back from the branch's head to the checkpoint is limited to WALK_LIMIT (200) first-parent
commits: a checkpoint further back, or no longer on the first-parent history (a force push), is a
history the writer cannot follow; it says so (event history-lost) and exits 3, in both modes, so the
pod restarts and fails again until an operator acts (README, "Limits").

Bootstrap, when the checkpoint holds no state: refused (exit 2, nothing written) unless the file
exists at the upstream head, the trust list exists in the TSPA and reconcile.sh verify finds that
the list follows the file; the checkpoint then starts at that head.

Environment:
  TRAIN_FRAMEWORK          the framework
  UPSTREAM_REPO            owner/name of the repository whose branch is applied; UPSTREAM_BRANCH (main)
  MIRROR_REPO              owner/name of the submission repository the receipts are posted to
  GITHUB_API               default https://api.github.com
  TSPA_URL, OIDC_TOKEN_URL as reconcile.sh reads them
  BAO_ADDR                 OpenBao: login with the role BAO_ROLE (train-writer) and the projected token
                           BAO_JWT_FILE; reads secret/data/train/receipt-app {app_id, private_key} and
                           secret/data/train/tspa-client {client_id, client_secret}. Without BAO_ADDR:
                           RECEIPT_APP_ID, RECEIPT_APP_KEY_FILE, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET
  KUBERNETES_API           default https://kubernetes.default.svc, with the pod's ServiceAccount token
                           and CA; an http:// address (kubectl proxy) is called without them
  TRAIN_WRITER_NAMESPACE   the checkpoint's namespace (default: the pod's)
  TRAIN_WRITER_STATE_DIR   reconcile.sh's records (default /tmp/train-writer)
  TRAIN_WRITER_POLL        seconds between passes (default 60)
  TRAIN_WRITER_RESIGN      1 to re-sign the list (D4) once its VC is older than TRAIN_WRITER_RESIGN_AFTER
                           seconds (default 518400, six days); off until the weekly job is retired
  TRAIN_WRITER_RETRY_ATTEMPTS, TRAIN_WRITER_RETRY_BASE, TRAIN_WRITER_RETRY_BUDGET
                           the retries of a transport failure (D13): 5 attempts, backoff from 2 s
                           doubling, no new attempt once 120 s would be passed
  TRAIN_WRITER_HOLDER      the writer's identity in the Lease (default the host name: the pod's name)
  TRAIN_WRITER_LEASE_SECONDS  the Lease's duration (default 120)
  TRAIN_WRITER_SKEW_SECONDS, TRAIN_WRITER_REQUEST_TIMEOUT   the clock-skew margin (30) and the timeout of one
                           TSPA write (15)
One writer (P1-5), lease-based mutual exclusion, not fencing (README, "One writer"): the Lease
train-writer-<framework> is taken at the start of a pass and renewed, by compare-and-swap, before every
script run or retry, every re-signing write and every checkpoint write; a renewal that finds the Lease
changed by anyone else ends the pass. No TSPA send starts after renew + LEASE - SKEW - REQUEST_TIMEOUT
- PAUSE (checked right before each send; the scripts get it as TRAIN_WRITE_DEADLINE), and each request
is abandoned at REQUEST_TIMEOUT, so the writes end before any writer whose clock is at most SKEW ahead
can take the Lease over, provided the process stalls at most PAUSE between check and send and the
TSPA executes or discards a request within REQUEST_TIMEOUT of its sending, transit included. Not
fencing: the TSPA has none.
  TRAIN_WRITER_PAUSE_SECONDS   the pause margin (5)
Exit: 0 a pass done (once); 2 bootstrap refused; 3 history lost (WALK_LIMIT); once raises any other
failure, run logs it (pass-failed) and tries again at the next poll.
No token, key or secret reaches any output. Standard library only.
"""
import base64
import hashlib
from http.client import HTTPConnection, HTTPException, HTTPResponse, HTTPSConnection
import io
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
RECONCILE = os.path.join(ROOT, "scripts", "train-trust-list", "reconcile.sh")
PUBLISH = os.path.join(ROOT, "scripts", "train-publish", "publish.sh")
MEASUREMENT_SCHEMA = os.path.join(ROOT, "docs", "contracts", "measurement-record.v1.schema.json")
DATE_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})")
# publish.sh's UUID of a measurement entry: uuid5(PUBLISH_NS, "<zone>/<component>").
PUBLISH_NS = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/eclipse-xfsc/facis-zero-trust-demonstrator/train-publish")
sys.path.insert(0, os.path.join(ROOT, "scripts", "train-trust-list"))
from desired_state import SCHEMA_PATH, TEMPLATE_PATH, entry_uuid, is_managed, live_entries, marker, render_entry, schema_errors, sti_of  # noqa: E402

SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"
META_KEYS = ("change_id", "operation", "issuer_id", "mirror_pr", "mirror_commit")
WALK_LIMIT = 200
# P1-5: the writer holds the Lease train-writer-<framework> (coordination.k8s.io) while it writes.
HOLDER = os.environ.get("TRAIN_WRITER_HOLDER") or socket.gethostname()
LEASE_SECONDS = int(os.environ.get("TRAIN_WRITER_LEASE_SECONDS", "120"))
SKEW_SECONDS = int(os.environ.get("TRAIN_WRITER_SKEW_SECONDS", "30"))          # the most two nodes' clocks may differ
REQUEST_TIMEOUT = int(os.environ.get("TRAIN_WRITER_REQUEST_TIMEOUT", "15"))     # the longest one TSPA write may take
PAUSE_SECONDS = int(os.environ.get("TRAIN_WRITER_PAUSE_SECONDS", "5"))          # the longest stall between check and send
# The last send starts by renew + WRITE_WINDOW + PAUSE and ends within REQUEST_TIMEOUT, so by renew +
# LEASE - SKEW: before any other writer, whose clock is at most SKEW ahead, can see the lease expired.
WRITE_WINDOW = LEASE_SECONDS - SKEW_SECONDS - REQUEST_TIMEOUT - PAUSE_SECONDS
# The checkpoint is one ConfigMap (at most 1 MiB), bounded by counts: at most OUTSTANDING_LIMIT
# outstanding components, each keeping one record of at most RECORD_LIMIT bytes, and at most
# OUTBOX_LIMIT + 1 receipts of at most RECEIPT_LIMIT bytes: 24 x (16 KiB + 256 B key) + 41 x 8 KiB
# + the rest (< 2 KiB) < 720 KiB, under SAVE_LIMIT (README, "Limits").
OUTSTANDING_LIMIT = int(os.environ.get("TRAIN_WRITER_OUTSTANDING_LIMIT", "24"))
OUTBOX_LIMIT = int(os.environ.get("TRAIN_WRITER_OUTBOX_LIMIT", "40"))
RECEIPT_LIMIT = 8 * 1024       # a stored receipt, at most (bound_receipt)
SAVE_LIMIT = 900 * 1024        # a checkpoint above this is never written (the ConfigMap's hard limit is 1 MiB)
RECORD_LIMIT = 16 * 1024       # the largest measurement record accepted, file and stored form
FILE_LIMIT = 256 * 1024        # the largest framework file accepted
COMPARE_LIMIT = 300            # the most files GitHub's compare API lists
MANAGED = "deployment/train/"  # the subtree holding every file the writer applies
RESIGN_ID = "train-writer-resign"
RETRY_ATTEMPTS = int(os.environ.get("TRAIN_WRITER_RETRY_ATTEMPTS", "5"))
RETRY_BASE = float(os.environ.get("TRAIN_WRITER_RETRY_BASE", "2"))
RETRY_BUDGET = float(os.environ.get("TRAIN_WRITER_RETRY_BUDGET", "120"))
# A line reconcile.sh or publish.sh writes on stderr for a transport failure, and only for one: no
# answer, or a 5xx or 429 answer, from the token endpoint or the TSPA. Anchored at the scripts' own
# prefix, so a plan line naming an issuer can never match.
TRANSIENT_LINE = re.compile(r"^train-(?:trust-list|publish): (?:(?:token endpoint|TSPA) unreachable"
                            r"|(?:token endpoint|reading the trust list(?: back)?|TSPA) answered (?:5\d\d|429)\b)", re.M)


def env(name, default=None):
    v = os.environ.get(name, default)
    if v is None or v == "":
        raise SystemExit(f"train-writer: {name} must be set")
    return v


def publication_value(rec):
    """The entry's publication for a record: its id with the image and the measurement it is made for, the
    value publish.sh writes (publication_value there)."""
    return f"{rec['publication']};image-digest={rec['image'].split('@', 1)[-1]};TEEM-sha256={rec['measurement']['value']}"


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(event, **fields):
    print(json.dumps({"ts": now(), "event": event, **fields}, separators=(",", ":")), flush=True)


class HTTPFailure(Exception):
    def __init__(self, status, url):
        super().__init__(f"HTTP {status} from {urllib.parse.urlsplit(url)._replace(query='').geturl()}")
        self.status = status


class Transient(Exception):
    """A script's transport failure (TRANSIENT_LINE)."""


class NotLeader(Exception):
    """This writer does not hold the framework's Lease: it writes nothing (P1-5)."""


class HistoryLost(RuntimeError):
    """The checkpoint is not within WALK_LIMIT first-parent commits of the branch's head."""


def fit(text, limit):
    """text cut, and marked, so that its JSON form is at most limit bytes (UTF-8 and escapes counted)."""
    if len(json.dumps(text).encode()) <= limit:
        return text
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if len(json.dumps(text[:mid] + "[cut]").encode()) <= limit:
            lo = mid
        else:
            hi = mid - 1
    return text[:lo] + "[cut]"


def bound_receipt(r):
    """The receipt as the outbox stores it, at most RECEIPT_LIMIT bytes serialised: past that, every
    string is cut to 256 bytes, the measurements keep only zone, component and outcome (64 bytes each),
    as many as fit, measurements_total counting them all. The full receipt is in the writer's log."""
    size = lambda x: len(json.dumps(x, separators=(",", ":")).encode())
    if size(r) <= RECEIPT_LIMIT:
        return r
    ms = r.get("measurements") or []
    out = {k: (fit(v, 256) if isinstance(v, str) else v) for k, v in r.items()}
    out["measurements_total"] = len(ms)
    out["measurements"] = [{k: (fit(str(m.get(k)), 64) if m.get(k) is not None else None) for k in ("zone", "component", "outcome")} for m in ms]
    while out["measurements"] and size(out) > RECEIPT_LIMIT:
        out["measurements"].pop()
    if size(out) > RECEIPT_LIMIT:   # a receipt has some twenty fields of at most 256 bytes each
        raise RuntimeError(f"a receipt bounded to {size(out)} bytes is still over {RECEIPT_LIMIT}")
    return out


def resolve(host, port, left):
    """getaddrinfo, waited for at most what is left of the call: the resolver has no timeout of its own,
    so it runs in a short-lived thread that is abandoned, not waited for, past the deadline (it only
    resolves; nothing is sent from it)."""
    got = {}

    def run():
        try:
            got["infos"] = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as e:
            got["error"] = e
    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(left())
    if worker.is_alive():
        raise TimeoutError(f"resolving {host} took longer than the call's timeout")
    if "error" in got:
        raise got["error"]
    return got["infos"]


def cut(sock):
    """Shut the connection down under sock without touching sock itself: shutdown(2) acts on the
    connection, so a duplicate descriptor reaches it. Never SSLSocket.shutdown(), which drops the TLS
    state first: a send racing with it would go out in plain text. After this every read and write on
    sock fails with an OSError."""
    fd = os.dup(sock.fileno())
    try:
        dup = socket.socket(fileno=fd)
    except BaseException:
        os.close(fd)   # the wrapper never owned it
        raise
    try:
        dup.shutdown(socket.SHUT_RDWR)
    finally:
        dup.close()


def connect(host, port, left, secure, ctx, hold=lambda sock: None):
    """A socket connected to host:port within what is left of the call, TLS included for https. Each
    socket is handed to hold() before it is used, so the call's deadline timer can shut it down during
    the TCP connect and the TLS handshake alike. A family the kernel refuses (no IPv6) moves on to the
    next address."""
    error = OSError(f"no address for {host}")
    for family, kind, proto, _, address in resolve(host, port, left):
        sock = None
        try:
            sock = socket.socket(family, kind, proto)
            hold(sock)
            sock.settimeout(left())
            sock.connect(address)
            if secure:
                sock = (ctx or ssl.create_default_context()).wrap_socket(
                    sock, server_hostname=host, do_handshake_on_connect=False)
                hold(sock)
                sock.settimeout(left())
                sock.do_handshake()
            return sock
        except OSError as e:   # ssl.SSLError included; the deadline's cut() leaves only OSErrors
            if sock is not None:
                sock.close()
            error = e
    raise error


def transient(e):
    """D13: a transport failure, worth asking again; anything else is an answer and is not. A resolver
    that fails for now (EAI_AGAIN) is one; a name that does not exist is not."""
    if isinstance(e, socket.gaierror):
        return e.errno == socket.EAI_AGAIN
    if isinstance(e, HTTPFailure):
        return e.status >= 500 or e.status == 429
    return isinstance(e, (Transient, urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError, HTTPException))


def retrying(what, fn):
    """fn(), asked again on a transport failure with exponential backoff, within the attempts and the
    time budget; the last failure, or any other, is raised."""
    start = time.monotonic()
    for attempt in range(1, RETRY_ATTEMPTS + 1):
        try:
            return fn()
        except Exception as e:
            delay = RETRY_BASE * 2 ** (attempt - 1)
            if not transient(e) or attempt == RETRY_ATTEMPTS or time.monotonic() - start + delay > RETRY_BUDGET:
                raise
            log("retry", what=what, attempt=attempt, error=str(e), delay=delay)
            time.sleep(delay)


CREDENTIAL_HEADERS = ("authorization", "x-vault-token", "proxy-authorization", "cookie")


def http(method, url, body=None, headers=None, raw=False, ctx=None, retry=None, timeout=60, deadline=None, hops=5, follow=False):
    """One HTTP call, in the calling thread, connection, request and the whole answer within timeout
    seconds: the socket's timeout is what is left of it before the connection and before every read,
    and past it the connection is closed (a server answering drop by drop is abandoned at timeout).
    Nothing of the call outlives it. With retry, a transport failure is asked again (D13); by default
    only a read (GET) is: a write whose answer was lost may have run, so it is retried, if at all, by a
    caller that can tell (retry=True for an idempotent one: a login, a token). deadline: a monotonic
    time checked after the connection, immediately before the request is sent; past it, NotLeader and
    nothing is sent (the lease's write deadline). follow: a GET only, the archive download alone, may
    follow a redirect, only to an https URL, and never with a credential header; any other redirect is
    refused (HTTPFailure with its status)."""
    if retry is None:
        retry = method == "GET"
    if retry:
        return retrying(f"{method} {urllib.parse.urlsplit(url).path}", lambda: http(method, url, body, headers, raw, ctx, False, timeout, deadline, hops, follow))
    data = json.dumps(body).encode() if isinstance(body, (dict, list)) else body
    hdrs = dict(headers or {})
    hdrs.setdefault("User-Agent", "train-writer")   # GitHub refuses a request without one
    if isinstance(body, (dict, list)):
        hdrs["Content-Type"] = "application/json"
    u = urllib.parse.urlsplit(url)
    end = time.monotonic() + timeout

    def left():
        rest = end - time.monotonic()
        if rest <= 0:
            raise TimeoutError(f"no complete answer within {timeout} s from {u._replace(query='').geturl()}")
        return rest
    secure = u.scheme == "https"
    port = u.port or (443 if secure else 80)
    conn = (HTTPSConnection if secure else HTTPConnection)(u.hostname, port)
    resp, expired, held = None, threading.Event(), {}

    def expire():   # at the total deadline: whatever is under way (connection, headers, body) ends now
        expired.set()
        try:
            cut(held["sock"])
        except (KeyError, OSError, ValueError):
            pass
    timer = threading.Timer(left(), expire)   # armed first: resolution and connection are inside the timeout
    timer.daemon = True
    timer.start()
    try:
        sock = held["sock"] = connect(u.hostname, port, left, secure, ctx, hold=lambda s: held.__setitem__("sock", s))
        conn.sock = sock   # the connection sends on this socket and opens none of its own
        if deadline is not None and time.monotonic() >= deadline:
            raise NotLeader("the write deadline passed before the request was sent")
        sock.settimeout(left())
        conn.request(method, (u.path or "/") + (f"?{u.query}" if u.query else ""), body=data, headers=hdrs)
        sock.settimeout(left())
        # Read from the connection's own socket, which only the finally below closes (getresponse
        # would close it early on a response that ends the connection).
        resp = HTTPResponse(sock, method=method)
        resp.begin()
        chunks = []
        while True:
            sock.settimeout(left())
            chunk = resp.read1(65536)
            if not chunk:
                break
            chunks.append(chunk)
        if expired.is_set():   # an answer cut short by the deadline is not an answer
            raise TimeoutError("the total deadline passed")
    except (OSError, HTTPException) as e:   # socket.timeout included (3.9's is not TimeoutError)
        if expired.is_set() or isinstance(e, socket.timeout):
            raise TimeoutError(f"no complete answer within {timeout} s from {u._replace(query='').geturl()}: {e}") from None
        raise
    finally:
        timer.cancel()   # nothing of the call outlives it (a resolution abandoned at the timeout aside)
        timer.join()
        if resp is not None:
            resp.close()
        conn.close()
        if "sock" in held:   # a socket connect() registered but never handed to the connection
            held["sock"].close()
    if resp.status in (301, 302, 303, 307, 308):
        # Followed only where asked (GitHub's archive answers with a redirect to codeload.github.com),
        # within what is left of the same timeout, only to https, and without any credential, whatever
        # the host: the redirect's target is not the service the credentials were meant for.
        target = urllib.parse.urljoin(url, resp.getheader("Location") or "")
        if not (follow and method == "GET" and hops > 0 and urllib.parse.urlsplit(target).scheme == "https"):
            raise HTTPFailure(resp.status, url)
        return http("GET", target, None, {k: v for k, v in hdrs.items() if k.lower() not in CREDENTIAL_HEADERS},
                    raw, ctx, False, left(), deadline, hops - 1, True)
    if resp.status >= 400:
        raise HTTPFailure(resp.status, url)
    payload = b"".join(chunks)
    return payload if raw else json.loads(payload or b"null")


# ---- secrets: OpenBao through Kubernetes auth, or the environment ---------------------------------
def secrets():
    if not os.environ.get("BAO_ADDR"):
        key_file = os.environ.get("RECEIPT_APP_KEY_FILE")
        return {"app_id": os.environ.get("RECEIPT_APP_ID"),
                "private_key": open(key_file).read() if key_file else None,
                "client_id": os.environ.get("OIDC_CLIENT_ID"), "client_secret": os.environ.get("OIDC_CLIENT_SECRET")}
    addr = os.environ["BAO_ADDR"].rstrip("/")
    jwt = open(os.environ.get("BAO_JWT_FILE", "/var/run/secrets/openbao/token")).read().strip()
    login = http("POST", f"{addr}/v1/auth/kubernetes/login", {"role": os.environ.get("BAO_ROLE", "train-writer"), "jwt": jwt}, retry=True)
    tok = {"X-Vault-Token": login["auth"]["client_token"]}
    app = http("GET", f"{addr}/v1/secret/data/train/receipt-app", headers=tok)["data"]["data"]
    client = http("GET", f"{addr}/v1/secret/data/train/tspa-client", headers=tok)["data"]["data"]
    return {"app_id": app.get("app_id"), "private_key": app.get("private_key"),
            "client_id": client.get("client_id"), "client_secret": client.get("client_secret")}


# ---- GitHub: the receipt App's JWT and installation token ---------------------------------------
def _der(b, i):
    tag, length = b[i], b[i + 1]
    i += 2
    if length & 0x80:
        n = length & 0x7F
        length, i = int.from_bytes(b[i:i + n], "big"), i + n
    return tag, b[i:i + length], i + length


def rs256(pem, message):
    """RSASSA-PKCS1-v1_5 with SHA-256 over a PKCS#1 or PKCS#8 PEM key, as GitHub's App JWT needs.
    ponytail: Python's pow is not constant-time; the key signs one JWT per installation token (an
    hour), inside the pod. A crypto library in the image is the upgrade if that ever matters."""
    der = base64.b64decode("".join(l for l in pem.strip().splitlines() if not l.startswith("-----")))
    _, seq, _ = _der(der, 0)
    if "BEGIN PRIVATE KEY" in pem:  # PKCS#8: version, algorithm, then the PKCS#1 key in an OCTET STRING
        _, _, i = _der(seq, 0)
        _, _, i = _der(seq, i)
        _, inner, _ = _der(seq, i)
        _, seq, _ = _der(inner, 0)
    ints, i = [], 0
    while i < len(seq):
        _, v, i = _der(seq, i)
        ints.append(int.from_bytes(v, "big"))
    n, d = ints[1], ints[3]
    k = (n.bit_length() + 7) // 8
    info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(message).digest()
    em = b"\x00\x01" + b"\xff" * (k - len(info) - 3) + b"\x00" + info
    return pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")


def b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class GitHub:
    def __init__(self, api, sec):
        self.api, self.sec, self.tokens = api.rstrip("/"), sec, {}

    def app_jwt(self):
        t = int(time.time())
        head = b64url(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
        claims = b64url(json.dumps({"iat": t - 60, "exp": t + 540, "iss": str(self.sec["app_id"])}).encode())
        return f"{head}.{claims}." + b64url(rs256(self.sec["private_key"], f"{head}.{claims}".encode()))

    def token(self, repo):
        """The installation token for repo, kept until five minutes before it expires."""
        if not (self.sec.get("app_id") and self.sec.get("private_key")):
            return None
        cached = self.tokens.get(repo)
        if cached and cached[1] > time.time() + 300:
            return cached[0]
        app = {"Authorization": f"Bearer {self.app_jwt()}", "Accept": "application/vnd.github+json"}
        inst = http("GET", f"{self.api}/repos/{repo}/installation", headers=app)
        got = http("POST", f"{self.api}/app/installations/{inst['id']}/access_tokens", {}, headers=app, retry=True)
        exp = datetime.strptime(got["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        self.tokens[repo] = (got["token"], exp)
        return got["token"]

    def call(self, method, path, body=None, repo=None, raw=False, auth_repo=None, follow=False):
        hdrs = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        tok = self.token(auth_repo) if auth_repo else None
        if tok:
            hdrs["Authorization"] = f"token {tok}"
        return http(method, f"{self.api}{path}", body, hdrs, raw=raw, follow=follow)


# ---- the checkpoint: one ConfigMap, read and replaced with its resourceVersion -------------------
class Checkpoint:
    def __init__(self, framework):
        self.api = os.environ.get("KUBERNETES_API", "https://kubernetes.default.svc").rstrip("/")
        self.headers, self.ctx = {}, None
        if self.api.startswith("https://"):
            import ssl
            self.ctx = ssl.create_default_context(cafile=f"{SA_DIR}/ca.crt")
            self.headers["Authorization"] = "Bearer " + open(f"{SA_DIR}/token").read().strip()
        ns = os.environ.get("TRAIN_WRITER_NAMESPACE") or open(f"{SA_DIR}/namespace").read().strip()
        self.url = f"{self.api}/api/v1/namespaces/{ns}/configmaps/train-writer-{framework}"
        self.lease_url = f"{self.api}/apis/coordination.k8s.io/v1/namespaces/{ns}/leases/train-writer-{framework}"

    lease_rv = None        # the Lease's resourceVersion this pass last wrote
    deadline = None        # (monotonic, epoch) before which a TSPA write may start

    def hold(self, continuing):
        """P1-5: take or renew the Lease train-writer-<framework> for HOLDER, by a compare-and-swap on
        its resourceVersion. Raises NotLeader when another holder's lease has not expired, when the swap
        loses to another writer, and, continuing a pass, when the Lease changed at all since this pass
        last renewed it: a pass that lost the lease never takes it back with the state it loaded."""
        lease = http("GET", self.lease_url, headers=self.headers, ctx=self.ctx)
        if continuing and (lease.get("metadata") or {}).get("resourceVersion") != self.lease_rv:
            raise NotLeader("the lease changed since this pass renewed it; the pass's state is discarded")
        spec = lease.get("spec") or {}
        mono, t = time.monotonic(), datetime.now(timezone.utc)
        holder, renewed = spec.get("holderIdentity"), spec.get("renewTime")
        if holder and holder != HOLDER and renewed:
            until = datetime.fromisoformat(renewed.replace("Z", "+00:00")).timestamp() + int(spec.get("leaseDurationSeconds") or LEASE_SECONDS)
            if t.timestamp() < until:
                raise NotLeader(f"the lease is held by {holder} until {datetime.fromtimestamp(until, timezone.utc).isoformat()}")
        stamp = t.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        if holder != HOLDER:
            spec.update(acquireTime=stamp, leaseTransitions=int(spec.get("leaseTransitions") or 0) + (1 if holder else 0))
        spec.update(holderIdentity=HOLDER, leaseDurationSeconds=LEASE_SECONDS, renewTime=stamp)
        lease["spec"] = spec
        try:
            put = http("PUT", self.lease_url, lease, headers=self.headers, ctx=self.ctx, retry=False, timeout=REQUEST_TIMEOUT)
        except HTTPFailure as e:
            if e.status == 409:
                raise NotLeader("another writer swapped the lease first") from None
            raise
        self.lease_rv = (put.get("metadata") or {}).get("resourceVersion")
        self.deadline = (mono + WRITE_WINDOW, t.timestamp() + WRITE_WINDOW)
        if holder != HOLDER or not continuing:
            log("lease", holder=HOLDER, renewTime=stamp, writeDeadline=datetime.fromtimestamp(self.deadline[1], timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                leaseSeconds=LEASE_SECONDS, skewSeconds=SKEW_SECONDS, requestTimeout=REQUEST_TIMEOUT, pauseSeconds=PAUSE_SECONDS)

    def before_write(self):
        """Renewed just now; still raise when the write deadline has passed (a pause in between)."""
        self.hold(continuing=True)
        if time.monotonic() >= self.deadline[0]:
            raise NotLeader("the write deadline passed")

    def load(self):
        self.cm = http("GET", self.url, headers=self.headers, ctx=self.ctx)
        raw = (self.cm.get("data") or {}).get("state.json")
        return json.loads(raw) if raw else None

    def save(self, state):
        raw = json.dumps(state, separators=(",", ":"))
        if len(raw) > SAVE_LIMIT:   # never reached within the count bounds above
            raise RuntimeError(f"the checkpoint would be {len(raw)} bytes; refused well below the ConfigMap's 1 MiB")
        if self.lease_rv is None:
            raise NotLeader("no lease held: the checkpoint is not written")
        self.hold(continuing=True)   # renewed and verified immediately before the PUT
        self.cm.setdefault("data", {})["state.json"] = raw
        # Not asked again: a PUT that ran but lost its answer would conflict on the resourceVersion.
        self.cm = http("PUT", self.url, self.cm, headers=self.headers, ctx=self.ctx, retry=False)


# ---- one framework ------------------------------------------------------------------------------
class Writer:
    def __init__(self):
        self.fw = env("TRAIN_FRAMEWORK")
        self.upstream = env("UPSTREAM_REPO")
        self.branch = os.environ.get("UPSTREAM_BRANCH", "main")
        self.mirror = env("MIRROR_REPO")
        self.path = f"deployment/train/trust-lists/{self.fw}.json"
        self.records = f"deployment/train/measurements/{self.fw}/"
        self.record_path = re.compile(re.escape(self.records) + r"([a-z][a-z0-9-]{0,62})/([a-z][a-z0-9-]{0,62})(\.previous)?\.json")
        self.tar = (None, None)
        self.state_dir = os.environ.get("TRAIN_WRITER_STATE_DIR", "/tmp/train-writer")
        self.sec = secrets()
        self.gh = GitHub(os.environ.get("GITHUB_API", "https://api.github.com"), self.sec)
        self.cp = Checkpoint(self.fw)

    def gh_get(self, path, raw=False, follow=False):
        # The mirror's installation token also lifts the anonymous rate limit on public reads.
        return self.gh.call("GET", path, raw=raw, auth_repo=self.mirror, follow=follow)

    def files_at(self, sha, prefix):
        """{path: bytes} of the commit's files whose path starts with prefix. ponytail: the last
        archive is kept, one download per commit and parent."""
        if self.tar[0] != sha:
            self.tar = (sha, self.gh_get(f"/repos/{self.upstream}/tarball/{sha}", raw=True, follow=True))   # the one redirect followed
        with tarfile.open(fileobj=io.BytesIO(self.tar[1]), mode="r:gz") as tar:
            return {m.name.split("/", 1)[-1]: tar.extractfile(m).read() for m in tar.getmembers()
                    if m.isfile() and m.name.split("/", 1)[-1].startswith(prefix)}

    def file_at(self, sha, dest, path=None):
        """A file (default the framework's) as the commit's archive has it, into dest; False when the
        commit has none."""
        data = self.files_at(sha, path or self.path).get(path or self.path)
        if data is None:
            return False
        with open(dest, "wb") as f:
            f.write(data)
        return True

    def script(self, argv):
        """Runs reconcile.sh or publish.sh: (exit code, its EVENT_JSON, its last stderr line). Both
        plan from what they read, so running one again after a transport failure is safe; such a
        failure is asked again (D13) and, still failing, raised as Transient."""
        env_ = {**os.environ, "TSPA_FRAMEWORK": self.fw,
                "OIDC_CLIENT_ID": self.sec.get("client_id") or "", "OIDC_CLIENT_SECRET": self.sec.get("client_secret") or ""}

        def run():
            # Renewed before every run and every retry; the scripts start no write past the deadline,
            # and each of their calls ends within REQUEST_TIMEOUT.
            self.fence()
            env_.update(TRAIN_WRITE_DEADLINE=f"{self.cp.deadline[1]:.3f}", TRAIN_TRUST_LIST_TIMEOUT=str(REQUEST_TIMEOUT),
                        TRAIN_PUBLISH_TIMEOUT=str(REQUEST_TIMEOUT))
            p = subprocess.run(argv, capture_output=True, text=True, env=env_)
            event = next((json.loads(l[len("EVENT_JSON="):]) for l in p.stdout.splitlines() if l.startswith("EVENT_JSON=")), None)
            err = p.stderr.strip().splitlines()[-1:] if p.stderr.strip() else []
            if (event or {}).get("outcome") == "lease-deadline":
                raise NotLeader("the write deadline passed inside " + os.path.basename(argv[0]))
            if p.returncode == 1 and TRANSIENT_LINE.search(p.stderr):
                raise Transient(f"{os.path.basename(argv[0])} {argv[1]}: {(event or {}).get('outcome')}: {' '.join(err)}")
            return p.returncode, event, err
        return retrying(f"{os.path.basename(argv[0])} {argv[1]}", run)

    def file_refusal(self, file):
        """Why the writer refuses the framework file before reconcile.sh sees it, or None. reconcile.sh
        writes to the list the file names, so a file naming another framework would redirect this
        writer to a list it does not own."""
        if os.path.getsize(file) > FILE_LIMIT:
            return f"{self.path} is {os.path.getsize(file)} bytes, over the {FILE_LIMIT}-byte limit of a framework file"
        try:
            with open(file, encoding="utf-8") as f:
                doc = json.load(f)
        except ValueError as e:
            return f"{self.path} is not JSON: {e}"
        if not isinstance(doc, dict) or doc.get("framework") != self.fw:
            return f"{self.path} names framework {doc.get('framework') if isinstance(doc, dict) else None!r}, not {self.fw!r}"
        # The contract first, so nothing below iterates a value of the wrong type.
        with open(SCHEMA_PATH, encoding="utf-8") as f:
            errs = schema_errors(json.load(f), doc)
        if errs:
            return f"{self.path} does not satisfy train-trust-list.v1: " + "; ".join(errs[:5])
        if any(i.get("id") == RESIGN_ID for i in doc["issuers"]):
            return f"issuer id {RESIGN_ID} is reserved for the writer's re-signing placeholder"
        return None

    def fence(self):
        """P1-5: renew the Lease immediately before every TSPA write (the pass's first call takes it); a
        writer that cannot prove it holds it, or whose write deadline passed, raises NotLeader and
        writes nothing."""
        if self.cp.lease_rv is None:
            self.cp.hold(continuing=False)
        else:
            self.cp.before_write()

    def reconcile(self, action, file):
        return self.script([RECONCILE, action, "--file", file, "--out", os.path.join(self.state_dir, "reconcile")])

    def head(self):
        return self.gh_get(f"/repos/{self.upstream}/commits/{urllib.parse.quote(self.branch, safe='')}")["sha"]

    def misplaced_key(self, path):
        """The key of a misplaced file: its path, or, past 256 bytes serialised, a hash of it."""
        if len(json.dumps(path).encode()) <= 256:
            return path
        return f"{self.records}#sha256-{hashlib.sha256(path.encode()).hexdigest()}"

    def changes(self, files):
        """From a compare's files: whether the framework file changed, and the components whose
        records changed, sorted: (zone, component), or (path, None) for a .json under the records
        directory that is not <zone>/<component>[.previous].json. A rename changes both paths."""
        touched, components = False, set()
        for f in files:
            for name in (f.get("filename"), f.get("previous_filename")):
                if name == self.path:
                    touched = True
                elif name and name.startswith(self.records) and name.endswith(".json"):
                    m = self.record_path.fullmatch(name)
                    components.add(m.group(1, 2) if m else (self.misplaced_key(name), None))
        return touched, sorted(components, key=lambda c: (c[0], c[1] or ""))

    def new_commits(self, since, head):
        """First-parent commits after since up to head, oldest first: (sha, parent, framework file
        changed, records changed)."""
        chain, sha = [], head
        while sha != since:
            if len(chain) >= WALK_LIMIT:
                raise HistoryLost(f"checkpoint {since} is not within {WALK_LIMIT} first-parent commits of {self.branch}")
            c = self.gh_get(f"/repos/{self.upstream}/commits/{sha}")
            parent = c["parents"][0]["sha"] if c["parents"] else None
            if parent is None:
                raise HistoryLost(f"checkpoint {since} is not on the first-parent history of {self.branch}")
            files = self.gh_get(f"/repos/{self.upstream}/compare/{parent}...{sha}").get("files") or []
            if len(files) >= COMPARE_LIMIT:
                # GitHub lists at most 300 files of a comparison and says nothing of the rest: the
                # managed subtree is compared from the two commits' archives instead.
                old, new = self.files_at(parent, MANAGED), self.files_at(sha, MANAGED)
                files = [{"filename": p} for p in set(old) | set(new) if old.get(p) != new.get(p)]
                log("compare-truncated", commit=sha, listed=COMPARE_LIMIT, managedChanged=len(files))
            chain.append((sha, parent, *self.changes(files)))
            sha = parent
        return list(reversed(chain))

    def metadata(self, sha):
        """The change the commit carries, or why it is unmapped."""
        pulls = [p for p in self.gh_get(f"/repos/{self.upstream}/commits/{sha}/pulls") if p.get("merge_commit_sha") == sha]
        if not pulls:
            return None, "no pull request merged this commit"
        meta = dict(re.findall(r"(?m)^\s*(" + "|".join(META_KEYS) + r")\s*:\s*(\S+)\s*$", pulls[0].get("body") or ""))
        missing = [k for k in META_KEYS if k not in meta]
        if missing:
            return None, f"pull request #{pulls[0]['number']} lacks {', '.join(missing)}"
        # The metadata at its source, bounded (README, "The loop"): what a receipt carries stays small.
        bad = [k for k, ok in (("change_id", len(meta["change_id"].encode()) <= 128),
                               ("operation", meta["operation"] in ("add", "update", "suspend", "remove", "revert")),
                               ("issuer_id", len(meta["issuer_id"].encode()) <= 128),
                               ("mirror_pr", re.fullmatch(r"[0-9]{1,10}", meta["mirror_pr"]) is not None),
                               ("mirror_commit", re.fullmatch(r"[0-9a-f]{40}", meta["mirror_commit"]) is not None)) if not ok]
        if bad:
            return None, f"pull request #{pulls[0]['number']}: {', '.join(bad)} not as the change metadata allows"
        try:
            m = self.gh_get(f"/repos/{self.mirror}/pulls/{int(meta['mirror_pr'])}")
        except (ValueError, HTTPFailure) as e:
            if transient(e):
                raise
            return None, f"mirror pull request {meta['mirror_pr']} unreadable: {e}"
        mirror_change = re.search(r"(?m)^\s*change_id\s*:\s*(\S+)\s*$", m.get("body") or "")
        if not m.get("merged") or m.get("merge_commit_sha") != meta["mirror_commit"] \
                or not mirror_change or mirror_change.group(1) != meta["change_id"]:
            return None, f"mirror pull request {meta['mirror_pr']} does not match (merged, merge commit, change_id)"
        meta["mirror_pr"] = int(meta["mirror_pr"])
        return meta, None

    def receipt(self, sha, outcome, step, event, meta, why, measurements=()):
        rb = (event or {}).get("readBack") or {}
        issuer = (meta or {}).get("issuer_id")
        return {"framework": self.fw, "commit": sha, "outcome": outcome, "step": step,
                "change_id": (meta or {}).get("change_id"), "operation": (meta or {}).get("operation"),
                "issuer_id": issuer, "uuid": entry_uuid(self.fw, issuer) if issuer else None,
                "mirror_pr": (meta or {}).get("mirror_pr"), "mirror_commit": (meta or {}).get("mirror_commit"),
                "writes": len(event["writes"]) if event and event.get("writes") is not None and outcome == "success" else None,
                "list_sha256": rb.get("listSha256"), "vc_hash": rb.get("vcHash"),
                "measurements": list(measurements), "observed_at": now(), "mapped": meta is not None, "unmapped_reason": why}

    def records_at(self, sha, zone, comp):
        """The component's (current, previous) records at the commit, each a dict or None; raises
        ValueError naming the file when one is not JSON or names another zone or component."""
        files = self.files_at(sha, f"{self.records}{zone}/")
        out = []
        for suffix in ("", ".previous"):
            path = f"{self.records}{zone}/{comp}{suffix}.json"
            if path not in files:
                out.append(None)
                continue
            if len(files[path]) > RECORD_LIMIT:
                raise ValueError(f"{path} is {len(files[path])} bytes, over the {RECORD_LIMIT}-byte limit of a measurement record")
            try:
                rec = json.loads(files[path])
            except ValueError:
                raise ValueError(f"{path} is not JSON") from None
            if len(json.dumps(rec, separators=(",", ":"))) > RECORD_LIMIT:   # as the checkpoint would store it
                raise ValueError(f"{path} is over the {RECORD_LIMIT}-byte limit of a measurement record once serialised")
            if not isinstance(rec, dict) or (rec.get("zone"), rec.get("component")) != (zone, comp):
                raise ValueError(f"{path}: the record's zone and component are not its path's")
            # The contract, always: also when the entry already holds the record's values and nothing
            # is written, and at bootstrap.
            with open(MEASUREMENT_SCHEMA, encoding="utf-8") as f:
                errs = schema_errors(json.load(f), rec)
            produced = (rec.get("source") or {}).get("producedAt") if isinstance(rec.get("source"), dict) else None
            if produced is not None and not (isinstance(produced, str) and DATE_TIME.fullmatch(produced)):
                errs.append("$.source.producedAt: not a date-time")
            if errs:
                raise ValueError(f"{path} does not satisfy measurement-record.v1: " + "; ".join(errs[:5]))
            out.append(rec)
        if out[0] and out[1] and out[0].get("serviceTypeIdentifier") != out[1].get("serviceTypeIdentifier"):
            raise ValueError(f"{comp}.json and {comp}.previous.json name different serviceTypeIdentifiers")
        return tuple(out)

    def entry_values(self, lst, zone, comp):
        """The TEEM values, image digests, lookup key and publications of the component's entry, or None."""
        uid = str(uuid.uuid5(PUBLISH_NS, f"{zone}/{comp}"))
        found = [e for e in live_entries(lst) if e.get("UUID") == uid]
        if not found:
            return None
        certs = ((found[0].get("TSPInformation") or {}).get("TSPCertificationList") or {}).get("TSPCertification") or []
        return ({c.get("Value") for c in certs if c.get("Type") == "TEEM-sha256"},
                {c.get("Value") for c in certs if c.get("Type") == "image-digest"},
                found[0]["TSPServices"]["TSPService"][0].get("ServiceTypeIdentifier"),
                [c.get("Value") for c in certs if c.get("Type") == "publication"])   # a list: one written twice is not one

    @staticmethod
    def wanted(recs):
        """What the entry must hold for the records, the current one first: as entry_values has it, with the
        current record's publication, the one its deployment is held to (scripts/lifecycle.sh), or None when it
        names none and the entry's is left as it is."""
        recs = [r for r in recs if r]
        return ({r["measurement"]["value"] for r in recs}, {r["image"].split("@", 1)[-1] for r in recs},
                recs[0]["serviceTypeIdentifier"], [publication_value(recs[0])] if "publication" in recs[0] else None)

    @staticmethod
    def follows(have, want):
        """The entry holds exactly what the records want of it."""
        return have is not None and have[:3] == want[:3] and want[3] in (None, have[3])

    def read_list(self):
        return http("GET", env("TSPA_URL").rstrip("/") + f"/tspa/v1/{self.fw}/trust-list")

    def measure(self, sha, parent, zone, comp, work, known=None):
        """D18: make the component's entry follow its records at the commit. known: the last valid
        record of the component an earlier, failed commit saw, to name the entry when both files are
        gone and the parent has none either."""
        out = {"zone": zone, "component": comp, "actions": [], "outcome": None, "uuid": None, "values": None}
        if comp is None:   # a misplaced file: refused while it is there
            if not any(self.misplaced_key(p) == zone for p in self.files_at(sha, self.records)):
                return {**out, "zone": None, "path": zone, "outcome": "skipped", "ok": True}
            out.update(zone=None, path=zone, outcome="record-refused", detail=f"not {self.records}<zone>/<component>[.previous].json")
            return {**out, "ok": False}

        def run(action, rec, keep=None):
            argv = [PUBLISH, action]
            for flag, r in (("--record", rec), ("--keep", keep)):
                if r:
                    dest = os.path.join(work, f"record{flag}.json")
                    with open(dest, "w", encoding="utf-8") as f:
                        json.dump(r, f)
                    argv += [flag, dest]
            code, event, err = self.script(argv + ["--out", os.path.join(self.state_dir, "publish")])
            out["actions"].append(action)
            out.update(outcome=(event or {}).get("outcome") or "record-refused", uuid=(event or {}).get("uuid") or out["uuid"],
                       values=(event or {}).get("after"))
            if code != 0:
                out["detail"] = " ".join(err)
            return code == 0
        try:
            cur, prev = self.records_at(sha, zone, comp)
        except ValueError as e:
            out.update(outcome="record-refused", detail=str(e))
            return {**out, "ok": False}
        if cur is None and prev is None:   # both gone: the entry is removed, named by the record it had
            try:
                old = [r for r in self.records_at(parent, zone, comp) if r]
            except ValueError:
                old = []
            old = old or ([known] if known else [])
            if not old:
                out["outcome"] = "skipped"   # never a valid record, so never an entry to remove
                return {**out, "ok": True}
            ok = run("remove", old[0])
            return {**out, "ok": ok}
        if cur is None:
            out.update(outcome="record-refused", detail=f"{comp}.previous.json without {comp}.json")
            return {**out, "ok": False}
        try:
            want = self.wanted((cur, prev))
        except (KeyError, TypeError, AttributeError):
            out.update(outcome="record-refused", detail="a record without measurement.value, image or serviceTypeIdentifier")
            return {**out, "ok": False}
        have = self.entry_values(self.read_list(), zone, comp)
        # The target is current ∪ previous. First every record whose value or digest the entry lacks is
        # added (publish: a union), then, when the entry holds a value or digest neither record names,
        # it is pruned to exactly the target (prune --keep). No value a record names is withdrawn at
        # any step, even for a moment.
        # A lookup key that changed is a write too: publishing the current record sets the records' key. So is
        # a publication of the current record that the entry does not hold: the same values published again
        # are another publication, for another deployment. The previous record's stays out of the entry. A
        # record whose publication the entry holds for another version is refused by publish.sh, nothing written.
        prev = prev and {k: v for k, v in prev.items() if k != "publication"}
        steps = [("publish", r, None) for r in (cur, prev)
                 if r and (have is None or r["measurement"]["value"] not in have[0] or r["image"].split("@", 1)[-1] not in have[1]
                           or (r is cur and (have[2] != want[2] or want[3] not in (None, have[3]))))]
        if have and not (have[0] <= want[0] and have[1] <= want[1]):
            steps.append(("prune", cur, prev))
        for action, rec, keep in steps:
            if not run(action, rec, keep):
                return {**out, "ok": False}
        got = self.entry_values(self.read_list(), zone, comp)
        if not self.follows(got, want):
            out.update(outcome="not-converged", detail=f"read back {[sorted(got[0]), *sorted(got[3])] if got else None}, wanted {[sorted(want[0]), *sorted(want[3] or ())]}")
            return {**out, "ok": False}
        return {**out, "ok": True}

    def last_record(self, sha, parent, zone, comp, known):
        """The component's last valid record, at the commit, else at its parent, else known."""
        for at in (sha, parent):
            try:
                found = [r for r in self.records_at(at, zone, comp) if r]
            except ValueError:
                found = []
            if found:
                return found[0]
        return known

    def process(self, sha, parent, touched, records, work, outstanding):
        """The commit's receipt and the work it leaves unresolved, or None when a transport failure
        outlasted its retries (pending). The work is what the commit changed and everything an earlier
        failed commit left (P1-1): the framework file, when it or an earlier refusal is pending, is
        applied as it is at this commit; each component, likewise, from its records at this commit.
        Every item is attempted, each on its own; those that fail stay outstanding, so a later commit
        that fixes one item never clears another."""
        event, results, meta, why = None, [], None, "the change metadata was not read"
        known = dict(outstanding.get("components") or {})
        # A component is keyed zone/component; a misplaced file by its path (under the records directory).
        components = sorted(set(records) | {(k, None) if k.startswith(self.records) else tuple(k.split("/", 1)) for k in known},
                            key=lambda c: (c[0], c[1] or ""))
        failed, left = None, {"trust_list": False, "components": {}}
        try:
            meta, why = self.metadata(sha)
            if touched or outstanding.get("trust_list"):
                file = os.path.join(work, f"{self.fw}.json")
                if not self.file_at(sha, file):
                    failed, left["trust_list"] = "file-missing", True
                elif self.file_refusal(file):
                    log("apply-failed", commit=sha, step="file-refused", detail=self.file_refusal(file))
                    failed, left["trust_list"] = "file-refused", True
                else:
                    code, event, err = self.reconcile("apply", file)
                    if code != 0:
                        failed, left["trust_list"] = (event["outcome"] if event else "file-refused"), True
                        log("apply-failed", commit=sha, step=failed, detail=err)
            for zone, comp in components:
                key = f"{zone}/{comp}" if comp else zone
                results.append(self.measure(sha, parent, zone, comp, work, known.get(key)))
                if not results[-1]["ok"]:
                    log("measurement-failed", commit=sha, **results[-1])
                    failed = failed or results[-1]["outcome"]
                    left["components"][key] = self.last_record(sha, parent, zone, comp, known.get(key)) if comp else None
        except Exception as e:
            if isinstance(e, HTTPFailure) and not transient(e):
                # A definitive answer (a 4xx other than 429) to one of the writer's own calls: a
                # refusal like any other (D13), a failure receipt and everything of this commit and
                # before it left outstanding.
                log("apply-failed", commit=sha, step=f"http-{e.status}", detail=str(e))
                # Each component keeps its last valid record, the parent's for a deletion, so that the
                # entry can still be named and removed by a later attempt; when it cannot be read, the
                # commit stays pending rather than lose it.
                try:
                    comps = {(f"{z}/{c}" if c else z): (self.last_record(sha, parent, z, c, known.get(f"{z}/{c}")) if c else None)
                             for z, c in records}
                except Exception as e2:
                    log("pending", commit=sha, error=f"{e}; the records could not be kept: {e2}")
                    return None, outstanding
                left = {"trust_list": bool(touched or outstanding.get("trust_list")),
                        "components": {k: comps.get(k) or known.get(k) for k in set(comps) | set(known)}}
                return self.receipt(sha, "failure", f"http-{e.status}", event, meta, why, results), left
            if not transient(e):
                raise
            log("pending", commit=sha, error=str(e))
            return None, outstanding
        if failed:
            return self.receipt(sha, "failure", failed, event, meta, why, results), left
        step = event["outcome"] if event else results[-1]["outcome"]
        return self.receipt(sha, "success", step, event, meta, why, results), left

    def bootstrap(self, work):
        head = self.head()
        file = os.path.join(work, f"{self.fw}.json")
        if not self.file_at(head, file):
            log("bootstrap-refused", reason=f"{self.path} does not exist at {head}")
            return None
        refused = self.file_refusal(file)
        if refused:
            log("bootstrap-refused", commit=head, reason="file-refused", detail=refused)
            return None
        code, event, err = self.reconcile("verify", file)
        if code != 0:
            log("bootstrap-refused", commit=head, reason=(event or {}).get("outcome", "file-refused"), detail=err)
            return None
        # D19: every component's entry follows its records at the head, exactly.
        lst = self.read_list()
        for zone, comp in sorted(self.changes([{"filename": p} for p in self.files_at(head, self.records)])[1],
                                 key=lambda c: (c[0], c[1] or "")):
            try:
                if comp is None:
                    raise ValueError(f"{zone} is not {self.records}<zone>/<component>[.previous].json")
                cur, prev = self.records_at(head, zone, comp)
                if cur is None:
                    raise ValueError(f"{comp}.previous.json without {comp}.json")
                want, have = self.wanted((cur, prev)), self.entry_values(lst, zone, comp)
            except (ValueError, KeyError, TypeError, AttributeError) as e:
                log("bootstrap-refused", commit=head, reason="record-refused", detail=str(e))
                return None
            if not self.follows(have, want):
                log("bootstrap-refused", commit=head, reason="measurement-drift", zone=zone, component=comp,
                    published=sorted(have[0]) if have else None, records=sorted(want[0]))
                return None
        state = {"commit": head, "blocked": None, "outstanding": {"trust_list": False, "components": {}}, "outbox": []}
        self.cp.save(state)
        log("bootstrapped", commit=head, listSha256=event["readBack"]["listSha256"])
        return state

    def deliver(self, state):
        for r in list(state["outbox"]):
            body = {"name": f"train-writer / {self.fw}", "head_sha": r["mirror_commit"], "status": "completed",
                    "conclusion": r["outcome"], "completed_at": r["observed_at"], "external_id": r["commit"],
                    "output": {"title": f"{r['operation']} {r['issuer_id']}: {r['outcome']} ({r['step']})",
                               "summary": "\n".join(f"- {k}: {r[k]}" for k in ("change_id", "operation", "framework", "issuer_id", "uuid",
                                                                                 "outcome", "step", "commit", "list_sha256", "vc_hash", "observed_at")),
                               "text": "```json\n" + json.dumps(r, indent=2) + "\n```"}}
            try:
                # A check run is created once: one whose answer was lost is found by its external_id
                # (the upstream commit) on the mirror commit, every page of them read, its id kept and
                # not created again; a receipt for a commit that already has one (a later outcome of
                # outstanding work) updates it.
                if not r.get("check_run_id"):
                    r["check_run_id"] = self.find_check_run(r, body["name"])
                    if r["check_run_id"]:
                        self.cp.save(state)
                if r.get("check_run_id"):
                    self.gh.call("PATCH", f"/repos/{self.mirror}/check-runs/{r['check_run_id']}",
                                 {k: v for k, v in body.items() if k != "head_sha"}, auth_repo=self.mirror)
                else:
                    r["check_run_id"] = (self.gh.call("POST", f"/repos/{self.mirror}/check-runs", body, auth_repo=self.mirror) or {}).get("id")
                    self.cp.save(state)
            except (HTTPFailure, urllib.error.URLError, OSError) as e:
                log("delivery-failed", commit=r["commit"], change_id=r["change_id"], error=str(e))
                return
            state["outbox"].remove(r)
            self.cp.save(state)
            log("delivered", commit=r["commit"], change_id=r["change_id"], mirror_commit=r["mirror_commit"])

    def find_check_run(self, r, name):
        """The id of the check run already posted for this receipt's commit, or None, reading every page."""
        page = 1
        while True:
            q = urllib.parse.urlencode({"check_name": name, "filter": "all", "per_page": 100, "page": page})
            got = self.gh.call("GET", f"/repos/{self.mirror}/commits/{r['mirror_commit']}/check-runs?{q}", auth_repo=self.mirror) or {}
            runs = got.get("check_runs") or []
            mine = [c["id"] for c in runs if c.get("external_id") == r["commit"]]
            if mine:
                return mine[0]
            if len(runs) < 100 or page * 100 >= int(got.get("total_count") or 0):
                return None
            page += 1

    def tspa_token(self):
        form = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": self.sec.get("client_id") or "",
                                       "client_secret": self.sec.get("client_secret") or ""}).encode()
        got = http("POST", env("OIDC_TOKEN_URL"), form, {"Content-Type": "application/x-www-form-urlencoded"}, retry=True)
        return got["access_token"]

    def placeholder(self):
        """The re-signing placeholder's body and UUID. Its id is reserved (file_refusal), and an entry
        under its UUID is the writer's only with the reconciler's marker and the placeholder's own
        lookup key: anything else there is not deleted."""
        with open(TEMPLATE_PATH, encoding="utf-8") as f:
            template = json.load(f)
        body = render_entry({"framework": self.fw}, {"id": RESIGN_ID, "name": "train-writer re-signing placeholder",
                                                    "serviceTypeIdentifier": f"urn:train-writer:resign:{self.fw}"}, template)
        return body, body["TrustServiceProvider"]["UUID"]

    def owned_placeholder(self, lst, uid):
        """None when no entry sits at the placeholder's UUID, True when the one there is the writer's,
        False when it is someone else's."""
        found = [e for e in live_entries(lst) if e.get("UUID") == uid]
        if not found:
            return None
        return all(is_managed(e, marker(self.fw)) and sti_of(e) == f"urn:train-writer:resign:{self.fw}" for e in found)

    def resign(self):
        """D4: re-publish the list when its VC was issued more than TRAIN_WRITER_RESIGN_AFTER seconds
        ago (six days), whether or not a commit changed it. The TSPA signs only on a publication and
        has no call that re-publishes a list as it is, so the writer adds a placeholder entry and
        removes it: two publications, the list as before, an empty list included, and no entry of
        anyone's rewritten. A placeholder left by a crash is deleted first, on every pass, before the
        age is even looked at; an entry at the placeholder's UUID that is not the writer's is never
        deleted, and re-signing is refused while it is there. Proven when the list's entries read back
        as before and the VC's expirationDate moved later."""
        if os.environ.get("TRAIN_WRITER_RESIGN") != "1":
            return
        api = env("TSPA_URL").rstrip("/") + "/tspa/v1"
        body, uid = self.placeholder()
        owned = self.owned_placeholder(http("GET", f"{api}/{self.fw}/trust-list"), uid)
        if owned is False:
            log("resign-refused", reason=f"an entry that is not the writer's placeholder sits at its UUID {uid}")
            return
        if owned:
            # Judged like the other re-signing writes: a 200 with an empty body is a write the TSPA did
            # not run, and only the read-back proves the placeholder gone.
            auth = {"Authorization": f"Bearer {self.tspa_token()}"}
            self.fence()
            answer = http("DELETE", f"{api}/{self.fw}/trust-list/tsp/{uid}", headers=auth, raw=True, retry=False, timeout=REQUEST_TIMEOUT,
                          deadline=self.cp.deadline[0])
            if not answer or self.owned_placeholder(http("GET", f"{api}/{self.fw}/trust-list"), uid) is not None:
                log("resign-failed", step="placeholder cleanup", uuid=uid,
                    error="the TSPA answered with an empty body" if not answer else "the placeholder is still read back")
                return
            log("resign-placeholder-removed", uuid=uid)
        vc = http("GET", f"{api}/{self.fw}/vc/trust-list")
        issued, expires = datetime.fromisoformat(vc["issuanceDate"]), datetime.fromisoformat(vc["expirationDate"])
        age = (datetime.now(timezone.utc) - issued).total_seconds()
        if age < int(os.environ.get("TRAIN_WRITER_RESIGN_AFTER", str(6 * 86400))):
            return

        def entries(lst):
            return json.dumps(sorted((e for e in live_entries(lst) if e.get("UUID") != uid), key=lambda e: e.get("UUID") or ""), sort_keys=True)
        body["TrustServiceProvider"]["TSPServices"]["TSPService"][0]["StatusStartingTime"] = now()
        before = http("GET", f"{api}/{self.fw}/trust-list")
        auth = {"Authorization": f"Bearer {self.tspa_token()}"}
        writes = []

        def publish_twice():
            # Read again on every attempt (D13): a write whose answer was lost may have run.
            owned = self.owned_placeholder(http("GET", f"{api}/{self.fw}/trust-list"), uid)
            if owned is False:
                raise HTTPFailure(409, f"{api}/{self.fw}/trust-list/tsp/{uid}")
            if owned:
                self.fence()
                http("DELETE", f"{api}/{self.fw}/trust-list/tsp/{uid}", headers=auth, raw=True, retry=False, timeout=REQUEST_TIMEOUT,
                     deadline=self.cp.deadline[0])
                writes.append("DELETE")
            for method, url, b in (("PUT", f"{api}/{self.fw}/trust-list/tsp", body), ("DELETE", f"{api}/{self.fw}/trust-list/tsp/{uid}", None)):
                self.fence()
                if not http(method, url, b, auth, raw=True, retry=False, timeout=REQUEST_TIMEOUT, deadline=self.cp.deadline[0]):   # 200 with an empty body: the TSPA did not run it
                    raise HTTPFailure(200, url)
                writes.append(method)
        try:
            retrying("resign", publish_twice)
        except Exception as e:
            if not (isinstance(e, HTTPFailure) or transient(e)):
                raise
            log("resign-failed", step=f"write {len(writes) + 1}", error=str(e), expiresBefore=vc["expirationDate"])
            return
        after = http("GET", f"{api}/{self.fw}/trust-list")
        vc2 = http("GET", f"{api}/{self.fw}/vc/trust-list")
        ok = entries(after) == entries(before) and datetime.fromisoformat(vc2["expirationDate"]) > expires
        log("resigned" if ok else "resign-failed", writes=writes, entries=len(live_entries(after)),
            expiresBefore=vc["expirationDate"], expiresAfter=vc2["expirationDate"], vcHash=(vc2.get("credentialSubject") or {}).get("hash"))

    def once(self):
        os.makedirs(self.state_dir, exist_ok=True)
        with tempfile.TemporaryDirectory() as work:
            try:
                self.fence()   # no checkpoint write, no TSPA write, by a writer that does not hold the lease
            except NotLeader as e:
                log("not-leader", holder=HOLDER, reason=str(e))
                return 0
            state = self.cp.load()
            if state is None:
                state = self.bootstrap(work)
                if state is None:
                    return 2
            self.deliver(state)   # drain what waits before adding to it
            head = self.head()
            pending, processed = False, False
            for sha, parent, touched, records in self.new_commits(state["commit"], head):
                if not (touched or records):
                    continue
                # Capacity, by counts: a commit is processed only if, should every component it brings
                # fail, the outstanding components stay within OUTSTANDING_LIMIT (one that is outstanding
                # already does not count again), and only while fewer than OUTBOX_LIMIT receipts wait.
                out = state.get("outstanding") or {}
                outstanding_keys = set(out.get("components") or {})
                after = len(outstanding_keys | {f"{z}/{c}" if c else z for z, c in records})
                if after > OUTSTANDING_LIMIT or len(state["outbox"]) >= OUTBOX_LIMIT:
                    # Refused loudly, on every pass, until deliveries or the outstanding retries make
                    # room: a failure receipt, the commit not processed and the checkpoint not moved.
                    # Later commits wait behind it: commits are applied strictly in order.
                    r = self.receipt(sha, "failure", "checkpoint-full", None, None,
                                     f"not processed: {after} outstanding components (limit {OUTSTANDING_LIMIT}), "
                                     f"{len(state['outbox'])} receipts waiting (limit {OUTBOX_LIMIT})")
                    print("RECEIPT_JSON=" + json.dumps(r, separators=(",", ":")), flush=True)
                    log("checkpoint-full", level="error", commit=sha, outstandingAfter=after, outstandingLimit=OUTSTANDING_LIMIT,
                        outbox=len(state["outbox"]), outboxLimit=OUTBOX_LIMIT)
                    pending = True
                    break
                processed = True
                r, left = self.process(sha, parent, touched, records, work, state.get("outstanding") or {})
                if r is None:   # D13: not blocked; the checkpoint stays before it, the next pass takes it again
                    pending = True
                    break
                print("RECEIPT_JSON=" + json.dumps(r, separators=(",", ":")), flush=True)
                state["commit"] = sha
                state["outstanding"] = left
                if r["outcome"] == "failure":
                    state["blocked"] = {"commit": sha, "step": r["step"]}
                elif not (left["trust_list"] or left["components"]):
                    state["blocked"] = None
                if r["mapped"]:
                    state["outbox"].append(bound_receipt(r))
                self.cp.save(state)
            # Outstanding work is attempted on every pass, new commit or not (P1-1): a refusal that goes
            # away by itself (a list recreated, a permission granted) must not wait for an unrelated
            # commit. It is reconciled as the checkpoint's commit has it.
            out = state.get("outstanding") or {}
            # Never held back by the capacity guard: retrying only shrinks the checkpoint.
            if not processed and (out.get("trust_list") or out.get("components")):
                sha = state["commit"]
                parents = self.gh_get(f"/repos/{self.upstream}/commits/{sha}")["parents"]
                r, left = self.process(sha, parents[0]["sha"] if parents else sha, False, [], work, out)
                if r is not None:
                    state["outstanding"] = left
                    if r["outcome"] == "success":
                        print("RECEIPT_JSON=" + json.dumps(r, separators=(",", ":")), flush=True)
                        state["blocked"] = None
                        if r["mapped"]:
                            state["outbox"].append(bound_receipt(r))   # updates the check run its failure posted
                        log("outstanding-resolved", commit=sha)
                    else:
                        log("outstanding-retry-failed", commit=sha, step=r["step"])
                    self.cp.save(state)
            # Blocked, the checkpoint stays on the failed commit: what failed is attempted again on
            # every pass, and a later commit that changes the file or a record is processed too.
            if state["blocked"]:
                log("blocked", **state["blocked"])
            elif not pending and state["commit"] != head:
                state["commit"] = head
                self.cp.save(state)
            self.deliver(state)
            self.resign()
        # The readiness probe's file: the checkpoint exists and one pass went through.
        open(os.path.join(self.state_dir, "ready"), "w").close()
        return 0


def main(argv):
    if len(argv) != 2 or argv[1] not in ("once", "run"):
        print(__doc__, file=sys.stderr)
        return 2
    if WRITE_WINDOW <= 0:
        raise SystemExit(f"train-writer: TRAIN_WRITER_LEASE_SECONDS ({LEASE_SECONDS}) must exceed TRAIN_WRITER_SKEW_SECONDS "
                         f"({SKEW_SECONDS}) + TRAIN_WRITER_REQUEST_TIMEOUT ({REQUEST_TIMEOUT}) + TRAIN_WRITER_PAUSE_SECONDS ({PAUSE_SECONDS})")
    poll = int(os.environ.get("TRAIN_WRITER_POLL", "60"))
    while True:
        try:
            if Writer().once() == 2:
                return 2
        except HistoryLost as e:   # D15: loud, never a pass that quietly fails for ever
            log("history-lost", error=str(e), limit=WALK_LIMIT)
            return 3
        except NotLeader as e:     # P1-5: lost the lease mid-pass; nothing more is written
            log("not-leader", holder=HOLDER, reason=str(e))
        except (HTTPFailure, Transient, urllib.error.URLError, OSError, RuntimeError, KeyError, ValueError) as e:
            if argv[1] == "once":
                raise
            log("pass-failed", error=str(e))
        if argv[1] == "once":
            return 0
        time.sleep(poll)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
