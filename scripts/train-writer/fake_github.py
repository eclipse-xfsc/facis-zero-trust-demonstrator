#!/usr/bin/env python3
"""A stand-in for the part of GitHub's REST API the train-writer calls, answered from local Git
repositories, for the writer's tests. Not a GitHub: only what the writer reads and posts.

  fake_github.py --port N --state DIR --app-key PEM REPO=GITDIR [REPO=GITDIR ...]

  GET  /repos/{repo}/commits/{ref}            sha and parents (ref: a branch or a commit)
  GET  /repos/{repo}/compare/{a}...{b}        files changed from a to b, with GitHub's status words, at most 300 as GitHub lists
  GET  /repos/{repo}/tarball/{sha}            git archive, gzip, under one top directory
  GET  /repos/{repo}/commits/{sha}/pulls      pull requests of DIR/pulls.json whose merge commit is sha
  GET  /repos/{repo}/pulls/{n}                one of them
  GET  /repos/{repo}/installation             with the App's JWT, checked against PEM's public half
  POST /app/installations/{id}/access_tokens  with the App's JWT: a token valid for an hour
  POST /repos/{repo}/check-runs               with that token: appended to DIR/check-runs.jsonl with an id;
                                              refused with 502 while DIR/fail-check-runs holds a count > 0;
                                              stored and then answered 502 while DIR/lose-check-runs does
  GET  /repos/{repo}/commits/{sha}/check-runs the check runs stored for that head_sha (check_name filter),
                                              paginated as GitHub does: per_page (30, at most 100), page
  PATCH /repos/{repo}/check-runs/{id}          with the token: that stored check run updated
While DIR/fail-requests holds a count > 0, any request is answered 503 and the count goes down; while
DIR/forbid-pulls does, a GET of a commit's pull requests is answered 403; it waits the seconds
DIR/delay-pulls holds.
A request carrying an Authorization header that is not a token it issued is refused with 401.
Every request line is appended to DIR/requests.log (method and path, never a header).
"""
import base64
import json
import os
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

args = sys.argv[1:]
opts = {}
while args and args[0].startswith("--"):
    opts[args[0][2:]], args = args[1], args[2:]
REPOS = dict(a.split("=", 1) for a in args)
STATE = opts["state"]
PUB = os.path.join(STATE, "app-public.pem")
subprocess.run(["openssl", "rsa", "-in", opts["app-key"], "-pubout", "-out", PUB], check=True, capture_output=True)
TOKENS = {}
LOCK = threading.Lock()


def git(repo, *a):
    return subprocess.run(["git", "-C", REPOS[repo], *a], check=True, capture_output=True).stdout


def jwt_ok(header):
    if not header.startswith("Bearer "):
        return False
    try:
        head, claims, sig = header[7:].split(".")
        pad = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        c = json.loads(pad(claims))
        if json.loads(pad(head)).get("alg") != "RS256" or not c["iat"] <= time.time() <= c["exp"]:
            return False
        with tempfile.NamedTemporaryFile() as s:
            s.write(pad(sig))
            s.flush()
            p = subprocess.run(["openssl", "dgst", "-sha256", "-verify", PUB, "-signature", s.name],
                               input=f"{head}.{claims}".encode(), capture_output=True)
        return p.returncode == 0
    except (ValueError, KeyError):
        return False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body=None, raw=None, ctype="application/json"):
        data = raw if raw is not None else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def handle_any(self, method):
        with LOCK, open(os.path.join(STATE, "requests.log"), "a") as f:
            f.write(f"{method} {self.path}\n")
        fail_all = os.path.join(STATE, "fail-requests")
        with LOCK:
            n = int(open(fail_all).read()) if os.path.exists(fail_all) else 0
            if n > 0:
                open(fail_all, "w").write(str(n - 1))
                return self.send(503, {"message": "Service Unavailable"})
        auth = self.headers.get("Authorization", "")
        parts = self.path.split("?")[0].strip("/").split("/")
        if parts[0] == "app" or parts[-1] == "installation":
            if not jwt_ok(auth):
                return self.send(401, {"message": "A JSON web token could not be decoded"})
            if parts[-1] == "installation":
                return self.send(200, {"id": 7})
            tok = "ghs_" + secrets.token_hex(16)
            TOKENS[tok] = time.time() + 3600
            return self.send(201, {"token": tok, "expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 3600))})
        tok_ok = auth.startswith("token ") and TOKENS.get(auth[6:], 0) > time.time()
        if auth and not tok_ok:
            return self.send(401, {"message": "Bad credentials"})
        repo, rest = "/".join(parts[1:3]), parts[3:]
        if parts[0] != "repos" or repo not in REPOS:
            return self.send(404, {"message": "Not Found"})
        try:
            if method == "POST" and rest == ["check-runs"]:
                if not tok_ok:
                    return self.send(401, {"message": "Requires authentication"})
                fail = os.path.join(STATE, "fail-check-runs")
                with LOCK:
                    n = int(open(fail).read()) if os.path.exists(fail) else 0
                    if n > 0:
                        open(fail, "w").write(str(n - 1))
                        return self.send(502, {"message": "Server Error"})
                    body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                    cid = int(time.time() * 1000000)
                    with open(os.path.join(STATE, "check-runs.jsonl"), "a") as f:
                        f.write(json.dumps({"repo": repo, "id": cid, **body}) + "\n")
                    lose = os.path.join(STATE, "lose-check-runs")
                    n = int(open(lose).read()) if os.path.exists(lose) else 0
                    if n > 0:   # stored, but the answer is lost
                        open(lose, "w").write(str(n - 1))
                        return self.send(502, {"message": "Server Error"})
                return self.send(201, {"id": cid})
            if method == "PATCH" and len(rest) == 2 and rest[0] == "check-runs":
                if not tok_ok:
                    return self.send(401, {"message": "Requires authentication"})
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                with LOCK:
                    f = os.path.join(STATE, "check-runs.jsonl")
                    runs = [json.loads(l) for l in open(f)] if os.path.exists(f) else []
                    hit = [r for r in runs if str(r.get("id")) == rest[1] and r["repo"] == repo]
                    if not hit:
                        return self.send(404, {"message": "Not Found"})
                    hit[0].update(body)
                    with open(f, "w") as out:
                        out.write("".join(json.dumps(r) + "\n" for r in runs))
                    with open(os.path.join(STATE, "patches.log"), "a") as out:
                        out.write(rest[1] + "\n")
                return self.send(200, hit[0])
            if method != "GET":
                return self.send(404, {"message": "Not Found"})
            if rest[0] == "commits" and len(rest) == 3 and rest[2] == "check-runs":
                q = dict(urllib.parse.parse_qsl(self.path.split("?", 1)[1] if "?" in self.path else ""))
                runs = [json.loads(l) for l in open(os.path.join(STATE, "check-runs.jsonl"))] if os.path.exists(os.path.join(STATE, "check-runs.jsonl")) else []
                runs = [r for r in runs if r["repo"] == repo and r.get("head_sha") == rest[1] and r.get("name") == q.get("check_name", r.get("name"))]
                per, page = min(int(q.get("per_page", 30)), 100), int(q.get("page", 1))
                return self.send(200, {"total_count": len(runs), "check_runs": runs[(page - 1) * per:page * per]})
            if rest[0] == "commits" and len(rest) == 3 and rest[2] == "pulls":
                delay = os.path.join(STATE, "delay-pulls")
                if os.path.exists(delay):
                    time.sleep(float(open(delay).read() or 0))
                forbid = os.path.join(STATE, "forbid-pulls")
                with LOCK:
                    n = int(open(forbid).read()) if os.path.exists(forbid) else 0
                    if n > 0:
                        open(forbid, "w").write(str(n - 1))
                        return self.send(403, {"message": "Resource not accessible by integration"})
                pulls = json.load(open(os.path.join(STATE, "pulls.json"))).get(repo, []) if os.path.exists(os.path.join(STATE, "pulls.json")) else []
                return self.send(200, [p for p in pulls if p.get("merge_commit_sha") == rest[1]])
            if rest[0] == "commits" and len(rest) == 2:
                sha = git(repo, "rev-parse", f"{rest[1]}^{{commit}}").decode().strip()
                line = git(repo, "rev-list", "--parents", "-n1", sha).decode().split()
                return self.send(200, {"sha": sha, "parents": [{"sha": p} for p in line[1:]]})
            if rest[0] == "compare" and len(rest) == 2:
                a, b = rest[1].split("...")
                out = git(repo, "diff", "--no-renames", "--name-status", a, b).decode().splitlines()
                words = {"A": "added", "M": "modified", "D": "removed", "T": "changed"}
                # GitHub lists at most 300 files of a comparison, silently.
                return self.send(200, {"files": [{"filename": l.split("\t")[1], "status": words.get(l.split("\t")[0], l.split("\t")[0])} for l in out[:300]]})
            if rest[0] == "tarball" and len(rest) == 2:
                data = git(repo, "archive", "--format=tar.gz", f"--prefix={repo.replace('/', '-')}-{rest[1][:7]}/", rest[1])
                return self.send(200, raw=data, ctype="application/x-gzip")
            if rest[0] == "pulls" and len(rest) == 2:
                pulls = json.load(open(os.path.join(STATE, "pulls.json"))).get(repo, [])
                found = [p for p in pulls if str(p["number"]) == rest[1]]
                return self.send(200, found[0]) if found else self.send(404, {"message": "Not Found"})
        except subprocess.CalledProcessError:
            return self.send(422, {"message": "No commit found"})
        return self.send(404, {"message": "Not Found"})

    def do_GET(self):
        self.handle_any("GET")

    def do_POST(self):
        self.handle_any("POST")

    def do_PATCH(self):
        self.handle_any("PATCH")


ThreadingHTTPServer(("127.0.0.1", int(opts["port"])), Handler).serve_forever()
