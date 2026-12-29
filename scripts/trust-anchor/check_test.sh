#!/usr/bin/env bash
# The cases of scripts/trust-anchor/check.sh, against two loopback stand-ins: an HTTPS server that
# serves one document, and a resolver that answers with a stored answer and serves the trust-list
# credentials its answers name. Each case names the lines the check must print for one stage, in
# order (P a PASS, F a FAIL). A PASS the property has not earned is the failure this file looks for:
# an entry that accepts TLS 1.2, a probe that failed for another reason than TLS, an answer that is
# right for one pointer and wrong for another, a list whose credential has expired, an entry that
# points at another place than the document's.
#
#   scripts/trust-anchor/check_test.sh
#
# Needs curl, jq, openssl and a python3 whose ssl module speaks TLS 1.3: the first such python3 on PATH
# is taken, or the one PYTHON names (macOS's own python3 is built without TLS 1.3). No cluster, and no
# network beyond 127.0.0.1. Exit status: the number of failed cases; 64 when a tool is missing.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
check=$here/check.sh
for tool in curl jq openssl; do command -v "$tool" >/dev/null || { echo "check_test: missing tool: $tool" >&2; exit 64; }; done
python=""
while IFS= read -r candidate; do
  [ -n "$candidate" ] || continue
  if "$candidate" -c 'import ssl, sys; sys.exit(0 if ssl.HAS_TLSv1_3 else 1)' 2>/dev/null; then python=$candidate; break; fi
done < <(printf '%s\n' "${PYTHON:-}"; type -ap python3 2>/dev/null)
[ -n "$python" ] || { echo 'check_test: no python3 on PATH can serve TLS 1.3 (its ssl module must be built with it); name one in PYTHON' >&2; exit 64; }

work=$(mktemp -d)
pids=()
# shellcheck disable=SC2329 # run by the trap
cleanup() {
  local p
  for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null; done
  rm -rf "$work"
}
trap cleanup EXIT
failures=0 cases=0

# ---- the stand-ins ----------------------------------------------------------------------------
cat >"$work/entry.py" <<'EOF'
"""One document at /ztd/release-keys/did.json over TLS, nothing else. The port goes to a file."""
import argparse, http.server, ssl

p = argparse.ArgumentParser()
p.add_argument("--port-file", required=True)
p.add_argument("--file", required=True)
p.add_argument("--cert", required=True)
p.add_argument("--key", required=True)
p.add_argument("--ctype", default="application/json")
p.add_argument("--min", choices=["1.2", "1.3"], default="1.3")
p.add_argument("--redirect", action="store_true", help="answer the document's path with a 302 to another path")
p.add_argument("--cut-after-one", action="store_true",
               help="once the document was served, close every later connection during its handshake, unanswered")
a = p.parse_args()
body = open(a.file, "rb").read()


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def answer(self, status, headers, payload=b""):
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if a.redirect and self.path == "/ztd/release-keys/did.json":
            self.answer(302, {"Location": "/elsewhere/did.json"})
        elif self.path in ("/ztd/release-keys/did.json", "/elsewhere/did.json"):
            server.cut = a.cut_after_one
            self.answer(200, {"Content-Type": a.ctype}, body)
        else:
            self.answer(404, {})


context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_3 if a.min == "1.3" else ssl.TLSVersion.TLSv1_2
context.load_cert_chain(a.cert, a.key)


class Entry(http.server.ThreadingHTTPServer):
    """TLS on each connection it accepts. Once cut is set, a connection is read and closed unanswered."""

    cut = False

    def get_request(self):
        sock, address = self.socket.accept()
        if self.cut:
            sock.settimeout(5)
            try:
                sock.recv(65536)  # the ClientHello: the client then meets the connection's end, not a reset
            except OSError:
                pass
            sock.close()
            raise OSError("closed during the handshake")
        return context.wrap_socket(sock, server_side=True), address


server = Entry(("127.0.0.1", 0), Handler)
with open(a.port_file + ".tmp", "w") as f:
    f.write(str(server.server_address[1]))
import os
os.replace(a.port_file + ".tmp", a.port_file)
server.serve_forever()
EOF
cat >"$work/resolver.py" <<'EOF'
"""POST /<case>/tcr/v1/resolve answers with <dir>/<case>.json; a case without a file answers 500.
GET /vc/<name> answers with <credentials>/<name>.json, a trust-list credential; 404 without a file.
GET /vc/moved answers 302 to /vc/valid."""
import http.server, os, sys

port_file, answers, credentials = sys.argv[1], sys.argv[2], sys.argv[3]


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        name = self.path.strip("/").split("/")[0]
        path = os.path.join(answers, name + ".json")
        status, body = (200, open(path, "rb").read()) if name.isalnum() and os.path.isfile(path) else (500, b"no answer")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = self.path.strip("/").split("/")
        path = os.path.join(credentials, parts[-1] + ".json")
        found = len(parts) == 2 and parts[0] == "vc" and parts[1].isalnum() and os.path.isfile(path)
        status, body = (200, open(path, "rb").read()) if found else (404, b"no credential")
        if parts == ["vc", "moved"]:
            status, body = 302, b""
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/vc/valid")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(port_file + ".tmp", "w") as f:
    f.write(str(server.server_address[1]))
os.replace(port_file + ".tmp", port_file)
server.serve_forever()
EOF

# A certificate for the stand-in's name, its own authority; the document of the DID that name gives.
host=anchor.test
did=did:web:$host:ztd:release-keys
cat >"$work/openssl.cnf" <<EOF
[req]
distinguished_name = dn
x509_extensions = v3
prompt = no
[dn]
CN = $host
[v3]
subjectAltName = DNS:$host
basicConstraints = critical,CA:TRUE
EOF
if ! { openssl ecparam -name prime256v1 -genkey -noout -out "$work/key.pem" \
    && openssl req -x509 -new -key "$work/key.pem" -config "$work/openssl.cnf" -days 2 -out "$work/cert.pem"; } >"$work/openssl.log" 2>&1; then
  echo 'check_test: openssl could not make the stand-in certificate' >&2
  cat "$work/openssl.log" >&2
  exit 64
fi
jq -n --arg did "$did" '{"@context": ["https://www.w3.org/ns/did/v1"], id: $did,
  verificationMethod: [{id: ($did + "#k"), type: "JsonWebKey2020", controller: $did, publicKeyJwk: {kty: "OKP", crv: "Ed25519", x: "AA"}}],
  assertionMethod: [$did + "#k"]}' >"$work/did.json"
{ cat "$work/did.json"; printf '\n'; } >"$work/one-byte-more.json"

# entry <server args...>: start the HTTPS stand-in, leave its port in $port
entry() {
  rm -f "$work/port"
  "$python" "$work/entry.py" --port-file "$work/port" --cert "$work/cert.pem" --key "$work/key.pem" "$@" >"$work/entry.log" 2>&1 &
  entry_pid=$!
  pids+=("$entry_pid")
  for _ in $(seq 1 100); do [ -s "$work/port" ] && break; sleep 0.1; done
  port=$(cat "$work/port" 2>/dev/null || true)
  [ -n "$port" ] || { echo 'check_test: the HTTPS stand-in did not start' >&2; cat "$work/entry.log" >&2; exit 64; }
}
entry_stop() { kill "$entry_pid" 2>/dev/null; wait "$entry_pid" 2>/dev/null; }
# run_check <args...>: the check against the stand-in; its output in $work/out, its exit status in $rc
run_check() { rc=0; CACERT="$work/cert.pem" CONNECT_TO="$host:443:127.0.0.1:$port" "$check" "$@" >"$work/out" 2>&1 || rc=$?; }
# expect <title> <stage> <lines> <exit status or -> [text]: the stage's lines, P or F each, the exit
# status and, when given, a text the check's output must hold: what the case rests on, so that a case
# does not pass on a stand-in that failed in another way than the one its title names
expect() {
  local title=$1 stage=$2 want=$3 want_rc=$4 text=${5:-} got
  cases=$((cases + 1))
  got=$(grep -E "^(PASS|FAIL)  $stage: " "$work/out" | cut -c1 | tr -d '\n')
  if [ "$got" = "$want" ] && { [ "$want_rc" = - ] || [ "$rc" = "$want_rc" ]; } \
      && { [ -z "$text" ] || grep -qF -- "$text" "$work/out"; }; then
    echo "ok    $title"
  else
    failures=$((failures + 1))
    echo "FAIL  $title: $stage lines $got (wanted $want), exit $rc (wanted $want_rc)${text:+, and the output must hold: $text}"
    sed 's/^/        /' "$work/out" | cut -c1-240
  fi
}

# ---- served -----------------------------------------------------------------------------------
entry --file "$work/did.json";                              run_check --did-json "$work/did.json"; entry_stop
expect "served: the document, over an entry that speaks TLS 1.3 only" served PPP 0
entry --file "$work/one-byte-more.json";                    run_check --did-json "$work/did.json"; entry_stop
expect "served: one byte more than the release's document fails the bytes" served PPF 1
entry --file "$work/did.json" --min 1.2;                    run_check --did-json "$work/did.json"; entry_stop
expect "served: an entry that also accepts TLS 1.2 fails the TLS line" served PFP 1
entry --file "$work/did.json" --ctype text/plain;           run_check --did-json "$work/did.json"; entry_stop
expect "served: the document as text/plain fails the answer" served FPP 1
entry --file "$work/did.json" --ctype application/did+json; run_check --did-json "$work/did.json"; entry_stop
expect "served: the document as application/did+json passes" served PPP 0
entry --file "$work/did.json" --redirect;                   run_check --did-json "$work/did.json"; entry_stop
expect "served: a redirect to the document is not followed" served FPF 2
entry --file "$work/did.json" --min 1.2 --cut-after-one;    run_check --did-json "$work/did.json"; entry_stop
expect "served: a TLS 1.2 probe cut off during the handshake is not a refusal, though curl exits 35 for it too" served PFP 1 'curl exit 35'
entry --file "$work/did.json"; entry_stop;                  run_check --did-json "$work/did.json"
expect "served: nothing listening fails all three lines" served FFF 3

# ---- arguments --------------------------------------------------------------------------------
port=1
run_check --did-json; expect "arguments: a flag without its value is a usage error" served "" 64
jq '.id = "did:web:anchor.test:..:etc"' "$work/did.json" >"$work/dotdot.json"
run_check --did-json "$work/dotdot.json"; expect "arguments: a DID with a dot segment is refused" served "" 64
jq '.id = "did:web:anchor.test:"' "$work/did.json" >"$work/trailing.json"
run_check --did-json "$work/trailing.json"; expect "arguments: a DID that ends in a colon is refused" served "" 64
run_check --did-json "$work/did.json" --service-name release-signing; expect "arguments: --service-name without --tcr is a usage error" served "" 64

# ---- linked -----------------------------------------------------------------------------------
# The resolver stand-in comes first: its answers name the credentials by its own address.
mkdir "$work/answers" "$work/credentials"
rm -f "$work/rport"
"$python" "$work/resolver.py" "$work/rport" "$work/answers" "$work/credentials" >"$work/resolver.log" 2>&1 &
resolver_pid=$!
pids+=("$resolver_pid")
for _ in $(seq 1 100); do [ -s "$work/rport" ] && break; sleep 0.1; done
rport=$(cat "$work/rport" 2>/dev/null || true)
[ -n "$rport" ] || { echo 'check_test: the resolver stand-in did not start' >&2; exit 64; }
vc=http://127.0.0.1:$rport/vc
# The trust-list credentials: one within its validity, and each way a credential can fail to show that
# it is. The dates are RFC 3339, as the TSPA writes them: with Z, or a numeric offset and a fraction.
credential() { jq -n --arg e "$2" '{type: ["VerifiableCredential"], issuanceDate: "2026-01-01T00:00:00Z", expirationDate: $e, credentialSubject: {hash: "00"}}' >"$work/credentials/$1.json"; }
credential valid "$(jq -rn 'now + 86400 | todate')"
credential validoffset "$(jq -rn 'now + 86400 + 3600 | strftime("%Y-%m-%dT%H:%M:%S.250+01:00")')"
credential expired "$(jq -rn 'now - 60 | todate')"
# Half an hour past its end, written as the TSPA does, at +01:00: its clock time is still ahead of UTC's.
credential expiredoffset "$(jq -rn 'now - 1800 + 3600 | strftime("%Y-%m-%dT%H:%M:%S+01:00")')"
credential notadate soon
jq 'del(.expirationDate)' "$work/credentials/valid.json" >"$work/credentials/undated.json"
jq '.expirationDate = null' "$work/credentials/valid.json" >"$work/credentials/nulldate.json"
printf 'not json\n' >"$work/credentials/notjson.json"
: >"$work/credentials/empty.json"
cat "$work/credentials/valid.json" "$work/credentials/expired.json" >"$work/credentials/twodocuments.json"
# A day past its end, written with an offset no clock has: read as given, it would add four days.
credential wildoffset "$(jq -rn 'now - 86400 | strftime("%Y-%m-%dT%H:%M:%S-99:59")')"
credential nosuchday "$(jq -rn 'now + 366 * 86400 | strftime("%Y-02-31T00:00:00Z")')"
# The base answer: both pointers lead to one framework, whose verified list names the DID as an
# active release-signing service at the document's URL, under a credential within its validity. Every
# other answer is that one with one thing wrong.
jq -n --arg did "$did" --arg vc "$vc/valid" --arg url "https://$host/ztd/release-keys/did.json" '
  def entry($fw; $name; $status): {tlUri: "https://\($fw)/list", vcUri: $vc, vcVerified: true,
    trustList: {UUID: "11111111-1111-5111-8111-111111111111", TSPName: "release keys", TSPServices: {TSPService: [
      {ServiceTypeIdentifier: $did, ServiceName: $name, ServiceCurrentStatus: $status, ServiceDigitalIdentity: {DigitalId: {DID: $did}},
       AdditionalServiceInformation: {ServiceSupplyPoint: $url}}]}}};
  {trustSchemePointers: [{pointer: "zone-a.fw.test", dids: ["did:web:fw.test"], error: null}, {pointer: "zone-b.fw.test", dids: ["did:web:fw.test"], error: null}],
   resolvedResults: [{did: "did:web:fw.test", error: null, resolvedDoc: {didVerified: true, endpoints: [entry("fw.test"; "release-signing"; "active")]}}]}' \
  >"$work/answers/base.json"
answer() { jq "$2" "$work/answers/base.json" >"$work/answers/$1.json"; }
second="{did: \"did:web:other.test\", error: null, resolvedDoc: {didVerified: true, endpoints: [{tlUri: \"https://other.test/list\", vcUri: \"$vc/valid\", vcVerified: true, trustList: null}]}}"
answer didunverified '.resolvedResults[0].resolvedDoc.didVerified = false'
answer vcunverified '.resolvedResults[0].resolvedDoc.endpoints[0].vcVerified = false'
answer suspended '.resolvedResults[0].resolvedDoc.endpoints[0].trustList.TSPServices.TSPService[0].ServiceCurrentStatus = "suspended"'
answer connector '.resolvedResults[0].resolvedDoc.endpoints[0].trustList.TSPServices.TSPService[0].ServiceName = "zero-trust-connector"'
answer absent '.resolvedResults[0].resolvedDoc.endpoints[0].trustList = null'
answer deadpointer '.trustSchemePointers[1] |= (.dids = [] | .error = "no PTR record")'
answer otherpointers '.trustSchemePointers[0].pointer = "something.else" | .trustSchemePointers[1].pointer = "another.one"'
answer secondwithout ".trustSchemePointers[1].dids = [\"did:web:other.test\"] | .resolvedResults += [$second]"
answer secondunverified ".trustSchemePointers[1].dids = [\"did:web:other.test\"] | .resolvedResults += [$second | .resolvedDoc.endpoints[0].vcVerified = false]"
answer secondmissing '.trustSchemePointers[1].dids = ["did:web:other.test"]'
answer resulterror '.resolvedResults[0].error = {code: "did_error"}'
answer strayerror ".resolvedResults += [$second | .error = {code: \"did_error\"}]"
answer noresults '.resolvedResults = []'
answer strings '.resolvedResults[0].resolvedDoc.didVerified = "true" | .resolvedResults[0].resolvedDoc.endpoints[0].vcVerified = "true"'
printf 'not json\n' >"$work/answers/notjson.json"
first='.resolvedResults[0].resolvedDoc.endpoints[0]'
for name in validoffset expired expiredoffset notadate undated nulldate notjson empty twodocuments wildoffset nosuchday; do answer "vc$name" "$first.vcUri = \"$vc/$name\""; done
answer vcgone "$first.vcUri = \"$vc/nosuchcredential\""
answer vcnowhere "del($first.vcUri)"
answer vcelsewhere "$first.vcUri = \"ftp://127.0.0.1/vc/valid\""
answer vcmoved "$first.vcUri = \"$vc/moved\""
# A framework whose DID is the empty string, and an endpoint that names no credential.
answer didempty ".trustSchemePointers[].dids = [\"\"] | .resolvedResults[0].did = \"\" | del($first.vcUri)"
answer vcbraces "$first.vcUri = \"$vc/{expired,valid}\""
# A framework DID that is not a string, in the pointers and in the result alike, over an expired credential.
answer didobject ".trustSchemePointers[].dids = [{a: 1}] | .resolvedResults[0].did = {a: 1} | $first.vcUri = \"$vc/expired\""
# The DID is listed by both frameworks; the second one's credential has expired.
answer secondexpired ".trustSchemePointers[1].dids = [\"did:web:other.test\"] | .resolvedResults += [.resolvedResults[0] | .did = \"did:web:other.test\" | .resolvedDoc.endpoints[0].vcUri = \"$vc/expired\"]"
supply="$first.trustList.TSPServices.TSPService[0].AdditionalServiceInformation"
answer supplyold "$supply.ServiceSupplyPoint = \"https://$host/ztd/keys-2025/did.json\""
answer supplyna "$supply.ServiceSupplyPoint = \"n/a\""
answer supplyabsent "del($supply)"
# Two active entries for the DID: release-signing at the document's URL, and one under another name with none.
answer supplyothername "$first.trustList.TSPServices.TSPService |= (. + [.[0] | .ServiceName = \"old-signing\" | .AdditionalServiceInformation.ServiceSupplyPoint = \"n/a\"])"
answer supplysuspended "$first.trustList.TSPServices.TSPService |= (. + [.[0] | .ServiceCurrentStatus = \"suspended\" | .AdditionalServiceInformation.ServiceSupplyPoint = \"n/a\"])"
# Two entries for the DID in one list: the one at the document's URL, and one left at an older place.
answer supplytwo "$first.trustList.TSPServices.TSPService |= (. + [.[0] | .AdditionalServiceInformation.ServiceSupplyPoint = \"https://$host/ztd/keys-2025/did.json\"])"

entry --file "$work/did.json"
# linked <title> <answer> <lines> <exit status> [flags...]
linked() {
  local title=$1 name=$2 want=$3 want_rc=$4
  shift 4
  run_check --did-json "$work/did.json" --tcr "http://127.0.0.1:$rport/$name" --pointer zone-a.fw.test --pointer zone-b.fw.test "$@"
  expect "linked: $title" linked "$want" "$want_rc" "$because"
}
because=""
strict=(--require-did-verified --service-name release-signing)
linked "an active, named entry in a verified list of a verified framework passes" base PP 0 "${strict[@]}"
linked "a framework whose DID configuration was not verified fails when that is required" didunverified PF 1 "${strict[@]}"
linked "and passes when it is not required" didunverified PP 0 --service-name release-signing
linked "a trust-list credential that was not verified fails" vcunverified PF 1
linked "a suspended entry fails" suspended PF 1
linked "the DID listed as a connector fails when the service name is asked for" connector PF 1 "${strict[@]}"
linked "and passes when it is not" connector PP 0 --require-did-verified
linked "a list that does not name the DID fails" absent PF 1
linked "a pointer that leads nowhere fails the pointers" deadpointer FP 1 "${strict[@]}"
linked "an answer for other pointers than the ones asked fails the pointers" otherpointers FP 1 "${strict[@]}"
linked "a second framework that does not list the DID fails, though the first does" secondwithout PF 1 "${strict[@]}"
linked "a second framework with an unverified credential fails, though the first lists the DID" secondunverified PF 1 "${strict[@]}"
linked "a second framework without a result fails" secondmissing PF 1 "${strict[@]}"
linked "a result with an error fails, though it lists the DID" resulterror PF 1 "${strict[@]}"
linked "an error on another result fails" strayerror PF 1 "${strict[@]}"
linked "pointers without results fail" noresults PF 1 "${strict[@]}"
linked "verified flags given as strings are not taken for true" strings PF 1 "${strict[@]}"
linked "an answer that is not JSON fails" notjson F 1
linked "a resolver that answers 500 fails" nosuchanswer F 1
# The credential's dates, which the resolver does not look at: every answer below says vcVerified.
because="credentials valid until "
linked "a credential dated with an offset and a fraction, within its validity, passes" vcvalidoffset PP 0 "${strict[@]}"
because="expired at "
linked "a list whose credential has expired fails, though the resolver verified it" vcexpired PF 1 "${strict[@]}"
linked "a credential half an hour past its end fails, though its clock time at +01:00 is still to come" vcexpiredoffset PF 1 "${strict[@]}"
linked "a second framework whose credential has expired fails, though the first one's has not" secondexpired PF 1 "${strict[@]}"
because="carries no expirationDate"
linked "a credential without an expirationDate fails" vcundated PF 1 "${strict[@]}"
linked "a credential whose expirationDate is null fails" vcnulldate PF 1 "${strict[@]}"
because="carries an expirationDate that is not a date"
linked "a credential whose expirationDate is not a date fails" vcnotadate PF 1 "${strict[@]}"
linked "a date with an offset that no clock has fails, though read as given it would lie ahead" vcwildoffset PF 1 "${strict[@]}"
linked "a date that is not a day of the calendar (31 February) fails" vcnosuchday PF 1 "${strict[@]}"
because="is not JSON"
linked "a credential that is not JSON fails" vcnotjson PF 1 "${strict[@]}"
because="is not one JSON document"
linked "an empty answer at the credential's address fails" vcempty PF 1 "${strict[@]}"
linked "a valid credential followed by an expired one in the same answer fails" vctwodocuments PF 1 "${strict[@]}"
because="expired at "
linked "a framework DID that is not a string does not keep its credential from being read" didobject PF 1
because="could not be read (status 404"
linked "a credential that is not where the answer says fails" vcgone PF 1 "${strict[@]}"
because="has no address to be read at"
linked "an endpoint that names no credential fails" vcnowhere PF 1 "${strict[@]}"
linked "a credential named at an address that is not http or https is not fetched, and fails" vcelsewhere PF 1 "${strict[@]}"
because="could not be read (status 302"
linked "a redirect at the credential's address is not followed" vcmoved PF 1 "${strict[@]}"
because="has no address to be read at"
linked "a framework DID that is empty does not hide an endpoint without a credential" didempty PF 1
because="could not be read (status 404"
linked "braces in the address are part of it, not a list of addresses to try" vcbraces PF 1 "${strict[@]}"
# The entry's ServiceSupplyPoint: where the document of the DID is served.
because="as its ServiceSupplyPoint, not the document's URL https://$host/ztd/release-keys/did.json"
linked "an entry left at an older document's URL fails" supplyold PF 1 "${strict[@]}"
linked "an entry whose supply point is n/a fails" supplyna PF 1 "${strict[@]}"
linked "an entry without a supply point fails" supplyabsent PF 1 "${strict[@]}"
linked "a second entry for the DID at an older URL fails, though the first is at the document's" supplytwo PF 1 "${strict[@]}"
linked "a second active entry under another service name, without the URL, fails though only release-signing was asked for" supplyothername PF 1 "${strict[@]}"
because="credentials valid until "
linked "a suspended second entry without the URL does not count" supplysuspended PP 0 "${strict[@]}"
because=""
entry_stop
kill "$resolver_pid" 2>/dev/null
wait "$resolver_pid" 2>/dev/null

echo "$cases cases, $failures failed"
exit "$failures"
