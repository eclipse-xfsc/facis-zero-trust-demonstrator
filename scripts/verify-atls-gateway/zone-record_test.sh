#!/usr/bin/env bash
# Cases for zone-record.sh, with no zone: a stand-in kubectl on PATH serves canned pods and gateway
# logs per context and records every request it gets.
#   - a matching pair of logs: the four files are written, the verdict ends in "verdict: all checks
#     passed", the stand-in saw only get and logs requests, and the record is the committed fixture
#     internal/bdd/testdata/attested-channel-zones/ (the times and the fixture note aside), which internal/bdd's decider
#     is tested on;
#   - ZONE_A_CONTEXT or ZONE_B_CONTEXT unset: exit 64 naming the variable, before any request;
#   - the two ends with different bindings: a FAIL line, a counted failure, exit non-zero;
#   - refusals that name addresses (IPv4 and IPv6, in peer and detail): the record holds none;
#   - an established line with an address in its trust list's location: a FAIL line naming the
#     field, exit non-zero, and the address is not in the record;
#   - a trust list URL with credentials, or with a query: a FAIL line naming the field, and neither
#     the password nor the token in the record;
#   - an established line with fields beyond connectorgateway.Event's (and its train block beyond
#     TrainRecord's): recorded without them;
#   - an address followed by a dot, under nip.io, zero-padded, as one decimal or as one hex number: a
#     FAIL line each, and none of them in the record;
#   - an address in the decision field: a FAIL line that does not print it, and it is not in the record;
#   - an established line whose peer is an object with an address as a key and whose train is an
#     array: recorded without them, and no address in the record;
#   - a tlsVersion or train.expectedCount that jq gives with a sign, a point or an exponent, or above
#     the script's bound (an address as one number, extra decimals or an exponent holding an address's
#     digits, -0, 1E2): a FAIL line naming the field, and neither the line nor the digits in the
#     written files;
#   - spellings jq reads as a plain integer within the bound (7.72e2, 0.772e3, +772, 0772, 1e0): the line written
#     with those plain digits;
#   - the matching pair's numbers written as bare digits;
#   - a jq that rounds a long number (here a stand-in reporting no 1.x version): exit 64 naming the
#     reason, before any request.
# The canned digests and bindings are a made-up repeated hex pattern, the trust list's host a name
# under .example, and the addresses from the documentation ranges (also written zero-padded, as one
# decimal number or in hex).
#
#   scripts/verify-atls-gateway/zone-record_test.sh
#   UPDATE_FIXTURE=1 scripts/verify-atls-gateway/zone-record_test.sh   # rewrites the fixture from the matching case
#
# Needs jq and python3 with PyYAML. Exit status: 1 when a case failed.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
script=$here/zone-record.sh
fixture=$root/internal/bdd/testdata/attested-channel-zones
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

command -v jq >/dev/null || { echo 'jq is not on PATH - the cases need it' >&2; exit 1; }
python3 -c 'import yaml' 2>/dev/null || { echo 'python3 needs PyYAML - the cases need it' >&2; exit 1; }

failures=0
fail() { # case detail
  echo "FAIL  $1 ($2)"
  sed 's/^/        /' "$work/log" | tail -12
  failures=$((failures + 1))
}
ok() { echo "ok    $1"; }

mkdir -p "$work/bin"
cat >"$work/bin/kubectl" <<'SH'
#!/usr/bin/env bash
# Stand-in kubectl: records the request's verb and arguments, serves STUB_DIR/<context>-pods.json for
# get and STUB_DIR/<context>-<component>.log for logs, refuses anything else.
ctx="" verb="" sel=""
args="$*"
while [ $# -gt 0 ]; do
  case $1 in
    --context) ctx=$2; shift 2 ;;
    -l) sel=$2; shift 2 ;;
    -n|-c|-o) shift 2 ;;
    -*) shift ;;
    *) [ -n "$verb" ] || verb=$1; shift ;;
  esac
done
echo "$verb $args" >>"$STUB_CALLS"
case $verb in
  get) cat "$STUB_DIR/$ctx-pods.json" ;;
  logs) cat "$STUB_DIR/$ctx-${sel##*component=}.log" ;;
  *) echo "stand-in kubectl: $verb is not served" >&2; exit 1 ;;
esac
SH
chmod +x "$work/bin/kubectl"

pattern=0123456789abcdef
bind=$pattern$pattern$pattern$pattern
other=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
digest=sha256:$bind
list=https://tspa.example/tspa-service/tspa/v1/trust.facis.cloud/trust-list
id_a=spiffe://zone-a.trust.facis.cloud/gateway
id_b=spiffe://zone-b.trust.facis.cloud/gateway

# canned CASE A-BINDING B-BINDING A-LIST EXTRA-A: the two zones' pods and logs for one case.
canned() {
  local d=$work/$1
  mkdir -p "$d"
  for z in a b; do
    cat >"$d/stand-in-$z-pods.json" <<JSON
{"items":[{"metadata":{"name":"atls-gateway-$z"},"status":{"containerStatuses":[
  {"name":"istio-proxy","imageID":"registry.example/proxy@sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"},
  {"name":"atls-gateway","imageID":"registry.example/atls-gateway@$digest"}]}}]}
JSON
  done
  cat >"$d/stand-in-a-egress.log" <<LOG
gateway starting
{"role":"egress","decision":"started","reason":"evidence_verified"}
{"role":"egress","decision":"refused","reason":"atls: peer rejected by verifier","peer":"$id_b","code":"CHAN-TRUST-UNREACHABLE","detail":"the resolver did not answer"}
{"role":"egress","decision":"established","reason":"mutual_attestation","peer":"$id_b","binding":"$2","tlsVersion":772,"train":{"entryUUID":"00000000-0000-5000-8000-000000000002","trustList":"$4","expectedCount":1,"fromCache":false}}
$5
LOG
  cat >"$d/stand-in-b-ingress.log" <<LOG
{"role":"ingress","decision":"started","reason":"evidence_verified"}
{"role":"ingress","decision":"established","reason":"mutual_attestation","peer":"$id_a","binding":"$3","tlsVersion":772,"train":{"entryUUID":"00000000-0000-5000-8000-000000000001","trustList":"$list","expectedCount":1,"fromCache":false}}
LOG
}

# record CASE [VAR=value...]: runs the script on the case's canned data into $work/CASE/out; the exit
# status is in $got.
record() {
  local c=$1
  shift
  : >"$work/$c/calls"
  if env PATH="$work/bin:$PATH" STUB_DIR="$work/$c" STUB_CALLS="$work/$c/calls" \
    ZONE_A_CONTEXT=stand-in-a ZONE_B_CONTEXT=stand-in-b "$@" "$script" --out "$work/$c/out" >"$work/log" 2>&1; then
    got=0
  else
    got=$?
  fi
}

ipv4='((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
ipv6='[0-9A-Fa-f]{0,4}:[0-9A-Fa-f]{0,4}:[0-9A-Fa-f]'
# addresses DIR: the record's text with environment.json's times left out, searched for an address.
addresses() {
  { cat "$1"/decisions-*.jsonl "$1/verdict.txt"; jq -c 'del(.started, .ended)' "$1/environment.json"; } |
    grep -oE "$ipv4|$ipv6" || true
}

# A matching pair.
canned match "$bind" "$bind" "$list" ""
record match
calls=$(cut -d' ' -f1 "$work/match/calls" | sort -u | tr '\n' ' ')
if [ "$got" != 0 ]; then fail "a matching pair passes" "exit $got"
elif [ "$(tail -1 "$work/match/out/verdict.txt")" != "verdict: all checks passed" ]; then fail "a matching pair passes" "the verdict's last line"
elif [ "$calls" != "get logs " ]; then fail "a matching pair passes" "the stand-in saw: $calls"
elif [ -n "$(addresses "$work/match/out")" ]; then fail "a matching pair passes" "an address in the record"
elif [ -n "$(jq -c 'select(.decision != "established" and (has("peer") or has("detail")))' "$work/match/out/decisions-a-egress.jsonl")" ]; then
  fail "a matching pair passes" "a refusal kept its peer or detail"
else ok "a matching pair passes, with get and logs requests only"; fi

if [ "${UPDATE_FIXTURE:-}" = 1 ]; then
  mkdir -p "$fixture"
  cp "$work/match/out/decisions-a-egress.jsonl" "$work/match/out/decisions-b-ingress.jsonl" "$work/match/out/verdict.txt" "$fixture/"
  jq '{fixture: "made-up values written by scripts/verify-atls-gateway/zone-record_test.sh, not a run on the zones"} + .' \
    "$work/match/out/environment.json" >"$fixture/environment.json"
  echo "fixture rewritten: $fixture"
fi

# The committed fixture is this case's record, the times and the fixture note aside.
same=true
for f in decisions-a-egress.jsonl decisions-b-ingress.jsonl verdict.txt; do
  cmp -s "$work/match/out/$f" "$fixture/$f" || { same=false; diff "$fixture/$f" "$work/match/out/$f" >"$work/log" || true; }
done
if [ "$same" = true ] && ! diff <(jq -S 'del(.started, .ended, .fixture)' "$fixture/environment.json") \
  <(jq -S 'del(.started, .ended)' "$work/match/out/environment.json") >"$work/log"; then same=false; fi
if [ "$same" = true ]; then ok "the committed fixture is the matching pair's record"
else fail "the committed fixture is the matching pair's record" "they differ (UPDATE_FIXTURE=1 rewrites it)"; fi

# A context not given.
for v in ZONE_A_CONTEXT ZONE_B_CONTEXT; do
  record match "$v="
  if [ "$got" != 64 ]; then fail "$v unset is refused" "exit $got, want 64"
  elif ! grep -q "$v" "$work/log"; then fail "$v unset is refused" "the variable is not named"
  elif [ -s "$work/match/calls" ]; then fail "$v unset is refused" "a request was made: $(head -1 "$work/match/calls")"
  else ok "$v unset is refused before any request"; fi
done

# Different bindings.
canned differ "$bind" "$other" "$list" ""
record differ
if [ "$got" = 0 ]; then fail "different bindings fail" "exit 0"
elif ! grep -q '^FAIL  no channel with the same binding' "$work/differ/out/verdict.txt"; then fail "different bindings fail" "no FAIL line"
elif [ "$(jq .failures "$work/differ/out/environment.json")" -lt 1 ]; then fail "different bindings fail" "no failure counted"
else ok "different bindings fail, counted"; fi

# Refusals naming addresses.
canned refusals "$bind" "$bind" "$list" \
  '{"role":"egress","decision":"refused","reason":"atls: peer unreachable","peer":"192.0.2.10:8443","detail":"dial tcp 198.51.100.7:8443: connect: connection refused"}
{"role":"egress","decision":"refused","reason":"atls: peer certificate identity rejected","peer":"[2001:db8::7]:8443","detail":"from 2001:db8::7"}'
record refusals
if [ "$got" != 0 ]; then fail "refusals naming addresses leave none in the record" "exit $got"
elif [ -n "$(addresses "$work/refusals/out")" ]; then fail "refusals naming addresses leave none in the record" "found $(addresses "$work/refusals/out" | head -1)"
elif [ "$(grep -c '"decision":"refused"' "$work/refusals/out/decisions-a-egress.jsonl")" != 3 ]; then
  fail "refusals naming addresses leave none in the record" "the refusals are not all recorded"
else ok "refusals naming addresses leave none in the record"; fi

# An address in a line that is kept.
canned kept "$bind" "$bind" "http://192.0.2.20:16003/tspa-service/tspa/v1/trust.facis.cloud/trust-list" ""
record kept
if [ "$got" = 0 ]; then fail "an address in an established line fails" "exit 0"
elif ! grep -q '^FAIL  zone A egress: kept decision line 3 holds an IP address in train.trustList; the line is not written' "$work/kept/out/verdict.txt"; then
  fail "an address in an established line fails" "no FAIL line naming train.trustList"
elif [ -n "$(addresses "$work/kept/out")" ]; then fail "an address in an established line fails" "the address is in the record"
else ok "an address in an established line fails, naming the field, and is not written"; fi

# inrecord DIR TEXT: whether TEXT is anywhere in the record.
inrecord() { cat "$1"/decisions-*.jsonl "$1/verdict.txt" "$1/environment.json" | grep -qF -- "$2"; }

# Credentials or a query in a URL that is kept.
for c in 'password|https://reader:s3cret@tspa.example/trust-list|s3cret' 'token|https://tspa.example/trust-list?token=t0ken|t0ken'; do
  IFS='|' read -r name url secret <<<"$c"
  canned "url-$name" "$bind" "$bind" "$url" ""
  record "url-$name"
  if [ "$got" = 0 ]; then fail "a trust list URL with a $name fails" "exit 0"
  elif ! grep -q '^FAIL  zone A egress: kept decision line 3 holds a URL with credentials or a query in train.trustList; the line is not written' "$work/url-$name/out/verdict.txt"; then
    fail "a trust list URL with a $name fails" "no FAIL line naming train.trustList"
  elif inrecord "$work/url-$name/out" "$secret"; then fail "a trust list URL with a $name fails" "the $name is in the record"
  else ok "a trust list URL with a $name fails, naming the field, and is not written"; fi
done

# Fields beyond the gateway's event.
canned extra "$bind" "$bind" "$list" \
  '{"role":"egress","decision":"established","reason":"mutual_attestation","peer":"'"$id_b"'","binding":"'"$other"'","tlsVersion":772,"remote":"gw.internal.example","train":{"entryUUID":"00000000-0000-5000-8000-000000000003","trustList":"'"$list"'","expectedCount":1,"fromCache":false,"source":"cache.internal.example"}}'
record extra
if [ "$got" != 0 ]; then fail "fields beyond the gateway's event are left out" "exit $got"
elif inrecord "$work/extra/out" internal.example; then fail "fields beyond the gateway's event are left out" "an unknown field is in the record"
elif [ "$(jq -c 'select(.binding == "'"$other"'") | [keys, (.train | keys)]' "$work/extra/out/decisions-a-egress.jsonl")" != \
  '[["binding","decision","peer","reason","role","tlsVersion","train"],["entryUUID","expectedCount","fromCache","trustList"]]' ]; then
  fail "fields beyond the gateway's event are left out" "the line is not recorded with the event's fields"
else ok "fields beyond the gateway's event are left out"; fi

# Address forms the dotted-quad pattern alone would miss.
# 3405803782 is 203.0.113.6 as one number, 0xc0000207 is 192.0.2.7.
for form in 'dial 192.0.2.3.' 'gw.198.51.100.4.nip.io' 'dial 192.000.002.005' 'dial 3405803782' 'dial 0xc0000207'; do
  canned form "$bind" "$bind" "$list" \
    '{"role":"egress","decision":"established","reason":"mutual_attestation","peer":"'"$id_b"'","binding":"'"$other"'","tlsVersion":772,"detail":"'"$form"'"}'
  record form
  if [ "$got" = 0 ]; then fail "an address as \"$form\" fails" "exit 0"
  elif ! grep -q '^FAIL  zone A egress: kept decision line 4 holds an IP address in detail; the line is not written' "$work/form/out/verdict.txt"; then
    fail "an address as \"$form\" fails" "no FAIL line naming detail"
  elif inrecord "$work/form/out" "${form#* }"; then fail "an address as \"$form\" fails" "the address is in the record"
  else ok "an address as \"$form\" fails and is not written"; fi
done

# An address in the decision field.
canned decision "$bind" "$bind" "$list" '{"role":"egress","decision":"203.0.113.9","reason":"r"}'
record decision
if [ "$got" = 0 ]; then fail "an address in the decision field fails" "exit 0"
elif ! grep -q '^FAIL  zone A egress: kept decision line 4 holds an IP address in decision; the line is not written' "$work/decision/out/verdict.txt"; then
  fail "an address in the decision field fails" "no FAIL line naming decision"
elif inrecord "$work/decision/out" 203.0.113.9 || grep -qF 203.0.113.9 "$work/log"; then
  fail "an address in the decision field fails" "the address is in the record or the output"
else ok "an address in the decision field fails without printing it"; fi

# Fields with a shape the event's type cannot have.
canned shape "$bind" "$bind" "$list" \
  '{"role":"egress","decision":"established","reason":"mutual_attestation","peer":{"192.0.2.77 k":"198.51.100.77"},"binding":"'"$other"'","tlsVersion":772,"train":["host 203.0.113.79"]}'
record shape
if [ "$got" != 0 ]; then fail "fields of another shape are left out" "exit $got"
elif inrecord "$work/shape/out" 192.0.2.77 || inrecord "$work/shape/out" 198.51.100.77 || inrecord "$work/shape/out" 203.0.113.79; then
  fail "fields of another shape are left out" "an address is in the record"
elif [ "$(jq -c 'select(.binding == "'"$other"'") | keys' "$work/shape/out/decisions-a-egress.jsonl")" != '["binding","decision","reason","role","tlsVersion"]' ]; then
  fail "fields of another shape are left out" "the line is not recorded without them"
else ok "fields of another shape are left out"; fi

# A tlsVersion or expectedCount that jq gives with a sign, a point or an exponent, or above the
# script's bound: each a FAIL naming the field, and neither the line nor the number's digits in the written files (read as
# text, not through jq, which would round again). 3405803782 is 203.0.113.6 and 3221225991 is
# 192.0.2.7 as one number; 1147483646 is what jq writes for the exponent of 0E-3221225991.
while IFS='|' read -r tls count fields digits; do
  canned number "$bind" "$bind" "$list" \
    '{"role":"egress","decision":"established","reason":"mutual_attestation","peer":"'"$id_b"'","binding":"'"$other"'","tlsVersion":'"$tls"',"train":{"entryUUID":"00000000-0000-5000-8000-000000000003","trustList":"'"$list"'","expectedCount":'"$count"',"fromCache":false}}'
  record number
  name="tlsVersion $tls and expectedCount $count"
  if [ "$got" = 0 ]; then fail "$name fail" "exit 0"
  elif [ "$(tail -1 "$work/number/out/verdict.txt")" = "verdict: all checks passed" ]; then fail "$name fail" "the verdict passed"
  elif ! grep -qF "FAIL  zone A egress: kept decision line 4 holds a number jq gives with a sign, a point or an exponent, or above its bound, in $fields; the line is not written" "$work/number/out/verdict.txt"; then
    fail "$name fail" "no FAIL line naming $fields"
  elif grep -qF "$other" "$work"/number/out/decisions-*.jsonl; then fail "$name fail" "the line is written"
  elif for d in $digits; do grep -qF -- "$d" "$work"/number/out/decisions-*.jsonl && break; done; then fail "$name fail" "a number's digits are written"
  else ok "$name fail, naming the field, and are not written"; fi
done <<'CASES'
3405803782|3221225991|tlsVersion, train.expectedCount|3405803782 3221225991
772.00000000000000000003405803782|0E-3221225991|tlsVersion, train.expectedCount|3405803782 3221225991 1147483646
772.0000000000000000003405803782|3.0000000000000000003221225991|tlsVersion, train.expectedCount|3405803782 3221225991
7.720000000000000000003405803782e2|1|tlsVersion|3405803782
-0|1E2|tlsVersion, train.expectedCount|"tlsVersion":- "expectedCount":1E
CASES

# Spellings jq reads as a plain integer within the bound: the line is written, with the plain digits.
for c in '7.72e2|1e0' '0.772e3|1' '+772|1' '0772|1'; do
  IFS='|' read -r tls count <<<"$c"
  canned plain "$bind" "$bind" "$list" \
    '{"role":"egress","decision":"established","reason":"mutual_attestation","peer":"'"$id_b"'","binding":"'"$other"'","tlsVersion":'"$tls"',"train":{"entryUUID":"00000000-0000-5000-8000-000000000003","trustList":"'"$list"'","expectedCount":'"$count"',"fromCache":false}}'
  record plain
  line=$(grep -F "$other" "$work/plain/out/decisions-a-egress.jsonl" || true)
  if [ "$got" != 0 ]; then fail "tlsVersion $tls and expectedCount $count are written as plain digits" "exit $got"
  elif [[ $line != *'"tlsVersion":772,'* || $line != *'"expectedCount":1,'* ]]; then
    fail "tlsVersion $tls and expectedCount $count are written as plain digits" "written: ${line:-nothing}"
  else ok "tlsVersion $tls and expectedCount $count are written as 772 and 1"; fi
done

# The matching pair's numbers are written as bare runs of digits.
if ! grep -qF '"tlsVersion":772,' "$work/match/out/decisions-a-egress.jsonl" ||
  ! grep -qF '"expectedCount":1,' "$work/match/out/decisions-a-egress.jsonl"; then
  fail "the matching pair's numbers are bare digits" "tlsVersion or expectedCount written otherwise"
else ok "the matching pair's numbers are written as bare digits"; fi

# A jq that rounds a long number instead of keeping its text, whatever version it reports: refused
# before any request.
mkdir -p "$work/oldjq"
cat >"$work/oldjq/jq" <<SH
#!/usr/bin/env bash
[ "\$1" = --version ] && { echo jq-master-v20200122; exit 0; }
[ "\$*" = "-c ." ] && exec $(command -v jq) -c '. + 0'
exec $(command -v jq) "\$@"
SH
chmod +x "$work/oldjq/jq"
: >"$work/match/calls"
if env PATH="$work/oldjq:$work/bin:$PATH" STUB_DIR="$work/match" STUB_CALLS="$work/match/calls" \
  ZONE_A_CONTEXT=stand-in-a ZONE_B_CONTEXT=stand-in-b "$script" --out "$work/oldjq/out" >"$work/log" 2>&1; then got=0; else got=$?; fi
if [ "$got" != 64 ]; then fail "a jq that rounds is refused" "exit $got, want 64"
elif ! grep -q 'rounds a long number' "$work/log"; then fail "a jq that rounds is refused" "the reason is not given"
elif [ -s "$work/match/calls" ]; then fail "a jq that rounds is refused" "a request was made"
else ok "a jq that rounds a long number is refused before any request"; fi

if [ "$failures" -gt 0 ]; then echo "$failures case(s) failed"; exit 1; fi
echo "every case passed"
