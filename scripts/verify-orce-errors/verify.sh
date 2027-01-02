#!/usr/bin/env bash
# Proves, against a running ORCE container, that a malformed lifecycle command is refused in a
# machine-readable way: a JSON answer, the error object in the flow context, and a log that holds
# nothing but JSON records; that ORCE refuses a compressed request body with 415, on the command
# paths and the admin API alike, before reading it; that its static file route is off, while the
# editor still loads its theme; and that uibuilder's telemetry is off. The image is the
# first-party ORCE image (ORCE_IMAGE); this checkout's flow and settings are mounted over the ones
# it was built with, so the check is of the working tree.
set -euo pipefail

: "${ORCE_IMAGE:?set ORCE_IMAGE to the first-party ORCE image, built from deployment/docker/orce/Dockerfile}"
root=$(cd "$(dirname "$0")/../.." && pwd)
name="ztd-orce-errors-$$"
port="${ORCE_PORT:-18801}"
user=bdd
pass=$(openssl rand -hex 16)
token=$(openssl rand -hex 16)
# The image takes bcrypt hashes, never the passwords themselves.
hash=$(htpasswd -bnBC 8 "" "$pass" | tr -d ':\n')

trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT

docker run -d --name "$name" --platform linux/amd64 -p "127.0.0.1:${port}:1880" \
  -e ORCE_READ_TOKEN="$token" -e ORCE_ADMIN_USER=admin -e ORCE_ADMIN_PASSWORD_HASH="$hash" \
  -e ORCE_HTTP_USER="$user" -e ORCE_HTTP_PASSWORD_HASH="$hash" \
  -v "$root/flows/lifecycle.json:/data/lifecycle.json:ro" \
  -v "$root/deployment/docker/orce/settings.js:/data/settings.js:ro" \
  "$ORCE_IMAGE" >/dev/null

post() { curl -s -o "$1" -w '%{http_code}' -u "$user:$pass" -X POST "http://127.0.0.1:${port}/lifecycle" -H 'content-type: application/json' -d '{not json'; }

work=$(mktemp -d)
status=000
for _ in $(seq 1 60); do
  status=$(post "$work/answer.json" || true)
  [ "$status" = 400 ] && break
  sleep 2
done

fail=0
check() { if "$@"; then echo "ok    $what"; else echo "FAIL  $what"; fail=1; fi; }

what="a malformed body is refused with 400 and a JSON result naming the field"
check test "$status" = 400 -a "$(jq -r '.ok, .errors.fields.command' "$work/answer.json" 2>/dev/null | tr '\n' ' ')" = "false must be a JSON object "

curl -s -H "authorization: Bearer $token" "http://127.0.0.1:${port}/context/flow/ztd-lifecycle-tab/lifecycleMalformed" >"$work/context.json"
what="the same error object and its time are in the flow context"
check test "$(jq -r '.msg | fromjson | [.result.errors.fields.command, (.time | test("^[0-9]{4}-.*Z$"))] | @tsv' "$work/context.json" 2>/dev/null)" = "$(printf 'must be a JSON object\ttrue')"

# The route as Express matches it and the size limit: neither may fall back to the admin API's
# parser.
url="http://127.0.0.1:${port}"
what="a malformed body is refused the same way on /Lifecycle/"
check test "$(curl -s -u "$user:$pass" -X POST "$url/Lifecycle/" -H 'content-type: application/json' -d '{not json' | jq -r '.errors.fields.command' 2>/dev/null)" = "must be a JSON object"

head -c 6000000 /dev/zero | tr '\0' ' ' >"$work/large"
what="a body over the limit is refused with 413 and a JSON result"
check test "$(curl -s -w ' %{http_code}' -u "$user:$pass" -X POST "$url/lifecycle" -H 'content-type: application/json' --data-binary "@$work/large" | jq -Rr 'split(" ")[-1] as $code | (.[:-4] | fromjson | .errors.fields.command) + " " + $code' 2>/dev/null)" = "must not be larger than 5mb 413"

# ORCE does not accept compressed request bodies: 415 on every path Express serves (an OPTIONS
# request is answered by CORS first), before the body is read. A command the flow would accept (the
# API's own uninstall example) is refused when it comes compressed, on all three command paths; a
# body no decoder could read is refused the same way (one that ran on it would answer 400); and a
# POST whose body never arrives is answered at once. A single identity coding, in any case, is read
# as it always was. The compressed bodies are made by the container's own Node.js, so no compressor
# is needed here.
command='{"type":"command","action":"uninstall","requestId":"ztd-bdd-ci-1234-04-1d0e4c22","payload":{"release":"ztd-bdd-ci-1234-04","namespace":"ztd-bdd-tdr-004"}}'
for enc in gzip deflate br; do
  docker exec "$name" node -e "const z=require('zlib'),b=Buffer.from(process.argv[1]);process.stdout.write({gzip:z.gzipSync,deflate:z.deflateSync,br:z.brotliCompressSync}[process.argv[2]](b))" "$command" "$enc" >"$work/command.$enc"
done
printf 'these bytes are not compressed' >"$work/garbage"
command_answer() { # <path> <content-encoding> <body file> [more curl arguments]: the field and the status
  curl -s -w ' %{http_code}' -u "$user:$pass" -X POST "$url$1" -H 'content-type: application/json' -H "content-encoding: $2" --data-binary "@$3" "${@:4}" \
    | jq -Rr 'split(" ")[-1] as $code | (.[:-4] | fromjson | .errors.fields.command // .errors.fields.action) + " " + $code' 2>/dev/null
}
status_before_body() { # <path> <content-encoding>: the status line sent after the headers alone of a POST announcing a body
  local line=''
  exec 3<>"/dev/tcp/127.0.0.1/${port}" || return 0
  printf 'POST %s HTTP/1.1\r\nHost: orce\r\nContent-Type: application/json\r\nContent-Encoding: %s\r\nContent-Length: 100000\r\n\r\n' "$1" "$2" >&3
  IFS= read -r -t 5 line <&3 || true
  exec 3<&- 3>&-
  printf '%s' "${line%$'\r'}"
}
for enc in gzip deflate br; do
  for path in /lifecycle /scenario/tamper /scenario/tamper/restore; do
    what="a valid command, $enc-compressed, is refused on $path with 415 and a JSON result"
    check test "$(command_answer "$path" "$enc" "$work/command.$enc")" = "must not be compressed 415"
  done
  what="a $enc-labelled body no decoder could read is refused with 415, not with a decoder's 400"
  check test "$(command_answer /lifecycle "$enc" "$work/garbage")" = "must not be compressed 415"
done
what="the coding is matched in any case (GZIP)"
check test "$(command_answer /lifecycle GZIP "$work/garbage")" = "must not be compressed 415"
for path in /lifecycle /flows; do
  what="a compressed POST to $path is answered with 415 before any of its body is sent"
  check test "$(status_before_body "$path" gzip)" = "HTTP/1.1 415 Unsupported Media Type"
done
what="the refusal names identity as the one accepted coding and closes the connection"
check test "$(curl -s -o /dev/null -D - -u "$user:$pass" -X POST "$url/lifecycle" -H 'content-type: application/json' -H 'content-encoding: gzip' --data-binary "@$work/command.gzip" | tr -d '\r' | grep -i -c -E '^(accept-encoding: identity|connection: close)$')" = 2
what="the admin API refuses a compressed body with 415 too"
check test "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$url/flows" -H 'content-type: application/json' -H 'content-encoding: br' --data-binary "@$work/garbage")" = 415
what="two identity header lines are refused (Node.js joins them into one value)"
check test "$(command_answer /lifecycle identity "$work/garbage" -H 'content-encoding: identity')" = "must not be compressed 415"
what="a single identity coding, in capitals, is read as before: a malformed body is the flow's 400"
check test "$(printf '{not json' >"$work/malformed" && command_answer /lifecycle IDENTITY "$work/malformed")" = "must be a JSON object 400"
what="a command with identity is decoded and validated by the lifecycle node"
check test "$(printf '{"type":"command","action":"nope"}' >"$work/command.json" && command_answer /lifecycle identity "$work/command.json")" = "must be deploy or uninstall 400"

what="a command without credentials is refused before the flow"
check test "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$url/lifecycle" -H 'content-type: application/json' -d '{not json')" = 401

# The static file route is off (httpStatic). The editor still loads its theme's stylesheets and
# script, which come through the editor's own theme routes.
themes=$(curl -s "$url/" | sed 's|&#x2F;|/|g' | grep -o -E '(href|src)="theme/[^"]+\.(css|js)"' | sed -E 's/^(href|src)="//; s/"$//' | sort -u || true)
codes=$(for t in $themes; do curl -s -o /dev/null -w '%{http_code}\n' "$url/$t"; done | sort -u | tr '\n' ' ' || true)
what="the editor's theme serves its stylesheets and script"
check test "$(grep -c '\.css$' <<<"$themes" || true)" -ge 1 -a "$(grep -c '\.js$' <<<"$themes" || true)" -ge 1 -a "$codes" = "200 "

what="no static file is served, even with the HTTP user's credentials"
check test "$(for f in settings.js lifecycle.json; do curl -s -o /dev/null -w '%{http_code} ' -u "$user:$pass" "$url/$f"; done)" = "404 404 "

docker logs "$name" >"$work/orce.log" 2>&1
what="the static file route is off: the start-up log names no static root"
check test "$(grep -c 'HTTP Static' "$work/orce.log" || true)" = 0

what="uibuilder's telemetry is off: its start-up record says so and no send is attempted"
check test "$(grep -c 'Telemetry: Off' "$work/orce.log")" -ge 1 -a "$(grep -c 'sendTelemetry' "$work/orce.log")" = 0

what="every log line is one JSON record with the documented fields"
check test "$(jq -R 'fromjson? // null | if type == "object" and keys_unsorted == ["time","level","type","name","id","msg"] then empty else 1 end' "$work/orce.log" | wc -l | tr -d ' ')" = 0 -a -s "$work/orce.log"

[ "$fail" = 0 ] || { echo "--- log"; cat "$work/orce.log"; }
rm -rf "$work"
exit "$fail"
