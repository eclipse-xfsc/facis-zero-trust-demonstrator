#!/usr/bin/env bash
# Cases for publish.sh against fake_tspa.py, the stand-in that copies the trust-list API's write
# semantics (create-only PUT, PATCH with matching UUID, 404 without a list, 200 with an empty body
# when the token is unusable, 401 malformed, 403 without enrolltf). Each case is one thing the
# publisher must get right before a rollout is gated on it: no list, first publication as PUT,
# second as PATCH with the union, verify, prune, remove (and its refusals), a wrong secret, a token without the role, a token
# the TSPA ignores, stable UUIDs, an unreachable TSPA, bad records, missing configuration, a publication told
# from an earlier one of the same measurement by its id (a write answered 200 and never stored, a value the
# list holds since before), and no secret in any output. Needs bash 5, curl, jq, python3 and sha256sum; no network beyond localhost.
#
#   scripts/train-publish/publish_test.sh
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
for tool in curl jq python3 sha256sum; do
  command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 2; }
done
work="$(mktemp -d)"
fake=""
cleanup() { [ -n "$fake" ] && kill "$fake" 2>/dev/null; wait "$fake" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT

port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
secret="test-secret-$RANDOM$RANDOM"
FAKE_TSPA_SECRET=$secret python3 "$here/fake_tspa.py" --port "$port" --log "$work/requests.jsonl" 2>"$work/fake.err" &
fake=$!
base="http://127.0.0.1:$port"
for _ in $(seq 50); do curl -sf --max-time 1 -o /dev/null "$base/tspa-service/actuator/health" && break; sleep 0.1; done
curl -sf --max-time 1 -o /dev/null "$base/tspa-service/actuator/health" || { echo "fake TSPA did not start: $(cat "$work/fake.err")" >&2; exit 2; }

export TSPA_URL="$base/tspa-service" TSPA_FRAMEWORK=test.local
export OIDC_TOKEN_URL="$base/realms/test/protocol/openid-connect/token" OIDC_CLIENT_ID=publisher OIDC_CLIENT_SECRET=$secret
fw=$TSPA_FRAMEWORK

fails=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; fails=$((fails + 1)); }
check() { local d=$1; shift; if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi; }
hex() { printf '%s' "$1" | sha256sum | cut -c1-64; }
record() {  # record <file> <zone> <component> <seed> [image-override] [value-override]
  local v; v=${6:-$(hex "teem-$4")}
  jq -n --arg z "$2" --arg c "$3" --arg v "$v" --arg cfg "$(hex "cfg-$4")" --arg rfs "$(hex rootfs)" \
    --arg img "${5:-registry/$2/$3@sha256:$(hex "image-$2-$3")}" --arg sti "did:example:$2-$3" '
    {component: $c, zone: $z, serviceTypeIdentifier: $sti, image: $img,
     measurement: {type: "TEEM-sha256", value: $v, configSha256: $cfg, rootfsSha256: $rfs},
     source: {commit: "0123456789abcdef", tool: "cmc 6754d3c measure"}}' > "$1"
}
rc=0
run() {  # run <name> <action> <record>: publish.sh with its own --out; rc, stdout and stderr kept
  local name=$1 action=$2 rec=$3
  set +e
  "$here/publish.sh" "$action" --record "$rec" --out "$work/out-$name" >"$work/$name.out" 2>"$work/$name.err"
  rc=$?
  set -e
}
event() { sed -n 's/^EVENT_JSON=//p' "$work/$1.out" | tail -1; }
field() { event "$1" | jq -r "$2"; }
fieldc() { event "$1" | jq -c "$2"; }
writes() { jq -r 'select((.method == "PUT" or .method == "PATCH") and (.path | test("/trust-list/tsp"))) | .method' "$work/requests.jsonl" 2>/dev/null | wc -l | tr -d ' '; }
list() { curl -sS "$TSPA_URL/tspa/v1/$TSPA_FRAMEWORK/trust-list"; }   # the framework of the moment, so the race cases read theirs
entries() { list | jq '[.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider // [] | .[]] | length'; }
teems() {  # teems <uuid>: the TEEM values of that entry, sorted
  list | jq -c --arg u "$1" '[.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider // [] | .[] | select(.UUID == $u) | .TSPInformation.TSPCertificationList.TSPCertification[] | select(.Type == "TEEM-sha256") | .Value] | unique'
}
ids() { list | jq -c --arg u "$1" '[.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider // [] | .[] | select(.UUID == $u) | .TSPInformation.TSPCertificationList.TSPCertification[] | select(.Type == "publication") | .Value]'; }
digests() { list | jq -c --arg u "$1" '[.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider // [] | .[] | select(.UUID == $u) | .TSPInformation.TSPCertificationList.TSPCertification[] | select(.Type == "image-digest") | .Value] | unique'; }
digest_of_record() { jq -r '.image | sub("^[^@]*@"; "")' "$1"; }

record "$work/r1.json" b connector one
record "$work/r2.json" b connector two
record "$work/r3.json" b connector three
record "$work/ra.json" a connector one
v1=$(jq -r .measurement.value "$work/r1.json"); v2=$(jq -r .measurement.value "$work/r2.json")

echo "## no list yet"
run nolist publish "$work/r1.json"
check "no trust list: exit 1" [ "$rc" = 1 ]
check "no trust list: outcome list-missing" [ "$(field nolist .outcome)" = list-missing ]
check "no trust list: no write attempted" [ "$(writes)" = 0 ]

echo "## the list exists (federation setup, not the publisher's job)"
code=$(curl -sS -o /dev/null -w '%{http_code}' -X PUT -H 'Authorization: Bearer enrolltf-token' -H 'Content-Type: application/json' \
  --data-binary '{"TrustServiceStatusList":{"FrameworkInformation":{"FrameworkName":{"Name":"test.local"}}}}' \
  "$TSPA_URL/tspa/v1/init/json/$fw/trust-list")
check "trust list created (201)" [ "$code" = 201 ]

echo "## first publication"
run p1 publish "$work/r1.json"
check "first publication: exit 0" [ "$rc" = 0 ]
check "first publication: outcome published" [ "$(field p1 .outcome)" = published ]
check "first publication: method PUT" [ "$(field p1 .tspa.method)" = PUT ]
check "first publication: after is [v1]" [ "$(fieldc p1 .after)" = "[\"$v1\"]" ]
uuid=$(field p1 .uuid)
check "first publication: one entry in the list" [ "$(entries)" = 1 ]
check "first publication: the list carries v1" [ "$(teems "$uuid")" = "[\"$v1\"]" ]
check "first publication: the list carries the image digest" [ "$(digests "$uuid")" = "[\"$(digest_of_record "$work/r1.json")\"]" ]
check "first publication: one evidence line" [ "$(wc -l < "$work/out-p1/publications.jsonl" | tr -d ' ')" = 1 ]
check "first publication: stdout is the one EVENT_JSON line" [ "$(grep -c . "$work/p1.out")" = 1 ] 
check "first publication: stdout starts with EVENT_JSON=" grep -q '^EVENT_JSON=' "$work/p1.out"
check "first publication: readBack.listSha256 is a sha256" bash -c "[[ \"\$(sed -n 's/^EVENT_JSON=//p' '$work/p1.out' | jq -r .readBack.listSha256)\" =~ ^[0-9a-f]{64}\$ ]]"
check "first publication: readBack.vcHash is the VC's hash" bash -c "[[ \"\$(sed -n 's/^EVENT_JSON=//p' '$work/p1.out' | jq -r .readBack.vcHash)\" =~ ^[0-9a-f]{64}\$ ]]"
check "first publication: the request kept has the lookup key" [ "$(jq -r '.TrustServiceProvider.TSPServices.TSPService[0].ServiceTypeIdentifier' "$work/out-p1/last/request.json")" = "did:example:b-connector" ]

echo "## a new measurement for the same endpoint"
run p2 publish "$work/r2.json"
check "second publication: exit 0" [ "$rc" = 0 ]
check "second publication: method PATCH" [ "$(field p2 .tspa.method)" = PATCH ]
check "second publication: same UUID" [ "$(field p2 .uuid)" = "$uuid" ]
check "second publication: before is [v1]" [ "$(fieldc p2 .before)" = "[\"$v1\"]" ]
check "second publication: after is the union" [ "$(fieldc p2 .after)" = "$(jq -cn --arg a "$v1" --arg b "$v2" '[$a,$b] | unique')" ]
check "second publication: still one entry" [ "$(entries)" = 1 ]
check "second publication: the list carries both" [ "$(teems "$uuid")" = "$(jq -cn --arg a "$v1" --arg b "$v2" '[$a,$b] | unique')" ]
run v1b verify "$work/r1.json"
check "during the rollout the old version still verifies: exit 0" [ "$rc" = 0 ]
check "during the rollout the old version still verifies: outcome verified" [ "$(field v1b .outcome)" = verified ]

echo "## verify"
w=$(writes)
run v2 verify "$work/r2.json"
check "verify of a published value: exit 0" [ "$rc" = 0 ]
check "verify: outcome verified" [ "$(field v2 .outcome)" = verified ]
check "verify: no write" [ "$(writes)" = "$w" ]
run v3 verify "$work/r3.json"
check "verify of an unpublished value: exit 1" [ "$rc" = 1 ]
check "verify of an unpublished value: outcome not-published" [ "$(field v3 .outcome)" = not-published ]

echo "## prune"
run pr prune "$work/r2.json"
check "prune: exit 0" [ "$rc" = 0 ]
check "prune: outcome pruned" [ "$(field pr .outcome)" = pruned ]
check "prune: after is [v2]" [ "$(fieldc pr .after)" = "[\"$v2\"]" ]
check "prune: the list carries v2 alone" [ "$(teems "$uuid")" = "[\"$v2\"]" ]
check "prune: the image digest stays" [ "$(digests "$uuid")" = "[\"$(digest_of_record "$work/r2.json")\"]" ]

echo "## a new image for the same endpoint (both run during the rollout)"
record "$work/r4.json" b connector four "registry/b/connector@sha256:$(hex image-four)"
run p4 publish "$work/r4.json"
check "new image: exit 0" [ "$rc" = 0 ]
check "new image: the list carries both digests" [ "$(digests "$uuid")" = "$(jq -cn --arg a "$(digest_of_record "$work/r2.json")" --arg b "$(digest_of_record "$work/r4.json")" '[$a,$b] | unique')" ]
check "new image: the list carries both measurements" [ "$(teems "$uuid")" = "$(jq -cn --arg a "$v2" --arg b "$(jq -r .measurement.value "$work/r4.json")" '[$a,$b] | unique')" ]
run pr4 prune "$work/r4.json"
check "prune after the new image: exit 0" [ "$rc" = 0 ]
check "prune after the new image: one digest, the new one" [ "$(digests "$uuid")" = "[\"$(digest_of_record "$work/r4.json")\"]" ]
check "prune after the new image: one measurement, the new one" [ "$(teems "$uuid")" = "[\"$(jq -r .measurement.value "$work/r4.json")\"]" ]
w=$(writes)
run again publish "$work/r4.json"
check "publishing the same record again: exit 0" [ "$rc" = 0 ]
check "publishing the same record again: a PATCH, values unchanged" [ "$(fieldc again .after)" = "[\"$(jq -r .measurement.value "$work/r4.json")\"]" ]
check "publishing the same record again: one write" [ "$(writes)" = "$((w + 1))" ]
run pr prune "$work/r2.json"
check "back to r2 for the credential cases: exit 0" [ "$rc" = 0 ]

echo "## credentials that must not publish"
w=$(writes)
OIDC_CLIENT_SECRET=wrong run badsecret publish "$work/r3.json"
check "wrong secret: exit 1" [ "$rc" = 1 ]
check "wrong secret: outcome token-failed" [ "$(field badsecret .outcome)" = token-failed ]
check "wrong secret: no write attempted" [ "$(writes)" = "$w" ]
OIDC_CLIENT_ID=weak run weak publish "$work/r3.json"
check "token without enrolltf: exit 1" [ "$rc" = 1 ]
check "token without enrolltf: outcome write-rejected" [ "$(field weak .outcome)" = write-rejected ]
check "token without enrolltf: status 403 recorded" [ "$(field weak .tspa.status)" = 403 ]
check "token without enrolltf: list unchanged" [ "$(teems "$uuid")" = "[\"$v2\"]" ]
OIDC_CLIENT_ID=ghost run ghost publish "$work/r3.json"
check "token the TSPA ignores: exit 1" [ "$rc" = 1 ]
check "token the TSPA ignores: TSPA answered 200" [ "$(field ghost .tspa.status)" = 200 ]
check "token the TSPA ignores: outcome write-unconfirmed (the empty body)" [ "$(field ghost .outcome)" = write-unconfirmed ]
check "token the TSPA ignores: list unchanged" [ "$(teems "$uuid")" = "[\"$v2\"]" ]

printf 'enrolltf-token\n' > "$work/token.txt"
set +e; (unset OIDC_TOKEN_URL OIDC_CLIENT_ID OIDC_CLIENT_SECRET; TSPA_TOKEN_FILE="$work/token.txt" "$here/publish.sh" verify --record "$work/r2.json" --out "$work/out-tokfile") >"$work/tokfile.out" 2>"$work/tokfile.err"; rc=$?; set -e
check "a token already obtained (TSPA_TOKEN_FILE): exit 0" [ "$rc" = 0 ]
check "a token already obtained: outcome verified" [ "$(field tokfile .outcome)" = verified ]
printf 'not.a.jwt\n' > "$work/bad-token.txt"
set +e; (unset OIDC_TOKEN_URL OIDC_CLIENT_ID OIDC_CLIENT_SECRET; TSPA_TOKEN_FILE="$work/bad-token.txt" "$here/publish.sh" publish --record "$work/r3.json" --out "$work/out-badtok") >"$work/badtok.out" 2>"$work/badtok.err"; rc=$?; set -e
check "a malformed token: exit 1" [ "$rc" = 1 ]
check "a malformed token: outcome write-rejected, status 401" [ "$(field badtok .outcome)" = write-rejected ] 
check "a malformed token: status 401 recorded" [ "$(field badtok .tspa.status)" = 401 ]
check "a malformed token: list unchanged" [ "$(teems "$uuid")" = "[\"$v2\"]" ]
OIDC_CLIENT_ID=ghost run ghost2 publish "$work/r2.json"
check "re-publishing a value already there with an ignored token: exit 1 (not a false success)" [ "$rc" = 1 ]
check "re-publishing a value already there with an ignored token: outcome write-unconfirmed" [ "$(field ghost2 .outcome)" = write-unconfirmed ]

echo "## UUIDs"
run pa publish "$work/ra.json"
check "another zone: exit 0" [ "$rc" = 0 ]
check "another zone: a different UUID" [ "$(field pa .uuid)" != "$uuid" ]
check "another zone: two entries now" [ "$(entries)" = 2 ]
check "UUID is a v5" [ "$(cut -c15 <<<"$uuid")" = 5 ]

echo "## the TSPA cannot be reached"
TSPA_URL="http://127.0.0.1:1/tspa-service" run down publish "$work/r3.json"
check "unreachable TSPA: exit 1" [ "$rc" = 1 ]
check "unreachable TSPA: outcome transport-failure" [ "$(field down .outcome)" = transport-failure ]

echo "## a writer racing the publisher between its read and its write"
rc_fw=race-a
curl -sS -o /dev/null -X PUT -H 'Authorization: Bearer enrolltf-token' -H 'Content-Type: application/json' \
  --data-binary '{"TrustServiceStatusList":{"FrameworkInformation":{"FrameworkName":{"Name":"race-a"}}}}' "$TSPA_URL/tspa/v1/init/json/$rc_fw/trust-list"
TSPA_FRAMEWORK=$rc_fw run race0 publish "$work/r1.json"
check "race setup: first publication in the race framework" [ "$rc" = 0 ]
curl -sS -o /dev/null -X POST --data-binary "$(jq -cn --arg f "$rc_fw" --arg u "$uuid" '{framework:$f, remove:$u}')" "$base/__fake/after-next-get"
TSPA_FRAMEWORK=$rc_fw run race1 publish "$work/r2.json"
check "entry removed after the read: exit 0 through the PATCH -> PUT fallback" [ "$rc" = 0 ]
check "entry removed after the read: the final write was a PUT" [ "$(field race1 .tspa.method)" = PUT ]
check "entry removed after the read: v2 published" [ "$(TSPA_FRAMEWORK=$rc_fw teems "$uuid")" = "[\"$v2\"]" ]
curl -sS -o /dev/null -X DELETE -H 'Authorization: Bearer enrolltf-token' "$TSPA_URL/tspa/v1/$rc_fw/trust-list/tsp/$uuid"
curl -sS -o /dev/null -X POST --data-binary "$(jq -cn --arg f "$rc_fw" --argjson e "$(jq .TrustServiceProvider "$work/out-race0/last/request.json")" '{framework:$f, add:$e}')" "$base/__fake/after-next-get"
TSPA_FRAMEWORK=$rc_fw run race2 publish "$work/r2.json"
check "entry created after the read: exit 0 through the PUT -> PATCH fallback" [ "$rc" = 0 ]
check "entry created after the read: the final write was a PATCH" [ "$(field race2 .tspa.method)" = PATCH ]
check "entry created after the read: the union is published" [ "$(TSPA_FRAMEWORK=$rc_fw teems "$uuid")" = "$(jq -cn --arg a "$v1" --arg b "$v2" '[$a,$b] | unique')" ]

echo "## each publication told from the others of the same measurement"
drop_writes() { curl -sS -o /dev/null -X POST --data-binary "{\"on\": $1}" "$base/__fake/drop-writes"; }
for_id() { jq --arg p "$2" '.publication = $p' "$1"; }
p1=11111111-1111-4111-8111-111111111111 p2=22222222-2222-4222-8222-222222222222 p3=33333333-3333-4333-8333-333333333333
for_id "$work/r2.json" $p1 > "$work/r2p1.json"; for_id "$work/r2.json" $p2 > "$work/r2p2.json"; for_id "$work/r3.json" $p3 > "$work/r3p3.json"
# bound RECORD: the publication as the entry holds it, its id with the image and the measurement it was made for.
bound() { jq -r '"\(.publication);image-digest=\(.image | sub("^[^@]*@"; ""));TEEM-sha256=\(.measurement.value)"' "$1"; }
b1=$(bound "$work/r2p1.json") b3=$(bound "$work/r3p3.json")
check "the list holds the measurement, and no publication" [ "$(teems "$uuid") $(ids "$uuid")" = "[\"$v2\"] []" ]
run unmade verify "$work/r2p1.json"
check "a publication never made, its measurement there since before: exit 1" [ "$rc" = 1 ]
check "a publication never made, its measurement there since before: its own outcome" [ "$(field unmade .outcome)" = not-published-for-this-deployment ]
run made publish "$work/r2p1.json"
check "a record with a publication of its own: exit 0, published" [ "$rc $(field made .outcome)" = "0 published" ]
check "a record with a publication of its own: the list holds it beside the measurement" [ "$(teems "$uuid") $(ids "$uuid")" = "[\"$v2\"] [\"$b1\"]" ]
check "a record with a publication of its own: the evidence names it, what was there and what was read back" [ "$(fieldc made .publication)" = "{\"record\":\"$b1\",\"before\":[],\"listed\":[\"$b1\"]}" ]
run mine verify "$work/r2p1.json"
check "verify of that publication: exit 0, verified" [ "$rc $(field mine .outcome)" = "0 verified" ]
run another verify "$work/r2p2.json"
check "verify of another publication of the same measurement: exit 1, its own outcome" [ "$rc $(field another .outcome)" = "1 not-published-for-this-deployment" ]
drop_writes true
run dropped publish "$work/r2p2.json"
check "a write answered 200 and never stored, the measurement there since before: exit 1" [ "$rc $(field dropped .tspa.status)" = "1 200" ]
check "a write answered 200 and never stored, the measurement there since before: its own outcome" [ "$(field dropped .outcome)" = not-published-for-this-deployment ]
check "a write answered 200 and never stored: the list as it was" [ "$(teems "$uuid") $(ids "$uuid")" = "[\"$v2\"] [\"$b1\"]" ]
run droppednew publish "$work/r3p3.json"
check "a write answered 200 and never stored, the measurement not there: not-published" [ "$rc $(field droppednew .outcome)" = "1 not-published" ]
run blind publish "$work/r2.json"
check "the same write with a record that names no publication passes: the id is what tells the two apart" [ "$rc $(field blind .outcome)" = "0 published" ]
drop_writes false
run next publish "$work/r3p3.json"
check "the next publication takes the place of the one before, the measurements in union" [ "$rc $(ids "$uuid")" = "0 [\"$b3\"]" ]
run left verify "$work/r2p1.json"
check "the publication before it is no longer in force: verify refuses it, its measurement still there" [ "$rc $(field left .outcome)" = "1 not-published-for-this-deployment" ]
run pruned prune "$work/r3p3.json"
check "prune keeps the publication" [ "$rc $(ids "$uuid")" = "0 [\"$b3\"]" ]
run plainrec publish "$work/r2.json"
check "a record that names none leaves the one in force" [ "$rc $(ids "$uuid")" = "0 [\"$b3\"]" ]
run back prune "$work/r2.json"
check "back to r2 alone" [ "$rc $(teems "$uuid")" = "0 [\"$v2\"]" ]

echo "## a publication is of one image and one measurement"
# A rollout: the entry holds the image and the measurement of the version in service and of the new one, and the
# new one's publication. Each is of its own version: an id is nobody else's.
other_version() {  # other_version <what> <run> <record>: refused for the version the record's id is of, nothing written
  check "$1: exit 1, its own outcome" [ "$rc $(field "$2" .outcome)" = "1 publication-of-another-version" ]
  check "$1: the message names the version it is of and the record's" grep -qF "was made for $(bound "$3" | cut -d';' -f2-), and the record is of $(bound "$4" | cut -d';' -f2-)" "$work/$2.err"
  check "$1: nothing written" [ "$(ids "$uuid") $(writes)" = "$5" ]
}
p4=44444444-4444-4444-8444-444444444444 p5=55555555-5555-4555-8555-555555555555 p6=66666666-6666-4666-8666-666666666666
record "$work/new.json" b connector three "registry/b/connector@sha256:$(hex image-three)"; for_id "$work/new.json" $p4 > "$work/new4.json"
record "$work/rebuilt.json" b connector three "registry/b/connector@sha256:$(hex image-four)"; for_id "$work/rebuilt.json" $p5 > "$work/rebuilt5.json"
run rollout publish "$work/new4.json"
check "the new version published: the list says the image and the measurement its publication is for" [ "$rc $(ids "$uuid")" = "0 [\"$(bound "$work/new4.json")\"]" ]
check "the new version published: both versions' images and measurements are listed" [ "$(teems "$uuid" | jq length) $(digests "$uuid" | jq length)" = "2 2" ]
then="$(ids "$uuid") $(writes)"
for_id "$work/r2.json" $p4 > "$work/r2p4.json"
run older verify "$work/r2p4.json"
other_version "the version in service with the new one's publication" older "$work/new4.json" "$work/r2p4.json" "$then"
run olderwrite publish "$work/r2p4.json"
other_version "the same, published" olderwrite "$work/new4.json" "$work/r2p4.json" "$then"
run olderprune prune "$work/r2p4.json"
other_version "the same, pruned to" olderprune "$work/new4.json" "$work/r2p4.json" "$then"
jq --arg i "$(jq -r .image "$work/new.json")" '.image = $i' "$work/r2p4.json" > "$work/older-config.json"
run olderconfig verify "$work/older-config.json"
other_version "the new image with the older configuration's measurement" olderconfig "$work/new4.json" "$work/older-config.json" "$then"
run still verify "$work/new4.json"
check "the new version's own record is still proven by it" [ "$rc $(field still .outcome)" = "0 verified" ]
run rebuilt publish "$work/rebuilt5.json"
check "another image of the same measurement, published on its own" [ "$rc $(ids "$uuid")" = "0 [\"$(bound "$work/rebuilt5.json")\"]" ]
then="$(ids "$uuid") $(writes)"
for_id "$work/new.json" $p5 > "$work/new5.json"
run sameteem verify "$work/new5.json"
other_version "the same measurement with another image" sameteem "$work/rebuilt5.json" "$work/new5.json" "$then"
for_id "$work/r2.json" $p6 > "$work/r2p6.json"
for_id "$work/r3.json" $p6 > "$work/r3p6.json"
run rollback publish "$work/r2p6.json"
run rolledback verify "$work/r2p6.json"
check "back to the older version, with a publication of its own: proven" [ "$rc $(field rolledback .outcome) $(ids "$uuid")" = "0 verified [\"$(bound "$work/r2p6.json")\"]" ]
# An entry that holds the id alone says no version: the record's word would be all there is for it.
names() {  # names VALUE...: the entry's publication pairs are these, written by somebody else
  jq '.TrustServiceProvider.TSPInformation.TSPCertificationList.TSPCertification |= map(select(.Type != "publication")) + [$ARGS.positional[] | {Type: "publication", Value: .}]' \
    "$work/out-rollback/last/request.json" --args "$@" > "$work/names.json"
  curl -sS -o /dev/null -X PATCH -H 'Authorization: Bearer enrolltf-token' -H 'Content-Type: application/json' --data-binary @"$work/names.json" "$TSPA_URL/tspa/v1/$fw/trust-list/tsp/$uuid"
}
names $p6
run idalone verify "$work/r2p6.json"
check "an entry with the id alone does not count" [ "$rc $(field idalone .outcome) $(ids "$uuid")" = "1 not-published-for-this-deployment [\"$p6\"]" ]
run bindagain publish "$work/r2p6.json"
check "published again, it says its version" [ "$rc $(ids "$uuid")" = "0 [\"$(bound "$work/r2p6.json")\"]" ]
# The id and the right version, in a value that is not how one is written: refused, and not as another version's.
b6=$(bound "$work/r2p6.json")
for held in "$b6 " "$b6;extra=1" "$b6"$'\n'; do
  names "$held"
  for action in verify publish; do
    listed=$(ids "$uuid") w0=$(writes); run mangled $action "$work/r2p6.json"
    check "$action on an entry that holds $(jq -cn --arg v "${held#"$b6"}" '$v') after the publication: refused, nothing written" \
      [ "$rc $(field mangled .outcome) $(ids "$uuid") $(writes)" = "1 not-published-for-this-deployment $listed $w0" ]
    check "$action on it: the message shows what the entry holds, and speaks of no other version" \
      bash -c 'grep -qF "$1" "$2" && ! grep -q "was made for" "$2"' _ "$listed" "$work/mangled.err"
  done
done
names "$b6 " "$(bound "$work/r3p6.json")"; run mixed verify "$work/r2p6.json"
other_version "beside another version's, that one is named" mixed "$work/r3p6.json" "$work/r2p6.json" "$(ids "$uuid") $(writes)"
names "$b6" "$b6"; run twice verify "$work/r2p6.json"
check "the publication twice in the entry does not count" [ "$rc $(field twice .outcome)" = "1 not-published-for-this-deployment" ]
run once publish "$work/r2p6.json"
check "published again, it is there once" [ "$rc $(ids "$uuid")" = "0 [\"$b6\"]" ]
run backagain prune "$work/r2.json"
check "back to r2 alone, again" [ "$rc $(teems "$uuid") $(digests "$uuid" | jq length)" = "0 [\"$v2\"] 1" ]

echo "## a list that needs repair, and a broken TSPA"
curl -sS -o /dev/null -X POST --data-binary "$(jq -cn --arg f "$rc_fw" --arg u "$uuid" '{framework:$f, uuid:$u}')" "$base/__fake/duplicate"
TSPA_FRAMEWORK=$rc_fw run dup publish "$work/r2.json"
check "two entries with the UUID: exit 1" [ "$rc" = 1 ]
check "two entries with the UUID: outcome duplicate-entry, nothing written" [ "$(field dup .outcome)" = duplicate-entry ]
check "two entries with the UUID: no write attempted" [ "$(field dup .tspa.method)" = null ]
TSPA_FRAMEWORK=error-500 run boom publish "$work/r1.json"
check "a TSPA answering 500: exit 1" [ "$rc" = 1 ]
check "a TSPA answering 500: outcome tspa-error" [ "$(field boom .outcome)" = tspa-error ]

echo "## records and configuration the publisher refuses before any call"
w=$(writes)
record "$work/bad-prefixed.json" b connector x "" "sha256:$(hex x)"
run badval publish "$work/bad-prefixed.json"
check "prefixed measurement value: exit 2" [ "$rc" = 2 ]
record "$work/bad-image.json" b connector x "registry/b/connector:latest"
run badimg publish "$work/bad-image.json"
check "image by tag instead of digest: exit 2" [ "$rc" = 2 ]
jq '. + {extra: 1}' "$work/r1.json" > "$work/bad-extra.json"
run badextra publish "$work/bad-extra.json"
check "a record with an unknown key: exit 2" [ "$rc" = 2 ]
for_id "$work/r1.json" latest > "$work/bad-id.json"
run badid publish "$work/bad-id.json"
check "a publication that is no UUID: exit 2" [ "$rc" = 2 ]
# Every field with a form ends where its value ends: not before a newline.
jq '.source.producedAt = "2026-01-01T00:00:00Z"' "$work/r2p1.json" > "$work/dated.json"
for at in .component .zone .image .publication .measurement.value .measurement.configSha256 .measurement.rootfsSha256 .source.commit .source.producedAt; do
  jq "$at += \"\\n\"" "$work/dated.json" > "$work/newline.json"; w0=$(writes); run newline publish "$work/newline.json"
  check "a record whose $at ends in a newline: exit 2, nothing written" [ "$rc $(writes)" = "2 $w0" ]
done
run badact frobnicate "$work/r1.json"
check "unknown action: exit 2" [ "$rc" = 2 ]
set +e; "$here/publish.sh" publish --out "$work/out-x" --record >/dev/null 2>&1; rc=$?; set -e
check "--record without a value: exit 2" [ "$rc" = 2 ]
set +e; "$here/publish.sh" publish --record "$work/r1.json" --out '' >/dev/null 2>&1; rc=$?; set -e
check "--out with an empty value: exit 2" [ "$rc" = 2 ]
set +e; (unset OIDC_TOKEN_URL OIDC_CLIENT_ID OIDC_CLIENT_SECRET; TSPA_TOKEN_FILE="$work/does-not-exist" "$here/publish.sh" publish --record "$work/r1.json" --out "$work/out-notok") >/dev/null 2>&1; rc=$?; set -e
check "TSPA_TOKEN_FILE that does not exist: exit 2" [ "$rc" = 2 ]
set +e; (unset TSPA_FRAMEWORK; "$here/publish.sh" publish --record "$work/r1.json" --out "$work/out-nofw") >/dev/null 2>&1; rc=$?; set -e
check "missing TSPA_FRAMEWORK: exit 2" [ "$rc" = 2 ]
set +e; (unset OIDC_TOKEN_URL OIDC_CLIENT_ID OIDC_CLIENT_SECRET; "$here/publish.sh" publish --record "$work/r1.json" --out "$work/out-nocred") >/dev/null 2>&1; rc=$?; set -e
check "no credentials: exit 2" [ "$rc" = 2 ]
check "refused records and configuration: no request reached the TSPA" [ "$(writes)" = "$w" ]

echo "## the entry must satisfy the real entry schema"
jq 'del(.TrustServiceProvider.TSPInformation.TSPInformationURI)' "$here/entry.tmpl.json" > "$work/broken.tmpl.json"
TRAIN_PUBLISH_TEMPLATE="$work/broken.tmpl.json" run badtmpl publish "$work/r4.json"
check "a template missing a required field: exit 1" [ "$rc" = 1 ]
check "a template missing a required field: outcome write-rejected (400 from the schema)" [ "$(field badtmpl .outcome)" = write-rejected ]
check "a template missing a required field: list unchanged" [ "$(teems "$uuid")" = "[\"$v2\"]" ]

echo "## remove: the component no longer runs in the zone"
n=$(entries)
OIDC_CLIENT_ID=ghost run rmghost remove "$work/r2.json"
check "remove with a token the TSPA ignores: exit 1" [ "$rc" = 1 ]
check "remove with a token the TSPA ignores: outcome write-unconfirmed" [ "$(field rmghost .outcome)" = write-unconfirmed ]
check "remove with a token the TSPA ignores: the entry stays" [ "$(teems "$uuid")" = "[\"$v2\"]" ]
OIDC_CLIENT_ID=weak run rmweak remove "$work/r2.json"
check "remove without enrolltf: exit 1, write-rejected, status 403" [ "$rc:$(field rmweak .outcome):$(field rmweak .tspa.status)" = 1:write-rejected:403 ]
check "remove without enrolltf: the entry stays" [ "$(teems "$uuid")" = "[\"$v2\"]" ]
TSPA_URL="http://127.0.0.1:1/tspa-service" run rmdown remove "$work/r2.json"
check "remove, unreachable TSPA: exit 1, transport-failure" [ "$rc:$(field rmdown .outcome)" = 1:transport-failure ]
run rm1 remove "$work/r2.json"
check "remove: exit 0" [ "$rc" = 0 ]
check "remove: outcome removed, by a DELETE of the entry" [ "$(field rm1 .outcome):$(field rm1 .tspa.method):$(field rm1 .uuid)" = "removed:DELETE:$uuid" ]
check "remove: the entry is gone, the other zone's stays" [ "$(teems "$uuid"):$(entries)" = "[]:$((n - 1))" ]
check "remove: before recorded, after empty" [ "$(fieldc rm1 .before):$(fieldc rm1 .after)" = "[\"$v2\"]:[]" ]
run rm2 remove "$work/r2.json"
check "remove of an absent entry: exit 0, removed, nothing written" [ "$rc:$(field rm2 .outcome):$(field rm2 .tspa.method)" = 0:removed:null ]
w=$(jq -r 'select(.method == "DELETE")' "$work/requests.jsonl" | jq -s length)
run rmbad remove "$work/bad-image.json"
check "remove with a refused record: exit 2, no request" [ "$rc:$(jq -r 'select(.method == "DELETE")' "$work/requests.jsonl" | jq -s length)" = "2:$w" ]

echo "## prune keeping a second record (the previous of a rollout)"
record "$work/k1.json" b connector k1; record "$work/k2.json" b connector k2; record "$work/k3.json" b connector k3
for r in k1 k2 k3; do run "kp-$r" publish "$work/$r.json"; done
kv() { jq -r .measurement.value "$work/$1.json"; }
check "three values published (k1 stray, k2 previous, k3 current)" [ "$(teems "$uuid")" = "$(jq -cn --arg a "$(kv k1)" --arg b "$(kv k2)" --arg c "$(kv k3)" '[$a,$b,$c] | unique')" ]
set +e; "$here/publish.sh" prune --record "$work/k3.json" --keep "$work/k2.json" --out "$work/out-pk" >"$work/pk.out" 2>"$work/pk.err"; rc=$?; set -e
check "prune --keep: exit 0, pruned" [ "$rc:$(field pk .outcome)" = 0:pruned ]
check "prune --keep: the stray value gone, the kept and the current stay" [ "$(teems "$uuid")" = "$(jq -cn --arg b "$(kv k2)" --arg c "$(kv k3)" '[$b,$c] | unique')" ]
check "prune --keep: both digests stay" [ "$(digests "$uuid")" = "$(jq -cn --arg b "$(digest_of_record "$work/k2.json")" --arg c "$(digest_of_record "$work/k3.json")" '[$b,$c] | unique')" ]
set +e; "$here/publish.sh" prune --record "$work/k3.json" --keep "$work/ra.json" --out "$work/out-pk2" >/dev/null 2>&1; rc=$?; set -e
check "prune --keep with another zone's record: exit 2" [ "$rc" = 2 ]
set +e; "$here/publish.sh" publish --record "$work/k3.json" --keep "$work/k2.json" --out "$work/out-pk3" >/dev/null 2>&1; rc=$?; set -e
check "--keep with publish: exit 2" [ "$rc" = 2 ]
run pkback prune "$work/r2.json"

echo "## the writer's write deadline passed: no write starts"
w=$(writes)
TRAIN_WRITE_DEADLINE=$(( $(date +%s) - 1 )) run late publish "$work/r3.json"
check "publish past the deadline: exit 1, outcome lease-deadline, no write" [ "$rc:$(field late .outcome):$(writes)" = "1:lease-deadline:$w" ]
TRAIN_WRITE_DEADLINE=$(( $(date +%s) - 1 )) run laterm remove "$work/r2.json"
check "remove past the deadline: exit 1, outcome lease-deadline, the entry stays" [ "$rc:$(field laterm .outcome)" = "1:lease-deadline" ] 
TRAIN_WRITE_DEADLINE=$(( $(date +%s) + 600 )) run early verify "$work/r2.json"
check "a deadline still ahead: verify runs" [ "$rc" = 0 ]
TRAIN_WRITE_DEADLINE=soon run baddl publish "$work/r3.json"
check "a deadline that is not epoch seconds: exit 2" [ "$rc" = 2 ]

echo "## nothing secret in any output"
leaks=$(grep -rl -e "$secret" -e enrolltf-token -e plain-token -e ghost-token "$work"/out-* "$work"/*.out "$work"/*.err "$work/requests.jsonl" 2>/dev/null | grep -v -E '/(fake\.err|token\.txt)$' || true)
check "no secret or token in records, stdout or stderr" [ -z "$leaks" ]
[ -n "$leaks" ] && echo "leaked in: $leaks"

echo
if [ "$fails" = 0 ]; then echo "publish_test: all checks passed"; else echo "publish_test: $fails check(s) failed"; exit 1; fi
