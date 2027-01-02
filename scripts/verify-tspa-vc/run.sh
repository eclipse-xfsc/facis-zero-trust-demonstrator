#!/usr/bin/env bash
# Our patched TSPA (deployment/docker/tspa) on Docker, end to end: a fresh Ed25519 signing key in a
# file mounted read-only (as the Kubernetes Secret is on a zone), Keycloak with upstream's test realm
# for the enrolltf token, then the trust list is created, an entry is published, and the signed
# trust-list VC, the list and the issuer's DID document (built from the key's public half) are
# written to --out. It checks that the VC carries a validity window of the configured period and
# that a second publication renews it. The private key is generated into a temporary directory
# and removed with it; it is never printed.
#
# The did-configuration the image serves is written to --out too and verified by ./didconfig, which
# shares no code with the TSPA: its window is the configured period from its issuance, its proof
# and its JWT verify against the DID document's key, and the proof covers the date. A second TSPA
# with a short period shows the document issued again once half of the period has passed; with its
# store full, the renewal fails and the stored document stays served while its window is open,
# then is removed once the window has ended, and each time the store has room again the next
# attempt issues one, with no restart. Two more, one without the period and one with a period that
# is no duration, serve none and remove the one an earlier start left in the store, while the one
# without the period still signs a list. A last one, with the period and a store it cannot write,
# serves none either, although the earlier document cannot be removed from it.
#
#   scripts/verify-tspa-vc/run.sh [--out DIR] [--image IMAGE]   default .dev/tspa-vc, ztd-tspa:local
#
# Needs docker, curl, jq, go and OpenSSL 3 (Ed25519; set OPENSSL when the first openssl on PATH is
# not). The DID is did:web:tspa.local.test: a local name, served by nothing; the verifier's tests
# serve the DID document themselves.
# pass and fail always succeed, so `check && pass || fail` is an if-then-else here.
# shellcheck disable=SC2015
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
out=.dev/tspa-vc
image=ztd-tspa:local
while [ $# -gt 0 ]; do
  case "$1" in
    --out) out="$2"; shift 2 ;;
    --image) image="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
for tool in docker curl jq go; do command -v "$tool" >/dev/null || { echo "$tool is required" >&2; exit 2; }; done
openssl=${OPENSSL:-openssl}
"$openssl" genpkey -algorithm ed25519 >/dev/null 2>&1 || { echo "$openssl cannot generate Ed25519 keys; set OPENSSL to an OpenSSL 3" >&2; exit 2; }
mkdir -p "$out"
out="$(cd "$out" && pwd)"
rm -f "$out"/*.json "$out"/run.txt

# Upstream's test realm (client xfsctest with enrolltf) at the commit the image is built from.
realm_url=https://raw.githubusercontent.com/eclipse-xfsc/train-trust-framework-manager/ecd5fdc1b01d4aac2e0cbcb1d44dff1ac0202c17/keycloak/realm-export.json
keycloak_image=quay.io/keycloak/keycloak:26.0.8@sha256:09a381c715ab0b111835b70f2905955274843a219c6f27efb348e4d9f4086858
curl_image=docker.io/curlimages/curl:8.10.1@sha256:d9b4541e214bcd85196d6e92e2753ac6d0ea699f0af5741f8c6cccbfcf00ef4b
did=did:web:tspa.local.test
key_id=trust-list-1
framework=facis-ztd.local
validity=P30D
origin=https://tspa.local.test
# The did-configuration's period, as an ISO-8601 duration for the TSPA and in seconds for the checks;
# the short one is the second TSPA's, which is read on both sides of half of it.
wk_validity=P30D
wk_seconds=$((30 * 86400))
wk_short=PT60S
wk_short_seconds=60
net=tspa-vc-$$
work="$(mktemp -d)"
failures=0
pass() { echo "PASS  $*" | tee -a "$out/run.txt"; }
fail() { echo "FAIL  $*" | tee -a "$out/run.txt"; failures=$((failures + 1)); }
cleanup() {
  docker rm -f "$net-tspa" "$net-nokey" "$net-short" "$net-unset" "$net-malformed" "$net-readonly" "$net-keycloak" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
b64url() { base64 | tr -d '\n=' | tr '+/' '-_'; }

# The signing key: a private OKP JWK in a file of its own, mode 600, never printed.
"$openssl" genpkey -algorithm ed25519 -out "$work/key.pem" 2>/dev/null
"$openssl" pkey -in "$work/key.pem" -outform DER 2>/dev/null | tail -c 32 | b64url > "$work/d"
"$openssl" pkey -in "$work/key.pem" -pubout -outform DER 2>/dev/null | tail -c 32 | b64url > "$work/x"
mkdir -p "$work/secret"
jq -n --rawfile d "$work/d" --rawfile x "$work/x" --arg kid "$key_id" \
  '{kty: "OKP", crv: "Ed25519", d: ($d | rtrimstr("\n")), x: ($x | rtrimstr("\n")), kid: $kid, use: "sig"}' > "$work/secret/signing-key.jwk"
chmod 600 "$work/secret/signing-key.jwk"
rm -f "$work/key.pem"   # $work/d stays, mode 600, for the leak check; removed with $work
jq -n --arg did "$did" --arg vm "$did#$key_id" --rawfile x "$work/x" \
  '{"@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/jws-2020/v1"], id: $did,
    verificationMethod: [{id: $vm, type: "JsonWebKey2020", controller: $did,
      publicKeyJwk: {kty: "OKP", crv: "Ed25519", x: ($x | rtrimstr("\n"))}}],
    assertionMethod: [$vm]}' > "$out/did.json"

curl -fsSL "$realm_url" -o "$work/realm-export.json"
docker network create "$net" >/dev/null
docker run -d --name "$net-keycloak" --network "$net" --network-alias keycloak \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$(openssl rand -hex 12)" \
  -v "$work/realm-export.json:/opt/keycloak/data/import/realm-export.json:ro" \
  "$keycloak_image" start-dev --import-realm >/dev/null
props=$(jq -nc --arg did "$did" --arg key "$key_id" --arg validity "$validity" --arg origin "$origin" --arg wk "$wk_validity" '{
  spring: {cloud: {kubernetes: {config: {enabled: false}, reload: {enabled: false}}},
           security: {oauth2: {resourceserver: {jwt: {"issuer-uri": "http://keycloak:8080/realms/gxfs-dev-test"}}}}},
  zonemanager: {query: {status: false}},
  tspa: {"signing-key-file": "/var/run/tspa/signing-key.jwk"},
  trustlist: {vc: {issuer: $did, validity: $validity, signer: {type: "INTERNAL", key: $key}}},
  "well-known": {issuer: $did, validity: $wk, credentialSubject: {origin: $origin}, jwt: {kid: ($did + "#" + $key)},
                 signer: {type: "INTERNAL", key: $key}},
  storage: {type: {trustlist: "INTERNAL"}},
  request: {get: {mapping: "http://tspa:16003/tspa-service/tspa/v1/"}}}')
docker run -d --name "$net-tspa" --network "$net" --network-alias tspa -e SPRING_APPLICATION_JSON="$props" \
  -v "$work/secret:/var/run/tspa:ro" "$image" >/dev/null
# Three more TSPAs for the did-configuration, started now so that they are up when their turn comes:
# one with the short period, its store a small tmpfs that a later step fills, and two whose store
# already holds a document (a marker, as an earlier start or an earlier image would have left one),
# one without the period and one with a period that is no ISO-8601 duration (a month is a calendar
# period, not a duration).
docker run -d --name "$net-short" --network "$net" --network-alias tspa-short --tmpfs /tmp/train-tspa:rw,size=256k \
  -e SPRING_APPLICATION_JSON="$(jq -c --arg wk "$wk_short" '."well-known".validity = $wk' <<<"$props")" \
  -v "$work/secret:/var/run/tspa:ro" "$image" >/dev/null
mkdir -p "$work/store/well-known"
echo '{"left":"by an earlier start"}' > "$work/store/well-known/did-configuration.json"
# seeded NAME FILTER: a TSPA with FILTER applied to the settings, its store copied in before it starts.
seeded() {
  docker create --name "$net-$1" --network "$net" --network-alias "tspa-$1" \
    -e SPRING_APPLICATION_JSON="$(jq -c "$2" <<<"$props")" -v "$work/secret:/var/run/tspa:ro" "$image" >/dev/null
  docker cp "$work/store/." "$net-$1:/tmp/train-tspa/" >/dev/null
  docker start "$net-$1" >/dev/null
}
seeded unset 'del(."well-known".validity) | .request.get.mapping = "http://tspa-unset:16003/tspa-service/tspa/v1/"'
seeded malformed '."well-known".validity = "P1M"'
# One more, with the period set and the store's well-known directory mounted read-only over such a
# document: the new one cannot be written and the old one cannot be removed.
mkdir -p "$work/store-ro/well-known"
cp "$work/store/well-known/did-configuration.json" "$work/store-ro/well-known/"
docker run -d --name "$net-readonly" --network "$net" --network-alias tspa-readonly \
  -e SPRING_APPLICATION_JSON="$props" -v "$work/secret:/var/run/tspa:ro" \
  -v "$work/store-ro/well-known:/tmp/train-tspa/well-known:ro" "$image" >/dev/null

# In-network calls: Keycloak's iss and TSPA's request.get.mapping are the network names.
in_net() { docker run --rm --network "$net" "$curl_image" "$@"; }
# wait_up NAME WHAT: the TSPA reached as NAME has started once its API document answers without an
# HTTP error; the kind proofs use the same page as the chart's probe
# (scripts/verify-tspa-api/values-kind.yaml). One that does not within four minutes ends the run
# as failed, named as WHAT with the last HTTP status (000 when nothing answered in the twenty
# seconds a try may take, none when the request could not be made): what the next steps read from
# it would say nothing about the image.
wait_up() {
  local status=000 deadline
  deadline=$(( $(date -u +%s) + 240 ))
  while :; do
    status=$(in_net -fs -m 20 -o /dev/null -w '%{http_code}' "http://$1:16003/tspa-service/api/docs" 2>/dev/null) && return 0
    [ "$(date -u +%s)" -lt "$deadline" ] || break
    sleep 2
  done
  fail "$2 does not serve its API document after four minutes (last HTTP status ${status:-none})"
  exit 1
}
wait_up tspa "the TSPA"
secret=$(jq -r '.clients[] | select(.clientId == "xfsctest") | .secret' "$work/realm-export.json")
# new_token: a fresh enrolltf token in $token (the realm's tokens live a few minutes, and a
# publication waits for the signature).
new_token() {
  token=""
  for _ in $(seq 1 30); do
    token=$(in_net -s -m 20 -d client_id=xfsctest -d "client_secret=$secret" -d grant_type=client_credentials \
      http://keycloak:8080/realms/gxfs-dev-test/protocol/openid-connect/token 2>/dev/null | jq -r '.access_token // empty' 2>/dev/null || true)
    [ -n "$token" ] && return 0
    sleep 2
  done
  return 1
}
new_token || true
[ -n "$token" ] && pass "enrolltf token from the test realm" || { fail "no token"; exit 1; }
api=http://tspa:16003/tspa-service/tspa/v1
# put PATH FILE: an authenticated PUT; prints the HTTP status.
put() { docker run --rm -i --network "$net" "$curl_image" -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $token" \
  -H 'Content-Type: application/json' --data-binary @- "$api$1" < "$2"; }
[ "$(put "/init/json/$framework/trust-list" scripts/verify-tspa-api/payloads/trustlist-init.json)" = 201 ] \
  && pass "trust list created" || fail "trust list not created"
[ "$(put "/$framework/trust-list/tsp" scripts/verify-tspa-api/payloads/tsp-v1.json)" = 201 ] \
  && pass "entry published" || fail "entry not published"
in_net -fs "$api/$framework/vc/trust-list" > "$out/vc.json"
in_net -fs "$api/$framework/trust-list" > "$out/trust-list.json"

issued=$(jq -r .issuanceDate "$out/vc.json")
expires=$(jq -r '.expirationDate // empty' "$out/vc.json")
to_epoch() { date -u -j -f '%Y-%m-%dT%H:%M:%S%z' "$(sed -E 's/([+-][0-9]{2}):([0-9]{2})$/\1\2/; s/Z$/+0000/' <<<"$1")" +%s 2>/dev/null \
  || date -u -d "$1" +%s; }
if [ -n "$expires" ] && [ $(( $(to_epoch "$expires") - $(to_epoch "$issued") )) -eq $((30 * 86400)) ]; then
  pass "VC validity window $issued .. $expires (P30D)"
else
  fail "VC window: issued $issued, expires ${expires:-none}"
fi
jq -e --arg did "$did" --arg vm "$did#$key_id" '.issuer == $did and .proof.type == "JsonWebSignature2020" and .proof.verificationMethod == $vm' \
  "$out/vc.json" >/dev/null && pass "VC signed JsonWebSignature2020 by $did#$key_id" || fail "VC proof: $(jq -c .proof "$out/vc.json")"
# The private scalar, matched as a fixed string (from stdin, never on a command line).
if docker exec -i "$net-tspa" sh -c 'grep -rlF -f - /tmp/train-tspa /usr/local/tomcat/logs 2>/dev/null' < "$work/d" | grep -q . \
  || docker logs "$net-tspa" 2>&1 | grep -qF -f "$work/d"; then
  fail "the private key reached the store or the logs"
else
  pass "the private key is in no stored file, no Tomcat log and not on stdout"
fi

# The did-configuration: the document as served, then ./didconfig on it. verify_wk LABEL ARGS runs
# the verifier and counts its lines as this run's (read from a file: a pipe would count the
# failures in a subshell and lose them).
go build -o "$work/didconfig" ./scripts/verify-tspa-vc/didconfig
verify_wk() {
  local label="$1" line status=0
  shift
  "$work/didconfig" "$@" > "$work/didconfig.out" 2>&1 || status=$?
  while IFS= read -r line; do
    case "$line" in
      "ok  "*) pass "did-configuration $label: ${line#ok  }" ;;
      *) fail "did-configuration $label: ${line#not ok  }" ;;
    esac
  done < "$work/didconfig.out"
  [ "$status" -eq 0 ] || grep -q '^not ok  ' "$work/didconfig.out" || fail "did-configuration $label: the verifier ended with status $status"
}
wk_path=tspa-service/.well-known/did-configuration.json
# wk_read FILE: one read of the short-lived TSPA's document into FILE; prints the status.
wk_read() {
  in_net -s -w '\n%{http_code}' "http://tspa-short:16003/$wk_path" > "$work/read.txt" 2>/dev/null || true
  sed '$d' "$work/read.txt" > "$1"
  tail -n 1 "$work/read.txt"
}
# Its store filled to the last block, so that nothing more can be written there, and given room again.
store_fill() { docker exec "$net-short" sh -c 'dd if=/dev/zero of=/tmp/train-tspa/fill bs=4k 2>/dev/null; :'; }
store_free() { docker exec "$net-short" rm -f /tmp/train-tspa/fill; }
in_net -fs "http://tspa:16003/$wk_path" > "$out/did-configuration.json" || true
verify_wk "($wk_validity)" -document "$out/did-configuration.json" -did "$out/did.json" -origin "$origin" \
  -validity "${wk_seconds}s" -issued-within 15m

# Issued again while served: the short-lived one is read twice at once, then after half its period.
wait_up tspa-short "the TSPA with the short period"
in_net -fs "http://tspa-short:16003/$wk_path" > "$work/wk1.json" || true
in_net -fs "http://tspa-short:16003/$wk_path" > "$work/wk1b.json" || true
first=$(jq -r '.linked_dids[0].issuanceDate // empty' "$work/wk1.json")
again=$(jq -r '.linked_dids[0].issuanceDate // empty' "$work/wk1b.json")
half=$((wk_short_seconds / 2))
if [ -z "$first" ]; then
  fail "did-configuration ($wk_short): none served"
else
  due=$(( $(to_epoch "$first") + half ))
  # The two reads are one document unless half of the period ended between them.
  if [ "$again" = "$first" ] || [ "$(date -u +%s)" -ge "$due" ]; then
    pass "did-configuration ($wk_short): two reads before half of the period are one document, issued $first"
  else
    fail "did-configuration ($wk_short): read twice, issued $first then ${again:-none}"
  fi
  while [ "$(date -u +%s)" -le "$due" ]; do sleep 1; done
  in_net -fs "http://tspa-short:16003/$wk_path" > "$work/wk2.json" || true
  renewed=$(jq -r '.linked_dids[0].issuanceDate // empty' "$work/wk2.json")
  if [ -n "$renewed" ] && [ "$(to_epoch "$renewed")" -ge "$due" ]; then
    pass "did-configuration ($wk_short): read after half of the period, it was issued again ($first, then $renewed)"
  else
    fail "did-configuration ($wk_short): after half of the period it is still the one issued ${renewed:-none}"
  fi
  verify_wk "($wk_short, issued again)" -document "$work/wk2.json" -did "$out/did.json" -origin "$origin" \
    -validity "${wk_short_seconds}s" -issued-within 1m
fi

# A renewal that fails: with the store full the new document cannot be written. The stored one stays
# served while its window is open, and the next attempt (a twentieth of the period later, on a read)
# issues it again once the store has room.
retry=$((wk_short_seconds / 20 + 1))
healed=
if [ -n "${renewed:-}" ]; then
  due=$(( $(to_epoch "$renewed") + half ))
  store_fill
  while [ "$(date -u +%s)" -le "$due" ]; do sleep 1; done
  code=$(wk_read "$work/wk3.json")
  kept=$(jq -r '.linked_dids[0].issuanceDate // empty' "$work/wk3.json" 2>/dev/null || true)
  docker logs "$net-short" > "$work/short.log" 2>&1 || true
  if [ "$code" = 200 ] && [ "$kept" = "$renewed" ] && grep -q 'could not be issued again' "$work/short.log"; then
    pass "did-configuration ($wk_short, store full): the renewal failed and the one issued $kept stays served, its window open"
  else
    fail "did-configuration ($wk_short, store full): GET answered $code with the one issued ${kept:-none}; expected 200, the one issued $renewed and the failed renewal in the log"
  fi
  store_free
  sleep "$retry"
  code=$(wk_read "$work/wk4.json")
  healed=$(jq -r '.linked_dids[0].issuanceDate // empty' "$work/wk4.json" 2>/dev/null || true)
  if [ "$code" = 200 ] && [ -n "$healed" ] && [ "$(to_epoch "$healed")" -gt "$due" ]; then
    pass "did-configuration ($wk_short, store has room again): the next attempt issued it again ($healed)"
  else
    fail "did-configuration ($wk_short, store has room again): GET answered $code with the one issued ${healed:-none}"
  fi
fi
# Full past the window: the expired document is removed and none is served, and once the store has
# room the next attempt issues one, with no restart.
if [ -n "$healed" ]; then
  end=$(( $(to_epoch "$healed") + wk_short_seconds ))
  store_fill
  while [ "$(date -u +%s)" -le "$end" ]; do sleep 1; done
  code=$(wk_read "$work/wk5.json")
  stored=gone
  docker exec "$net-short" test -e /tmp/train-tspa/well-known/did-configuration.json && stored="still there"
  if [ "$code" = 500 ] && [ "$stored" = gone ]; then
    pass "did-configuration ($wk_short, store full past the window): none served (GET answered $code) and the expired one was removed"
  else
    fail "did-configuration ($wk_short, store full past the window): GET answered $code and the stored one is $stored"
  fi
  store_free
  sleep "$retry"
  code=$(wk_read "$work/wk6.json")
  back=$(jq -r '.linked_dids[0].issuanceDate // empty' "$work/wk6.json" 2>/dev/null || true)
  if [ "$code" = 200 ] && [ -n "$back" ] && [ "$(to_epoch "$back")" -gt "$end" ]; then
    pass "did-configuration ($wk_short, store has room again): issued with no restart ($back)"
  else
    fail "did-configuration ($wk_short, store has room again): GET answered $code with the one issued ${back:-none}"
  fi
fi

# Without a usable period none is issued, and the one the store held is gone: the TSPA is up and
# answers 500 for this document only.
for period in unset malformed; do
  wait_up "tspa-$period" "the TSPA with the period $period"
  code=$(in_net -s -o /dev/null -w '%{http_code}' "http://tspa-$period:16003/$wk_path" || true)
  docker logs "$net-$period" > "$work/$period.log" 2>&1 || true
  stored=gone
  docker exec "$net-$period" test -e /tmp/train-tspa/well-known/did-configuration.json && stored="still there"
  if [ "$code" = 500 ] && [ "$stored" = gone ] && grep -q 'No did-configuration is served' "$work/$period.log"; then
    pass "did-configuration (period $period): none served (GET answered $code) and the stored one was removed"
  else
    fail "did-configuration (period $period): GET answered $code and the stored one is $stored"
  fi
done
# A store that cannot be written: nothing is issued, and the document an earlier start left there
# cannot be removed. It is refused all the same, on every read, while it stays in the store. (The
# other way to the same state, a document of this start that expires on a store that became
# read-only meanwhile, goes through the same refusal and has no case here.)
wait_up tspa-readonly "the TSPA with the read-only store"
code=$(in_net -s -o "/dev/null" -w '%{http_code}' "http://tspa-readonly:16003/$wk_path" || true)
again=$(in_net -s -o "/dev/null" -w '%{http_code}' "http://tspa-readonly:16003/$wk_path" || true)
docker logs "$net-readonly" > "$work/readonly.log" 2>&1 || true
stored=gone
docker exec "$net-readonly" test -e /tmp/train-tspa/well-known/did-configuration.json && stored="still there"
if [ "$code" = 500 ] && [ "$again" = 500 ] && [ "$stored" = "still there" ] \
  && grep -q 'could not be removed; it is not served' "$work/readonly.log"; then
  pass "did-configuration (store read-only): none served (GET answered $code, then $again) although the earlier one is $stored"
else
  fail "did-configuration (store read-only): GET answered $code, then $again, and the stored one is $stored"
fi
# Only that document is withheld: the TSPA without the period still creates a list and signs its VC.
new_token
unset_api=http://tspa-unset:16003/tspa-service/tspa/v1
code=$(docker run --rm -i --network "$net" "$curl_image" -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $token" \
  -H 'Content-Type: application/json' --data-binary @- "$unset_api/init/json/$framework/trust-list" < scripts/verify-tspa-api/payloads/trustlist-init.json)
vc_code=$(in_net -s -o /dev/null -w '%{http_code}' "$unset_api/$framework/vc/trust-list" || true)
if [ "$code" = 201 ] && [ "$vc_code" = 200 ]; then
  pass "did-configuration (period unset): the trust list is not affected (create answered $code, VC $vc_code)"
else
  fail "did-configuration (period unset): create answered $code, VC $vc_code"
fi
docker rm -f "$net-short" "$net-unset" "$net-malformed" >/dev/null 2>&1 || true

# Re-publication renews the window.
sleep 2
uuid=$(jq -r .TrustServiceProvider.UUID scripts/verify-tspa-api/payloads/tsp-v2.json)
new_token
code=$(docker run --rm -i --network "$net" "$curl_image" -s -o /dev/null -w '%{http_code}' -X PATCH -H "Authorization: Bearer $token" \
  -H 'Content-Type: application/json' --data-binary @- "$api/$framework/trust-list/tsp/$uuid" < scripts/verify-tspa-api/payloads/tsp-v2.json)
[ "$code" = 200 ] && pass "entry replaced (PATCH $code)" || fail "PATCH answered $code"
in_net -fs "$api/$framework/vc/trust-list" > "$work/vc2.json"
if [ "$(jq -r .issuanceDate "$work/vc2.json")" != "$issued" ] && [ "$(jq -r .expirationDate "$work/vc2.json")" != "$expires" ]; then
  pass "re-publication renews the window ($(jq -r .issuanceDate "$work/vc2.json") .. $(jq -r .expirationDate "$work/vc2.json"))"
  cp "$work/vc2.json" "$out/vc.json"
  in_net -fs "$api/$framework/trust-list" > "$out/trust-list.json"
else
  fail "re-publication kept the window"
fi
# Without its key file the image signs nothing: the published key is not in it to fall back on.
docker run -d --name "$net-nokey" --network "$net" --network-alias tspa-nokey \
  -e SPRING_APPLICATION_JSON="$(jq -c '.tspa."signing-key-file" = "/var/run/tspa/absent.jwk"
    | .request.get.mapping = "http://tspa-nokey:16003/tspa-service/tspa/v1/"' <<<"$props")" "$image" >/dev/null
wait_up tspa-nokey "the TSPA without its key file"
new_token
nokey=http://tspa-nokey:16003/tspa-service/tspa/v1
code=$(docker run --rm -i --network "$net" "$curl_image" -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $token" \
  -H 'Content-Type: application/json' --data-binary @- "$nokey/init/json/$framework/trust-list" < scripts/verify-tspa-api/payloads/trustlist-init.json)
vc_code=$(in_net -s -o /dev/null -w '%{http_code}' "$nokey/$framework/vc/trust-list" || true)
wk_code=$(in_net -s -o /dev/null -w '%{http_code}' "http://tspa-nokey:16003/$wk_path" || true)
if [ "$code" != 201 ] && [ "$vc_code" != 200 ] && [ "$wk_code" = 500 ]; then
  pass "without its key file nothing is signed (create answered $code, VC $vc_code, did-configuration $wk_code)"
else
  fail "without its key file: create $code, VC $vc_code, did-configuration $wk_code"
fi

echo "image $image" >> "$out/run.txt"
[ "$failures" -eq 0 ] && echo "verdict: PASS" | tee -a "$out/run.txt" || { echo "verdict: FAIL ($failures)" | tee -a "$out/run.txt"; exit 1; }
