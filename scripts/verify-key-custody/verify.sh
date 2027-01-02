#!/usr/bin/env bash
# The image-signing key held in OpenBao (ZT-11, docs/ci-cd.md#key-source), run locally against the
# OpenBao image the zones run: a transit key that cannot be exported, a token that may only read it and
# sign with it, and the release's own scripts signing and verifying images with that key
# (SIGNING_KEY_SOURCE=openbao-transit): key-source.sh, check-key.sh and sign-verify.sh, which checks
# every image with the admission provider's code (cmd/imageverify) and cosign. Then what custody means:
# the token is refused everything else, nobody can export the key or back it up in plaintext, every
# signature is in OpenBao's audit log, and no private key appears anywhere in the run. Last, the
# did:web document of the anchor is written from the public key OpenBao holds.
#
#   scripts/verify-key-custody/verify.sh [--out DIR]   default .dev/key-custody-evidence
#   COSIGN=... SYFT=... GRYPE=...                      the pinned tools, when not on PATH
#
# Needs docker, curl, jq, openssl, go, cosign, syft and grype. Nothing outside this machine is written:
# OpenBao and a registry run as local containers on loopback, removed at the end (KEEP=1 keeps them).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env
# shellcheck source=scripts/admission/fixtures-lib.sh disable=SC1091
. scripts/admission/fixtures-lib.sh

out=.dev/key-custody-evidence
while [ $# -gt 0 ]; do
  case "$1" in
    --out) out="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
COSIGN="${COSIGN:-cosign}" SYFT="${SYFT:-syft}" GRYPE="${GRYPE:-grype}"
export COSIGN SYFT GRYPE
for tool in docker curl jq openssl go "$COSIGN" "$SYFT" "$GRYPE"; do
  command -v "$tool" >/dev/null || { echo "$tool is required" >&2; exit 2; }
done
mkdir -p "$out"
out="$(cd "$out" && pwd)"
# The record's files, by name: only these are replaced or scrubbed in --out, nothing else there is touched.
record_files="checks.txt verdict.txt openbao-image.txt openbao-version.txt tools.txt key.json release-signer.hcl
  signer-token.json key-source.txt openbao-transit-cosign.pub check-key.txt check-key-interim.txt check-key-notoken.txt
  images.txt sign-verify.txt refused-images.txt key-after.json audit-signatures.jsonl audit-export-attempts.jsonl did.json"
# The marker this script writes first into every record. A directory without it, or with another content, holds no
# record of this proof: a file there of one of the record's names (another proof's checks.txt or verdict.txt) is
# someone else's, so stop before anything is replaced.
marker=key-custody-proof.txt marker_text="record of scripts/verify-key-custody/verify.sh"
if [ "$(cat "$out/$marker" 2>/dev/null)" != "$marker_text" ]; then
  for f in $marker $record_files; do
    [ ! -e "$out/$f" ] || { echo "--out $out holds $f, but no record of this proof; name another directory" >&2; exit 2; }
  done
fi
for f in $record_files; do rm -f "${out:?}/$f"; done
echo "$marker_text" > "$out/$marker"

# The zones' OpenBao: the server image of deployment/helm/ztd-openbao (repository quay.io/openbao/openbao,
# the upstream chart's), read from the values so the run follows the pin.
tag=$(awk '/^  server:/{s=1} s && /^      tag:/{gsub(/"/,"",$2); print $2; exit}' deployment/helm/ztd-openbao/values.yaml)
case "$tag" in *@sha256:*) ;; *) echo "no pinned OpenBao server image in deployment/helm/ztd-openbao/values.yaml" >&2; exit 2 ;; esac
bao_image="quay.io/openbao/openbao:$tag"

key=release-signing other_key=other-signing policy=release-signer
bao=ztd-key-custody-openbao registry=ztd-key-custody-registry
for c in "$bao" "$registry"; do
  if docker inspect "$c" >/dev/null 2>&1; then echo "refusing to replace the existing container $c" >&2; exit 1; fi
done
work="$(mktemp -d)"
chmod 700 "$work"
failures=0
pass() { echo "PASS  $*" | tee -a "$out/checks.txt"; }
fail() { echo "FAIL  $*" | tee -a "$out/checks.txt"; failures=$((failures + 1)); }
step() { echo; echo "== $*"; }
cleanup() {
  if [ ! -f "$out/verdict.txt" ]; then
    { cat "$out/checks.txt" 2>/dev/null; echo; echo "verdict: FAIL (the run stopped before its last check)"; } > "$out/verdict.txt"
  fi
  if [ -n "${KEEP:-}" ]; then echo "kept: containers $bao and $registry, work $work"; return; fi
  docker rm -f "$bao" "$registry" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

# OpenBao's API on loopback. A token is passed in a header file, never on a command line.
api() { # token-header-file method path [json] -> body; the HTTP status in $work/status
  local args=(-sS -o "$work/body" -w '%{http_code}' -X "$2" -H @"$1")
  [ $# -lt 4 ] || args+=(-H 'Content-Type: application/json' --data "$4")
  rm -f "$work/body"; : > "$work/body"
  curl "${args[@]}" "$addr/v1/$3" > "$work/status" || echo 000 > "$work/status"
  cat "$work/body"
}
status() { cat "$work/status"; }
# What a refusal says: OpenBao's error strings only, never the rest of a body, which may hold key
# material if a call that must be refused was not.
reasons() { jq -r '(.errors // []) | join("; ")' "$work/body" 2>/dev/null | tr -s '\n\t ' ' ' | sed 's/ *$//'; }
expect() { # name expected-status token-header method path [json]
  local name="$1" want="$2"; shift 2
  api "$@" >/dev/null
  if [ "$(status)" = "$want" ]; then pass "$name (HTTP $want)"; else fail "$name: HTTP $(status), wanted $want"; fi
}

refused() { # name error-pattern token-header method path [json]: any refusal, for the reason named
  local name="$1" why="$2"; shift 2
  api "$@" >/dev/null
  case "$(status)" in
    2*|000) fail "$name: HTTP $(status), not refused" ;;
    *) if reasons | grep -qiE "$why"; then pass "$name (HTTP $(status): $(reasons))"
       else fail "$name: HTTP $(status), refused for another reason: $(reasons)"; fi ;;
  esac
}

step "OpenBao $bao_image, server mode, initialised and unsealed"
cat > "$work/bao.hcl" <<'EOF'
storage "file" { path = "/openbao/file" }
listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}
disable_mlock = true
api_addr = "http://127.0.0.1:8200"
audit "file" "file" {
  options {
    file_path = "/openbao/logs/audit.log"
  }
}
EOF
chmod 644 "$work/bao.hcl"
docker run -d --name "$bao" -p 127.0.0.1::8200 -v "$work/bao.hcl:/openbao/config/bao.hcl:ro" \
  --cap-add IPC_LOCK "$bao_image" server -config=/openbao/config/bao.hcl >/dev/null
addr="http://$(docker port "$bao" 8200/tcp | head -1)"
for _ in $(seq 60); do curl -s "$addr/v1/sys/health" >/dev/null && break; sleep 1; done
curl -fsS -X POST --data '{"secret_shares":1,"secret_threshold":1}' "$addr/v1/sys/init" > "$work/init.json"
jq -r '.keys_base64[0]' "$work/init.json" | jq -Rc '{key: .}' > "$work/unseal.json"
curl -fsS -X POST --data @"$work/unseal.json" "$addr/v1/sys/unseal" >/dev/null
printf 'X-Vault-Token: %s\n' "$(jq -r .root_token "$work/init.json")" > "$work/root.hdr"
# The run's secrets, kept in the scratch directory only for the check that none of them is in the record.
jq -r '.root_token, .keys_base64[0]' "$work/init.json" > "$work/secrets"
rm -f "$work/init.json" "$work/unseal.json"
api "$work/root.hdr" GET sys/seal-status >/dev/null
docker exec "$bao" bao version | tee "$out/openbao-version.txt"
echo "$bao_image" > "$out/openbao-image.txt"
{
  echo "cosign $("$COSIGN" version 2>&1 | awk '/^GitVersion/{print $2}')"
  echo "syft $("$SYFT" version | awk '/^Version/{print $2}')"
  echo "grype $("$GRYPE" version | awk '/^Version/{print $2}')"
  go version
  echo "docker $(docker version --format '{{.Server.Version}}')"
  echo "registry $REGISTRY_IMAGE"
  echo "base image $TEST_BASE_IMAGE"
} > "$out/tools.txt"

step "Audit, transit, the signing key, its policy and its token"
api "$work/root.hdr" GET sys/audit > "$work/audit.json"
if jq -e '.data["file/"].type == "file"' "$work/audit.json" >/dev/null; then
  pass "a file audit device, declared in the server's configuration, records every request"
else fail "no file audit device: devices $(jq -r '(.data // {}) | keys | join(",")' "$work/audit.json")"; fi
expect "the transit engine is enabled at transit/" 204 "$work/root.hdr" POST sys/mounts/transit '{"type":"transit"}'
expect "the signing key is created ecdsa-p256, not exportable, no plaintext backup" 200 "$work/root.hdr" POST "transit/keys/$key" \
  '{"type":"ecdsa-p256","exportable":false,"allow_plaintext_backup":false}'
expect "a second key, which the signer must not reach" 200 "$work/root.hdr" POST "transit/keys/$other_key" '{"type":"ecdsa-p256"}'
expect "a KV engine with a secret, which the signer must not read" 204 "$work/root.hdr" POST sys/mounts/secret '{"type":"kv","options":{"version":"2"}}'
expect "the secret is written" 200 "$work/root.hdr" POST secret/data/other '{"data":{"value":"not for the signer"}}'
api "$work/root.hdr" GET "transit/keys/$key" | jq '.data | {name, type, exportable, allow_plaintext_backup, deletion_allowed, latest_version, min_decryption_version, min_encryption_version}' > "$out/key.json"
if jq -e '.type == "ecdsa-p256" and .exportable == false and .allow_plaintext_backup == false and .deletion_allowed == false and .latest_version == 1' "$out/key.json" >/dev/null; then
  pass "the key reads back ecdsa-p256, not exportable, no plaintext backup, not deletable, version 1"
else fail "the key's properties: $(jq -c . "$out/key.json")"; fi
# The policy docs/ci-cd.md gives the signing token: read on the key, update on its sign path.
cat > "$out/release-signer.hcl" <<EOF
path "transit/keys/$key" {
  capabilities = ["read"]
}
path "transit/sign/$key" {
  capabilities = ["update"]
}
path "transit/sign/$key/*" {
  capabilities = ["update"]
}
EOF
expect "the policy $policy is written" 204 "$work/root.hdr" PUT "sys/policies/acl/$policy" "$(jq -Rs '{policy: .}' "$out/release-signer.hcl")"
api "$work/root.hdr" POST auth/token/create-orphan '{"policies":["'"$policy"'"],"no_default_policy":true,"ttl":"1h","renewable":false,"display_name":"release-signer"}' > "$work/token.json"
printf 'X-Vault-Token: %s\n' "$(jq -r .auth.client_token "$work/token.json")" > "$work/signer.hdr"
jq -r .auth.client_token "$work/token.json" > "$work/signer.token"
cat "$work/signer.token" >> "$work/secrets"
accessor=$(jq -r .auth.accessor "$work/token.json")
rm -f "$work/token.json"
api "$work/root.hdr" POST auth/token/lookup-accessor "{\"accessor\":\"$accessor\"}" | jq '.data | {policies, renewable, orphan, ttl, display_name}' > "$out/signer-token.json"
if jq -e '.policies == ["'"$policy"'"] and .renewable == false and .orphan == true and .ttl <= 3600' "$out/signer-token.json" >/dev/null; then
  pass "the signing token holds the policy $policy alone (no default policy), not renewable, an orphan, at most 1 h"
else fail "the signing token: $(jq -c . "$out/signer-token.json")"; fi

step "The release's key selection and key check, with the key in OpenBao"
SIGNING_KEY_SOURCE=openbao-transit SIGNING_TRANSIT_KEY="$key" SIGNING_VAULT_ADDR="$addr" \
  scripts/supplychain/key-source.sh | sed "s#$addr#<OpenBao address>#" > "$out/key-source.txt"
if grep -qx "COSIGN_KEY=hashivault://$key" "$out/key-source.txt" && grep -qx "SIGNING_KEY_SOURCE=openbao-transit" "$out/key-source.txt" \
   && grep -qx "SIGNING_PUBLIC_KEY=docs/contracts/keys/openbao-transit-cosign.pub" "$out/key-source.txt"; then
  pass "key-source.sh selects hashivault://$key and names the committed public key of the source"
else fail "key-source.sh: $(tr '\n' ' ' < "$out/key-source.txt")"; fi
# The signing step's environment: the OpenBao address, the signing token and the key reference; no key.
# The token is exported in a subshell, never passed as an argument (an argument is visible in ps).
as_signer() {
  (
    unset COSIGN_PASSWORD COSIGN_INTERIM_KEY COSIGN_CLIENT_KEY
    VAULT_TOKEN=$(cat "$work/signer.token")
    export VAULT_ADDR="$addr" VAULT_TOKEN COSIGN_KEY="hashivault://$key"
    "$@"
  )
}
as_signer "$COSIGN" public-key --key "hashivault://$key" > "$out/openbao-transit-cosign.pub"
api "$work/root.hdr" GET "transit/keys/$key" | jq -r '.data.keys["1"].public_key' > "$work/transit.pub"
if openssl pkey -pubin -in "$out/openbao-transit-cosign.pub" -outform DER 2>/dev/null | cmp -s - <(openssl pkey -pubin -in "$work/transit.pub" -outform DER); then
  pass "the public key cosign reads through OpenBao is the transit key's version 1 public key"
else fail "the public key cosign read is not the transit key's"; fi
if as_signer env SIGNING_PUBLIC_KEY="$out/openbao-transit-cosign.pub" scripts/supplychain/check-key.sh > "$out/check-key.txt" 2>&1; then
  pass "check-key.sh: the key in OpenBao is the private half of the public key the release would commit"
else fail "check-key.sh refused the matching public key: $(tail -2 "$out/check-key.txt")"; fi
# A refusal counts only for its own reason: the command fails and its output carries the message of
# that refusal (a build error or a registry that cannot be reached is not a refusal).
refusal() { # name pattern log command...
  local name="$1" why="$2" log="$3" rc=0; shift 3
  "$@" > "$log" 2>&1 || rc=$?
  if [ "$rc" -eq 0 ]; then fail "$name: not refused"
  elif grep -qE "$why" "$log"; then pass "$name"
  else fail "$name: exit $rc without the expected refusal ($why)"; fi
}
refusal "check-key.sh refuses the key in OpenBao against another public key (the interim key's)" 'does not match' \
  "$out/check-key-interim.txt" as_signer env SIGNING_PUBLIC_KEY=docs/contracts/keys/interim-cosign.pub scripts/supplychain/check-key.sh
refusal "check-key.sh refuses to go on without VAULT_TOKEN, before anything is built" 'needs VAULT_ADDR and VAULT_TOKEN' \
  "$out/check-key-notoken.txt" env -u VAULT_TOKEN VAULT_ADDR="$addr" COSIGN_KEY="hashivault://$key" \
  SIGNING_PUBLIC_KEY="$out/openbao-transit-cosign.pub" scripts/supplychain/check-key.sh

step "Images, signed by the release's script with the key in OpenBao"
docker run -d --name "$registry" -p 127.0.0.1::5000 "$REGISTRY_IMAGE" >/dev/null
port=$(docker port "$registry" 5000/tcp | head -1); port="${port##*:}"
for _ in $(seq 30); do curl -fs "http://127.0.0.1:$port/v2/" >/dev/null && break; sleep 1; done
# shellcheck disable=SC2034 # read by fixtures_build
host_reg="127.0.0.1:$port" reg="localhost:$port"
fixtures_build ztd/key-custody
# shellcheck disable=SC2154 # set by fixtures_build
{
  echo "$img_app" > "$work/images.txt"
  printf 'app %s\nunsigned %s\notherkey %s\n' "$img_app" "$img_unsigned" "$img_wrongkey" | sed "s#localhost:$port#<registry>#" > "$out/images.txt"
}
if as_signer env SIGNING_PUBLIC_KEY="$out/openbao-transit-cosign.pub" COSIGN_ALLOW_HTTP_REGISTRY=true \
     SYFT_REGISTRY_INSECURE_USE_HTTP=true COSIGN_VERIFY_FLAGS=--allow-http-registry IMAGEVERIFY_FLAGS="-insecure-plain-http-registry localhost:$port" \
     scripts/supplychain/sign-verify.sh "localhost:$port/ztd/key-custody" "$work/images.txt" "$work/signed" > "$work/sign-verify.txt" 2>&1; then
  pass "sign-verify.sh signs and attests (SBOM, mock attestation) through OpenBao; cmd/imageverify and cosign verify the image"
else fail "sign-verify.sh: $(tail -3 "$work/sign-verify.txt")"; fi
sed "s#localhost:$port#<registry>#g; s#$work#<scratch>#g" "$work/sign-verify.txt" > "$out/sign-verify.txt"
imageverify() { go run ./cmd/imageverify -key "$1" -repository "localhost:$port/ztd/key-custody" -insecure-plain-http-registry "localhost:$port" "$2"; }
refusal "the admission provider's code refuses the unsigned image under the OpenBao key (ADM-UNSIGNED)" 'REFUSED .*ADM-UNSIGNED' \
  "$work/unsigned.txt" imageverify "$out/openbao-transit-cosign.pub" "$img_unsigned"
(cd "$work" && COSIGN_PASSWORD='' "$COSIGN" generate-key-pair --output-key-prefix other >/dev/null 2>&1)
COSIGN_PASSWORD='' COSIGN_KEY="$work/other.key" COSIGN_ALLOW_HTTP_REGISTRY=true \
  scripts/supplychain/sign-attest.sh "$img_wrongkey" "$work/signed/app.cdx.json" "$work/signed/mock.json" >/dev/null 2>&1
if "$COSIGN" verify --key "$work/other.pub" --insecure-ignore-tlog=true --allow-http-registry "$img_wrongkey" >/dev/null 2>&1; then
  pass "the other key's image carries its signature (cosign verifies it under the other key)"
else fail "the other key's image is not signed by the other key: the refusal below would prove nothing"; fi
refusal "the admission provider's code refuses an image signed and attested by another key (ADM-UNSIGNED)" 'REFUSED .*ADM-UNSIGNED' \
  "$work/otherkey.txt" imageverify "$out/openbao-transit-cosign.pub" "$img_wrongkey"
refusal "the image signed in OpenBao does not verify under another key (the interim key: no matching signatures)" 'no matching signatures' \
  "$work/interim.txt" "$COSIGN" verify --key docs/contracts/keys/interim-cosign.pub --insecure-ignore-tlog=true --allow-http-registry "$img_app"
{ cat "$work/unsigned.txt"; echo; cat "$work/otherkey.txt"; echo; echo "cosign verify, interim key:"; cat "$work/interim.txt"; } | sed "s#localhost:$port#<registry>#g; s#$work#<scratch>#g" > "$out/refused-images.txt"

step "Custody: what the signing token may not do"
s=signer.hdr
expect "the token signs with its key" 200 "$work/$s" POST "transit/sign/$key" '{"input":"Y3VzdG9keQ=="}'
expect "the token may not export the key" 403 "$work/$s" GET "transit/export/signing-key/$key"
expect "the token may not take a backup of the key" 403 "$work/$s" GET "transit/backup/$key"
expect "the token may not make the key exportable" 403 "$work/$s" POST "transit/keys/$key/config" '{"exportable":true}'
expect "the token may not rotate the key" 403 "$work/$s" POST "transit/keys/$key/rotate"
expect "the token may not delete the key" 403 "$work/$s" DELETE "transit/keys/$key"
expect "the token may not create a key" 403 "$work/$s" POST transit/keys/another '{"type":"ecdsa-p256"}'
expect "the token may not import a key" 403 "$work/$s" GET "transit/wrapping_key"
expect "the token may not sign with another key" 403 "$work/$s" POST "transit/sign/$other_key" '{"input":"Y3VzdG9keQ=="}'
expect "the token may not read a secret" 403 "$work/$s" GET secret/data/other
expect "the token may not change its own policy" 403 "$work/$s" PUT "sys/policies/acl/$policy" '{"policy":"path \"*\" { capabilities = [\"sudo\"] }"}'
expect "the token may not create a token" 403 "$work/$s" POST auth/token/create '{}'
expect "the token may not look itself up (no default policy)" 403 "$work/$s" GET auth/token/lookup-self
expect "the token may not read the audit configuration" 403 "$work/$s" GET sys/audit

# cosign's HashiCorp Vault KMS signs at <mount>/sign/<key>/<hash>: a policy with <mount>/sign/<key>
# alone (no glob) does not let the release sign.
printf 'path "transit/keys/%s" {\n  capabilities = ["read"]\n}\npath "transit/sign/%s" {\n  capabilities = ["update"]\n}\n' "$key" "$key" > "$work/narrow.hcl"
expect "a policy with the sign path alone, no glob, is written" 204 "$work/root.hdr" PUT sys/policies/acl/narrow-signer "$(jq -Rs '{policy: .}' "$work/narrow.hcl")"
api "$work/root.hdr" POST auth/token/create-orphan '{"policies":["narrow-signer"],"no_default_policy":true,"ttl":"10m"}' > "$work/narrow.json"
printf 'X-Vault-Token: %s\n' "$(jq -r .auth.client_token "$work/narrow.json")" > "$work/narrow.hdr"
jq -r .auth.client_token "$work/narrow.json" >> "$work/secrets"
rm -f "$work/narrow.json"
expect "without <mount>/sign/<key>/* a token cannot sign where cosign signs (sign/$key/sha2-256)" 403 "$work/narrow.hdr" POST "transit/sign/$key/sha2-256" '{"input":"Y3VzdG9keQ=="}'

step "Custody: what nobody can do, the root token included"
refused "the root token cannot export the key: it is not exportable" 'not exportable|export.*disallowed' "$work/root.hdr" GET "transit/export/signing-key/$key"
refused "the root token cannot take a backup: plaintext backup is not allowed" 'export.*disallowed|backup.*disallowed|plaintext backup' "$work/root.hdr" GET "transit/backup/$key"
refused "the root token cannot delete the key: deletion is not allowed" 'deletion.*not allowed|deletion is not allowed' "$work/root.hdr" DELETE "transit/keys/$key"
api "$work/root.hdr" GET "transit/keys/$key" | jq '.data | {exportable, allow_plaintext_backup, deletion_allowed, latest_version}' > "$out/key-after.json"
if jq -e '.exportable == false and .allow_plaintext_backup == false and .deletion_allowed == false and .latest_version == 1' "$out/key-after.json" >/dev/null; then
  pass "after the run the key is unchanged: not exportable, no plaintext backup, not deletable, version 1"
else fail "the key changed: $(jq -c . "$out/key-after.json")"; fi

step "Every signature is in OpenBao's audit log"
docker exec "$bao" cat /openbao/logs/audit.log > "$work/audit.log"
jq -c 'select(.type == "response" and (.request.path == "transit/sign/'"$key"'" or (.request.path | startswith("transit/sign/'"$key"'/"))) and .request.operation == "update" and (.error // "") == "")
       | {time, path: .request.path, policies: .auth.policies, token_is_hmac: (.auth.client_token | startswith("hmac-sha256:"))}' "$work/audit.log" > "$out/audit-signatures.jsonl"
signs=$(wc -l < "$out/audit-signatures.jsonl" | tr -d ' ')
if [ "$signs" -ge 4 ] && jq -s -e 'all(.policies == ["'"$policy"'"] and .token_is_hmac)' "$out/audit-signatures.jsonl" >/dev/null; then
  pass "the audit log holds $signs signatures with the key, each by a token of the policy $policy alone, the token itself only as an HMAC"
# (The two audit files hold only the fields jq selected: times, paths, policies and flags.)
else fail "the audit log: $signs signatures, $(head -c 300 "$out/audit-signatures.jsonl")"; fi
jq -c 'select(.type == "response" and (.request.path | startswith("transit/export") or startswith("transit/backup")))
       | {path: .request.path, policies: .auth.policies, refused: (((.error // "") != "") or (.response.data.error != null)),
          key_returned: (.response.data.keys != null or .response.data.backup != null)}' "$work/audit.log" > "$out/audit-export-attempts.jsonl"
if [ "$(wc -l < "$out/audit-export-attempts.jsonl" | tr -d ' ')" -ge 4 ] && jq -s -e 'all(.refused and (.key_returned | not))' "$out/audit-export-attempts.jsonl" >/dev/null; then
  pass "every attempt to export or back up the key is in the audit log, each refused, none answered with key material"
else fail "the export attempts in the audit log: $(head -c 300 "$out/audit-export-attempts.jsonl")"; fi

step "No private key anywhere in the run"
rc=0; grep -rlE 'PRIVATE KEY|"d"[[:space:]]*:' "$out" "$work/signed" > "$work/leaks.txt" || rc=$?
if [ "$rc" -eq 0 ]; then fail "private key material in: $(tr '\n' ' ' < "$work/leaks.txt")"
elif [ "$rc" -gt 1 ]; then fail "the search for private keys failed (grep exit $rc)"
else pass "no private key in the record or the signed artefacts: the signing step only held the address, a token and hashivault://$key"; fi
if grep -qE 'BEGIN (EC )?PRIVATE KEY' "$work/sign-verify.txt" "$work/audit.log"; then
  fail "a private key in the signing log or the audit log"
else pass "no private key in the signing log or OpenBao's audit log"; fi

rc=0; grep -rlF -f "$work/secrets" "$out" > "$work/leaks.txt" || rc=$?
if [ "$(wc -l < "$work/secrets" | tr -d ' ')" -ne 4 ] || grep -qx 'null' "$work/secrets"; then fail "the run's four secrets were not all captured for the search"
elif [ "$rc" -eq 0 ]; then fail "the root token, the unseal key, the signing token or the narrow-signer token in: $(tr '\n' ' ' < "$work/leaks.txt")"
elif [ "$rc" -gt 1 ]; then fail "the search for the run's secrets failed (grep exit $rc)"
else pass "none of the root token, the unseal key, the signing token and the narrow-signer token is in the record"; fi

step "The anchor's did:web document, from the public key OpenBao holds"
go run ./cmd/didweb -did tspa.facis.cloud/ztd/release-keys -key "$out/openbao-transit-cosign.pub" > "$out/did.json"
point=$(openssl pkey -pubin -in "$work/transit.pub" -outform DER | tail -c 64 | xxd -p | tr -d '\n')
b64url() { xxd -r -p | openssl base64 -A | tr '+/' '-_' | tr -d '='; }
x=$(printf '%s' "${point:0:64}" | b64url) y=$(printf '%s' "${point:64:64}" | b64url)
if jq -e --arg x "$x" --arg y "$y" '.id == "did:web:tspa.facis.cloud:ztd:release-keys"
     and (.verificationMethod | length) == 1 and .verificationMethod[0].publicKeyJwk.x == $x and .verificationMethod[0].publicKeyJwk.y == $y
     and (.verificationMethod[0].publicKeyJwk | has("d") | not) and (.assertionMethod | length) == 1' "$out/did.json" >/dev/null; then
  pass "did:web:tspa.facis.cloud:ztd:release-keys carries the transit key's public half, and nothing private"
else fail "did.json: $(jq -c . "$out/did.json")"; fi

step "Verdict"
# The record names no path of this machine: the run's directories become their place in the record.
for f in $record_files; do
  [ -f "$out/$f" ] || continue
  sed "s#$out/##g; s#$work#<scratch>#g; s#$root/##g" "$out/$f" > "$work/scrubbed" && cat "$work/scrubbed" > "$out/$f"
done
{
  cat "$out/checks.txt"
  echo
  if [ "$failures" -eq 0 ]; then echo "verdict: PASS ($(grep -c '^PASS' "$out/checks.txt") checks)"; else echo "verdict: FAIL ($failures failed)"; fi
} > "$out/verdict.txt"
tail -1 "$out/verdict.txt"
[ "$failures" -eq 0 ]
