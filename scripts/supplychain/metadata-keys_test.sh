#!/usr/bin/env bash
# Cases for the metadata key source: metadata-key-source.sh selects the key and the two certificates
# per source, signs nothing when no source is set and refuses anything else; the ceremony creates a
# signer the check accepts, for either source, hands over exactly three files, never the CA's key,
# and replaces none; metadata-check-key.sh refuses a missing secret, a key that is not the
# certificate's, a key that is not ECDSA P-256 or not one unencrypted PEM block, a certificate
# outside the CA even when the machine's own store would accept it, an uncommitted certificate, a
# signer that expires before the metadata it would sign and a validity it cannot compute with, and
# prints nothing of the key whether it passes or refuses; without a key source it passes and says
# that nothing is signed, unless a key is stored all the same. Real openssl, no network.
#
#   scripts/supplychain/metadata-keys_test.sh
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

failures=0
ok() { echo "ok    $1"; }
fail() { echo "FAIL  $1 ($2)"; [ -s "$work/log" ] && sed 's/^/        /' "$work/log"; failures=$((failures + 1)); }
check() { local name=$1; shift; if "$@" >"$work/log" 2>&1; then ok "$name"; else fail "$name" "the check did not hold"; fi; }
refused() { # name reason command...
  local name=$1 reason=$2; shift 2
  if "$@" >"$work/log" 2>&1; then fail "$name" "accepted, want refused"
  elif grep -q -- "$reason" "$work/log"; then ok "$name"
  else fail "$name" "refused, but not with '$reason'"; fi
}

# metadata-key-source.sh
source_is() { # expected-lines env...
  local want=$1; shift
  [ "$(env -i PATH="$PATH" "$@" "$here/metadata-key-source.sh" 2>/dev/null)" = "$want" ]
}
check "unset selects no source" source_is "METADATA_KEY_SOURCE="
check "unset says that nothing is signed" bash -c "env -i PATH='$PATH' '$here/metadata-key-source.sh' 2>&1 >/dev/null | grep -q 'not signed'"
check "interim selects the interim key and its certificates" source_is \
  $'METADATA_KEY=env://METADATA_INTERIM_KEY\nMETADATA_SIGNER_CERT=docs/contracts/keys/interim-metadata-signer.crt\nMETADATA_CA_CERT=docs/contracts/keys/interim-metadata-ca.crt\nMETADATA_KEY_SOURCE=interim' \
  METADATA_KEY_SOURCE=interim
check "client selects the client key and its certificates" source_is \
  $'METADATA_KEY=env://METADATA_CLIENT_KEY\nMETADATA_SIGNER_CERT=docs/contracts/keys/client-metadata-signer.crt\nMETADATA_CA_CERT=docs/contracts/keys/client-metadata-ca.crt\nMETADATA_KEY_SOURCE=client' \
  METADATA_KEY_SOURCE=client
refused "an unknown source is refused" "must be interim, client or unset" env METADATA_KEY_SOURCE=openbao-transit "$here/metadata-key-source.sh"

# The ceremony: a signer the check accepts, exactly the three files, nothing replaced.
check "the ceremony creates a CA and a signer" "$here/metadata-key-ceremony.sh" --out "$work/interim" --days 90
check "the ceremony hands over the signer's key and the two certificates, and nothing else" \
  test "$(cd "$work/interim" && ls | tr '\n' ' ')" = "interim-metadata-ca.crt interim-metadata-signer.crt metadata-signer.key "
check "the key is its owner's alone, the certificates are for anyone" \
  test "$(cd "$work/interim" && ls -l | awk 'NR > 1 { print $1 }' | cut -c1-10 | tr '\n' ' ')" = "-rw-r--r-- -rw-r--r-- -rw------- "
refused "the ceremony does not replace an existing signer key" "refusing to replace" "$here/metadata-key-ceremony.sh" --out "$work/interim"
rm "$work/interim/metadata-signer.key"
cp "$work/interim/interim-metadata-ca.crt" "$work/ca-before"
refused "nor the certificates once the key has been removed" "refusing to replace" "$here/metadata-key-ceremony.sh" --out "$work/interim"
check "the certificates are the first run's" cmp -s "$work/ca-before" "$work/interim/interim-metadata-ca.crt"
check "the ceremony creates a client source too" "$here/metadata-key-ceremony.sh" --out "$work/client" --source client
asks_runner() { # source, yes|no  -> whether the ceremony says that the runner comes before the key
  local said asks=no
  said="$("$here/metadata-key-ceremony.sh" --out "$work/runner-$1" --source "$1")" || return 1
  if grep -q 'SIGNING_RUNNER' <<<"$said"; then asks=yes; fi
  [ "$asks" = "$2" ]
}
check "the client's ceremony says that the runner comes before the key" asks_runner client yes
check "the interim ceremony asks for no runner" asks_runner interim no
check "under the client names" test -s "$work/client/client-metadata-signer.crt" -a -s "$work/client/client-metadata-ca.crt"
refused "an unknown source is refused" "must be interim or client" "$here/metadata-key-ceremony.sh" --out "$work/x" --source vault
refused "a lifetime that is not a number of days is refused" "must be a number of days" "$here/metadata-key-ceremony.sh" --out "$work/x" --days 99999999999
refused "a flag without its value prints the usage" "usage:" "$here/metadata-key-ceremony.sh" --out
for days in 0 010 3651; do
  refused "a lifetime of '$days' days is refused" "must be a number of days from 1 to 3650" "$here/metadata-key-ceremony.sh" --out "$work/x" --days "$days"
done
mkdir -p "$work/linked"
ln -s /nonexistent "$work/linked/metadata-signer.key"
refused "a dangling link where the key would go is refused" "refusing to replace" "$here/metadata-key-ceremony.sh" --out "$work/linked"
check "the default lifetime is 180 days, which the documented 150-day window rests on" \
  bash -c "'$here/metadata-key-ceremony.sh' --out '$work/default' >/dev/null && \
    end=\$(openssl x509 -in '$work/default/interim-metadata-signer.crt' -noout -checkend \$((179 * 86400)) >/dev/null && echo after-179) && \
    ! openssl x509 -in '$work/default/interim-metadata-signer.crt' -noout -checkend \$((181 * 86400)) >/dev/null && [ \"\$end\" = after-179 ]"
check "a refused ceremony leaves no directory behind" test ! -e "$work/x"
rm -rf "$work/interim"
"$here/metadata-key-ceremony.sh" --out "$work/interim" --days 90 >/dev/null
"$here/metadata-key-ceremony.sh" --out "$work/other" >/dev/null
"$here/metadata-key-ceremony.sh" --out "$work/short" --days 10 >/dev/null

# metadata-check-key.sh against a repository holding the ceremony's certificates.
repo="$work/repo"
mkdir -p "$repo/docs/contracts/keys" "$repo/deployment/attestation"
cp "$work/interim/"*.crt "$repo/docs/contracts/keys/"
echo '{"zone":"zone-a","validity_days":30}' > "$repo/deployment/attestation/zone-a.json"
echo '{"zone":"zone-b","validity_days":20}' > "$repo/deployment/attestation/zone-b.json"
signer=docs/contracts/keys/interim-metadata-signer.crt ca=docs/contracts/keys/interim-metadata-ca.crt
check_key() { # key-file env...   (an empty key-file is an empty secret)
  local keyfile=$1; shift
  (cd "$repo" && env METADATA_KEY=env://METADATA_INTERIM_KEY METADATA_SIGNER_CERT="$signer" METADATA_CA_CERT="$ca" \
    METADATA_INTERIM_KEY="$([ -z "$keyfile" ] || cat "$keyfile")" "$@" "$here/metadata-check-key.sh")
}
# silent NAME KEY-FILE COMMAND...: the command's whole output holds no line of the key's body.
silent() {
  local name=$1 keyfile=$2 body; shift 2
  "$@" >"$work/output" 2>&1 || true
  body="$(sed -n 2p "$keyfile")"
  if [ -n "$body" ] && ! grep -qF -- "$body" "$work/output" && ! grep -q -- '-----BEGIN' "$work/output"; then ok "$name"
  else cp "$work/output" "$work/log"; fail "$name" "the output carries the key"; fi
}
check "the ceremony's key matching its certificates passes" check_key "$work/interim/metadata-signer.key"
silent "a passing check prints nothing of the key" "$work/interim/metadata-signer.key" check_key "$work/interim/metadata-signer.key"
refused "a missing secret is refused" "METADATA_INTERIM_KEY is not set" check_key ""
refused "a key that is not the certificate's is refused" "does not match" check_key "$work/other/metadata-signer.key"
silent "a refusing check prints nothing of the key" "$work/other/metadata-signer.key" check_key "$work/other/metadata-signer.key"
refused "a secret that is not a private key is refused" "not an unencrypted PEM private key" check_key "" METADATA_INTERIM_KEY=junk
refused "a key on disk is refused" "must be env://" check_key "$work/interim/metadata-signer.key" METADATA_KEY="$work/interim/metadata-signer.key"
refused "a key reference that names no variable is refused" "does not name an environment variable" \
  check_key "$work/interim/metadata-signer.key" METADATA_KEY='env://x[$(touch '"$work"'/ran)]'
check "and nothing in the reference was run" test ! -e "$work/ran"

# A key CMC's metatool does not sign with: its error for one prints the key, so the check stops it.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/rsa.key" 2>/dev/null
openssl req -new -x509 -sha256 -days 90 -key "$work/rsa.key" -subj "/CN=rsa" -out "$work/rsa.crt" 2>/dev/null
refused "an RSA key with its own certificate is refused" "not an ECDSA P-256 key" \
  check_key "$work/rsa.key" METADATA_SIGNER_CERT="$work/rsa.crt" METADATA_CA_CERT="$work/rsa.crt"
silent "a refusal of a key of another kind prints nothing of it" "$work/rsa.key" \
  check_key "$work/rsa.key" METADATA_SIGNER_CERT="$work/rsa.crt" METADATA_CA_CERT="$work/rsa.crt"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$work/p384.key" 2>/dev/null
openssl req -new -x509 -sha256 -days 90 -key "$work/p384.key" -subj "/CN=p384" -out "$work/p384.crt" 2>/dev/null
refused "an ECDSA key on another curve is refused" "not an ECDSA P-256 key" \
  check_key "$work/p384.key" METADATA_SIGNER_CERT="$work/p384.crt" METADATA_CA_CERT="$work/p384.crt"
{ openssl ecparam -name prime256v1 2>/dev/null; cat "$work/interim/metadata-signer.key"; } > "$work/with-parameters.key"
refused "a key behind a block of parameters is refused" "must start with its BEGIN PRIVATE KEY line" check_key "$work/with-parameters.key"
silent "a refusal of a key that is not one PEM block prints nothing of it" "$work/interim/metadata-signer.key" check_key "$work/with-parameters.key"
openssl pkey -in "$work/interim/metadata-signer.key" -aes256 -passout pass:x -out "$work/encrypted.key" 2>/dev/null
refused "an encrypted key is refused" "not an unencrypted PEM private key" check_key "$work/encrypted.key"
# The legacy encrypted form keeps the plain first line; it must be refused, not asked about.
openssl ec -in "$work/interim/metadata-signer.key" -aes256 -passout pass:x -out "$work/legacy-encrypted.key" 2>/dev/null || true
check "openssl writes the legacy encrypted form this case needs" grep -q 'Proc-Type: 4,ENCRYPTED' "$work/legacy-encrypted.key"
refused "a key encrypted in the legacy form is refused, without a prompt" "not an unencrypted PEM private key" check_key "$work/legacy-encrypted.key" </dev/null
cat "$work/interim/metadata-signer.key" "$work/other/metadata-signer.key" > "$work/two.key"
refused "two keys in one secret are refused" "more than one PEM block" check_key "$work/two.key"

refused "a signer outside the metadata CA is refused" "does not chain" \
  check_key "$work/interim/metadata-signer.key" METADATA_CA_CERT="$work/other/interim-metadata-ca.crt"
# The machine's own store must not make up for the committed CA: here it holds the signer's real CA.
mkdir -p "$work/store"
cp "$work/interim/interim-metadata-ca.crt" "$work/store/$(openssl x509 -in "$work/interim/interim-metadata-ca.crt" -noout -subject_hash).0"
# The committed CA here is another source's, under another name, so openssl cannot settle on it and
# would take the store's CA if the check let it.
refused "a signer the machine's store would accept, outside the metadata CA, is refused" "does not chain" \
  check_key "$work/interim/metadata-signer.key" METADATA_CA_CERT="$work/client/client-metadata-ca.crt" SSL_CERT_DIR="$work/store"
refused "a certificate that is not committed is refused" "is missing" \
  check_key "$work/interim/metadata-signer.key" METADATA_SIGNER_CERT=docs/contracts/keys/client-metadata-signer.crt
refused "a signer that expires before the metadata it signs is refused" "expires within the 30 days" \
  check_key "$work/short/metadata-signer.key" METADATA_SIGNER_CERT="$work/short/interim-metadata-signer.crt" METADATA_CA_CERT="$work/short/interim-metadata-ca.crt"
# A signer that outlives the metadata under a CA that does not: the CA's expiry counts too.
mkdir -p "$work/long"
printf '[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n' > "$work/long/ca.cnf"
openssl req -new -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -keyout "$work/long/ca.key" -subj "/CN=short-lived CA" \
  -days 10 -extensions v3 -config <(printf '[req]\ndistinguished_name=dn\n[dn]\n'; cat "$work/long/ca.cnf") -out "$work/long/ca.crt" 2>/dev/null
openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -keyout "$work/long/signer.key" -subj "/CN=long-lived signer" -out "$work/long/signer.csr" 2>/dev/null
openssl x509 -req -sha256 -days 400 -in "$work/long/signer.csr" -CA "$work/long/ca.crt" -CAkey "$work/long/ca.key" -CAcreateserial -out "$work/long/signer.crt" 2>/dev/null
refused "a CA that expires before the metadata it vouches for is refused" "long/ca.crt expires within" \
  check_key "$work/long/signer.key" METADATA_SIGNER_CERT="$work/long/signer.crt" METADATA_CA_CERT="$work/long/ca.crt"
check "the same signer passes for metadata that stays valid for less" \
  check_key "$work/short/metadata-signer.key" METADATA_SIGNER_CERT="$work/short/interim-metadata-signer.crt" \
  METADATA_CA_CERT="$work/short/interim-metadata-ca.crt" METADATA_VALIDITY_DAYS=5
# A validity the shell would misread must not pass for a short one: 08 is no octal number, and a
# huge one overflows.
for days in 08 010 0 366 213503982334602 -1 " 30" 3x; do
  refused "a validity of '$days' days is refused" "is not a number of days from 1 to 365" \
    check_key "$work/short/metadata-signer.key" METADATA_SIGNER_CERT="$work/short/interim-metadata-signer.crt" \
    METADATA_CA_CERT="$work/short/interim-metadata-ca.crt" METADATA_VALIDITY_DAYS="$days"
done
rm "$repo/deployment/attestation/"*.json
refused "without a zone file there is no validity to check against" "no zone file" check_key "$work/interim/metadata-signer.key"
echo '{"zone":"zone-a","validity_days":30}' > "$repo/deployment/attestation/zone-a.json"

# Without a key source: nothing to check, said aloud; a stored key nobody selected is refused.
no_source() { (cd "$repo" && env -i PATH="$PATH" "$@" "$here/metadata-check-key.sh"); }
check "without a key source the check passes" no_source
check "and says that nothing is signed" bash -c "cd '$repo' && env -i PATH='$PATH' '$here/metadata-check-key.sh' | grep 'signs no attestation reference metadata' >/dev/null"
refused "a stored key without a key source is refused" "METADATA_KEY_SOURCE is not set - nothing is built" no_source METADATA_KEY_STORED=true

[ "$failures" -eq 0 ] || { echo "$failures case(s) failed"; exit 1; }
