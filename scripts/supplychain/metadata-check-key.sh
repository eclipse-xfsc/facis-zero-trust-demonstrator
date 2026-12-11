#!/usr/bin/env bash
# Before any image is built or pushed: the metadata signing key metadata-key-source.sh selected must
# be present, must be an unencrypted ECDSA P-256 key (what CMC's metatool signs with; its error for
# any other key prints the key), must be the private half of the committed signer certificate, and
# that certificate must chain to the committed metadata CA, and to nothing else, and outlive the
# metadata it is about to sign. A missing or
# wrong key then stops the run before it leaves a release without its attestation material. Prints
# nothing of the key.
#
#   METADATA_KEY=env://VAR METADATA_SIGNER_CERT=docs/contracts/keys/<source>-metadata-signer.crt \
#     METADATA_CA_CERT=docs/contracts/keys/<source>-metadata-ca.crt \
#     [METADATA_VALIDITY_DAYS=N] scripts/supplychain/metadata-check-key.sh
#
# METADATA_VALIDITY_DAYS is how long the signed metadata stays valid, 1 to 365 days; by default the
# longest validity_days of deployment/attestation/*.json. Needs openssl, and jq for that default.
#
# Without a key source (METADATA_KEY_SOURCE empty, so no METADATA_KEY) there is nothing to check: the
# run signs no metadata, and this says so. A metadata key that sits in the release environment all the
# same (METADATA_KEY_STORED=true) is refused: a key nobody selected must not be mistaken for one in use.
set -euo pipefail

if [ -z "${METADATA_KEY_SOURCE:-}" ] && [ -z "${METADATA_KEY:-}" ]; then
  if [ "${METADATA_KEY_STORED:-false}" = true ]; then
    echo "::error::a metadata signing key is in the release environment, but METADATA_KEY_SOURCE is not set - nothing is built or signed"
    exit 1
  fi
  echo "::warning::METADATA_KEY_SOURCE is not set: this run signs no attestation reference metadata, and no zone can be provisioned from it"
  exit 0
fi
key="${METADATA_KEY:?METADATA_KEY is required (metadata-key-source.sh prints it)}"
cert="${METADATA_SIGNER_CERT:?METADATA_SIGNER_CERT is required}"
ca="${METADATA_CA_CERT:?METADATA_CA_CERT is required}"
fail() { echo "::error::$*"; exit 1; }
case "$key" in
  env://*) var="${key#env://}" ;;
  *) fail "METADATA_KEY must be env://<secret>, not a file" ;;
esac
[[ "$var" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || fail "METADATA_KEY does not name an environment variable"
if [ -z "$(printenv "$var" || true)" ]; then
  fail "$var is not set in the release environment - nothing is built or signed"
fi
for f in "$cert" "$ca"; do
  [ -f "$f" ] && [ -s "$f" ] || fail "$f is missing - commit the certificates of this source before signing with it"
done
# One PEM block, unencrypted, ECDSA P-256: nothing of the key is printed on any of these paths.
first="$(printenv "$var" | tr -d '\r' | awk 'NF && !seen { sub(/[[:space:]]+$/, ""); print; seen = 1 }')"
case "$first" in
  "-----BEGIN PRIVATE KEY-----"|"-----BEGIN EC PRIVATE KEY-----") ;;
  *) fail "$var is not an unencrypted PEM private key (it must start with its BEGIN PRIVATE KEY line)" ;;
esac
[ "$(printenv "$var" | grep -c '^-----BEGIN ')" -eq 1 ] || fail "$var holds more than one PEM block; the key alone is expected"
# An empty passphrase is given, so an encrypted key is refused instead of asked about.
derived="$(printenv "$var" | openssl pkey -passin pass: -pubout 2>/dev/null)" || fail "$var is not an unencrypted PEM private key"
printf '%s\n' "$derived" | openssl pkey -pubin -noout -text 2>/dev/null | grep 'prime256v1' >/dev/null \
  || fail "$var is not an ECDSA P-256 key - the metadata is signed with nothing else"
signer_public="$(openssl x509 -in "$cert" -noout -pubkey 2>/dev/null)" || fail "$cert is not a certificate"
[ "$derived" = "$signer_public" ] || fail "the metadata signing key $key does not match $cert"
# The chain, against the committed CA alone: openssl would otherwise also accept a signer under any
# CA of the machine's default store.
empty="$(mktemp -d)"
trap 'rm -rf "$empty"' EXIT
if ! SSL_CERT_DIR="$empty" SSL_CERT_FILE="$empty/none" openssl verify -CAfile "$ca" "$cert" >/dev/null 2>&1; then
  fail "$cert does not chain to $ca, or one of the two is not valid today"
fi
days="${METADATA_VALIDITY_DAYS:-}"
if [ -z "$days" ]; then
  shopt -s nullglob
  zones=(deployment/attestation/*.json)
  shopt -u nullglob
  [ ${#zones[@]} -gt 0 ] || fail "no zone file under deployment/attestation - no validity to hold the signer to"
  days="$(jq -s 'map(.validity_days) | max' "${zones[@]}" 2>/dev/null)" \
    || fail "a zone file under deployment/attestation is not JSON - no validity to hold the signer to"
fi
# One to three digits without a leading zero, at most a year: the arithmetic below then cannot be
# read as octal or overflow.
[[ "$days" =~ ^[1-9][0-9]{0,2}$ ]] && [ "$days" -le 365 ] \
  || fail "the metadata validity '$days' is not a number of days from 1 to 365"
for f in "$cert" "$ca"; do
  if ! openssl x509 -in "$f" -noout -checkend $((days * 86400)) >/dev/null; then
    fail "$f expires within the $days days the signed metadata stays valid - renew it first"
  fi
done
echo "metadata-check-key: $key matches $cert, which chains to $ca and outlives $days days"
