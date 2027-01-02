#!/usr/bin/env bash
# Creates a metadata signing key for a key source (docs/attestation-provisioning.md): a metadata CA,
# and one signer under it. Run once per source, by whoever places the key in the release
# environment; it is not part of any pipeline.
#
#   scripts/supplychain/metadata-key-ceremony.sh --out DIR [--source interim|client] [--days N]
#
# It leaves in DIR
#   <source>-metadata-ca.crt       the metadata CA certificate    -> commit under docs/contracts/keys/
#   <source>-metadata-signer.crt   the signer's certificate       -> commit under docs/contracts/keys/
#   metadata-signer.key            the signer's private key       -> the secret METADATA_<SOURCE>_KEY of
#                                                                    the release environment; then delete it
# The CA's private key never leaves this run: it is removed before the script ends, so no second
# signer can be issued under this CA. Replacing the signer means a new ceremony and a new CA, which
# every zone then has to be given. --days (default 180, at most 3650) is the lifetime of both
# certificates; the key check refuses a signer that would expire before the metadata it signs, so
# with metadata valid for 30 days the pipeline stops signing 30 days before that lifetime ends.
# DIR must not hold any of the three files yet. Keys are ECDSA P-256; certificates are signed with
# SHA-256. Needs openssl. Exit status: 0 created; 1 refused or failed; 2 usage.
set -euo pipefail

out="" source=interim days=180
usage() { echo "usage: $0 --out DIR [--source interim|client] [--days N]" >&2; exit 2; }
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || usage
  case "$1" in
    --out) out="$2" ;;
    --source) source="$2" ;;
    --days) days="$2" ;;
    *) usage ;;
  esac
  shift 2
done
[ -n "$out" ] || usage
case "$source" in interim|client) ;; *) echo "--source must be interim or client" >&2; exit 2 ;; esac
[[ "$days" =~ ^[1-9][0-9]{0,3}$ ]] && [ "$days" -le 3650 ] || { echo "--days must be a number of days from 1 to 3650" >&2; exit 2; }
command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 1; }
for f in metadata-signer.key "$source-metadata-ca.crt" "$source-metadata-signer.crt"; do
  if [ -e "$out/$f" ] || [ -L "$out/$f" ]; then
    echo "$out already holds $f; refusing to replace it" >&2
    exit 1
  fi
done

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
umask 077
# run COMMAND...: the command, its output shown only when it fails.
run() { "$@" >"$work/log" 2>&1 || { cat "$work/log" >&2; echo "the ceremony stopped: $1 $2 failed; nothing was created" >&2; exit 1; }; }
newkey() { run openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out "$1"; }
printf '[req]\ndistinguished_name=dn\n[dn]\n[v3]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n' > "$work/ca.cnf"
printf '[req]\ndistinguished_name=dn\n[dn]\n[v3]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n' > "$work/signer.cnf"

newkey "$work/ca.key"
run openssl req -new -x509 -sha256 -days "$days" -key "$work/ca.key" -subj "/CN=ztd attestation metadata CA ($source)" \
  -config "$work/ca.cnf" -extensions v3 -out "$work/ca.crt"
newkey "$work/signer.key"
run openssl req -new -sha256 -key "$work/signer.key" -subj "/CN=ztd pipeline metadata signer ($source)" \
  -config "$work/signer.cnf" -out "$work/signer.csr"
run openssl x509 -req -sha256 -days "$days" -in "$work/signer.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" \
  -CAcreateserial -extfile "$work/signer.cnf" -extensions v3 -out "$work/signer.crt"
rm -f "$work/ca.key"

# Everything exists before anything is handed over: the key for its owner alone, the certificates
# for anyone, as files meant for Git are.
if ! { mkdir -p "$out" \
    && install -m 0600 "$work/signer.key" "$out/metadata-signer.key" \
    && install -m 0644 "$work/ca.crt" "$out/$source-metadata-ca.crt" \
    && install -m 0644 "$work/signer.crt" "$out/$source-metadata-signer.crt"; } 2>"$work/log"; then
  cat "$work/log" >&2
  rm -f "$out/metadata-signer.key" "$out/$source-metadata-ca.crt" "$out/$source-metadata-signer.crt"
  echo "the ceremony stopped: $out could not be written; nothing is left there" >&2
  exit 1
fi
upper="$(printf '%s' "$source" | tr '[:lower:]' '[:upper:]')"
[ "$source" = interim ] || echo "before the key is stored: SIGNING_RUNNER has to name a runner of our own (docs/ci-cd.md, Signing runner)"
cat <<DONE
created in $out:
  $source-metadata-ca.crt      commit as docs/contracts/keys/$source-metadata-ca.crt
  $source-metadata-signer.crt  commit as docs/contracts/keys/$source-metadata-signer.crt
  metadata-signer.key          store as the secret METADATA_${upper}_KEY of the release environment,
                               set its variable METADATA_KEY_SOURCE=$source there too, never on the repository,
                               then delete the file
valid until: $(openssl x509 -in "$out/$source-metadata-signer.crt" -noout -enddate | cut -d= -f2)
the CA's private key has been removed
DONE
