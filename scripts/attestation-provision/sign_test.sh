#!/usr/bin/env bash
# Cases for sign.sh, the signing step of attestation provisioning, run the way the release pipeline
# runs it: the tools built first (--build-tools), the key in an environment variable, every zone
# file of the directory. Then each way it must refuse, and what it must never leave behind: a key
# that is not ECDSA P-256 or not its certificate's, a zone file not named after its zone, a zone
# given twice, a metadata CA the signer does not chain to, an argument without its value; nothing
# of the key in its output or in its temporary directory.
#
#   scripts/attestation-provision/sign_test.sh
# Needs go, jq and openssl; builds metatool at the pinned CMC version (network, once).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# Everything sign.sh writes outside --out goes here, so the test can look for what it left.
export TMPDIR="$work/tmp"
mkdir -p "$TMPDIR"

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

check "the tools build on their own, before any key is at hand" "$here/sign.sh" --build-tools "$work/bin"
# The one binary that holds the key is built with the libraries this repository pins.
pinned="$(cd "$root" && go list -m -f '{{.Version}}' github.com/go-jose/go-jose/v4)"
check "metatool carries the JOSE library at the repository's version ($pinned)" \
  bash -c "go version -m '$work/bin/metatool' | grep -F 'github.com/go-jose/go-jose/v4' | grep -qF '$pinned'"

"$root/scripts/supplychain/metadata-key-ceremony.sh" --out "$work/k" >/dev/null
"$root/scripts/supplychain/metadata-key-ceremony.sh" --out "$work/other" >/dev/null
key_body="$(sed -n 2p "$work/k/metadata-signer.key")"

# As the pipeline calls it: the key in the environment, every zone file of the repository, and
# here from another directory with relative paths, which are the caller's.
mkdir -p "$work/elsewhere"
cp "$work/k/"*.crt "$work/elsewhere/"
pipeline() { (cd "$work/elsewhere" && SIGNER_KEY="$(cat "$work/k/metadata-signer.key")" "$here/sign.sh" --key env://SIGNER_KEY \
  --cert interim-metadata-signer.crt --ca interim-metadata-ca.crt --out out --bin "$work/bin" "$@"); }
check "every zone file of the repository is signed with a key from the environment" pipeline
cp "$work/log" "$work/pipeline.log"
zones="$(cd "$root/deployment/attestation" && ls ./*.json | sed 's|^\./||; s|\.json$||' | tr '\n' ' ')"
check "the material is where the caller asked for it, one directory per zone" \
  test "$(cd "$work/elsewhere/out" && ls | tr '\n' ' ')" = "$zones"
for zone in $zones; do
  check "$zone has its two signed documents, its log and its expected values" \
    test "$(cd "$work/elsewhere/out/$zone" && ls | tr '\n' ' ')" = "expected.json image-description.json manifest.json measurements.json "
  check "$zone verifies as delivery verifies it" "$work/bin/attestation-provision" verify \
    --zone "$root/deployment/attestation/$zone.json" --dir "$work/elsewhere/out/$zone" --ca "$work/k/interim-metadata-ca.crt"
done
check "the run names each zone it signed and how many" \
  bash -c "grep -c '^signed zone' '$work/pipeline.log' | grep -qx '$(echo $zones | wc -w | tr -d ' ')' && grep -q '^signed .* zone(s) into ' '$work/pipeline.log'"
check "nothing of the key is in the output" bash -c "! grep -qF -- '$key_body' '$work/pipeline.log' && ! grep -q 'PRIVATE KEY' '$work/pipeline.log'"
check "nothing of the key is left in the temporary directory" bash -c "! grep -rqF -- '$key_body' '$TMPDIR'"
check "and no working directory is left there" bash -c "[ -z \"\$(ls -A '$TMPDIR')\" ]"

# A key file, and one zone file named on the command line (which need not be named after its zone).
first="$(echo "$zones" | cut -d' ' -f1)"
cp "$root/deployment/attestation/$first.json" "$work/a-copy.json"
with_file() { "$here/sign.sh" --key "$work/k/metadata-signer.key" --cert "$work/k/interim-metadata-signer.crt" \
  --ca "$work/k/interim-metadata-ca.crt" --bin "$work/bin" "$@"; }
check "one named zone file is signed with a key file" with_file --zone "$work/a-copy.json" --out "$work/one"
check "and only that zone" test "$(ls "$work/one" | tr '\n' ' ')" = "$first "

# Refusals. An earlier run's material must not survive a refusal of the same zone.
refused "a metadata CA the signer does not chain to is refused" "was refused" \
  with_file --ca "$work/other/interim-metadata-ca.crt" --zone "$work/a-copy.json" --out "$work/one"
check "and the zone's earlier material is gone" test ! -e "$work/one/$first"
refused "a key that is not the certificate's is refused" "is not the key of" \
  "$here/sign.sh" --key "$work/other/metadata-signer.key" --cert "$work/k/interim-metadata-signer.crt" \
  --ca "$work/k/interim-metadata-ca.crt" --bin "$work/bin" --zone "$work/a-copy.json" --out "$work/refused"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/rsa.key" 2>/dev/null
openssl req -new -x509 -sha256 -days 30 -key "$work/rsa.key" -subj "/CN=rsa" -out "$work/rsa.crt" 2>/dev/null
refused "an RSA key is refused before metatool sees it" "not an ECDSA P-256 key" \
  "$here/sign.sh" --key "$work/rsa.key" --cert "$work/rsa.crt" --ca "$work/rsa.crt" --bin "$work/bin" --zone "$work/a-copy.json" --out "$work/refused"
cp "$work/log" "$work/rsa.log"
check "and none of its numbers are printed" bash -c "! grep -q 'key type' '$work/rsa.log' && ! grep -qE '[0-9]{40}' '$work/rsa.log'"
# What metatool is given and what of it is shown: a metatool that records its arguments, prints the
# key it reads on standard input, as an error of its key handling would, and fails.
mkdir -p "$work/fakebin"
cp "$work/bin/attestation-provision" "$work/fakebin/"
cat > "$work/fakebin/metatool" <<STUB
#!/usr/bin/env bash
printf '%s\n' "\$@" > "$work/metatool-args"
cat /dev/stdin
exit 1
STUB
chmod +x "$work/fakebin/metatool"
refused "a metatool that fails is reported without its output" "its output is not shown" \
  "$here/sign.sh" --key "$work/k/metadata-signer.key" --cert "$work/k/interim-metadata-signer.crt" \
  --ca "$work/k/interim-metadata-ca.crt" --bin "$work/fakebin" --zone "$work/a-copy.json" --out "$work/failed-run"
cp "$work/log" "$work/metatool-failure.log"
check "and the key it printed is not in the output" bash -c "! grep -qF -- '$key_body' '$work/metatool-failure.log'"
check "and the run left no material" bash -c "[ -z \"\$(ls -A '$work/failed-run')\" ]"
check "metatool reads the key from standard input, never from a file" bash -c "grep -A1 -x -- '--keys' '$work/metatool-args' | tail -1 | grep -qx /dev/stdin"
check "and the signature carries the signer's certificate and the metadata CA" \
  bash -c "grep -A1 -x -- '--x5cs' '$work/metatool-args' | tail -1 | grep -qx '$work/k/interim-metadata-signer.crt,$work/k/interim-metadata-ca.crt'"
# A verifier that cannot run is not a refusal of the material.
cp "$work/bin/metatool" "$work/fakebin/metatool"
mkdir -p "$work/brokenbin" && cp "$work/bin/metatool" "$work/brokenbin/"
printf '#!/usr/bin/env bash\n[ "$1" = verify ] && exit 1\nexec "%s" "$@"\n' "$work/bin/attestation-provision" > "$work/brokenbin/attestation-provision"
chmod +x "$work/brokenbin/attestation-provision"
refused "a verifier that cannot run is reported as such, not as refused material" "could not be verified" \
  "$here/sign.sh" --key "$work/k/metadata-signer.key" --cert "$work/k/interim-metadata-signer.crt" \
  --ca "$work/k/interim-metadata-ca.crt" --bin "$work/brokenbin" --zone "$work/a-copy.json" --out "$work/failed-run"
refused "a key reference that names no variable is refused" "not the name of an environment variable" \
  with_file --key 'env://x[$(touch '"$work"'/ran)]' --zone "$work/a-copy.json" --out "$work/refused"
check "and nothing in the reference was run" test ! -e "$work/ran"
refused "an environment variable without a key is refused" "holds no key" env -u NO_SUCH_KEY \
  "$here/sign.sh" --key env://NO_SUCH_KEY --cert "$work/k/interim-metadata-signer.crt" --ca "$work/k/interim-metadata-ca.crt" \
  --bin "$work/bin" --zone "$work/a-copy.json" --out "$work/refused"

mkdir -p "$work/misnamed" "$work/twice" "$work/nameless"
cp "$root/deployment/attestation/$first.json" "$work/misnamed/production.json"
refused "in a directory, a zone file not named after its zone is refused" "it must be $first.json" \
  with_file --zones-dir "$work/misnamed" --out "$work/refused"
refused "a zone given twice is refused" "is given twice" \
  with_file --zone "$work/a-copy.json" --zone "$root/deployment/attestation/$first.json" --out "$work/refused"
echo '{"validity_days": 30}' > "$work/nameless/zone.json"
refused "a zone file without a zone name is refused, and says so" "no zone name" with_file --zones-dir "$work/nameless" --out "$work/refused"
refused "a directory without zone files is refused" "no zone file" with_file --zones-dir "$work/twice" --out "$work/refused"
refused "named zone files and a directory together are refused" "are alternatives" \
  with_file --zone "$work/a-copy.json" --zones-dir "$work/misnamed" --out "$work/refused"
mkdir -p "$work/with,comma"
cp "$work/k/interim-metadata-signer.crt" "$work/with,comma/signer.crt"
refused "a certificate path metatool would split is refused, and says why" "a comma or a colon" \
  with_file --cert "$work/with,comma/signer.crt" --zone "$work/a-copy.json" --out "$work/refused"
cat "$work/k/metadata-signer.key" "$work/other/metadata-signer.key" > "$work/two.key"
refused "a key file with two keys is refused" "more than one PEM block" with_file --key "$work/two.key" --zone "$work/a-copy.json" --out "$work/refused"
# A run that stops must not leave an earlier run's material for the zones it never reached.
mkdir -p "$work/zones"
cp "$root/deployment/attestation/"*.json "$work/zones/"
check "a first run signs every zone of a directory" with_file --zones-dir "$work/zones" --out "$work/rerun"
jq '.components = []' "$work/zones/$first.json" > "$work/broken.json" && cp "$work/broken.json" "$work/zones/$first.json"
if with_file --zones-dir "$work/zones" --out "$work/rerun" >"$work/log" 2>&1; then fail "a second run whose first zone cannot be rendered stops" "it went on"
else ok "a second run whose first zone cannot be rendered stops"; fi
check "and leaves none of the first run's material, for any zone" bash -c "[ -z \"\$(ls -A '$work/rerun')\" ]"
refused "an argument without its value is refused, with the usage" "needs a value" with_file --zone "$work/a-copy.json" --out
check "no refusal wrote anything" test ! -e "$work/refused"
check "no refusal left a working directory or a key behind" bash -c "[ -z \"\$(ls -A '$TMPDIR')\" ]"

[ "$failures" -eq 0 ] || { echo "$failures case(s) failed"; exit 1; }
echo "every case passed"
