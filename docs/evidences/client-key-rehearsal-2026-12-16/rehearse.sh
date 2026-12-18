#!/usr/bin/env bash
# The signing chain with SIGNING_KEY_SOURCE=client, rehearsed with a key made for this run only, against a
# throwaway registry: the scripts the signing runner will run, in the workflows' order, and the refusals
# the client's key has to bring. Run by the command in README.md, on linux/amd64, in a copy of the
# repository. Nothing here reads a real key.
set -uo pipefail
reg=localhost:5000/ztd
work="$(mktemp -d)"; bin="$work/bin"
failures=0
ok() { echo "ok    $1"; }
bad() { echo "FAIL  $1"; tail -5 "$work/log" | sed 's/^/        /'; failures=$((failures + 1)); }
passes() { local name=$1; shift; if "$@" >"$work/log" 2>&1; then ok "$name"; else bad "$name"; fi; cat "$work/log" >>"$work/all"; }
# refused <name> <reason> <command...>: a refusal for any other reason is a failure
refused() {
  local name=$1 reason=$2; shift 2
  if "$@" >"$work/log" 2>&1; then bad "$name (accepted)"
  elif grep -q -- "$reason" "$work/log"; then ok "$name"; else bad "$name (not for '$reason')"; fi
  cat "$work/log" >>"$work/all"
}
scripts/tools/install.sh "$bin" cosign syft grype oras >"$work/log" 2>&1 || { cat "$work/log"; exit 1; }
export PATH="$bin:$PATH"
echo "commit $REVISION, $(uname -sm), $(go version | cut -d' ' -f3), cosign $(cosign version 2>/dev/null | awk '/GitVersion/{print $2}')"
for k in client other; do mkdir "$work/$k"; (cd "$work/$k" && COSIGN_PASSWORD=rehearsal cosign generate-key-pair >/dev/null 2>&1); done

echo "== Selecting the key"
export SIGNING_KEY_SOURCE=client COSIGN_PASSWORD=rehearsal
set -a; eval "$(scripts/supplychain/key-source.sh)"; set +a
echo "      $COSIGN_KEY, $SIGNING_PUBLIC_KEY"
refused "without the client's key in the environment nothing is built" "COSIGN_CLIENT_KEY is not set" scripts/supplychain/check-key.sh
COSIGN_CLIENT_KEY="$(cat "$work/client/cosign.key")"; export COSIGN_CLIENT_KEY
refused "without the client's public key in the repository nothing is built" "client-cosign.pub is missing" scripts/supplychain/check-key.sh
cp "$work/other/cosign.pub" "$SIGNING_PUBLIC_KEY"
refused "a public key that is not the pair of the private one is refused" "does not match" scripts/supplychain/check-key.sh
cp "$work/client/cosign.pub" "$SIGNING_PUBLIC_KEY"
passes "the client's key and its public key are accepted" scripts/supplychain/check-key.sh

echo "== Images"
copy() { oras cp --platform linux/amd64 --to-plain-http "docker.io/library/$1" "$reg/$2:rehearsal" >"$work/log" 2>&1 || { cat "$work/log"; exit 1; }
  echo "$reg/$2@$(oras resolve --plain-http "$reg/$2:rehearsal")"; }
signed="$(copy alpine:3.22 signed)"; unsigned="$(copy busybox:1.37 unsigned)"; interim="$(copy busybox:1.36 interim)"
echo "$signed" >"$work/images.txt"
http=(-insecure-plain-http-registry localhost:5000)
export IMAGEVERIFY_FLAGS="${http[*]}" COSIGN_VERIFY_FLAGS=--allow-http-registry
verify() { go run ./cmd/imageverify -key "$1" -repository "$reg" "${http[@]}" "$2"; }
passes "an image is signed, its SBOM and attestation signed, and all three verified" scripts/supplychain/sign-verify.sh "$reg" "$work/images.txt" "$work/out"
passes "the admission provider's code admits it with the client's key" verify "$SIGNING_PUBLIC_KEY" "$signed"
refused "the same code refuses it with the interim key" "no valid signature by a trusted key" verify docs/contracts/keys/interim-cosign.pub "$signed"
refused "the same code refuses an unsigned image" "no valid signature by a trusted key" verify "$SIGNING_PUBLIC_KEY" "$unsigned"
{ scripts/supplychain/sbom.sh "$interim" "$work/out/interim.cdx.json" &&
  COSIGN_KEY="$work/other/cosign.key" scripts/supplychain/sign-attest.sh "$interim" "$work/out/interim.cdx.json" "$work/out/mock.json"; } >"$work/log" 2>&1 || bad "the second image could not be signed"
cat "$work/client/cosign.pub" "$work/other/cosign.pub" >"$work/both.pub"
passes "with both public keys trusted, an image of the old key is admitted" verify "$work/both.pub" "$interim"
passes "with both public keys trusted, an image of the client's key is admitted" verify "$work/both.pub" "$signed"
refused "once the old key is taken out, its image is refused" "no valid signature by a trusted key" verify "$SIGNING_PUBLIC_KEY" "$interim"

echo "== The repository SBOM"
passes "the SBOM is made, signed and verified with the client's key" scripts/supplychain/repo-sbom.sh . "$work/sbom.json"
blob() { cosign verify-blob --key "$1" --insecure-ignore-tlog=true --signature "$work/sbom.json.sig" "$2"; }
passes "it verifies again from the public key alone" blob "$SIGNING_PUBLIC_KEY" "$work/sbom.json"
cp "$work/sbom.json" "$work/altered.json"; printf ' ' >>"$work/altered.json"
refused "the SBOM with one byte added is refused" "invalid signature" blob "$SIGNING_PUBLIC_KEY" "$work/altered.json"
refused "the interim key does not verify it" "invalid signature" blob docs/contracts/keys/interim-cosign.pub "$work/sbom.json"

echo "== The policy package"
export PLAIN_HTTP=true
scripts/supplychain/policy-package.sh deployment/admission "$work/admission.tar.gz" >/dev/null
passes "the package is signed with the selected key and verified" scripts/supplychain/policy-publish.sh "$work/admission.tar.gz" "$reg/admission" 0.0.0-rehearsal "$REVISION"
package="$(tail -n1 "$work/log")"
pkg() { cosign verify --key "$1" --insecure-ignore-tlog=true --allow-http-registry "$package"; }
passes "it verifies with the client's public key" pkg "$SIGNING_PUBLIC_KEY"
refused "the interim key does not verify it" "no matching signatures" pkg docs/contracts/keys/interim-cosign.pub

echo "== The TSA bundle"
export COSIGN_ALLOW_HTTP_REGISTRY=true
bundle() { scripts/supplychain/publish-tsa-bundle.sh policies/tsa/facis/guard/1.0 "$1" "$reg/tsa-policy-bundles" "$SIGNING_PUBLIC_KEY"; }
passes "the bundle is sealed and signed with the selected key" bundle git-rehearsal
package="$(tail -n1 "$work/log")"
passes "it verifies with the client's public key" pkg "$SIGNING_PUBLIC_KEY"
refused "the interim key does not verify it" "no matching signatures" pkg docs/contracts/keys/interim-cosign.pub
refused "the same revision is not published twice" "is already published" bundle git-rehearsal

echo "== What the logs of this run show"
key='BEGIN ([A-Z]+ )*PRIVATE KEY'
if grep -qE "$key" "$work/client/cosign.key"; then ok "the search recognises the key of this run"; else echo "FAIL  the search does not recognise a key"; failures=$((failures + 1)); fi
hits="$(grep -cE "$key" "$work/all")"
if [ "$hits" = 0 ]; then ok "no private key in $(wc -c <"$work/all") bytes of output"; else echo "FAIL  $hits line(s) with a private key"; failures=$((failures + 1)); fi
if [ "$failures" != 0 ]; then echo "$failures case(s) failed"; exit 1; fi
echo "every case passed"
