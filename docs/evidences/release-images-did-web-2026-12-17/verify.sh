#!/usr/bin/env bash
# Verifies a release's images with the public key its trust anchor's DID resolves to, and with no key
# from this repository. It starts from the DID alone:
#
#   resolve   the DID's document, at the URL a did:web resolver reads, over HTTPS, without redirects;
#             it must be that DID's document
#   key       the document's assertion keys, each turned into PEM. Only EC P-256 is taken, the profile
#             of internal/cosignverify. cmd/didweb, given the PEM back, must write the same document
#             byte for byte, so nothing was lost or changed on the way
#   manifest  the release manifest's signature verifies under that key, and the signed manifest names
#             the DID as its trust anchor and the document's sha256 as its did.json
#   images    every image the signed manifest lists, by digest, passes cmd/imageverify with that key:
#             signature, SBOM, mock attestation, linux/amd64
#   control   the key is what decides. Each image's signature and the payload it signs are read from the
#             registry once; on those same bytes openssl accepts the resolved key and refuses a key
#             made for the run. A signature or a payload that is not there stops the run: it is never
#             taken for a refusal. signatures.jsonl keeps the bytes and both answers, image by image.
#             cmd/imageverify is then given the other key too, and must answer ADM-UNSIGNED for every
#             image. It reads the registry again, and that code also fits a signature that is missing:
#             the first half is the one that shows the key to be the reason
#
#   verify.sh <did:web:...> <release-manifest.json> <release-manifest.json.sig> <out dir>
#
# Run from the repository's root, on a clean tree. What runs is built from the commit recorded, not from
# the tree, and this file must be that commit's own. Needs bash 4 or later, OpenSSL 3 or later, curl,
# git, go, jq, tar and xxd. Of the caller's environment only PATH, HOME, TMPDIR and where Go keeps its
# files and takes its toolchain from are used: no proxy, CA file, GIT_DIR or Go flag, no registry
# credentials, no ~/.curlrc or ~/.jq. The out dir is made by the run and must not exist.
#
# verdict.txt says FAIL from the moment it exists and is replaced, whole, as the last act: a run that is
# killed leaves the FAIL. Exit status 64: the run did not start, and no out dir was made. Any other
# status than 0: it did not reach its end.
{ # read whole before it runs, so an edit of this file during the run changes nothing
set -euo pipefail
set +C
type compgen >/dev/null 2>&1 || { echo "this bash has no compgen, which lists the environment to clear" >&2; exit 64; }
while read -r name; do unset -f "$name"; done < <(compgen -A function)
while read -r name; do
  case $name in PATH | HOME | TMPDIR | GOPATH | GOCACHE | GOMODCACHE | GOTOOLCHAIN) ;; *) unset "$name" 2>/dev/null || export -n "${name?}" ;; esac
done < <(compgen -e)
export GOENV=off GOWORK=off
refuse() { echo "$1" >&2; exit 64; }
[ $# -eq 4 ] || refuse "usage: $0 <did:web:...> <release-manifest.json> <release-manifest.json.sig> <out dir>"
[ "${BASH_VERSINFO[0]}" -ge 4 ] || refuse "bash 4 or later is needed, this is $BASH_VERSION"
did=$1 out=$4
[ -f cmd/imageverify/main.go ] || refuse "run it from the repository's root"
for tool in curl git go jq openssl tar xxd; do command -v "$tool" >/dev/null || refuse "missing tool: $tool"; done
case $(openssl version) in "OpenSSL "[3-9]*) ;; *) refuse "OpenSSL 3 or later is needed, this is $(openssl version)" ;; esac
[[ $did =~ ^did:web:[a-z0-9.-]+(:[A-Za-z0-9_-][A-Za-z0-9._-]*)*$ ]] || refuse "not a did:web this script reads: $did"
if ! commit=$(git rev-parse --verify HEAD) || ! changes=$(git status --porcelain --untracked-files=all); then refuse "git cannot say which commit this is"; fi
[ -z "$changes" ] || refuse "the tree has changes: commit them, or run on a clean tree"
case ${TMPDIR:-/} in /*) ;; *) refuse "TMPDIR is not an absolute path: $TMPDIR" ;; esac
work=$(mktemp -d) || refuse "no temporary directory"
trap 'rm -rf "$work"' EXIT
src=$work/src
mkdir "$src"
git -c core.autocrlf=false -c core.attributesFile=/dev/null archive "$commit" | tar -x -C "$src" || refuse "the files of commit $commit could not be read"
cmp -s "$0" "$src/docs/evidences/release-images-did-web-2026-12-17/verify.sh" || refuse "$0 is not the script of commit $commit"
manifest=$work/manifest.json signature=$work/manifest.sig # read once: what is verified is what is used
cp "$2" "$manifest" && cp "$3" "$signature" && [ -s "$manifest" ] && [ -s "$signature" ] || refuse "no manifest or no signature"
mkdir "$out" || refuse "name an out dir that does not exist, in a directory that does"
jq() { HOME=$work command jq "$@" 2>/dev/null; } # its errors quote what it reads
publish() { cp "$1" "$out/.verdict.new" && mv "$out/.verdict.new" "$out/verdict.txt"; }
echo "FAIL  the run did not reach its end" >"$work/first"
publish "$work/first"
pass() { echo "PASS  $1" | tee -a "$work/verdict"; }
# What a message quotes may come from the network: printable characters only.
stop() { printf 'FAIL  %s\n' "$1" | LC_ALL=C tr -cd '\n[:print:]' | tee -a "$work/verdict"; publish "$work/verdict"; exit 1; }
sha() { openssl dgst -sha256 -r "$1" | cut -d' ' -f1; }
started=$(date -u +%FT%TZ)

# resolve
location=${did#did:web:}
location=${location//://}
case $location in */*) url="https://$location/did.json" ;; *) url="https://$location/.well-known/did.json" ;; esac
code=$(curl -q -sS --max-time 20 --proto '=https' -o "$out/served.json" -w '%{http_code}' "$url") || stop "resolve: $url did not answer"
[ "$code" = 200 ] || stop "resolve: $url answers $code"
jq -es --arg did "$did" 'length == 1 and .[0].id == $did' "$out/served.json" >/dev/null 2>&1 || stop "resolve: the document at $url is not the one of $did"
pass "resolve: $did resolves at $url ($(wc -c <"$out/served.json" | tr -d ' ') bytes, sha256 $(sha "$out/served.json"))"

# key
hex() { # <base64url> -> hex
  local s=${1//-/+}
  s=${s//_//}
  while [ $((${#s} % 4)) -ne 0 ]; do s+='='; done
  printf '%s' "$s" | openssl base64 -d -A | xxd -p -c 256
}
jq -r --arg did "$did" '.assertionMethod as $use | .verificationMethod[]
  | select(.id as $id | $use | index($id))
  | [.type, .controller, .publicKeyJwk.kty, .publicKeyJwk.crv, .publicKeyJwk.x, (.publicKeyJwk.y // "-")] | @tsv' \
  "$out/served.json" >"$work/keys.tsv" || stop "key: the document's keys could not be read"
[ -s "$work/keys.tsv" ] || stop "key: the document has no assertion key"
: >"$out/resolved-key.pub"
args=() n=0
while IFS=$'\t' read -r type controller kty crv x y; do
  [ "$type" = JsonWebKey2020 ] && [ "$controller" = "$did" ] || stop "key: an assertion key of the document is not a JsonWebKey2020 of $did"
  [ "$kty/$crv" = EC/P-256 ] || stop "key: the document's key is not the EC P-256 an image signature is verified with"
  point="$(hex "$x")$(hex "$y")"
  [ ${#point} -eq 128 ] || stop "key: the key's point is not 64 bytes"
  n=$((n + 1))
  # SubjectPublicKeyInfo for id-ecPublicKey on prime256v1, uncompressed point; openssl refuses a
  # point that is not on the curve.
  printf '%s' "3059301306072a8648ce3d020106082a8648ce3d03010703420004$point" | xxd -r -p \
    | openssl pkey -pubin -inform DER -pubout >"$work/$n.pub" 2>/dev/null || stop "key: not a point of P-256"
  cat "$work/$n.pub" >>"$out/resolved-key.pub"
  args+=(-key "$work/$n.pub")
done <"$work/keys.tsv"
go run -C "$src" ./cmd/didweb -did "$location" "${args[@]}" >"$work/again.json" 2>"$work/didweb.err" || stop "key: cmd/didweb does not take the key back: $(tail -1 "$work/didweb.err")"
cmp -s "$work/again.json" "$out/served.json" || stop "key: cmd/didweb writes another document for the key read"
pass "key: $n EC P-256 assertion key read from the document; cmd/didweb writes the same document back, byte for byte"

# manifest: one of the resolved keys must verify it
openssl base64 -d -A <"$signature" >"$work/manifest.der"
signed=false
for k in $(seq 1 "$n"); do
  if openssl dgst -sha256 -verify "$work/$k.pub" -signature "$work/manifest.der" "$manifest" >/dev/null 2>&1; then signed=true; fi
done
[ "$signed" = true ] || stop "manifest: its signature does not verify under the resolved key"
jq -e --arg did "$did" --arg sha "$(sha "$out/served.json")" \
  '.trustAnchor == $did and ([.assets[] | select(.name == "did.json") | .sha256] == [$sha])' "$manifest" >/dev/null \
  || stop "manifest: it names another trust anchor or another did.json"
tag=$(jq -er '.tag | strings | select(. != "")' "$manifest") || stop "manifest: it names no release"
pass "manifest: the signature of $tag verifies under the resolved key, and the manifest names this DID and this document"

# images
jq -r '.images[] | .repository + "@" + .digest' "$manifest" >"$work/images" || stop "images: the manifest's list could not be read"
total=$(wc -l <"$work/images" | tr -d ' ')
[ "$total" -gt 0 ] || stop "images: the manifest lists none"
prefix=$(sed 's|/[^/]*$||' "$work/images" | sort -u)
[ "$(wc -l <<<"$prefix" | tr -d ' ')" = 1 ] || stop "images: they are not all under one repository"
while read -r image; do
  [[ $image =~ ^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9._-]+)+@sha256:[0-9a-f]{64}$ ]] || stop "images: not an image by digest: $image"
done <"$work/images"
go build -C "$src" -o "$work/imageverify" ./cmd/imageverify || stop "images: cmd/imageverify does not build"
# Fewer arguments than any system's limit; the list holds no space.
mapfile -t images <"$work/images"
# Its whole answer is compared, never counted line by line: a refusal may quote what the network said.
sed 's/^/verified  /' "$work/images" >"$work/expected"
"$work/imageverify" -key "$out/resolved-key.pub" -repository "$prefix" "${images[@]}" >"$out/images.txt" || stop "images: cmd/imageverify refuses some of the $total, see images.txt"
cmp -s "$work/expected" "$out/images.txt" || stop "images: cmd/imageverify's answer is not 'verified' for each of the $total images and nothing else"
pass "images: $total of $total verify with the resolved key (signature, SBOM, mock attestation, linux/amd64)"

# control: one read of the registry per image, two keys on the bytes it gave. A refusal names the registry
# and the reason, never an address the registry sent: that text is its sender's, and may hold a signed query.
registry=${prefix%%/*}
# A registry may send a blob's reader to its storage host, and no further than the one named here; the
# token is asked of the registry itself, and no redirect of that request is followed.
case $registry in ghcr.io) storage=pkg-containers.githubusercontent.com ;; *) storage="" ;; esac
get() { curl -q -sS -g --max-time 30 --proto '=https' "$@"; }
fetch() { # <repository> <path> <accept> <file>: sets status; anonymous, HTTPS only
  local url="https://$registry/v2/$1/$2" challenge realm service scope to
  status=$(get ${token:+-H "Authorization: Bearer $token"} -H "Accept: $3" -D "$work/headers" -o "$4" -w '%{http_code}' "$url") \
    || stop "control: $registry did not answer"
  if [ "$status" = 401 ] && [ -z "$token" ]; then
    challenge=$(tr -d '\r' <"$work/headers" | grep -i '^www-authenticate: bearer ' | tail -1) || stop "control: $registry asks for something else than a bearer token"
    realm=$(sed -n 's/.*realm="\([^"]*\)".*/\1/p' <<<"$challenge")
    service=$(sed -n 's/.*service="\([^"]*\)".*/\1/p' <<<"$challenge")
    scope=$(sed -n 's/.*scope="\([^"]*\)".*/\1/p' <<<"$challenge")
    on_host "$realm" "$registry" || stop "control: $registry names a token issuer that is not itself"
    token=$(get -G --data-urlencode "service=$service" --data-urlencode "scope=$scope" "$realm" | jq -er '.token // .access_token') \
      || stop "control: $registry gives no anonymous token for $1"
    [[ $token =~ ^[A-Za-z0-9._~+/=-]+$ ]] || stop "control: what $registry gives for $1 is not a token"
    fetch "$@"
    return
  fi
  case $status in 301 | 302 | 303 | 307 | 308) ;; *) return 0 ;; esac
  to=$(tr -d '\r' <"$work/headers" | sed -n 's/^[Ll][Oo][Cc][Aa][Tt][Ii][Oo][Nn]: *//p' | tail -1)
  if [ -z "$storage" ] || ! on_host "$to" "$storage"; then stop "control: $registry redirects to another address than one of its storage"; fi
  status=$(get -H "Accept: $3" -o "$4" -w '%{http_code}' "$to") || stop "control: the storage of $registry did not answer"
}
on_host() { # <url> <host>: an HTTPS URL of exactly that host, without user or port
  local rest=${1#https://}
  [ "$rest" != "$1" ] && [ "${rest%%[/?#]*}" = "$2" ] && [[ $1 =~ ^[[:graph:]]+$ ]]
}
answer() { # <public key> <signature> <payload>: what openssl says, in lower case; nothing on an error
  { openssl dgst -sha256 -verify "$1" -signature "$2" "$3" 2>/dev/null || true; } | tr '[:upper:]' '[:lower:]'
}
# The private half is dropped in the pipe.
openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null | openssl pkey -pubout >"$out/other-key.pub" 2>/dev/null
openssl pkey -pubin -in "$out/other-key.pub" -noout 2>/dev/null || stop "control: no other key could be made"
! grep -qxF "$(sed -n 2p "$out/other-key.pub")" "$out/resolved-key.pub" || stop "control: the other key is the resolved one"
: >"$out/signatures.jsonl"
for image in "${images[@]}"; do
  digest=${image#*@}
  repository=${image%@*}
  name=${repository#"$registry"/}
  token=""
  fetch "$name" "manifests/${digest/:/-}.sig" application/vnd.oci.image.manifest.v1+json "$work/sig.json"
  [ "$status" = 200 ] || stop "control: no signature is stored for $image (status $status)"
  jq -r '.layers[] | select(.mediaType == "application/vnd.dev.cosign.simplesigning.v1+json")
    | [.digest, .annotations["dev.cosignproject.cosign/signature"] // "-"] | @tsv' "$work/sig.json" >"$work/layers.tsv" \
    || stop "control: the signature manifest of $image could not be read"
  found=false
  while IFS=$'\t' read -r layer value <&3; do
    [[ $layer =~ ^sha256:[0-9a-f]{64}$ ]] || stop "control: the signature manifest of $image names no payload by digest"
    fetch "$name" "blobs/$layer" '*/*' "$work/payload"
    [ "$status" = 200 ] || stop "control: the payload $layer of $image is not there (status $status)"
    [ "sha256:$(sha "$work/payload")" = "$layer" ] || stop "control: the payload of $image is not the one its signature manifest names"
    openssl base64 -d -A <<<"$value" >"$work/signature" 2>/dev/null || continue
    with_resolved=""
    for k in $(seq 1 "$n"); do
      with_resolved=$(answer "$work/$k.pub" "$work/signature" "$work/payload")
      [ "$with_resolved" != "verified ok" ] || break
    done
    [ "$with_resolved" = "verified ok" ] || continue
    # It is kept in signatures.jsonl, through one argument of a program: 64 KiB fit in any system's limit.
    [ "$(wc -c <"$work/payload")" -le 65536 ] || stop "control: the signed payload of $image is larger than 64 KiB"
    jq -e --arg digest "$digest" --arg repository "$repository" '.critical | .type == "cosign container image signature"
      and .image["docker-manifest-digest"] == $digest and .identity["docker-reference"] == $repository' "$work/payload" >/dev/null || continue
    found=true
    break
  done 3<"$work/layers.tsv"
  [ "$found" = true ] || stop "control: no stored signature of $image verifies with the resolved key"
  with_other=$(answer "$out/other-key.pub" "$work/signature" "$work/payload")
  [ "$with_other" = "verification failure" ] || stop "control: with another key openssl answers '${with_other:-an error}' for $image, not a refusal"
  jq -cn --arg image "$image" --arg signature "$value" --arg payload "$(openssl base64 -A -in "$work/payload")" \
    --arg resolved "$with_resolved" --arg other "$with_other" \
    '{image: $image, signature: $signature, payload: $payload, resolvedKey: $resolved, otherKey: $other}' >>"$out/signatures.jsonl"
done
[ "$(wc -l <"$out/signatures.jsonl" | tr -d ' ')" = "$total" ] || stop "control: signatures.jsonl does not hold every image"
pass "control: $total of $total signatures, each read once, verify with the resolved key and are refused with a key made for the run"
sed 's/.*/REFUSED   &: ADM-UNSIGNED: no valid signature by a trusted key for &/' "$work/images" >"$work/expected"
"$work/imageverify" -key "$out/other-key.pub" -repository "$prefix" "${images[@]}" >"$out/control-other-key.txt" && code=0 || code=$?
[ "$code" = 1 ] || stop "control: cmd/imageverify, given the other key, ends with exit status $code, not the 1 of a refusal"
cmp -s "$work/expected" "$out/control-other-key.txt" || stop "control: cmd/imageverify's answer with the other key is not ADM-UNSIGNED for each of the $total images and nothing else"
pass "control: cmd/imageverify, given that other key, answers ADM-UNSIGNED for $total of $total and exits 1"

jq -n --arg did "$did" --arg url "$url" --arg tag "$tag" --arg manifest "$(sha "$manifest")" \
  --arg commit "$commit" --arg started "$started" --arg finished "$(date -u +%FT%TZ)" \
  --arg go "$(go version "$work/imageverify" | sed 's/.*: //')" --arg openssl "$(openssl version | cut -d' ' -f1-2)" --arg machine "$(uname -sm)" --argjson images "$total" \
  '{did: $did, url: $url, release: $tag, manifestSha256: $manifest, images: $images, commit: $commit,
    startedAt: $started, finishedAt: $finished, machine: $machine, go: $go, openssl: $openssl, registryCredentials: false}' >"$out/environment.json"
publish "$work/verdict"
exit 0
}
