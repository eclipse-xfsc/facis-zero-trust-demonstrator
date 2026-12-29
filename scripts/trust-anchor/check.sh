#!/usr/bin/env bash
# The check of the image-signing trust anchor (docs/ci-cd.md, Trust anchor): the release's did.json is
# what the anchor's DID resolves to, and TRAIN names that DID. Four stages, each on its own evidence:
#
#   served  (always)      the document at the URL the DID resolves to (W3C did:web) answers 200 as
#                         JSON, on an entry that itself refuses a TLS 1.2 handshake (its alert, not
#                         a lost connection), and is the release's did.json byte for byte
#   key     (--key)       the release's did.json is exactly what cmd/didweb writes for that public key
#                         at that place: the key the release's signatures verify under, no other
#   release (--manifest)  the release manifest names this DID as trustAnchor and this file's sha256 as
#                         its did.json asset
#   linked  (--tcr)       a TRAIN resolver that walks the framework's chain from every --pointer
#                         (_scheme._trust.<pointer>, the framework's DID, its trust-list credential)
#                         answers for exactly those pointers, reports no error and no unverified
#                         credential anywhere in its answer, and finds the DID as an active service
#                         in the trust list of every framework the pointers lead to, each
#                         active entry for the DID, whatever its service name, with the
#                         document's URL as its ServiceSupplyPoint. An answer that
#                         is right for one pointer and wrong for another fails, as it does in the
#                         connector's own reader (internal/trainresolve). The resolver does not
#                         look at a credential's dates: the check reads each trust-list credential
#                         at the vcUri the answer names, and one that cannot be read, carries no
#                         expirationDate or has passed it fails the link
#
# The resolver does not read the anchor's own document (it resolves the framework's DID, not an
# entry's): `linked` proves that the framework vouches for the DID, `served` that the DID's document is
# the release's. Run `served` before the DID enters the trust list and `linked` after: an entry merged
# first is published with no document behind it, and nothing on the publishing side notices.
#
#   scripts/trust-anchor/check.sh --did-json <the release's did.json> [--key <PEM public key>]...
#       [--manifest <release-manifest.json>] [--tcr <resolver URL> --pointer <domain>...
#       [--require-did-verified] [--service-name <name>]] [--out <dir>]
#
# --require-did-verified also wants the resolver to have verified each framework's DID configuration.
# --service-name wants the entry to carry that service name (release-signing): the same DID listed as
# another kind of service, a connector's for one, fails.
#
# Environment: WAIT (seconds to keep asking for the served document, default 0: a new document
# reaches the entry's pod with the kubelet's next sync, not at once); CACERT (a CA file for the entry,
# instead of the system's roots) and CONNECT_TO (curl's --connect-to, HOST:PORT:ADDRESS:PORT), both for
# an entry that is not on public DNS under a public certificate (kind); both also hold for the reads
# of the trust-list credentials.
# Writes into --out, when given: verdict.txt, served.json and served.headers (the last answer),
# resolve.json (the resolver's answer), credentials.txt (one line for each trust-list credential
# asked for: its framework, its vcUri, the status, and its expirationDate or why it does not
# count), environment.json (which also says whether the entry was
# reached by its public name and trusted through the system's roots). Needs curl and jq; go for --key.
# Exit status: the number of failed checks; 64 for a bad argument.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

usage() { echo "check: $1" >&2; exit 64; }
doc="" manifest="" tcr="" out="" require_did=false service_name=""
keys=() pointers=()
while [ $# -gt 0 ]; do
  case $1 in
    --require-did-verified) require_did=true; shift; continue ;;
    --did-json | --key | --manifest | --tcr | --pointer | --service-name | --out) [ $# -ge 2 ] || usage "$1 needs a value" ;;
    *) usage "unknown argument $1" ;;
  esac
  case $1 in
    --did-json) doc=$2 ;;
    --key) keys+=("$2") ;;
    --manifest) manifest=$2 ;;
    --tcr) tcr=$2 ;;
    --pointer) pointers+=("$2") ;;
    --service-name) service_name=$2 ;;
    --out) out=$2 ;;
  esac
  shift 2
done
[ -n "$doc" ] || usage '--did-json <the release'"'"'s did.json> is required'
[ -f "$doc" ] || usage "no file $doc"
[ -z "$manifest" ] || [ -f "$manifest" ] || usage "no file $manifest"
for k in ${keys[@]+"${keys[@]}"}; do [ -f "$k" ] || usage "no key file $k"; done
if [ -n "$tcr" ]; then
  [ ${#pointers[@]} -gt 0 ] || usage '--tcr needs at least one --pointer <domain>, where the chain starts'
elif [ ${#pointers[@]} -gt 0 ] || [ "$require_did" = true ] || [ -n "$service_name" ]; then
  usage '--pointer, --require-did-verified and --service-name go with --tcr <resolver URL>'
fi
for tool in curl jq; do command -v "$tool" >/dev/null || usage "missing tool: $tool"; done
wait_s=${WAIT:-0}
[[ $wait_s =~ ^[0-9]+$ ]] || usage "WAIT is a number of seconds"

sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

# The DID and where a did:web resolver reads its document: did:web:<host>[%3A<port>][:<segment>...],
# at https://<host>[:<port>]/<segments>/did.json, or /.well-known/did.json without segments.
did=$(jq -er 'select(type == "object") | .id | select(type == "string")' "$doc" 2>/dev/null) \
  || usage "$doc is not a JSON document with an id"
[[ $did == did:web:* && $did != *: ]] || usage "$doc is the document of $did, not of a did:web"
jq -e '.verificationMethod | type == "array" and length > 0' "$doc" >/dev/null \
  || usage "$doc names no verification method"
IFS=: read -r -a segments <<<"${did#did:web:}"
host=${segments[0]//%3[Aa]/:}
[[ $host =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]+)?$ ]] || usage "the host of $did is not a host[:port]"
location=$host
url_path=/.well-known
if [ ${#segments[@]} -gt 1 ]; then
  url_path=""
  for s in "${segments[@]:1}"; do
    [[ $s =~ ^[A-Za-z0-9_-][A-Za-z0-9._-]*$ ]] || usage "a path segment of $did is not allowed"
    url_path+="/$s"
  done
  location+=$url_path
fi
url="https://$host$url_path/did.json"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
[ -z "$out" ] || { mkdir -p "$out"; : >"$out/verdict.txt"; rm -f "$out/credentials.txt"; }
failures=0
pass() { echo "PASS  $1"; [ -z "$out" ] || echo "PASS  $1" >>"$out/verdict.txt"; }
fail() { echo "FAIL  $1"; [ -z "$out" ] || echo "FAIL  $1" >>"$out/verdict.txt"; failures=$((failures + 1)); }

# ---- served -----------------------------------------------------------------------------------
# No redirect is followed: the document is served at the URL itself or not at all.
reach=(-sS --max-time 20 --proto '=https')
[ -z "${CACERT:-}" ] || reach+=(--cacert "$CACERT")
[ -z "${CONNECT_TO:-}" ] || reach+=(--connect-to "$CONNECT_TO")
curl_args=("${reach[@]}" -o "$work/served.json" -D "$work/served.headers" -w '%{http_code}\n%{content_type}')
want_sha=$(sha "$doc")
deadline=$(($(date +%s) + wait_s))
while :; do
  : >"$work/served.json"; : >"$work/served.headers"
  answer=$(curl "${curl_args[@]}" "$url" 2>"$work/curl.err") || answer=$'000\n\n'
  code=$(sed -n 1p <<<"$answer"); ctype=$(sed -n 2p <<<"$answer")
  if [ "$code" = 200 ] && cmp -s "$work/served.json" "$doc"; then break; fi
  [ "$(date +%s)" -lt "$deadline" ] || break
  sleep 3
done
if [ -n "$out" ]; then cp "$work/served.json" "$out/served.json"; cp "$work/served.headers" "$out/served.headers"; fi
if [ "$code" = 200 ] && [[ $ctype == application/json* || $ctype == application/did+json* || $ctype == application/did+ld+json* ]]; then
  pass "served: $url answers 200 as $ctype"
else
  fail "served: $url answers 200 as JSON: status $code, content type '${ctype}'$(sed 's/^/, /' "$work/curl.err" | tr '\n' ' ' | cut -c1-200)"
fi
# TLS 1.3 only: the same request offered at most TLS 1.2 must be refused by the entry itself, which
# curl reports as exit 35 with the server's protocol-version alert. A connection that is refused, lost
# or cut during the handshake, or a timeout, says nothing about TLS and is not taken for a refusal (a
# cut handshake is exit 35 as well: the alert is what tells them apart). (Not every curl can demand
# TLS 1.3; every curl can refuse to go above 1.2.)
tls12=$(curl "${reach[@]}" --tls-max 1.2 -o /dev/null -w '%{http_code}' "$url" 2>"$work/tls12.err") && tls12_rc=0 || tls12_rc=$?
if [ "$code" != 000 ] && [ "$tls12_rc" = 35 ] && [ "$tls12" = 000 ] && grep -qi 'alert protocol version' "$work/tls12.err"; then
  pass "served: the entry refuses a TLS 1.2 handshake with its protocol-version alert (curl exit $tls12_rc), so the answer came over TLS 1.3"
else
  fail "served: the entry refuses a TLS 1.2 handshake with its protocol-version alert: with TLS 1.2 at most, status $tls12, curl exit $tls12_rc$(sed 's/^curl: ([0-9]*) /, /' "$work/tls12.err" | tr '\n' ' ' | cut -c1-160); without the limit, status $code"
fi
got_sha=$(sha "$work/served.json")
if cmp -s "$work/served.json" "$doc"; then
  pass "served: the answer is the release's did.json byte for byte ($(wc -c <"$doc" | tr -d ' ') bytes, sha256 $want_sha), the document of $did"
else
  fail "served: the answer is the release's did.json byte for byte: served $(wc -c <"$work/served.json" | tr -d ' ') bytes, sha256 $got_sha, id '$(jq -r '.id? // empty' "$work/served.json" 2>/dev/null | cut -c1-120)'; the release's $(wc -c <"$doc" | tr -d ' ') bytes, sha256 $want_sha"
fi

# ---- key --------------------------------------------------------------------------------------
if [ ${#keys[@]} -gt 0 ]; then
  if ! command -v go >/dev/null; then
    fail "key: the release's did.json is what cmd/didweb writes for ${keys[*]}: go is not installed"
  else
    key_args=()
    for k in "${keys[@]}"; do key_args+=(-key "$(cd "$(dirname "$k")" && pwd)/$(basename "$k")"); done
    if (cd "$root" && go run ./cmd/didweb -did "$location" "${key_args[@]}") >"$work/regenerated.json" 2>"$work/didweb.err" \
        && cmp -s "$work/regenerated.json" "$doc"; then
      pass "key: the release's did.json is what cmd/didweb writes for ${keys[*]} at $location ($(jq -r '[.verificationMethod[].id | split("#")[1]] | join(", ")' "$doc"))"
    else
      fail "key: the release's did.json is what cmd/didweb writes for ${keys[*]} at $location: $(if [ -s "$work/regenerated.json" ]; then echo "another document (sha256 $(sha "$work/regenerated.json"), keys $(jq -r '[.verificationMethod[].id | split("#")[1]] | join(", ")' "$work/regenerated.json"))"; else tr '\n' ' ' <"$work/didweb.err" | cut -c1-200; fi)"
    fi
  fi
fi

# ---- release ----------------------------------------------------------------------------------
if [ -n "$manifest" ]; then
  if jq -e --arg did "$did" --arg sha "$want_sha" \
      '.trustAnchor == $did and ([.assets[]? | select(.name == "did.json") | .sha256] == [$sha])' "$manifest" >/dev/null 2>&1; then
    pass "release: $(jq -r '.tag // "the manifest"' "$manifest") names $did as its trust anchor and this did.json as its asset"
  else
    fail "release: the manifest names $did as its trust anchor and this did.json as its asset: trustAnchor $(jq -c '.trustAnchor' "$manifest" 2>/dev/null), did.json asset sha256 $(jq -c '[.assets[]? | select(.name == "did.json") | .sha256]' "$manifest" 2>/dev/null)"
  fi
fi

# ---- linked -----------------------------------------------------------------------------------
# The whole answer is judged, as internal/trainresolve judges it: one error, one credential the
# resolver did not verify or one pointer it did not follow fails the link, wherever the DID is found.
if [ -n "$tcr" ]; then
  body=$(jq -cn --arg issuer "$did" '{issuer: $issuer, trustSchemePointers: $ARGS.positional}' --args "${pointers[@]}")
  code=$(curl -sS --max-time 90 -o "$work/resolve.json" -w '%{http_code}' -H 'Content-Type: application/json' \
    -d "$body" "${tcr%/}/tcr/v1/resolve" 2>"$work/tcr.err") || code=000
  [ -z "$out" ] || cp "$work/resolve.json" "$out/resolve.json" 2>/dev/null || true
  if [ "$code" != 200 ] || ! jq -e 'type == "object"' "$work/resolve.json" >/dev/null 2>&1; then
    fail "linked: the resolver answers for $did from ${pointers[*]}: status $code $(tr '\n' ' ' <"$work/tcr.err" | cut -c1-200)"
  else
    if jq -e '([.trustSchemePointers[]?.pointer] | sort) == ($ARGS.positional | sort)
        and all(.trustSchemePointers[]; .error == null and (.dids | type == "array" and length > 0))' \
        "$work/resolve.json" --args "${pointers[@]}" >/dev/null; then
      pass "linked: every pointer asked leads to a trust framework ($(jq -r '[.trustSchemePointers[] | "\(.pointer) -> \(.dids | join(" "))"] | join("; ")' "$work/resolve.json"))"
    else
      fail "linked: every pointer asked leads to a trust framework: asked ${pointers[*]}, answered $(jq -c '[.trustSchemePointers[]? | {pointer, dids, error}]' "$work/resolve.json" | cut -c1-300)"
    fi
    # What is wrong with the answer, one line each; none means the link holds.
    jq -r --arg did "$did" --arg url "$url" --arg name "$service_name" --argjson requireDid "$require_did" '
      def services: [.trustList.TSPServices.TSPService[]? | select(.ServiceTypeIdentifier == $did)];
      def counted: services[] | select(.ServiceCurrentStatus == "active" and ($name == "" or .ServiceName == $name));
      def linked: any(counted; true);
      ([.trustSchemePointers[]?.dids[]?] | unique) as $frameworks
      | (.resolvedResults // []) as $results
      | ($frameworks[] | select(. as $f | all($results[]; .did != $f)) | "no result for the framework \(.)"),
        ($results[]
         | (select(.error != null) | "the resolver reports an error for \(.did)"),
           (select((.resolvedDoc.endpoints // []) | length == 0) | "no trust-list endpoint for \(.did)"),
           (select($requireDid and .resolvedDoc.didVerified != true) | "the DID configuration of \(.did) was not verified"),
           (.did as $f | .resolvedDoc.endpoints[]? | select(.vcVerified != true) | "the trust-list credential of \($f) at \(.vcUri) was not verified"),
           (.did as $f | .resolvedDoc.endpoints[]? | services[] | select(.ServiceCurrentStatus == "active")
            | .AdditionalServiceInformation.ServiceSupplyPoint | select(. != $url)
            | "the entry in the trust list of \($f) gives \(tojson) as its ServiceSupplyPoint, not the document\u0027s URL \($url)"),
           (select(.did as $f | $frameworks | index($f))
            | select([.resolvedDoc.endpoints[]? | select(.vcVerified == true) | linked] | any | not)
            | "the trust list of \(.did) does not name it as an active service\(if $name == "" then "" else " " + $name end) (found: \([.resolvedDoc.endpoints[]? | services[] | "\(.ServiceName) \(.ServiceCurrentStatus)"] | if length == 0 then "no entry" else join(", ") end))"))' \
      "$work/resolve.json" >"$work/link.wrong" 2>"$work/link.err" || echo "the resolver's answer could not be read: $(head -1 "$work/link.err")" >>"$work/link.wrong"
    [ "$(jq '[.trustSchemePointers[]?.dids[]?] | length' "$work/resolve.json" 2>/dev/null || echo 0)" != 0 ] || echo 'the pointers lead to no framework' >>"$work/link.wrong"
    # Each trust-list credential, read where the answer says it is: the resolver verifies its proof and
    # the list's hash and does not look at its dates, so a list whose credential has expired is still
    # vcVerified. No redirect is followed and the address is taken as written (no curl globbing). A date
    # is read as RFC 3339, with Z or a numeric offset, and must be a date of the calendar. The body must
    # be one JSON document. An answer whose endpoints cannot be listed, or that leads to no credential
    # read at all, fails: no credential read is never taken for every credential valid.
    : >"$work/credentials.txt"
    jq -r '[.resolvedResults[]? | (.did | if type == "string" and . != "" then . else tojson end) as $f
            | .resolvedDoc.endpoints[]? | [$f, (.vcUri | if type == "string" then . else "" end)]] | unique | .[] | @tsv' \
      "$work/resolve.json" >"$work/credentials.tsv" 2>/dev/null \
      || { : >"$work/credentials.tsv"; echo "the endpoints of the resolver's answer could not be listed" >>"$work/link.wrong"; }
    [ -s "$work/credentials.tsv" ] || echo 'the answer names no trust-list credential to read' >>"$work/link.wrong"
    while IFS=$'\t' read -r framework vc_uri; do
      if [[ ! $vc_uri =~ ^[Hh][Tt][Tt][Pp][Ss]?://[^[:space:]]+$ ]]; then
        echo "the trust-list credential of $framework has no address to be read at (vcUri '$(cut -c1-120 <<<"$vc_uri")')" >>"$work/link.wrong"
        continue
      fi
      vc_args=(-sS -g --max-time 20 --proto '=http,https')
      [ -z "${CACERT:-}" ] || vc_args+=(--cacert "$CACERT")
      [ -z "${CONNECT_TO:-}" ] || vc_args+=(--connect-to "$CONNECT_TO")
      : >"$work/credential.json"
      vc_code=$(curl "${vc_args[@]}" -o "$work/credential.json" -w '%{http_code}' "$vc_uri" 2>"$work/credential.err") || vc_code=000
      verdict=$(jq -rs 'def instant: (capture("\\A(?<d>[0-9]{4}-[0-9]{2}-[0-9]{2})[Tt](?<t>[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\\.[0-9]+)?(?<z>[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])\\z")
            | (.d + "T" + .t + "Z") as $utc | ($utc | fromdateiso8601) as $base
            | if ($base | todate) != $utc then error("not a date of the calendar") else . end
            | $base - (if (.z | ascii_downcase) == "z" then 0
                 else ((.z[1:3] | tonumber) * 3600 + (.z[4:6] | tonumber) * 60) * (if .z[0:1] == "-" then -1 else 1 end) end));
          if length != 1 then "unreadable\tis not one JSON document (\(length))" else .[0]
          | if type != "object" then "unreadable\tis not a JSON object"
          elif (.expirationDate | type) != "string" then "undated\tcarries no expirationDate"
          else .expirationDate as $e | ([$e | try instant catch empty] | first) as $at
            | if $at == null then "undated\tcarries an expirationDate that is not a date (\($e | .[0:60] | tojson))"
              elif $at <= now then "expired\texpired at \($e)"
              else "valid\t\($e)" end
          end end' "$work/credential.json" 2>/dev/null) || verdict=$'unreadable\tis not JSON'
      [ "$vc_code" = 200 ] || verdict=$'unreadable\t'"could not be read (status $vc_code$(sed 's/^curl: ([0-9]*) /, /' "$work/credential.err" | tr '\n' ' ' | cut -c1-120))"
      printf '%s\t%s\t%s\t%s\n' "$framework" "$vc_uri" "$vc_code" "${verdict#*$'\t'}" >>"$work/credentials.txt"
      [ "${verdict%%$'\t'*}" = valid ] || echo "the trust-list credential of $framework at $vc_uri ${verdict#*$'\t'}" >>"$work/link.wrong"
    done <"$work/credentials.tsv"
    [ -z "$out" ] || cp "$work/credentials.txt" "$out/credentials.txt"
    what="linked: $did is an active service${service_name:+ $service_name} in the verified trust list of every framework the pointers lead to, each entry with the document's URL as its supply point and each list's credential within its validity$([ "$require_did" = false ] || echo ', each under a verified DID configuration')"
    if [ ! -s "$work/link.wrong" ]; then
      pass "$what ($(jq -r --arg did "$did" '[.resolvedResults[] | . as $r | .resolvedDoc.endpoints[] | select(.trustList != null)
        | (.trustList.TSPServices.TSPService[] | select(.ServiceTypeIdentifier == $did and .ServiceCurrentStatus == "active") | .ServiceName) as $n
        | "entry \(.trustList.UUID) of \($r.did), service \($n), vcVerified \(.vcVerified), didVerified \($r.resolvedDoc.didVerified)"] | unique | join("; ")' "$work/resolve.json"); credentials valid until $(cut -f4 "$work/credentials.txt" | sort -u | tr '\n' ' ' | sed 's/ $//; s/ /, /g'))"
    else
      fail "$what: $(tr '\n' ';' <"$work/link.wrong" | sed 's/;$//; s/;/; /g' | cut -c1-600)"
    fi
  fi
fi

if [ -n "$out" ]; then
  jq -n --arg did "$did" --arg url "$url" --arg sha "$want_sha" --arg tcr "$tcr" --arg commit "$(git -C "$root" rev-parse HEAD 2>/dev/null || true)" \
    --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --argjson failures "$failures" \
    --arg connect "${CONNECT_TO:-}" --arg cacert "${CACERT:-}" \
    '{did: $did, url: $url, releaseDocumentSha256: $sha, resolver: (if $tcr == "" then null else $tcr end),
      pointers: $ARGS.positional, commit: $commit, finishedAt: $at, failures: $failures,
      reached: {publicName: ($connect == ""), connectTo: (if $connect == "" then null else $connect end),
                systemRoots: ($cacert == "")}}' \
    --args ${pointers[@]+"${pointers[@]}"} >"$out/environment.json"
  echo "$failures check(s) failed" >>"$out/verdict.txt"
fi
echo "$failures check(s) failed"
exit "$failures"
