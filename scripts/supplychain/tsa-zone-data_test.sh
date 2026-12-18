#!/usr/bin/env bash
# Cases for tsa-zone-data.sh, in a repository made for the test: only the committed file of a known zone
# reaches the bundle, and a path, an uncommitted file, a link or another shape is refused.
#
#   scripts/supplychain/tsa-zone-data_test.sh
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0
ok() { echo "ok    $1"; }
bad() { echo "FAIL  $1"; failures=$((failures + 1)); }
run() { (cd "$work/repo" && "$here/tsa-zone-data.sh" "$1" "$work/out") 2>"$work/err"; }
refused() { # name zone reason
  local got
  if got="$(run "$2")"; then bad "$1 (accepted: '$got')"
  elif [ -n "$got" ]; then bad "$1 (printed '$got')"
  elif grep -q -- "$3" "$work/err"; then ok "$1"; else bad "$1 (not for '$3': $(cat "$work/err"))"; fi
}
commit() { git -C "$work/repo" add -A && git -C "$work/repo" -c user.name=t -c user.email=t@example.org commit -qm "$1"; }

git init -q "$work/repo"
mkdir -p "$work/repo/policies/tsa/zones"
printf '{"config": {"host": "reviewed"}}' > "$work/repo/policies/tsa/zones/zone-a.json"
commit first

if [ -z "$(run none)" ]; then ok "none keeps the policy directory's own data"; else bad "none keeps the policy directory's own data"; fi
if file="$(run zone-a)" && [ "$(jq -r .config.host "$file")" = reviewed ]; then ok "a zone's committed file is taken"
else bad "a zone's committed file is taken"; fi
printf '{"config": {"host": "edited"}}' > "$work/repo/policies/tsa/zones/zone-a.json"
if file="$(run zone-a)" && [ "$(jq -r .config.host "$file")" = reviewed ]; then ok "a change that is not committed does not reach the bundle"
else bad "a change that is not committed does not reach the bundle"; fi

printf '{"auths": {"registry.example": {"auth": "c2VjcmV0"}}}' > "$work/config.json"
refused "a path is refused" "$work/config.json" "is not a zone"
refused "a path that climbs out of the directory is refused" "../../../../config" "is not a zone"
refused "a zone that does not exist is refused" zone-c "is not a zone"
refused "an empty name is refused" "" "is not a zone"
refused "a zone without a committed file is refused" zone-b "is not a plain file"
cp "$work/config.json" "$work/repo/policies/tsa/zones/zone-b.json"
refused "a file that is not committed is refused" zone-b "is not a plain file"
commit "credentials under a zone's name"
refused "a committed file of another shape is refused" zone-b "must hold one object"
printf '{"config": {}, "auths": {}}' > "$work/repo/policies/tsa/zones/zone-b.json"; commit "a field beside config"
refused "a field beside config is refused" zone-b "must hold one object"
rm "$work/repo/policies/tsa/zones/zone-b.json"; ln -s "$work/config.json" "$work/repo/policies/tsa/zones/zone-b.json"; commit link
refused "a link is refused" zone-b "is not a plain file"
[ "$failures" -eq 0 ] || { echo "$failures case(s) failed"; exit 1; }
