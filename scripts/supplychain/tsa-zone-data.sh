#!/usr/bin/env bash
# The zone data a published TSA bundle may carry: the file of that zone at this commit,
# policies/tsa/zones/<zone>.json, and nothing else. Every field of that file ends up in a bundle that is
# signed and public, so the publishing workflow takes a zone's name, never a path: a path could name a
# file of the runner, such as the registry login it has just written.
#
#   scripts/supplychain/tsa-zone-data.sh <none|zone-a|zone-b> <out dir>
#
# Prints the copy it wrote under <out dir>, or nothing for "none" (the policy directory's own data.json).
# The copy is read from the commit, not from the working tree.
set -euo pipefail

[ $# -eq 2 ] || { echo "usage: $0 <none|zone-a|zone-b> <out dir>" >&2; exit 2; }
zone="$1" out="$2"
refuse() { echo "::error::$1 - nothing is published" >&2; exit 1; }
case "$zone" in
  none) exit 0 ;;
  zone-a | zone-b) ;;
  *) refuse "'$zone' is not a zone's name (none, zone-a, zone-b)" ;;
esac
file="policies/tsa/zones/$zone.json"
[ "$(git ls-tree HEAD -- "$file" | cut -d' ' -f1)" = 100644 ] || refuse "$file is not a plain file of this commit"
mkdir -p "$out"
git show "HEAD:$file" > "$out/$zone.json"
# The only shape a zone's data has (docs/tsa-policy.md): one object, config. The publisher adds bundle.
jq -e 'type == "object" and keys == ["config"] and (.config | type == "object")' "$out/$zone.json" >/dev/null 2>&1 \
  || refuse "$file must hold one object, config, and nothing beside it"
echo "$out/$zone.json"
