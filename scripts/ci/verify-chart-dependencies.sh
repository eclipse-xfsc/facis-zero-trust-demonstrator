#!/usr/bin/env bash
# Checks the dependency archives of a chart against the sha256 digests committed with it.
#
#   scripts/ci/verify-chart-dependencies.sh <chart-dir> [<archives-dir>]
#
# A chart with dependencies commits, next to its Chart.lock, a file dependencies.sha256 with one
# line per archive Helm builds into charts/ ("<sha256>  <archive>.tgz", the sha256sum format). The
# digest in Chart.lock covers the list of dependencies, not the archives' contents, so a repository
# that serves different bytes for the same version would pass `helm dependency build`; this check
# refuses it, as the zone installer refuses a SPIRE or Istio download that does not match its pinned
# digest. <archives-dir> is where the archives were built (default <chart-dir>/charts). Passes only
# when it holds exactly the archives listed, each a regular file with its committed digest, and
# nothing else: Helm also loads an unpacked chart directory (or a symbolic link) found in charts/,
# so any other entry, hidden ones included, is refused as unpinned.
#
# A dependency the chart takes from this repository (repository: file://<dir>) is packaged by Helm on
# every build, with that build's timestamps, so its archive has no stable digest and is not listed in
# dependencies.sha256. It is pinned by the reviewed tree instead: its archive <name>-<version>.tgz
# must unpack to exactly the files of <dir>, each byte for byte, except Chart.yaml, which Helm writes
# back from its parsed form and must parse to the same document (needs python3 with PyYAML). Used by
# scripts/ci/check-charts.sh, scripts/install-zone/install.sh and scripts/secrets/baseline.sh after
# every `helm dependency build`, before the chart is rendered or installed.
set -euo pipefail

chart=${1:?usage: verify-chart-dependencies.sh <chart-dir> [<archives-dir>]}
archives=${2:-$chart/charts}
pins=$chart/dependencies.sha256

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
fail() { echo "verify-chart-dependencies: $chart: $*" >&2; exit 1; }

# local_archives: "<archive> <source dir>" for each file:// dependency of the chart.
local_archives() {
  grep -Eq '^[[:space:]]*repository:[[:space:]]*["'"'"']?file://' "$chart/Chart.yaml" || return 0
  python3 - "$chart" <<'PY'
import os, sys, yaml
chart = sys.argv[1]
for d in (yaml.safe_load(open(os.path.join(chart, "Chart.yaml"))) or {}).get("dependencies") or []:
    repo = str(d.get("repository") or "")
    if repo.startswith("file://"):
        print(f"{d['name']}-{d['version']}.tgz", os.path.normpath(os.path.join(chart, repo[len("file://"):])))
PY
}

# same_tree <unpacked> <source>: the same files, byte for byte; Chart.yaml as the same document.
same_tree() {
  python3 - "$1" "$2" <<'PY'
import filecmp, os, sys, yaml
got, want = sys.argv[1], sys.argv[2]
def files(root):
    return {os.path.relpath(os.path.join(d, f), root) for d, _, fs in os.walk(root) for f in fs}
g, w = files(got), files(want)
bad = [f"{f}: not in the source" for f in sorted(g - w)] + [f"{f}: not in the archive" for f in sorted(w - g)]
for f in sorted(g & w):
    a, b = os.path.join(got, f), os.path.join(want, f)
    same = (yaml.safe_load(open(a)) == yaml.safe_load(open(b))) if f == "Chart.yaml" else filecmp.cmp(a, b, shallow=False)
    if not same:
        bad.append(f"{f}: differs from the source")
if bad:
    sys.exit("; ".join(bad))
PY
}

locals=$(local_archives) || fail "could not read the file:// dependencies of Chart.yaml"
listed=0
if [ -n "$locals" ]; then
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  while read -r name src; do
    if [ ! -f "$archives/$name" ] || [ -L "$archives/$name" ]; then fail "$name was not built into $archives as a regular file"; fi
    mkdir "$tmp/$name"
    tar -xzf "$archives/$name" -C "$tmp/$name" || fail "$name does not unpack"
    set -- "$tmp/$name"/*
    [ $# -eq 1 ] && [ -d "$1" ] || fail "$name does not unpack to one chart directory"
    diff=$(same_tree "$1" "$src" 2>&1) || fail "$name is not the chart in ${src#"$chart"/}: $diff"
    listed=$((listed + 1))
  done <<<"$locals"
fi

[ -f "$pins" ] || fail "no dependencies.sha256: the dependency archives have no committed digest"
while read -r want name; do
  case "$want" in ''|'#'*) continue ;; esac
  [[ "$want" =~ ^[0-9a-f]{64}$ ]] || fail "dependencies.sha256: '$want' is not a sha256 digest"
  [[ "$name" =~ ^[A-Za-z0-9._-]+\.tgz$ ]] || fail "dependencies.sha256: '$name' is not an archive name"
  if [ ! -f "$archives/$name" ] || [ -L "$archives/$name" ]; then fail "$name was not built into $archives as a regular file"; fi
  have=$(sha256 "$archives/$name")
  [ "$have" = "$want" ] || fail "$name has digest $have, not the committed $want"
  listed=$((listed + 1))
done <"$pins"
[ "$listed" -gt 0 ] || fail "dependencies.sha256 lists no archive"
shopt -s nullglob dotglob
for built in "$archives"/*; do
  awk -v n="${built##*/}" '$2 == n { found = 1 } END { exit !found }' "$pins" \
    || awk -v n="${built##*/}" '$1 == n { found = 1 } END { exit !found }' <<<"$locals" \
    || fail "${built##*/} is in $archives but is not an archive with a committed digest or a file:// dependency (Helm would load it as a dependency)"
done
echo "dependency archives match dependencies.sha256 and the repository's charts ($listed)"
