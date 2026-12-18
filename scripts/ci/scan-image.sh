#!/usr/bin/env bash
# The image scan gate of CI's "Image build and scan" job: Trivy fails the image on any HIGH or
# CRITICAL finding, except in the paths a time-boxed, documented exception names. An expired
# exception fails the image before the scan, and so does one without a valid expiry date: an
# exception never stays open by omission. scripts/verify-pipeline-gates/verify.sh makes it refuse.
#
#   scripts/ci/scan-image.sh <build directory> <image>
#
# <build directory>/scan-exception.json (optional): one JSON object with expires (a real date,
# YYYY-MM-DD, the last day it holds, in UTC), reason and tracking (non-empty), skipDirs and skipFiles
# (lists of plain absolute paths at least two levels deep: no wildcard, comma, double quote, backslash,
# whitespace, control character, "." or ".." segment, so that an entry is one path and never the
# root or a top-level directory; what a deeper path hides is for the review of the file), and
# ignoreUnfixed (optional, true or false: true also leaves out the findings a distribution base
# records no fix for, Trivy's --ignore-unfixed). An
# exception that breaks any of these is refused before the scan.
# <build directory>/vex.json (optional): exact component and revision statements, passed to Trivy as
# VEX. Writes a valid exception to $GITHUB_STEP_SUMMARY when that is set. SCAN_IMAGE_TRIVY_CACHE
# (optional), a Docker volume or absolute directory, is mounted as Trivy's cache: give it to one scan at a time, never to two at once. Needs bash 4.4 or
# later, docker and jq. Exit status: Trivy's, or 1 for a refused exception, or 2 for a usage error.
set -euo pipefail

[ $# -eq 2 ] || { echo "usage: $0 <build directory> <image>" >&2; exit 2; }
dir="$1" image="$2"
[ -d "$dir" ] || { echo "scan-image: $dir is not a directory" >&2; exit 2; }
command -v jq >/dev/null || { echo "scan-image: jq is required" >&2; exit 2; }
# The scanner by digest, its multi-platform index: a tag can be moved, the digest cannot.
trivy_image="aquasec/trivy:0.74.0@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969"
summary="${GITHUB_STEP_SUMMARY:-/dev/null}"

skips=()
exception="$dir/scan-exception.json"
if [ -f "$exception" ]; then
  # Exactly one JSON object, and the first thing wrong with it, if any. Values are quoted as JSON,
  # so none of them can end the annotation line; a path is checked before it can become an argument
  # of Trivy, which splits a skip value on commas.
  doc=$(jq -c -s 'if length == 1 and (.[0] | type) == "object" then .[0] else null end' "$exception") \
    || { echo "::error::$exception is not valid JSON"; exit 1; }
  [ "$doc" != null ] || { echo "::error::$exception is not one JSON object"; exit 1; }
  problem=$(jq -r '
    def text: type == "string" and test("\\S");
    def path: type == "string" and test("\\A(/[^/\\s\\p{Cc}*?\\[\\]{},\\\\\"]+){2,}\\z")
      and (split("/")[1:] | all(. != "." and . != ".."));
    if (.expires | type) != "string" or (.expires | test("\\A[0-9]{4}-[0-9]{2}-[0-9]{2}\\z") | not)
      or ((.expires | try (strptime("%Y-%m-%d") | mktime | strftime("%Y-%m-%d")) catch "") != .expires)
      then "has no valid expiry date (expires: \(.expires | tojson), a real date as YYYY-MM-DD) - an exception must end"
    elif (.reason | text | not) then "gives no reason"
    elif (.tracking | text | not) then "gives no tracking of the upstream fix"
    elif (.ignoreUnfixed != null and (.ignoreUnfixed | type) != "boolean") then "has an ignoreUnfixed that is not true or false"
    elif [.skipDirs, .skipFiles] | any(. != null and type != "array")
      then "has skipDirs or skipFiles that is not a list"
    elif [(.skipDirs // [])[], (.skipFiles // [])[]] | any(path | not)
      then "excludes \([(.skipDirs // [])[], (.skipFiles // [])[]] | map(select(path | not)) | first | tojson), which is not a plain absolute path at least two levels deep (no wildcard, comma, double quote, backslash, whitespace, control character, \".\" or \"..\")"
    else empty end' <<<"$doc")
  if [ -n "$problem" ]; then
    echo "::error::$exception $problem"
    exit 1
  fi
  expires=$(jq -r .expires <<<"$doc")
  if [[ "$(date -u +%F)" > "$expires" ]]; then
    echo "::error::$exception expired on $expires - renew it or remove the upstream findings"
    exit 1
  fi
  mapfile -t skips < <(jq -r '((.skipDirs // [])[] | "--skip-dirs", .), ((.skipFiles // [])[] | "--skip-files", .), (if .ignoreUnfixed then "--ignore-unfixed" else empty end)' <<<"$doc")
  {
    echo "### Scan exception for $image (expires $expires)"
    # Shown as text: one line each, nothing the summary's Markdown would read as markup.
    jq -r 'def shown: gsub("\\s+"; " ") | @html;
      (.reason | shown), "", (.tracking | shown), "",
      "Excluded: " + (((.skipDirs // []) + (.skipFiles // []) + (if .ignoreUnfixed then ["findings the distribution has no fix for"] else [] end)) | join(", ") | @html)' <<<"$doc"
  } >> "$summary"
fi

mounts=(-v /var/run/docker.sock:/var/run/docker.sock)
vex=()
if [ -f "$dir/vex.json" ]; then
  # Exact component/revision statements retain fixed-version attribution for upstream binaries
  # whose Go pseudo-version sorts below their actual release version.
  mounts+=(-v "$(cd "$dir" && pwd)/vex.json:/vex.json:ro")
  vex=(--vex /vex.json --show-suppressed)
  echo "Version attribution: $dir/vex.json" >> "$summary"
fi
[ -z "${SCAN_IMAGE_TRIVY_CACHE:-}" ] || mounts+=(-v "$SCAN_IMAGE_TRIVY_CACHE:/root/.cache/trivy")
docker run --rm "${mounts[@]}" "$trivy_image" \
  image --exit-code 1 --severity HIGH,CRITICAL "${skips[@]}" "${vex[@]}" "$image"
