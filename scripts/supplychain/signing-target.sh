#!/usr/bin/env bash
# Where a signing job runs and where it sends its credentials, settled before any step holds one.
#
#   ON_REPOSITORY="<names>" scripts/supplychain/signing-target.sh repository
#     Run by the job `Signing runner`. It names no environment, so the variables it sees are those of the
#     repository and its organisation. ON_REPOSITORY holds the names of the selectors and destinations
#     that are set there, and one is enough to refuse: everyone who can push may set such a variable,
#     and GitHub does not promise that the environment's value wins over it (docs/ci-cd.md, "Release
#     tags and the release environment").
#
#   LABELS=<JSON array> [NAME=value ...] scripts/supplychain/signing-target.sh job
#     Run by the signing job itself, before its first credential: prints the runner it is on and the
#     selectors and destinations in effect, and refuses a runner of the other kind than its labels
#     name, and any key but the interim ones on GitHub's runner, be it the key of the images or the
#     key of the metadata. The hosts are shown, not compared.
#     RUNNER_NAME and RUNNER_ENVIRONMENT are the runner's own variables.
set -euo pipefail

names="SIGNING_KEY_SOURCE SIGNING_TRANSIT_KEY SIGNING_TRANSIT_PATH SIGNING_VAULT_ADDR METADATA_KEY_SOURCE
  HARBOR_HOST HARBOR_PROJECT POLICY_REGISTRY CHART_REGISTRY"

case "${1:-}" in
  repository)
    read -r -d '' -a found <<<"${ON_REPOSITORY?set ON_REPOSITORY, empty when none is set}" || true
    if [ "${#found[@]}" -gt 0 ]; then
      echo "::error::set on the repository or its organisation: ${found[*]}. Set them in the environment release only, and delete them from the repository - nothing is signed" >&2
      exit 1
    fi
    echo "none of the selectors and destinations that this workflow reads is set on the repository"
    ;;
  job)
    # A label of GitHub's own runners means a hosted runner; any other label means one of ours.
    want="$(jq -er 'if all(.[]; test("^(ubuntu|windows|macos)-")) then "github-hosted" else "self-hosted" end' <<<"${LABELS:?set LABELS}")"
    echo "runner: ${RUNNER_NAME:-unnamed} (${RUNNER_ENVIRONMENT:-unknown}), labels $LABELS"
    for name in $names; do
      [ -z "${!name:-}" ] || echo "$name: ${!name}"
    done
    if [ "${RUNNER_ENVIRONMENT:-unknown}" != "$want" ]; then
      echo "::error::the labels name a $want runner and this one is ${RUNNER_ENVIRONMENT:-unknown} - nothing is signed" >&2
      exit 1
    fi
    for name in SIGNING_KEY_SOURCE METADATA_KEY_SOURCE; do
      source="${!name:-interim}"
      if [ "$want" = github-hosted ] && [ "$source" != interim ]; then
        echo "::error::$name is $source, whose key signs on a runner of our own, and this one is GitHub's: set SIGNING_RUNNER first - nothing is signed" >&2
        exit 1
      fi
    done
    ;;
  *) echo "usage: $0 repository|job" >&2; exit 2 ;;
esac
