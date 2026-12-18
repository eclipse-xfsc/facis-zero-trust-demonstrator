#!/usr/bin/env bash
# Cases for signing-target.sh: no selector or destination on the repository, and the runner of the kind
# that the labels and the key source ask for. That the workflows call it is held by
# signing-workflows_test.py.
#
#   scripts/supplychain/signing-target_test.sh
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
script="$here/signing-target.sh"
failures=0
ok() { echo "ok    $1"; }
bad() { echo "FAIL  $1"; failures=$((failures + 1)); }
accepted() { local name=$1; shift; if env "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
refused() { # name reason command...
  local name=$1 reason=$2 out; shift 2
  if out="$(env "$@" 2>&1)"; then bad "$name (accepted)"
  elif grep -q -- "$reason" <<<"$out"; then ok "$name"; else bad "$name (not for '$reason')"; fi
}
accepted "nothing set on the repository" ON_REPOSITORY="   " "$script" repository
refused "a destination on the repository" "POLICY_REGISTRY" ON_REPOSITORY=" POLICY_REGISTRY " "$script" repository
refused "every one of them is named" "SIGNING_KEY_SOURCE HARBOR_HOST" ON_REPOSITORY="SIGNING_KEY_SOURCE  HARBOR_HOST" "$script" repository
refused "a step that passes no list" "ON_REPOSITORY" -u ON_REPOSITORY "$script" repository
accepted "GitHub's runner for GitHub's label" LABELS='["ubuntu-latest"]' RUNNER_ENVIRONMENT=github-hosted "$script" job
accepted "our runner for our labels" LABELS='["self-hosted","ztd-signing"]' RUNNER_ENVIRONMENT=self-hosted "$script" job
accepted "our runner for a label of its own" LABELS='["ztd-signing"]' RUNNER_ENVIRONMENT=self-hosted "$script" job
refused "GitHub's runner for our labels" "name a self-hosted runner" LABELS='["self-hosted","ztd-signing"]' RUNNER_ENVIRONMENT=github-hosted "$script" job
refused "our runner for GitHub's label" "name a github-hosted runner" LABELS='["ubuntu-latest"]' RUNNER_ENVIRONMENT=self-hosted "$script" job
refused "a runner that does not say what it is" "is unknown" -u RUNNER_ENVIRONMENT LABELS='["ubuntu-latest"]' "$script" job
accepted "the interim key on GitHub's runner" SIGNING_KEY_SOURCE=interim LABELS='["ubuntu-latest"]' RUNNER_ENVIRONMENT=github-hosted "$script" job
accepted "the client's key on our runner" SIGNING_KEY_SOURCE=client LABELS='["ztd-signing"]' RUNNER_ENVIRONMENT=self-hosted "$script" job
refused "the client's key on GitHub's runner" "set SIGNING_RUNNER first" SIGNING_KEY_SOURCE=client LABELS='["ubuntu-latest"]' RUNNER_ENVIRONMENT=github-hosted "$script" job
refused "the transit key on GitHub's runner" "set SIGNING_RUNNER first" SIGNING_KEY_SOURCE=openbao-transit LABELS='["ubuntu-latest"]' RUNNER_ENVIRONMENT=github-hosted "$script" job
refused "the client's metadata key on GitHub's runner, beside the interim key" "METADATA_KEY_SOURCE is client" SIGNING_KEY_SOURCE=interim METADATA_KEY_SOURCE=client LABELS='["ubuntu-latest"]' RUNNER_ENVIRONMENT=github-hosted "$script" job
refused "the client's metadata key on GitHub's runner, with no other source set" "METADATA_KEY_SOURCE is client" METADATA_KEY_SOURCE=client LABELS='["ubuntu-latest"]' RUNNER_ENVIRONMENT=github-hosted "$script" job
accepted "both interim keys on GitHub's runner" SIGNING_KEY_SOURCE=interim METADATA_KEY_SOURCE=interim LABELS='["ubuntu-latest"]' RUNNER_ENVIRONMENT=github-hosted "$script" job
accepted "both of the client's keys on our runner" SIGNING_KEY_SOURCE=client METADATA_KEY_SOURCE=client LABELS='["ztd-signing"]' RUNNER_ENVIRONMENT=self-hosted "$script" job
if out="$(env LABELS='["ubuntu-latest"]' RUNNER_ENVIRONMENT=github-hosted RUNNER_NAME=r1 HARBOR_HOST=registry.example "$script" job)" \
  && grep -q '^runner: r1 (github-hosted)' <<<"$out" && grep -q '^HARBOR_HOST: registry.example$' <<<"$out"; then
  ok "the runner and the host in effect are printed"
else bad "the runner and the host in effect are printed"; fi
[ "$failures" -eq 0 ] || { echo "$failures case(s) failed"; exit 1; }
