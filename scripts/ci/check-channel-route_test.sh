#!/usr/bin/env bash
# Cases for check-channel-route.sh: the shipped chart passes; a copy of the chart whose channel route
# retries on `reset` or twice, or whose peer cluster has no max_connection_duration or no max_connections,
# fails, naming the render; in a rendered channel-mode manifest, a planted `5xx`, a dropped or too large
# num_retries, a too long duration, a max_connections of 128, 1024 or 0 fails, and a render in a direct mode
# is not checked. The composition's three-part sibling of another chart (the Participant) is left out,
# and a sibling naming a chart that does not exist fails the check and render_composition of
# scripts/ci/render-zones.sh. Every input is written to a temporary directory.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
check=$here/check-channel-route.sh
chart=$root/deployment/helm/connector-gateway
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

command -v helm >/dev/null || { echo 'helm is not on PATH - the cases need it' >&2; exit 1; }
python3 -c 'import yaml' 2>/dev/null || { echo 'python3 needs PyYAML - the cases need it' >&2; exit 1; }

failures=0
fail() { # case detail
  echo "FAIL  $1 ($2)"
  sed 's/^/        /' "$work/log"
  failures=$((failures + 1))
}
# expect <case> <want-exit> <grep pattern the output must hold> <check argument...>
expect() {
  local name=$1 want=$2 pattern=$3 got
  shift 3
  if "$check" "$@" >"$work/log" 2>&1; then got=0; else got=$?; fi
  if [ "$got" != "$want" ]; then fail "$name" "exit $got, want $want"
  elif ! grep -qE -- "$pattern" "$work/log"; then fail "$name" "the output does not match /$pattern/"
  else echo "ok    $name"; fi
}
# mutate <file> <python expression on s>: rewrite a file's text
mutate() {
  python3 - "$1" "$2" <<'PY'
import sys
p, expr = sys.argv[1], sys.argv[2]
s = open(p).read()
t = eval(expr, {"s": s})
if t == s:
    sys.exit(f"the test changed nothing in {p}")
open(p, "w").write(t)
PY
}

# 1. The shipped chart and the composition's releases.
expect "the shipped chart passes" 0 'ci/channel-values.yaml: channel mode, retry_on, num_retries, max_connection_duration and max_connections hold'

# 2. A copy of the chart reverted to a retry on reset (the template literal, as a revert would leave it).
cp -r "$chart" "$work/reset"
mutate "$work/reset/templates/config.yaml" 's.replace("retry_on: \"connect-failure,reset-before-request\"", "retry_on: \"connect-failure,reset\"")'
expect "a chart retrying on reset fails" 1 'FAIL ci/channel-values.yaml: .*retry_on retries on reset' --chart "$work/reset"

# 2b. A copy of the chart retrying twice.
cp -r "$chart" "$work/twice"
mutate "$work/twice/templates/config.yaml" 's.replace("reset-before-request\", num_retries: 1}", "reset-before-request\", num_retries: 2}")'
expect "a chart retrying twice fails" 1 'FAIL ci/channel-values.yaml: .*num_retries is 2' --chart "$work/twice"

# 3. A copy of the chart without the connection duration.
cp -r "$chart" "$work/duration"
# shellcheck disable=SC2016 # a template literal, not a shell expansion
mutate "$work/duration/templates/config.yaml" 's.replace("{{- if $mcd }}", "{{- if false }}")'
expect "a chart without max_connection_duration fails" 1 \
  'FAIL ci/channel-values.yaml: .*peer cluster has no max_connection_duration' --chart "$work/duration"

# 3b. A copy of the chart without the connection cap (Envoy's default, 1024, would apply).
cp -r "$chart" "$work/uncapped"
# shellcheck disable=SC2016 # a template literal, not a shell expansion
mutate "$work/uncapped/templates/config.yaml" 's.replace("          circuit_breakers:\n            thresholds:\n              - {priority: DEFAULT, max_connections: {{ $v.egress.channel.maxConnections }}}\n", "")'
expect "a chart without max_connections fails" 1 \
  'FAIL ci/channel-values.yaml: .*peer cluster has no max_connections' --chart "$work/uncapped"

# 4. Rendered manifests.
helm template ztd-connector-gateway "$chart" -n ztd-data -f "$chart/ci/values.yaml" -f "$chart/ci/channel-values.yaml" >"$work/channel.yaml"
expect "the channel render passes" 0 'channel: channel mode' --manifest channel "$work/channel.yaml"
cp "$work/channel.yaml" "$work/5xx.yaml"
mutate "$work/5xx.yaml" 's.replace("connect-failure,reset-before-request", "connect-failure,reset-before-request,5xx")'
expect "a planted 5xx retry fails" 1 'FAIL planted: .*retries on 5xx' --manifest planted "$work/5xx.yaml"
cp "$work/channel.yaml" "$work/long.yaml"
mutate "$work/long.yaml" 's.replace("max_connection_duration: 840s", "max_connection_duration: 900s")'
expect "a duration of 900 s fails" 1 "FAIL planted: .*max_connection_duration 900s is not below 870s" --manifest planted "$work/long.yaml"
cp "$work/channel.yaml" "$work/nonum.yaml"
mutate "$work/nonum.yaml" 's.replace(", num_retries: 1}", "}")'
expect "a retry policy without num_retries fails" 1 'FAIL planted: .*has no num_retries' --manifest planted "$work/nonum.yaml"
cp "$work/channel.yaml" "$work/three.yaml"
mutate "$work/three.yaml" 's.replace("num_retries: 1}", "num_retries: 3}")'
expect "a planted num_retries of 3 fails" 1 'FAIL planted: .*num_retries is 3' --manifest planted "$work/three.yaml"
for n in 128 1024 0; do
  cp "$work/channel.yaml" "$work/cap$n.yaml"
  mutate "$work/cap$n.yaml" "s.replace('max_connections: 100}', 'max_connections: $n}')"
  expect "a planted max_connections of $n fails" 1 "FAIL planted: .*max_connections is $n;" --manifest planted "$work/cap$n.yaml"
done
cp "$work/channel.yaml" "$work/high.yaml"
mutate "$work/high.yaml" 's.replace("priority: DEFAULT, max_connections", "priority: HIGH, max_connections")'
expect "a cap of the high priority only fails" 1 'FAIL planted: .*no max_connections of the default priority' --manifest planted "$work/high.yaml"
helm template ztd-connector-gateway "$chart" -n ztd-data -f "$chart/ci/values.yaml" >"$work/direct.yaml"
expect "a direct-mode render is not checked" 0 'direct: not in the channel mode' --manifest direct "$work/direct.yaml"
expect "a missing argument is refused" 2 'usage' --manifest

# 4. The composition's siblings. The Participant (zone-b.application-service.ztd-participant.yaml) is not
# a Connector gateway and is not rendered with this chart. A sibling naming a chart that does not exist
# stops both this check and the composed render: a copy of the two scripts in a temporary repository
# whose composition folder holds such a sibling (its charts link to this repository's).
expect "a sibling of another chart is left out" 0 'composition/zone-b\.ztd-edge\.yaml: not in the channel mode'
if grep -q 'application-service' "$work/log"; then fail "a sibling of another chart is left out" "the Participant was rendered as a Connector gateway"; fi
fake=$work/repo
mkdir -p "$fake/scripts/ci" "$fake/deployment/helm"
cp "$here/check-channel-route.sh" "$here/render-zones.sh" "$fake/scripts/ci/"
ln -s "$chart" "$fake/deployment/helm/connector-gateway"
mkdir -p "$fake/deployment/helm/ztd/ci"
cp -r "$root/deployment/helm/ztd/ci/composition" "$fake/deployment/helm/ztd/ci/"
cp "$fake/deployment/helm/ztd/ci/composition/zone-b.ztd-edge.yaml" "$fake/deployment/helm/ztd/ci/composition/zone-b.no-such-chart.ztd-edge.yaml"
check=$fake/scripts/ci/check-channel-route.sh
expect "a sibling naming a chart that does not exist fails the check" 1 \
  'FAIL .*zone-b\.no-such-chart\.ztd-edge\.yaml: names the chart no-such-chart, but deployment/helm/no-such-chart does not exist'
check=$here/check-channel-route.sh
# shellcheck source=scripts/ci/render-zones.sh
. "$here/render-zones.sh"
mkdir -p "$work/bogus"
cp "$root/deployment/helm/ztd/ci/composition/zone-b.yaml" "$root/deployment/helm/ztd/ci/composition/zone-b.ztd-edge.yaml" "$work/bogus/"
cp "$work/bogus/zone-b.ztd-edge.yaml" "$work/bogus/zone-b.no-such-chart.ztd-edge.yaml"
if render_composition "$root" "$work/bogus/zone-b.yaml" "$work/bogus/out" >"$work/log" 2>&1; then
  fail "a sibling naming a chart that does not exist fails render_composition" "it rendered"
elif [[ "$render_error" != *"names the chart no-such-chart, but deployment/helm/no-such-chart does not exist"* ]]; then
  echo "$render_error" >"$work/log"; fail "a sibling naming a chart that does not exist fails render_composition" "another error"
else
  echo "ok    a sibling naming a chart that does not exist fails render_composition"
fi

if [ "$failures" -gt 0 ]; then echo "$failures case(s) failed"; exit 1; fi
echo "every case passed"
