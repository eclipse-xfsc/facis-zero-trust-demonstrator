#!/usr/bin/env bash
# Cases for check-per-node-ingress.sh: the shipped chart passes; a copy of the chart whose per-node
# update lets a node go without its pod (maxUnavailable 1), or that renders the per-node ingress as a
# Deployment, fails, naming the render; in rendered manifests, a planted maxSurge 0, a second ingress
# workload, an egress DaemonSet, a Cluster policy and a DaemonSet without perNode fail. Every input is
# written to a temporary directory.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
check=$here/check-per-node-ingress.sh
chart=$root/deployment/helm/atls-gateway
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

# 1. The shipped chart.
expect "the shipped chart passes" 0 'ci/per-node-values.yaml: per-node, the ingress is one DaemonSet'

# 2. A copy of the chart whose per-node update stops a node's pod before the new one is ready.
cp -r "$chart" "$work/unavailable"
mutate "$work/unavailable/templates/workload.yaml" 's.replace("{maxSurge: 1, maxUnavailable: 0}", "{maxSurge: 0, maxUnavailable: 1}")'
expect "a chart with maxUnavailable 1 fails" 1 'FAIL ci/per-node-values.yaml: .*maxUnavailable 1, want 0' --chart "$work/unavailable"

# 3. A copy of the chart that ignores ingress.perNode.
cp -r "$chart" "$work/deployment"
# shellcheck disable=SC2016 # a template literal, not a shell expansion
mutate "$work/deployment/templates/workload.yaml" 's.replace("ternary \"DaemonSet\" \"Deployment\" $perNode", "ternary \"Deployment\" \"Deployment\" $perNode")'
expect "a chart rendering the per-node ingress as a Deployment fails" 1 \
  'FAIL ci/per-node-values.yaml: .*0 ingress DaemonSet\(s\), want one' --chart "$work/deployment"

# 4. Rendered manifests.
helm template ztd-atls-gateway "$chart" -n ztd-data -f "$chart/ci/values.yaml" -f "$chart/ci/per-node-values.yaml" >"$work/per-node.yaml"
helm template ztd-atls-gateway "$chart" -n ztd-data -f "$chart/ci/values.yaml" >"$work/default.yaml"
expect "the per-node render passes" 0 'per-node: per-node' --manifest per-node per-node "$work/per-node.yaml"
expect "the default render passes" 0 'default: no DaemonSet' --manifest default default "$work/default.yaml"
cp "$work/per-node.yaml" "$work/surge.yaml"
mutate "$work/surge.yaml" 's.replace("maxSurge: 1", "maxSurge: 0")'
expect "a planted maxSurge 0 fails" 1 'FAIL planted: .*maxSurge 0, want 1' --manifest planted per-node "$work/surge.yaml"
expect "an ingress DaemonSet beside its Deployment fails" 1 'FAIL planted: the ingress is also rendered as a Deployment' \
  --manifest planted per-node "$work/per-node.yaml" "$work/default.yaml"
expect "the default render in the per-node mode fails" 1 'FAIL planted: 0 ingress DaemonSet' \
  --manifest planted per-node "$work/default.yaml"
expect "a DaemonSet without perNode fails" 1 'FAIL planted: .* is a DaemonSet without ingress.perNode' \
  --manifest planted default "$work/per-node.yaml"
cp "$work/per-node.yaml" "$work/cluster.yaml"
mutate "$work/cluster.yaml" 's.replace("externalTrafficPolicy: Local", "externalTrafficPolicy: Cluster")'
expect "a Cluster policy fails" 1 'FAIL planted: Service .*externalTrafficPolicy Cluster, want Local' \
  --manifest planted per-node "$work/cluster.yaml"
python3 - "$work/per-node.yaml" "$work/egress-set.yaml" <<'PY'
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
for d in docs:
    if d.get("kind") == "Deployment" and d["metadata"]["labels"].get("app.kubernetes.io/component") == "egress":
        d["kind"] = "DaemonSet"
yaml.safe_dump_all(docs, open(sys.argv[2], "w"))
PY
expect "an egress DaemonSet fails" 1 'FAIL planted: the egress is a DaemonSet' --manifest planted per-node "$work/egress-set.yaml"
expect "a missing argument is refused" 2 'usage' --manifest
expect "an unknown mode is refused" 2 'usage' --manifest planted sideways "$work/default.yaml"

if [ "$failures" -gt 0 ]; then echo "$failures case(s) failed"; exit 1; fi
echo "every case passed"
