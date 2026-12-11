#!/usr/bin/env bash
# The attested ingress's per-node mode (deployment/helm/atls-gateway, ingress.perNode; docs/atls-gateway.md,
# "The ingress side"). A zone whose balancer sends connections to every node runs the ingress with
# externalTrafficPolicy Local and one pod on every node: a node without a ready pod drops what it is sent.
# The workload kind and its update strategy are template literals, so this check renders the chart and
# asserts, for a render whose values set ingress.perNode:
#   - the ingress is a DaemonSet, with updateStrategy RollingUpdate, maxSurge 1 and maxUnavailable 0 (a
#     node keeps its pod while the new one starts), and no Deployment of the ingress is rendered;
#   - the ingress Service keeps externalTrafficPolicy Local when it has one;
#   - the egress, when enabled, stays a Deployment;
# and, for a render whose values leave it off, that no DaemonSet is rendered.
# Renders the chart with ci/values.yaml and with each ci/<variant>-values.yaml layered on it, as
# scripts/ci/check-charts.sh does. Fails when no render is in the per-node mode (ci/per-node-values.yaml
# is the one that must be).
#
#   scripts/ci/check-per-node-ingress.sh [--chart DIR]
#       the renders of DIR (default deployment/helm/atls-gateway); one line per render
#   scripts/ci/check-per-node-ingress.sh --manifest <label> <per-node|default> <rendered-file>...
#       check rendered manifests as they stand, in the mode given, named <label> (the test uses it)
#
# Exit status: 0 when every render holds, 1 when one does not, a render fails or none is in the per-node
# mode, 2 for a bad argument. Needs helm and python3 with PyYAML.
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
chart=$root/deployment/helm/atls-gateway
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# scan <label> <per-node|default> <file>...: one "<label>: ..." line on success, one FAIL line per
# finding otherwise (exit 1).
scan() {
  python3 - "$@" <<'PY'
import sys, yaml
label, mode, files = sys.argv[1], sys.argv[2], sys.argv[3:]
docs = []
for f in files:
    docs += [d for d in yaml.safe_load_all(open(f)) if isinstance(d, dict)]
def component(d):
    return (((d.get("metadata") or {}).get("labels") or {}).get("app.kubernetes.io/component"))
workloads = [d for d in docs if d.get("kind") in ("Deployment", "DaemonSet", "StatefulSet")]
ingress = [d for d in workloads if component(d) == "ingress"]
egress = [d for d in workloads if component(d) == "egress"]
found = []
if mode == "per-node":
    sets = [d for d in ingress if d["kind"] == "DaemonSet"]
    if len(sets) != 1:
        found.append(f"{len(sets)} ingress DaemonSet(s), want one")
    for d in ingress:
        if d["kind"] != "DaemonSet":
            found.append(f"the ingress is also rendered as a {d['kind']} ({d['metadata'].get('name')})")
    for d in sets:
        s = (d.get("spec") or {}).get("updateStrategy") or {}
        ru = s.get("rollingUpdate") or {}
        if s.get("type") != "RollingUpdate":
            found.append(f"{d['metadata'].get('name')}: updateStrategy type {s.get('type')!r}, want RollingUpdate")
        if str(ru.get("maxSurge")) != "1":
            found.append(f"{d['metadata'].get('name')}: maxSurge {ru.get('maxSurge')!r}, want 1")
        if str(ru.get("maxUnavailable")) != "0":
            found.append(f"{d['metadata'].get('name')}: maxUnavailable {ru.get('maxUnavailable')!r}, want 0")
    for d in egress:
        if d["kind"] != "Deployment":
            found.append(f"the egress is a {d['kind']}, want a Deployment")
elif mode == "default":
    for d in workloads:
        if d["kind"] == "DaemonSet":
            found.append(f"{d['metadata'].get('name')} is a DaemonSet without ingress.perNode")
else:
    sys.exit(f"unknown mode {mode}")
for d in docs:
    if d.get("kind") != "Service" or not str((d.get("metadata") or {}).get("name", "")).endswith("-ingress"):
        continue
    p = (d.get("spec") or {}).get("externalTrafficPolicy")
    if p is not None and p != "Local":
        found.append(f"Service {d['metadata']['name']}: externalTrafficPolicy {p}, want Local")
for f in found:
    print(f"FAIL {label}: {f}")
if found:
    sys.exit(1)
if mode == "per-node":
    print(f"{label}: per-node, the ingress is one DaemonSet (RollingUpdate, maxSurge 1, maxUnavailable 0)"
          f"{', the egress a Deployment' if egress else ''}")
else:
    print(f"{label}: no DaemonSet")
PY
}

# mode <values file>...: per-node when the layered values set ingress.perNode true, default otherwise
mode() {
  python3 - "$@" <<'PY'
import sys, yaml
per = False
for f in sys.argv[1:]:
    v = ((yaml.safe_load(open(f)) or {}).get("ingress") or {})
    if "perNode" in v:
        per = v["perNode"] is True
print("per-node" if per else "default")
PY
}

if [ "${1:-}" = --manifest ]; then
  if [ $# -lt 4 ] || { [ "$3" != per-node ] && [ "$3" != default ]; }; then
    echo "usage: $0 --manifest <label> <per-node|default> <rendered-file>..." >&2; exit 2
  fi
  shift
  scan "$@"
  exit $?
fi
if [ "${1:-}" = --chart ]; then
  if [ $# -ne 2 ] || [ ! -d "$2" ]; then echo "usage: $0 [--chart DIR]" >&2; exit 2; fi
  chart=$(cd "$2" && pwd)
elif [ $# -gt 0 ]; then
  echo "usage: $0 [--chart DIR] | --manifest <label> <per-node|default> <rendered-file>..." >&2; exit 2
fi

status=0 pernode=0 n=0
# check <label> <values file>...
check() {
  local label=$1 m f args=()
  shift
  n=$((n + 1))
  for f in "$@"; do args+=(-f "$f"); done
  if ! helm template ztd-atls-gateway "$chart" -n ztd-data "${args[@]}" >"$work/$n.yaml" 2>"$work/$n.err"; then
    echo "FAIL $label: does not render: $(grep -v '^$' "$work/$n.err" | head -3 | tr '\n' ' ')"
    status=1; return
  fi
  m=$(mode "$@") || { echo "FAIL $label: the values cannot be read"; status=1; return; }
  if scan "$label" "$m" "$work/$n.yaml"; then
    [ "$m" = per-node ] && pernode=$((pernode + 1))
  else
    status=1
  fi
}

check "ci/values.yaml" "$chart/ci/values.yaml"
for f in "$chart"/ci/*-values.yaml; do
  [ -f "$f" ] || continue
  check "ci/$(basename "$f")" "$chart/ci/values.yaml" "$f"
done
if [ "$pernode" = 0 ] && [ "$status" = 0 ]; then
  echo "FAIL no render is in the per-node mode: nothing was checked"
  status=1
fi
exit "$status"
