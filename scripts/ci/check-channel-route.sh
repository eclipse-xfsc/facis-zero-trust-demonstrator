#!/usr/bin/env bash
# The channel route's retry, connection duration and connection cap (docs/atls-gateway.md, "Stream
# lifetime and retry"). In its channel mode the Connector's zone gateway (deployment/helm/connector-gateway) sends
# each request through an attested channel that is cut at the end of the peer's evidence (15 min at the
# latest). Template literals keep a request from being delivered twice or cut in flight, and no
# chart value holds them, so this check does:
#   - every retry_on in the Envoy configuration names only connect-failure and reset-before-request
#     (a retry on `reset`, after the request was sent, delivers it to the peer entry twice), and its
#     retry policy sets num_retries to 0 or 1 (one retry at most; an absent num_retries is refused, as
#     Envoy would then take its default, 1, from no line of the chart);
#   - the `peer` cluster closes its connections after max_connection_duration, at least 1 s and below
#     870 s (the channel's 15 min minus the route's 30 s);
#   - the `peer` cluster caps its connections with a circuit breaker of the default priority whose
#     max_connections is from 1 to 127 (the attested gateway accepts 128 per role; Envoy's default, 1024,
#     would apply without it), and no threshold of the cluster sets max_connections outside that range.
# Renders the chart with ci/values.yaml and with each ci/<variant>-values.yaml layered on it, as
# scripts/ci/check-charts.sh does, and each Connector gateway release of the attested-channel
# composition (deployment/helm/ztd/ci/composition/: the siblings of each composition zone that
# composition_releases of scripts/ci/render-zones.sh names as connector-gateway, the two-part
# <zone>.<release>.yaml or <zone>.connector-gateway.<release>.yaml; a sibling of another chart, such as
# <zone>.application-service.<release>.yaml, is not a Connector gateway and is left out, and a sibling
# naming a chart that does not exist fails), and checks every render in the channel mode (a policy
# annotated ztd.facis.io/connector-mode: channel). Fails when none is.
#
#   scripts/ci/check-channel-route.sh [--chart DIR]
#       the renders of DIR (default deployment/helm/connector-gateway); one line per render
#   scripts/ci/check-channel-route.sh --manifest <label> <rendered-file>...
#       check rendered manifests as they stand, named <label> in the report (the test uses it)
#
# Exit status: 0 when every channel-mode render holds all four, 1 when one does not, a render fails or no
# render is in the channel mode, 2 for a bad argument. Needs helm and python3 with PyYAML.
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
chart=$root/deployment/helm/connector-gateway
# shellcheck source=scripts/ci/render-zones.sh
. "$root/scripts/ci/render-zones.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# scan <label> <file>...: "<label>: channel mode, ..." or "<label>: not in the channel mode" on success,
# one FAIL line per finding otherwise; exit 3 for a render not in the channel mode, 1 for a finding.
scan() {
  python3 - "$@" <<'PY'
import re, sys, yaml
label, files = sys.argv[1], sys.argv[2:]
ALLOWED = {"connect-failure", "reset-before-request"}
LIMIT = 870
MAX_CONNECTIONS = 127
docs = []
for f in files:
    docs += [d for d in yaml.safe_load_all(open(f)) if isinstance(d, dict)]
channel = any(((d.get("metadata") or {}).get("annotations") or {}).get("ztd.facis.io/connector-mode") == "channel"
              for d in docs)
if not channel:
    print(f"{label}: not in the channel mode")
    sys.exit(3)
found = []
configs = []
for d in docs:
    if d.get("kind") != "ConfigMap":
        continue
    for key, text in (d.get("data") or {}).items():
        if key.endswith(".yaml") and "static_resources" in str(text):
            configs.append((f"ConfigMap {d['metadata'].get('name')} {key}", yaml.safe_load(text)))
if not configs:
    found.append("no Envoy configuration in the render")

def walk(node, path, out):
    if isinstance(node, dict):
        if "retry_on" in node:
            out.append((path, node))
        for k, v in node.items():
            walk(v, path + "." + k, out)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk(v, f"{path}[{i}]", out)

for where, cfg in configs:
    retries = []
    walk(cfg, "", retries)
    for path, policy in retries:
        extra = sorted({t.strip() for t in str(policy["retry_on"]).split(",")} - ALLOWED)
        if extra:
            found.append(f"{where}: {path.lstrip('.')}.retry_on retries on {', '.join(extra)}; only connect-failure and "
                         "reset-before-request are retried in the channel mode")
        n = policy.get("num_retries")
        if n is None:
            found.append(f"{where}: {path.lstrip('.')} has no num_retries (Envoy's default is 1); the channel "
                         "mode sets it to at most 1")
        elif isinstance(n, bool) or not isinstance(n, int) or not 0 <= n <= 1:
            found.append(f"{where}: {path.lstrip('.')}.num_retries is {n!r}; the channel mode retries at most once")
    clusters = [c for c in (((cfg or {}).get("static_resources") or {}).get("clusters") or []) if c.get("name") == "peer"]
    if not clusters:
        found.append(f"{where}: no peer cluster")
    for c in clusters:
        opts = (((c.get("typed_extension_protocol_options") or {})
                 .get("envoy.extensions.upstreams.http.v3.HttpProtocolOptions") or {})
                .get("common_http_protocol_options") or {})
        mcd = opts.get("max_connection_duration")
        m = re.fullmatch(r"([0-9]+)s", str(mcd)) if mcd is not None else None
        if not m:
            found.append(f"{where}: the peer cluster has no max_connection_duration in seconds ({mcd!r})")
        elif not 1 <= int(m.group(1)) < LIMIT:
            found.append(f"{where}: the peer cluster's max_connection_duration {mcd} is not below {LIMIT}s "
                         "(the channel's 15 min minus the route's 30 s)")
        thresholds = (c.get("circuit_breakers") or {}).get("thresholds") or []
        if not isinstance(thresholds, list):
            thresholds = []
        capped = bad = False
        for t in thresholds:
            if not isinstance(t, dict) or "max_connections" not in t:
                continue
            n = t["max_connections"]
            if isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= MAX_CONNECTIONS:
                bad = True
                found.append(f"{where}: the peer cluster's max_connections is {n!r}; the channel mode caps it from 1 "
                             f"to {MAX_CONNECTIONS} (the attested gateway accepts 128 connections per role)")
            elif t.get("priority", "DEFAULT") == "DEFAULT":
                capped = True
        if not capped and not bad:
            found.append(f"{where}: the peer cluster has no max_connections of the default priority (Envoy's "
                         f"default is 1024); the channel mode caps it from 1 to {MAX_CONNECTIONS}")
for f in found:
    print(f"FAIL {label}: {f}")
if found:
    sys.exit(1)
print(f"{label}: channel mode, retry_on, num_retries, max_connection_duration and max_connections hold")
PY
}

if [ "${1:-}" = --manifest ]; then
  [ $# -ge 3 ] || { echo "usage: $0 --manifest <label> <rendered-file>..." >&2; exit 2; }
  shift
  scan "$@"; rc=$?
  [ "$rc" = 3 ] && rc=0
  exit "$rc"
fi
if [ "${1:-}" = --chart ]; then
  if [ $# -ne 2 ] || [ ! -d "$2" ]; then echo "usage: $0 [--chart DIR]" >&2; exit 2; fi
  chart=$(cd "$2" && pwd)
elif [ $# -gt 0 ]; then
  echo "usage: $0 [--chart DIR] | --manifest <label> <rendered-file>..." >&2; exit 2
fi

status=0 channels=0 n=0
# check <label> <helm template arguments...>
check() {
  local label=$1 rc
  shift
  n=$((n + 1))
  if ! helm template ztd-connector-gateway "$chart" -n ztd-data "$@" >"$work/$n.yaml" 2>"$work/$n.err"; then
    echo "FAIL $label: does not render: $(grep -v '^$' "$work/$n.err" | head -3 | tr '\n' ' ')"
    status=1; return
  fi
  scan "$label" "$work/$n.yaml"; rc=$?
  case $rc in 0) channels=$((channels + 1));; 3) ;; *) status=1;; esac
}

check "ci/values.yaml" -f "$chart/ci/values.yaml"
for f in "$chart"/ci/*-values.yaml; do
  [ -f "$f" ] || continue
  check "ci/$(basename "$f")" -f "$chart/ci/values.yaml" -f "$f"
done
# The composition's Connector gateway releases, rendered with $chart (so --chart applies to them too).
mapfile -t zones < <(composition_zones "$root/deployment/helm/ztd")
for zone in ${zones[@]+"${zones[@]}"}; do
  mapfile -t releases < <(composition_releases "$zone")
  for line in ${releases[@]+"${releases[@]}"}; do
    case $line in FAIL\ *) echo "$line"; status=1; continue;; esac
    read -r sibling_chart _ f <<<"$line"
    [ "$sibling_chart" = connector-gateway ] || continue
    check "composition/$(basename "$f")" -f "$f"
  done
done
if [ "$channels" = 0 ] && [ "$status" = 0 ]; then
  echo "FAIL no render is in the channel mode: nothing was checked"
  status=1
fi
exit "$status"
