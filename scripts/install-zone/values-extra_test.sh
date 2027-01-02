#!/usr/bin/env bash
# The installer's install-time values file (install.sh, ZONE_VALUES_EXTRA): a second values file
# layered over the zone file once, before anything reads it, for the values that exist only on the
# day of an install (the attested gateway's tlsSecret, trustCaCert, ingress.sourceRanges,
# egress.enabled, egress.peer.address, loadBalancerIP, atlsGateway.install). With zone B's file:
#   - unset or empty: every release renders byte for byte as without the variable, nothing is logged;
#   - set: atlsGateway.install true from the extra file adds ztd-atls-gateway to the plan, the plan
#     names the extra file, and the gateway's render and the umbrella's values carry every layered
#     value, while the zone file's other keys of the same maps stay (maps merge key by key);
#   - an empty extra file renders every release as without it;
#   - a list replaces, never appends (ingress.sourceRanges); null, a scalar over a map and a map over
#     a scalar replace; and Helm reads from the merged document exactly what it reads from the two
#     files (-f zone -f extra), quoted strings such as "y", "1e3", "08" and plain 12:30 included;
#   - admission.install from the extra file adds the admission release to the plan;
#   - a process substitution (<(...)) is read; a directory is refused;
#   - the run says which file it layered and which keys it set, and prints no layered value;
#   - a relative path is taken from the directory the installer is called from;
#   - a missing file, an unreadable one, one that is not a map and one that is not YAML each stop the
#     run before anything is rendered, naming the file.
#
#   scripts/install-zone/values-extra_test.sh
# No cluster: a stub kubectl answers only the cluster DNS lookup of the TRAIN resolver's render; helm
# renders. Needs helm and python3 with PyYAML; every input is written to a temporary directory.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
install=$root/scripts/install-zone/install.sh
work=$(mktemp -d)
trap 'chmod -R u+r "$work" 2>/dev/null; rm -rf "$work"' EXIT
failures=0
ok() { echo "ok    $1"; }
fail() { echo "FAIL  $1 ($2)"; [ -s "$work/log" ] && sed 's/^/        /' "$work/log" | tail -n 20; failures=$((failures + 1)); }
check() { local name=$1; shift; if "$@" >"$work/check.log" 2>&1; then ok "$name"; else sed 's/^/        /' "$work/check.log"; fail "$name" "the check did not hold"; fi; }
refused() { # name reason command...
  local name=$1 reason=$2; shift 2
  if "$@" >"$work/log" 2>&1; then fail "$name" "accepted, want refused"
  elif grep -q -- "$reason" "$work/log"; then ok "$name"
  else fail "$name" "refused, but not with '$reason'"; fi
}

command -v helm >/dev/null || { echo 'helm is not on PATH - the cases need it' >&2; exit 1; }
python3 -c 'import yaml' 2>/dev/null || { echo 'python3 needs PyYAML - the cases need it' >&2; exit 1; }
mkdir -p "$work/bin"
cat >"$work/bin/kubectl" <<'SH'
#!/usr/bin/env bash
case " $* " in *" get service kube-dns "*) printf '10.96.0.10'; exit 0 ;; esac
echo "kubectl stub: refused $*" >&2; exit 1
SH
chmod +x "$work/bin/kubectl"
export PATH="$work/bin:$PATH"
zone=$root/deployment/helm/ztd/zones/zone-b.yaml
# The releases zone B's file plans, the telemetry ones excepted (they need the demonstrator's entry).
releases=$(ZONE_VALUES=$zone "$install" plan | awk '$1 ~ /^[0-9]+\/[0-9]+$/ {print $2}' | grep -v '^otel-' | tr '\n' ' ')

# The extra file: the day's values of the attested gateway, a PEM from the chart's own CI values. It
# also turns zone B's egress on, as the zone window's upgrade does with the peer's address, so the case
# holds whether the zone file has the egress on or off.
python3 - "$root/deployment/helm/atls-gateway/ci/values.yaml" "$work/extra.yaml" <<'PY'
import sys, yaml
ca = yaml.safe_load(open(sys.argv[1]))["trustCaCert"]
extra = {"atlsGateway": {"install": True, "values": {
    "tlsSecret": "day-tls-secret-name",
    "trustCaCert": ca,
    "ingress": {"sourceRanges": ["198.51.100.7/32"], "service": {"loadBalancerIP": "203.0.113.9"}},
    "egress": {"enabled": True, "peer": {"address": "203.0.113.20"}},
}}}
yaml.safe_dump(extra, open(sys.argv[2], "w"), sort_keys=False)
PY

# render_to <dir> [env...]: zone B's releases rendered into <dir>, the run's output in $work/log.
# shellcheck disable=SC2086 # $1 is a list of release names, one word each
render_to() { local rels=$1 dir=$2; shift 2; env ZONE_VALUES="$zone" RENDER_DIR="$dir" "$@" "$install" render $rels >"$work/log" 2>&1; }

render_to "$releases" "$work/plain" || { fail "zone B renders without the variable" "render failed"; exit 1; }
# A tenant's client secret is drawn at random on every render without a cluster; nothing else is.
same_render() { diff -r -I '^  client-secret: ' "$work/plain" "$1"; }

if render_to "$releases" "$work/empty" ZONE_VALUES_EXTRA=; then
  check "empty ZONE_VALUES_EXTRA: every release renders as without it" same_render "$work/empty"
  check "empty ZONE_VALUES_EXTRA: nothing is layered or logged" bash -c "! grep -q 'install-time values' '$work/log'"
else fail "empty ZONE_VALUES_EXTRA renders" "render failed"; fi
check "without the variable the umbrella gets the zone file byte for byte" cmp "$zone" "$work/plain/ztd.values.yaml"
: >"$work/empty.yaml"
if render_to "$releases" "$work/empty-file" ZONE_VALUES_EXTRA="$work/empty.yaml"; then
  # The umbrella's values file is the merged document, its comments and layout dropped: the manifests
  # must still be the same.
  check "an empty extra file: every release renders as without it" diff -r -I '^  client-secret: ' -x ztd.values.yaml "$work/plain" "$work/empty-file"
  check "an empty extra file: the run says it set no key" grep -q 'keys set: none$' "$work/log"
else fail "an empty extra file renders" "render failed"; fi

ZONE_VALUES=$zone ZONE_VALUES_EXTRA=$work/extra.yaml "$install" plan >"$work/plan" 2>&1
check "the extra file's atlsGateway.install adds the gateway to the plan" grep -q ' ztd-atls-gateway ' "$work/plan"
check "the plan names the zone file and the extra file" grep -q "Zone file: deployment/helm/ztd/zones/zone-b.yaml + install-time values $work/extra.yaml" "$work/plan"
check "without the extra file zone B plans no gateway" bash -c "! ZONE_VALUES='$zone' '$install' plan | grep -q ' ztd-atls-gateway '"

if render_to "$releases ztd-atls-gateway" "$work/layered" ZONE_VALUES_EXTRA="$work/extra.yaml"; then
  ok "zone B renders with the extra file"
  cp "$work/log" "$work/layered.log"
  check "the run names the extra file and the keys it set" grep -q "layered the install-time values file $work/extra.yaml over the zone file deployment/helm/ztd/zones/zone-b.yaml; keys set: atlsGateway.install atlsGateway.values.tlsSecret atlsGateway.values.trustCaCert atlsGateway.values.ingress.sourceRanges atlsGateway.values.ingress.service.loadBalancerIP atlsGateway.values.egress.enabled atlsGateway.values.egress.peer.address" "$work/layered.log"
  check "the run prints no layered value" bash -c "! grep -qE 'day-tls-secret-name|198\.51\.100\.7|203\.0\.113\.(9|20)|BEGIN CERTIFICATE' '$work/layered.log'"
  check "the gateway's values carry every layered value and keep the zone file's" python3 - "$work/layered/ztd-atls-gateway.values.yaml" "$work/extra.yaml" "$zone" <<'PY'
import sys, yaml
v, extra, zone = (yaml.safe_load(open(p)) for p in sys.argv[1:])
e, z = extra["atlsGateway"]["values"], zone["atlsGateway"]["values"]
assert v["tlsSecret"] == e["tlsSecret"] and v["trustCaCert"] == e["trustCaCert"], "tlsSecret, trustCaCert"
assert v["ingress"]["sourceRanges"] == ["198.51.100.7/32"], v["ingress"]["sourceRanges"]
assert v["ingress"]["service"]["loadBalancerIP"] == "203.0.113.9", "loadBalancerIP"
assert v["egress"]["enabled"] is True and v["egress"]["peer"]["address"] == "203.0.113.20", "egress"
# Maps merge: the zone file's keys beside the layered ones stay.
assert v["egress"]["peer"]["identity"] == z["egress"]["peer"]["identity"], "egress.peer.identity"
assert v["ingress"]["service"]["type"] == z["ingress"]["service"]["type"], "ingress.service.type"
assert v["ingress"]["perNode"] == z["ingress"]["perNode"], "ingress.perNode"
assert v["image"] == z["image"], "image"
PY
  check "the gateway's manifest carries the layered address, CIDR and balancer address" bash -c "grep -q '203.0.113.20' '$work/layered/ztd-atls-gateway.yaml' && grep -q '198.51.100.7/32' '$work/layered/ztd-atls-gateway.yaml' && grep -q 'loadBalancerIP: 203.0.113.9' '$work/layered/ztd-atls-gateway.yaml'"
  check "the umbrella reads the same merged zone" python3 -c '
import sys, yaml
u = yaml.safe_load(open(sys.argv[1]))["atlsGateway"]
assert u["install"] is True and u["values"]["egress"]["peer"]["address"] == "203.0.113.20", u' "$work/layered/ztd.values.yaml"
  check "every other release renders as without the extra file" bash -c "diff -r -I '^  client-secret: ' -x 'ztd.*' -x 'ztd-atls-gateway.*' '$work/plain' '$work/layered'"
else fail "zone B renders with the extra file" "render failed"; fi

# The merge on its own, through the umbrella's values (the zone file copied as the run sees it): the
# CI zone file with a few keys of its own.
python3 - "$root/deployment/helm/ztd/ci/values.yaml" "$work/zone-small.yaml" <<'PY'
import sys, yaml
z = yaml.safe_load(open(sys.argv[1]))
z["atlsGateway"] = {"namespace": "ztd-small", "values": {
    "ingress": {"sourceRanges": ["192.0.2.1/32", "192.0.2.2/32"], "service": {"type": "LoadBalancer"}},
    "egress": {"peer": {"name": "zone-x", "identity": "spiffe://x/gateway"}}}}
z["note"] = "kept"
z["shape"] = {"scalar": "was a scalar", "map": {"a": 1}}
yaml.safe_dump(z, open(sys.argv[2], "w"), sort_keys=False)
PY
# Values Helm (go-yaml) and PyYAML read differently: quoted they are strings for both, plain they are not.
echo 'quirks: {exp: "1e3", octal: "0o17", quoted-y: "y", quoted-n: "n", plus: "+1e3", lead: "08", clock: 12:30, frac: 1:30.5, bare: y, day: 2026-12-09}' >>"$work/zone-small.yaml"
cat >"$work/extra-small.yaml" <<'EOF'
atlsGateway:
  values:
    ingress: {sourceRanges: [198.51.100.0/30]}
    egress: {peer: null}
stamp: 2026-12-09
shape: {scalar: {now: a map}, map: plain}
quirks: {added: "1e3", late: 12:30}
EOF
merged() { # the merged zone document as the umbrella's values of a render of ztd
  ZONE_VALUES=$work/zone-small.yaml ZONE_VALUES_EXTRA=$1 RENDER_DIR=$work/small "$install" render ztd >"$work/log" 2>&1 || return 1
  cat "$work/small/ztd.values.yaml"
}
if merged "$work/extra-small.yaml" >"$work/small.yaml"; then
  check "a list replaces, never appends; null, a scalar over a map and a map over a scalar replace; the rest stays" python3 - "$work/small.yaml" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
g = d["atlsGateway"]
assert g["values"]["ingress"]["sourceRanges"] == ["198.51.100.0/30"], g["values"]["ingress"]
assert g["values"]["ingress"]["service"] == {"type": "LoadBalancer"}, "ingress.service"
assert g["values"]["egress"]["peer"] is None, "egress.peer"
assert g["namespace"] == "ztd-small" and d["note"] == "kept", "untouched keys"
assert str(d["stamp"]) == "2026-12-09", repr(d["stamp"])
assert d["shape"] == {"scalar": {"now": "a map"}, "map": "plain"}, d["shape"]
PY
  # Helm's own merge of the two files against what the run hands the umbrella, on a chart that
  # prints its values.
  mkdir -p "$work/probe/templates"
  printf 'apiVersion: v2\nname: probe\nversion: 0.1.0\n' >"$work/probe/Chart.yaml"
  echo '{{ toJson .Values }}' >"$work/probe/templates/values.yaml"
  helm template p "$work/probe" -f "$work/zone-small.yaml" -f "$work/extra-small.yaml" >"$work/helm-two.json"
  helm template p "$work/probe" -f "$work/small/ztd.values.yaml" >"$work/helm-merged.json"
  check "Helm reads from the merged document what it reads from the two files" cmp "$work/helm-two.json" "$work/helm-merged.json"
  check 'quoted "1e3", "y" and "08" stay strings, a plain 12:30 stays as Helm reads it' python3 - "$work/helm-merged.json" <<'PY'
import json, sys
v = json.loads([l for l in open(sys.argv[1]) if l.startswith("{")][0])["quirks"]
assert v["exp"] == "1e3" and v["quoted-y"] == "y" and v["lead"] == "08" and v["added"] == "1e3", v
assert v["clock"] == "12:30" and v["late"] == "12:30", v
PY
else fail "the small zone renders with its extra file" "render failed"; fi

mkdir -p "$work/caller"
cp "$work/extra-small.yaml" "$work/caller/day.yaml"
check "a relative path is taken from the caller's directory" bash -c "cd '$work/caller' && ZONE_VALUES='$work/zone-small.yaml' ZONE_VALUES_EXTRA=day.yaml '$install' plan 2>&1 | grep -q 'install-time values $work/caller/day.yaml'"

printf 'admission:\n  install: true\n' >"$work/admission.yaml"
check "admission.install from the extra file adds the admission release to the plan" bash -c "ZONE_VALUES='$zone' ZONE_VALUES_EXTRA='$work/admission.yaml' '$install' plan 2>/dev/null | grep -q ' gatekeeper '"
check "without it zone B plans no admission release" bash -c "! ZONE_VALUES='$zone' '$install' plan | grep -q ' gatekeeper '"
check "a process substitution is read" bash -c "ZONE_VALUES='$zone' ZONE_VALUES_EXTRA=<(cat '$work/admission.yaml') '$install' plan 2>/dev/null | grep -q ' gatekeeper '"
check "a directory is refused" bash -c "ZONE_VALUES='$zone' ZONE_VALUES_EXTRA='$work' '$install' plan 2>&1 | grep -q 'install-time values file not found: $work (ZONE_VALUES_EXTRA)'"

refused "a missing extra file is refused" "install-time values file not found: $work/nope.yaml" \
  env ZONE_VALUES="$zone" ZONE_VALUES_EXTRA="$work/nope.yaml" RENDER_DIR="$work/r1" "$install" render ztd
check "a missing extra file renders nothing" test ! -e "$work/r1"
if [ "$(id -u)" != 0 ]; then
  cp "$work/extra-small.yaml" "$work/locked.yaml"; chmod 000 "$work/locked.yaml"
  refused "an unreadable extra file is refused" "install-time values file not readable: $work/locked.yaml" \
    env ZONE_VALUES="$zone" ZONE_VALUES_EXTRA="$work/locked.yaml" "$install" plan
fi
printf -- '- a\n- b\n' >"$work/list.yaml"
refused "an extra file that is not a map is refused" "the install-time values file $work/list.yaml is not a map of values" \
  env ZONE_VALUES="$zone" ZONE_VALUES_EXTRA="$work/list.yaml" "$install" plan
printf 'a: [b\n' >"$work/broken.yaml"
refused "an extra file that is not YAML is refused" "the install-time values file $work/broken.yaml cannot be read as YAML" \
  env ZONE_VALUES="$zone" ZONE_VALUES_EXTRA="$work/broken.yaml" "$install" plan
check "the refusal prints no value of the file" bash -c "! grep -q '\[b' '$work/log'"

if [ "$failures" -eq 0 ]; then echo "every case passed"; else echo "$failures case(s) failed"; exit 1; fi
