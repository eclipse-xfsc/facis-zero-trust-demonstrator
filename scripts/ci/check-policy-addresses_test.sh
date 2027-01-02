#!/usr/bin/env bash
# Cases for check-policy-addresses.sh: an ipBlock planted in a rendering it is given fails the check,
# naming the policy; a zone file that turns the API lane on without Cilium (the derogation branch of
# the umbrella, an ipBlock to the API server's address) is reported, naming the zone file and the
# policy; an address with a port, an IPv6 address starting with "::" and Istio's negated block keys
# (notIpBlocks, notRemoteIpBlocks) fail, while host names and SPIFFE principals pass; the committed
# zone files pass, and in the composition of both directions only the attested gateway's edge lanes (each
# zone's -entry and -peer) name an address; the attested egress's role-scoped lane out is declared, and one
# selected by account alone fails; a connector-gateway render in a channel mode excuses no address, an
# entry's trust-list lane by address included (zone A's entry reads through its zone gateway's tunnel port,
# by selector); the demonstrator cluster's declared addresses pass, and an address anywhere else
# in its rendering fails, whatever its annotations, and a declared address in a rule of other ports or
# in a policy of another pod selector than the chart's fails too; an overlay that sets more than the
# two address keys, writes one as a dotted key, brings a key in by a merge key or holds a second
# document is refused by the check and by the installer; --overlay without --zone is refused; a
# missing render overlay fails its zone; that zone's admission release renders no network policy and
# nothing of release ztd at any stage; and the installer refuses to enforce its data plane while the
# live constraint lacks an allow-listed digest (stubbed cluster tools). Every input is written to a temporary directory.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
check=$here/check-policy-addresses.sh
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

# 1. A planted ipBlock: the CI zone's umbrella rendering with one ingress rule of the matrix lane
#    pdp-adapter-to-tsa widened to an address block.
helm template ztd "$root/deployment/helm/ztd" -n ztd-system -f "$root/deployment/helm/ztd/ci/values.yaml" >"$work/clean.yaml"
python3 - "$work/clean.yaml" "$work/ztd.yaml" <<'PY'
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
planted = False
for d in docs:
    if d.get("kind") == "NetworkPolicy" and d["metadata"]["name"] == "allow-pdp-adapter-to-tsa-ingress":
        d["spec"]["ingress"][0]["from"].append({"ipBlock": {"cidr": "10.0.0.0/8"}})
        planted = True
if not planted:
    sys.exit("the test found no allow-pdp-adapter-to-tsa-ingress to plant an ipBlock in")
yaml.safe_dump_all(docs, open(sys.argv[2], "w"), sort_keys=False)
PY
expect "a planted ipBlock fails, naming the policy" 1 \
  'FAIL planted: ztd NetworkPolicy ztd-mgmt/allow-pdp-adapter-to-tsa-ingress: key ipBlock' \
  --manifest planted "$work/ztd.yaml"
expect "the same rendering without it passes" 0 'planted: [0-9]+ policies, no undeclared address' \
  --manifest planted "$work/clean.yaml"

# 2. The derogation branch: the API lane on, Cilium off (and so no mesh, which the umbrella refuses
#    without Cilium). The umbrella renders the ipBlock lane and the check reports it.
python3 - "$root/deployment/helm/ztd/ci/values.yaml" "$work/derogated.yaml" <<'PY'
import sys, yaml
zone = yaml.safe_load(open(sys.argv[1]))
zone.setdefault("cni", {}).setdefault("cilium", {})["enabled"] = False
zone.setdefault("mesh", {})["mode"] = "none"
api = zone.setdefault("networkPolicy", {}).setdefault("kubeApi", {})
api["enabled"] = True
api["cidrs"] = ["172.18.0.0/16"]
for opening in ("meshControlPlane", "controlPlaneWebhooks", "identityServer"):
    zone["networkPolicy"].setdefault(opening, {})["enabled"] = False
yaml.safe_dump(zone, open(sys.argv[2], "w"), sort_keys=False)
PY
expect "a zone with the API lane and no Cilium is reported" 1 \
  "FAIL $work/derogated.yaml: ztd NetworkPolicy [a-z-]+/allow-kube-api-egress: key ipBlock" \
  "$work/derogated.yaml"

# 3. Addresses that a plain parse misses, each alone in an AuthorizationPolicy: an IPv4 address with
#    a port, a bracketed IPv6 address with a port, IPv6 addresses starting with "::" (loopback and
#    IPv4-mapped), and Istio's negated block keys. A host name with a port and a SPIFFE principal
#    are not addresses and pass.
# policy <file> <source or to> <key> <JSON list>: one AuthorizationPolicy with that one field.
policy() {
  local field
  case $2 in
    source) field="- from: [{source: {$3: $4}}]" ;;
    to) field="- to: [{operation: {$3: $4}}]" ;;
  esac
  cat >"$1" <<EOF
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: {name: planted, namespace: ztd-mgmt}
spec:
  action: ALLOW
  rules:
    $field
EOF
}
ap='planted: [a-z0-9-]+ AuthorizationPolicy ztd-mgmt/planted'
policy "$work/v4-port.yaml" to hosts '["10.0.0.1:8080"]'
expect "an IPv4 address with a port fails" 1 "FAIL $ap: address 10\.0\.0\.1 at spec\.rules\.0\.to\.0\.operation\.hosts\.0" \
  --manifest planted "$work/v4-port.yaml"
policy "$work/v6-port.yaml" to hosts '["[fd00::1]:8080"]'
expect "a bracketed IPv6 address with a port fails" 1 "FAIL $ap: address \[fd00::1\]:8080 at spec\.rules\.0\.to\.0\.operation\.hosts\.0" \
  --manifest planted "$work/v6-port.yaml"
policy "$work/v6-loopback.yaml" to hosts '["::1"]'
expect "an IPv6 address starting with :: fails" 1 "FAIL $ap: address ::1 at spec\.rules\.0\.to\.0\.operation\.hosts\.0" \
  --manifest planted "$work/v6-loopback.yaml"
policy "$work/v6-mapped.yaml" source principals '["::ffff:10.1.2.3"]'
expect "an IPv4-mapped IPv6 address fails" 1 "FAIL $ap: address ::ffff:10\.1\.2\.3 at spec\.rules\.0\.from\.0\.source\.principals\.0" \
  --manifest planted "$work/v6-mapped.yaml"
policy "$work/not-ip.yaml" source notIpBlocks '["::1"]'
expect "the key notIpBlocks fails" 1 "FAIL $ap: key notIpBlocks at spec\.rules\.0\.from\.0\.source\.notIpBlocks" \
  --manifest planted "$work/not-ip.yaml"
policy "$work/not-remote.yaml" source notRemoteIpBlocks '["::ffff:10.1.2.3"]'
expect "the key notRemoteIpBlocks fails" 1 "FAIL $ap: key notRemoteIpBlocks at spec\.rules\.0\.from\.0\.source\.notRemoteIpBlocks" \
  --manifest planted "$work/not-remote.yaml"
policy "$work/names.yaml" source principals '["cluster.local/ns/ztd-mgmt/sa/ztd-openbao-bootstrap"]'
printf -- '---\n' >>"$work/names.yaml"
policy "$work/names-to.yaml" to hosts '["openbao.ztd-mgmt.svc.cluster.local:8200"]'
cat "$work/names-to.yaml" >>"$work/names.yaml"
expect "a host name with a port and a SPIFFE principal pass" 0 'planted: 2 policies, no undeclared address' \
  --manifest planted "$work/names.yaml"

# 4. The Connector gateway's edge hops outside the mesh: declared only in a connector-gateway render
#    (--edge-manifest) and only in the exact shape the chart renders; the annotations alone admit nothing.
edge() { # file hop kind spec-yaml [route]
  { printf 'apiVersion: v1\nkind: %s\nmetadata:\n  name: edge\n  namespace: ztd-data\n  annotations:\n' "$3"
    printf '    ztd.facis.io/connector-hop: %s\n' "$2"
    [ -n "${5:-}" ] && printf '    ztd.facis.io/connector-route: %s\n' "$5"
    printf 'spec:\n%s\n' "$4"; } >"$1"
}
peer='  endpointSelector: {matchLabels: {io.cilium.k8s.policy.serviceaccount: ztd-connector-gateway}}
  egress: [{toCIDR: ["192.0.2.10/32"], toPorts: [{ports: [{port: "443", protocol: TCP}]}]}]'
entry='  podSelector: {matchLabels: {app: gw}}
  policyTypes: [Ingress]
  ingress: [{from: [{ipBlock: {cidr: 0.0.0.0/0}}], ports: [{protocol: TCP, port: 8443}]}]'
edge "$work/edge-peer.yaml" gateway-to-peer CiliumNetworkPolicy "$peer" egress:zone-b
expect "the gateway's egress to the peer entry is declared in a gateway render" 0 \
  'EDGE planted: edge-peer CiliumNetworkPolicy ztd-data/edge: declared Connector edge hop gateway-to-peer' \
  --edge-manifest planted "$work/edge-peer.yaml"
expect "the same hop outside a gateway render fails" 1 'FAIL planted: edge-peer CiliumNetworkPolicy ztd-data/edge: key toCIDR' \
  --manifest planted "$work/edge-peer.yaml"
edge "$work/edge-entry.yaml" outside-to-entry NetworkPolicy "$entry" ingress
expect "the entry's public ingress is declared in a gateway render" 0 'EDGE planted: edge-entry NetworkPolicy' \
  --edge-manifest planted "$work/edge-entry.yaml"
edge "$work/edge-noroute.yaml" gateway-to-peer CiliumNetworkPolicy "$peer"
expect "the hop annotation without a route fails" 1 'FAIL planted: edge-noroute CiliumNetworkPolicy ztd-data/edge: key toCIDR' \
  --edge-manifest planted "$work/edge-noroute.yaml"
edge "$work/edge-wide.yaml" gateway-to-peer CiliumNetworkPolicy '  endpointSelector: {matchLabels: {app: backend}}
  egress: [{toCIDR: ["10.0.0.0/8"]}]' egress
expect "a peer hop with another selector, a range and no ports fails" 1 'FAIL planted: edge-wide CiliumNetworkPolicy ztd-data/edge: key toCIDR' \
  --edge-manifest planted "$work/edge-wide.yaml"
edge "$work/edge-ingress.yaml" gateway-to-peer CiliumNetworkPolicy "$peer
  ingress: [{fromCIDR: [\"10.0.0.0/8\"]}]" egress
expect "a peer hop that also admits ingress fails" 1 'FAIL planted: edge-ingress CiliumNetworkPolicy ztd-data/edge: key fromCIDR' \
  --edge-manifest planted "$work/edge-ingress.yaml"
edge "$work/edge-kind.yaml" outside-to-entry CiliumNetworkPolicy "$peer" ingress
expect "an entry hop of another kind fails" 1 'FAIL planted: edge-kind CiliumNetworkPolicy ztd-data/edge: key toCIDR' \
  --edge-manifest planted "$work/edge-kind.yaml"
for bad in 0 '""' null; do
  edge "$work/edge-port.yaml" gateway-to-peer CiliumNetworkPolicy "  endpointSelector: {matchLabels: {io.cilium.k8s.policy.serviceaccount: ztd-connector-gateway}}
  egress: [{toCIDR: [\"192.0.2.10/32\"], toPorts: [{ports: [{port: $bad, protocol: TCP}]}]}]" egress:zone-b
  expect "a peer hop on port $bad (every port) fails" 1 'FAIL planted: edge-port CiliumNetworkPolicy ztd-data/edge: key toCIDR' \
    --edge-manifest planted "$work/edge-port.yaml"
done
edge "$work/edge-null.yaml" outside-to-entry NetworkPolicy '  podSelector: {matchLabels: {app: gw}}
  policyTypes: [Ingress]
  ingress: [{from: [{ipBlock: {cidr: 0.0.0.0/0}}], ports: [{protocol: TCP, port: null}]}]' ingress
expect "an entry hop without a port fails" 1 'FAIL planted: edge-null NetworkPolicy ztd-data/edge: key ipBlock' \
  --edge-manifest planted "$work/edge-null.yaml"
gw=$root/deployment/helm/connector-gateway
for bad in 0 70000 '""'; do
  if helm template g "$gw" -f "$gw/ci/values.yaml" --set-string "egress.peer.port=$bad" >/dev/null 2>"$work/gw.err"; then
    fail "the gateway chart refuses egress.peer.port=$bad" "it rendered"
  elif ! grep -q 'egress.peer.port must be one TCP port' "$work/gw.err"; then
    fail "the gateway chart refuses egress.peer.port=$bad" "$(head -1 "$work/gw.err")"
  else echo "ok    the gateway chart refuses egress.peer.port=$bad"; fi
done
if helm template g "$gw" -f "$gw/ci/values.yaml" -f "$gw/ci/ingress-values.yaml" --set-string ingress.port=0 >/dev/null 2>"$work/gw.err" \
  || ! grep -q 'ingress.port must be one TCP port' "$work/gw.err"; then
  fail "the gateway chart refuses ingress.port=0" "$(head -1 "$work/gw.err")"
else echo "ok    the gateway chart refuses ingress.port=0"; fi
python3 - "$work/ztd.yaml" "$work/annotated.yaml" <<'PY'
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
for d in docs:
    if d.get("kind") == "NetworkPolicy" and d["metadata"]["name"] == "allow-pdp-adapter-to-tsa-ingress":
        d["metadata"].setdefault("annotations", {}).update({"ztd.facis.io/connector-hop": "outside-to-entry", "ztd.facis.io/connector-route": "ingress"})
        d["spec"]["ingress"][0]["from"].append({"ipBlock": {"cidr": "10.0.0.0/8"}})
yaml.safe_dump_all(docs, open(sys.argv[2], "w"), sort_keys=False)
PY
expect "an in-mesh policy given the edge annotations still fails" 1 \
  'FAIL planted: annotated NetworkPolicy ztd-mgmt/allow-pdp-adapter-to-tsa-ingress: key ipBlock' \
  --edge-manifest planted "$work/annotated.yaml"

# 4b. The attested egress's lane out, selected by the shared account and the egress role's label (the
#     ingress pods carry the same account and get no lane): declared; a selector with any other label,
#     or the account alone, is not the chart's shape.
edge "$work/edge-role.yaml" gateway-to-peer CiliumNetworkPolicy '  endpointSelector: {matchLabels: {io.cilium.k8s.policy.serviceaccount: atls-gateway, app.kubernetes.io/component: egress}}
  egress: [{toCIDR: ["192.0.2.10/32"], toPorts: [{ports: [{port: "443", protocol: TCP}]}]}]' attested-egress:zone-b
expect "the attested egress's lane selected by account and role is declared" 0 \
  'EDGE planted: edge-role CiliumNetworkPolicy ztd-data/edge: declared Connector edge hop gateway-to-peer' \
  --edge-manifest planted "$work/edge-role.yaml"
edge "$work/edge-other-label.yaml" gateway-to-peer CiliumNetworkPolicy '  endpointSelector: {matchLabels: {io.cilium.k8s.policy.serviceaccount: atls-gateway, app.kubernetes.io/component: ingress}}
  egress: [{toCIDR: ["192.0.2.10/32"], toPorts: [{ports: [{port: "443", protocol: TCP}]}]}]' attested-egress:zone-b
expect "a lane out selecting the ingress role fails" 1 'FAIL planted: edge-other-label CiliumNetworkPolicy ztd-data/edge: key toCIDR' \
  --edge-manifest planted "$work/edge-other-label.yaml"
edge "$work/edge-account-only.yaml" gateway-to-peer CiliumNetworkPolicy '  endpointSelector: {matchLabels: {io.cilium.k8s.policy.serviceaccount: atls-gateway}}
  egress: [{toCIDR: ["192.0.2.10/32"], toPorts: [{ports: [{port: "443", protocol: TCP}]}]}]' attested-egress:zone-b
expect "an attested lane out selected by account alone fails" 1 'FAIL planted: edge-account-only CiliumNetworkPolicy ztd-data/edge: key toCIDR' \
  --edge-manifest planted "$work/edge-account-only.yaml"

# 4c. connector-gateway in a channel mode is no edge chart: its render names no address, and a lane out
#     planted in it, in the exact shape the direct mode renders, fails even as a gateway render.
helm template connector-gateway "$gw" -n ztd-data -f "$gw/ci/values.yaml" -f "$gw/ci/channel-values.yaml" >"$work/channel.yaml"
expect "the channel mode's render names no address" 0 'channel: 4 policies, no undeclared address' \
  --edge-manifest channel "$work/channel.yaml"
{ cat "$work/channel.yaml"; printf -- '---\n'; cat "$work/edge-peer.yaml"; } >"$work/channel-peer.yaml"
expect "a lane out in a channel-mode render fails, even as a gateway render" 1 \
  'FAIL channel: channel-peer CiliumNetworkPolicy ztd-data/edge: key toCIDR' \
  --edge-manifest channel "$work/channel-peer.yaml"
helm template ztd-edge "$gw" -n ztd-m3-b -f "$gw/ci/values.yaml" -f "$gw/ci/behind-channel-values.yaml" >"$work/behind.yaml"
{ cat "$work/behind.yaml"; printf -- '---\n'; cat "$work/edge-entry.yaml"; } >"$work/behind-entry.yaml"
expect "a public entry in a behind-channel render fails, even as a gateway render" 1 \
  'FAIL channel: behind-entry NetworkPolicy ztd-data/edge: key ipBlock' \
  --edge-manifest channel "$work/behind-entry.yaml"

# 4d. An entry's trust-list lane by address: an entry behind the channel reading its trust list by one
#     address (the shape the chart rendered before it refused it) is no declared hop, as a gateway render
#     too: the lane is selectors only, so any address in it fails, naming the policy.
helm template ztd-edge "$gw" -n ztd-data -f "$gw/ci/values.yaml" -f "$gw/ci/behind-channel-values.yaml" >"$work/trust-list.yaml"
python3 - "$work/trust-list.yaml" <<'PY'
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
for p in docs:
    if p.get("kind") == "NetworkPolicy" and p["metadata"]["name"] == "ztd-edge-trust-list":
        p["spec"]["egress"] = [{"to": [{"ipBlock": {"cidr": "192.0.2.20/32"}}], "ports": [{"protocol": "TCP", "port": 443}]}]
yaml.safe_dump_all(docs, open(sys.argv[1], "w"), sort_keys=False)
PY
expect "an entry's trust-list lane by address fails, even as a gateway render" 1 \
  'FAIL planted: trust-list NetworkPolicy ztd-data/ztd-edge-trust-list: key ipBlock' \
  --edge-manifest planted "$work/trust-list.yaml"
if grep -q '^EDGE .*trust-list' "$work/log"; then fail "no trust-list hop is declared" "an EDGE line for the trust-list lane"
else echo "ok    no trust-list hop is declared"; fi
# The entry reading through the tunnel port (ci/entry-proxy-values.yaml) names no address.
helm template ztd-edge "$gw" -n ztd-data -f "$gw/ci/values.yaml" -f "$gw/ci/entry-proxy-values.yaml" >"$work/entry-proxy.yaml"
expect "an entry's selector lane to the tunnel port names no address" 0 'proxy: .* no undeclared address' \
  --manifest proxy "$work/entry-proxy.yaml"

# 4e. The scenario-hook runner's public entry: declared only as the chart renders it (annotated, one
#     port 8443, IPv4 blocks no wider than /16) and only in a scenario-hooks render.
sh_chart=$root/deployment/helm/scenario-hooks
helm template scenario-hooks "$sh_chart" -n ztd-data -f "$sh_chart/ci/values.yaml" >"$work/hooks.yaml"
expect "the runner's entry is a declared administrative entry" 0 'hooks: 2 policies, no undeclared address' \
  --admin-manifest hooks "$work/hooks.yaml"
expect "the same render outside its chart's scan fails" 1 'FAIL hooks: hooks NetworkPolicy ztd-data/scenario-hooks: key ipBlock' \
  --manifest hooks "$work/hooks.yaml"
python3 - "$work" <<'PY'
import copy, sys, yaml
w = sys.argv[1]
docs = [d for d in yaml.safe_load_all(open(f"{w}/hooks.yaml")) if d]
def save(name, f):
    ds = copy.deepcopy(docs)
    f(ds)
    yaml.safe_dump_all(ds, open(f"{w}/{name}.yaml", "w"), sort_keys=False)
np = lambda ds: next(d for d in ds if d["kind"] == "NetworkPolicy")
ap = lambda ds: next(d for d in ds if d["kind"] == "AuthorizationPolicy")
save("hooks-other-port", lambda ds: np(ds)["spec"]["ingress"][0].__setitem__("ports", [{"port": 9090, "protocol": "TCP"}]))
save("hooks-wide", lambda ds: np(ds)["spec"]["ingress"][0]["from"].append({"ipBlock": {"cidr": "10.0.0.0/8"}}))
save("hooks-ap-port", lambda ds: ap(ds)["spec"]["rules"][0]["to"][0]["operation"].__setitem__("ports", ["9090"]))
def extra(ds):
    e = copy.deepcopy(np(ds)); e["metadata"]["name"] = "extra"; e["metadata"]["annotations"] = {}; ds.append(e)
save("hooks-extra", extra)
PY
expect "the entry on another port is not declared" 1 'FAIL hooks: hooks-other-port NetworkPolicy ztd-data/scenario-hooks: key ipBlock' \
  --admin-manifest hooks "$work/hooks-other-port.yaml"
expect "a range wider than /16 is not declared" 1 'FAIL hooks: hooks-wide NetworkPolicy ztd-data/scenario-hooks: key ipBlock' \
  --admin-manifest hooks "$work/hooks-wide.yaml"
expect "the mesh rule on another port is not declared" 1 'FAIL hooks: hooks-ap-port AuthorizationPolicy ztd-data/scenario-hooks-public: key ipBlocks' \
  --admin-manifest hooks "$work/hooks-ap-port.yaml"
expect "an unannotated policy with an address fails beside the entry" 1 'FAIL hooks: hooks-extra NetworkPolicy ztd-data/extra: key ipBlock' \
  --admin-manifest hooks "$work/hooks-extra.yaml"

# 5. The committed zone files, the CI zone file and the component charts.
expect "every committed zone file and component chart passes" 0 'no policy of any zone or component chart names an undeclared address'
# Both directions of the composition: the attested gateway's two edge lanes in each zone (zone A's
# entry and zone B's lane out serve B -> A), and nothing else of the composition names an address (zone A's
# entry reads its trust list through the zone gateway's tunnel port, by selector).
for edge_line in \
  'composition/zone-a.yaml: ztd-atls-gateway NetworkPolicy ztd-data/ztd-atls-gateway-entry: declared Connector edge hop outside-to-entry' \
  'composition/zone-a.yaml: ztd-atls-gateway CiliumNetworkPolicy ztd-data/ztd-atls-gateway-peer: declared Connector edge hop gateway-to-peer' \
  'composition/zone-b.yaml: ztd-atls-gateway NetworkPolicy ztd-m3-b/ztd-atls-gateway-entry: declared Connector edge hop outside-to-entry' \
  'composition/zone-b.yaml: ztd-atls-gateway CiliumNetworkPolicy ztd-m3-b/ztd-atls-gateway-peer: declared Connector edge hop gateway-to-peer'; do
  if grep -qF "EDGE deployment/helm/ztd/ci/$edge_line" "$work/log"; then echo "ok    the composed render declares: ${edge_line%%:*} ${edge_line#*NetworkPolicy }"
  else fail "the composed render declares: $edge_line" "not in the output"; fi
done
n_edge=$(grep -c '^EDGE deployment/helm/ztd/ci/composition/' "$work/log" || true)
if [ "$n_edge" = 4 ]; then echo "ok    the composition's only addresses are its four edge lanes"
else fail "the composition's only addresses are its four edge lanes" "$n_edge EDGE lines"; fi

# 5. The declared addresses. The demonstrator cluster's zone file, rendered with its overlay as the
#    installer renders it, passes with the API lane and the probe opening under its derogation and the
#    entry's source ranges reported as DECLARED, and exactly those. Each declared entry is an exact
#    (release, namespace, name, annotations, podSelector, direction, the rule's ports, cidr) read
#    against the zone facts, so an address anywhere
#    else fails, whatever its annotations: a planted ipBlock in an allow-matrix lane; one in a
#    derogated opening that names no address (controlPlaneWebhooks); an except list in a declared
#    one; a declared-bypass annotation on an allow-matrix policy; the same annotations on an
#    AuthorizationPolicy; 0.0.0.0/0 under a declared-bypass or a probe annotation in a policy of
#    another name (the security review's repro), as the probe opening's cidr, as an extra egress entry
#    of the API lane and among the entry's source ranges; an ingress ipBlock on the egress-only API
#    lane; a second, port-less rule of the API lane, an extra port, an endPort and another
#    podSelector there; ports on the probe opening, whose rule names none (every port, ADR-0018); the
#    entry's ingress without its listeners' ports or to every pod; the API lane copied into a
#    data-plane namespace; the entry's ingress read against a participant zone; a rendered manifest
#    checked without its zone file; and a participant's export egress on another port or from every
#    pod of its namespace.
ionos=$root/deployment/helm/ztd/zones/ionos.yaml
overlay=$root/deployment/helm/ztd/ci/ionos.overlay.yaml
facts=(--zone "$ionos" --overlay "$overlay")
expect "the demonstrator cluster passes, its API lane declared under the derogation" 0 \
  "DECLARED [^ ]*ionos.yaml: ztd NetworkPolicy ztd-mgmt/allow-kube-api-egress: key ipBlock at spec\.egress\.0\.to\.0\.ipBlock, declared opening kubeApi under the derogation calico-ambient" \
  "$ionos"
expect "the demonstrator cluster passes, its probe opening declared under the derogation" 0 \
  "DECLARED [^ ]*ionos.yaml: ztd NetworkPolicy ztd-data/allow-ambient-hostprobes: address 169\.254\.7\.127/32 at spec\.ingress\.0\.from\.0\.ipBlock\.cidr" \
  "$ionos"
expect "the demonstrator cluster passes, the entry's source ranges declared as the observability bypass" 0 \
  "DECLARED [^ ]*ionos.yaml: ztd NetworkPolicy ztd-observability/allow-telemetry-entry-ingress: key ipBlock .*declared bypass observability-export" \
  "$ionos"
# The exact DECLARED set of the demonstrator cluster: no more, no fewer.
"$check" "$ionos" >"$work/log" 2>&1 || true
sed -n 's/^DECLARED [^ ]*ionos\.yaml: \(.*\), declared .*/\1/p' "$work/log" | sort >"$work/declared"
sort >"$work/declared.want" <<'WANT'
ztd NetworkPolicy istio-system/allow-kube-api-egress: address 192.0.2.10/32 at spec.egress.0.to.0.ipBlock.cidr
ztd NetworkPolicy istio-system/allow-kube-api-egress: address 192.0.2.11/32 at spec.egress.0.to.1.ipBlock.cidr
ztd NetworkPolicy istio-system/allow-kube-api-egress: key ipBlock at spec.egress.0.to.0.ipBlock
ztd NetworkPolicy istio-system/allow-kube-api-egress: key ipBlock at spec.egress.0.to.1.ipBlock
ztd NetworkPolicy ztd-data/allow-ambient-hostprobes: address 169.254.7.127/32 at spec.ingress.0.from.0.ipBlock.cidr
ztd NetworkPolicy ztd-data/allow-ambient-hostprobes: key ipBlock at spec.ingress.0.from.0.ipBlock
ztd NetworkPolicy ztd-mgmt/allow-ambient-hostprobes: address 169.254.7.127/32 at spec.ingress.0.from.0.ipBlock.cidr
ztd NetworkPolicy ztd-mgmt/allow-ambient-hostprobes: key ipBlock at spec.ingress.0.from.0.ipBlock
ztd NetworkPolicy ztd-mgmt/allow-kube-api-egress: address 192.0.2.10/32 at spec.egress.0.to.0.ipBlock.cidr
ztd NetworkPolicy ztd-mgmt/allow-kube-api-egress: address 192.0.2.11/32 at spec.egress.0.to.1.ipBlock.cidr
ztd NetworkPolicy ztd-mgmt/allow-kube-api-egress: key ipBlock at spec.egress.0.to.0.ipBlock
ztd NetworkPolicy ztd-mgmt/allow-kube-api-egress: key ipBlock at spec.egress.0.to.1.ipBlock
ztd NetworkPolicy ztd-observability/allow-telemetry-entry-ingress: address 198.51.100.0/24 at spec.ingress.0.from.0.ipBlock.cidr
ztd NetworkPolicy ztd-observability/allow-telemetry-entry-ingress: key ipBlock at spec.ingress.0.from.0.ipBlock
WANT
if cmp -s "$work/declared" "$work/declared.want"; then echo "ok    the demonstrator cluster declares exactly its API lane, its probe openings and the entry's source range"
else
  diff "$work/declared.want" "$work/declared" >"$work/log" || true
  fail "the demonstrator cluster declares exactly its API lane, its probe openings and the entry's source range" "the DECLARED set differs (< wanted, > got)"
fi

mkdir -p "$work/ionos"
helm template ztd "$root/deployment/helm/ztd" -n ztd-system -f "$ionos" -f "$overlay" >"$work/ionos/ztd.yaml"
# The admission release of the same zone, opted in with admission.install and rendered by the installer
# at each of its four stages: no network policy, no plane namespace and no other object of release
# ztd, for which it would be a second owner (its install would fail, an adoption would take them over).
python3 - "$ionos" "$work/ionos-admission.yaml" <<'PY'
import sys, yaml
zone = yaml.safe_load(open(sys.argv[1]))
zone.setdefault("admission", {})["install"] = True
yaml.safe_dump(zone, open(sys.argv[2], "w"), sort_keys=False)
PY
for stage in 1 2 3 4; do
  title="the demonstrator cluster's admission release, stage $stage, renders no network policy and nothing of release ztd"
  if ! ADMISSION_STAGE=$stage ZONE_VALUES=$work/ionos-admission.yaml ZONE_OVERLAY=$overlay \
      RENDER_DIR=$work/admission-$stage "$root/scripts/install-zone/install.sh" render gatekeeper >"$work/log" 2>&1; then
    fail "$title" "it does not render"
  elif ! python3 - "$stage" "$work/ionos/ztd.yaml" "$work/admission-$stage/gatekeeper.yaml" >"$work/log" 2>&1 <<'PY'
import sys, yaml
stage = int(sys.argv[1])
ztd, admission = ([d for d in yaml.safe_load_all(open(p)) if d] for p in sys.argv[2:])
def key(d):
    return d["kind"], d["metadata"].get("namespace", ""), d["metadata"]["name"]
# The stage really is the one asked for, so that an empty or wrong render cannot pass.
kinds = {d["kind"] for d in admission}
got = ("ValidatingWebhookConfiguration" in kinds, "Provider" in kinds,
       any(d["apiVersion"].startswith("constraints.gatekeeper.sh/") for d in admission), "Namespace" in kinds)
if got != (True, stage >= 2, stage >= 3, stage >= 4):
    sys.exit(f"not stage {stage}: Gatekeeper, provider, constraints, pool rendered: {got}")
planes = {d["metadata"]["name"] for d in ztd if d["kind"] == "Namespace"}
if not {"ztd-mgmt", "ztd-data", "istio-system"} <= planes:
    sys.exit(f"release ztd renders the namespaces {sorted(planes)}, not the planes")
theirs = {key(d) for d in ztd}
bad = [key(d) for d in admission if d["kind"].endswith("NetworkPolicy") or key(d) in theirs
       or d["metadata"].get("namespace") in planes]
if bad:
    sys.exit("\n".join("/".join(k) for k in bad))
PY
  then fail "$title" "it renders them, or not the stage"
  else echo "ok    $title"; fi
done
# plant <case>: the ionos rendering of the release ztd with one case planted, into $work/<case>/ztd.yaml.
plant() {
  mkdir -p "$work/$1"
  python3 - "$work/ionos/ztd.yaml" "$work/$1/ztd.yaml" "$1" <<'PY'
import copy, sys, yaml
src, out, case = sys.argv[1:]
docs = [d for d in yaml.safe_load_all(open(src)) if d]
def find(kind, ns, name):
    for d in docs:
        if d["kind"] == kind and d["metadata"].get("namespace") == ns and d["metadata"]["name"] == name:
            return d
    sys.exit(f"the test found no {kind} {ns}/{name} to plant in")
def policy(ns, name, annotations, ingress=None, egress=None):
    spec = {"podSelector": {}, "policyTypes": [t for t, r in (("Ingress", ingress), ("Egress", egress)) if r]}
    if ingress:
        spec["ingress"] = ingress
    if egress:
        spec["egress"] = egress
    docs.append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                 "metadata": {"name": name, "namespace": ns, "annotations": annotations}, "spec": spec})
WIDE = {"ipBlock": {"cidr": "0.0.0.0/0"}}
if case == "lane":
    find("NetworkPolicy", "ztd-mgmt", "allow-pdp-adapter-to-tsa-ingress")["spec"]["ingress"][0]["from"].append({"ipBlock": {"cidr": "10.0.0.0/8"}})
elif case == "webhook":
    find("NetworkPolicy", "istio-system", "allow-control-plane-webhooks-istiod")["spec"]["ingress"][0]["from"].append({"ipBlock": {"cidr": "10.0.0.0/8"}})
elif case == "except":
    find("NetworkPolicy", "ztd-mgmt", "allow-kube-api-egress")["spec"]["egress"][0]["to"][0]["ipBlock"]["except"] = ["192.0.2.12/32"]
elif case == "matrix-bypass":
    d = find("NetworkPolicy", "ztd-mgmt", "allow-pdp-adapter-to-tsa-ingress")
    d["metadata"]["annotations"]["ztd.facis.io/declared-bypass"] = "observability-export"
    d["spec"]["ingress"][0]["from"].append({"ipBlock": {"cidr": "10.0.0.0/8"}})
elif case == "authorization":
    docs.append({"apiVersion": "security.istio.io/v1", "kind": "AuthorizationPolicy",
                 "metadata": {"name": "planted", "namespace": "ztd-mgmt", "annotations": {
                     "ztd.facis.io/derogation": "calico-ambient", "ztd.facis.io/declared-opening": "kubeApi",
                     "ztd.facis.io/declared-bypass": "observability-export"}},
                 "spec": {"action": "ALLOW", "rules": [{"from": [{"source": {"ipBlocks": ["10.0.0.0/8"]}}]}]}})
elif case == "wide-bypass":
    policy("ztd-data", "anything", {"ztd.facis.io/declared-bypass": "observability-export"},
           ingress=[{"from": [WIDE]}], egress=[{"to": [WIDE]}])
elif case == "wide-probe-name":
    policy("ztd-mgmt", "probes-wide", {"ztd.facis.io/derogation": "calico-ambient",
                                       "ztd.facis.io/declared-opening": "ambientHostProbes"}, ingress=[{"from": [WIDE]}])
elif case == "wide-probe":
    find("NetworkPolicy", "ztd-data", "allow-ambient-hostprobes")["spec"]["ingress"][0]["from"][0]["ipBlock"]["cidr"] = "0.0.0.0/0"
elif case == "api-wide":
    find("NetworkPolicy", "ztd-mgmt", "allow-kube-api-egress")["spec"]["egress"][0]["to"].append(WIDE)
elif case == "api-ingress":
    d = find("NetworkPolicy", "ztd-mgmt", "allow-kube-api-egress")
    d["spec"]["policyTypes"].append("Ingress")
    d["spec"]["ingress"] = [{"from": [{"ipBlock": {"cidr": "10.0.0.0/8"}}]}]
elif case == "entry-wide":
    find("NetworkPolicy", "ztd-observability", "allow-telemetry-entry-ingress")["spec"]["ingress"][0]["from"].append(WIDE)
elif case == "api-no-ports":
    find("NetworkPolicy", "ztd-mgmt", "allow-kube-api-egress")["spec"]["egress"].append({"to": [{"ipBlock": {"cidr": "192.0.2.10/32"}}]})
elif case == "api-other-port":
    find("NetworkPolicy", "ztd-mgmt", "allow-kube-api-egress")["spec"]["egress"][0]["ports"].append({"port": 22, "protocol": "TCP"})
elif case == "api-end-port":
    find("NetworkPolicy", "ztd-mgmt", "allow-kube-api-egress")["spec"]["egress"][0]["ports"][0]["endPort"] = 65535
elif case == "api-selector":
    find("NetworkPolicy", "ztd-mgmt", "allow-kube-api-egress")["spec"]["podSelector"] = {"matchLabels": {"app": "x"}}
elif case == "probe-ports":
    find("NetworkPolicy", "ztd-data", "allow-ambient-hostprobes")["spec"]["ingress"][0]["ports"] = [{"port": 8080, "protocol": "TCP"}]
elif case == "entry-no-ports":
    del find("NetworkPolicy", "ztd-observability", "allow-telemetry-entry-ingress")["spec"]["ingress"][0]["ports"]
elif case == "entry-selector":
    find("NetworkPolicy", "ztd-observability", "allow-telemetry-entry-ingress")["spec"]["podSelector"] = {}
elif case == "api-foreign-ns":
    d = copy.deepcopy(find("NetworkPolicy", "ztd-mgmt", "allow-kube-api-egress"))
    d["metadata"]["namespace"] = "ztd-data"
    docs.append(d)
else:
    sys.exit(f"unknown case {case}")
yaml.safe_dump_all(docs, open(out, "w"), sort_keys=False)
PY
}
# planted <case> <title> <pattern>: the case fails against the demonstrator cluster's facts.
planted() {
  plant "$1"
  expect "$2" 1 "$3" --manifest planted "${facts[@]}" "$work/$1/ztd.yaml"
}
F='FAIL planted: ztd'
planted lane "an ipBlock planted in an allow-matrix lane of the demonstrator cluster fails" \
  "$F NetworkPolicy ztd-mgmt/allow-pdp-adapter-to-tsa-ingress: key ipBlock"
planted webhook "an ipBlock in a derogated opening that names no address fails" \
  "$F NetworkPolicy istio-system/allow-control-plane-webhooks-istiod: key ipBlock"
planted except "an except list in the declared API lane fails" \
  "$F NetworkPolicy ztd-mgmt/allow-kube-api-egress: address 192\.0\.2\.12/32 at spec\.egress\.0\.to\.0\.ipBlock\.except\.0"
planted matrix-bypass "a declared-bypass annotation on an allow-matrix policy declares nothing" \
  "$F NetworkPolicy ztd-mgmt/allow-pdp-adapter-to-tsa-ingress: key ipBlock"
planted authorization "the declaring annotations on an AuthorizationPolicy declare nothing" \
  "$F AuthorizationPolicy ztd-mgmt/planted: key ipBlocks"
planted wide-bypass "0.0.0.0/0 both ways in a data-plane policy of another name under the bypass annotation fails" \
  "$F NetworkPolicy ztd-data/anything: address 0\.0\.0\.0/0 at spec\.egress\.0\.to\.0\.ipBlock\.cidr"
planted wide-probe-name "0.0.0.0/0 under the probe opening's annotations in a policy of another name fails" \
  "$F NetworkPolicy ztd-mgmt/probes-wide: address 0\.0\.0\.0/0 at spec\.ingress\.0\.from\.0\.ipBlock\.cidr"
planted wide-probe "0.0.0.0/0 as the probe opening's cidr fails" \
  "$F NetworkPolicy ztd-data/allow-ambient-hostprobes: address 0\.0\.0\.0/0 at spec\.ingress\.0\.from\.0\.ipBlock\.cidr"
planted api-wide "an extra 0.0.0.0/0 egress entry in the declared API lane fails" \
  "$F NetworkPolicy ztd-mgmt/allow-kube-api-egress: address 0\.0\.0\.0/0 at spec\.egress\.0\.to\.2\.ipBlock\.cidr"
planted api-ingress "an ingress ipBlock on the egress-only API lane fails" \
  "$F NetworkPolicy ztd-mgmt/allow-kube-api-egress: address 10\.0\.0\.0/8 at spec\.ingress\.0\.from\.0\.ipBlock\.cidr"
planted entry-wide "0.0.0.0/0 among the entry's source ranges fails" \
  "$F NetworkPolicy ztd-observability/allow-telemetry-entry-ingress: address 0\.0\.0\.0/0 at spec\.ingress\.0\.from\.1\.ipBlock\.cidr"
planted api-no-ports "a second egress rule of the API lane to an API address on every port fails" \
  "$F NetworkPolicy ztd-mgmt/allow-kube-api-egress: address 192\.0\.2\.10/32 at spec\.egress\.1\.to\.0\.ipBlock\.cidr"
planted api-other-port "the API lane on a port beside networkPolicy.kubeApi.ports fails" \
  "$F NetworkPolicy ztd-mgmt/allow-kube-api-egress: address 192\.0\.2\.10/32 at spec\.egress\.0\.to\.0\.ipBlock\.cidr"
planted api-end-port "the API lane widened to a port range (endPort) fails" \
  "$F NetworkPolicy ztd-mgmt/allow-kube-api-egress: address 192\.0\.2\.10/32 at spec\.egress\.0\.to\.0\.ipBlock\.cidr"
planted api-selector "the API lane with another podSelector than the chart's fails" \
  "$F NetworkPolicy ztd-mgmt/allow-kube-api-egress: key ipBlock at spec\.egress\.0\.to\.0\.ipBlock"
planted probe-ports "the probe opening's rule naming ports is not the chart's (it is on every port, ADR-0018) and fails" \
  "$F NetworkPolicy ztd-data/allow-ambient-hostprobes: address 169\.254\.7\.127/32 at spec\.ingress\.0\.from\.0\.ipBlock\.cidr"
planted entry-no-ports "the entry's ingress on every port, not its listeners, fails" \
  "$F NetworkPolicy ztd-observability/allow-telemetry-entry-ingress: address 198\.51\.100\.0/24 at spec\.ingress\.0\.from\.0\.ipBlock\.cidr"
planted entry-selector "the entry's ingress to every pod of the namespace, not the entry's, fails" \
  "$F NetworkPolicy ztd-observability/allow-telemetry-entry-ingress: address 198\.51\.100\.0/24 at spec\.ingress\.0\.from\.0\.ipBlock\.cidr"
planted api-foreign-ns "the API lane copied into a data-plane namespace fails there" \
  "$F NetworkPolicy ztd-data/allow-kube-api-egress: key ipBlock at spec\.egress\.0\.to\.0\.ipBlock"
expect "the entry's ingress read against a participant zone's facts fails" 1 \
  "$F NetworkPolicy ztd-observability/allow-telemetry-entry-ingress: address 198\.51\.100\.0/24" \
  --manifest planted --zone "$root/deployment/helm/ztd/zones/zone-a.yaml" "$work/ionos/ztd.yaml"
expect "the demonstrator cluster's rendering checked without its zone file declares nothing" 1 \
  "$F NetworkPolicy ztd-mgmt/allow-kube-api-egress: key ipBlock" --manifest planted "$work/ionos/ztd.yaml"
expect "the same rendering with its zone facts and no planted address passes" 0 \
  'planted: [0-9]+ policies, no address but the declared ones' --manifest planted "${facts[@]}" "$work/ionos/ztd.yaml"

# A participant zone's export egress to the entry's address (a /32, telemetryExport.entry.address) is
# declared against its own facts, and fails against the demonstrator cluster's or with another address.
mkdir -p "$work/participant"
python3 - "$root/deployment/helm/ztd/zones/zone-a.yaml" "$work/participant/zone.yaml" <<'PY'
import sys, yaml
zone = yaml.safe_load(open(sys.argv[1]))
zone["telemetryExport"]["entry"]["address"] = "192.0.2.20/32"
yaml.safe_dump(zone, open(sys.argv[2], "w"), sort_keys=False)
PY
helm template ztd "$root/deployment/helm/ztd" -n ztd-system -f "$work/participant/zone.yaml" >"$work/participant/ztd.yaml"
expect "a participant zone's export egress to the entry's /32 is declared against its own facts" 0 \
  "DECLARED planted: ztd NetworkPolicy ztd-mgmt/allow-telemetry-export-egress: address 192\.0\.2\.20/32 at spec\.egress\.0\.to\.0\.ipBlock\.cidr, declared bypass observability-export" \
  --manifest planted --zone "$work/participant/zone.yaml" "$work/participant/ztd.yaml"
expect "the same export egress read against the demonstrator cluster's facts fails" 1 \
  "$F NetworkPolicy ztd-mgmt/allow-telemetry-export-egress: address 192\.0\.2\.20/32" \
  --manifest planted "${facts[@]}" "$work/participant/ztd.yaml"
# exportcase <name> <python statement on d, the export policy>: the participant rendering of the release
# ztd with it changed, into $work/participant/<name>/ztd.yaml.
exportcase() {
  mkdir -p "$work/participant/$1"
  python3 - "$work/participant/ztd.yaml" "$work/participant/$1/ztd.yaml" "$2" <<'PY'
import sys, yaml
src, out, change = sys.argv[1:]
docs = [d for d in yaml.safe_load_all(open(src)) if d]
d = next(x for x in docs if x["kind"] == "NetworkPolicy" and x["metadata"]["name"] == "allow-telemetry-export-egress")
exec(change)
yaml.safe_dump_all(docs, open(out, "w"), sort_keys=False)
PY
}
exportcase other-port 'd["spec"]["egress"][0]["ports"] = [{"port": 4318, "protocol": "TCP"}]'
expect "an export egress on another port than the entry's fails" 1 \
  "$F NetworkPolicy ztd-mgmt/allow-telemetry-export-egress: address 192\.0\.2\.20/32" \
  --manifest planted --zone "$work/participant/zone.yaml" "$work/participant/other-port/ztd.yaml"
exportcase selector 'd["spec"]["podSelector"] = {}'
expect "an export egress from every pod of the namespace, not the gateway's, fails" 1 \
  "$F NetworkPolicy ztd-mgmt/allow-telemetry-export-egress: address 192\.0\.2\.20/32" \
  --manifest planted --zone "$work/participant/zone.yaml" "$work/participant/selector/ztd.yaml"
sed -i 's#192\.0\.2\.20/32#192.0.2.21/32#' "$work/participant/ztd.yaml"
expect "an export egress to another address than the entry's fails" 1 \
  "$F NetworkPolicy ztd-mgmt/allow-telemetry-export-egress: address 192\.0\.2\.21/32" \
  --manifest planted --zone "$work/participant/zone.yaml" "$work/participant/ztd.yaml"

# 6. A render overlay sets only the two address keys. The list is held once
#    (scripts/install-zone/overlay-keys.py) and both of its readers refuse the same overlays: the
#    check's --overlay (render-zones.sh's overlay_keys) and the installer's ZONE_OVERLAY, before it
#    renders anything. Refused: a key outside the list (zone.role), mesh.mode, the allowed path written
#    as one dotted key, mesh.mode brought in by a YAML merge key, and a second document.
mkdir -p "$work/overlays"
cat "$overlay" >"$work/overlays/other.yaml"
printf 'zone:\n  role: participant\n' >>"$work/overlays/other.yaml"
cat "$overlay" >"$work/overlays/mode.yaml"
printf 'mesh:\n  mode: sidecar\n' >>"$work/overlays/mode.yaml"
printf '%s\n' "networkPolicy.kubeApi.cidrs: ['0.0.0.0/0']" >"$work/overlays/dotted.yaml"
cat "$overlay" >"$work/overlays/merge.yaml"
printf '%s\n' '<<: {mesh: {mode: sidecar}}' >>"$work/overlays/merge.yaml"
cat "$overlay" >"$work/overlays/second.yaml"
printf -- '---\nmesh:\n  mode: sidecar\n' >>"$work/overlays/second.yaml"
# refused <case> <title> <pattern>: both readers refuse the overlay, naming why.
refused() {
  local file=$work/overlays/$1.yaml title=$2 pattern=$3
  expect "$title: refused by the check" 2 "$pattern" \
    --manifest planted --zone "$ionos" --overlay "$file" "$work/ionos/ztd.yaml"
  if ZONE_VALUES=$ionos ZONE_OVERLAY=$file RENDER_DIR=$work/overlays/$1-render \
      "$root/scripts/install-zone/install.sh" render zone-policy >"$work/log" 2>&1; then
    fail "$title: refused by the installer" "rendered"
  elif ! grep -qE -- "$pattern" "$work/log"; then
    fail "$title: refused by the installer" "refused, but the output does not match /$pattern/"
  elif [ -e "$work/overlays/$1-render" ] && [ -n "$(ls -A "$work/overlays/$1-render")" ]; then
    fail "$title: refused by the installer" "it rendered into the render directory before refusing"
  else echo "ok    $title: refused by the installer"; fi
}
only='an overlay may set only networkPolicy\.kubeApi\.cidrs, observabilityBackends\.entry\.sourceRanges'
refused other "an overlay that sets a key outside the list" "sets zone\.role; $only"
refused mode "an overlay that sets mesh.mode" "sets mesh\.mode; $only"
refused dotted "an overlay that writes an allowed path as one dotted key" \
  "sets the key 'networkPolicy\.kubeApi\.cidrs' at the top \(a key may not hold a \"\.\"\)"
refused merge "an overlay that brings mesh.mode in through a merge key" "sets mesh\.mode; $only"
refused second "an overlay of two YAML documents" "holds 2 YAML documents"
expect "the CI overlay itself is accepted by the check" 0 'planted: [0-9]+ policies, no address but the declared ones' \
  --manifest planted --zone "$ionos" --overlay "$overlay" "$work/ionos/ztd.yaml"

# 7. The usage errors of --manifest: --overlay without --zone.
expect "--overlay without --zone is refused" 2 '^--overlay needs --zone$' \
  --manifest planted --overlay "$overlay" "$work/ionos/ztd.yaml"

# 8. The render overlay of zones/ionos.yaml missing: the zone is reported, naming the overlay, on a copy
#    of the tree without it (the committed overlay is never touched).
mkdir -p "$work/tree/scripts" "$work/tree/deployment/helm"
cp -r "$root/scripts/ci" "$root/scripts/install-zone" "$root/scripts/tools" "$work/tree/scripts/"
cp -r "$root/deployment/helm/ztd" "$work/tree/deployment/helm/"
rm "$work/tree/deployment/helm/ztd/ci/ionos.overlay.yaml"
if "$work/tree/scripts/ci/check-policy-addresses.sh" "$work/tree/deployment/helm/ztd/zones/ionos.yaml" >"$work/log" 2>&1; then
  fail "a missing render overlay fails the zone, naming it" "exit 0"
elif ! grep -q 'FAIL deployment/helm/ztd/zones/ionos\.yaml: the render overlay deployment/helm/ztd/ci/ionos\.overlay\.yaml is missing' "$work/log"; then
  fail "a missing render overlay fails the zone, naming it" "the output does not name the missing overlay"
else echo "ok    a missing render overlay fails the zone, naming it"; fi

# 9. The installer's allow-list preflight on the demonstrator cluster's ambient umbrella, which renders a
#    data plane: with the data plane enforced and the policy kept by Argo CD, `install ztd` is refused
#    while the live constraint lacks a digest of the zone's allow-list. No cluster: kubectl and helm are
#    stubs on PATH and the kubeconfig is empty; the stub helm fails, so a run that passes the
#    preflight stops at its first render, before any deploy.
mkdir -p "$work/stub"
cat >"$work/stub/kubectl" <<'STUB'
#!/bin/sh
case "$*" in
  "--context stub version"*) ;;
  "config view"*) echo '{"apiVersion": "v1", "kind": "Config"}' ;;
  "get k8sztdallowedrepositories ztd-allowed-repositories -o json") echo "$STUB_CONSTRAINT" ;;
  *) echo "stub kubectl: unexpected call: $*" >&2; exit 1 ;;
esac
STUB
printf '#!/bin/sh\necho "stub helm: $*" >&2\nexit 1\n' >"$work/stub/helm"
chmod +x "$work/stub/kubectl" "$work/stub/helm"
digest=registry.example.invalid/image@sha256:$(printf 'a%.0s' $(seq 64))
python3 - "$ionos" "$work/ionos-enforced.yaml" "$digest" <<'PY'
import sys, yaml
zone = yaml.safe_load(open(sys.argv[1]))
zone["admission"] = {"install": False, "enforceDataPlane": True, "policy": {"managedBy": "argocd"}}
zone["admissionProvider"]["trust"]["allowedDigests"] = [sys.argv[3]]
yaml.safe_dump(zone, open(sys.argv[2], "w"), sort_keys=False)
PY
# preflight <title> <allowedDigests of the live constraint> <text the stopped run must print>
preflight() {
  if PATH="$work/stub:$PATH" KUBECONFIG=/dev/null KUBE_CONTEXT=stub ZONE_VALUES=$work/ionos-enforced.yaml \
      ZONE_OVERLAY=$overlay STUB_CONSTRAINT="{\"spec\": {\"parameters\": {\"allowedDigests\": [$2]}}}" \
      "$root/scripts/install-zone/install.sh" install ztd >"$work/log" 2>&1; then fail "$1" "exit 0"
  elif ! grep -qF -- "$3" "$work/log"; then fail "$1" "the output does not hold: $3"
  else echo "ok    $1"; fi
}
preflight "the ambient umbrella is refused while Argo CD's constraint lacks an allow-listed digest" "" \
  "ztd-allowed-repositories lacks the allow-listed digest(s) $digest"
preflight "the ambient umbrella passes that preflight once the constraint holds the digest" "\"$digest\"" \
  "release ztd does not render"

if [ "$failures" -ne 0 ]; then
  echo "$failures case(s) failed"
  exit 1
fi
echo "every case passed"
