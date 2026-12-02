#!/usr/bin/env bash
# Cases for check-policy-l7-owner.sh: an http rule planted in a rendered Cilium policy fails the check,
# naming the policy, its namespace and the rule kind; a kafka rule in the second entry of a specs list
# too; each port field that sends traffic to Cilium's L7 proxy without a rule (listener, serverNames,
# terminatingTLS, originatingTLS), and an Envoy configuration of Cilium, fail too; an allow-matrix policy whose owner annotation is removed fails, naming the policy, its namespace
# and its kind, at both layers (a NetworkPolicy of the umbrella and an AuthorizationPolicy of
# zone-policy); a dns rule passes; the channel modes' hops pass with their owner; the composed render of
# each zone passes, and fails with two owners on one path, with a hop out of the mesh in a channel mode,
# or with an HTTP upstream port behind a TLS upstream; both sides of the entry hop are one path in zone B,
# and rules are matched as one path by selector containment, pairwise, never chained (5d, 5e); the
# attested ingress's upstream Service fails on a port or target that differs, a named target, other pods,
# or, in a composed render, its absence, and is a SKIP line elsewhere, and a port whose appProtocol (read
# before its name, as Istio does) or UDP protocol does not match the upstream protocol (5f); the clean renderings and the
# committed zone files pass. Every input is written to a temporary directory.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
check=$here/check-policy-l7-owner.sh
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

# The CI zone's renderings: the umbrella, and zone-policy through the installer (which also renders
# ztd-openbao).
zone=$root/deployment/helm/ztd/ci/values.yaml
helm template ztd "$root/deployment/helm/ztd" -n ztd-system -f "$zone" >"$work/ztd.yaml"
ZONE_VALUES=$zone RENDER_DIR=$work/mesh "$root/scripts/install-zone/install.sh" render zone-policy >/dev/null
cp "$work/mesh/zone-policy.yaml" "$work/zone-policy.yaml"

# plant <in> <out> <python statement on the list of documents `docs`>: a planted copy of a rendering;
# the statement sets `planted` true when it found its target
plant() {
  python3 - "$1" "$2" "$3" <<'PY'
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
planted = False
def named(kind, name):
    return [d for d in docs if d.get("kind") == kind and d["metadata"]["name"] == name]
exec(sys.argv[3])
if not planted:
    sys.exit("the test found nothing to plant in: " + sys.argv[3])
yaml.safe_dump_all(docs, open(sys.argv[2], "w"), sort_keys=False)
PY
}

# 1. An http rule in a rendered Cilium policy: the API lane of the management plane.
mkdir -p "$work/http"
plant "$work/ztd.yaml" "$work/http/ztd.yaml" '
for d in docs:
    if d.get("kind") == "CiliumNetworkPolicy" and d["metadata"]["name"] == "allow-kube-api-egress" and d["metadata"]["namespace"] == "ztd-mgmt":
        d["spec"]["egress"][0]["toPorts"] = [{"ports": [{"port": "443", "protocol": "TCP"}], "rules": {"http": [{"method": "GET"}]}}]
        planted = True'
expect "a planted http rule fails, naming the policy, its namespace and the rule kind" 1 \
  'FAIL planted: ztd CiliumNetworkPolicy ztd-mgmt/allow-kube-api-egress: L7 rule http at spec\.egress\.0\.toPorts\.0\.rules\.http' \
  --manifest planted "$work/http/ztd.yaml"

# 2. A kafka rule in the second entry of a specs list, on a cluster-wide policy.
mkdir -p "$work/kafka"
python3 - "$work/kafka/extra.yaml" <<'PY'
import sys, yaml
yaml.safe_dump({"apiVersion": "cilium.io/v2", "kind": "CiliumClusterwideNetworkPolicy",
                "metadata": {"name": "planted-kafka"},
                "specs": [{"endpointSelector": {}, "egress": [{"toEntities": ["kube-apiserver"]}]},
                          {"endpointSelector": {}, "ingress": [{"toPorts": [{"ports": [{"port": "9092"}], "rules": {"kafka": [{"topic": "t"}]}}]}]}]},
               open(sys.argv[1], "w"))
PY
expect "a kafka rule in specs[1] of a cluster-wide policy fails" 1 \
  'FAIL planted: extra CiliumClusterwideNetworkPolicy <cluster>/planted-kafka: L7 rule kafka at specs\.1\.ingress\.0\.toPorts\.0\.rules\.kafka' \
  --manifest planted "$work/kafka/extra.yaml"

# 3. A dns rule is not L7 enforcement on a meshed path: it passes.
mkdir -p "$work/dns"
python3 - "$work/dns/extra.yaml" <<'PY'
import sys, yaml
yaml.safe_dump({"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
                "metadata": {"name": "dns-aware", "namespace": "ztd-data"},
                "spec": {"endpointSelector": {}, "egress": [{"toPorts": [{"ports": [{"port": "53", "protocol": "ANY"}], "rules": {"dns": [{"matchPattern": "*"}]}}]}]}},
               open(sys.argv[1], "w"))
PY
expect "a dns rule passes" 0 "planted: 1 Cilium objects, 0 allow-matrix policies, none sends traffic to Cilium's L7 proxy" \
  --manifest planted "$work/dns/extra.yaml"

# 3b. Each port field that sends traffic to Cilium's proxy without an L7 rule, one per policy, and an
# Envoy configuration of Cilium, namespaced and cluster-wide.
mkdir -p "$work/proxy"
python3 - "$work/proxy" <<'PY'
import sys, yaml
fields = {"listener": {"envoyConfig": {"kind": "CiliumEnvoyConfig", "name": "x"}, "name": "l"},
          "serverNames": ["outbound_.8080_._.tsa-policy-engine.ztd-mgmt.svc.cluster.local"],
          "terminatingTLS": {"secret": {"name": "t"}},
          "originatingTLS": {"secret": {"name": "t"}}}
for k, v in fields.items():
    yaml.safe_dump({"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
                    "metadata": {"name": f"planted-{k.lower()}", "namespace": "ztd-data"},
                    "spec": {"endpointSelector": {}, "egress": [{"toPorts": [{"ports": [{"port": "8080", "protocol": "TCP"}], k: v}]}]}},
                   open(f"{sys.argv[1]}/{k}.yaml", "w"))
for kind, ns in (("CiliumEnvoyConfig", "ztd-mgmt"), ("CiliumClusterwideEnvoyConfig", None)):
    meta = {"name": "planted-envoy"} | ({"namespace": ns} if ns else {})
    yaml.safe_dump({"apiVersion": "cilium.io/v2", "kind": kind, "metadata": meta,
                    "spec": {"services": [{"name": "tsa-policy-engine", "namespace": "ztd-mgmt"}], "resources": []}},
                   open(f"{sys.argv[1]}/{kind}.yaml", "w"))
PY
for k in listener serverNames terminatingTLS originatingTLS; do
  expect "the field $k without an L7 rule fails, naming the policy and the field" 1 \
    "FAIL planted: $k CiliumNetworkPolicy ztd-data/planted-${k,,}: redirect to Cilium's proxy $k at spec\.egress\.0\.toPorts\.0\.$k" \
    --manifest planted "$work/proxy/$k.yaml"
done
expect "a CiliumEnvoyConfig fails, naming it" 1 \
  'FAIL planted: CiliumEnvoyConfig CiliumEnvoyConfig ztd-mgmt/planted-envoy: an Envoy configuration of Cilium' \
  --manifest planted "$work/proxy/CiliumEnvoyConfig.yaml"
expect "a CiliumClusterwideEnvoyConfig fails, naming it" 1 \
  'FAIL planted: CiliumClusterwideEnvoyConfig CiliumClusterwideEnvoyConfig <cluster>/planted-envoy: an Envoy configuration of Cilium' \
  --manifest planted "$work/proxy/CiliumClusterwideEnvoyConfig.yaml"

# 4. An owner annotation removed, at each layer.
mkdir -p "$work/owner"
plant "$work/ztd.yaml" "$work/owner/ztd.yaml" '
for d in named("NetworkPolicy", "allow-pdp-adapter-to-tsa-ingress"):
    d["metadata"]["annotations"].pop("ztd.facis.io/l7-owner")
    planted = True'
expect "a NetworkPolicy of a row without its owner fails, naming the policy, its namespace and its kind" 1 \
  'FAIL planted: ztd NetworkPolicy ztd-mgmt/allow-pdp-adapter-to-tsa-ingress: allow-matrix policy of pdp-adapter-to-tsa without the annotation ztd.facis.io/l7-owner' \
  --manifest planted "$work/owner/ztd.yaml"
plant "$work/zone-policy.yaml" "$work/owner/zone-policy.yaml" '
for d in named("AuthorizationPolicy", "allow-token-store-to-verification-service"):
    d["metadata"]["annotations"].pop("ztd.facis.io/l7-owner")
    planted = True'
expect "an AuthorizationPolicy of a pair without its owner fails" 1 \
  'FAIL planted: zone-policy AuthorizationPolicy ztd-mgmt/allow-token-store-to-verification-service: allow-matrix policy of token-store-to-verification-service without the annotation' \
  --manifest planted "$work/owner/zone-policy.yaml"
plant "$work/zone-policy.yaml" "$work/owner/cilium-owner.yaml" '
for d in named("AuthorizationPolicy", "allow-pdp-adapter-to-tsa"):
    d["metadata"]["annotations"]["ztd.facis.io/l7-owner"] = "cilium"
    planted = True'
expect "an owner other than sidecar or none fails" 1 \
  "allow-pdp-adapter-to-tsa: allow-matrix policy of pdp-adapter-to-tsa names the L7 owner 'cilium'" \
  --manifest planted "$work/owner/cilium-owner.yaml"

# 5. The Connector route policies (connector-gateway): an owner contradicting its hop fails, a missing hop
# fails, the clean renderings of both roles pass.
gw=$root/deployment/helm/connector-gateway
helm template connector-gateway "$gw" -n ztd-data -f "$gw/ci/values.yaml" >"$work/gateway.yaml"
mkdir -p "$work/gateway"
plant "$work/gateway.yaml" "$work/gateway/swapped.yaml" '
for d in named("CiliumNetworkPolicy", "ztd-connector-gateway-peer"):
    d["metadata"]["annotations"]["ztd.facis.io/l7-owner"] = "sidecar"
    planted = True'
expect "a gateway-to-peer policy that names the sidecar as owner fails" 1 \
  "CiliumNetworkPolicy ztd-data/ztd-connector-gateway-peer: Connector route policy of the hop gateway-to-peer names the L7 owner 'sidecar', not none" \
  --manifest planted "$work/gateway/swapped.yaml"
plant "$work/gateway.yaml" "$work/gateway/nohop.yaml" '
for d in named("NetworkPolicy", "ztd-connector-gateway-callers"):
    d["metadata"]["annotations"].pop("ztd.facis.io/connector-hop")
    planted = True'
expect "a Connector route policy without its hop fails" 1 \
  "NetworkPolicy ztd-data/ztd-connector-gateway-callers: Connector route policy without a known hop" \
  --manifest planted "$work/gateway/nohop.yaml"
expect "the clean gateway rendering passes, listing each hop's owner" 0 \
  'ztd-connector-gateway-peer \(gateway-to-peer\): none' \
  --manifest clean "$work/gateway.yaml"

# 5b. The channel modes: the Envoy's lane to the attested egress and the entry's admission from the
# attested ingress are hops inside the mesh, owned by the destination's sidecar.
helm template connector-gateway "$gw" -n ztd-data -f "$gw/ci/values.yaml" -f "$gw/ci/channel-values.yaml" >"$work/gateway/channel.yaml"
expect "the channel mode's lane to the attested egress is gateway-to-channel, owned by the sidecar" 0 \
  'ztd-connector-gateway-channel \(gateway-to-channel\): sidecar' \
  --manifest channel "$work/gateway/channel.yaml"
helm template ztd-edge "$gw" -n ztd-m3-b -f "$gw/ci/values.yaml" -f "$gw/ci/behind-channel-values.yaml" >"$work/gateway/behind.yaml"
expect "behind the channel the entry's admission is channel-to-entry, owned by the sidecar" 0 \
  'NetworkPolicy ztd-m3-b/ztd-edge-entry \(channel-to-entry\): sidecar' \
  --manifest behind "$work/gateway/behind.yaml"

# 5c. The composed render of each zone (the zone's releases in one namespace): it passes as
# rendered; a second owner on one path fails; a channel mode rendering a hop out of the mesh fails,
# naming the release and the policy; an upstream Service port the sidecar would read as HTTP fails.
# shellcheck source=scripts/ci/render-zones.sh
. "$here/render-zones.sh"
for z in a b; do
  render_composition "$root" "$root/deployment/helm/ztd/ci/composition/zone-$z.yaml" "$work/composition-$z" \
    || { echo "FAIL  the composition zone $z does not render: $render_error"; failures=$((failures + 1)); }
done
ca=$work/composition-a/mesh cb=$work/composition-b/mesh
expect "the composed render of zone A passes" 0 \
  'composed: .*ztd-connector-gateway NetworkPolicy ztd-data/ztd-connector-gateway-channel \(gateway-to-channel\): sidecar' \
  --manifest composed "$ca/ztd-atls-gateway.yaml" "$ca/ztd-connector-gateway.yaml"
expect "the composed render of zone B passes" 0 \
  'composed: .*ztd-edge NetworkPolicy ztd-m3-b/ztd-edge-entry \(channel-to-entry\): sidecar' \
  --manifest composed "$cb/ztd-atls-gateway.yaml" "$cb/ztd-edge.yaml"
mkdir -p "$work/two-owners" "$work/out-of-mesh" "$work/http-upstream" "$work/entry-out"
plant "$ca/ztd-atls-gateway.yaml" "$work/two-owners/ztd-atls-gateway.yaml" '
for d in named("NetworkPolicy", "ztd-atls-gateway-callers"):
    d["metadata"]["annotations"].update({"ztd.facis.io/connector-hop": "outside-to-entry", "ztd.facis.io/l7-owner": "none"})
    planted = True'
expect "the attested egress naming another owner than the Envoy for the same path fails, naming both" 1 \
  "the path ztd-data .*ztd-connector-gateway.* -> .*'egress'.* port 8080 has more than one L7 owner: ztd-atls-gateway NetworkPolicy ztd-data/ztd-atls-gateway-callers says 'none', ztd-connector-gateway NetworkPolicy ztd-data/ztd-connector-gateway-channel says 'sidecar'" \
  --manifest composed "$work/two-owners/ztd-atls-gateway.yaml" "$ca/ztd-connector-gateway.yaml"
plant "$ca/ztd-connector-gateway.yaml" "$work/out-of-mesh/ztd-connector-gateway.yaml" '
docs.append({"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
             "metadata": {"name": "ztd-connector-gateway-peer", "namespace": "ztd-data",
                          "annotations": {"ztd.facis.io/connector-route": "egress:zone-b", "ztd.facis.io/connector-hop": "gateway-to-peer", "ztd.facis.io/l7-owner": "none"}},
             "spec": {"endpointSelector": {"matchLabels": {"io.cilium.k8s.policy.serviceaccount": "ztd-connector-gateway"}},
                      "egress": [{"toCIDR": ["192.0.2.10/32"], "toPorts": [{"ports": [{"port": "443", "protocol": "TCP"}]}]}]}})
planted = True'
expect "the Envoy in the channel mode rendering gateway-to-peer fails, naming the release and the policy" 1 \
  'FAIL composed: ztd-connector-gateway CiliumNetworkPolicy ztd-data/ztd-connector-gateway-peer: the hop gateway-to-peer leaves the mesh, rendered in the channel mode' \
  --manifest composed "$ca/ztd-atls-gateway.yaml" "$work/out-of-mesh/ztd-connector-gateway.yaml"
plant "$cb/ztd-edge.yaml" "$work/entry-out/ztd-edge.yaml" '
for d in named("NetworkPolicy", "ztd-edge-entry"):
    d["metadata"]["annotations"].update({"ztd.facis.io/connector-hop": "outside-to-entry", "ztd.facis.io/l7-owner": "none"})
    d["spec"]["ingress"][0]["from"] = [{"ipBlock": {"cidr": "0.0.0.0/0"}}]
    planted = True'
expect "the entry behind the channel rendering outside-to-entry fails, naming the release and the policy" 1 \
  'FAIL composed: ztd-edge NetworkPolicy ztd-m3-b/ztd-edge-entry: the hop outside-to-entry leaves the mesh, rendered in the behind-channel mode' \
  --manifest composed "$cb/ztd-atls-gateway.yaml" "$work/entry-out/ztd-edge.yaml"
plant "$cb/ztd-edge.yaml" "$work/http-upstream/ztd-edge.yaml" '
for d in named("Service", "ztd-edge"):
    d["spec"]["ports"][0]["name"] = "http"
    planted = True'
expect "an attested ingress whose TLS upstream is an HTTP port of the mesh fails" 1 \
  "ztd-atls-gateway-upstream: the upstream Service ztd-m3-b/ztd-edge port 8443 is named 'http', not a tls port of the mesh" \
  --manifest composed "$cb/ztd-atls-gateway.yaml" "$work/http-upstream/ztd-edge.yaml"

# 5d. Both sides of the entry hop (ztd-edge -> Participant 8080 in ztd-m3-b): the composed render of zone
# B passes with ztd-edge-upstream and the Participant's -entry, both owned by the sidecar; a Participant
# policy that claims another hop on that path (replacing its -entry, which selects the Participant by
# name and instance where ztd-edge-upstream names it alone) fails once, naming both policies. Before
# paths were matched by containment this passed.
# expect_fails <case> <want-exit> <FAIL lines> <grep pattern> <pattern no FAIL line may hold, or ''> <check argument...>
expect_fails() {
  local name=$1 want=$2 lines=$3 pattern=$4 absent=$5 got n
  shift 5
  if "$check" "$@" >"$work/log" 2>&1; then got=0; else got=$?; fi
  n=$(grep -c '^FAIL' "$work/log" || true)
  if [ "$got" != "$want" ]; then fail "$name" "exit $got, want $want"
  elif [ "$n" != "$lines" ]; then fail "$name" "$n FAIL lines, want $lines"
  elif ! grep -qE -- "$pattern" "$work/log"; then fail "$name" "the output does not match /$pattern/"
  elif [ -n "$absent" ] && grep '^FAIL' "$work/log" | grep -qE -- "$absent"; then fail "$name" "a FAIL line matches /$absent/"
  else echo "ok    $name"; fi
}
expect "the composed render of zone B checks both sides of the entry hop" 0 \
  'composed: ztd-participant NetworkPolicy ztd-m3-b/ztd-participant-entry \(entry-to-upstream\): sidecar' \
  --manifest composed "$cb/ztd-atls-gateway.yaml" "$cb/ztd-participant.yaml" "$cb/ztd-edge.yaml"
grep -q 'composed: ztd-edge NetworkPolicy ztd-m3-b/ztd-edge-upstream (entry-to-upstream): sidecar' "$work/log" \
  || fail "the composed render of zone B lists ztd-edge-upstream" "not listed"
mkdir -p "$work/entry-hop"
plant "$cb/ztd-participant.yaml" "$work/entry-hop/ztd-participant.yaml" '
for d in named("NetworkPolicy", "ztd-participant-entry"):
    d["metadata"]["annotations"].update({"ztd.facis.io/connector-hop": "outside-to-entry", "ztd.facis.io/l7-owner": "none"})
    planted = True'
expect_fails "a Participant policy under another hop on the entry's path fails once, naming both policies" 1 1 \
  "the paths ztd-m3-b \{'app.kubernetes.io/name': 'ztd-edge'\} -> \{'app.kubernetes.io/instance': 'ztd-participant', 'app.kubernetes.io/name': 'ztd-participant'\} and .* port 8080 overlap .*: ztd-participant NetworkPolicy ztd-m3-b/ztd-participant-entry says 'none', ztd-edge NetworkPolicy ztd-m3-b/ztd-edge-upstream says 'sidecar'" '' \
  --manifest composed "$cb/ztd-atls-gateway.yaml" "$work/entry-hop/ztd-participant.yaml" "$cb/ztd-edge.yaml"

# 5e. How rules are matched as one path, on route NetworkPolicies written for the case (ingress rules;
# owner sidecar under entry-to-upstream, none under outside-to-entry).
mkdir -p "$work/paths"
python3 - "$work/paths" <<'PY2'
import sys, yaml
out = sys.argv[1]
def np(name, owner, src, dst, port=8080, ns="ztd-m3-b"):
    hop = {"sidecar": "entry-to-upstream", "none": "outside-to-entry"}[owner]
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": name, "namespace": ns, "annotations": {
                "ztd.facis.io/connector-route": "ingress", "ztd.facis.io/connector-hop": hop, "ztd.facis.io/l7-owner": owner}},
            "spec": {"podSelector": dst, "policyTypes": ["Ingress"],
                     "ingress": [{"from": [{"podSelector": src}], "ports": [{"protocol": "TCP", "port": port}]}]}}
edge = {"matchLabels": {"app.kubernetes.io/name": "ztd-edge"}}
part = {"matchLabels": {"app.kubernetes.io/name": "ztd-participant"}}
narrow = {"matchLabels": {"app.kubernetes.io/name": "ztd-participant", "app.kubernetes.io/instance": "p"}}
exprs = {"matchExpressions": [{"key": "app.kubernetes.io/name", "operator": "In", "values": ["ztd-participant"]}]}
labelled_exprs = {"matchLabels": {"app.kubernetes.io/name": "ztd-participant"},
                  "matchExpressions": [{"key": "tier", "operator": "Exists"}]}
cases = {
    # podSelector: {} and an expressions selector are compared only with themselves, never with a narrower one.
    "empty-and-expressions": [np("all", "sidecar", {}, part), np("by-name", "none", edge, part),
                              np("expr", "sidecar", edge, exprs), np("narrow", "none", edge, narrow),
                              np("labelled-expr", "sidecar", edge, labelled_exprs)],
    # podSelector: {} and an expressions-only selector are two paths.
    "empty-vs-expressions": [np("all", "sidecar", edge, {}), np("expr", "none", edge, exprs)],
    # One key with two owners, and a broader key that contains it.
    "inside-one-key": [np("one", "sidecar", edge, narrow), np("two", "none", edge, narrow), np("broad", "sidecar", edge, part)],
    # Two disjoint selectors inside a broader third: role a and role b never join through it.
    "disjoint": [np("role-a", "sidecar", edge, {"matchLabels": {"app.kubernetes.io/name": "ztd-participant", "role": "a"}}),
                 np("role-b", "none", edge, {"matchLabels": {"app.kubernetes.io/name": "ztd-participant", "role": "b"}}),
                 np("broad", "sidecar", edge, part)],
    # Other namespace, other port.
    "other-namespace": [np("here", "sidecar", edge, part), np("there", "none", edge, narrow, ns="ztd-data")],
    "other-port": [np("here", "sidecar", edge, part), np("there", "none", edge, narrow, port=8081)],
}
for case, docs in cases.items():
    yaml.safe_dump_all(docs, open(f"{out}/{case}.yaml", "w"), sort_keys=False)
PY2
expect_fails "podSelector: {} and expressions are not merged with a narrower selector" 0 0 \
  'paths: 0 Cilium objects, 5 allow-matrix policies' '' --manifest paths "$work/paths/empty-and-expressions.yaml"
expect_fails "podSelector: {} and an expressions-only selector with other owners are two paths" 0 0 \
  'paths: 0 Cilium objects, 2 allow-matrix policies' '' --manifest paths "$work/paths/empty-vs-expressions.yaml"
expect_fails "a conflict inside one key is reported once, not again for a key that contains it" 1 1 \
  "has more than one L7 owner: inside-one-key NetworkPolicy ztd-m3-b/one says 'sidecar', inside-one-key NetworkPolicy ztd-m3-b/two says 'none'" \
  'broad' --manifest paths "$work/paths/inside-one-key.yaml"
expect_fails "two disjoint selectors inside a broader third are not reported as one path" 1 1 \
  "disjoint NetworkPolicy ztd-m3-b/role-b says 'none', disjoint NetworkPolicy ztd-m3-b/broad says 'sidecar'|disjoint NetworkPolicy ztd-m3-b/broad says 'sidecar', disjoint NetworkPolicy ztd-m3-b/role-b says 'none'" \
  'role-a' --manifest paths "$work/paths/disjoint.yaml"
expect_fails "rules in different namespaces are not merged" 0 0 'paths: 0 Cilium objects, 2 allow-matrix policies' '' \
  --manifest paths "$work/paths/other-namespace.yaml"
expect_fails "rules on different ports are not merged" 0 0 'paths: 0 Cilium objects, 2 allow-matrix policies' '' \
  --manifest paths "$work/paths/other-port.yaml"

# 5f. The attested ingress's upstream Service in zone B's composed render (ztd-edge, 8443 -> 8443, tls):
# a port whose target differs or is named fails, one without targetPort passes; a Service without the
# policy's port fails, and one selecting other pods; missing from a composed render (--composition) the
# upstream fails, missing from any other rendering (--manifest) it is a SKIP line and passes; a TCP port
# named opaque with appProtocol tcp is a tcp port of the mesh.
mkdir -p "$work/upstream"
# upstream_case <case> <one python statement on the Service document `svc`>
upstream_case() {
  mkdir -p "$work/upstream/$1"
  plant "$cb/ztd-edge.yaml" "$work/upstream/$1/ztd-edge.yaml" '
for svc in named("Service", "ztd-edge"):
    '"$2"'
    planted = True'
  cp "$cb/ztd-atls-gateway.yaml" "$work/upstream/$1/ztd-atls-gateway.yaml"
}
upstream_case target 'svc["spec"]["ports"][0]["targetPort"] = 9443'
expect "an upstream Service port whose targetPort differs fails, naming the Service, the port and its target" 1 \
  'ztd-atls-gateway-upstream: the upstream Service ztd-m3-b/ztd-edge port 8443 targets 9443, not the port 8443 the policy opens' \
  --composition composed "$work/upstream/target/ztd-atls-gateway.yaml" "$work/upstream/target/ztd-edge.yaml"
upstream_case named 'svc["spec"]["ports"][0]["targetPort"] = "https"'
expect "an upstream Service port with a named targetPort fails" 1 \
  "the upstream Service ztd-m3-b/ztd-edge port 8443 has the named target port 'https', cannot be compared" \
  --composition composed "$work/upstream/named/ztd-atls-gateway.yaml" "$work/upstream/named/ztd-edge.yaml"
upstream_case untargeted 'svc["spec"]["ports"][0].pop("targetPort")'
expect "an upstream Service port without targetPort passes" 0 'composed: .*ztd-atls-gateway-upstream \(entry-to-upstream\): sidecar' \
  --composition composed "$work/upstream/untargeted/ztd-atls-gateway.yaml" "$work/upstream/untargeted/ztd-edge.yaml"
upstream_case portless 'svc["spec"]["ports"][0].update({"port": 9443, "targetPort": 9443})'
expect "an upstream Service without the policy's port fails, naming its ports" 1 \
  'the upstream Service ztd-m3-b/ztd-edge has no port 8443 \(its ports: 9443\)' \
  --composition composed "$work/upstream/portless/ztd-atls-gateway.yaml" "$work/upstream/portless/ztd-edge.yaml"
upstream_case other-pods 'svc["spec"]["selector"] = {"app.kubernetes.io/name": "ztd-other"}'
expect "an upstream Service selecting other pods fails, naming the Service and the policy" 1 \
  'ztd-atls-gateway NetworkPolicy ztd-m3-b/ztd-atls-gateway-upstream: Service ztd-m3-b/ztd-edge does not select the pods the upstream policy opens' \
  --composition composed "$work/upstream/other-pods/ztd-atls-gateway.yaml" "$work/upstream/other-pods/ztd-edge.yaml"
expect "an upstream outside a rendering is a SKIP line and passes" 0 \
  '^SKIP alone: ztd-atls-gateway NetworkPolicy ztd-m3-b/ztd-atls-gateway-upstream: upstream ztd-m3-b/ztd-edge is not in the rendering' \
  --manifest alone "$cb/ztd-atls-gateway.yaml"
expect "an upstream missing from a composed render fails" 1 \
  'FAIL composed: ztd-atls-gateway NetworkPolicy ztd-m3-b/ztd-atls-gateway-upstream: the upstream Service ztd-m3-b/ztd-edge is not in the composed render' \
  --composition composed "$cb/ztd-atls-gateway.yaml"
upstream_case opaque 'svc["spec"]["ports"][0].update({"name": "opaque", "appProtocol": "tcp"})'
plant "$cb/ztd-atls-gateway.yaml" "$work/upstream/opaque/ztd-atls-gateway.yaml" '
for d in named("NetworkPolicy", "ztd-atls-gateway-upstream"):
    d["metadata"]["annotations"]["ztd.facis.io/upstream-protocol"] = "tcp"
    planted = True'
expect "a TCP port named opaque with appProtocol tcp passes the protocol rule" 0 \
  'composed: .*ztd-atls-gateway-upstream \(entry-to-upstream\): sidecar' \
  --composition composed "$work/upstream/opaque/ztd-atls-gateway.yaml" "$work/upstream/opaque/ztd-edge.yaml"
upstream_case https 'svc["spec"]["ports"][0].update({"name": "opaque", "appProtocol": "https"})'
expect "a port with appProtocol https is a tls port of the mesh" 0 \
  'composed: .*ztd-atls-gateway-upstream \(entry-to-upstream\): sidecar' \
  --composition composed "$work/upstream/https/ztd-atls-gateway.yaml" "$work/upstream/https/ztd-edge.yaml"
# Istio reads appProtocol before the port name: a port named tcp-… whose appProtocol is https or tls
# is not a tcp port of the mesh, and one named tls-… whose appProtocol is tcp is not a tls port.
tcp_policy() { # <case>: the attested ingress's rendering with the upstream protocol tcp
  plant "$cb/ztd-atls-gateway.yaml" "$work/upstream/$1/ztd-atls-gateway.yaml" '
for d in named("NetworkPolicy", "ztd-atls-gateway-upstream"):
    d["metadata"]["annotations"]["ztd.facis.io/upstream-protocol"] = "tcp"
    planted = True'
}
for app in https tls; do
  upstream_case "tcp-$app" 'svc["spec"]["ports"][0].update({"name": "tcp-x", "appProtocol": "'"$app"'"})'
  tcp_policy "tcp-$app"
  expect "a port named tcp-x with appProtocol $app is not a tcp port of the mesh" 1 \
    "the upstream Service ztd-m3-b/ztd-edge port 8443 is named 'tcp-x' \\(appProtocol $app\\), not a tcp port of the mesh" \
    --composition composed "$work/upstream/tcp-$app/ztd-atls-gateway.yaml" "$work/upstream/tcp-$app/ztd-edge.yaml"
done
upstream_case tls-tcp 'svc["spec"]["ports"][0].update({"name": "tls-x", "appProtocol": "tcp"})'
expect "a port named tls-x with appProtocol tcp is not a tls port of the mesh" 1 \
  "the upstream Service ztd-m3-b/ztd-edge port 8443 is named 'tls-x' \\(appProtocol tcp\\), not a tls port of the mesh" \
  --composition composed "$work/upstream/tls-tcp/ztd-atls-gateway.yaml" "$work/upstream/tls-tcp/ztd-edge.yaml"
upstream_case udp 'svc["spec"]["ports"][0].update({"name": "tls-x", "protocol": "UDP"})'
expect "a UDP port named tls-x is not a tls port of the mesh" 1 \
  "the upstream Service ztd-m3-b/ztd-edge port 8443 is named 'tls-x' \\(protocol UDP\\), not a tls port of the mesh" \
  --composition composed "$work/upstream/udp/ztd-atls-gateway.yaml" "$work/upstream/udp/ztd-edge.yaml"

# 6. The clean renderings, and the committed zone files and the CI zone file.
expect "the clean renderings pass, listing each owner" 0 \
  'ztd-mgmt/allow-pdp-adapter-to-tsa \(pdp-adapter-to-tsa\): sidecar' \
  --manifest clean "$work/ztd.yaml" "$work/zone-policy.yaml"
expect "every committed zone file passes" 0 "no Cilium object of any zone sends traffic to Cilium's L7 proxy"

if [ "$failures" -ne 0 ]; then
  echo "$failures case(s) failed"
  exit 1
fi
echo "every case passed"
