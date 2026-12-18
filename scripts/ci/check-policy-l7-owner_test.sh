#!/usr/bin/env bash
# Cases for check-policy-l7-owner.sh: an http rule planted in a rendered Cilium policy fails the check,
# naming the policy, its namespace and the rule kind; a kafka rule in the second entry of a specs list
# too; each port field that sends traffic to Cilium's L7 proxy without a rule (listener, serverNames,
# terminatingTLS, originatingTLS), and an Envoy configuration of Cilium, fail too; an allow-matrix policy whose owner annotation is removed fails, naming the policy, its namespace
# and its kind, at both layers (a NetworkPolicy of the umbrella and an AuthorizationPolicy of
# zone-policy); a dns rule passes; the channel modes' hops pass with their owner; the trust-list tunnel's
# caller policy passes on its opaque port and fails on an http-named one; the composed render of
# each zone passes, and fails with two owners on one path, with a hop out of the mesh in a channel mode,
# or with an HTTP upstream port behind a TLS upstream; the channel's composed hops fail with an entry
# admitting the shared account, a foreign trust domain or no ingress workload, and with an Envoy channel
# gateway on another port or not among the attested egress's callers (5c); both sides of the entry hop are one path in zone B,
# and rules are matched as one path by selector containment, pairwise, never chained (5d, 5e); the
# attested ingress's upstream Service fails on a port or target that differs, a named target, other pods,
# or, in a composed render, its absence, and is a SKIP line elsewhere, and a port whose appProtocol (read
# before its name, as Istio does) or UDP protocol does not match the upstream protocol (5f); the clean renderings and the
# committed zone files pass, the demonstrator cluster's ambient render with every owner none; an owner
# other than the one the render's mesh mode allows for its row fails (sidecar under ambient, none on a
# sidecar row under sidecar), and without a mode the owner may be sidecar or none. Every input is
# written to a temporary directory.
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
  --manifest planted --mode sidecar "$work/http/ztd.yaml"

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
  --manifest planted --mode sidecar "$work/kafka/extra.yaml"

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
  --manifest planted --mode sidecar "$work/dns/extra.yaml"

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
    --manifest planted --mode sidecar "$work/proxy/$k.yaml"
done
expect "a CiliumEnvoyConfig fails, naming it" 1 \
  'FAIL planted: CiliumEnvoyConfig CiliumEnvoyConfig ztd-mgmt/planted-envoy: an Envoy configuration of Cilium' \
  --manifest planted --mode sidecar "$work/proxy/CiliumEnvoyConfig.yaml"
expect "a CiliumClusterwideEnvoyConfig fails, naming it" 1 \
  'FAIL planted: CiliumClusterwideEnvoyConfig CiliumClusterwideEnvoyConfig <cluster>/planted-envoy: an Envoy configuration of Cilium' \
  --manifest planted --mode sidecar "$work/proxy/CiliumClusterwideEnvoyConfig.yaml"

# 4. An owner annotation removed, at each layer.
mkdir -p "$work/owner"
plant "$work/ztd.yaml" "$work/owner/ztd.yaml" '
for d in named("NetworkPolicy", "allow-pdp-adapter-to-tsa-ingress"):
    d["metadata"]["annotations"].pop("ztd.facis.io/l7-owner")
    planted = True'
expect "a NetworkPolicy of a row without its owner fails, naming the policy, its namespace and its kind" 1 \
  'FAIL planted: ztd NetworkPolicy ztd-mgmt/allow-pdp-adapter-to-tsa-ingress: allow-matrix policy of pdp-adapter-to-tsa without the annotation ztd.facis.io/l7-owner' \
  --manifest planted --mode sidecar "$work/owner/ztd.yaml"
plant "$work/zone-policy.yaml" "$work/owner/zone-policy.yaml" '
for d in named("AuthorizationPolicy", "allow-token-store-to-verification-service"):
    d["metadata"]["annotations"].pop("ztd.facis.io/l7-owner")
    planted = True'
expect "an AuthorizationPolicy of a pair without its owner fails" 1 \
  'FAIL planted: zone-policy AuthorizationPolicy ztd-mgmt/allow-token-store-to-verification-service: allow-matrix policy of token-store-to-verification-service without the annotation' \
  --manifest planted --mode sidecar "$work/owner/zone-policy.yaml"
plant "$work/zone-policy.yaml" "$work/owner/cilium-owner.yaml" '
for d in named("AuthorizationPolicy", "allow-pdp-adapter-to-tsa"):
    d["metadata"]["annotations"]["ztd.facis.io/l7-owner"] = "cilium"
    planted = True'
expect "an owner other than sidecar or none fails" 1 \
  "allow-pdp-adapter-to-tsa: allow-matrix policy of pdp-adapter-to-tsa names the L7 owner 'cilium'" \
  --manifest planted --mode sidecar "$work/owner/cilium-owner.yaml"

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

# 5b'. The trust-list tunnel port of the zone gateway (ci/tunnel-values.yaml): its caller policy is owned
# by the sidecar on the opaque port tcp-tunnel and passes; the same policy on a port named http-tunnel
# (the sidecars would read it as HTTP and answer a CONNECT themselves) fails, naming the policy and the port.
helm template connector-gateway "$gw" -n ztd-data -f "$gw/ci/values.yaml" -f "$gw/ci/tunnel-values.yaml" >"$work/gateway/tunnel.yaml"
expect "a sidecar-owned caller policy on the opaque tunnel port passes" 0 \
  'NetworkPolicy ztd-data/ztd-connector-gateway-tunnel \(caller-to-gateway\): sidecar' \
  --manifest tunnel "$work/gateway/tunnel.yaml"
plant "$work/gateway/tunnel.yaml" "$work/gateway/tunnel-http.yaml" '
for d in named("Service", "ztd-connector-gateway"):
    for p in d["spec"]["ports"]:
        if p["name"] == "tcp-tunnel":
            p["name"] = "http-tunnel"
            planted = True'
expect "the same caller policy on an http-named tunnel port fails" 1 \
  "ztd-connector-gateway-tunnel: the tunnel's Service ztd-data/ztd-connector-gateway port 8081 is named 'http-tunnel', not a tcp port of the mesh" \
  --manifest planted "$work/gateway/tunnel-http.yaml"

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
  --manifest composed "$ca/ztd-atls-gateway.yaml" "$ca/ztd-connector-gateway.yaml" "$ca/ztd-edge.yaml"
grep -q 'composed: ztd-edge NetworkPolicy ztd-data/ztd-edge-entry (channel-to-entry): sidecar' "$work/log" \
  || fail "the composed render of zone A lists its entry behind the channel (B -> A)" "not listed"
expect "the composed render of zone B passes" 0 \
  'composed: .*ztd-edge NetworkPolicy ztd-m3-b/ztd-edge-entry \(channel-to-entry\): sidecar' \
  --manifest composed "$cb/ztd-atls-gateway.yaml" "$cb/ztd-edge.yaml" "$cb/ztd-connector-gateway.yaml"
grep -q 'composed: ztd-connector-gateway NetworkPolicy ztd-m3-b/ztd-connector-gateway-channel (gateway-to-channel): sidecar' "$work/log" \
  || fail "the composed render of zone B lists its channel gateway (B -> A)" "not listed"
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
# The same two faults in the reverse direction (B -> A): an HTTP port on zone A's entry, and a second
# owner on zone B's attested egress callers' path.
mkdir -p "$work/http-upstream-a" "$work/two-owners-b"
plant "$ca/ztd-edge.yaml" "$work/http-upstream-a/ztd-edge.yaml" '
for d in named("Service", "ztd-edge"):
    d["spec"]["ports"][0]["name"] = "http"
    planted = True'
expect "zone A's attested ingress whose TLS upstream is an HTTP port of the mesh fails" 1 \
  "ztd-atls-gateway-upstream: the upstream Service ztd-data/ztd-edge port 8443 is named 'http', not a tls port of the mesh" \
  --manifest composed "$ca/ztd-atls-gateway.yaml" "$work/http-upstream-a/ztd-edge.yaml"
plant "$cb/ztd-atls-gateway.yaml" "$work/two-owners-b/ztd-atls-gateway.yaml" '
for d in named("NetworkPolicy", "ztd-atls-gateway-callers"):
    d["metadata"]["annotations"].update({"ztd.facis.io/connector-hop": "outside-to-entry", "ztd.facis.io/l7-owner": "none"})
    planted = True'
expect "zone B's attested egress naming another owner than its Envoy for the same path fails, naming both" 1 \
  "the path ztd-m3-b .*ztd-connector-gateway.* -> .*'egress'.* port 8080 has more than one L7 owner: ztd-atls-gateway NetworkPolicy ztd-m3-b/ztd-atls-gateway-callers says 'none', ztd-connector-gateway NetworkPolicy ztd-m3-b/ztd-connector-gateway-channel says 'sidecar'" \
  --manifest composed "$work/two-owners-b/ztd-atls-gateway.yaml" "$cb/ztd-connector-gateway.yaml"

# 5c. The channel's two composed hops: the entry's -channel principal must be the attested ingress pods'
# account in the zone's trust domain, and the Envoy channel gateway an attested egress caller on its port,
# each rule opened by a second release. Another account than the ingress pods', a foreign trust domain, a
# missing ingress workload and the Envoy on another port each fail, naming what differs.
mkdir -p "$work/other-account" "$work/no-ingress" "$work/channel-port"
plant "$cb/ztd-edge.yaml" "$work/other-account/ztd-edge.yaml" '
for d in named("AuthorizationPolicy", "ztd-edge-channel"):
    d["spec"]["rules"][0]["from"][0]["source"]["principals"] = ["kind.facis-ztd.local/ns/ztd-m3-b/sa/ztd-connector-gateway"]
    planted = True'
expect "an entry admitting another account than the ingress pods' fails, naming the entry and both accounts" 1 \
  'FAIL composed: ztd-edge AuthorizationPolicy ztd-m3-b/ztd-edge-channel: the entry admits kind.facis-ztd.local/ns/ztd-m3-b/sa/ztd-connector-gateway, but the attested ingress pods of ztd-m3-b run as atls-gateway \(the entry.s account is ztd-connector-gateway\)' \
  --composition composed "$cb/ztd-atls-gateway.yaml" "$work/other-account/ztd-edge.yaml"
ZONE_TRUST_DOMAIN=zone-b.example expect "an entry principal outside the zone's trust domain fails" 1 \
  'FAIL composed: ztd-edge AuthorizationPolicy ztd-m3-b/ztd-edge-channel: the entry admits kind.facis-ztd.local/ns/ztd-m3-b/sa/atls-gateway, outside the zone.s trust domain zone-b.example' \
  --composition composed "$cb/ztd-atls-gateway.yaml" "$cb/ztd-edge.yaml"
ZONE_TRUST_DOMAIN=kind.facis-ztd.local expect "the entry's principal in the zone's trust domain passes" 0 \
  'composed: ztd-edge AuthorizationPolicy ztd-m3-b/ztd-edge-channel \(channel-to-entry\): sidecar' \
  --composition composed "$cb/ztd-atls-gateway.yaml" "$cb/ztd-edge.yaml" "$cb/ztd-connector-gateway.yaml"
plant "$cb/ztd-atls-gateway.yaml" "$work/no-ingress/ztd-atls-gateway.yaml" '
docs[:] = [d for d in docs if d.get("kind") not in ("Deployment", "DaemonSet")]
planted = True'
expect "an entry behind the channel without an attested ingress workload fails" 1 \
  'FAIL composed: ztd-edge AuthorizationPolicy ztd-m3-b/ztd-edge-channel: an entry behind the channel, but no attested ingress workload' \
  --composition composed "$work/no-ingress/ztd-atls-gateway.yaml" "$cb/ztd-edge.yaml"
helm template ztd-connector-gateway "$root/deployment/helm/connector-gateway" -n ztd-data \
  -f "$root/deployment/helm/ztd/ci/composition/zone-a.ztd-connector-gateway.yaml" --set egress.channel.port=8081 \
  >"$work/channel-port/ztd-connector-gateway.yaml"
expect "an Envoy channel gateway on another port than the attested egress fails, naming the gateway" 1 \
  'FAIL composed: ztd-connector-gateway NetworkPolicy ztd-data/ztd-connector-gateway-channel: the channel gateway sends to port 8081, the attested egress admits its callers on 8080' \
  --composition composed "$ca/ztd-atls-gateway.yaml" "$work/channel-port/ztd-connector-gateway.yaml"
grep -q 'ztd-connector-gateway-channel: the gateway-to-channel path .* port 8081 is opened by no second release' "$work/log" \
  || fail "the Envoy's lane on port 8081 is opened by no second release" "not reported"
plant "$ca/ztd-atls-gateway.yaml" "$work/channel-port/callers.yaml" '
for d in named("AuthorizationPolicy", "ztd-atls-gateway-callers"):
    d["spec"]["rules"][0]["from"][0]["source"]["principals"] = ["kind.facis-ztd.local/ns/ztd-data/sa/ztd-backend"]
    planted = True'
mkdir -p "$work/channel-callers"; cp "$work/channel-port/callers.yaml" "$work/channel-callers/ztd-atls-gateway.yaml"
expect "an Envoy channel gateway that is not an attested egress caller fails, naming the gateway" 1 \
  'FAIL composed: ztd-connector-gateway NetworkPolicy ztd-data/ztd-connector-gateway-channel: the channel gateway runs as ztd-connector-gateway, not among the attested egress.s callers' \
  --composition composed "$work/channel-callers/ztd-atls-gateway.yaml" "$ca/ztd-connector-gateway.yaml"

# An entry behind the channel whose -channel rule admits no principal, and a channel gateway in a namespace
# where no attested egress admits callers, each fail.
mkdir -p "$work/no-principal" "$work/no-callers"
plant "$cb/ztd-edge.yaml" "$work/no-principal/ztd-edge.yaml" '
for d in named("AuthorizationPolicy", "ztd-edge-channel"):
    d["spec"]["rules"][0]["from"][0]["source"]["principals"] = []
    planted = True'
expect "an entry behind the channel that admits no principal fails" 1 \
  'FAIL composed: ztd-edge AuthorizationPolicy ztd-m3-b/ztd-edge-channel: an entry behind the channel that admits no principal' \
  --composition composed "$cb/ztd-atls-gateway.yaml" "$work/no-principal/ztd-edge.yaml"
plant "$ca/ztd-atls-gateway.yaml" "$work/no-callers/ztd-atls-gateway.yaml" '
docs[:] = [d for d in docs if not (d.get("kind") == "AuthorizationPolicy" and d["metadata"]["name"] == "ztd-atls-gateway-callers")]
planted = True'
expect "a channel gateway where no attested egress admits callers fails" 1 \
  'FAIL composed: ztd-connector-gateway NetworkPolicy ztd-data/ztd-connector-gateway-channel: a channel gateway, but no attested egress admits callers in ztd-data' \
  --composition composed "$work/no-callers/ztd-atls-gateway.yaml" "$ca/ztd-connector-gateway.yaml"

# An attested egress that admits a caller besides the channel gateway (zone B's ztd-backend added to its
# callers) fails, naming the caller: every caller reaches the channel through the Connector's zone gateway.
mkdir -p "$work/extra-caller"
plant "$cb/ztd-atls-gateway.yaml" "$work/extra-caller/ztd-atls-gateway.yaml" '
for d in named("AuthorizationPolicy", "ztd-atls-gateway-callers"):
    ps = d["spec"]["rules"][0]["from"][0]["source"]["principals"]
    ps.append(ps[0].rsplit("/sa/", 1)[0] + "/sa/ztd-backend")
    planted = True'
expect "an attested egress caller that is not a channel gateway fails, naming the caller" 1 \
  'FAIL composed: ztd-atls-gateway AuthorizationPolicy ztd-m3-b/ztd-atls-gateway-callers: rule 0 admits [^ ]*/ns/ztd-m3-b/sa/ztd-backend into the attested egress of ztd-m3-b, not a channel gateway of ztd-m3-b \(ztd-connector-gateway\)' \
  --composition composed "$work/extra-caller/ztd-atls-gateway.yaml" "$cb/ztd-connector-gateway.yaml" "$cb/ztd-edge.yaml" "$cb/ztd-participant.yaml"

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
  --composition composed "$work/upstream/untargeted/ztd-atls-gateway.yaml" "$work/upstream/untargeted/ztd-edge.yaml" "$cb/ztd-connector-gateway.yaml"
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
  --composition composed "$work/upstream/opaque/ztd-atls-gateway.yaml" "$work/upstream/opaque/ztd-edge.yaml" "$cb/ztd-connector-gateway.yaml"
upstream_case https 'svc["spec"]["ports"][0].update({"name": "opaque", "appProtocol": "https"})'
expect "a port with appProtocol https is a tls port of the mesh" 0 \
  'composed: .*ztd-atls-gateway-upstream \(entry-to-upstream\): sidecar' \
  --composition composed "$work/upstream/https/ztd-atls-gateway.yaml" "$work/upstream/https/ztd-edge.yaml" "$cb/ztd-connector-gateway.yaml"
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

# A composed render whose attested egress admits callers but holds no channel gateway in its namespace fails;
# a caller principal of the gateway's account in a foreign trust domain fails with the zone's trust domain
# given; a -callers lane that selects another workload (ztd-backend's labels) fails, naming it.
expect "callers of the attested egress without a channel gateway in a composed render fail" 1 \
  'FAIL composed: the attested egress of ztd-m3-b has no channel gateway of ztd-m3-b in the composed render' \
  --composition composed "$cb/ztd-atls-gateway.yaml" "$cb/ztd-edge.yaml" "$cb/ztd-participant.yaml"
mkdir -p "$work/caller-td" "$work/caller-lane"
plant "$cb/ztd-atls-gateway.yaml" "$work/caller-td/ztd-atls-gateway.yaml" '
for d in named("AuthorizationPolicy", "ztd-atls-gateway-callers"):
    d["spec"]["rules"][0]["from"][0]["source"]["principals"] = ["other.example/ns/ztd-m3-b/sa/ztd-connector-gateway"]
    planted = True'
ZONE_TRUST_DOMAIN=kind.facis-ztd.local expect "an attested egress caller outside the zone's trust domain fails" 1 \
  'FAIL composed: ztd-atls-gateway AuthorizationPolicy ztd-m3-b/ztd-atls-gateway-callers: rule 0 admits other.example/ns/ztd-m3-b/sa/ztd-connector-gateway, outside the zone.s trust domain kind.facis-ztd.local' \
  --composition composed "$work/caller-td/ztd-atls-gateway.yaml" "$cb/ztd-connector-gateway.yaml" "$cb/ztd-edge.yaml" "$cb/ztd-participant.yaml"
plant "$cb/ztd-atls-gateway.yaml" "$work/caller-lane/ztd-atls-gateway.yaml" '
for d in named("NetworkPolicy", "ztd-atls-gateway-callers"):
    d["spec"]["ingress"][0]["from"][0]["podSelector"] = {"matchLabels": {"app.kubernetes.io/name": "ztd-participant"}}
    planted = True'
expect "a caller lane of the attested egress that selects another workload fails, naming it" 1 \
  'FAIL composed: ztd-atls-gateway NetworkPolicy ztd-m3-b/ztd-atls-gateway-callers: the lane into the attested egress of ztd-m3-b from .* selects ztd-participant \(' \
  --composition composed "$work/caller-lane/ztd-atls-gateway.yaml" "$cb/ztd-connector-gateway.yaml" "$cb/ztd-edge.yaml" "$cb/ztd-participant.yaml"

# Rule (d) fails closed: each caller rule or lane that does not name its callers exactly fails, one plant at a
# time into zone B's ztd-atls-gateway-callers, with the zone's trust domain given.
# open_case <case> <kind> <python on d, the policy> <FAIL pattern>
open_case() {
  mkdir -p "$work/open-$1"
  plant "$cb/ztd-atls-gateway.yaml" "$work/open-$1/ztd-atls-gateway.yaml" "
for d in named(\"$2\", \"ztd-atls-gateway-callers\"):
    $3
    planted = True"
  ZONE_TRUST_DOMAIN=kind.facis-ztd.local expect "a caller $2 of the attested egress with $1 fails" 1 "$4" \
    --composition composed "$work/open-$1/ztd-atls-gateway.yaml" "$cb/ztd-connector-gateway.yaml" "$cb/ztd-edge.yaml" "$cb/ztd-participant.yaml"
}
open_case "a lane rule without from" NetworkPolicy \
  'd["spec"]["ingress"].append({"ports": d["spec"]["ingress"][0]["ports"]})' \
  'ztd-atls-gateway-callers: ingress rule 1 applies to the attested egress of ztd-m3-b and has no from: it admits every source'
open_case "a lane rule with an empty from" NetworkPolicy \
  'd["spec"]["ingress"].append({"from": [], "ports": d["spec"]["ingress"][0]["ports"]})' \
  'ztd-atls-gateway-callers: ingress rule 1 applies to the attested egress of ztd-m3-b and has no from'
open_case "a namespaceSelector peer" NetworkPolicy \
  'd["spec"]["ingress"][0]["from"].append({"namespaceSelector": {}})' \
  'ztd-atls-gateway-callers: a lane into the attested egress of ztd-m3-b that is not a bare podSelector by labels'
open_case "a podSelector by expressions" NetworkPolicy \
  'd["spec"]["ingress"][0]["from"].append({"podSelector": {"matchExpressions": [{"key": "app", "operator": "Exists"}]}})' \
  'ztd-atls-gateway-callers: a lane into the attested egress of ztd-m3-b that is not a bare podSelector by labels'
open_case "a rule without from" AuthorizationPolicy \
  'd["spec"]["rules"].append({"to": d["spec"]["rules"][0]["to"]})' \
  'ztd-atls-gateway-callers: rule 1 applies to the attested egress of ztd-m3-b and has no from: it admits every caller'
open_case "a source by namespace" AuthorizationPolicy \
  'd["spec"]["rules"].append({"from": [{"source": {"namespaces": ["ztd-m3-b"]}}], "to": d["spec"]["rules"][0]["to"]})' \
  'ztd-atls-gateway-callers: rule 1 applies to the attested egress of ztd-m3-b and admits .*namespaces.*, not principals alone'
open_case "a source by notPrincipals" AuthorizationPolicy \
  'd["spec"]["rules"].append({"from": [{"source": {"notPrincipals": ["x"]}}], "to": d["spec"]["rules"][0]["to"]})' \
  'ztd-atls-gateway-callers: rule 1 applies to the attested egress of ztd-m3-b and admits .*notPrincipals.*, not principals alone'
open_case "a source by ipBlocks beside principals" AuthorizationPolicy \
  'd["spec"]["rules"][0]["from"][0]["source"]["ipBlocks"] = ["0.0.0.0/0"]' \
  'ztd-atls-gateway-callers: rule 0 applies to the attested egress of ztd-m3-b and admits .*ipBlocks.*, not principals alone'
# Rule (d) finds the attested egress's caller rules by what they select, not by annotation: each plant adds a
# policy that applies to zone B's egress pods (or changes how one counts), with the zone's trust domain given.
# extra_case <case> <file of zone B's composed render to plant into> <python statement> <FAIL pattern> [env...]
extra_case() {
  local dir f got
  extra_n=$((${extra_n:-0} + 1)); dir=$work/extra-$extra_n
  mkdir -p "$dir"
  for f in ztd-atls-gateway ztd-connector-gateway ztd-edge ztd-participant; do cp "$cb/$f.yaml" "$dir/$f.yaml"; done
  plant "$cb/$2.yaml" "$dir/$2.yaml" "import copy
$3"
  if env ZONE_TRUST_DOMAIN="${5-kind.facis-ztd.local}" "$check" --composition composed "$dir/ztd-atls-gateway.yaml" \
    "$dir/ztd-connector-gateway.yaml" "$dir/ztd-edge.yaml" "$dir/ztd-participant.yaml" >"$work/log" 2>&1; then got=0; else got=$?; fi
  if [ "$got" != 1 ]; then fail "a policy applying to the attested egress with $1 fails" "exit $got, want 1"
  elif ! grep -qE -- "$4" "$work/log"; then fail "a policy applying to the attested egress with $1 fails" "the output does not match /$4/"
  else echo "ok    a policy applying to the attested egress with $1 fails"; fi
}
extra_case "another route and a source by namespace" ztd-atls-gateway '
c = copy.deepcopy(named("AuthorizationPolicy", "ztd-atls-gateway-callers")[0])
c["metadata"]["name"] = "extra-callers"
c["metadata"]["annotations"]["ztd.facis.io/connector-route"] = "egress:zone-a"
c["spec"]["rules"] = [{"from": [{"source": {"namespaces": ["ztd-m3-b"]}}]}]
docs.append(c); planted = True' \
  'ztd-atls-gateway AuthorizationPolicy ztd-m3-b/extra-callers: rule 0 applies to the attested egress of ztd-m3-b and admits .*namespaces'
extra_case "only an l7-owner annotation" ztd-atls-gateway '
c = copy.deepcopy(named("AuthorizationPolicy", "ztd-atls-gateway-callers")[0])
c["metadata"]["name"] = "extra-callers"
c["metadata"]["annotations"] = {"ztd.facis.io/l7-owner": "sidecar"}
c["spec"]["rules"] = [{"from": [{"source": {"namespaces": ["ztd-m3-b"]}}]}]
docs.append(c); planted = True' \
  'ztd-atls-gateway AuthorizationPolicy ztd-m3-b/extra-callers: rule 0 applies to the attested egress of ztd-m3-b and admits .*namespaces'
extra_case "a lane copy that admits every source" ztd-atls-gateway '
c = copy.deepcopy(named("NetworkPolicy", "ztd-atls-gateway-callers")[0])
c["metadata"]["name"] = "extra-lane"
c["metadata"]["annotations"] = {"ztd.facis.io/l7-owner": "sidecar"}
c["spec"]["ingress"] = [{}]
docs.append(c); planted = True' \
  'ztd-atls-gateway NetworkPolicy ztd-m3-b/extra-lane: ingress rule 0 applies to the attested egress of ztd-m3-b and has no from: it admits every source'
extra_case "a namespace-wide rule without from" ztd-atls-gateway '
docs.append({"apiVersion": "security.istio.io/v1", "kind": "AuthorizationPolicy",
             "metadata": {"name": "extra-wide", "namespace": "ztd-m3-b"}, "spec": {"rules": [{}]}}); planted = True' \
  'ztd-atls-gateway AuthorizationPolicy ztd-m3-b/extra-wide: rule 0 applies to the attested egress of ztd-m3-b and has no from'
extra_case "a pair admitting a second caller" ztd-atls-gateway '
c = copy.deepcopy(named("AuthorizationPolicy", "ztd-atls-gateway-callers")[0])
c["metadata"]["name"] = "allow-backend"
c["metadata"]["annotations"] = {"ztd.facis.io/pair": "backend-to-atls-gateway-egress", "ztd.facis.io/l7-owner": "sidecar"}
p = c["spec"]["rules"][0]["from"][0]["source"]["principals"]
p[:] = [p[0].rsplit("/sa/", 1)[0] + "/sa/ztd-backend"]
docs.append(c); planted = True' \
  'ztd-atls-gateway AuthorizationPolicy ztd-m3-b/allow-backend: rule 0 admits [^ ]*/sa/ztd-backend into the attested egress of ztd-m3-b'
extra_case "the callers policy turned to DENY" ztd-atls-gateway '
for d in named("AuthorizationPolicy", "ztd-atls-gateway-callers"):
    d["spec"]["action"] = "DENY"; planted = True' \
  'ztd-connector-gateway NetworkPolicy ztd-m3-b/ztd-connector-gateway-channel: a channel gateway, but no attested egress admits callers in ztd-m3-b'
extra_case "a wildcard trust domain and no zone trust domain" ztd-atls-gateway '
for d in named("AuthorizationPolicy", "ztd-atls-gateway-callers"):
    d["spec"]["rules"][0]["from"][0]["source"]["principals"] = ["*/ns/ztd-m3-b/sa/ztd-connector-gateway"]; planted = True' \
  'rule 0 admits \*/ns/ztd-m3-b/sa/ztd-connector-gateway into the attested egress of ztd-m3-b, not a channel gateway of ztd-m3-b \(ztd-connector-gateway\) named exactly' ""
extra_case "a Job of another release under the zone gateway's labels" ztd-participant '
docs.append({"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": "lookalike", "namespace": "ztd-m3-b"},
             "spec": {"template": {"metadata": {"labels": {"app.kubernetes.io/name": "ztd-connector-gateway"}},
                                   "spec": {"serviceAccountName": "other", "restartPolicy": "Never",
                                            "containers": [{"name": "x", "image": "x"}]}}}}); planted = True' \
  'ztd-atls-gateway NetworkPolicy ztd-m3-b/ztd-atls-gateway-callers: the lane into the attested egress of ztd-m3-b from .* selects ztd-participant \(other\)'
# Default-deny reading: what the check cannot bound counts as reaching or selecting the egress.
extra_case "a port range over every port and a namespace peer" ztd-atls-gateway '
docs.append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "extra-range", "namespace": "ztd-m3-b"},
             "spec": {"podSelector": {}, "policyTypes": ["Ingress"],
                      "ingress": [{"from": [{"namespaceSelector": {}}], "ports": [{"port": 1, "endPort": 65535}]}]}}); planted = True' \
  'ztd-atls-gateway NetworkPolicy ztd-m3-b/extra-range: a lane into the attested egress of ztd-m3-b that is not a bare podSelector by labels'
extra_case "a Cilium port range over every port" ztd-atls-gateway '
docs.append({"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy", "metadata": {"name": "extra-cilium-range", "namespace": "ztd-m3-b"},
             "spec": {"endpointSelector": {}, "ingress": [{"fromEntities": ["all"], "toPorts": [{"ports": [{"port": "1", "endPort": 65535}]}]}]}}); planted = True' \
  'ztd-atls-gateway CiliumNetworkPolicy ztd-m3-b/extra-cilium-range: a Cilium lane into the attested egress of ztd-m3-b'
extra_case "a Cilium port 0 on the egress" ztd-atls-gateway '
docs.append({"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy", "metadata": {"name": "extra-cilium-zero", "namespace": "ztd-m3-b"},
             "spec": {"endpointSelector": {"matchLabels": {"app.kubernetes.io/component": "egress"}},
                      "ingress": [{"fromEntities": ["all"], "toPorts": [{"ports": [{"port": "0"}]}]}]}}); planted = True' \
  'ztd-atls-gateway CiliumNetworkPolicy ztd-m3-b/extra-cilium-zero: a Cilium lane into the attested egress of ztd-m3-b'
extra_case "a root-namespace selector on a runtime label" ztd-atls-gateway '
docs.append({"apiVersion": "security.istio.io/v1", "kind": "AuthorizationPolicy", "metadata": {"name": "extra-runtime", "namespace": "istio-system"},
             "spec": {"selector": {"matchLabels": {"security.istio.io/tlsMode": "istio"}},
                      "rules": [{"from": [{"source": {"namespaces": ["*"]}}]}]}}); planted = True' \
  'ztd-atls-gateway AuthorizationPolicy istio-system/extra-runtime: rule 0 applies to the attested egress of ztd-m3-b \(its selector read as selecting the egress\) and admits'
extra_case "a policy kind the check cannot read" ztd-atls-gateway '
docs.append({"apiVersion": "policy.networking.k8s.io/v1alpha1", "kind": "AdminNetworkPolicy", "metadata": {"name": "extra-anp"},
             "spec": {"priority": 1, "subject": {"namespaces": {}}, "ingress": [{"action": "Allow", "from": [{"namespaces": {}}]}]}}); planted = True' \
  'ztd-atls-gateway AdminNetworkPolicy <cluster>/extra-anp: a policy kind the check cannot read \(AdminNetworkPolicy\)'
# A document without a namespace lands in its release's namespace (the egress's): read there.
extra_case "a lane without a namespace" ztd-atls-gateway '
docs.append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "x-np"},
             "spec": {"podSelector": {}, "ingress": [{}]}}); planted = True' \
  'ztd-atls-gateway NetworkPolicy <cluster>/x-np: ingress rule 0 applies to the attested egress of ztd-m3-b and has no from'
extra_case "an AuthorizationPolicy without a namespace" ztd-atls-gateway '
docs.append({"apiVersion": "security.istio.io/v1", "kind": "AuthorizationPolicy", "metadata": {"name": "x-ap"},
             "spec": {"rules": [{}]}}); planted = True' \
  'ztd-atls-gateway AuthorizationPolicy <cluster>/x-ap: rule 0 applies to the attested egress of ztd-m3-b and has no from'
extra_case "a Cilium lane without a namespace" ztd-atls-gateway '
docs.append({"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy", "metadata": {"name": "x-cnp"},
             "spec": {"endpointSelector": {}, "ingress": [{"fromEntities": ["all"]}]}}); planted = True' \
  'ztd-atls-gateway CiliumNetworkPolicy <cluster>/x-cnp: a Cilium lane into the attested egress of ztd-m3-b'
extra_case "a spec that is not a mapping" ztd-atls-gateway '
docs.append({"apiVersion": "security.istio.io/v1", "kind": "AuthorizationPolicy", "metadata": {"name": "x-spec", "namespace": "ztd-m3-b"},
             "spec": "allow-all"}); planted = True' \
  'AuthorizationPolicy ztd-m3-b/x-spec: a policy the check cannot read \(its spec is not a mapping\)'
# A namespace-less document of a release that names several namespaces is read in every namespace.
mkdir -p "$work/multi-ns"
plant "$cb/ztd-atls-gateway.yaml" "$work/multi-ns/ztd-participant.yaml" '
docs[:] = [{"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "a", "namespace": "one"}},
           {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "b", "namespace": "two"}},
           {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "x-anyns"},
            "spec": {"podSelector": {}, "ingress": [{}]}}]; planted = True'
ZONE_TRUST_DOMAIN=kind.facis-ztd.local expect "a namespace-less lane of a release naming several namespaces is read in every namespace" 1 \
  'ztd-participant NetworkPolicy <cluster>/x-anyns: ingress rule 0 applies to the attested egress of ztd-m3-b and has no from' \
  --composition composed "$cb/ztd-atls-gateway.yaml" "$cb/ztd-connector-gateway.yaml" "$cb/ztd-edge.yaml" "$work/multi-ns/ztd-participant.yaml"
# Each default-deny branch: what the check cannot read admits anything.
extra_case "a podSelector by expressions" ztd-atls-gateway '
docs.append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "x-expr", "namespace": "ztd-m3-b"},
             "spec": {"podSelector": {"matchExpressions": [{"key": "tier", "operator": "Exists"}]},
                      "ingress": [{"from": [{"namespaceSelector": {}}]}]}}); planted = True' \
  'NetworkPolicy ztd-m3-b/x-expr: a lane into the attested egress of ztd-m3-b that is not a bare podSelector'
extra_case "a named port" ztd-atls-gateway '
docs.append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "x-named", "namespace": "ztd-m3-b"},
             "spec": {"podSelector": {}, "ingress": [{"from": [{"namespaceSelector": {}}], "ports": [{"port": "metrics"}]}]}}); planted = True' \
  'NetworkPolicy ztd-m3-b/x-named: a lane into the attested egress of ztd-m3-b that is not a bare podSelector'
extra_case "an unknown action" ztd-atls-gateway '
docs.append({"apiVersion": "security.istio.io/v1", "kind": "AuthorizationPolicy", "metadata": {"name": "x-action", "namespace": "ztd-m3-b"},
             "spec": {"action": "PERMIT", "rules": [{}]}}); planted = True' \
  'AuthorizationPolicy ztd-m3-b/x-action: an AuthorizationPolicy the check cannot read \(action PERMIT'
extra_case "targetRefs" ztd-atls-gateway '
docs.append({"apiVersion": "security.istio.io/v1", "kind": "AuthorizationPolicy", "metadata": {"name": "x-target", "namespace": "ztd-m3-b"},
             "spec": {"targetRefs": [{"kind": "Service", "group": "", "name": "ztd-atls-gateway-egress"}], "rules": [{}]}}); planted = True' \
  'AuthorizationPolicy ztd-m3-b/x-target: an AuthorizationPolicy the check cannot read .*targetRefs'
extra_case "an unknown NetworkPolicy field" ztd-atls-gateway '
docs.append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "x-field", "namespace": "ztd-m3-b"},
             "spec": {"podSelector": {}, "ingressFrom": "all"}}); planted = True' \
  'NetworkPolicy ztd-m3-b/x-field: a NetworkPolicy the check cannot read'
extra_case "an unknown AuthorizationPolicy rule field" ztd-atls-gateway '
docs.append({"apiVersion": "security.istio.io/v1", "kind": "AuthorizationPolicy", "metadata": {"name": "x-rule", "namespace": "ztd-m3-b"},
             "spec": {"rules": [{"sources": [{"principals": ["*"]}]}]}}); planted = True' \
  'AuthorizationPolicy ztd-m3-b/x-rule: rule 0 the check cannot read'
extra_case "an unknown NetworkPolicy rule field" ztd-atls-gateway '
docs.append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "x-nprule", "namespace": "ztd-m3-b"},
             "spec": {"podSelector": {}, "ingress": [{"fromAll": True}]}}); planted = True' \
  'NetworkPolicy ztd-m3-b/x-nprule: ingress rule 0 the check cannot read'
extra_case "AuthorizationPolicy ports as a string" ztd-atls-gateway '
docs.append({"apiVersion": "security.istio.io/v1", "kind": "AuthorizationPolicy", "metadata": {"name": "x-ports", "namespace": "ztd-m3-b"},
             "spec": {"rules": [{"from": [{"source": {"namespaces": ["ztd-m3-b"]}}], "to": [{"operation": {"ports": "9"}}]}]}}); planted = True' \
  'AuthorizationPolicy ztd-m3-b/x-ports: rule 0 applies to the attested egress of ztd-m3-b and admits'
extra_case "Cilium specs that are not mappings" ztd-atls-gateway '
docs.append({"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy", "metadata": {"name": "x-specs", "namespace": "ztd-m3-b"},
             "specs": ["all"]}); planted = True' \
  'CiliumNetworkPolicy ztd-m3-b/x-specs: a Cilium policy the check cannot read'
extra_case "a Calico GlobalNetworkPolicy" ztd-atls-gateway '
docs.append({"apiVersion": "crd.projectcalico.org/v1", "kind": "GlobalNetworkPolicy", "metadata": {"name": "x-calico"},
             "spec": {"selector": "all()", "ingress": [{"action": "Allow"}]}}); planted = True' \
  'GlobalNetworkPolicy <cluster>/x-calico: a policy kind the check cannot read'
extra_case "a Calico NetworkPolicy" ztd-atls-gateway '
docs.append({"apiVersion": "crd.projectcalico.org/v1", "kind": "NetworkPolicy", "metadata": {"name": "x-calico-np", "namespace": "ztd-m3-b"},
             "spec": {"selector": "all()", "ingress": [{"action": "Allow"}]}}); planted = True' \
  'NetworkPolicy ztd-m3-b/x-calico-np: a policy kind the check cannot read'
# Namespaces come from the egress workloads: with the channel gateway gone and the annotations removed, a
# namespace-wide policy admitting the namespace still fails (the egress has no channel gateway there).
mkdir -p "$work/no-annotations"
plant "$cb/ztd-atls-gateway.yaml" "$work/no-annotations/ztd-atls-gateway.yaml" '
for d in docs:
    if d["metadata"]["name"] == "ztd-atls-gateway-callers":
        d["metadata"]["annotations"].pop("ztd.facis.io/connector-route", None); planted = True
docs.append({"apiVersion": "security.istio.io/v1", "kind": "AuthorizationPolicy", "metadata": {"name": "extra-ns", "namespace": "ztd-m3-b"},
             "spec": {"rules": [{"from": [{"source": {"namespaces": ["ztd-m3-b"]}}]}]}})'
ZONE_TRUST_DOMAIN=kind.facis-ztd.local expect "an egress found by its workload, not by annotations, without a channel gateway fails" 1 \
  'FAIL composed: the attested egress of ztd-m3-b has no channel gateway of ztd-m3-b in the composed render' \
  --composition composed "$work/no-annotations/ztd-atls-gateway.yaml" "$cb/ztd-edge.yaml" "$cb/ztd-participant.yaml"

# The intra-plane exception, pinned: zone A's full composed render (the umbrella included) passes with the SKIP
# line in a sidecar zone; each lookalike fails.
za=$work/composition-a
za_files=("$za/ztd.yaml" "$ca/zone-policy.yaml" "$ca/ztd-openbao.yaml" "$ca/ztd-atls-gateway.yaml" "$ca/ztd-connector-gateway.yaml" "$ca/ztd-edge.yaml")
ZONE_TRUST_DOMAIN=kind.facis-ztd.local ZONE_MESH_MODE=sidecar expect "zone A's intra-plane lane into its attested egress is a SKIP line" 0 \
  'SKIP composed: ztd NetworkPolicy ztd-data/allow-intra-plane: the umbrella.s intra-plane lane admits every pod of ztd-data' \
  --composition composed "${za_files[@]}"
ZONE_TRUST_DOMAIN=kind.facis-ztd.local ZONE_MESH_MODE=none expect "the intra-plane lane in a zone without the sidecar mesh fails" 1 \
  'FAIL composed: ztd NetworkPolicy ztd-data/allow-intra-plane: a lane into the attested egress of ztd-data that is not a bare podSelector by labels' \
  --composition composed "${za_files[@]}"
# za_case <case> <file of the render: ztd or a release under mesh/> <python> <FAIL pattern>
za_case() {
  local dir src out
  za_n=$((${za_n:-0} + 1)); dir=$work/za-$za_n; mkdir -p "$dir"
  if [ "$2" = ztd ]; then src=$za/ztd.yaml; else src=$ca/$2.yaml; fi
  out=$dir/$2.yaml
  plant "$src" "$out" "import copy
$3"
  local files=() f
  for f in "${za_files[@]}"; do [ "$(basename "$f")" = "$2.yaml" ] && files+=("$out") || files+=("$f"); done
  ZONE_TRUST_DOMAIN=kind.facis-ztd.local ZONE_MESH_MODE=sidecar expect "the intra-plane lane $1 fails" 1 "$4" --composition composed "${files[@]}"
}
za_case "from another release" ztd-atls-gateway '
docs.append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
             "metadata": {"name": "allow-intra-plane", "namespace": "ztd-data", "labels": {"ztd.facis.io/plane": "data"}},
             "spec": {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [{"from": [{"podSelector": {}}]}]}}); planted = True' \
  'FAIL composed: ztd-atls-gateway NetworkPolicy ztd-data/allow-intra-plane: a lane into the attested egress of ztd-data that is not a bare podSelector'
za_case "in an unmeshed namespace" ztd '
for d in docs:
    if d.get("kind") == "Namespace" and d["metadata"]["name"] == "ztd-data":
        d["metadata"]["labels"].pop("istio-injection"); planted = True' \
  'FAIL composed: ztd NetworkPolicy ztd-data/allow-intra-plane: a lane into the attested egress of ztd-data that is not a bare podSelector'
za_case "with an extra peer" ztd '
for d in named("NetworkPolicy", "allow-intra-plane"):
    if d["metadata"]["namespace"] == "ztd-data":
        d["spec"]["ingress"][0]["from"].append({"namespaceSelector": {}}); planted = True' \
  'FAIL composed: ztd NetworkPolicy ztd-data/allow-intra-plane: a lane into the attested egress of ztd-data that is not a bare podSelector'
za_case "without from" ztd '
for d in named("NetworkPolicy", "allow-intra-plane"):
    if d["metadata"]["namespace"] == "ztd-data":
        d["spec"]["ingress"] = [{}]; planted = True' \
  'FAIL composed: ztd NetworkPolicy ztd-data/allow-intra-plane: ingress rule 0 applies to the attested egress of ztd-data and has no from'
za_case "with the egress pods opting out of their sidecar" ztd-atls-gateway '
for d in docs:
    if d.get("kind") == "Deployment" and d["spec"]["template"]["metadata"]["labels"].get("app.kubernetes.io/component") == "egress":
        d["spec"]["template"]["metadata"]["labels"]["sidecar.istio.io/inject"] = "false"; planted = True' \
  'FAIL composed: ztd NetworkPolicy ztd-data/allow-intra-plane: an intra-plane lane admits every pod of ztd-data into its attested egress, but the egress pods opt out of their sidecar'
za_case "with the callers' port excluded from the egress's sidecar" ztd-atls-gateway '
for d in docs:
    if d.get("kind") == "Deployment" and d["spec"]["template"]["metadata"]["labels"].get("app.kubernetes.io/component") == "egress":
        d["spec"]["template"]["metadata"].setdefault("annotations", {})["traffic.sidecar.istio.io/excludeInboundPorts"] = "8080"; planted = True' \
  'but the egress pods opt out of their sidecar \(traffic.sidecar.istio.io/excludeInboundPorts: 8080\)'
za_case "with the egress's sidecar narrowed to other inbound ports" ztd-atls-gateway '
for d in docs:
    if d.get("kind") == "Deployment" and d["spec"]["template"]["metadata"]["labels"].get("app.kubernetes.io/component") == "egress":
        d["spec"]["template"]["metadata"].setdefault("annotations", {})["traffic.sidecar.istio.io/includeInboundPorts"] = "9090"; planted = True' \
  'but the egress pods opt out of their sidecar \(traffic.sidecar.istio.io/includeInboundPorts: 9090\)'
za_case "without a mesh rule that selects the egress" ztd-atls-gateway '
for d in named("AuthorizationPolicy", "ztd-atls-gateway-callers"):
    d["spec"]["selector"] = {"matchLabels": {"app.kubernetes.io/name": "nothing"}}; planted = True' \
  'but no ALLOW AuthorizationPolicy selects the egress pods and names the channel gateways alone'
# Zone B placement: the same lane put into ztd-m3-b, whose Namespace the umbrella does not create.
mkdir -p "$work/zb-intra"
plant "$cb/ztd-atls-gateway.yaml" "$work/zb-intra/ztd.yaml" '
docs[:] = [{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": "allow-intra-plane", "namespace": "ztd-m3-b", "labels": {"ztd.facis.io/plane": "data"}},
            "spec": {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [{"from": [{"podSelector": {}}]}]}}]; planted = True'
ZONE_TRUST_DOMAIN=kind.facis-ztd.local ZONE_MESH_MODE=sidecar expect "the intra-plane lane placed in zone B's ztd-m3-b fails" 1 \
  'FAIL composed: ztd NetworkPolicy ztd-m3-b/allow-intra-plane: a lane into the attested egress of ztd-m3-b that is not a bare podSelector' \
  --composition composed "$work/zb-intra/ztd.yaml" "$cb/ztd-atls-gateway.yaml" "$cb/ztd-connector-gateway.yaml" "$cb/ztd-edge.yaml" "$cb/ztd-participant.yaml"

expect "without a zone trust domain the caller's trust domain is a SKIP line" 0 \
  'SKIP composed: the attested egress of ztd-m3-b: no zone trust domain given, the caller.s trust domain kind.facis-ztd.local is not checked' \
  --composition composed "$cb/ztd-atls-gateway.yaml" "$cb/ztd-connector-gateway.yaml" "$cb/ztd-edge.yaml" "$cb/ztd-participant.yaml"

# A committed zone file whose attested egress admits a caller besides the zone gateway (zone B's file with a
# ztd-backend row added) fails, naming it: the zone renders the attested gateway only once installed.
mkdir -p "$work/zone-caller"
python3 - "$root/deployment/helm/ztd/zones/zone-b.yaml" "$work/zone-caller/zone-b.yaml" <<'PY'
import sys, yaml
zone = yaml.safe_load(open(sys.argv[1]))
zone["atlsGateway"]["values"]["egress"]["callers"].append(
    {"serviceAccount": "ztd-backend", "podSelector": {"app.kubernetes.io/name": "ztd-backend"}})
yaml.safe_dump(zone, open(sys.argv[2], "w"), sort_keys=False)
PY
expect "a zone file whose attested egress admits a caller besides the zone gateway fails, naming it" 1 \
  'FAIL .*zone-b.yaml: atlsGateway.values.egress.callers admits ztd-backend .*not the zone gateway ztd-connector-gateway alone' \
  "$work/zone-caller/zone-b.yaml"
# The same with the egress off (enabled: false, as zone B's file keeps it until a window copy turns it on)
# still fails, naming it: the callers are checked whether or not the egress is enabled.
python3 - "$root/deployment/helm/ztd/zones/zone-b.yaml" "$work/zone-caller/off.yaml" <<'PY'
import sys, yaml
zone = yaml.safe_load(open(sys.argv[1]))
zone["atlsGateway"]["install"] = False
zone["atlsGateway"]["values"]["egress"]["enabled"] = False
zone["atlsGateway"]["values"]["egress"]["callers"].append(
    {"serviceAccount": "ztd-backend", "podSelector": {"app.kubernetes.io/name": "ztd-backend"}})
yaml.safe_dump(zone, open(sys.argv[2], "w"), sort_keys=False)
PY
expect "a zone file whose disabled attested egress admits a caller besides the zone gateway fails, naming it" 1 \
  'FAIL .*off.yaml: atlsGateway.values.egress.callers admits ztd-backend .*not the zone gateway ztd-connector-gateway alone' \
  "$work/zone-caller/off.yaml"
python3 - "$root/deployment/helm/ztd/zones/zone-b.yaml" "$work/zone-caller/row.yaml" <<'PY'
import sys, yaml
zone = yaml.safe_load(open(sys.argv[1]))
zone["atlsGateway"]["values"]["egress"]["callers"].append("ztd-backend")
yaml.safe_dump(zone, open(sys.argv[2], "w"), sort_keys=False)
PY
expect "a zone file caller row that is not a mapping fails with a FAIL line" 1 \
  "FAIL .*row.yaml: atlsGateway.values.egress.callers has a row that is not a mapping: 'ztd-backend'" \
  "$work/zone-caller/row.yaml"

# 6. The clean renderings, and the committed zone files and the CI zone file.
expect "the clean renderings pass, listing each owner" 0 \
  'ztd-mgmt/allow-pdp-adapter-to-tsa \(pdp-adapter-to-tsa\): sidecar' \
  --manifest clean --mode sidecar "$work/ztd.yaml" "$work/zone-policy.yaml"
expect "every committed zone file passes" 0 "no Cilium object of any zone sends traffic to Cilium's L7 proxy"

# 6. The demonstrator cluster in ambient mode (zones/ionos.yaml, rendered with its overlay as the
#    installer renders it): no sidecar, so every allow-matrix policy names none, the umbrella's, the
#    pair rules of zone-policy and its lane-port policy alike.
ionos=$root/deployment/helm/ztd/zones/ionos.yaml
expect "the ambient zone passes, its pair rules owned by none" 0 \
  'ionos.yaml: zone-policy AuthorizationPolicy ztd-mgmt/allow-pdp-adapter-to-tsa \(pdp-adapter-to-tsa\): none' "$ionos"
expect "the ambient zone passes, its lane-port policy owned by none" 0 \
  'ionos.yaml: zone-policy AuthorizationPolicy ztd-mgmt/lane-ports-workloads-to-otel-collector \(workloads-to-otel-collector\): none' "$ionos"
expect "the ambient zone passes, the umbrella's lanes owned by none" 0 \
  'ionos.yaml: ztd NetworkPolicy ztd-mgmt/allow-pdp-adapter-to-tsa-ingress \(pdp-adapter-to-tsa\): none' "$ionos"

# 7. The owner the render's mode allows: under sidecar a row other than workloads-to-dns that records
#    none fails, as does an ambient render read as a sidecar one; under ambient an allow-matrix
#    policy, umbrella or zone-policy, that records sidecar fails; a mode the check does not know is
#    refused.
mkdir -p "$work/mode"
plant "$work/ztd.yaml" "$work/mode/sidecar-none.yaml" '
for d in named("NetworkPolicy", "allow-pdp-adapter-to-tsa-ingress"):
    d["metadata"]["annotations"]["ztd.facis.io/l7-owner"] = "none"
    planted = True'
expect "a sidecar row that records none fails under mesh.mode sidecar" 1 \
  "allow-pdp-adapter-to-tsa-ingress: allow-matrix policy of pdp-adapter-to-tsa names the L7 owner 'none', not 'sidecar' as its row does under mesh.mode sidecar" \
  --manifest planted --mode sidecar "$work/mode/sidecar-none.yaml"
helm template ztd "$root/deployment/helm/ztd" -n ztd-system -f "$ionos" \
  -f "$root/deployment/helm/ztd/ci/ionos.overlay.yaml" >"$work/mode/ambient-ztd.yaml"
ZONE_VALUES=$ionos ZONE_OVERLAY=$root/deployment/helm/ztd/ci/ionos.overlay.yaml RENDER_DIR=$work/mode/mesh \
  "$root/scripts/install-zone/install.sh" render zone-policy >/dev/null
cp "$work/mode/mesh/zone-policy.yaml" "$work/mode/ambient-zone-policy.yaml"
expect "the ambient renderings pass under mesh.mode ambient" 0 \
  'ztd-mgmt/allow-pdp-adapter-to-tsa \(pdp-adapter-to-tsa\): none' \
  --manifest clean --mode ambient "$work/mode/ambient-ztd.yaml" "$work/mode/ambient-zone-policy.yaml"
expect "the ambient renderings read as sidecar ones fail" 1 \
  "names the L7 owner 'none', not 'sidecar' as its row does under mesh.mode sidecar" \
  --manifest clean --mode sidecar "$work/mode/ambient-ztd.yaml"
plant "$work/mode/ambient-ztd.yaml" "$work/mode/ambient-sidecar.yaml" '
for d in named("NetworkPolicy", "allow-pdp-adapter-to-tsa-ingress"):
    d["metadata"]["annotations"]["ztd.facis.io/l7-owner"] = "sidecar"
    planted = True'
expect "an allow-matrix NetworkPolicy that records sidecar fails under mesh.mode ambient" 1 \
  "ambient-sidecar NetworkPolicy ztd-mgmt/allow-pdp-adapter-to-tsa-ingress: allow-matrix policy of pdp-adapter-to-tsa names the L7 owner 'sidecar', not 'none'" \
  --manifest planted --mode ambient "$work/mode/ambient-sidecar.yaml"
plant "$work/mode/ambient-zone-policy.yaml" "$work/mode/ambient-pair-sidecar.yaml" '
for d in named("AuthorizationPolicy", "allow-pdp-adapter-to-tsa"):
    d["metadata"]["annotations"]["ztd.facis.io/l7-owner"] = "sidecar"
    planted = True'
expect "a pair rule of zone-policy that records sidecar fails under mesh.mode ambient" 1 \
  "AuthorizationPolicy ztd-mgmt/allow-pdp-adapter-to-tsa: allow-matrix policy of pdp-adapter-to-tsa names the L7 owner 'sidecar', not 'none'" \
  --manifest planted --mode ambient "$work/mode/ambient-pair-sidecar.yaml"
expect "an unknown mode is refused" 2 'usage:' --manifest planted --mode waypoint "$work/ztd.yaml"
expect "a manifest without a mode admits an owner of sidecar or none" 0 \
  'allow-pdp-adapter-to-tsa-ingress \(pdp-adapter-to-tsa\): none' \
  --manifest planted "$work/mode/sidecar-none.yaml"
expect "a mode without a file is refused" 2 'usage:' --manifest planted --mode sidecar

if [ "$failures" -ne 0 ]; then
  echo "$failures case(s) failed"
  exit 1
fi
echo "every case passed"
