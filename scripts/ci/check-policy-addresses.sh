#!/usr/bin/env bash
# No address in a policy (ZT-25: the policies that govern interactions in the mesh MUST NOT use an
# IP address). Renders the umbrella (deployment/helm/ztd) with every shipped zone file under
# deployment/helm/ztd/zones/ (the example excepted) and with the CI zone file
# deployment/helm/ztd/ci/values.yaml, each the way the installer renders it (scripts/ci/render-zones.sh:
# with its render overlay, ionos.yaml with ci/ionos.overlay.yaml; zone-policy and ztd-openbao through
# scripts/install-zone/install.sh render with the zone facts in sidecar mode, zone-policy in ambient
# mode; a zone without a mesh through the umbrella alone). Then fails when any NetworkPolicy, CiliumNetworkPolicy,
# CiliumClusterwideNetworkPolicy or AuthorizationPolicy document carries a key ipBlock, ipBlocks,
# notIpBlocks, remoteIpBlocks, notRemoteIpBlocks, toCIDR, toCIDRSet, fromCIDR or fromCIDRSet, or a
# string holding an IPv4 or IPv6 address (with or without a port: 10.0.0.1:8080, [::1]:8080) or a
# CIDR, naming the zone file, the release, the policy and what it found. Only in the renders of the
# two gateway charts, connector-gateway and atls-gateway (and with --edge-manifest), two hops that
# leave the mesh are declared as EDGE lines instead of failing, and only in the exact shape those
# charts render: the egress-only CiliumNetworkPolicy annotated ztd.facis.io/connector-hop:
# gateway-to-peer (one /32 to the peer zone's entry, TCP ports, selected by service account, and by
# the egress role's label app.kubernetes.io/component: egress or by nothing else) and the
# ingress-only NetworkPolicy annotated outside-to-entry (ipBlock sources and TCP ports only); both
# carry ztd.facis.io/connector-route, and only their address fields are excused. ZT-25 governs the
# mesh; these two hops are outside it. A render in which any route policy carries
# ztd.facis.io/connector-mode (connector-gateway's channel modes: the Envoy behind or in front of the
# attested channel) has no such edge hop: nothing in it is excused. An entry's lane to its TRAIN trust list
# is selectors only (zone A's entry reads through its zone gateway's tunnel port, inside the attested
# channel), so no third hop is declared: an address in it fails as any other. The composed render of each
# zone of the attested-channel composition (deployment/helm/ztd/ci/composition/, render_composition of
# scripts/ci/render-zones.sh) is checked as a zone is, the attested gateway's release as an edge chart and
# every other release beside it, the connector-gateway releases included, with no excuse.
# One administrative entry is declared as the two edge hops are: in the render of the scenario-hooks chart (and
# with --admin-manifest), the runner's public port admits only ORCE's egress range(s), and the two
# policies that say so carry ztd.facis.io/admin-entry: scenario-hooks. Only their address fields are
# excused, and only in the exact shape the chart renders: the NetworkPolicy's single ingress rule
# (ipBlock sources, the one TCP port 8443) and the AuthorizationPolicy's single ALLOW rule
# (source ipBlocks, operation port 8443); each block an IPv4 CIDR no wider than /16.
# The component charts the
# zone render does not cover (every chart under deployment/helm/ with a ci/values.yaml, except ztd,
# zone-policy and ztd-openbao) are scanned too, rendered with ci/values.yaml and with each
# ci/<variant>-values.yaml layered on it, as scripts/ci/check-charts.sh renders them.
#
# Declared addresses. ZT-25 reads: "These policies MUST NOT use insecure and unstable identifiers
# like an IP address"; docs/specifications.md records the reading this check holds (proposed on
# 2026-12-03; its approval by the Project Leader is pending, on the pull request): the rule governs the policies between the mesh's services, and an exact set of
# openings to endpoints that have no workload identity uses an address by an accepted decision. Their
# ipBlock entries (the key and its cidr, nothing else of the policy, no except list) are reported as
# DECLARED instead of failing, and only when every term of one entry below holds: a NetworkPolicy
# (never an AuthorizationPolicy, a Cilium kind or a policy of the allow matrix, ztd.facis.io/allow-matrix
# or ztd.facis.io/pair) of the release ztd, of that name, in that namespace, carrying those annotations,
# with the podSelector the chart renders from the zone facts, the ipBlock in a rule of that direction
# that holds its peers and exactly the ports stated (each {port, protocol: TCP}, no endPort, no named
# port; a rule without ports only where stated), its cidr equal to the zone's fact, and the zone fact
# itself as stated. The zone facts are the umbrella's values.yaml with the zone file and its overlay on top
# (scripts/ci/render-zones.sh):
#   - allow-ambient-hostprobes, ingress, in a meshed plane namespace, on a zone that declares
#     cni.derogation calico-ambient, annotated ztd.facis.io/derogation: calico-ambient and
#     ztd.facis.io/declared-opening: ambientHostProbes, podSelector {}: the cidr 169.254.7.127/32 only
#     (the address Istio SNATs the node's connections to; ADR-0018), in a rule without ports: the
#     opening is on every port by ADR-0018 (the kubelet's probes name any port);
#   - allow-kube-api-egress, egress, in a management-plane namespace, on a zone that declares
#     cni.derogation calico-ambient, annotated ztd.facis.io/derogation: calico-ambient and
#     ztd.facis.io/declared-opening: kubeApi, podSelector {}: an IPv4 /32 listed in
#     networkPolicy.kubeApi.cidrs (the API server's endpoint addresses; ADR-0018), on exactly the ports
#     networkPolicy.kubeApi.ports;
#   - allow-telemetry-entry-ingress, ingress, in observabilityBackends.namespace, on a zone of role
#     demonstrator, annotated ztd.facis.io/declared-bypass: observability-export, podSelector the
#     matchLabels observabilityBackends.entry.podSelector: a range listed in
#     observabilityBackends.entry.sourceRanges of prefix /16 to /32 (the zones' egress addresses; the
#     declared ZT-26 bypass of ADR-0017), on exactly the listeners' ports observabilityBackends.entry.zones;
#   - allow-telemetry-export-egress, egress, in the management-plane namespace, on a participant zone,
#     annotated ztd.facis.io/declared-bypass: observability-export, podSelector the matchLabels
#     telemetryExport.gateway.podSelector: the IPv4 /32 telemetryExport.entry.address (the entry's
#     address; ADR-0017), on exactly the port telemetryExport.entry.port.
# Every other address fails, the API lane without Cilium included when the zone declares no
# derogation: this check proves that no shipped zone renders it outside the derogation. A rendered
# manifest checked without its zone file (--manifest without --zone) has no zone facts, so nothing in it
# is declared. The parked ambient host-probe address with Cilium renders only with
# scripts/verify-umbrella/ambient-values.yaml, which is not a zone file and so not an input here.
#
#   scripts/ci/check-policy-addresses.sh [zone-file...]
#       the zone files given, or by default the shipped ones and the CI zone file; one line per zone
#   scripts/ci/check-policy-addresses.sh --manifest <label> [--zone <zone-file> [--overlay <file>]] <rendered-file>...
#       check rendered manifests as they stand, named <label> in the report (the test uses it); the
#       release of a document is its file's name without .yaml. With --zone (and --overlay), the
#       declared entries are read against that zone file's facts, merged as render_zone merges them;
#       without it nothing is declared
#   scripts/ci/check-policy-addresses.sh --edge-manifest <label> [--zone ...] <rendered-file>...
#       the same, as a connector-gateway render: its edge hops may be declared
#   scripts/ci/check-policy-addresses.sh --admin-manifest <label> [--zone ...] <rendered-file>...
#       the same, as a scenario-hooks render: its administrative entry may be declared
#
# Exit status: 0 when no policy names an undeclared address (the declared ones, the edge hops and the
# administrative entry above excepted), 1 when one does or a render fails, 2 for a bad
# argument. Needs helm, python3 with PyYAML, and what scripts/install-zone/install.sh needs.
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
umbrella=$root/deployment/helm/ztd
# shellcheck source=scripts/ci/render-zones.sh
. "$root/scripts/ci/render-zones.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# scan <label> <zone facts or -> <file>...: the policies of the rendered files; one FAIL, DECLARED,
# EDGE or ADMIN line per finding on stdout, then a summary line "<n> policies" on the last line; exit 1
# when anything failed. The zone facts are a merged values file (render_values), or - for none.
# verdict <scan output>: the end of a passing line - "no address but the declared ones" when a declared
# opening (DECLARED) was read, "no undeclared address" otherwise.
verdict() {
  if grep -q '^DECLARED' <<<"$1"; then echo "no address but the declared ones"; else echo "no undeclared address"; fi
}

scan() {
  python3 - "$@" <<'PY'
import ipaddress, os, re, sys, yaml
label, facts_file, files = sys.argv[1], sys.argv[2], sys.argv[3:]
KINDS = {"NetworkPolicy", "CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy", "AuthorizationPolicy"}
KEYS = {"ipBlock", "ipBlocks", "notIpBlocks", "remoteIpBlocks", "notRemoteIpBlocks",
        "toCIDR", "toCIDRSet", "fromCIDR", "fromCIDRSet"}
# A run of address characters, optionally bracketed ([IPv6]) and followed by a port or a prefix;
# and, wherever it sits in a string (host:port, a prefix of hex letters, a URL), an IPv4 address.
CANDIDATE = re.compile(r"\[[0-9A-Fa-f:.]+\](?::[0-9]+)?|[0-9A-Fa-f:.]*[.:][0-9A-Fa-f:.]*(?:/[0-9]{1,3})?")
IPV4 = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]{1,2})?(?![0-9]|\.[0-9])")
def readings(token):
    """The ways a token can hold an address: bracketed IPv6 (with or without a port); a CIDR as it
    stands; otherwise without the sentence dots around it and without a lone colon at either end
    (a "::" is part of an IPv6 address and stays)."""
    if token.startswith("["):
        yield token[1:token.index("]")]
        return
    if "/" in token:
        yield token
        return
    t = token.strip(".")
    if t.startswith(":") and not t.startswith("::"):
        t = t[1:]
    if t.endswith(":") and not t.endswith("::"):
        t = t[:-1]
    yield t
def parses(t):
    try:
        ipaddress.ip_network(t, strict=False) if "/" in t else ipaddress.ip_address(t)
        return True
    except ValueError:
        return False
def address(text):
    for token in CANDIDATE.findall(text):
        if not token.startswith("[") and token.count(".") < 3 and token.count(":") < 2:
            continue
        if any(parses(t) for t in readings(token)):
            return token
    for token in IPV4.findall(text):
        if parses(token):
            return token
    return None
def walk(node, path, found):
    if isinstance(node, dict):
        for k, v in node.items():
            if k in KEYS:
                found.append(f"key {k} at {path}{k}")
            if isinstance(k, str) and address(k):
                found.append(f"address {address(k)} in the key {path}{k}")
            walk(v, f"{path}{k}.", found)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk(v, f"{path}{i}.", found)
    elif isinstance(node, str):
        a = address(node)
        if a:
            found.append(f"address {a} at {path.rstrip('.')}")
# The declared addresses (the header): the exact entries, each read against the zone facts.
facts = (yaml.safe_load(open(facts_file)) or {}) if facts_file != "-" else None
def get(d, path, default=None):
    for k in path.split("."):
        if not isinstance(d, dict) or k not in d:
            return default
        d = d[k]
    return d
def net(cidr):
    try:
        return ipaddress.ip_network(cidr, strict=True)
    except (TypeError, ValueError):
        return None
def host32(cidr):
    n = net(cidr)
    return n is not None and n.version == 4 and n.prefixlen == 32
MIN_SOURCE_PREFIX = 16   # as the schema's bound on observabilityBackends.entry.sourceRanges
def source_range(cidr):
    n = net(cidr)
    return n is not None and n.version == 4 and MIN_SOURCE_PREFIX <= n.prefixlen <= 32
DEROGATION = {"ztd.facis.io/derogation": "calico-ambient"}
BYPASS = {"ztd.facis.io/declared-bypass": "observability-export"}
def tcp(ports):
    """The rule's ports as the chart renders them, {port: <integer>, protocol: TCP} each, as a set; None
    for no ports at all; False for anything else (a named port, an endPort, another protocol)."""
    if not isinstance(ports, list) or not ports:
        return False
    out = set()
    for p in ports:
        if (not isinstance(p, dict) or set(p) != {"port", "protocol"} or p["protocol"] != "TCP"
                or not isinstance(p["port"], int) or isinstance(p["port"], bool)):
            return False
        out.add(p["port"])
    return out
def want_ports(values):
    """The port set the facts give, or None when they give none: then no rule is admitted."""
    values = list(values)
    if not values or any(isinstance(v, bool) or not isinstance(v, (int, str)) for v in values):
        return None
    try:
        return {int(v) for v in values}
    except ValueError:
        return None
def selector(labels):
    return {"matchLabels": dict(labels)} if isinstance(labels, dict) and labels else None
def entries(f):
    """(release, namespaces, name, direction, annotations, podSelector, ports, admits(cidr), why) of the
    zone. podSelector is the policy's spec.podSelector as the chart renders it from the facts; ports is
    the set of TCP ports the rule holding the ipBlock must name, exactly, or "all" for a rule without
    ports (the probe opening only)."""
    if f is None:
        return []
    out = []
    planes = [{"name": get(f, "planes.management.namespace"), "plane": "management", "mesh": True},
              {"name": get(f, "planes.data.namespace"), "plane": "data", "mesh": True}]
    planes += [{"name": e.get("name"), "plane": e.get("plane"), "mesh": str(e.get("mesh")).lower() != "false"}
               for e in (get(f, "planes.extra") or []) if isinstance(e, dict)]
    meshed = {p["name"] for p in planes if p["mesh"] and p["name"]}
    management = {p["name"] for p in planes if p["plane"] == "management" and p["name"]}
    role = get(f, "zone.role") or "participant"
    if get(f, "cni.derogation") == "calico-ambient":
        # The probe opening is on every port (ADR-0018: Istio SNATs every connection from the node's
        # network namespace, the kubelet's probes on whatever port they name, to that one address), so
        # its rule names no ports, and a rule that names some is not the chart's.
        out.append(("ztd", meshed, "allow-ambient-hostprobes", "ingress",
                    dict(DEROGATION, **{"ztd.facis.io/declared-opening": "ambientHostProbes"}),
                    {}, "all", lambda c: c == "169.254.7.127/32",
                    "declared opening ambientHostProbes under the derogation calico-ambient (ADR-0018)"))
        api = [str(c) for c in (get(f, "networkPolicy.kubeApi.cidrs") or [])]
        out.append(("ztd", management, "allow-kube-api-egress", "egress",
                    dict(DEROGATION, **{"ztd.facis.io/declared-opening": "kubeApi"}),
                    {}, want_ports(get(f, "networkPolicy.kubeApi.ports") or []),
                    lambda c, api=api: c in api and host32(c),
                    "declared opening kubeApi under the derogation calico-ambient (ADR-0018)"))
    if role == "demonstrator":
        ranges = [str(c) for c in (get(f, "observabilityBackends.entry.sourceRanges") or [])]
        zones = get(f, "observabilityBackends.entry.zones") or []
        out.append(("ztd", {get(f, "observabilityBackends.namespace")}, "allow-telemetry-entry-ingress", "ingress",
                    BYPASS, selector(get(f, "observabilityBackends.entry.podSelector")),
                    want_ports([z.get("port") if isinstance(z, dict) else None for z in zones]),
                    lambda c, ranges=ranges: c in ranges and source_range(c),
                    "declared bypass observability-export (ADR-0017)"))
    elif role == "participant":
        address = str(get(f, "telemetryExport.entry.address") or "")
        out.append(("ztd", {get(f, "planes.management.namespace")}, "allow-telemetry-export-egress", "egress",
                    BYPASS, selector(get(f, "telemetryExport.gateway.podSelector")),
                    want_ports([get(f, "telemetryExport.entry.port")]),
                    lambda c, address=address: c == address and host32(c),
                    "declared bypass observability-export (ADR-0017)"))
    return out
ENTRIES = entries(facts)
def declared(release, d):
    """{path of an ipBlock: why} for the ipBlock entries of the document that an entry admits: the
    policy's podSelector as the facts render it, and the ipBlock in a rule holding only its peers and
    exactly the entry's ports (no ports at all for the probe opening)."""
    if d.get("kind") != "NetworkPolicy":
        return {}
    meta = d.get("metadata") or {}
    a = meta.get("annotations") or {}
    if "ztd.facis.io/allow-matrix" in a or "ztd.facis.io/pair" in a:
        return {}
    spec = d.get("spec") or {}
    ok = {}
    for rel, namespaces, name, direction, annotations, pods, ports, admits, why in ENTRIES:
        if release != rel or meta.get("name") != name or meta.get("namespace") not in namespaces:
            continue
        if any(a.get(k) != v for k, v in annotations.items()):
            continue
        if pods is None or spec.get("podSelector") != pods or ports is None:
            continue
        peers = "from" if direction == "ingress" else "to"
        for i, rule in enumerate(spec.get(direction) or []):
            if not isinstance(rule, dict):
                continue
            if ports == "all":
                if set(rule) != {peers}:
                    continue
            elif set(rule) != {peers, "ports"} or tcp(rule["ports"]) != ports:
                continue
            for j, peer in enumerate(rule.get(peers) or []):
                block = peer.get("ipBlock") if isinstance(peer, dict) else None
                if (isinstance(block, dict) and set(peer) == {"ipBlock"} and set(block) == {"cidr"}
                        and isinstance(block["cidr"], str) and admits(block["cidr"])):
                    ok[f"spec.{direction}.{i}.{peers}.{j}.ipBlock"] = why
    return ok
def hop_of(d):
    return ((d.get("metadata") or {}).get("annotations") or {}).get("ztd.facis.io/connector-hop")
def edge_fields(d, channel=False):
    """The address findings a gateway edge hop may carry, and only those; empty unless this scan is
    of a gateway chart's own render (connector-gateway or atls-gateway, EDGE_HOPS=1) in a direct mode
    (channel false: no route policy of the file carries ztd.facis.io/connector-mode) and the policy
    has exactly the shape those charts render for that hop (ZT-25 covers the mesh; these two hops
    leave it)."""
    if os.environ.get("EDGE_HOPS") != "1" or channel:
        return set()
    ann = (d.get("metadata") or {}).get("annotations") or {}
    spec, hop = d.get("spec") or {}, hop_of(d)
    if not ann.get("ztd.facis.io/connector-route"):
        return set()
    def one_port(p):  # one TCP port, 1-65535: zero, null or empty opens every port
        return isinstance(p, (int, str)) and not isinstance(p, bool) and re.fullmatch(r"[1-9][0-9]{0,4}", str(p)) and int(p) <= 65535
    def tcp_ports(ports):
        return isinstance(ports, list) and ports and all(
            isinstance(p, dict) and set(p) == {"port", "protocol"} and p["protocol"] == "TCP" and one_port(p["port"]) for p in ports)
    if hop == "gateway-to-peer" and d.get("kind") == "CiliumNetworkPolicy" and set(spec) == {"endpointSelector", "egress"}:
        sel, eg = spec["endpointSelector"], spec["egress"]
        account = {"io.cilium.k8s.policy.serviceaccount": ((sel or {}).get("matchLabels") or {}).get("io.cilium.k8s.policy.serviceaccount")}
        # The attested egress's lane out (route attested-egress:<peer>) must name the egress role as well
        # as its account: selected by an account alone, it would hand a lane out of the cluster to any
        # pod of that account, the ingress role's included when an account were shared.
        role = {"matchLabels": {**account, "app.kubernetes.io/component": "egress"}}
        shapes = (role,) if str(ann["ztd.facis.io/connector-route"]).startswith("attested-egress:") else ({"matchLabels": account}, role)
        if not (sel in shapes
                and isinstance(eg, list) and len(eg) == 1 and set(eg[0]) == {"toCIDR", "toPorts"}):
            return set()
        cidr, tp = eg[0]["toCIDR"], eg[0]["toPorts"]
        if not (isinstance(cidr, list) and len(cidr) == 1 and str(cidr[0]).endswith("/32")
                and isinstance(tp, list) and len(tp) == 1 and set(tp[0]) == {"ports"} and tcp_ports(tp[0]["ports"])):
            return set()
        try:
            ipaddress.IPv4Network(cidr[0])
        except ValueError:
            return set()
        return {"key toCIDR at spec.egress.0.toCIDR", f"address {cidr[0]} at spec.egress.0.toCIDR.0"}
    if hop == "outside-to-entry" and d.get("kind") == "NetworkPolicy" and set(spec) == {"podSelector", "policyTypes", "ingress"}:
        ing = spec["ingress"]
        if not (spec["policyTypes"] == ["Ingress"] and isinstance(ing, list) and len(ing) == 1
                and set(ing[0]) == {"from", "ports"} and tcp_ports(ing[0]["ports"]) and ing[0]["from"]):
            return set()
        allowed = set()
        for i, src in enumerate(ing[0]["from"]):
            if not (isinstance(src, dict) and set(src) == {"ipBlock"} and set(src["ipBlock"] or {}) == {"cidr"}):
                return set()
            allowed |= {f"key ipBlock at spec.ingress.0.from.{i}.ipBlock", f"address {src['ipBlock']['cidr']} at spec.ingress.0.from.{i}.ipBlock.cidr"}
        return allowed
    return set()
ADMIN = "ztd.facis.io/admin-entry"
def admin_fields(d):
    """The address findings the scenario-hook runner's public entry may carry, and only those; empty
    unless this scan is of that chart's render (ADMIN_ENTRY=1) and the policy, annotated as the entry,
    has exactly the shape the chart renders: ORCE's egress range(s) to the one port 8443."""
    if os.environ.get("ADMIN_ENTRY") != "1":
        return set()
    if ((d.get("metadata") or {}).get("annotations") or {}).get(ADMIN) != "scenario-hooks":
        return set()
    def narrow(c):
        try:
            n = ipaddress.IPv4Network(c)
        except (ValueError, TypeError):
            return False
        return n.prefixlen >= 16
    spec, kind = d.get("spec") or {}, d.get("kind")
    if kind == "NetworkPolicy":
        ing = spec.get("ingress")
        if not (isinstance(ing, list) and len(ing) == 1 and isinstance(ing[0], dict) and set(ing[0]) == {"from", "ports"}
                and ing[0]["ports"] == [{"port": 8443, "protocol": "TCP"}] and ing[0]["from"]):
            return set()
        allowed = set()
        for i, src in enumerate(ing[0]["from"]):
            if not (isinstance(src, dict) and set(src) == {"ipBlock"} and set(src["ipBlock"] or {}) == {"cidr"}
                    and narrow(src["ipBlock"]["cidr"])):
                return set()
            allowed |= {f"key ipBlock at spec.ingress.0.from.{i}.ipBlock", f"address {src['ipBlock']['cidr']} at spec.ingress.0.from.{i}.ipBlock.cidr"}
        return allowed
    if kind == "AuthorizationPolicy":
        rules = spec.get("rules")
        if not (spec.get("action") == "ALLOW" and isinstance(rules, list) and len(rules) == 1 and isinstance(rules[0], dict)
                and set(rules[0]) == {"from", "to"} and rules[0]["to"] == [{"operation": {"ports": ["8443"]}}]):
            return set()
        frm = rules[0]["from"]
        if not (isinstance(frm, list) and len(frm) == 1 and isinstance(frm[0], dict) and set(frm[0]) == {"source"}
                and set(frm[0]["source"] or {}) == {"ipBlocks"}):
            return set()
        blocks = frm[0]["source"]["ipBlocks"]
        if not (isinstance(blocks, list) and blocks and all(narrow(b) for b in blocks)):
            return set()
        return {"key ipBlocks at spec.rules.0.from.0.source.ipBlocks"} | {
            f"address {b} at spec.rules.0.from.0.source.ipBlocks.{i}" for i, b in enumerate(blocks)}
    return set()
policies, bad = 0, 0
for f in files:
    release = f.rsplit("/", 1)[-1].removesuffix(".yaml")
    try:
        docs = list(yaml.safe_load_all(open(f)))
    except (OSError, yaml.YAMLError) as e:
        print(f"FAIL {label}: {release}: the rendering cannot be read: {e}")
        bad += 1
        continue
    channel = any(isinstance(d, dict) and ((d.get("metadata") or {}).get("annotations") or {}).get("ztd.facis.io/connector-mode")
                  for d in docs)
    for d in docs:
        if not isinstance(d, dict) or d.get("kind") not in KINDS:
            continue
        policies += 1
        meta = d.get("metadata") or {}
        name = f"{d['kind']} {meta.get('namespace', '<cluster>')}/{meta.get('name')}"
        found = []
        walk(d, "", found)
        excused = edge_fields(d, channel) | admin_fields(d)
        found = [w for w in found if w not in excused]
        if not found and edge_fields(d, channel):
            print(f"EDGE {label}: {release} {name}: declared Connector edge hop {hop_of(d)}")
            continue
        if not found and admin_fields(d):
            print(f"ADMIN {label}: {release} {name}: declared administrative entry scenario-hooks")
            continue
        ok = declared(release, d)
        for what in found:
            # Only an admitted ipBlock and its cidr; never an address in a key.
            at = what.rsplit(" at ", 1)[-1]
            block = at.removesuffix(".cidr")
            if " in the key " not in what and block in ok:
                print(f"DECLARED {label}: {release} {name}: {what}, {ok[block]}")
                continue
            print(f"FAIL {label}: {release} {name}: {what}")
            bad += 1
print(f"{policies} policies")
sys.exit(1 if bad else 0)
PY
}

edge_hops= admin_entry=
if [ "${1:-}" = --edge-manifest ]; then shift; set -- --manifest "$@"; edge_hops=1; fi
if [ "${1:-}" = --admin-manifest ]; then shift; set -- --manifest "$@"; admin_entry=1; fi
if [ "${1:-}" = --manifest ]; then
  usage="usage: $0 --manifest|--edge-manifest|--admin-manifest <label> [--zone <zone-file> [--overlay <file>]] <rendered-file>..."
  [ $# -ge 3 ] || { echo "$usage" >&2; exit 2; }
  label=$2; shift 2
  zone=""; overlay=""
  while [ $# -gt 0 ]; do
    case $1 in
      --zone) [ $# -ge 2 ] || { echo "$usage" >&2; exit 2; }; zone=$2; shift 2 ;;
      --overlay) [ $# -ge 2 ] || { echo "$usage" >&2; exit 2; }; overlay=$2; shift 2 ;;
      *) break ;;
    esac
  done
  [ $# -ge 1 ] || { echo "$usage" >&2; exit 2; }
  [ -z "$overlay" ] || [ -n "$zone" ] || { echo "--overlay needs --zone" >&2; exit 2; }
  facts=-
  if [ -n "$zone" ]; then
    [ -f "$zone" ] || { echo "no such zone file: $zone" >&2; exit 2; }
    if [ -n "$overlay" ]; then overlay_keys "$overlay" >&2 || exit 2; fi
    facts=$work/facts.yaml
    merge_values "$facts" "$umbrella/values.yaml" "$zone" ${overlay:+"$overlay"} || exit 2
  fi
  out=$(EDGE_HOPS=$edge_hops ADMIN_ENTRY=$admin_entry scan "$label" "$facts" "$@"); rc=$?
  grep -E '^(FAIL|DECLARED|EDGE|ADMIN)' <<<"$out"
  [ $rc -eq 0 ] && echo "$label: $(tail -1 <<<"$out"), $(verdict "$out")"
  exit $rc
fi
case ${1:-} in -*) echo "unknown option: $1" >&2; exit 2;; esac

zones=("$@")
[ ${#zones[@]} -gt 0 ] || mapfile -t zones < <(default_zones "$umbrella")
# The composition's zones, in the default run only (zone files given name zones only).
compositions=()
[ $# -gt 0 ] || mapfile -t compositions < <(composition_zones "$umbrella")

failures=0
for zone in "${zones[@]}" ${compositions[@]+"${compositions[@]}"}; do
  label=${zone#"$root"/}
  [ -f "$zone" ] || { echo "FAIL $label: no such zone file"; failures=$((failures + 1)); continue; }
  render=render_zone
  case $zone in "$umbrella"/ci/composition/*) render=render_composition ;; esac
  if ! $render "$root" "$zone" "$work/$(printf '%s' "$label" | tr '/' '_')"; then
    echo "FAIL $label: $render_error"
    failures=$((failures + 1)); continue
  fi
  # The attested-channel gateway release, when the zone installs it, is the one zone render whose two
  # edge hops may name an address (as the chart's own scan below declares them); every other release is
  # scanned with no excuse.
  mesh_files=() gateway_files=()
  for f in "${render_files[@]}"; do
    case $f in
      */ztd-atls-gateway.yaml) gateway_files+=("$f") ;;
      *) mesh_files+=("$f") ;;
    esac
  done
  out=$(EDGE_HOPS= scan "$label" "$render_values" "${mesh_files[@]}"); rc=$?
  grep -E '^(FAIL|DECLARED|EDGE)' <<<"$out"
  summary=$(tail -1 <<<"$out") gw=
  if [ ${#gateway_files[@]} -gt 0 ]; then
    gw=$(EDGE_HOPS=1 scan "$label" "$render_values" "${gateway_files[@]}") || rc=1
    grep -E '^(FAIL|DECLARED|EDGE)' <<<"$gw"
    summary="$summary, $(tail -1 <<<"$gw") of ztd-atls-gateway"
  fi
  if [ $rc -eq 0 ]; then
    echo "$label (mesh.mode $render_mode${render_overlay:+, with ${render_overlay#"$root"/}}): $summary rendered by $render_releases, $(verdict "$out${gw:+
$gw}")"
  else
    failures=$((failures + 1))
  fi
done
# The component charts (only in the default run: zone files given name zones only).
if [ $# -eq 0 ]; then
  for chart in "$root"/deployment/helm/*/; do
    chart=${chart%/}; name=$(basename "$chart")
    case $name in ztd|zone-policy|ztd-openbao) continue;; esac
    [ -f "$chart/ci/values.yaml" ] || continue
    for variant in "" "$chart"/ci/*-values.yaml; do
      [ -z "$variant" ] || [ -f "$variant" ] || continue
      label=${chart#"$root"/}${variant:+ (ci/$(basename "$variant"))}
      file=$work/chart-$name-$(basename "${variant:-values.yaml}")
      # A variant installed into a fixed namespace names it in ci/<variant>-namespace, as check-charts.sh reads it.
      ns=""
      [ -z "$variant" ] || [ ! -f "${variant%-values.yaml}-namespace" ] || ns=$(head -1 "${variant%-values.yaml}-namespace")
      if ! helm template "$name" "$chart" ${ns:+--namespace "$ns"} -f "$chart/ci/values.yaml" ${variant:+-f "$variant"} >"$file" 2>"$file.err"; then
        echo "FAIL $label: render failed: $(head -1 "$file.err")"
        failures=$((failures + 1)); continue
      fi
      edge= admin=
      case $name in connector-gateway | atls-gateway) edge=1 ;; scenario-hooks) admin=1 ;; esac
      out=$(EDGE_HOPS=$edge ADMIN_ENTRY=$admin scan "$label" - "$file"); rc=$?
      grep -E '^(FAIL|EDGE|ADMIN)' <<<"$out"
      if [ $rc -eq 0 ]; then echo "$label: $(tail -1 <<<"$out"), no undeclared address"; else failures=$((failures + 1)); fi
    done
  done
fi
if [ "$failures" -gt 0 ]; then
  echo "$failures zone file(s) or chart rendering(s) render a policy that names an address" >&2
  exit 1
fi
echo "no policy of any zone or component chart names an undeclared address"
