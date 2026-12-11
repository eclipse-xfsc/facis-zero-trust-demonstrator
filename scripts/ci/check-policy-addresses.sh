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
# CIDR, naming the zone file, the release, the policy and what it found.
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
#
# Exit status: 0 when no policy names an address but the declared ones, 1 when one does or a render fails, 2 for a bad
# argument. Needs helm, python3 with PyYAML, and what scripts/install-zone/install.sh needs.
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
umbrella=$root/deployment/helm/ztd
# shellcheck source=scripts/ci/render-zones.sh
. "$root/scripts/ci/render-zones.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# scan <label> <zone facts or -> <file>...: the policies of the rendered files; one FAIL or DECLARED
# line per finding on stdout, then a summary line "<n> policies" on the last line; exit 1 when
# anything failed. The zone facts are a merged values file (render_values), or - for none.
scan() {
  python3 - "$@" <<'PY'
import ipaddress, re, sys, yaml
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
policies, bad = 0, 0
for f in files:
    release = f.rsplit("/", 1)[-1].removesuffix(".yaml")
    try:
        docs = list(yaml.safe_load_all(open(f)))
    except (OSError, yaml.YAMLError) as e:
        print(f"FAIL {label}: {release}: the rendering cannot be read: {e}")
        bad += 1
        continue
    for d in docs:
        if not isinstance(d, dict) or d.get("kind") not in KINDS:
            continue
        policies += 1
        meta = d.get("metadata") or {}
        name = f"{d['kind']} {meta.get('namespace', '<cluster>')}/{meta.get('name')}"
        found = []
        walk(d, "", found)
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

if [ "${1:-}" = --manifest ]; then
  usage="usage: $0 --manifest <label> [--zone <zone-file> [--overlay <file>]] <rendered-file>..."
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
  out=$(scan "$label" "$facts" "$@"); rc=$?
  grep -E '^(FAIL|DECLARED)' <<<"$out"
  [ $rc -eq 0 ] && echo "$label: $(tail -1 <<<"$out"), no address$(grep -q '^DECLARED' <<<"$out" && echo ' but the declared ones')"
  exit $rc
fi
case ${1:-} in -*) echo "unknown option: $1" >&2; exit 2;; esac

zones=("$@")
[ ${#zones[@]} -gt 0 ] || mapfile -t zones < <(default_zones "$umbrella")

failures=0
for zone in "${zones[@]}"; do
  label=${zone#"$root"/}
  [ -f "$zone" ] || { echo "FAIL $label: no such zone file"; failures=$((failures + 1)); continue; }
  if ! render_zone "$root" "$zone" "$work/$(printf '%s' "$label" | tr '/' '_')"; then
    echo "FAIL $label: $render_error"
    failures=$((failures + 1)); continue
  fi
  out=$(scan "$label" "$render_values" "${render_files[@]}"); rc=$?
  grep -E '^(FAIL|DECLARED)' <<<"$out"
  if [ $rc -eq 0 ]; then
    echo "$label (mesh.mode $render_mode${render_overlay:+, with ${render_overlay#"$root"/}}): $(tail -1 <<<"$out") rendered by $render_releases, no address$(grep -q '^DECLARED' <<<"$out" && echo ' but the declared ones')"
  else
    failures=$((failures + 1))
  fi
done
if [ "$failures" -gt 0 ]; then
  echo "$failures zone file(s) render a policy that names an address" >&2
  exit 1
fi
echo "no policy of any zone names an address but the declared ones"
