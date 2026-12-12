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
#   - the `peer` cluster's TLS to the entry is TLS 1.3 only (minimum and maximum TLSv1_3: Envoy's upstream
#     maximum is 1.2 unless set);
#   - a trust-list tunnel route (a connect_matcher, docs/connector.md, "The proxy") targets `peer`, does not end
#     the tunnel (no connect_config) and rewrites nothing (no host, prefix, path or regex rewrite), matches
#     exactly one authority (a connect_matcher and one :authority header matcher of `exact` alone, nothing
#     else in the match: no invert_match, no second header), is the one tunnel route of the configuration and
#     the one route of its listener, and takes the high priority, whose pool
#     the `peer` cluster caps with a threshold of its own (max_connections from 1 to 127): on the default
#     priority a CONNECT would take an idle connection of the application route, one attested channel;
#   - the port of a listener with a tunnel route admits one caller at both layers, and no rule of the render
#     admits another: over every NetworkPolicy of the render, whatever pods it selects, exactly one ingress
#     rule covers that port, and it names that port alone, by its number and over TCP, and one `from`, a pod
#     selector with labels in the gateway's namespace (no namespaceSelector, no ipBlock, not every pod);
#     over every ALLOW AuthorizationPolicy, whatever its selector or namespace, exactly one rule covers that
#     port, and it names that port alone and one source of one exact principal,
#     <trust domain>/ns/<namespace>/sa/<account>. A network rule covers the port when it has no ports, or a
#     port entry of the number (also as a decimal string), of a name that a container port of the render
#     carries with that number, of a range (endPort) that holds it, or of no port, in any protocol; a mesh
#     rule when it has no `to`, or an operation without ports (whatever its notPorts) or with that number.
#     What cannot be read fails rather than being left out: a port name that no container port of the
#     render carries, a range from a name or to no number, a mesh port that is not a number, ports that are
#     not a list, a spec that is not a mapping, an action that is not ALLOW, DENY, AUDIT or CUSTOM.
#   - the network layer refuses every other pod of the gateway's namespace by a deny of the CNI, since a plane
#     namespace's allow-intra-plane admits them all and Kubernetes policies only add: one CiliumNetworkPolicy
#     of that namespace selects the pods the caller's rule selects and has an ingressDeny rule of exactly
#     fromEndpoints, one selector per label of the caller (matchExpressions, NotIn its value), and toPorts,
#     that port alone over TCP. No Cilium policy has an ingress rule that covers the port (the deny goes
#     before an allow of the namespace's pods only, and the check reads no entity, address or namespace of
#     such a rule). The caller's labels name a workload (app.kubernetes.io/name).
#   - with the policies of the composition's other releases (--with; the default run gives each composition
#     release the rest of its zone's composed render), a rule of another release counts where it can select
#     the gateway's pods: a NetworkPolicy or CiliumNetworkPolicy of the gateway's namespace, a cluster-wide
#     Cilium policy, an AuthorizationPolicy of that namespace or of the mesh's root namespace (istio-system).
#     Such a network rule is left out, as overridden by the deny, only when the deny holds and the rule
#     admits pods of that namespace alone (every `from` a podSelector and nothing else: the umbrella's
#     allow-intra-plane); one open to another namespace or an address fails, and so does every rule of the
#     render's own that is not the caller's. The items of a `kind: List` are read as documents.
# An entry behind the channel (a policy annotated ztd.facis.io/connector-mode: behind-channel) is checked too:
#   - its listener accepts TLS 1.3 only (minimum TLSv1_3);
#   - a tunnel route ends the tunnel (connect_config) at one fixed cluster of one endpoint, the Service of
#     TRAIN's public read-only entry and no other (tspa-public.ztd-train.svc.cluster.local; never the TSPA's
#     API Service tspa or tspa-service, nor its API port 16003), matches exactly one authority, is the one
#     tunnel route, and is rendered only with the allow list on: a required client certificate and the
#     ext_authz check before the router, once, which nothing lets pass without a decision (no
#     failure_mode_allow, no disabled or sampled filter, no typed_per_filter_config that names ext_authz
#     anywhere in the configuration). That holds for every filter chain of the tunnel's listener (its
#     default_filter_chain included), each of which is one connection manager, and no upgrade of a
#     connection manager has filters of its own (upgrade_configs filters replace http_filters for that
#     upgrade, so a CONNECT would skip the check);
#   - with a tunnel route, every lane of the render out of the entry's namespace (a NetworkPolicy egress
#     destination that is more than a podSelector) has the shape of a lane to that public entry's pods: the
#     namespace ztd-train by kubernetes.io/metadata.name and a podSelector of non-empty matchLabels, on
#     single TCP ports by number, never 16003. The shape is all that is read: which pods of ztd-train the
#     labels select is not known to a render and is the operator's read on the zone
#     (docs/environments/osc.md, prerequisite 5 of the trust-list read).
# A render of neither mode (direct) is checked for two things: every TLS listener and every TLS cluster is
# TLS 1.3 only, as above, and a tunnel route fails, since outside the channel the read would leave it.
# Renders the chart with ci/values.yaml and with each ci/<variant>-values.yaml layered on it, as
# scripts/ci/check-charts.sh does, and each Connector gateway release of the attested-channel
# composition (deployment/helm/ztd/ci/composition/: the siblings of each composition zone that
# composition_releases of scripts/ci/render-zones.sh names as connector-gateway, the two-part
# <zone>.<release>.yaml or <zone>.connector-gateway.<release>.yaml; a sibling of another chart, such as
# <zone>.application-service.<release>.yaml, is not a Connector gateway and is left out, and a sibling
# naming a chart that does not exist fails), and checks every render in the channel mode (a policy
# annotated ztd.facis.io/connector-mode: channel) and behind the channel. Fails when no render is in the
# channel mode.
# Of the shipped zones it reads the tunnel port only, and only this render: each zone file of the chart that
# sets egress.tunnel (zones/<zone>.<release>.yaml; today zone A's zone gateway), layered on ci/values.yaml and
# ci/channel-values.yaml, since such a file is what an upgrade adds to a running release and the release's
# other values are given at install and committed nowhere, in the namespace of the shipped zone file's
# atlsGateway, with the policies of the shipped zone's render (deployment/helm/ztd/zones/<zone>.yaml,
# render_zone of scripts/ci/render-zones.sh) read as the composition's other releases are. So the tunnel
# values and the zone's own policies are the shipped ones, and the callers, the peer and the image are the
# CI's. The chart's other zone files are not read: zone B's zone gateway has no tunnel port, and the two
# entries need a connector digest, a CA and (zone B's) the lane and port read on the zone.
#
#   scripts/ci/check-channel-route.sh [--chart DIR]
#       the renders of DIR (default deployment/helm/connector-gateway); one line per render
#   scripts/ci/check-channel-route.sh --manifest <label> <rendered-file>... [--with <rendered-file>...]
#       check rendered manifests as they stand, named <label> in the report (the test uses it); the files
#       after --with are other releases of the same cluster, of which only the policies are read
#
# Exit status: 0 when every render holds all of these, 1 when one does not, a render fails or no
# render is in the channel mode, 2 for a bad argument. A render the check cannot read ends in a FAIL line,
# never in a traceback. Needs helm, python3 with PyYAML, and what scripts/install-zone/install.sh needs to
# render (the composed render of each composition zone).
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
chart=$root/deployment/helm/connector-gateway
# shellcheck source=scripts/ci/render-zones.sh
. "$root/scripts/ci/render-zones.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# scan <label> <file>...: "<label>: channel mode, ...", "<label>: behind the channel, ..." or "<label>: not
# in the channel mode, TLS 1.3 holds" on success, one FAIL line per finding otherwise; exit 0 for a channel-mode render,
# 4 for one behind the channel, 3 for any other, 1 for a finding.
scan() {
  python3 - "$@" <<'PY'
import re, sys, yaml
label, files = sys.argv[1], sys.argv[2:]
def unread(kind, value, tb):
    print(f"FAIL {label}: the render cannot be read ({kind.__name__}: {value}): nothing of it counts as checked")
    sys.exit(1)
sys.excepthook = unread
context_files = []
if "--with" in files:
    at = files.index("--with")
    files, context_files = files[:at], files[at + 1:]
ALLOWED = {"connect-failure", "reset-before-request"}
LIMIT = 870
MAX_CONNECTIONS = 127
TSPA_API = {"tspa", "tspa-service"}
TSPA_API_PORT = 16003
REWRITES = ("host_rewrite_literal", "host_rewrite_header", "host_rewrite_path_regex", "auto_host_rewrite",
            "prefix_rewrite", "regex_rewrite", "path_rewrite_policy")
FIXED_END = "tspa-public.ztd-train.svc.cluster.local"
FIXED_END_NAMESPACE = {"matchLabels": {"kubernetes.io/metadata.name": "ztd-train"}}
MESH_ROOT = "istio-system"
CILIUM = ("CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy")
def load(paths):
    """The documents of the files, the items of a `kind: List` in their place."""
    out = []
    for f in paths:
        for d in yaml.safe_load_all(open(f)):
            if isinstance(d, dict) and str(d.get("kind", "")).endswith("List") and isinstance(d.get("items"), list):
                out += [i for i in d["items"] if isinstance(i, dict)]
            elif isinstance(d, dict):
                out.append(d)
    return out
def spec_of(d):
    """A document's spec, {} when it is not a mapping."""
    return d.get("spec") if isinstance(d.get("spec"), dict) else {}
def namespace_of(d):
    return (d.get("metadata") or {}).get("namespace") if isinstance(d.get("metadata"), dict) else None
docs = load(files)
# The composition's other releases (--with): their policies only, never their modes or configurations.
context = [d for d in load(context_files) if d.get("kind") in ("NetworkPolicy", "AuthorizationPolicy") + CILIUM]
for d in docs + context:
    if d.get("kind") in ("NetworkPolicy", "AuthorizationPolicy") + CILIUM and d.get("spec") is not None \
            and not isinstance(d.get("spec"), dict):
        print(f"FAIL {label}: {d.get('kind')} {(d.get('metadata') or {}).get('name')} cannot be read: its spec is not a mapping")
        sys.exit(1)
modes = {((d.get("metadata") or {}).get("annotations") or {}).get("ztd.facis.io/connector-mode") for d in docs}
channel, behind = "channel" in modes, "behind-channel" in modes
found = []
configs = []
config_namespace = {}
for d in docs:
    if d.get("kind") != "ConfigMap":
        continue
    for key, text in (d.get("data") or {}).items():
        if key.endswith(".yaml") and "static_resources" in str(text):
            configs.append((f"ConfigMap {d['metadata'].get('name')} {key}", yaml.safe_load(text)))
            config_namespace[configs[-1][0]] = namespace_of(d)

HCM = "envoy.filters.network.http_connection_manager"
def chains(l):
    """Every filter chain of a listener, its default_filter_chain included; what is not a mapping as {}."""
    cs = l.get("filter_chains") if isinstance(l.get("filter_chains"), list) else []
    if l.get("default_filter_chain") is not None:
        cs = cs + [l.get("default_filter_chain")]
    return [c if isinstance(c, dict) else {} for c in cs]

def managers(cfg):
    """(listener name, the chain's transport socket, the http_connection_manager config) of every connection
    manager of every filter chain of every listener."""
    for l in (((cfg or {}).get("static_resources") or {}).get("listeners") or []):
        for chain in chains(l):
            for flt in (chain.get("filters") or []):
                if isinstance(flt, dict) and flt.get("name") == HCM:
                    yield l.get("name"), chain.get("transport_socket"), flt.get("typed_config") or {}

def tunnel_ports(cfg):
    """The ports of the listeners that carry a tunnel route."""
    with_route = {name for name, _ in tunnel_routes(cfg)}
    return sorted({((l.get("address") or {}).get("socket_address") or {}).get("port_value")
                   for l in (((cfg or {}).get("static_resources") or {}).get("listeners") or [])
                   if l.get("name") in with_route}, key=str)

def number(v):
    """A port given as a number or as a decimal string; None for anything else (a name)."""
    if isinstance(v, int) and not isinstance(v, bool):
        return v
    if isinstance(v, str) and re.fullmatch(r"\s*[0-9]+\s*", v):
        return int(v)
    return None

def named_ports():
    """Container port name -> its numbers, over every pod template of the render."""
    out = {}
    for d in docs:
        spec = spec_of(d)
        if d.get("kind") == "CronJob":
            spec = ((spec.get("jobTemplate") or {}).get("spec") or {})
        if d.get("kind") != "Pod":
            spec = ((spec.get("template") or {}).get("spec") or {})
        if not isinstance(spec, dict):
            continue
        for key in ("containers", "initContainers", "ephemeralContainers"):
            cs = spec.get(key)
            for c in (cs if isinstance(cs, list) else []):
                ps = c.get("ports") if isinstance(c, dict) else None
                for q in (ps if isinstance(ps, list) else []):
                    if isinstance(q, dict) and q.get("name") is not None and number(q.get("containerPort")) is not None:
                        out.setdefault(str(q["name"]), set()).add(number(q["containerPort"]))
    return out

def network_covers(rule, port, names):
    """(whether an ingress rule covers the port, what of its ports cannot be read). A rule without ports, or
    a port entry without a port, covers it; so does the number, a container port's name that resolves to it,
    and a range that holds it. What cannot be read counts as covering and is reported."""
    ports = rule.get("ports")
    if ports is None or ports == []:
        return True, []
    if not isinstance(ports, list):
        return True, [f"its ports are not a list ({ports!r})"]
    covers, unread = False, []
    for q in ports:
        if not isinstance(q, dict):
            covers = True
            unread.append(f"a port entry is not a mapping ({q!r})")
            continue
        p, end = q.get("port"), q.get("endPort")
        if p is None:
            covers = True
            continue
        n = number(p)
        if n is None:
            nums = names.get(str(p))
            if end is not None:
                covers = True
                unread.append(f"a range that starts at a name ({p!r} to {end!r})")
            elif not nums:
                covers = True
                unread.append(f"the port name {p!r}, which no container port of the render carries")
            elif port in nums:
                covers = True
        elif end is None:
            covers = covers or n == port
        elif number(end) is None:
            covers = True
            unread.append(f"a range without a numeric end ({p!r} to {end!r})")
        else:
            covers = covers or n <= port <= number(end)
    return covers, unread

def mesh_covers(rule, port):
    """(whether an AuthorizationPolicy rule covers the port, what of its ports cannot be read). A rule
    without `to`, and an operation without `ports` (whatever its notPorts), covers it; so does the number,
    as a number or a decimal string. What cannot be read counts as covering and is reported."""
    to = rule.get("to")
    if to is None or to == []:
        return True, []
    if not isinstance(to, list):
        return True, [f"its `to` is not a list ({to!r})"]
    covers, unread = False, []
    for t in to:
        op = t.get("operation") if isinstance(t, dict) else None
        ports = op.get("ports") if isinstance(op, dict) else None
        if ports is None or ports == []:
            covers = True
        elif not isinstance(ports, list):
            covers = True
            unread.append(f"its ports are not a list ({ports!r})")
        else:
            for q in ports:
                if number(q) is None:
                    covers = True
                    unread.append(f"the port {q!r}, which is not a number")
                elif number(q) == port:
                    covers = True
    return covers, unread

def cilium_covers(rule, port):
    """Whether a Cilium ingress rule covers the port: without toPorts, or with a port entry of the number, of
    0, of a name, or of a range (endPort) that holds it. What is not a list or a mapping counts as covering."""
    tp = rule.get("toPorts")
    if tp is None or tp == []:
        return True
    if not isinstance(tp, list):
        return True
    for t in tp:
        ports = t.get("ports") if isinstance(t, dict) else None
        if not isinstance(ports, list) or not ports:
            return True
        for q in ports:
            n = number(q.get("port")) if isinstance(q, dict) else None
            end = number(q.get("endPort")) if isinstance(q, dict) and q.get("endPort") is not None else None
            if n is None or n == 0 or n == port or (end is not None and n <= port <= end) \
                    or (isinstance(q, dict) and q.get("endPort") is not None and end is None):
                return True
    return False

def tunnel_callers(where, port):
    """One caller of the tunnel port at the network layer and one at the mesh layer, none besides, and the
    CNI's deny of the port to every other pod of the gateway's namespace."""
    def name(d):
        return f"{d.get('kind')} {(d.get('metadata') or {}).get('name')}"
    ns = config_namespace.get(where)
    def here(d):
        return namespace_of(d) in (None, ns)
    # The render's own policies count whatever their namespace or selector; a policy of the composition's
    # other releases counts where it can select the gateway's pods: in the gateway's namespace, cluster-wide,
    # or, a mesh rule, in the mesh's root namespace.
    network = [d for d in docs if d.get("kind") == "NetworkPolicy"] \
        + [d for d in context if d.get("kind") == "NetworkPolicy" and here(d)]
    cilium = [d for d in docs if d.get("kind") in CILIUM] \
        + [d for d in context if d.get("kind") == "CiliumClusterwideNetworkPolicy" or (d.get("kind") == "CiliumNetworkPolicy" and here(d))]
    meshed = [d for d in docs if d.get("kind") == "AuthorizationPolicy"] \
        + [d for d in context if d.get("kind") == "AuthorizationPolicy" and (here(d) or namespace_of(d) == MESH_ROOT)]
    names = named_ports()
    net = []
    for d in network:
        rules = spec_of(d).get("ingress") or []
        if not isinstance(rules, list):
            found.append(f"{where}: {name(d)} cannot be read: its ingress is not a list")
            continue
        for r in rules:
            r = r if isinstance(r, dict) else {}
            covers, unread = network_covers(r, port, names)
            for u in unread:
                found.append(f"{where}: {name(d)} cannot be read for the tunnel port {port}: {u}")
            if covers:
                net.append((d, r))
    # What each covering rule lacks to be the one caller's rule.
    def shape(d, r):
        out = []
        ports, peers = r.get("ports") or [], r.get("from") or []
        q = ports[0] if isinstance(ports, list) and len(ports) == 1 and isinstance(ports[0], dict) else None
        if (q is None or isinstance(q.get("port"), bool) or q.get("port") != port or "endPort" in q
                or q.get("protocol", "TCP") != "TCP"):
            out.append(f"{where}: {name(d)} admits to the tunnel port {port} by a rule of other ports too "
                       "(not that port alone, by its number, over TCP)")
        peer = peers[0] if isinstance(peers, list) and len(peers) == 1 and isinstance(peers[0], dict) else None
        sel = peer.get("podSelector") if peer else None
        if (peer is None or set(peer) != {"podSelector"} or not isinstance(sel, dict)
                or set(sel) != {"matchLabels"} or not isinstance(sel["matchLabels"], dict) or not sel["matchLabels"]
                or "app.kubernetes.io/name" not in sel["matchLabels"]
                or not all(isinstance(v, str) and v for v in sel["matchLabels"].values())):
            out.append(f"{where}: {name(d)} does not admit one caller to the tunnel port {port}: its `from` "
                       f"is not one pod selector with labels that name a workload (app.kubernetes.io/name) ({peers!r})")
        return out
    shapes = [shape(d, r) for d, r in net]
    callers = [(d, r) for (d, r), sh in zip(net, shapes) if not sh]
    # The deny: with exactly one caller's rule, a CiliumNetworkPolicy of the gateway's namespace that selects
    # the pods that rule's policy selects and denies that port, over TCP, to the pods lacking a label of the
    # caller: one fromEndpoints selector per label, NotIn its value, nothing else in the rule.
    deny = None
    if len(callers) == 1:
        d0, r0 = callers[0]
        gateway = spec_of(d0).get("podSelector")
        labels = r0["from"][0]["podSelector"]["matchLabels"]
        want_from = sorted(([{"key": k, "operator": "NotIn", "values": [v]}] for k, v in labels.items()), key=repr)
        want_ports = [{"ports": [{"port": str(port), "protocol": "TCP"}]}]
        for c in cilium:
            sp = c.get("spec")
            if c.get("kind") != "CiliumNetworkPolicy" or not here(c) or not isinstance(sp, dict) or "specs" in c:
                continue
            if sp.get("endpointSelector") != gateway or not isinstance(gateway, dict) or not gateway.get("matchLabels"):
                continue
            for dr in (sp.get("ingressDeny") if isinstance(sp.get("ingressDeny"), list) else []):
                if not isinstance(dr, dict) or set(dr) != {"fromEndpoints", "toPorts"}:
                    continue
                fe = dr["fromEndpoints"]
                got = sorted((e.get("matchExpressions") for e in fe if isinstance(e, dict) and set(e) == {"matchExpressions"}), key=repr) \
                    if isinstance(fe, list) else None
                tp = dr["toPorts"]
                same_ports = (isinstance(tp, list) and len(tp) == 1 and isinstance(tp[0], dict) and set(tp[0]) == {"ports"}
                              and isinstance(tp[0]["ports"], list) and len(tp[0]["ports"]) == 1
                              and isinstance(tp[0]["ports"][0], dict) and set(tp[0]["ports"][0]) == {"port", "protocol"}
                              and str(tp[0]["ports"][0]["port"]) == str(port) and tp[0]["ports"][0]["protocol"] == "TCP")
                if isinstance(fe, list) and len(got) == len(fe) and got == want_from and same_ports:
                    deny = c
        if deny is None:
            found.append(f"{where}: no CiliumNetworkPolicy denies the tunnel port {port} to the namespace's other pods "
                         f"(selecting the gateway's pods {gateway!r}, one ingressDeny rule from the pods lacking a label of "
                         f"the caller {labels!r}, one fromEndpoints NotIn per label, to that port alone over TCP): "
                         "a plane namespace's allow-intra-plane admits every pod of the namespace to every port")
    # A rule of another release (never one of the render's own) that is not the caller's is overridden by the
    # deny, and only then left out, when it lies in the gateway's namespace and admits pods of that namespace
    # alone (every `from` a podSelector and nothing else): the deny reaches those pods and no others.
    own = {id(d) for d in docs}
    def overridden(d, r):
        peers = r.get("from")
        return (deny is not None and id(d) not in own and here(d) and isinstance(peers, list) and bool(peers)
                and all(isinstance(q, dict) and set(q) == {"podSelector"} for q in peers))
    counted = [(d, r, sh) for (d, r), sh in zip(net, shapes) if not sh or not overridden(d, r)]
    if len(counted) != 1:
        found.append(f"{where}: {len(counted)} NetworkPolicy ingress rules cover the tunnel port {port} "
                     f"({', '.join(name(d) for d, _, _ in counted) or 'none'}); exactly one admits its one caller")
    for _, _, sh in counted:
        found.extend(sh)
    # No Cilium rule admits to the port: the deny goes before an allow of the namespace's pods, but not
    # before one of an entity, an address or another namespace, and the check reads none of them.
    for c in cilium:
        specs = [c.get("spec")] if "specs" not in c else c.get("specs")
        for sp in (specs if isinstance(specs, list) else [None]):
            if not isinstance(sp, dict):
                found.append(f"{where}: {name(c)} cannot be read: its spec or specs is not a mapping or a list of them")
                continue
            rules = sp.get("ingress")
            if rules is None:
                continue
            if not isinstance(rules, list) or any(not isinstance(r, dict) or cilium_covers(r, port) for r in rules):
                found.append(f"{where}: {name(c)} has a Cilium ingress rule that covers the tunnel port {port}: only "
                             "the one NetworkPolicy rule admits its caller")
    mesh = []
    for d in meshed:
        action = spec_of(d).get("action", "ALLOW")
        if action in ("DENY", "AUDIT", "CUSTOM"):
            continue
        if action != "ALLOW":
            found.append(f"{where}: {name(d)} cannot be read: its action is {action!r}")
        rules = spec_of(d).get("rules") or []
        if not isinstance(rules, list):
            found.append(f"{where}: {name(d)} cannot be read: its rules are not a list")
            continue
        for r in rules:
            r = r if isinstance(r, dict) else {}
            covers, unread = mesh_covers(r, port)
            for u in unread:
                found.append(f"{where}: {name(d)} cannot be read for the tunnel port {port}: {u}")
            if covers:
                mesh.append((d, r))
    if len(mesh) != 1:
        found.append(f"{where}: {len(mesh)} AuthorizationPolicy rules cover the tunnel port {port} "
                     f"({', '.join(name(d) for d, _ in mesh) or 'none'}); exactly one admits its one caller")
    for d, r in mesh:
        ns = (d.get("metadata") or {}).get("namespace", "")
        to = r.get("to") if isinstance(r.get("to"), list) else []
        ops = [(t.get("operation") if isinstance(t, dict) else None) or {} for t in to]
        if (len(ops) != 1 or not isinstance(ops[0], dict) or set(ops[0]) != {"ports"}
                or not isinstance(ops[0]["ports"], list) or list(map(str, ops[0]["ports"])) != [str(port)]):
            found.append(f"{where}: {name(d)} admits to the tunnel port {port} by a rule of other ports or fields too")
        srcs = r.get("from") or []
        one = srcs[0] if isinstance(srcs, list) and len(srcs) == 1 and isinstance(srcs[0], dict) else None
        src = (one.get("source") if one else None) or {}
        pr = src.get("principals") if isinstance(src, dict) else None
        if (one is None or not isinstance(src, dict) or set(src) != {"principals"} or not isinstance(pr, list)
                or len(pr) != 1 or "when" in r
                or not re.fullmatch(r"[a-z0-9.-]+/ns/%s/sa/[a-z0-9]([a-z0-9-]*[a-z0-9])?" % re.escape(ns), str(pr[0]))):
            found.append(f"{where}: {name(d)} does not admit one caller to the tunnel port {port}: its source "
                         f"is not one exact principal of the namespace ({srcs!r})")

def tunnel_routes(cfg):
    for name, _, hcm in managers(cfg):
        for vh in (((hcm.get("route_config") or {}).get("virtual_hosts")) or []):
            for r in (vh.get("routes") or []):
                if isinstance(r, dict) and "connect_matcher" in (r.get("match") or {}):
                    yield name, r

def authority(where, listener, r):
    """The route's match is a CONNECT for one exact authority and nothing else: a connect_matcher without a
    field and one header matcher of two fields, the name :authority and a string_match of `exact` alone (an
    invert_match, a prefix, a regex, a second header or another field of the match is another set of
    requests)."""
    match = r.get("match") or {}
    hs = match.get("headers") or []
    exact = [h for h in hs if isinstance(h, dict) and set(h) == {"name", "string_match"} and h.get("name") == ":authority"
             and isinstance(h.get("string_match"), dict) and set(h["string_match"]) == {"exact"}
             and isinstance(h["string_match"]["exact"], str)]
    if (set(match) != {"connect_matcher", "headers"} or match.get("connect_matcher") not in ({}, None)
            or not isinstance(hs, list) or len(hs) != 1 or len(exact) != 1
            or not re.fullmatch(r"[a-z0-9.-]+:[0-9]+", exact[0]["string_match"]["exact"])):
        found.append(f"{where}: the tunnel route of listener {listener} does not match exactly one authority "
                     "(a connect_matcher and one :authority header of an exact host:port, nothing else in the match)")

def one_tunnel_route(where, cfg):
    """One tunnel route in the configuration: a second one is a second authority, or a second end."""
    n = len(list(tunnel_routes(cfg)))
    if n > 1:
        found.append(f"{where}: {n} tunnel routes (connect_matcher); exactly one, for the one authority")

def routes_of(cfg, listener):
    return [r for name, _, hcm in managers(cfg) if name == listener
            for vh in (((hcm.get("route_config") or {}).get("virtual_hosts")) or []) for r in (vh.get("routes") or [])]

def per_route(node, path=""):
    """Every typed_per_filter_config of the configuration, as (path, value)."""
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "typed_per_filter_config":
                yield path + "." + k, v
            else:
                yield from per_route(v, path + "." + k)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from per_route(v, f"{path}[{i}]")

def connect_config(r):
    return any(isinstance(u, dict) and u.get("upgrade_type") == "CONNECT" and "connect_config" in u
               for u in ((r.get("route") or {}).get("upgrade_configs") or []))

def tls_params(sock):
    tc = ((sock or {}).get("typed_config") or {})
    return ((tc.get("common_tls_context") or {}).get("tls_params") or {})

if not (channel or behind):
    for where, cfg in configs:
        for listener, _ in tunnel_routes(cfg):
            found.append(f"{where}: a tunnel route on listener {listener} outside the channel modes: the read "
                         "would leave the attested channel")
        for listener, sock, _ in managers(cfg):
            p = tls_params(sock)
            if sock and p.get("tls_minimum_protocol_version") != "TLSv1_3":
                found.append(f"{where}: listener {listener} accepts TLS below 1.3 "
                             f"(tls_minimum_protocol_version {p.get('tls_minimum_protocol_version')!r})")
        for c in (((cfg or {}).get("static_resources") or {}).get("clusters") or []):
            p = tls_params(c.get("transport_socket"))
            if c.get("transport_socket") and (p.get("tls_minimum_protocol_version"), p.get("tls_maximum_protocol_version")) != ("TLSv1_3", "TLSv1_3"):
                found.append(f"{where}: cluster {c.get('name')}'s TLS is not TLS 1.3 only (minimum "
                             f"{p.get('tls_minimum_protocol_version')!r}, maximum {p.get('tls_maximum_protocol_version')!r})")
    for f in found:
        print(f"FAIL {label}: {f}")
    if found:
        sys.exit(1)
    print(f"{label}: not in the channel mode, TLS 1.3 holds")
    sys.exit(3)
if not configs:
    found.append("no Envoy configuration in the render")

if behind:
    for where, cfg in configs:
        clusters = {c.get("name"): c for c in (((cfg or {}).get("static_resources") or {}).get("clusters") or [])}
        for listener, sock, hcm in managers(cfg):
            p = tls_params(sock)
            if p.get("tls_minimum_protocol_version") != "TLSv1_3":
                found.append(f"{where}: listener {listener} accepts TLS below 1.3 behind the channel "
                             f"(tls_minimum_protocol_version {p.get('tls_minimum_protocol_version')!r})")
        one_tunnel_route(where, cfg)
        for listener, r in tunnel_routes(cfg):
            authority(where, listener, r)
            if not connect_config(r):
                found.append(f"{where}: the tunnel route of listener {listener} does not end the tunnel "
                             "(no connect_config): the entry would proxy to wherever the client asked")
            target = (r.get("route") or {}).get("cluster")
            c = clusters.get(target)
            eps = [lb.get("endpoint") or {} for e in (((c or {}).get("load_assignment") or {}).get("endpoints") or [])
                   for lb in (e.get("lb_endpoints") or [])]
            if not c or len(eps) != 1:
                found.append(f"{where}: the tunnel route of listener {listener} has no fixed cluster of one "
                             f"endpoint ({target!r})")
            else:
                sa = (eps[0].get("address") or {}).get("socket_address") or {}
                host = str(sa.get("address", ""))
                if host.split(".")[0] in TSPA_API or sa.get("port_value") == TSPA_API_PORT:
                    found.append(f"{where}: the tunnel route of listener {listener} ends at the TSPA's API "
                                 f"({host}:{sa.get('port_value')}): only TRAIN's public read-only entry")
                elif host != FIXED_END or number(sa.get("port_value")) is None:
                    found.append(f"{where}: the tunnel route of listener {listener} ends at {host}:{sa.get('port_value')}, "
                                 f"not at the fixed end {FIXED_END} (TRAIN's public read-only entry) on a port of it")
        # The allow list decides on every request of a listener that carries the tunnel route, whichever of its
        # filter chains takes the connection and whichever connection manager serves it: every chain is one
        # connection manager behind a required client certificate, with the ext_authz check before the
        # router, once, which nothing switches off (for the listener, for a share of the requests, on its
        # error or for a route), and no upgrade of the manager has filters of its own (upgrade_configs
        # filters replace http_filters for that upgrade: a CONNECT would skip the check).
        for l in (((cfg or {}).get("static_resources") or {}).get("listeners") or []):
            listener = l.get("name")
            if listener not in {name for name, _ in tunnel_routes(cfg)}:
                continue
            for chain in chains(l):
                flts = [f if isinstance(f, dict) else {} for f in (chain.get("filters") or [])]
                if len(flts) != 1 or flts[0].get("name") != HCM:
                    found.append(f"{where}: a filter chain of the tunnel's listener {listener} is not one connection "
                                 f"manager ({', '.join(str(f.get('name')) for f in flts) or 'no filter'}): the allow "
                                 "list decides on every connection of the listener")
                    continue
                sock, hcm = chain.get("transport_socket"), flts[0].get("typed_config") or {}
                filters = [f if isinstance(f, dict) else {} for f in (hcm.get("http_filters") or [])]
                at = next((i for i, f in enumerate(filters) if f.get("name") == "envoy.filters.http.ext_authz"), None)
                router = next((i for i, f in enumerate(filters) if f.get("name") == "envoy.filters.http.router"), len(filters))
                authz = at is not None and at < router
                client = ((sock or {}).get("typed_config") or {}).get("require_client_certificate") is True
                if not (authz and client):
                    found.append(f"{where}: the tunnel route of listener {listener} without the allow list (a "
                                 "required client certificate and the ext_authz check) on every filter chain "
                                 "and connection manager of the listener")
                if authz:
                    f, tc = filters[at], filters[at].get("typed_config") or {}
                    off = [k for k in ("disabled", "is_optional") if f.get(k)] \
                        + [k for k in ("failure_mode_allow", "failure_mode_allow_header_add") if tc.get(k)] \
                        + [k for k in ("filter_enabled", "filter_enabled_metadata", "deny_at_disable") if k in tc]
                    if off or sum(1 for x in filters if x.get("name") == "envoy.filters.http.ext_authz") != 1:
                        found.append(f"{where}: the allow list's check (ext_authz) of listener {listener} can be passed "
                                     f"without a decision ({', '.join(off) or 'the filter twice'}): a failed or skipped "
                                     "check must refuse the tunnel")
                ups = hcm.get("upgrade_configs")
                for u in (ups if isinstance(ups, list) else [ups] if ups is not None else []):
                    if not isinstance(u, dict) or "filters" in u:
                        found.append(f"{where}: an upgrade of listener {listener}'s connection manager has filters of "
                                     f"its own (upgrade_configs {u!r}): they replace http_filters for that upgrade, so "
                                     "the tunnel's CONNECT would skip the allow list's check (ext_authz)")
        for path, value in per_route(cfg):
            if "ext_authz" in repr(value):
                found.append(f"{where}: {path.lstrip('.')} overrides the allow list's check (ext_authz) for a route or a "
                             "virtual host: the check decides on every request of the entry")
    # With the tunnel, the entry's lanes out of its namespace carry the peer's read: each has the shape of a
    # lane to the pods of TRAIN's public read-only entry, ztd-train by its name and labels, on a port that is
    # not the TSPA's API. Which pods the labels select is not read here (the operator's read on the zone).
    if any(True for _, cfg in configs for _ in tunnel_routes(cfg)):
        for d in docs:
            if d.get("kind") != "NetworkPolicy":
                continue
            who = f"NetworkPolicy {(d.get('metadata') or {}).get('name')}"
            rules = spec_of(d).get("egress") or []
            for r in (rules if isinstance(rules, list) else [None]):
                tos = r.get("to") if isinstance(r, dict) else None
                if not isinstance(tos, list) or not tos:
                    found.append(f"{where}: {who} has an egress rule without destinations on an entry that ends the tunnel")
                    continue
                outside = False
                for t in tos:
                    if isinstance(t, dict) and set(t) == {"podSelector"}:
                        continue  # a pod of the entry's own namespace (its upstream): not a lane out
                    outside = True
                    sel = t.get("podSelector") if isinstance(t, dict) else None
                    if (not isinstance(t, dict) or set(t) != {"namespaceSelector", "podSelector"}
                            or t["namespaceSelector"] != FIXED_END_NAMESPACE or not isinstance(sel, dict)
                            or set(sel) != {"matchLabels"} or not isinstance(sel["matchLabels"], dict) or not sel["matchLabels"]):
                        found.append(f"{where}: {who} has a lane of another shape than one to the pods of TRAIN's public "
                                     f"read-only entry on an entry that ends the tunnel ({t!r}): the namespace ztd-train by "
                                     "its name and a podSelector of matchLabels, nothing else")
                ports = r.get("ports")
                if outside and (not isinstance(ports, list) or not ports or any(
                        not isinstance(q, dict) or number(q.get("port")) in (None, TSPA_API_PORT) or "endPort" in q
                        or q.get("protocol", "TCP") != "TCP" for q in ports)):
                    found.append(f"{where}: {who} has a lane out of the namespace on ports that are not single TCP "
                                 f"ports by number, or on the TSPA's API port {TSPA_API_PORT} ({ports!r})")
    for f in dict.fromkeys(found):
        print(f"FAIL {label}: {f}")
    if found:
        sys.exit(1)
    print(f"{label}: behind the channel, TLS 1.3 and the tunnel's end hold")
    sys.exit(4)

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
        p = tls_params(c.get("transport_socket"))
        if p.get("tls_minimum_protocol_version") != "TLSv1_3" or p.get("tls_maximum_protocol_version") != "TLSv1_3":
            found.append(f"{where}: the peer cluster's TLS to the entry is not TLS 1.3 only (minimum "
                         f"{p.get('tls_minimum_protocol_version')!r}, maximum {p.get('tls_maximum_protocol_version')!r})")
    one_tunnel_route(where, cfg)
    for listener, r in tunnel_routes(cfg):
        authority(where, listener, r)
        route = r.get("route") or {}
        others = len(routes_of(cfg, listener)) - 1
        if others:
            found.append(f"{where}: the tunnel's listener {listener} has {others} more route(s): it carries the "
                         "tunnel route alone, so that nothing but a CONNECT for the one authority finds a route")
        if route.get("cluster") != "peer":
            found.append(f"{where}: the tunnel route of listener {listener} targets {route.get('cluster')!r}, not peer")
        if connect_config(r):
            found.append(f"{where}: the tunnel route of listener {listener} ends the tunnel (connect_config): the "
                         "zone gateway carries it to the peer entry unchanged")
        rw = [k for k in REWRITES if k in route]
        if rw:
            found.append(f"{where}: the tunnel route of listener {listener} rewrites ({', '.join(rw)})")
        if route.get("priority") != "HIGH":
            found.append(f"{where}: the tunnel route of listener {listener} is not of the high priority "
                         f"({route.get('priority', 'DEFAULT')}): it shares the application route's connections")
        else:
            high = [t for c in clusters for t in (((c.get("circuit_breakers") or {}).get("thresholds")) or [])
                    if isinstance(t, dict) and t.get("priority") == "HIGH"]
            if not any(isinstance(t.get("max_connections"), int) and not isinstance(t.get("max_connections"), bool)
                       and 1 <= t["max_connections"] <= MAX_CONNECTIONS for t in high):
                found.append(f"{where}: the peer cluster has no max_connections of the high priority, the tunnels' "
                             f"pool (Envoy's default is 1024); the channel mode caps it from 1 to {MAX_CONNECTIONS}")
    for port in tunnel_ports(cfg):
        if isinstance(port, bool) or not isinstance(port, int):
            found.append(f"{where}: a tunnel listener without a port ({port!r})")
        else:
            tunnel_callers(where, port)
for f in found:
    print(f"FAIL {label}: {f}")
if found:
    sys.exit(1)
print(f"{label}: channel mode, retry_on, num_retries, max_connection_duration, max_connections, TLS 1.3 and "
      "the tunnel route and its one caller hold")
PY
}

if [ "${1:-}" = --manifest ]; then
  if [ $# -lt 3 ] || [ "$3" = --with ]; then
    echo "usage: $0 --manifest <label> <rendered-file>... [--with <rendered-file>...]" >&2; exit 2
  fi
  shift
  scan "$@"; rc=$?
  case $rc in 3|4) rc=0;; esac
  exit "$rc"
fi
if [ "${1:-}" = --chart ]; then
  if [ $# -ne 2 ] || [ ! -d "$2" ]; then echo "usage: $0 [--chart DIR]" >&2; exit 2; fi
  chart=$(cd "$2" && pwd)
elif [ $# -gt 0 ]; then
  echo "usage: $0 [--chart DIR] | --manifest <label> <rendered-file>... [--with <rendered-file>...]" >&2; exit 2
fi

status=0 channels=0 n=0
# The namespace a render is made in, and the rendered files whose policies are read with it (the
# composition's other releases); a render of the chart's own ci values has none.
namespace=ztd-data
with=()
# check <label> <helm template arguments...>
check() {
  local label=$1 rc
  shift
  n=$((n + 1))
  if ! helm template ztd-connector-gateway "$chart" -n "$namespace" "$@" >"$work/$n.yaml" 2>"$work/$n.err"; then
    echo "FAIL $label: does not render: $(grep -v '^$' "$work/$n.err" | head -3 | tr '\n' ' ')"
    status=1; return
  fi
  scan "$label" "$work/$n.yaml" ${with[@]+--with "${with[@]}"}; rc=$?
  case $rc in 0) channels=$((channels + 1));; 3|4) ;; *) status=1;; esac
}

check "ci/values.yaml" -f "$chart/ci/values.yaml"
for f in "$chart"/ci/*-values.yaml; do
  [ -f "$f" ] || continue
  check "ci/$(basename "$f")" -f "$chart/ci/values.yaml" -f "$f"
done
# The composition's Connector gateway releases, rendered with $chart (so --chart applies to them too).
# Each is read with the policies of its zone's composed render (render_composition: the umbrella, with its
# allow-intra-plane of every plane namespace, zone-policy, ztd-openbao, the attested gateway and the other
# siblings), in the namespace the composition installs it in: a rule of another release that admits to the
# tunnel port fails the check as one of the chart's own would.
mapfile -t zones < <(composition_zones "$root/deployment/helm/ztd")
for zone in ${zones[@]+"${zones[@]}"}; do
  mapfile -t releases < <(composition_releases "$zone")
  broken=0
  for line in ${releases[@]+"${releases[@]}"}; do
    case $line in FAIL\ *) echo "$line"; status=1; broken=1;; esac
  done
  [ "$broken" = 0 ] || continue
  composed=$work/composed-$(basename "$zone" .yaml)
  if ! render_composition "$root" "$zone" "$composed"; then
    echo "FAIL composition/$(basename "$zone"): the composed render fails: $render_error"
    status=1; continue
  fi
  namespace=$(python3 -c 'import sys,yaml
print(((yaml.safe_load(open(sys.argv[1])) or {}).get("atlsGateway") or {}).get("namespace") or "")' "$composed/zone.yaml")
  for line in ${releases[@]+"${releases[@]}"}; do
    read -r sibling_chart release f <<<"$line"
    [ "$sibling_chart" = connector-gateway ] || continue
    with=()
    for other in "${render_files[@]}"; do
      [ "$other" = "$composed/mesh/$release.yaml" ] || with+=("$other")
    done
    check "composition/$(basename "$f")" -f "$f"
  done
  namespace=ztd-data with=()
done
# The shipped zones' tunnel ports. A zone file of the chart that sets egress.tunnel
# ($chart/zones/<zone>.<release>.yaml) is what an upgrade adds to a running release, so it does not render by
# itself: it is rendered layered on ci/values.yaml and ci/channel-values.yaml (the release's other values,
# given at install, are the CI's), in the namespace of the shipped zone file's atlsGateway
# (deployment/helm/ztd/zones/<zone>.yaml), and read with the policies of that shipped zone's render
# (render_zone: the umbrella with its allow-intra-plane, zone-policy, ztd-openbao and the releases the
# zone file installs). The chart's other zone files are not rendered here.
for f in "$chart"/zones/*.yaml; do
  [ -f "$f" ] || continue
  [ "$(python3 -c 'import sys,yaml
v = yaml.safe_load(open(sys.argv[1])) or {}
print((((v.get("egress") or {}).get("tunnel")) or {}).get("enabled") is True)' "$f" 2>/dev/null)" = True ] || continue
  base=$(basename "$f" .yaml); zone_name=${base%%.*}; release=${base#*.}
  label="zones/$(basename "$f") (on ci/values.yaml and ci/channel-values.yaml, with the policies of ztd/zones/$zone_name.yaml)"
  zone=$root/deployment/helm/ztd/zones/$zone_name.yaml
  if [ ! -f "$zone" ]; then
    echo "FAIL $label: no shipped zone file deployment/helm/ztd/zones/$zone_name.yaml: its policies cannot be read"
    status=1; continue
  fi
  shipped=$work/shipped-$zone_name
  if ! render_zone "$root" "$zone" "$shipped"; then
    echo "FAIL $label: the shipped zone does not render: $render_error"
    status=1; continue
  fi
  namespace=$(python3 -c 'import sys,yaml
print(((yaml.safe_load(open(sys.argv[1])) or {}).get("atlsGateway") or {}).get("namespace") or "")' "$zone")
  if [ -z "$namespace" ]; then
    echo "FAIL $label: the shipped zone file sets no atlsGateway.namespace: the gateway's namespace is not known"
    status=1; namespace=ztd-data; continue
  fi
  with=("${render_files[@]}")
  n=$((n + 1))
  if ! helm template "$release" "$chart" -n "$namespace" -f "$chart/ci/values.yaml" -f "$chart/ci/channel-values.yaml" -f "$f" \
      >"$work/$n.yaml" 2>"$work/$n.err"; then
    echo "FAIL $label: does not render: $(grep -v '^$' "$work/$n.err" | head -3 | tr '\n' ' ')"
    status=1
  else
    scan "$label" "$work/$n.yaml" --with "${with[@]}"; rc=$?
    case $rc in
      0) channels=$((channels + 1)) ;;
      3|4) echo "FAIL $label: sets egress.tunnel but does not render in the channel mode"; status=1 ;;
      *) status=1 ;;
    esac
  fi
  namespace=ztd-data with=()
done
if [ "$channels" = 0 ] && [ "$status" = 0 ]; then
  echo "FAIL no render is in the channel mode: nothing was checked"
  status=1
fi
exit "$status"
