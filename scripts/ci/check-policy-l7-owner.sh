#!/usr/bin/env bash
# One L7 owner per path (SRS 2.3.3, Table 4: L7 policies MUST NOT be enforced by both the mesh and
# Cilium; ADR-0009, point 2: the owner is recorded per traffic path in the mesh configuration). Renders
# the umbrella (deployment/helm/ztd), and zone-policy and ztd-openbao through
# scripts/install-zone/install.sh render, with every shipped zone file under
# deployment/helm/ztd/zones/ (the example excepted) and with the CI zone file
# deployment/helm/ztd/ci/values.yaml, the same way scripts/ci/check-policy-addresses.sh does (the shared
# render path is scripts/ci/render-zones.sh). Then fails on:
#   - a CiliumNetworkPolicy or CiliumClusterwideNetworkPolicy whose spec, or any entry of its specs, carries
#     under ingress, egress, ingressDeny or egressDeny a toPorts[] field that sends the port's traffic to
#     Cilium's L7 proxy: rules.http, .kafka, .l7 or .l7proto (the L7 rule kinds of the Cilium CRDs),
#     listener, serverNames, terminatingTLS or originatingTLS (rules.dns is not L7 enforcement
#     on a meshed path and passes);
#   - a CiliumEnvoyConfig or CiliumClusterwideEnvoyConfig, in any namespace (it sends Service traffic to
#     Cilium's Envoy proxy; the charts render none);
#   - a rendered allow-matrix policy (a NetworkPolicy annotated ztd.facis.io/allow-matrix, or an
#     AuthorizationPolicy annotated ztd.facis.io/pair) without the annotation ztd.facis.io/l7-owner, or with
#     another value than the render's mesh mode allows for its row. Under mesh.mode sidecar a row records
#     sidecar, and none only where the row says none: the DNS bypass workloads-to-dns (plaintext to the
#     cluster resolver, outside the mesh) and an allowMatrix row of the zone facts with l7Owner none.
#     Under mesh.mode ambient (the demonstrator cluster, zones/ionos.yaml, rendered as the installer
#     renders it) there is no sidecar and no waypoint, ztunnel decides on L4 only, and every
#     allow-matrix policy, the umbrella's, zone-policy's allow-<name> and its lane-port policies,
#     records none; so does every one under mesh.mode none (no proxy at all). A rendering checked
#     without a mesh mode (--manifest or --composition without --mode, a gateway chart's own render)
#     may record sidecar or none;
#   - a route policy of the connector-gateway, atls-gateway or application-service chart (annotated
#     ztd.facis.io/connector-route, rendered with its ci/values.yaml and with each ci/<variant>-values.yaml
#     layered on it; application-service's -entry policies, with connectorRoute) without its hop
#     (ztd.facis.io/connector-hop) or whose ztd.facis.io/l7-owner is not the hop's owner: caller-to-gateway
#     and entry-to-upstream sidecar (the destination's sidecar decides), gateway-to-peer and
#     outside-to-entry none (no proxy of the zone decides; docs/architecture.md, Zero Trust Connector routing),
#     and in the attested-channel composition gateway-to-channel and channel-to-entry sidecar;
#   - across the releases of one rendering (the composition: the releases of a zone in one namespace), a
#     path that carries two L7 owners: a route NetworkPolicy's rule from or to pods by a bare podSelector
#     is the path (namespace, source selector, destination selector, port), each selector canonical (its
#     matchLabels and matchExpressions). Every route policy that opens it must name the same owner. Two
#     rules are one path when namespace and port are equal and, at the source and at the destination,
#     both selectors are plain (matchLabels only, not empty) and one contains the other (the Participant's
#     -entry selects its pods by name and instance, ztd-edge-upstream by name alone); other selectors,
#     podSelector: {} and expressions included, only when equal. Rules are compared pairwise, never
#     chained through a broader third selector, and a conflict is reported once. Not covered: peers other
#     than a bare podSelector, rules without ports (every port), a named port against a numeric one,
#     the protocol, and selectors that overlap on different keys without containing each other;
#   - a release in a channel mode (a route policy annotated ztd.facis.io/connector-mode) that renders a
#     hop leaving the mesh, gateway-to-peer or outside-to-entry, naming the release and the policy;
#   - an attested ingress whose upstream (the app.kubernetes.io/name of its -upstream policy's egress peer)
#     has a Service in the same rendering, in the policy's namespace, that does not select those pods, has
#     no port equal to the policy's port, or whose matching port's targetPort differs from it or is named
#     (an absent targetPort counts as equal), or whose port does not match the upstream protocol
#     (ztd.facis.io/upstream-protocol), read as Istio reads it: a TCP port whose appProtocol, or without
#     one whose name, is tcp or tcp-… for tcp, tls, tls-…, https or https-… for tls (appProtocol decides
#     over the name: tcp-x with appProtocol https is not a tcp port; UDP never). An upstream Service missing
#     from a zone's composed render fails; missing from any other rendering (a gateway chart's own CI
#     render, --manifest) it is reported as a SKIP line, not checked, and does not fail;
#   - a trust-list tunnel policy (a NetworkPolicy of a route tunnel:<peer>, connector-gateway's egress.tunnel)
#     whose port the Service of its pods does not carry as a tcp port, read as above (the sidecars answer a
#     CONNECT on an HTTP port themselves); a missing Service fails a composed render and is a SKIP elsewhere;
#   - in a rendering that holds the attested gateway's release (ztd-atls-gateway): an entry behind the
#     channel whose channel-to-entry principal is not the account of the attested ingress pods of its
#     namespace (Deployment or DaemonSet; none at all fails too) or, in a zone's composed render, not in
#     the zone's trust domain (zone.trustDomain; ZONE_TRUST_DOMAIN with --composition, else a SKIP line);
#     a channel gateway (a release rendering gateway-to-channel) whose account is not among the attested
#     egress's callers of its namespace, or whose port differs from theirs; any policy that admits into the
#     attested egress a caller other than the channel gateways of its namespace named exactly, read
#     default-deny (what the check cannot read admits anything), with one pinned exception, the umbrella's
#     intra-plane lane of a meshed data-plane namespace in a sidecar zone ((d) below), and an egress
#     without a channel gateway in a composed render;
#     in a zone file, atlsGateway.values.egress.callers naming any account but the zone gateway
#     ztd-connector-gateway, whether or not the egress is enabled there; and a gateway-to-channel or channel-to-entry rule
#     that no second release opens from the other side.
# Each finding names the zone file, the release, the policy's kind, namespace and name, and what it found.
# On success it lists every rendered allow-matrix policy with its owner. SKIP lines name what was not
# checked; they are printed whatever the result.
# Besides the zone files, it checks the composed render of each zone of the attested-channel composition
# (deployment/helm/ztd/ci/composition/, render_composition of scripts/ci/render-zones.sh): the zone's
# releases, the attested gateway and the Connector gateway beside it.
# The zone's admission rule l7-owner-is-the-mesh (zone-policy) refuses the same fields on the cluster,
# and every Envoy configuration in a plane namespace or cluster-wide, whoever applies them; this check
# proves that the charts themselves render none.
#
#   scripts/ci/check-policy-l7-owner.sh [zone-file...]
#       the zone files given, or by default the shipped ones and the CI zone file
#   scripts/ci/check-policy-l7-owner.sh --manifest <label> [--mode sidecar|ambient|none] <rendered-file>...
#       check rendered manifests as they stand, named <label> in the report (the test uses it); with
#       --mode, rendered in that mesh mode, without zone facts (under sidecar only workloads-to-dns may
#       record none); without it, an allow-matrix owner may be sidecar or none
#   scripts/ci/check-policy-l7-owner.sh --composition <label> [--mode sidecar|ambient|none] <rendered-file>...
#       the same, checked as a zone's composed render (an upstream Service missing from them fails)
#
# Exit status: 0 when no Cilium object sends traffic to Cilium's L7 proxy and every allow-matrix policy
# names its owner,
# 1 when one does not or a render fails, 2 for a bad argument. Needs helm, python3 with PyYAML, and what
# scripts/install-zone/install.sh needs.
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
umbrella=$root/deployment/helm/ztd
# shellcheck source=scripts/ci/render-zones.sh
. "$root/scripts/ci/render-zones.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# scan <label> <render kind> <mode> <zone facts or -> <file>...: one FAIL line per finding, one OWNER
# line per allow-matrix policy and one SKIP line per upstream not checked on stdout, then a summary line
# "<n> Cilium objects, <m> allow-matrix policies"; exit 1 on a finding. The render kind is composition
# (a zone's composed render: an upstream Service missing from it fails) or rendering (any other: it is a
# SKIP). The mode is the render's mesh mode (sidecar, ambient, none), or empty when the rendering has
# none to hold it to (an owner may then be sidecar or none); the zone facts are a merged values file
# (render_values, or the composition's zone file), or - for none.
scan() {
  python3 - "$@" <<'PY'
import sys, yaml
label, RENDER, mode, facts_file, files = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5:]
CILIUM = {"CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy"}
ENVOY = {"CiliumEnvoyConfig", "CiliumClusterwideEnvoyConfig"}
L7 = ("http", "kafka", "l7", "l7proto")
PROXY = ("listener", "serverNames", "terminatingTLS", "originatingTLS")
DIRECTIONS = ("ingress", "egress", "ingressDeny", "egressDeny")
# The owner each row must record in this mode: none without a sidecar (ambient, none); under sidecar,
# sidecar but for the rows that say none; without a mode, any of OWNERS.
facts = (yaml.safe_load(open(facts_file)) or {}) if facts_file != "-" else {}
NONE_ROWS = {"workloads-to-dns"} | {r.get("name") for r in (facts.get("allowMatrix") or [])
                                    if isinstance(r, dict) and r.get("l7Owner") == "none"}
OWNERS = {"sidecar", "none"}
def wanted(row):
    if not mode:
        return None
    if mode != "sidecar":
        return "none"
    return "none" if row in NONE_ROWS else "sidecar"
HOPS = {"caller-to-gateway": "sidecar", "gateway-to-peer": "none", "outside-to-entry": "none",
        "entry-to-upstream": "sidecar", "gateway-to-channel": "sidecar", "channel-to-entry": "sidecar"}
OUT_OF_MESH = {"gateway-to-peer", "outside-to-entry"}
cilium = matrix = bad = 0
routes, services = [], []   # (release, name, kind, namespace, annotations, spec); Service documents
# The API groups whose *Policy kinds rule (d) collects; any other group is outside it (Known limits).
POLICY_GROUPS = {"networking.k8s.io", "policy.networking.k8s.io", "security.istio.io", "cilium.io",
                 "crd.projectcalico.org", "projectcalico.org"}
policies = []   # (release, name, kind, namespace, document): every policy of the rendering, by what it selects
for f in files:
    release = f.rsplit("/", 1)[-1].removesuffix(".yaml")
    try:
        docs = list(yaml.safe_load_all(open(f)))
    except (OSError, yaml.YAMLError) as e:
        print(f"FAIL {label}: {release}: the rendering cannot be read: {e}")
        bad += 1
        continue
    for d in docs:
        if not isinstance(d, dict):
            continue
        kind = d.get("kind")
        meta = d.get("metadata") or {}
        name = f"{kind} {meta.get('namespace', '<cluster>')}/{meta.get('name')}"
        if kind in CILIUM:
            cilium += 1
            specs = ([("spec", d["spec"])] if isinstance(d.get("spec"), dict) else []) + \
                    [(f"specs.{i}", s) for i, s in enumerate(d.get("specs") or []) if isinstance(s, dict)]
            for where, spec in specs:
                for direction in DIRECTIONS:
                    for r, rule in enumerate(spec.get(direction) or []):
                        for p, port in enumerate((rule or {}).get("toPorts") or []):
                            rules = (port or {}).get("rules") or {}
                            for k in L7:
                                if k in rules:
                                    print(f"FAIL {label}: {release} {name}: L7 rule {k} at "
                                          f"{where}.{direction}.{r}.toPorts.{p}.rules.{k}")
                                    bad += 1
                            for k in PROXY:
                                if k in (port or {}):
                                    print(f"FAIL {label}: {release} {name}: redirect to Cilium's proxy {k} at "
                                          f"{where}.{direction}.{r}.toPorts.{p}.{k}")
                                    bad += 1
        if kind in ENVOY:
            cilium += 1
            print(f"FAIL {label}: {release} {name}: an Envoy configuration of Cilium (it sends Service traffic to Cilium's proxy)")
            bad += 1
        annotations = meta.get("annotations") or {}
        if kind == "Service":
            services.append(d)
        if "ztd.facis.io/connector-route" in annotations:
            routes.append((release, name, kind, meta.get("namespace"), annotations, d.get("spec") or {}))
        group = str(d.get("apiVersion", "")).rpartition("/")[0]
        if kind in ("NetworkPolicy", "AuthorizationPolicy") or kind in CILIUM or (
                str(kind or "").endswith("Policy") and group in POLICY_GROUPS):
            policies.append((release, name, kind, meta.get("namespace"), d))
        if kind in ("NetworkPolicy", "AuthorizationPolicy") and (
                "ztd.facis.io/allow-matrix" in annotations or "ztd.facis.io/pair" in annotations):
            matrix += 1
            row = annotations.get("ztd.facis.io/allow-matrix") or annotations.get("ztd.facis.io/pair")
            owner = annotations.get("ztd.facis.io/l7-owner")
            if owner is None:
                print(f"FAIL {label}: {release} {name}: allow-matrix policy of {row} without the annotation ztd.facis.io/l7-owner")
                bad += 1
            elif owner not in OWNERS:
                print(f"FAIL {label}: {release} {name}: allow-matrix policy of {row} names the L7 owner {owner!r}, "
                      f"not one of {sorted(OWNERS)}")
                bad += 1
            elif wanted(row) is not None and owner != wanted(row):
                print(f"FAIL {label}: {release} {name}: allow-matrix policy of {row} names the L7 owner {owner!r}, "
                      f"not {wanted(row)!r} as its row does under mesh.mode {mode}")
                bad += 1
            else:
                print(f"OWNER {label}: {release} {name} ({row}): {owner}")
        if "ztd.facis.io/connector-route" in annotations:
            matrix += 1
            hop = annotations.get("ztd.facis.io/connector-hop")
            owner = annotations.get("ztd.facis.io/l7-owner")
            if hop not in HOPS:
                print(f"FAIL {label}: {release} {name}: Connector route policy without a known hop ({hop!r})")
                bad += 1
            elif owner != HOPS[hop]:
                print(f"FAIL {label}: {release} {name}: Connector route policy of the hop {hop} names the L7 owner {owner!r}, not {HOPS[hop]}")
                bad += 1
            else:
                print(f"OWNER {label}: {release} {name} ({hop}): {owner}")
# The composition across releases: a channel mode leaves the mesh nowhere; one owner per path.
channel = {r: a["ztd.facis.io/connector-mode"] for r, _, _, _, a, _ in routes if a.get("ztd.facis.io/connector-mode")}
for release, name, kind, ns, a, spec in routes:
    hop = a.get("ztd.facis.io/connector-hop")
    if release in channel and hop in OUT_OF_MESH:
        print(f"FAIL {label}: {release} {name}: the hop {hop} leaves the mesh, rendered in the {channel[release]} mode")
        bad += 1
# A path's key: (namespace, source end, destination end, port). An end is canonical: its sorted
# matchLabels, its sorted matchExpressions (key, operator, sorted values), and whether it is plain (no
# expressions, matchLabels not empty). Expressions are part of the key, so podSelector: {} and an
# expressions-only selector are two paths.
def end(sel):
    sel = sel if isinstance(sel, dict) else {}
    labels = tuple(sorted((str(k), str(v)) for k, v in (sel.get("matchLabels") or {}).items()))
    exprs = tuple(sorted((str(e.get("key")), str(e.get("operator")), tuple(sorted(str(v) for v in e.get("values") or [])))
                         for e in sel.get("matchExpressions") or [] if isinstance(e, dict)))
    return (labels, exprs, bool(labels) and not exprs)
def show(e):
    labels, exprs, _ = e
    return str(dict(labels)) + (f" with expressions {[list(x[:2]) + [list(x[2])] for x in exprs]}" if exprs else "")
def contains(a, b):
    return set(a[0]) <= set(b[0]) or set(b[0]) <= set(a[0])
paths = {}
for release, name, kind, ns, a, spec in routes:
    if kind != "NetworkPolicy":
        continue
    own = end(spec.get("podSelector"))
    for direction, peers in (("ingress", "from"), ("egress", "to")):
        for rule in spec.get(direction) or []:
            for peer in (rule or {}).get(peers) or []:
                if not isinstance(peer, dict) or set(peer) != {"podSelector"}:
                    continue
                other = end(peer["podSelector"])
                src, dst = (other, own) if direction == "ingress" else (own, other)
                for port in (rule or {}).get("ports") or []:
                    key = (ns, src, dst, str((port or {}).get("port")))
                    paths.setdefault(key, []).append((a.get("ztd.facis.io/l7-owner"), f"{release} {name}"))
# Pairwise, never chained: a key with itself, and two keys of the same namespace and port whose ends are
# all plain and, at the source and at the destination, one matchLabels set contains the other (the two
# select overlapping pods). A key with two owners is reported once, as itself; a pair of two keys is
# reported when each names one owner and the two differ, so a conflict inside one key is not reported
# again for every key that contains it.
keys = sorted(paths)
for i, k1 in enumerate(keys):
    ns, src, dst, port = k1
    owners = paths[k1]
    if len({o for o, _ in owners}) > 1:
        print(f"FAIL {label}: the path {ns} {show(src)} -> {show(dst)} port {port} has more than one L7 owner: "
              + ", ".join(f"{who} says {o!r}" for o, who in owners))
        bad += 1
    for k2 in keys[i + 1:]:
        ns2, src2, dst2, port2 = k2
        if (ns2, port2) != (ns, port) or not (src[2] and dst[2] and src2[2] and dst2[2]):
            continue
        if not (contains(src, src2) and contains(dst, dst2)):
            continue
        o1, o2 = {o for o, _ in owners}, {o for o, _ in paths[k2]}
        if len(o1) == 1 and len(o2) == 1 and o1 != o2:
            print(f"FAIL {label}: the paths {ns} {show(src)} -> {show(dst)} and {show(src2)} -> {show(dst2)} port {port} "
                  "overlap (one selector contains the other at both ends) and have more than one L7 owner: "
                  + ", ".join(f"{who} says {o!r}" for o, who in owners + paths[k2]))
            bad += 1
# The attested ingress's upstream (D4 of the composition): the egress rule's peer names it by
# app.kubernetes.io/name; its Service, of that name in the policy's namespace, must select those pods,
# have a port equal to the policy's port whose targetPort is that port too (absent: equal, as Kubernetes
# defaults it), and be opaque to the sidecar. A Service missing from the rendering fails a composed
# render and is reported as SKIP otherwise.
# The port's protocol is read as Istio reads it: a UDP port is never one of the mesh's; appProtocol, when
# set, decides alone, and the port name only without it; of either, the part before the first "-".
def opaque(want, sp):
    if str(sp.get("protocol") or "TCP").upper() != "TCP":
        return False
    app = sp.get("appProtocol")
    declared = str(app if app is not None else sp.get("name") or "").lower().split("-", 1)[0]
    return declared == "tcp" if want == "tcp" else declared in ("tls", "https")
for release, name, kind, ns, a, spec in routes:
    want = a.get("ztd.facis.io/upstream-protocol")
    if kind != "NetworkPolicy" or not want:
        continue
    for rule in spec.get("egress") or []:
        ports = sorted({str((p or {}).get("port")) for p in (rule or {}).get("ports") or []})
        for peer in (rule or {}).get("to") or []:
            upstream = (((peer or {}).get("podSelector") or {}).get("matchLabels") or {}).get("app.kubernetes.io/name")
            if not upstream:
                print(f"FAIL {label}: {release} {name}: an upstream peer without app.kubernetes.io/name, the upstream cannot be checked")
                bad += 1
                continue
            found = [v for v in services if (v.get("metadata") or {}).get("name") == upstream
                     and (v.get("metadata") or {}).get("namespace") == ns]
            if not found:
                if RENDER == "composition":
                    print(f"FAIL {label}: {release} {name}: the upstream Service {ns}/{upstream} is not in the composed render")
                    bad += 1
                else:
                    print(f"SKIP {label}: {release} {name}: upstream {ns}/{upstream} is not in the rendering")
                continue
            svc = found[0]
            if ((svc.get("spec") or {}).get("selector") or {}).get("app.kubernetes.io/name") != upstream:
                print(f"FAIL {label}: {release} {name}: Service {ns}/{upstream} does not select the pods the upstream policy opens "
                      f"(app.kubernetes.io/name {upstream})")
                bad += 1
                continue
            sports = (svc.get("spec") or {}).get("ports") or []
            for port in ports:
                match = [sp for sp in sports if isinstance(sp, dict) and str(sp.get("port")) == port]
                if not match:
                    print(f"FAIL {label}: {release} {name}: the upstream Service {ns}/{upstream} has no port {port} "
                          f"(its ports: {', '.join(str((sp or {}).get('port')) for sp in sports) or 'none'})")
                    bad += 1
                    continue
                for sp in match:
                    target = sp.get("targetPort")
                    if target is not None and not str(target).isdigit():
                        print(f"FAIL {label}: {release} {name}: the upstream Service {ns}/{upstream} port {port} has the named "
                              f"target port {target!r}, cannot be compared with the port the policy opens")
                        bad += 1
                    elif target is not None and str(target) != port:
                        print(f"FAIL {label}: {release} {name}: the upstream Service {ns}/{upstream} port {port} targets "
                              f"{target}, not the port {port} the policy opens")
                        bad += 1
                    if not opaque(want, sp):
                        pname, app = str(sp.get("name") or ""), str(sp.get("appProtocol") or "")
                        proto = str(sp.get("protocol") or "TCP")
                        notes = ([f"protocol {proto}"] if proto.upper() != "TCP" else []) + ([f"appProtocol {app}"] if app else [])
                        noted = " (" + ", ".join(notes) + ")" if notes else ""
                        print(f"FAIL {label}: {release} {name}: the upstream Service {ns}/{upstream} port {sp.get('port')} "
                              f"is named {pname!r}{noted}, not a {want} port of the mesh")
                        bad += 1
# The trust-list tunnel port (connector-gateway's egress.tunnel, route tunnel:<peer>): its caller policy is
# owned by the sidecar on a port the sidecars carry as opaque TCP. On a port they read as HTTP they answer
# a CONNECT themselves, with no route: the Service of the gateway's pods (app.kubernetes.io/name of the
# NetworkPolicy's podSelector) must carry the policy's port as a tcp port, read as for the upstream above.
for release, name, kind, ns, a, spec in routes:
    if kind != "NetworkPolicy" or not str(a.get("ztd.facis.io/connector-route") or "").startswith("tunnel:"):
        continue
    gw = (((spec.get("podSelector") or {}).get("matchLabels")) or {}).get("app.kubernetes.io/name")
    found = [v for v in services if (v.get("metadata") or {}).get("name") == gw and (v.get("metadata") or {}).get("namespace") == ns]
    if not found:
        if RENDER == "composition":
            print(f"FAIL {label}: {release} {name}: the tunnel's Service {ns}/{gw} is not in the composed render")
            bad += 1
        else:
            print(f"SKIP {label}: {release} {name}: the tunnel's Service {ns}/{gw} is not in the rendering")
        continue
    for rule in spec.get("ingress") or []:
        for pp in (rule or {}).get("ports") or []:
            port = str((pp or {}).get("port"))
            match = [sp for sp in ((found[0].get("spec") or {}).get("ports") or [])
                     if isinstance(sp, dict) and str(sp.get("targetPort", sp.get("port"))) == port]
            if not match:
                print(f"FAIL {label}: {release} {name}: the tunnel's Service {ns}/{gw} has no port to {port}")
                bad += 1
            for sp in match:
                if not opaque("tcp", sp):
                    print(f"FAIL {label}: {release} {name}: the tunnel's Service {ns}/{gw} port {sp.get('port')} is named "
                          f"{str(sp.get('name') or '')!r}, not a tcp port of the mesh: the sidecars would answer a CONNECT themselves")
                    bad += 1
# The attested channel's two composed hops (the entry's principal and the channel's callers), checked
# only when the rendering holds the attested gateway's release (ztd-atls-gateway):
#  (a) an entry behind the channel admits, in its channel-to-entry AuthorizationPolicy, exactly the account
#      of the attested ingress pods of its namespace (a Deployment's or a DaemonSet's pod template), in the
#      zone's trust domain (ZONE_TRUST_DOMAIN, when given); no ingress workload there fails;
#  (b) a release that renders gateway-to-channel runs under an account the attested egress of its
#      namespace admits (its caller-to-gateway AuthorizationPolicy of an attested-egress route), on that
#      policy's port;
#  (d) the attested egress admits channel gateways only, read default-deny. The egress namespaces are those
#      of the attested egress workloads themselves. Every policy of the rendering is read for what it may
#      select and admit (ALLOW AuthorizationPolicies of the namespace or of istio-system, NetworkPolicies,
#      Cilium policies), and what the check does not fully understand counts as admitting anything: a
#      selector key outside the egress pods' rendered labels (runtime labels such as
#      security.istio.io/tlsMode included) or any form but matchLabels is read as selecting them; a port
#      it cannot bound (none, named, Cilium "0", an endPort range over the callers' port, an unknown
#      field) as reaching the callers' port; an unknown policy kind, action, rule field or peer as
#      admitting every caller. What applies and reaches must admit the channel gateways of the namespace
#      alone, named exactly: principals alone (no wildcard, in the zone's trust domain when given, else a
#      SKIP line), bare podSelectors by labels selecting the gateways' pods alone (among Deployments,
#      DaemonSets, StatefulSets, ReplicaSets, Jobs, CronJobs and Pods); no Cilium lane in. DENY, AUDIT and
#      CUSTOM policies admit nobody. An egress without a channel gateway in its namespace fails a composed
#      render and is a SKIP line in any other. A document without a namespace is read in its release's
#      namespace (the one its other documents name), else in every namespace. The one exception, a SKIP
#      line: the umbrella's own allow-intra-plane (release ztd) of the egress's namespace, when the same
#      render creates that namespace as a data plane with istio-injection enabled, the zone runs mesh.mode
#      sidecar (ZONE_MESH_MODE; in a composed render from the zone file, absent read as sidecar, as
#      render-zones.sh does), its one ingress rule is exactly from [{podSelector: {}}], the egress pods
#      keep their sidecar on the callers' port (no sidecar.istio.io/inject but "true", no
#      traffic.sidecar.istio.io exclusion or narrowed inclusion that may cover it) and an ALLOW
#      AuthorizationPolicy selects them naming the channel gateways alone: every pod of a meshed data-plane
#      namespace at the network layer, the egress's mesh rule naming its callers alone (zone A's ztd-data).
#      Known limits: the check reads only the rendered documents it is given and, of policies, only the
#      *Policy kinds of networking.k8s.io, policy.networking.k8s.io, security.istio.io, cilium.io and
#      Calico's groups (any other group, and any object applied outside the charts, is not seen); it
#      reads a document's shape as rendered, not as the API server would default or reject it. A document
#      without a namespace is read in the one namespace its release's other documents name (else in every
#      namespace), not in the namespace the release is installed in; a namespace-less policy also counts
#      as the egress's mesh rule there, and the root default-deny is the backstop. The exception's
#      sidecar premise reads the injection opt-out and the inbound port annotations only; capture mode and
#      proxy config are left to admission. The check does not read the pod spec: a host-networked egress
#      pod, or a container with NET_ADMIN or privileged access, bypasses the sidecar, and neither backstop
#      refuses it until the Pod Security follow-up (zone-policy README). The runtime backstops, for what
#      they cover, are the mesh's root default-deny (zone-policy's istio-system default-deny) and the
#      zone's admission policies (zone-policy: the sidecar and capture rules in the plane namespaces);
#  (c) every gateway-to-channel and channel-to-entry rule (NetworkPolicy, by bare podSelector) is opened
#      from the other side by a second release: a path of the same namespace and port whose ends contain
#      each other, as in the one-owner check above.
if "ztd-atls-gateway" in {r for r in (f.rsplit("/", 1)[-1].removesuffix(".yaml") for f in files)}:
    import os
    zone_td = os.environ.get("ZONE_TRUST_DOMAIN", "")
    zone_mesh = os.environ.get("ZONE_MESH_MODE", "")
    workloads = []   # (release, namespace, pod labels, account)
    pod_meta = []    # (release, namespace, pod labels, pod annotations)
    release_ns = {}  # release -> its namespace when its documents name exactly one, else None
    for f in files:
        release = f.rsplit("/", 1)[-1].removesuffix(".yaml")
        try:
            docs = list(yaml.safe_load_all(open(f)))
        except (OSError, yaml.YAMLError):
            continue
        # A document rendered without a namespace lands in the release's namespace at install: the one
        # namespace the release's other documents name, when they name exactly one.
        named_ns = {(x.get("metadata") or {}).get("namespace") for x in docs if isinstance(x, dict)} - {None}
        release_ns[release] = next(iter(named_ns)) if len(named_ns) == 1 else None
        for d in docs:
            if not isinstance(d, dict):
                continue
            k, spec = d.get("kind"), (d.get("spec") or {})
            if k in ("Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job"):
                tpl = spec.get("template") or {}
            elif k == "CronJob":
                tpl = ((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}
            elif k == "Pod":
                tpl = d
            else:
                continue
            wns = (d.get("metadata") or {}).get("namespace") or release_ns[release]
            workloads.append((release, wns, (tpl.get("metadata") or {}).get("labels") or {},
                              (tpl.get("spec") or {}).get("serviceAccountName") or "default"))
            pod_meta.append((release, wns, (tpl.get("metadata") or {}).get("labels") or {},
                             (tpl.get("metadata") or {}).get("annotations") or {}))
    def principals(spec):
        return [str(p) for r in spec.get("rules") or [] for fr in (r or {}).get("from") or []
                for p in ((fr or {}).get("source") or {}).get("principals") or []]
    def policy_ports(spec):
        return {str(p) for r in spec.get("rules") or [] for t in (r or {}).get("to") or []
                for p in ((t or {}).get("operation") or {}).get("ports") or []}
    def selects(sel, labels):
        ml = (sel or {}).get("matchLabels") or {}
        return bool(ml) and all(labels.get(k) == v for k, v in ml.items())
    attested_in = lambda l: l.get("app.kubernetes.io/name") == "atls-gateway" and l.get("app.kubernetes.io/component") == "ingress"
    # (a) the entry's principal is the attested ingress pods' account
    for release, name, kind, ns, a, spec in routes:
        if kind != "AuthorizationPolicy" or a.get("ztd.facis.io/connector-hop") != "channel-to-entry":
            continue
        accounts = sorted({sa for _, wns, labels, sa in workloads if wns == ns and attested_in(labels)})
        if not accounts:
            print(f"FAIL {label}: {release} {name}: an entry behind the channel, but no attested ingress workload "
                  f"(app.kubernetes.io/name atls-gateway, component ingress) runs in {ns}")
            bad += 1
            continue
        got = principals(spec)
        if not got:
            print(f"FAIL {label}: {release} {name}: an entry behind the channel that admits no principal")
            bad += 1
        for p in got:
            td, _, rest = p.partition("/ns/")
            pns, _, sa = rest.partition("/sa/")
            if pns != ns or sa not in accounts:
                print(f"FAIL {label}: {release} {name}: the entry admits {p}, but the attested ingress pods of {ns} "
                      f"run as {', '.join(accounts)} (the entry's account is {sa or 'unnamed'})")
                bad += 1
            elif zone_td and td != zone_td:
                print(f"FAIL {label}: {release} {name}: the entry admits {p}, outside the zone's trust domain {zone_td}")
                bad += 1
            elif not zone_td:
                print(f"SKIP {label}: {release} {name}: no zone trust domain given, the principal's trust domain {td} is not checked")
    # (b) every Envoy channel gateway is a caller of the attested egress, on its port
    callers = {}   # namespace -> (principals, ports) of the attested egress
    for release, name, kind, ns, a, spec in routes:
        if (kind == "AuthorizationPolicy" and a.get("ztd.facis.io/connector-hop") == "caller-to-gateway"
                and str(a.get("ztd.facis.io/connector-route", "")).startswith("attested-egress:")
                and str(spec.get("action") or "ALLOW") == "ALLOW"):   # a DENY or CUSTOM policy admits nobody
            ps, pp = callers.setdefault(ns, (set(), set()))
            ps.update(principals(spec)); pp.update(policy_ports(spec))
    gateways = {}  # namespace -> accounts of its channel gateways
    gateway_releases = {}  # namespace -> the releases that render gateway-to-channel there
    for release, name, kind, ns, a, spec in routes:
        if kind != "NetworkPolicy" or a.get("ztd.facis.io/connector-hop") != "gateway-to-channel":
            continue
        accounts = sorted({sa for r, wns, labels, sa in workloads if r == release and wns == ns and selects(spec.get("podSelector"), labels)})
        gateways.setdefault(ns, set()).update(accounts)
        gateway_releases.setdefault(ns, set()).add(release)
        ports = {str((p or {}).get("port")) for rule in spec.get("egress") or [] for p in (rule or {}).get("ports") or []}
        if ns not in callers:
            print(f"FAIL {label}: {release} {name}: a channel gateway, but no attested egress admits callers in {ns}")
            bad += 1
            continue
        admitted, eports = callers[ns]
        if not accounts:
            print(f"FAIL {label}: {release} {name}: a channel gateway whose pods are not in the rendering, its account cannot be checked")
            bad += 1
        for sa in accounts:
            if not any(p.endswith(f"/ns/{ns}/sa/{sa}") for p in admitted):
                print(f"FAIL {label}: {release} {name}: the channel gateway runs as {sa}, not among the attested egress's callers "
                      f"({', '.join(sorted(admitted)) or 'none'})")
                bad += 1
        if not ports or not ports <= eports:
            print(f"FAIL {label}: {release} {name}: the channel gateway sends to port {', '.join(sorted(ports)) or 'none'}, "
                  f"the attested egress admits its callers on {', '.join(sorted(eports)) or 'none'}")
            bad += 1
    # (d) every caller of the attested egress is a channel gateway of its namespace, read default-deny: the
    # egress namespaces are those of the attested egress workloads themselves; every policy of the rendering
    # is read for what it may select and admit, and whatever the check does not fully understand counts as
    # admitting anything (a FAIL naming the policy): a selector key outside the egress pods' rendered labels
    # (runtime labels included) or any selector form but matchLabels is read as selecting them; a port it
    # cannot bound (no port, a named port, Cilium "0", an endPort range, an unknown field) as reaching the
    # callers' port; a policy kind, action, rule field or peer it does not know as admitting every caller.
    # What applies and reaches must admit the channel gateways of the namespace alone, named exactly:
    # principals alone (no wildcard, in the zone's trust domain when given), bare podSelectors by labels
    # selecting the gateways' pods alone. The one exception is the umbrella's own intra-plane lane, pinned
    # exactly (intra_plane below): a SKIP line, the egress's mesh rule deciding alone there.
    ROOT = "istio-system"
    NP_KINDS = {"NetworkPolicy"}
    AP_KINDS = {"AuthorizationPolicy"}
    egress_pods = {}   # namespace -> rendered pod labels of its attested egress workloads
    for r, wns, labels, sa in workloads:
        if labels.get("app.kubernetes.io/name") == "atls-gateway" and labels.get("app.kubernetes.io/component") == "egress":
            egress_pods.setdefault(wns, []).append(labels)
    namespaces = {}   # (release, name) -> labels of the Namespace objects of the rendering
    for f in files:
        try:
            ndocs = list(yaml.safe_load_all(open(f)))
        except (OSError, yaml.YAMLError):
            continue
        for d in ndocs:
            if isinstance(d, dict) and d.get("kind") == "Namespace":
                namespaces[(f.rsplit("/", 1)[-1].removesuffix(".yaml"), (d.get("metadata") or {}).get("name"))] = \
                    (d.get("metadata") or {}).get("labels") or {}
    def bare(k):
        return k.split(":", 1)[1] if k.startswith(("k8s:", "any:")) else k
    def applies(sel, pods, ns, cilium=False):
        """Whether the selector may select one of the pods: True, False, or "read" (a form or key the rendered
        labels cannot tell, read as selecting them)."""
        if sel is None or sel == {}:
            return True
        if not isinstance(sel, dict) or set(sel) - {"matchLabels"}:
            return "read"
        unknown = False
        ml = {bare(k): v for k, v in (sel.get("matchLabels") or {}).items()}
        if cilium and "io.kubernetes.pod.namespace" in ml:
            if ml.pop("io.kubernetes.pod.namespace") != ns:
                return False
        for pod in pods:
            if all(pod.get(k) == v for k, v in ml.items() if k in pod):
                if any(k not in pod for k in ml):
                    unknown = True
                else:
                    return True
        return "read" if unknown else False
    def np_reaches(ports, cports):
        """A NetworkPolicy rule's ports reach the callers' port unless each entry bounds itself away from it."""
        if not ports:
            return True
        for x in ports:
            if not isinstance(x, dict) or set(x) - {"protocol", "port", "endPort"}:
                return True
            port, endp = x.get("port"), x.get("endPort")
            if port is None or not str(port).isdigit() or not cports:
                return True
            lo, hi = int(port), int(endp) if str(endp).isdigit() else (int(port) if endp is None else 65535)
            if any(lo <= c <= hi for c in cports):
                return True
        return False
    def cilium_reaches(rule, cports):
        tps = (rule or {}).get("toPorts") if isinstance(rule, dict) else None
        if not tps:
            return True
        for tp in tps:
            if not isinstance(tp, dict) or set(tp) - {"ports"} or not tp.get("ports"):
                return True
            for x in tp["ports"]:
                if not isinstance(x, dict) or set(x) - {"port", "protocol", "endPort"}:
                    return True
                port, endp = str(x.get("port", "0")), x.get("endPort")
                if not port.isdigit() or port == "0" or not cports:
                    return True
                lo, hi = int(port), int(endp) if str(endp).isdigit() else (int(port) if endp is None else 65535)
                if any(lo <= c <= hi for c in cports):
                    return True
        return False
    def ap_reaches(rule, cports):
        tos = rule.get("to")
        if tos is None:
            return True
        if not isinstance(tos, list) or not tos:
            return True
        for t in tos:
            op = (t or {}).get("operation") if isinstance(t, dict) else None
            if not isinstance(t, dict) or set(t) != {"operation"} or not isinstance(op, dict):
                return True
            ports = op.get("ports")
            if not isinstance(ports, list) or not ports or "notPorts" in op or not cports:
                return True
            if any(not str(x).isdigit() or int(str(x)) in cports for x in ports):
                return True
        return False
    def intra_plane(release, d, ns, rule):
        """The umbrella's intra-plane lane, exactly: release ztd, allow-intra-plane of a data-plane namespace
        that the same render creates with the mesh's injection label, in a zone that runs the sidecar mesh,
        whose one ingress rule admits every pod of the namespace and nothing else."""
        md = d.get("metadata") or {}
        nsl = namespaces.get(("ztd", ns))
        return (release == "ztd" and md.get("name") == "allow-intra-plane" and md.get("namespace") == ns
                and (md.get("labels") or {}).get("ztd.facis.io/plane") == "data"
                and nsl is not None and nsl.get("ztd.facis.io/plane") == "data" and nsl.get("istio-injection") == "enabled"
                and zone_mesh == "sidecar"
                and (d.get("spec") or {}).get("podSelector") == {}
                and (d.get("spec") or {}).get("ingress") == [{"from": [{"podSelector": {}}]}]
                and rule == {"from": [{"podSelector": {}}]}
                and not sidecar_opt_out.get(ns) and mesh_rule.get(ns))
    # resolved: the namespace a policy lands in, its own, else its release's, else "*" (any namespace).
    def resolved(release, pns):
        return pns or release_ns.get(release) or "*"
    def in_ns(pns, release, *wanted):
        r = resolved(release, pns)
        return r == "*" or r in wanted
    # The intra-plane exception's premises, per egress namespace: the egress pods keep their sidecar on the
    # callers' port (no sidecar.istio.io/inject but "true", no traffic.sidecar.istio.io exclusion or narrowed
    # inclusion that may cover it), and an ALLOW AuthorizationPolicy selects them and admits principals of
    # the channel gateways alone (the mesh rule the exception leaves alone).
    sidecar_opt_out, mesh_rule = {}, {}
    for r, wns, labels, ann in pod_meta:
        if labels.get("app.kubernetes.io/name") != "atls-gateway" or labels.get("app.kubernetes.io/component") != "egress":
            continue
        cp = {str(x) for x in callers.get(wns, (set(), set()))[1]}
        for key, val in list(labels.items()) + list(ann.items()):
            v = str(val).strip()
            items = {x.strip() for x in v.split(",")}
            if key == "sidecar.istio.io/inject" and v.lower() != "true":
                sidecar_opt_out[wns] = f"{key}: {v}"
            elif key.startswith("traffic.sidecar.istio.io/exclude") and ("*" in items or items & cp or not cp
                                                                         or key.endswith("Interfaces")):
                sidecar_opt_out[wns] = f"{key}: {v}"
            elif key == "traffic.sidecar.istio.io/includeInboundPorts" and "*" not in items and not (cp and cp <= items):
                sidecar_opt_out[wns] = f"{key}: {v}"
    for release, name, kind, pns, d in policies:
        spec = d.get("spec") if isinstance(d.get("spec"), dict) else None
        if kind != "AuthorizationPolicy" or spec is None or str(spec.get("action") or "ALLOW") != "ALLOW":
            continue
        for ns in set(egress_pods):
            if ns not in gateways or not in_ns(pns, release, ns):
                continue
            if applies(spec.get("selector"), egress_pods[ns], ns) is not True:
                continue
            rules = spec.get("rules") if isinstance(spec.get("rules"), list) else []
            ps = [str(p) for r in rules if isinstance(r, dict) for fr in (r.get("from") or [])
                  if isinstance(fr, dict) for p in ((fr.get("source") or {}).get("principals") or [])]
            if ps and all(p.partition("/ns/")[2] in {f"{ns}/sa/{sa}" for sa in gateways[ns]} for p in ps):
                mesh_rule[ns] = f"{release} {name}"
    for ns in sorted(set(egress_pods) | set(callers)):
        if ns not in gateways:
            if RENDER == "composition":
                print(f"FAIL {label}: the attested egress of {ns} has no channel gateway of {ns} in the composed render: "
                      f"every caller reaches the channel through the Connector's zone gateway")
                bad += 1
            else:
                print(f"SKIP {label}: the attested egress of {ns}: no channel gateway of {ns} in the rendering, its callers are not checked")
            continue
        pods = egress_pods.get(ns) or [{"app.kubernetes.io/name": "atls-gateway", "app.kubernetes.io/component": "egress"}]
        cports = {int(x) for x in callers.get(ns, (set(), set()))[1] if str(x).isdigit()}
        def principal_ok(where, p):
            td, _, rest = p.partition("/ns/")
            pns, _, sa = rest.partition("/sa/")
            if "*" in p or pns != ns or sa not in gateways[ns]:
                print(f"FAIL {label}: {where} admits {p} into the attested egress of {ns}, not a channel gateway of {ns} "
                      f"({', '.join(sorted(gateways[ns])) or 'none'}) named exactly: every caller reaches the channel "
                      f"through the Connector's zone gateway")
                return False
            if zone_td and td != zone_td:
                print(f"FAIL {label}: {where} admits {p}, outside the zone's trust domain {zone_td}")
                return False
            if not zone_td:
                print(f"SKIP {label}: the attested egress of {ns}: no zone trust domain given, the caller's trust domain {td} is not checked")
            return True
        def peer_ok(where, peer):
            if (not isinstance(peer, dict) or set(peer) != {"podSelector"} or not isinstance(peer["podSelector"], dict)
                    or set(peer["podSelector"]) != {"matchLabels"}):
                print(f"FAIL {label}: {where}: a lane into the attested egress of {ns} that is not a bare podSelector by labels: {peer}")
                return False
            chosen = [(r, sa) for r, wns, labels, sa in workloads if wns == ns and selects(peer["podSelector"], labels)]
            others = sorted({f"{r} ({sa})" for r, sa in chosen if r not in gateway_releases[ns]})
            if not chosen or others:
                print(f"FAIL {label}: {where}: the lane into the attested egress of {ns} from {peer['podSelector']} selects "
                      f"{', '.join(others) or 'no workload of the rendering'}, not the channel gateways of {ns} alone "
                      f"({', '.join(sorted(gateway_releases[ns]))})")
                return False
            return True
        for release, name, kind, pns, d in policies:
            spec = d.get("spec") if isinstance(d.get("spec"), dict) else {}
            where = f"{release} {name}"
            if not isinstance(d.get("spec"), dict) and kind not in CILIUM:
                if in_ns(pns, release, ns, ROOT):
                    print(f"FAIL {label}: {where}: a policy the check cannot read (its spec is not a mapping), read as admitting every caller into the attested egress of {ns}")
                    bad += 1
                continue
            group = str(d.get("apiVersion", "")).rpartition("/")[0]
            if kind in AP_KINDS and group == "security.istio.io":
                if not in_ns(pns, release, ns, ROOT):
                    continue
                action = str(spec.get("action") or "ALLOW")
                if action in ("DENY", "AUDIT", "CUSTOM"):
                    continue   # none of them admits a caller the ALLOW policies refuse
                if action != "ALLOW" or set(spec) - {"selector", "action", "rules", "provider"} or not isinstance(spec.get("rules", []), list):
                    print(f"FAIL {label}: {where}: an AuthorizationPolicy the check cannot read (action {action}, fields "
                          f"{sorted(spec)}), read as admitting every caller into the attested egress of {ns}")
                    bad += 1
                    continue
                on = applies(spec.get("selector"), pods, ns)
                if on is False:
                    continue
                note = " (its selector read as selecting the egress)" if on == "read" else ""
                for i, rule in enumerate(spec.get("rules") or []):
                    if not isinstance(rule, dict) or set(rule) - {"from", "to", "when"}:
                        print(f"FAIL {label}: {where}: rule {i} the check cannot read{note}, read as admitting every caller into the attested egress of {ns}: {rule}")
                        bad += 1
                        continue
                    if not ap_reaches(rule, cports):
                        continue
                    froms = rule.get("from")
                    if not isinstance(froms, list) or not froms:
                        print(f"FAIL {label}: {where}: rule {i} applies to the attested egress of {ns}{note} and has no from: it admits every caller")
                        bad += 1
                        continue
                    for fr in froms:
                        src = (fr or {}).get("source") if isinstance(fr, dict) else None
                        if (not isinstance(fr, dict) or set(fr) != {"source"} or not isinstance(src, dict)
                                or set(src) != {"principals"} or not isinstance(src.get("principals"), list) or not src["principals"]):
                            print(f"FAIL {label}: {where}: rule {i} applies to the attested egress of {ns}{note} and admits {fr}, "
                                  f"not principals alone")
                            bad += 1
                            continue
                        for p in src["principals"]:
                            if not principal_ok(f"{where}: rule {i}", str(p)):
                                bad += 1
            elif kind in NP_KINDS and group == "networking.k8s.io":
                if not in_ns(pns, release, ns):
                    continue
                on = applies(spec.get("podSelector"), pods, ns)
                if on is False:
                    continue
                note = " (its podSelector read as selecting the egress)" if on == "read" else ""
                if set(spec) - {"podSelector", "policyTypes", "ingress", "egress"}:
                    print(f"FAIL {label}: {where}: a NetworkPolicy the check cannot read (fields {sorted(spec)}){note}, read as admitting every source into the attested egress of {ns}")
                    bad += 1
                    continue
                for i, rule in enumerate(spec.get("ingress") or []):
                    if not isinstance(rule, dict) or set(rule) - {"from", "ports"}:
                        print(f"FAIL {label}: {where}: ingress rule {i} the check cannot read{note}, read as admitting every source into the attested egress of {ns}: {rule}")
                        bad += 1
                        continue
                    if not np_reaches(rule.get("ports"), cports):
                        continue
                    if (rule == {"from": [{"podSelector": {}}]} and (d.get("metadata") or {}).get("name") == "allow-intra-plane"
                            and (sidecar_opt_out.get(ns) or not mesh_rule.get(ns))):
                        why = (f"the egress pods opt out of their sidecar ({sidecar_opt_out[ns]})" if sidecar_opt_out.get(ns)
                               else "no ALLOW AuthorizationPolicy selects the egress pods and names the channel gateways alone")
                        print(f"FAIL {label}: {where}: an intra-plane lane admits every pod of {ns} into its attested egress, "
                              f"but {why}: no mesh rule names its callers there")
                        bad += 1
                        continue
                    if intra_plane(release, d, ns, rule):
                        print(f"SKIP {label}: {where}: the umbrella's intra-plane lane admits every pod of {ns} into its attested "
                              f"egress at the network layer (a meshed data-plane namespace of a sidecar zone); the egress's "
                              f"mesh rule names its callers alone there")
                        continue
                    froms = rule.get("from")
                    if not isinstance(froms, list) or not froms:
                        print(f"FAIL {label}: {where}: ingress rule {i} applies to the attested egress of {ns}{note} and has no from: it admits every source")
                        bad += 1
                        continue
                    for peer in froms:
                        if not peer_ok(where, peer):
                            bad += 1
            elif kind in CILIUM and group == "cilium.io":
                if kind == "CiliumNetworkPolicy" and not in_ns(pns, release, ns):
                    continue
                if (("spec" in d and not isinstance(d.get("spec"), dict)) or ("specs" in d and not isinstance(d.get("specs"), list))
                        or any(not isinstance(x, dict) for x in d.get("specs") or [])):
                    print(f"FAIL {label}: {where}: a Cilium policy the check cannot read (spec or specs malformed), read as admitting every caller into the attested egress of {ns}")
                    bad += 1
                    continue
                specs = ([d["spec"]] if isinstance(d.get("spec"), dict) else []) + list(d.get("specs") or [])
                for sp in specs:
                    on = applies(sp.get("endpointSelector"), pods, ns, cilium=True)
                    if on is False:
                        continue
                    for i, rule in enumerate(sp.get("ingress") or []):
                        if cilium_reaches(rule, cports):
                            print(f"FAIL {label}: {where}: a Cilium lane into the attested egress of {ns} (ingress rule {i}"
                                  f"{', its selector read as selecting the egress' if on == 'read' else ''}): its callers come in "
                                  f"through the -callers NetworkPolicy alone")
                            bad += 1
            else:
                print(f"FAIL {label}: {where}: a policy kind the check cannot read ({kind}), read as admitting every caller into the attested egress of {ns}")
                bad += 1
    # (c) both sides open each channel rule
    for release, name, kind, ns, a, spec in routes:
        hop = a.get("ztd.facis.io/connector-hop")
        if kind != "NetworkPolicy" or hop not in ("gateway-to-channel", "channel-to-entry"):
            continue
        own = end(spec.get("podSelector"))
        for direction, peers in (("ingress", "from"), ("egress", "to")):
            for rule in spec.get(direction) or []:
                for peer in (rule or {}).get(peers) or []:
                    if not isinstance(peer, dict) or set(peer) != {"podSelector"}:
                        continue
                    other = end(peer["podSelector"])
                    src, dst = (other, own) if direction == "ingress" else (own, other)
                    for port in (rule or {}).get("ports") or []:
                        pt = str((port or {}).get("port"))
                        opened = [who for (kns, ksrc, kdst, kport), owners in paths.items()
                                  if (kns, kport) == (ns, pt) and contains(ksrc, src) and contains(kdst, dst)
                                  for _, who in owners if not who.startswith(f"{release} ")]
                        if not opened:
                            print(f"FAIL {label}: {release} {name}: the {hop} path {ns} {show(src)} -> {show(dst)} port {pt} "
                                  "is opened by no second release (the other side admits nothing there)")
                            bad += 1
print(f"{cilium} Cilium objects, {matrix} allow-matrix policies")
sys.exit(1 if bad else 0)
PY
}

# report <label> <render kind> <mode text> <mode> <zone facts or -> <file>...: prints the findings and
# the upstreams not checked, or the owners and a summary line; status of scan
report() {
  local label=$1 render=$2 what=$3 mode=$4 facts=$5 out rc
  shift 5
  out=$(scan "$label" "$render" "$mode" "$facts" "$@"); rc=$?
  grep -E '^(FAIL|SKIP)' <<<"$out"
  if [ $rc -eq 0 ]; then
    grep '^OWNER' <<<"$out" | sed 's/^OWNER /  /'
    echo "$label$what: $(tail -1 <<<"$out"), none sends traffic to Cilium's L7 proxy, every allow-matrix policy names its L7 owner"
  fi
  return $rc
}

if [ "${1:-}" = --manifest ] || [ "${1:-}" = --composition ]; then
  usage="usage: $0 --manifest|--composition <label> [--mode sidecar|ambient|none] <rendered-file>..."
  [ $# -ge 3 ] || { echo "$usage" >&2; exit 2; }
  render=rendering; [ "$1" = --manifest ] || render=composition
  label=$2; mode=""; shift 2
  if [ "$1" = --mode ]; then
    [ $# -ge 3 ] || { echo "$usage" >&2; exit 2; }
    case $2 in sidecar|ambient|none) mode=$2 ;; *) echo "$usage" >&2; exit 2;; esac
    shift 2
  fi
  report "$label" "$render" "" "$mode" - "$@"
  exit $?
fi
case ${1:-} in -*) echo "unknown option: $1" >&2; exit 2;; esac

zones=("$@")
[ ${#zones[@]} -gt 0 ] || mapfile -t zones < <(default_zones "$umbrella")
compositions=()
[ $# -gt 0 ] || mapfile -t compositions < <(composition_zones "$umbrella")

# zone_callers <label> <zone file>: the attested gateway's egress in a zone file (atlsGateway.values, rendered
# by the zone only once installed) admits the Connector's zone gateway alone, ztd-connector-gateway, the one
# channel gateway of a zone (docs/environments/osc.md), whether or not the egress or the release is enabled
# in the file (a window copy of the file turns them on): one FAIL line per other caller row; exit 1 on one.
zone_callers() {
  python3 - "$@" <<'PY'
import sys, yaml
label, path = sys.argv[1], sys.argv[2]
GATEWAY = "ztd-connector-gateway"
try:
    zone = yaml.safe_load(open(path)) or {}
except (OSError, yaml.YAMLError):
    sys.exit(0)   # the render reports it
egress = (((zone.get("atlsGateway") or {}).get("values") or {}).get("egress") or {})
bad = 0
for row in egress.get("callers") or []:
    if not isinstance(row, dict):
        print(f"FAIL {label}: atlsGateway.values.egress.callers has a row that is not a mapping: {row!r}")
        bad += 1
        continue
    sel = (row.get("podSelector") or {})
    if row.get("serviceAccount") != GATEWAY or sel != {"app.kubernetes.io/name": GATEWAY}:
        print(f"FAIL {label}: atlsGateway.values.egress.callers admits {row.get('serviceAccount') or 'no account'} "
              f"({sel}), not the zone gateway {GATEWAY} alone: every caller reaches the channel through it")
        bad += 1
sys.exit(1 if bad else 0)
PY
}

failures=0
for zone in "${zones[@]}"; do
  label=${zone#"$root"/}
  [ -f "$zone" ] || { echo "FAIL $label: no such zone file"; failures=$((failures + 1)); continue; }
  zone_callers "$label" "$zone" || failures=$((failures + 1))
  if ! render_zone "$root" "$zone" "$work/$(printf '%s' "$label" | tr '/' '_')"; then
    echo "FAIL $label: $render_error"
    failures=$((failures + 1)); continue
  fi
  ZONE_TRUST_DOMAIN="" ZONE_MESH_MODE="$render_mode" \
    report "$label" rendering " (mesh.mode $render_mode${render_overlay:+, with ${render_overlay#"$root"/}}, rendered by $render_releases)" \
      "$render_mode" "$render_values" "${render_files[@]}" || failures=$((failures + 1))
done
# The composed render of each zone of the attested-channel composition: the releases of the zone with
# the attested gateway and the Connector gateway beside it, checked together (one owner per path).
for zone in ${compositions[@]+"${compositions[@]}"}; do
  label=${zone#"$root"/}
  if ! render_composition "$root" "$zone" "$work/$(printf '%s' "$label" | tr '/' '_')"; then
    echo "FAIL $label: $render_error"
    failures=$((failures + 1)); continue
  fi
  zfile=$work/$(printf '%s' "$label" | tr '/' '_')/zone.yaml
  ZONE_TRUST_DOMAIN=$(python3 -c 'import sys,yaml
print(((yaml.safe_load(open(sys.argv[1])) or {}).get("zone") or {}).get("trustDomain") or "")' "$zfile") \
  ZONE_MESH_MODE=$(python3 -c 'import sys,yaml
print(((yaml.safe_load(open(sys.argv[1])) or {}).get("mesh") or {}).get("mode") or "sidecar")' "$zfile") \
    report "$label" composition " (composition, rendered by $render_releases)" "$render_mode" "$render_values" "${render_files[@]}" || failures=$((failures + 1))
done
# The two gateway charts, one rendering per role (their CI values and each variant layered on them):
# the Connector's zone gateway and the attested-channel gateway annotate their hops the same way; and
# application-service, whose -entry policies carry the upstream's side of entry-to-upstream. It renders
# in namespace default, as scripts/ci/check-charts.sh does: its connectorRoute principal must be in the
# release namespace.
for chart in connector-gateway atls-gateway application-service; do
  gw=$root/deployment/helm/$chart
  ns=ztd-data
  [ "$chart" != application-service ] || ns=default
  for values in "$gw"/ci/values.yaml "$gw"/ci/*-values.yaml; do
    label=${values#"$root"/}; extra=()
    [ "$values" = "$gw/ci/values.yaml" ] || extra=(-f "$values")
    if ! helm template "$chart" "$gw" -n "$ns" -f "$gw/ci/values.yaml" ${extra[@]+"${extra[@]}"} >"$work/$chart.yaml" 2>"$work/gateway.err"; then
      echo "FAIL $label: $(head -1 "$work/gateway.err")"; failures=$((failures + 1)); continue
    fi
    ZONE_TRUST_DOMAIN="" ZONE_MESH_MODE="" report "$label" rendering " ($chart)" "" - "$work/$chart.yaml" || failures=$((failures + 1))
  done
done
if [ "$failures" -gt 0 ]; then
  echo "$failures zone file(s) render a Cilium object that sends traffic to Cilium's L7 proxy, or an allow-matrix policy without its L7 owner" >&2
  exit 1
fi
echo "no Cilium object of any zone sends traffic to Cilium's L7 proxy, and every allow-matrix policy names its single L7 owner"
