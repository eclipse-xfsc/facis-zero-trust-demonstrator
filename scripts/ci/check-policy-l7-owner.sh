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
#     a value other than sidecar or none;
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
#     render, --manifest) it is reported as a SKIP line, not checked, and does not fail.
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
#   scripts/ci/check-policy-l7-owner.sh --manifest <label> <rendered-file>...
#       check rendered manifests as they stand, named <label> in the report (the test uses it)
#   scripts/ci/check-policy-l7-owner.sh --composition <label> <rendered-file>...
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

# scan <label> <render kind> <file>...: one FAIL line per finding, one OWNER line per allow-matrix
# policy and one SKIP line per upstream not checked on stdout, then a summary line "<n> Cilium objects,
# <m> allow-matrix policies"; exit 1 on a finding. The render kind is composition (a zone's composed
# render: an upstream Service missing from it fails) or rendering (any other: it is a SKIP).
scan() {
  python3 - "$@" <<'PY'
import sys, yaml
label, RENDER, files = sys.argv[1], sys.argv[2], sys.argv[3:]
CILIUM = {"CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy"}
ENVOY = {"CiliumEnvoyConfig", "CiliumClusterwideEnvoyConfig"}
L7 = ("http", "kafka", "l7", "l7proto")
PROXY = ("listener", "serverNames", "terminatingTLS", "originatingTLS")
DIRECTIONS = ("ingress", "egress", "ingressDeny", "egressDeny")
OWNERS = {"sidecar", "none"}
HOPS = {"caller-to-gateway": "sidecar", "gateway-to-peer": "none", "outside-to-entry": "none",
        "entry-to-upstream": "sidecar", "gateway-to-channel": "sidecar", "channel-to-entry": "sidecar"}
OUT_OF_MESH = {"gateway-to-peer", "outside-to-entry"}
cilium = matrix = bad = 0
routes, services = [], []   # (release, name, kind, namespace, annotations, spec); Service documents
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
        if kind in ("NetworkPolicy", "AuthorizationPolicy") and (
                "ztd.facis.io/allow-matrix" in annotations or "ztd.facis.io/pair" in annotations):
            matrix += 1
            row = annotations.get("ztd.facis.io/allow-matrix") or annotations.get("ztd.facis.io/pair")
            owner = annotations.get("ztd.facis.io/l7-owner")
            if owner is None:
                print(f"FAIL {label}: {release} {name}: allow-matrix policy of {row} without the annotation ztd.facis.io/l7-owner")
                bad += 1
            elif owner not in OWNERS:
                print(f"FAIL {label}: {release} {name}: allow-matrix policy of {row} names the L7 owner {owner!r}, not sidecar or none")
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
print(f"{cilium} Cilium objects, {matrix} allow-matrix policies")
sys.exit(1 if bad else 0)
PY
}

# report <label> <render kind> <mode text> <file>...: prints the findings and the upstreams not checked,
# or the owners and a summary line; status of scan
report() {
  local label=$1 render=$2 what=$3 out rc
  shift 3
  out=$(scan "$label" "$render" "$@"); rc=$?
  grep -E '^(FAIL|SKIP)' <<<"$out"
  if [ $rc -eq 0 ]; then
    grep '^OWNER' <<<"$out" | sed 's/^OWNER /  /'
    echo "$label$what: $(tail -1 <<<"$out"), none sends traffic to Cilium's L7 proxy, every allow-matrix policy names its L7 owner"
  fi
  return $rc
}

if [ "${1:-}" = --manifest ] || [ "${1:-}" = --composition ]; then
  [ $# -ge 3 ] || { echo "usage: $0 --manifest|--composition <label> <rendered-file>..." >&2; exit 2; }
  render=rendering; [ "$1" = --manifest ] || render=composition
  label=$2; shift 2
  report "$label" "$render" "" "$@"
  exit $?
fi
case ${1:-} in -*) echo "unknown option: $1" >&2; exit 2;; esac

zones=("$@")
[ ${#zones[@]} -gt 0 ] || mapfile -t zones < <(default_zones "$umbrella")
compositions=()
[ $# -gt 0 ] || mapfile -t compositions < <(composition_zones "$umbrella")

failures=0
for zone in "${zones[@]}"; do
  label=${zone#"$root"/}
  [ -f "$zone" ] || { echo "FAIL $label: no such zone file"; failures=$((failures + 1)); continue; }
  if ! render_zone "$root" "$zone" "$work/$(printf '%s' "$label" | tr '/' '_')"; then
    echo "FAIL $label: $render_error"
    failures=$((failures + 1)); continue
  fi
  report "$label" rendering " (mesh.mode $render_mode, rendered by $render_releases)" "${render_files[@]}" || failures=$((failures + 1))
done
# The composed render of each zone of the attested-channel composition: the releases of the zone with
# the attested gateway and the Connector gateway beside it, checked together (one owner per path).
for zone in ${compositions[@]+"${compositions[@]}"}; do
  label=${zone#"$root"/}
  if ! render_composition "$root" "$zone" "$work/$(printf '%s' "$label" | tr '/' '_')"; then
    echo "FAIL $label: $render_error"
    failures=$((failures + 1)); continue
  fi
  report "$label" composition " (composition, rendered by $render_releases)" "${render_files[@]}" || failures=$((failures + 1))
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
    report "$label" rendering " ($chart)" "$work/$chart.yaml" || failures=$((failures + 1))
  done
done
if [ "$failures" -gt 0 ]; then
  echo "$failures zone file(s) render a Cilium object that sends traffic to Cilium's L7 proxy, or an allow-matrix policy without its L7 owner" >&2
  exit 1
fi
echo "no Cilium object of any zone sends traffic to Cilium's L7 proxy, and every allow-matrix policy names its single L7 owner"
