# shellcheck shell=bash
# The render path shared by the policy checks (check-policy-addresses.sh, check-policy-l7-owner.sh):
# the zone files a check covers by default, and one zone rendered the way the zone installs it. Sourced,
# never run; needs helm, python3 with PyYAML, and what scripts/install-zone/install.sh needs.
#
#   default_zones <umbrella>      prints every shipped zone file under <umbrella>/zones/ (the example
#                                 excepted) and the CI zone file <umbrella>/ci/values.yaml, one per line
#   render_zone <root> <zone> <dir>
#                                 renders <zone> the way scripts/install-zone/install.sh installs it: the
#                                 umbrella into <dir>/ztd.yaml and, by the zone's mesh.mode (absent counts
#                                 as sidecar, the umbrella's default), the mesh releases through the
#                                 installer's render with the zone facts into <dir>/mesh/: zone-policy and
#                                 ztd-openbao in sidecar mode, zone-policy in ambient mode (the demonstrator
#                                 cluster, zones/ionos.yaml: no SPIRE, no OpenBao, ADR-0018); a zone without
#                                 a mesh (ci/demonstrator-values.yaml, mesh.mode none) is the umbrella alone.
#                                 One zone file has a render overlay, named here (and, for the CI
#                                 steps and tests that render it, in their own commands):
#                                 <umbrella>/zones/ionos.yaml with <umbrella>/ci/ionos.overlay.yaml (the facts
#                                 kept out of the repository, as documentation-range addresses), rendered
#                                 on top as helm -f and as the installer's ZONE_OVERLAY. The overlay may
#                                 set only the keys scripts/install-zone/overlay-keys.py allows
#                                 (overlay_keys runs it, and so does the installer), so the mesh mode
#                                 and every other choice is the zone file's own. Sets render_files (the rendered files), render_releases
#                                 (their names, comma-separated), render_mode, render_overlay (the
#                                 overlay used, or empty) and render_values (the umbrella's values.yaml
#                                 with the zone file and the overlay deep-merged on top, lists replaced,
#                                 as the installer merges them: the zone facts the checks read); on a
#                                 failure sets render_error (one line) and returns 1.
#                                 In sidecar mode, a zone that sets guard.install also renders release
#                                 ztd-guard (deployment/helm/guard, from its guard.values), and one that sets
#                                 estserver, cmcd or atlsGateway .install renders that release, into <dir>/mesh/.
#   composition_zones <umbrella>  prints the composition's CI zones, <umbrella>/ci/composition/zone-<x>.yaml,
#                                 one per line
#   composition_releases <zone>   prints one line "<chart> <release> <file>" per release beside <zone>
#                                 (<zone> a composition zone file): <zone without .yaml>.<chart>.<release>.yaml
#                                 is rendered from deployment/helm/<chart>, and the two-part
#                                 <zone without .yaml>.<release>.yaml from deployment/helm/connector-gateway.
#                                 The charts are those of this repository, wherever <zone> lies.
#                                 A sibling naming a chart directory that does not exist prints
#                                 "FAIL <file>: ..." instead; every caller stops on a FAIL line (read
#                                 through mapfile < <(...), the function's status is lost).
#   render_composition <root> <zone> <dir>
#                                 the composed render of one zone of the attested-channel composition
#                                 (docs/atls-gateway.md, "Interface for the routing"): <zone> layered on
#                                 <umbrella>/ci/values.yaml, rendered as render_zone does (the attested
#                                 gateway included), plus each release beside it (composition_releases:
#                                 the Connector gateway, and the Participant behind the entry) rendered
#                                 into atlsGateway.namespace as <dir>/mesh/<release>.yaml. Sets the same
#                                 variables as render_zone.
#   overlay_keys <overlay>        non-zero, naming them on stderr, when the overlay sets a key outside
#                                 those scripts/install-zone/overlay-keys.py allows (or is not one YAML
#                                 document, or holds a dotted key)
#   merge_values <out> <file>...  deep-merges the files in order into <out> (dicts merged, lists replaced)

# The keys a render overlay may set are held once, in scripts/install-zone/overlay-keys.py, which the
# installer runs on its ZONE_OVERLAY too.
RENDER_ZONES_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

overlay_keys() {
  python3 "$RENDER_ZONES_ROOT/scripts/install-zone/overlay-keys.py" "$1"
}

merge_values() {
  python3 - "$@" <<'PY'
import sys, yaml
def merge(base, top):
    if isinstance(base, dict) and isinstance(top, dict):
        out = dict(base)
        for k, v in top.items():
            out[k] = merge(base[k], v) if k in base else v
        return out
    return top
doc = {}
for f in sys.argv[2:]:
    doc = merge(doc, yaml.safe_load(open(f)) or {})
yaml.safe_dump(doc, open(sys.argv[1], "w"), sort_keys=False)
PY
}

default_zones() {
  local z
  for z in "$1"/zones/*.yaml; do
    case $(basename "$z") in *.example.yaml) continue;; esac
    printf '%s\n' "$z"
  done
  printf '%s\n' "$1/ci/values.yaml"
}

render_zone() {
  local root=$1 zone=$2 dir=$3 umbrella=$1/deployment/helm/ztd overlay releases
  render_files=(); render_releases=""; render_mode=""; render_error=""; render_overlay=""; render_values=""
  mkdir -p "$dir"
  if [ "$(realpath -m -- "$zone")" = "$(realpath -m -- "$umbrella/zones/ionos.yaml")" ]; then
    overlay=$umbrella/ci/ionos.overlay.yaml
    [ -f "$overlay" ] || { render_error="the render overlay ${overlay#"$root"/} is missing"; return 1; }
    if ! render_error=$(overlay_keys "$overlay" 2>&1); then render_error=$(tail -1 <<<"$render_error"); return 1; fi
    render_overlay=$overlay
  fi
  render_values=$dir/values.yaml
  if ! merge_values "$render_values" "$umbrella/values.yaml" "$zone" ${render_overlay:+"$render_overlay"} 2>"$dir/values.err"; then
    render_error="the zone file cannot be read: $(tail -1 "$dir/values.err")"
    return 1
  fi
  if ! helm template ztd "$umbrella" -n ztd-system -f "$zone" ${render_overlay:+-f "$render_overlay"} \
      >"$dir/ztd.yaml" 2>"$dir/ztd.err"; then
    render_error="the umbrella does not render: $(grep -v '^$' "$dir/ztd.err" | head -3 | tr '\n' ' ')"
    return 1
  fi
  render_files=("$dir/ztd.yaml"); render_releases=ztd
  # The zone file's own mode (an overlay cannot set it), as the installer reads it.
  render_mode=$(python3 -c 'import sys,yaml
print(((yaml.safe_load(open(sys.argv[1])) or {}).get("mesh") or {}).get("mode") or "sidecar")' "$zone")
  case $render_mode in
    sidecar) releases=(zone-policy ztd-openbao) ;;
    ambient) releases=(zone-policy) ;;
    *) return 0 ;;
  esac
  if ! ZONE_VALUES=$zone ZONE_OVERLAY=$render_overlay RENDER_DIR=$dir/mesh \
      "$root/scripts/install-zone/install.sh" render "${releases[@]}" >"$dir/mesh.log" 2>&1; then
    render_error="$(printf '%s' "${releases[*]}" | sed 's/ / or /') does not render: $(grep -v '^$' "$dir/mesh.log" | tail -3 | tr '\n' ' ')"
    return 1
  fi
  local r
  for r in "${releases[@]}"; do render_files+=("$dir/mesh/$r.yaml"); render_releases="$render_releases, $r"; done
  if [ "$render_mode" = sidecar ]; then
    if [ "$(python3 -c 'import sys,yaml
z = yaml.safe_load(open(sys.argv[1])) or {}
print((z.get("guard") or {}).get("install") is True)' "$zone")" = True ]; then
      if ! ZONE_VALUES=$zone RENDER_DIR=$dir/mesh "$root/scripts/install-zone/install.sh" render ztd-guard >"$dir/guard.log" 2>&1; then
        render_error="ztd-guard does not render: $(grep -v '^$' "$dir/guard.log" | tail -3 | tr '\n' ' ')"
        return 1
      fi
      render_files+=("$dir/mesh/ztd-guard.yaml"); render_releases+=", ztd-guard"
    fi
    local block release
    for block in estserver:ztd-estserver cmcd:ztd-cmcd atlsGateway:ztd-atls-gateway; do
      release=${block#*:}
      if [ "$(python3 -c 'import sys,yaml
z = yaml.safe_load(open(sys.argv[1])) or {}
print((z.get(sys.argv[2]) or {}).get("install") is True)' "$zone" "${block%%:*}")" = True ]; then
        if ! ZONE_VALUES=$zone RENDER_DIR=$dir/mesh "$root/scripts/install-zone/install.sh" render "$release" >"$dir/$release.log" 2>&1; then
          render_error="$release does not render: $(grep -v '^$' "$dir/$release.log" | tail -3 | tr '\n' ' ')"
          return 1
        fi
        render_files+=("$dir/mesh/$release.yaml"); render_releases+=", $release"
      fi
    done
  fi
  return 0
}

composition_zones() {
  local z
  for z in "$1"/ci/composition/zone-*.yaml; do
    case $(basename "$z") in zone-*.*.yaml) continue;; esac
    [ -f "$z" ] && printf '%s\n' "$z"
  done
}

# The charts of composition_releases: deployment/helm of the repository holding this file, wherever the
# zone file lies.
render_zones_charts=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../deployment/helm" && pwd)
composition_releases() {
  local zone=$1 helm_dir=$render_zones_charts f rest chart release
  for f in "${zone%.yaml}".*.yaml; do
    [ -f "$f" ] || continue
    rest=$(basename "${f%.yaml}"); rest=${rest#*.}
    case $rest in
      *.*) chart=${rest%%.*}; release=${rest#*.} ;;
      *) chart=connector-gateway; release=$rest ;;
    esac
    if [ ! -f "$helm_dir/$chart/Chart.yaml" ]; then
      printf 'FAIL %s: names the chart %s, but deployment/helm/%s does not exist\n' "$f" "$chart" "$chart"
      continue
    fi
    printf '%s %s %s\n' "$chart" "$release" "$f"
  done
}

render_composition() {
  local root=$1 zone=$2 dir=$3 ns f release chart line releases
  mkdir -p "$dir"
  if ! python3 - "$root/deployment/helm/ztd/ci/values.yaml" "$zone" "$dir/zone.yaml" <<'PY'; then
import sys, yaml
def merge(base, top):
    if isinstance(base, dict) and isinstance(top, dict):
        return {**base, **{k: merge(base[k], v) if k in base else v for k, v in top.items()}}
    return top
base, top = (yaml.safe_load(open(f)) or {} for f in sys.argv[1:3])
yaml.safe_dump(merge(base, top), open(sys.argv[3], "w"), sort_keys=False)
PY
    render_files=(); render_releases=""; render_mode=""
    render_error="the composition zone cannot be layered on the CI zone file"; return 1
  fi
  render_zone "$root" "$dir/zone.yaml" "$dir" || return 1
  ns=$(python3 -c 'import sys,yaml
print(((yaml.safe_load(open(sys.argv[1])) or {}).get("atlsGateway") or {}).get("namespace") or "")' "$dir/zone.yaml")
  [ -n "$ns" ] || { render_error="the composition zone sets no atlsGateway.namespace"; return 1; }
  mapfile -t releases < <(composition_releases "$zone")
  for line in ${releases[@]+"${releases[@]}"}; do
    case $line in FAIL\ *) render_error=${line#FAIL }; return 1;; esac
  done
  for line in ${releases[@]+"${releases[@]}"}; do
    read -r chart release f <<<"$line"
    if ! helm template "$release" "$root/deployment/helm/$chart" -n "$ns" -f "$f" >"$dir/mesh/$release.yaml" 2>"$dir/$release.err"; then
      render_error="$release does not render: $(grep -v '^$' "$dir/$release.err" | head -3 | tr '\n' ' ')"
      return 1
    fi
    render_files+=("$dir/mesh/$release.yaml"); render_releases+=", $release"
  done
  return 0
}
