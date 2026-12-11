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
  return 0
}
