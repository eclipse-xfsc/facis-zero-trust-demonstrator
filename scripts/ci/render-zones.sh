# shellcheck shell=bash
# The render path shared by the policy checks (check-policy-addresses.sh, check-policy-l7-owner.sh):
# the zone files a check covers by default, and one zone rendered the way the zone installs it. Sourced,
# never run; needs helm, python3 with PyYAML, and what scripts/install-zone/install.sh needs.
#
#   default_zones <umbrella>      prints every shipped zone file under <umbrella>/zones/ (the example
#                                 excepted) and the CI zone file <umbrella>/ci/values.yaml, one per line
#   render_zone <root> <zone> <dir>
#                                 renders the umbrella with <zone> into <dir>/ztd.yaml and, when the
#                                 zone's mesh.mode is sidecar (absent counts as sidecar, the umbrella's
#                                 default), zone-policy and ztd-openbao through the installer's render with
#                                 the zone facts into <dir>/mesh/. Sets render_files (the rendered files),
#                                 render_releases (their names, comma-separated) and render_mode; on a
#                                 failure sets render_error (one line) and returns 1. A zone without a mesh
#                                 (ionos.yaml, mesh.mode none) is rendered through the umbrella alone; the
#                                 installer refuses any other mode before it renders. A zone that sets
#                                 guard.install also renders release ztd-guard (deployment/helm/guard,
#                                 from its guard.values) into <dir>/mesh/.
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

default_zones() {
  local z
  for z in "$1"/zones/*.yaml; do
    case $(basename "$z") in *.example.yaml) continue;; esac
    printf '%s\n' "$z"
  done
  printf '%s\n' "$1/ci/values.yaml"
}

render_zone() {
  local root=$1 zone=$2 dir=$3 umbrella=$1/deployment/helm/ztd
  render_files=(); render_releases=""; render_mode=""; render_error=""
  mkdir -p "$dir"
  if ! helm template ztd "$umbrella" -n ztd-system -f "$zone" >"$dir/ztd.yaml" 2>"$dir/ztd.err"; then
    render_error="the umbrella does not render: $(grep -v '^$' "$dir/ztd.err" | head -3 | tr '\n' ' ')"
    return 1
  fi
  render_files=("$dir/ztd.yaml"); render_releases=ztd
  render_mode=$(python3 -c 'import sys,yaml
z = yaml.safe_load(open(sys.argv[1])) or {}
print((z.get("mesh") or {}).get("mode") or "sidecar")' "$zone")
  if [ "$render_mode" = sidecar ]; then
    if ! ZONE_VALUES=$zone RENDER_DIR=$dir/mesh "$root/scripts/install-zone/install.sh" render zone-policy ztd-openbao \
        >"$dir/mesh.log" 2>&1; then
      render_error="zone-policy or ztd-openbao does not render: $(grep -v '^$' "$dir/mesh.log" | tail -3 | tr '\n' ' ')"
      return 1
    fi
    render_files+=("$dir/mesh/zone-policy.yaml" "$dir/mesh/ztd-openbao.yaml"); render_releases="ztd, zone-policy, ztd-openbao"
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
    for block in cmcd:ztd-cmcd atlsGateway:ztd-atls-gateway; do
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
