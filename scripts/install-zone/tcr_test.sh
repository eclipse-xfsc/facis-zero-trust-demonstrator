#!/usr/bin/env bash
# The installer's step for the zone's TRAIN resolver (install.sh, release ztd-tcr), rendered from the
# zone files as committed and from variants of them:
#   - zone B: ztd-tcr into ztd-mgmt, the resolvers it asks (dns.hosts) read from the cluster DNS
#     Service, the in-cluster TSPA front opened at its pods (egress.endpoints), the six HTTPS names;
#   - zone A: the same without the in-cluster opening (the TSPA is zone B's, reached by its name);
#   - dns.hosts given by the zone file: taken as it is, the cluster is not asked;
#   - the cluster DNS Service unreadable and no dns.hosts: refused, naming the fix, nothing rendered;
#   - tcr.namespace not the management plane's: refused (the lane atls-gateway-to-tcr ends there);
#   - the gateway's train.tcr another origin than the resolver's Service: refused; the same origin on
#     another resolver port (tcr.values.port) accepted;
#   - the CI zone file (tcr.install absent): no ztd-tcr step.
# Both zone files also turn the gateway's train check on, with the resolver's origin.
#
# No cluster: a stub kubectl answers `get service kube-dns` with STUB_DNS_IP (or fails, with
# STUB_DNS_BROKEN) and refuses everything else; helm runs `template` for real. Every input is written
# to a temporary directory.
#
#   scripts/install-zone/tcr_test.sh
#
# Needs helm and python3 with PyYAML. Exit status: the number of failed cases.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
install=$root/scripts/install-zone/install.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

real_helm=$(command -v helm) || { echo 'helm is not on PATH - the cases need it' >&2; exit 1; }
python3 -c 'import yaml' 2>/dev/null || { echo 'python3 needs PyYAML - the cases need it' >&2; exit 1; }

mkdir -p "$work/bin"
cat >"$work/bin/kubectl" <<'SH'
#!/usr/bin/env bash
echo "kubectl $*" >>"$STUB_LOG"
case " $* " in
  *" get service kube-dns "*)
    if [ -n "${STUB_DNS_BROKEN:-}" ]; then
      echo 'Error from server (Forbidden): services "kube-dns" is forbidden' >&2; exit 1
    fi
    printf '%s' "$STUB_DNS_IP"; exit 0 ;;
esac
echo "kubectl stub: refused" >>"$STUB_LOG"
exit 1
SH
cat >"$work/bin/helm" <<SH
#!/usr/bin/env bash
echo "helm \$*" >>"\$STUB_LOG"
[ "\${1:-}" = template ] && exec "$real_helm" "\$@"
exit 1
SH
chmod +x "$work/bin/kubectl" "$work/bin/helm"

zones=$root/deployment/helm/ztd/zones
# variant <out> <zone file> <python statement on z>: a copy of the zone file with one change
variant() {
  python3 - "$2" "$work/$1.yaml" "$3" <<'PY'
import sys, yaml
z = yaml.safe_load(open(sys.argv[1]))
exec(sys.argv[3])
yaml.safe_dump(z, open(sys.argv[2], "w"), sort_keys=False)
PY
}
variant hosts "$zones/zone-a.yaml" 'z["tcr"]["values"]["dns"] = {"hosts": ["192.0.2.53"]}'
variant wrong-ns "$zones/zone-b.yaml" 'z["tcr"]["namespace"] = z["atlsGateway"]["namespace"]'
variant wrong-origin "$zones/zone-a.yaml" 'z["atlsGateway"]["values"]["train"]["tcr"] = "http://tcr.ztd-mgmt.svc.cluster.local:8080"'
variant other-port "$zones/zone-a.yaml" 'z["tcr"]["values"]["port"] = 9087; z["atlsGateway"]["values"]["train"]["tcr"] = "http://tcr.ztd-mgmt.svc.cluster.local:9087"'

# run <case> <zone file> <render arguments...>: the render, its output in $work/<case>.out, the stub
# calls in $work/<case>.calls and the rendered files in $work/<case>/
run() {
  local name=$1 zone=$2
  shift 2
  : >"$work/$name.calls"
  mkdir -p "$work/$name"
  PATH="$work/bin:$PATH" STUB_LOG="$work/$name.calls" STUB_DNS_IP=198.51.100.10 STUB_DNS_BROKEN="${BROKEN:-}" \
    ZONE_VALUES="$zone" KUBE_CONTEXT=stub RENDER_DIR="$work/$name" INSTALL_ZONE_CACHE="$work/cache" \
    "$install" "$@" >"$work/$name.out" 2>&1 || true
}
pass() { echo "PASS  $1"; }
miss() { echo "FAIL  $1 ($2)"; sed 's/^/        /' "$work/$3.out" | tail -8; failures=$((failures + 1)); }
# fact <case> <python expression on v (values) and m (manifest documents)>: true or false
fact() {
  python3 - "$work/$1/ztd-tcr.values.yaml" "$work/$1/ztd-tcr.yaml" "$2" <<'PY'
import sys, yaml
v = yaml.safe_load(open(sys.argv[1]))
m = [d for d in yaml.safe_load_all(open(sys.argv[2])) if d]
print("true" if eval(sys.argv[3]) else "false")
PY
}
# check <case> <description> <python expression>
check() {
  if [ ! -s "$work/$1/ztd-tcr.yaml" ]; then miss "$2" "ztd-tcr not rendered" "$1"
  elif [ "$(fact "$1" "$3")" = true ]; then pass "$2"
  else miss "$2" "the check did not hold: $3" "$1"; fi
}
# refused <case> <description> <text>
refused() {
  if ! grep -qF -- "$3" "$work/$1.out"; then miss "$2" "no refusal with: $3" "$1"
  elif [ -s "$work/$1/ztd-tcr.yaml" ]; then miss "$2" "ztd-tcr was rendered anyway" "$1"
  else pass "$2"; fi
}
egress_names='[r for d in m if d["kind"] == "CiliumNetworkPolicy" for e in d["spec"]["egress"] for r in e.get("toFQDNs", [])]'
endpoints='[e for d in m if d["kind"] == "CiliumNetworkPolicy" for e in d["spec"]["egress"] if "toEndpoints" in e and any("tspa-public" in str(s) for s in e["toEndpoints"])]'
https_hosts='["tspa.facis.cloud", "www.w3.org", "w3id.org", "w3c.github.io", "digitalbazaar.github.io", "identity.foundation"]'

run zone-b "$zones/zone-b.yaml" render ztd-tcr
check zone-b "zone B: ztd-tcr into ztd-mgmt" 'all(d["metadata"].get("namespace") in (None, "ztd-mgmt") for d in m) and any(d["kind"] == "Deployment" and d["metadata"]["name"] == "ztd-tcr" for d in m)'
check zone-b "  resolvers read from the cluster DNS Service" 'v["dns"]["hosts"] == ["198.51.100.10"]'
check zone-b "  the in-cluster TSPA front opened at its pods" "len($endpoints) == 1"
check zone-b "  the six HTTPS names, exactly" "sorted(r['matchName'] for r in $egress_names) == sorted($https_hosts)"
if grep -q 'get service kube-dns' "$work/zone-b.calls" && ! grep -q 'stub: refused' "$work/zone-b.calls"; then
  pass "  the cluster asked for the DNS Service only"
else miss "  the cluster asked for the DNS Service only" "$(tr '\n' ';' <"$work/zone-b.calls")" zone-b; fi

run zone-a "$zones/zone-a.yaml" render ztd-tcr
check zone-a "zone A: ztd-tcr into ztd-mgmt, resolvers from the cluster" 'v["dns"]["hosts"] == ["198.51.100.10"]'
check zone-a "  no in-cluster opening: zone A reaches the TSPA by its name" "len($endpoints) == 0 and 'tspa.facis.cloud' in [r['matchName'] for r in $egress_names]"

run hosts "$work/hosts.yaml" render ztd-tcr
check hosts "dns.hosts given by the zone file: taken as it is" 'v["dns"]["hosts"] == ["192.0.2.53"]'
if grep -q 'kube-dns' "$work/hosts.calls"; then miss "  the cluster is not asked" "it was" hosts; else pass "  the cluster is not asked"; fi

BROKEN=1 run broken "$zones/zone-a.yaml" render ztd-tcr
refused broken "the cluster DNS Service unreadable, no dns.hosts: refused" "tcr.values.dns.hosts is empty and the cluster DNS Service kube-system/kube-dns could not be read from stub"

run wrong-ns "$work/wrong-ns.yaml" render ztd-tcr
refused wrong-ns "tcr.namespace in the data plane: refused" "tcr.namespace (ztd-m3-b) must be the management plane's namespace (ztd-mgmt)"

run wrong-origin "$work/wrong-origin.yaml" render ztd-tcr
refused wrong-origin "the gateway's train.tcr on another port: refused" "but the zone's resolver answers at http://tcr.ztd-mgmt.svc.cluster.local:8087"

run other-port "$work/other-port.yaml" render ztd-tcr
check other-port "the resolver on another port, the gateway asking that port: accepted" 'any(d["kind"] == "Service" and d["spec"]["ports"][0]["port"] == 9087 for d in m)'

run ci "$root/deployment/helm/ztd/ci/values.yaml" plan
if grep -q 'ztd-tcr' "$work/ci.out"; then miss "the CI zone file: no ztd-tcr step" "planned" ci
elif ! grep -q 'ztd-openbao' "$work/ci.out"; then miss "the CI zone file: no ztd-tcr step" "no plan printed" ci
else pass "the CI zone file: no ztd-tcr step"; fi

for z in a b; do
  if python3 - "$zones/zone-$z.yaml" <<'PY'
import sys, yaml
t = yaml.safe_load(open(sys.argv[1]))["atlsGateway"]["values"]["train"]
sys.exit(0 if t == {"enabled": True, "tcr": "http://tcr.ztd-mgmt.svc.cluster.local:8087", "requireDidVerified": True} else 1)
PY
  then pass "zone $z: the gateway's train check is on, asking the zone's resolver"
  else echo "FAIL  zone $z: the gateway's train check is on, asking the zone's resolver"; failures=$((failures + 1)); fi
done

echo "$failures case(s) failed"
exit "$failures"
