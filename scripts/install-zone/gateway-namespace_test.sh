#!/usr/bin/env bash
# The installer's namespace precondition (install.sh, run_namespaces): before it changes the cluster,
# every namespace the run's releases write into must exist, or be a Namespace of the umbrella rendered
# in the same run. Zone B's file names ztd-m3-b as atlsGateway.namespace, which the umbrella writes the
# attested gateway's lanes into whatever atlsGateway.install says, and no chart or installer creates it
# (the zone's operator does; the kind proof creates a stand-in). With ztd-m3-b missing:
#   - install ztd, atlsGateway.install false: stops, naming ztd-m3-b and the release, no kubectl create;
#   - install ztd ztd-atls-gateway, atlsGateway.install true: stops the same way;
#   - install ztd-atls-gateway with a stale $RENDER_DIR/ztd.yaml that holds the Namespace: still stops
#     (only the umbrella rendered in this run counts).
# With ztd-m3-b existing, install ztd passes the check and reaches `kubectl create namespace ztd-system`;
# so does a fresh cluster with the CI zone file, whose umbrella creates every namespace but its own.
# The two namespaces the installer creates itself, ztd-system and gatekeeper-system, are both created
# before the first release: install ztd gatekeeper on a fresh cluster with zone A's file and
# admission.install true creates both before helm's first change; with only ztd wanted,
# gatekeeper-system is not created. A namespace name in the umbrella's rendering that is not a DNS
# label (a glob, a leading "-") stops the run before it reaches kubectl.
# A demonstrator zone whose backends namespace is missing passes the check: its umbrella
# (ztd-demonstrator) renders it, and the run creates the umbrella's own namespace, ztd-system, as it
# does for the participant umbrella ztd. Each namespace is looked up once per run; a lookup that fails
# for another reason than NotFound (no permission, a timeout) stops the run with kubectl's error, not
# as a missing namespace.
#
# No cluster: stub kubectl and helm on PATH. The stub kubectl answers version, config view, get
# namespace (the names in STUB_NAMESPACES exist; one in STUB_BROKEN fails with a connection error),
# get crd (cert-manager is there) and create namespace (logged, succeeds); it logs every other call and
# exits non-zero, so the run stops at its first change to a release. The stub helm logs every call,
# answers `list` with no release, and passes `template` and `plugin` to the real helm (the plugin goes
# into the run's own HELM_PLUGINS); with STUB_EXTRA_NS it adds an object in that namespace to the
# umbrella's rendering. Every input is written to a temporary directory.
#
#   scripts/install-zone/gateway-namespace_test.sh
#
# Needs helm, jq, curl and python3 with PyYAML. Exit status: the number of failed cases.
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
args=()
while [ $# -gt 0 ]; do
  case $1 in
    --context|-n|--namespace) shift 2 ;;
    --context=*|--request-timeout=*|--minify|--flatten|-o|name) shift ;;
    *) args+=("$1"); shift ;;
  esac
done
case "${args[0]:-} ${args[1]:-}" in
  "version "*) exit 0 ;;
  "config view") echo "apiVersion: v1"; exit 0 ;;
  "get namespace")
    for n in ${STUB_BROKEN:-}; do
      [ "$n" = "${args[2]:-}" ] && { echo "Unable to connect to the server: dial tcp 192.0.2.1:6443: i/o timeout" >&2; exit 1; }
    done
    for n in ${STUB_NAMESPACES:-}; do [ "$n" = "${args[2]:-}" ] && exit 0; done
    echo "Error from server (NotFound): namespaces \"${args[2]:-}\" not found" >&2; exit 1 ;;
  "get crd") exit 0 ;;
  "create namespace") echo "namespace/${args[2]:-} created"; exit 0 ;;
esac
echo "kubectl stub: refused" >>"$STUB_LOG"
exit 1
SH
cat >"$work/bin/helm" <<SH
#!/usr/bin/env bash
echo "helm \$*" >>"\$STUB_LOG"
[ "\${1:-} \${2:-}" = "list -n" ] && { echo '[]'; exit 0; }
if [ "\${1:-} \${2:-}" = "template ztd" ] && [ -n "\${STUB_EXTRA_NS:-}" ]; then
  "$real_helm" "\$@" || exit
  printf -- '---\\napiVersion: v1\\nkind: ConfigMap\\nmetadata:\\n  name: extra\\n  namespace: "%s"\\n' "\$STUB_EXTRA_NS"
  exit 0
fi
# the admission release's post-renderer, installed into the run's own HELM_PLUGINS (admission_helm_home)
[ "\${1:-}" = plugin ] && exec "$real_helm" "\$@"
[ "\${1:-}" = template ] && exec "$real_helm" "\$@"
exit 1
SH
chmod +x "$work/bin/kubectl" "$work/bin/helm"

# Zone B's file as committed (atlsGateway.install false, namespace ztd-m3-b), and with the attested
# gateway installed (the composition's render-only values for it).
zone_b=$root/deployment/helm/ztd/zones/zone-b.yaml
python3 - "$zone_b" "$root/deployment/helm/ztd/ci/composition/zone-b.yaml" "$work/zone-b-gateway.yaml" <<'PY'
import sys, yaml
zone = yaml.safe_load(open(sys.argv[1]))
composed = yaml.safe_load(open(sys.argv[2]))
zone["atlsGateway"] = {**composed["atlsGateway"], "namespace": "ztd-m3-b", "install": True}
yaml.safe_dump(zone, open(sys.argv[3], "w"), sort_keys=False)
PY
# Zone A's file with the admission release (it pins the provider by digest, which the release needs).
python3 - "$root/deployment/helm/ztd/zones/zone-a.yaml" "$work/zone-a-admission.yaml" <<'PY'
import sys, yaml
zone = yaml.safe_load(open(sys.argv[1]))
zone.setdefault("admission", {})["install"] = True
yaml.safe_dump(zone, open(sys.argv[2], "w"), sort_keys=False)
PY

# run <case> <zone file> <existing namespaces> <RENDER_DIR or ''> <install arguments...>: the install,
# its output in $work/<case>.out and the stub calls in $work/<case>.calls
run() {
  local name=$1 zone=$2 namespaces=$3 render_dir=$4
  shift 4
  : >"$work/$name.calls"
  PATH="$work/bin:$PATH" STUB_LOG="$work/$name.calls" STUB_NAMESPACES="$namespaces" STUB_BROKEN="${BROKEN:-}" ZONE_VALUES="$zone" \
    KUBE_CONTEXT=stub RENDER_DIR="$render_dir" INSTALL_ZONE_CACHE="$work/cache" \
    "$install" install "$@" >"$work/$name.out" 2>&1 || true
}
pass() { echo "PASS  $1"; }
miss() { echo "FAIL  $1 ($2)"; sed 's/^/        /' "$work/$3.out" | tail -8; failures=$((failures + 1)); }
# stopped <case> <description> <release>: the run stopped on ztd-m3-b, naming <release>, and changed nothing
stopped() {
  local want="namespace ztd-m3-b (release $3) does not exist and the umbrella does not create it; the zone's operator creates it (docs/environments/osc.md); nothing was changed"
  if ! grep -qF -- "$want" "$work/$1.out"; then miss "$2" "no refusal naming ztd-m3-b and release $3" "$1"
  elif grep -qE ' (create|apply|delete|label|annotate|patch|replace)( |$)' "$work/$1.calls"; then miss "$2" "kubectl changed the cluster: $(grep -E ' (create|apply)' "$work/$1.calls" | head -1)" "$1"
  elif grep -qE '^helm (upgrade|install|uninstall)' "$work/$1.calls"; then miss "$2" "helm changed the cluster" "$1"
  else pass "$2"; fi
}

run off "$zone_b" "" "" ztd
stopped off "install ztd, atlsGateway.install false, ztd-m3-b missing: stops before any change" ztd

run on "$work/zone-b-gateway.yaml" "" "" ztd ztd-atls-gateway
stopped on "install ztd ztd-atls-gateway, atlsGateway.install true, ztd-m3-b missing: stops before any change" ztd

mkdir -p "$work/stale"
printf 'apiVersion: v1\nkind: Namespace\nmetadata:\n  name: ztd-m3-b\n' >"$work/stale/ztd.yaml"
run stale "$work/zone-b-gateway.yaml" "" "$work/stale" ztd-atls-gateway
stopped stale "install ztd-atls-gateway with a stale rendering of the umbrella holding the Namespace: still stops" ztd-atls-gateway

run present "$zone_b" "ztd-m3-b" "" ztd
if grep -q 'does not exist and the umbrella does not create it' "$work/present.out"; then
  miss "ztd-m3-b existing: the check passes" "refused" present
elif ! grep -q ' create namespace ztd-system' "$work/present.calls"; then
  miss "ztd-m3-b existing: the check passes" "the run did not reach kubectl create namespace ztd-system" present
else pass "ztd-m3-b existing: the check passes and the run reaches kubectl create namespace ztd-system"; fi
# ztd-m3-b written by two releases of the run, the umbrella (the gateway's lanes) and the attested
# gateway: it is looked up once, as is every namespace.
run whole "$work/zone-b-gateway.yaml" "ztd-m3-b" "" ztd ztd-atls-gateway
repeated=$({ sed '/ create /q' "$work/whole.calls" | grep -oE 'get namespace [^ ]+' || true; } | sort | uniq -d | tr '\n' ' ')
if [ -n "$repeated" ]; then miss "a namespace two releases write into is looked up once" "looked up more than once: $repeated" whole
elif ! grep -q 'get namespace ztd-m3-b' "$work/whole.calls"; then miss "a namespace two releases write into is looked up once" "the run did not reach the check" whole
else pass "a namespace two releases write into is looked up once"; fi

BROKEN=ztd-m3-b run broken "$zone_b" "" "" ztd
want="cannot look up namespace ztd-m3-b (release ztd): Unable to connect to the server: dial tcp 192.0.2.1:6443: i/o timeout; nothing was changed"
if ! grep -qF -- "$want" "$work/broken.out"; then miss "a lookup that fails for another reason stops with kubectl's error" "no error naming the lookup" broken
elif grep -q 'does not exist' "$work/broken.out"; then miss "a lookup that fails for another reason stops with kubectl's error" "reported as missing" broken
elif grep -qE ' (create|apply|delete)( |$)' "$work/broken.calls"; then miss "a lookup that fails for another reason stops with kubectl's error" "kubectl changed the cluster" broken
else pass "a lookup that fails for another reason (a timeout) stops with kubectl's error, not as a missing namespace"; fi

run fresh "$root/deployment/helm/ztd/ci/values.yaml" "" "" ztd
if grep -q 'does not exist and the umbrella does not create it' "$work/fresh.out"; then
  miss "a fresh cluster: the umbrella creates every namespace but its own, the check passes" "refused" fresh
elif ! grep -q ' create namespace ztd-system' "$work/fresh.calls"; then
  miss "a fresh cluster: the umbrella creates every namespace but its own, the check passes" "the run did not reach kubectl create namespace ztd-system" fresh
else pass "a fresh cluster (the CI zone, no namespace yet): the check passes and the run creates ztd-system"; fi

# before <case> <first> <second>: <first> is logged, and before <second> when <second> is logged at all
before() { awk -v a="$2" -v b="$3" 'index($0, a) && !x { x = NR } index($0, b) && !y { y = NR } END { exit !(x && (!y || x < y)) }' "$work/$1.calls"; }
# install ztd gatekeeper: the umbrella and the admission release (no upstream chart to fetch).
run admission "$work/zone-a-admission.yaml" "" "" ztd gatekeeper
if grep -q 'does not exist and the umbrella does not create it' "$work/admission.out"; then
  miss "a fresh cluster with the admission release: both namespaces are created" "refused" admission
elif ! grep -q ' create namespace ztd-system' "$work/admission.calls" || ! grep -q ' create namespace gatekeeper-system' "$work/admission.calls"; then
  miss "a fresh cluster with the admission release: both namespaces are created" "not both created: $(grep -o 'create namespace [^ ]*' "$work/admission.calls" | tr '\n' ' ')" admission
elif ! before admission ' create namespace gatekeeper-system' 'helm upgrade' || ! before admission ' create namespace ztd-system' 'helm upgrade'; then
  miss "a fresh cluster with the admission release: both namespaces are created" "a namespace is created after the first release" admission
else pass "a fresh cluster with the admission release: ztd-system and gatekeeper-system are both created before the first release"; fi
run admission-ztd "$work/zone-a-admission.yaml" "" "" ztd
if ! grep -q ' create namespace ztd-system' "$work/admission-ztd.calls"; then
  miss "install ztd with the admission release in the zone: only ztd-system is created" "ztd-system not created" admission-ztd
elif grep -q ' create namespace gatekeeper-system' "$work/admission-ztd.calls"; then
  miss "install ztd with the admission release in the zone: only ztd-system is created" "gatekeeper-system created although gatekeeper is not wanted" admission-ztd
else pass "install ztd with the admission release in the zone: ztd-system is created, gatekeeper-system is not"; fi

# A namespace in the umbrella's rendering that is not a DNS label (the stub helm adds an object in it):
# a glob, with files of matching names in the working directory, and a name that kubectl would read as a
# flag. Each is taken literally and stops the run before it reaches kubectl.
n=0
for bad in 'ztd-m3-*' '-A'; do
  n=$((n + 1)); case_=bad$n
  (cd "$work" && touch ztd-m3-a ztd-m3-b && STUB_EXTRA_NS=$bad run "$case_" "$root/deployment/helm/ztd/ci/values.yaml" "" "" ztd)
  what="a namespace '$bad' in the umbrella's rendering stops the run before kubectl"
  if ! grep -qF -- "namespace '$bad' (release ztd) is not a DNS label; nothing was changed" "$work/$case_.out"; then
    miss "$what" "no refusal naming $bad" "$case_"
  elif grep -qE -- 'get namespace (ztd-m3-|-A)' "$work/$case_.calls"; then
    miss "$what" "the name reached kubectl: $(grep -oE -- 'get namespace (ztd-m3-|-A)[^ ]*' "$work/$case_.calls" | head -1)" "$case_"
  elif grep -qE ' create ' "$work/$case_.calls"; then miss "$what" "kubectl changed the cluster" "$case_"
  else pass "$what"; fi
done

run demonstrator "$root/deployment/helm/ztd/ci/demonstrator-values.yaml" "" "" ztd-demonstrator
if grep -q 'does not exist and the umbrella does not create it' "$work/demonstrator.out"; then
  miss "a demonstrator zone whose backends namespace is missing passes the check" "refused" demonstrator
elif ! grep -q ' create namespace ztd-system' "$work/demonstrator.calls"; then
  miss "a demonstrator zone whose backends namespace is missing passes the check" "the run did not reach kubectl create namespace ztd-system" demonstrator
else pass "a demonstrator zone whose backends namespace (ztd-observability) is missing passes the check: its umbrella renders it, and the run creates ztd-system"; fi

exit "$failures"
