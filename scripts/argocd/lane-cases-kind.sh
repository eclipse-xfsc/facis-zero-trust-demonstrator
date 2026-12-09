#!/usr/bin/env bash
# The proof of scripts/argocd/lane-cases.sh, on a throwaway kind cluster with Cilium as a zone has it
# (no kube-proxy, the cluster DNS pods on 8053 behind the Service's 53) and a registry as a zone's is,
# as far as kind can make one: over HTTPS on 443, at a name that resolves to two addresses (two
# registry containers sharing one name on the kind network), with another host beside it on 443. The
# puller's chart is installed for that registry, with a schedule that never fires: the lane and the
# CronJob are there, no puller runs. The cases are then run three times:
#
#   dns-port-missed   the lane's DNS rule names 53 only, not the port the DNS pods listen on
#                     must fail on: dns-ports, registry, every-address
#   as-installed      the lane as the chart renders it by default
#                     must pass, and every-address must find the two addresses
#   another-policy    a second policy opens the other host to the puller's labels
#                     must fail on: other-host
#
# The first and the third show that the cases fail when the lane does not open the registry and when
# the puller's pods reach more than the registry; a run that can only pass shows nothing. The first
# comes first: it needs a cluster where no lookup of the registry's name has passed Cilium's DNS proxy.
#
#   [CILIUM_VERSION=<chart version>] scripts/argocd/lane-cases-kind.sh <out-dir>
#
# Cilium is the chart version the repository pins (scripts/tools/pins.env), checked against its pinned
# digest; CILIUM_VERSION runs another one, a zone's, unchecked. Writes <out-dir>/transcript.txt,
# verdict.txt, cilium-config.txt and one directory per run, as lane-cases.sh writes it. Its own
# kubeconfig, outside <out-dir>; KEEP=1 leaves the cluster and the three registries.
# Exit status: the number of runs that did not end as they must; 125 the proof could not be set up.
# Needs docker, kind, kubectl, helm, jq, curl, openssl, sha256sum and python3 with PyYAML.
set -uo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mkdir -p "${1:?usage: lane-cases-kind.sh <out-dir>}"
out=$(cd "$1" && pwd)
# shellcheck source=scripts/tools/pins.env disable=SC1091
. "$root/scripts/tools/pins.env"
cilium_version=${CILIUM_VERSION:-$CILIUM_CHART_VERSION}

cluster=ztd-lane-cases
reg_host=registry.lane.test       # the registry's name: two containers answer to it
other_host=other.lane.test        # another host, on the same port
containers=("$cluster-registry-1" "$cluster-registry-2" "$cluster-other")
ns=argocd
work=$(mktemp -d)
export KUBECONFIG="$work/kubeconfig"
transcript=$out/transcript.txt
: >"$transcript"
say() { echo "$*" | tee -a "$transcript"; }
die() { say "set-up failed: $*"; exit 125; }

for tool in docker kind kubectl helm jq curl openssl sha256sum python3; do command -v "$tool" >/dev/null || die "$tool is missing"; done
clusters=$(kind get clusters 2>/dev/null)
names=$(IFS='|'; echo "${containers[*]}")
if grep -qx "$cluster" <<<"$clusters" || [ -n "$(docker ps -aq -f "name=^($names)$")" ]; then
  die "refusing to replace an existing cluster ($cluster) or registry (${containers[*]})"
fi
owned=false
# shellcheck disable=SC2329 # run by the EXIT trap
cleanup() {
  if [ "$owned" = true ]; then
    if [ -n "${KEEP:-}" ]; then
      say "kept: cluster $cluster (KUBECONFIG=$KUBECONFIG), registries ${containers[*]}"; return
    fi
    kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
    docker rm -f "${containers[@]}" >/dev/null 2>&1 || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

say "start: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
say "== kind with Cilium $cilium_version as a zone has it"
owned=true
kind create cluster --name "$cluster" --image "$KIND_NODE_IMAGE" --wait 0s --config - >"$work/kind-create.txt" 2>&1 <<'EOF' || { cat "$work/kind-create.txt" >&2; die "kind create"; }
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking: {disableDefaultCNI: true, kubeProxyMode: none}
EOF
chmod 600 "$KUBECONFIG"
# The chart, in place of kube-proxy as on a zone. A pod's packets to a Service are translated on their
# way out of the pod, so a policy sees the port the DNS pods listen on; the node's own processes keep
# the socket load balancer, or the API server would not reach a webhook.
curl -fsSL "https://helm.cilium.io/cilium-${cilium_version}.tgz" -o "$work/cilium.tgz" || die "the Cilium chart $cilium_version"
if [ "$cilium_version" = "$CILIUM_CHART_VERSION" ]; then
  printf '%s  %s\n' "$CILIUM_CHART_SHA256" "$work/cilium.tgz" | sha256sum -c - >/dev/null || die "the Cilium chart is not the pinned one"
else
  say "Cilium $cilium_version is not the pinned chart: its digest is not checked"
fi
helm install cilium "$work/cilium.tgz" -n kube-system --set operator.replicas=1 --set ipam.mode=kubernetes \
  --set cni.exclusive=false --set image.pullPolicy=IfNotPresent \
  --set kubeProxyReplacement=true --set k8sServiceHost="$cluster-control-plane" --set k8sServicePort=6443 \
  --set socketLB.hostNamespaceOnly=true --wait --timeout 10m >"$work/cilium-install.txt" 2>&1 || { cat "$work/cilium-install.txt" >&2; die "Cilium install"; }
kubectl wait --for=condition=Ready node --all --timeout=5m >/dev/null || die "the node is not Ready"
kubectl -n kube-system rollout status deployment/coredns --timeout=5m >/dev/null || die "CoreDNS is not ready"
# The cluster DNS pods on 8053 behind the Service's 53, as on a zone, over UDP and over TCP. The
# Service is replaced, not applied: an apply changes only one of its two ports that share 53.
kubectl -n kube-system get configmap coredns -o json | jq '.data.Corefile |= sub("\\.:53 \\{"; ".:8053 {")' \
  | kubectl apply -f - >/dev/null 2>&1 || die "CoreDNS on 8053 (Corefile)"
kubectl -n kube-system get service kube-dns -o json \
  | jq '(.spec.ports[] | select(.name == "dns" or .name == "dns-tcp") | .targetPort) = 8053' \
  | kubectl replace -f - >/dev/null 2>&1 || die "CoreDNS on 8053 (Service)"
kubectl -n kube-system rollout restart deployment/coredns >/dev/null || die "CoreDNS restart"
kubectl -n kube-system rollout status deployment/coredns --timeout=5m >/dev/null || die "CoreDNS is not ready on 8053"
kubectl -n kube-system get configmap cilium-config -o json \
  | jq -r '.data | to_entries[] | select(.key | test("^(kube-proxy-replacement|bpf-lb-sock|bpf-lb-sock-hostns-only|enable-l7-proxy|routing-mode|enable-policy)$")) | "\(.key)=\(.value)"' \
  >"$out/cilium-config.txt" || die "Cilium's settings"
say "Cilium: $(tr '\n' ' ' <"$out/cilium-config.txt")"
say "cluster DNS: Service $(kubectl -n kube-system get service kube-dns -o json | jq -r '[.spec.ports[] | select(.name | test("^dns")) | "\(.port)/\(.protocol) -> pods \(.targetPort)"] | join(", ")'); kube-proxy DaemonSets: $(kubectl -n kube-system get daemonsets -o name | grep -c kube-proxy)"

say "== a registry over HTTPS on 443 at a name with two addresses, and another host"
# One self-signed certificate for the three: the cases judge the connection, and report that the pod's
# CA bundle does not verify it.
mkdir "$work/certs"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$reg_host" \
  -addext "subjectAltName=DNS:$reg_host,DNS:$other_host" \
  -keyout "$work/certs/tls.key" -out "$work/certs/tls.crt" >/dev/null 2>&1 || die "the test certificate"
chmod 644 "$work/certs/tls.key"
# registry NAME ALIAS: TLS on 443, and the registry's debug listener on 80 as another port.
registry() {
  docker create --name "$1" --network kind --network-alias "$2" \
    -e REGISTRY_HTTP_ADDR=:443 -e REGISTRY_HTTP_TLS_CERTIFICATE=/certs/tls.crt -e REGISTRY_HTTP_TLS_KEY=/certs/tls.key \
    -e REGISTRY_HTTP_DEBUG_ADDR=:80 "$REGISTRY_IMAGE" >/dev/null || return 1
  docker cp "$work/certs" "$1:/certs" >/dev/null && docker start "$1" >/dev/null
}
registry "${containers[0]}" "$reg_host" || die "registry ${containers[0]}"
registry "${containers[1]}" "$reg_host" || die "registry ${containers[1]}"
registry "${containers[2]}" "$other_host" || die "registry ${containers[2]}"
address() { docker inspect -f '{{(index .NetworkSettings.Networks "kind").IPAddress}}' "$1"; }
distinct=$(for c in "${containers[@]}"; do address "$c"; done | sort -u | grep -c .)
[ "$distinct" -eq 3 ] || die "the three registries have $distinct addresses between them"
say "the registry $reg_host: two containers, two addresses (443, and 80 as another port); another host $other_host (443), at a third address"

say "== the namespace's policies and the puller's chart, its DNS rule naming 53 only"
kubectl create namespace "$ns" >/dev/null || die "namespace $ns"
python3 - "$root/deployment/argocd/argocd-values.yaml" "$ns" >"$work/namespace-policies.yaml" <<'PY' || die "the namespace policies of argocd-values.yaml"
import sys, yaml
values, ns = yaml.safe_load(open(sys.argv[1])), sys.argv[2]
want = ["default-deny", "allow-intra-namespace-egress", "allow-dns-egress"]
docs = [o for o in values["extraObjects"] if o.get("kind") == "NetworkPolicy" and o["metadata"]["name"] in want]
assert sorted(o["metadata"]["name"] for o in docs) == sorted(want), "argocd-values.yaml no longer holds the three policies"
for o in docs:
    o["metadata"]["namespace"] = ns
print(yaml.safe_dump_all(docs, sort_keys=False), end="")
PY
kubectl apply -f "$work/namespace-policies.yaml" >/dev/null || die "apply the namespace policies"
# puller [helm flags]: the chart for this registry. The schedule never fires (no 31 February) and the
# image is never pulled: the lane and the CronJob are what the cases read.
puller() {
  helm upgrade --install policy-puller "$root/deployment/helm/policy-puller" -n "$ns" \
    --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 \
    --set-file trust.publicKeys="$root/docs/contracts/keys/interim-cosign.pub" \
    --set package.repository="$reg_host/ztd/policy/admission" --set egress.cilium=true --set schedule='0 0 31 2 *' \
    "$@" >/dev/null
}
puller --set 'egress.dns.ports={53}' || die "the puller's chart with one DNS port"

failures=0
joined() { awk 'NF {printf "%s%s", (n++ ? "," : ""), $0}'; }   # lines, as one comma-separated line
# cases RUN WANT...: lane-cases.sh into <out-dir>/RUN; it must fail on exactly the checks WANT (none:
# it must pass), and its exit status must be their number.
cases() {
  local name=$1 want got status
  shift
  want=$(printf '%s\n' "$@" | sort | joined)
  say "== run $name: must $([ $# -eq 0 ] && echo pass || echo "fail on $want")"
  KUBE_CONTEXT="kind-$cluster" OTHER_HOST=$other_host OTHER_PORT=80 CLUSTER_NAME="kind, Cilium $cilium_version as a zone has it" \
    "$root/scripts/argocd/lane-cases.sh" --no-application --out "$out/$name" >"$work/$name.txt" 2>&1
  status=$?
  sed 's/^/    /' "$work/$name.txt" | tee -a "$transcript"
  got=$(awk '/^FAIL  /{sub(":$", "", $2); print $2}' "$out/$name/verdict.txt" 2>/dev/null | sort | joined)
  if [ "$got" = "$want" ] && [ "$status" -eq $# ]; then
    say "PASS  $name: $([ $# -eq 0 ] && echo 'every check passed' || echo "failed on $got and on nothing else") (exit status $status)"
  else
    say "FAIL  $name: failed on '${got:-nothing}' with exit status $status, wanted '${want:-nothing}' with $#"
    failures=$((failures + 1))
  fi
}

cases dns-port-missed dns-ports registry every-address
puller || die "the puller's chart as it renders by default"
say "the lane's DNS rule now names the ports $(kubectl -n "$ns" get ciliumnetworkpolicy ztd-policy-puller-registry-egress -o json | jq -r '[.spec.egress[] | select(has("toEndpoints")) | .toPorts[].ports[].port] | join(",")')"
cases as-installed
found=$(grep -c 'every-address: the name resolved in the pod to 2 IPv4 address(es)' "$out/as-installed/verdict.txt" 2>/dev/null)
if [ "$found" -eq 1 ]; then say "PASS  two-addresses: the pod found both addresses of the registry's name and connected to each"
else say "FAIL  two-addresses: every-address did not report two addresses"; failures=$((failures + 1)); fi

# A second policy on the puller's labels: Cilium allows the union, so the pods reach the other host.
selector=$(kubectl -n "$ns" get ciliumnetworkpolicy ztd-policy-puller-registry-egress -o json | jq -c '.spec.endpointSelector')
jq -n --arg ns "$ns" --arg host "$other_host" --argjson selector "$selector" \
  '{apiVersion: "cilium.io/v2", kind: "CiliumNetworkPolicy", metadata: {name: "ztd-lane-cases-opens-another-host", namespace: $ns},
    spec: {endpointSelector: $selector, egress: [{toFQDNs: [{matchName: $host}], toPorts: [{ports: [{port: "443", protocol: "TCP"}]}]}]}}' \
  | kubectl apply -f - >/dev/null || die "the second policy"
say "a second policy now opens $other_host 443 to the puller's labels"
cases another-policy other-host
kubectl -n "$ns" delete ciliumnetworkpolicy ztd-lane-cases-opens-another-host >/dev/null || true

say "end: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
if [ "$failures" -eq 0 ]; then say "every run ended as it must"; else say "$failures run(s) did not end as they must"; fi
grep -E '^(PASS|FAIL)  ' "$transcript" >"$out/verdict.txt"
echo "exit status $failures" >>"$out/verdict.txt"
exit "$failures"
