#!/usr/bin/env bash
# The policy puller's lane to the registry as a zone renders it (egress.cilium: by the registry's name),
# on a throwaway kind cluster with Cilium as the zones have it: no kube-proxy (Cilium replaces it) and
# the cluster DNS pods on 8053 behind the Service's 53. A namespace named argocd gets the namespace
# policies of deployment/argocd/argocd-values.yaml that a puller pod lives under (default deny, the
# lane within the namespace, the DNS lane) and the lane the chart renders for a registry on the kind
# network. Pods carrying the puller's labels, and pods that do not, then ask for one URL each:
#
#   dns-port-missed   the puller's labels  the registry, under a lane whose DNS   must not answer
#                                          rule names 53 only, not the pods' port
#   registry          the puller's labels  the registry, by name, on its port     must answer
#   other-host        the puller's labels  another host, same port                must not answer
#   other-port        the puller's labels  the registry, by name, another port    must not answer
#   not-the-puller    other labels         the registry, by name, on its port     must not answer
#   control-host      no policy (default)  the other host, same port              must answer
#   control-port      no policy (default)  the registry's other port              must answer
#
# The two controls show that what the puller's pod could not reach was there to be reached. The first
# case runs before any lookup of the registry's name has passed Cilium's DNS proxy: with a rule that
# misses the port the DNS pods listen on, the proxy never sees the lookup, Cilium learns no address for
# the name, and the lane opens nothing. It is why the chart's rule names both ports.
#
#   [CILIUM_VERSION=<chart version>] lane-cases.sh <checkout> <out-dir>
#
# Cilium is the chart version the repository pins (scripts/tools/pins.env); CILIUM_VERSION runs the
# cases on another one, a zone's. Writes <out-dir>/transcript.txt, lane.yaml (the lane as rendered and
# applied), lane-dns-53-only.yaml (the first case's), namespace-policies.yaml, policies-in-cluster.txt,
# cilium-config.txt, environment.json and verdict.txt. Exit status: the number of failed cases;
# 125 when the run could not be set up. Its own kubeconfig, in <out-dir>; KEEP=1 leaves the cluster
# and the two registries. Needs docker, kind, kubectl, helm, jq and python3 with PyYAML.
set -uo pipefail

checkout=$(cd "${1:?usage: lane-cases.sh <checkout> <out-dir>}" && pwd)
mkdir -p "${2:?usage: lane-cases.sh <checkout> <out-dir>}"
out=$(cd "$2" && pwd)
# shellcheck source=scripts/tools/pins.env disable=SC1091
. "$checkout/scripts/tools/pins.env"
cilium_version=${CILIUM_VERSION:-$CILIUM_CHART_VERSION}

cluster=ztd-puller-lane
reg=ztd-puller-lane-registry      # the registry: 5000, and its debug listener on 5001 as "another port"
other=ztd-puller-lane-other       # another host on the same network, the same port
# The names the pods use, as a registry on a public host has one: aliases on kind's network, which the
# cluster's DNS resolves through the node's resolver.
reg_host=registry.puller-lane.test
other_host=other.puller-lane.test
ns=argocd
chart=$checkout/deployment/helm/policy-puller
export KUBECONFIG="$out/kubeconfig"
transcript=$out/transcript.txt
: >"$transcript"
say() { echo "$*" | tee -a "$transcript"; }
die() { say "set-up failed: $*"; exit 125; }

for tool in docker kind kubectl helm jq python3; do command -v "$tool" >/dev/null || die "$tool is missing"; done
clusters=$(kind get clusters 2>/dev/null)
if grep -qx "$cluster" <<<"$clusters" || [ -n "$(docker ps -aq -f "name=^($reg|$other)$")" ]; then
  die "refusing to replace an existing cluster ($cluster) or registry ($reg, $other)"
fi
owned=false
# shellcheck disable=SC2329 # run by the trap
cleanup() {
  [ "$owned" = true ] || return 0
  if [ -n "${KEEP:-}" ]; then say "kept: cluster $cluster (KUBECONFIG=$KUBECONFIG), registries $reg and $other"; return; fi
  kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
  docker rm -f "$reg" "$other" >/dev/null 2>&1 || true
  rm -f "$KUBECONFIG"
}
trap cleanup EXIT

say "start: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
say "== kind with Cilium $cilium_version, two registries on its network"
owned=true
kind create cluster --name "$cluster" --image "$KIND_NODE_IMAGE" --wait 0s --config - >"$out/kind-create.txt" 2>&1 <<'EOF' || die "kind create (kind-create.txt)"
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking: {disableDefaultCNI: true, kubeProxyMode: none}
EOF
chmod 600 "$KUBECONFIG"
helm repo add cilium https://helm.cilium.io/ >/dev/null 2>&1 || true
helm repo update cilium >/dev/null 2>&1
# As scripts/verify-atls-gateway/verify.sh installs it, and in place of kube-proxy as on the zones. A
# pod's packets to a Service are translated on their way out of the pod, as on the zones (which run
# without the socket load balancer); the node's own processes keep it, or the API server on kind would
# not reach a webhook.
helm upgrade --install cilium cilium/cilium --version "$cilium_version" -n kube-system \
  --set cni.exclusive=false --set ipam.mode=kubernetes --set image.pullPolicy=IfNotPresent --set operator.replicas=1 \
  --set kubeProxyReplacement=true --set k8sServiceHost="$cluster-control-plane" --set k8sServicePort=6443 \
  --set socketLB.hostNamespaceOnly=true \
  --wait --timeout 10m >"$out/cilium-install.txt" 2>&1 || die "Cilium install (cilium-install.txt)"
kubectl wait --for=condition=Ready nodes --all --timeout=5m >/dev/null || die "the node is not Ready"
kubectl -n kube-system rollout status deployment/coredns --timeout=5m >/dev/null || die "CoreDNS is not ready"
# The cluster DNS pods on 8053 behind the Service's 53, as on the zones: without kube-proxy Cilium
# resolves the Service before the policy is applied, so a policy sees the pods' port.
kubectl -n kube-system get configmap coredns -o json | jq '.data.Corefile |= sub("\\.:53 \\{"; ".:8053 {")' \
  | kubectl apply -f - >/dev/null 2>&1 || die "CoreDNS on 8053 (Corefile)"
kubectl -n kube-system get service kube-dns -o json \
  | jq '(.spec.ports[] | select(.name == "dns" or .name == "dns-tcp") | .targetPort) = 8053' \
  | kubectl apply -f - >/dev/null 2>&1 || die "CoreDNS on 8053 (Service)"
kubectl -n kube-system rollout restart deployment/coredns >/dev/null || die "CoreDNS restart"
kubectl -n kube-system rollout status deployment/coredns --timeout=5m >/dev/null || die "CoreDNS is not ready on 8053"
kubectl -n kube-system get configmap cilium-config -o json \
  | jq -r '.data | to_entries[] | select(.key | test("^(kube-proxy-replacement|bpf-lb-sock|bpf-lb-sock-hostns-only|enable-l7-proxy|routing-mode|enable-policy)$")) | "\(.key)=\(.value)"' \
  >"$out/cilium-config.txt" || die "Cilium's settings"
say "Cilium: $(tr '\n' ' ' <"$out/cilium-config.txt")"
say "cluster DNS: Service $(kubectl -n kube-system get service kube-dns -o jsonpath='{range .spec.ports[?(@.name=="dns")]}{.port} -> pods {.targetPort}{end}'); kube-proxy DaemonSets: $(kubectl -n kube-system get daemonsets -o name | grep -c kube-proxy)"
docker run -d --name "$reg" --network kind --network-alias "$reg_host" -e REGISTRY_HTTP_DEBUG_ADDR=:5001 "$REGISTRY_IMAGE" >/dev/null || die "registry $reg"
docker run -d --name "$other" --network kind --network-alias "$other_host" "$REGISTRY_IMAGE" >/dev/null || die "registry $other"
address() { docker inspect -f '{{(index .NetworkSettings.Networks "kind").IPAddress}}' "$1"; }
[ -n "$(address "$reg")" ] && [ "$(address "$reg")" != "$(address "$other")" ] || die "the two registries have no address of their own"
say "the registry $reg_host (5000, and 5001 as another port); another host $other_host (5000), at another address"

say "== the namespace's policies and the puller's lane"
kubectl create namespace "$ns" >/dev/null || die "namespace $ns"
python3 - "$checkout/deployment/argocd/argocd-values.yaml" "$ns" >"$out/namespace-policies.yaml" <<'PY' || die "the namespace policies of argocd-values.yaml"
import sys, yaml
values, ns = yaml.safe_load(open(sys.argv[1])), sys.argv[2]
want = ["default-deny", "allow-intra-namespace-egress", "allow-dns-egress"]
docs = [o for o in values["extraObjects"] if o.get("kind") == "NetworkPolicy" and o["metadata"]["name"] in want]
assert sorted(o["metadata"]["name"] for o in docs) == sorted(want), "argocd-values.yaml no longer holds the three policies"
for o in docs:
    o["metadata"]["namespace"] = ns
print(yaml.safe_dump_all(docs, sort_keys=False), end="")
PY
kubectl apply -f "$out/namespace-policies.yaml" >/dev/null || die "apply the namespace policies"
# lane FILE [helm flags]: the lane as the chart renders it for this registry.
lane() {
  local file=$1; shift
  helm template policy-puller "$chart" -n "$ns" --set argocd.namespace="$ns" \
    --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 \
    --set-file trust.publicKeys="$checkout/docs/contracts/keys/interim-cosign.pub" \
    --set package.repository="$reg_host:5000/ztd/policy/admission" --set egress.registryPort=5000 --set egress.cilium=true \
    "$@" --show-only templates/networkpolicy.yaml 2>/dev/null >"$file"
}
lane "$out/lane.yaml" || die "the chart does not render the lane"
lane "$out/lane-dns-53-only.yaml" --set 'egress.dns.ports={53}' || die "the chart does not render the lane with one DNS port"
# First the lane whose DNS rule misses the pods' port; the chart's own replaces it before the cases.
kubectl apply -f "$out/lane-dns-53-only.yaml" >/dev/null || die "apply the lane with one DNS port"
kubectl -n "$ns" get networkpolicies,ciliumnetworkpolicies -o name >"$out/policies-in-cluster.txt"
say "$(tr '\n' ' ' <"$out/policies-in-cluster.txt")"
# What the lane names: the registry's name, and no address.
names=$(python3 -c 'import sys, yaml; d = yaml.safe_load(open(sys.argv[1])); print(d["kind"], ",".join(r["matchName"] for e in d["spec"]["egress"] for r in e.get("toFQDNs", [])))' "$out/lane.yaml")
say "the lane: $names; an address in it: $(grep -cE '([0-9]{1,3}\.){3}[0-9]{1,3}' "$out/lane.yaml")"

# The puller's selector labels, as the chart renders them on the lane.
puller_labels=$(python3 -c 'import sys, yaml; d = yaml.safe_load(open(sys.argv[1])); print(",".join(f"{k}={v}" for k, v in d["spec"]["endpointSelector"]["matchLabels"].items()))' "$out/lane.yaml")

failures=0
# probe CASE NAMESPACE LABELS URL WANT: one pod, one request; WANT is "answer" or "no answer".
probe() {
  local name=$1 namespace=$2 labels=$3 url=$4 want=$5 phase="" result code got
  kubectl -n "$namespace" run "lane-$name" --restart=Never --image "$CURL_IMAGE" --labels "$labels" --command -- \
    curl -s -o /dev/null -w '%{http_code} exit=%{exitcode} %{errormsg}' --connect-timeout 10 --max-time 15 "$url" >/dev/null \
    || { say "FAIL  $name: the pod was not created"; failures=$((failures + 1)); return; }
  for _ in $(seq 90); do
    phase=$(kubectl -n "$namespace" get pod "lane-$name" -o jsonpath='{.status.phase}' 2>/dev/null)
    case $phase in Succeeded | Failed) break ;; esac
    sleep 2
  done
  result=$(kubectl -n "$namespace" logs "lane-$name" 2>/dev/null)
  kubectl -n "$namespace" delete pod "lane-$name" --wait=false >/dev/null 2>&1
  code=${result%% *}
  if [ "$code" = 200 ]; then got=answer; else got="no answer"; fi
  case $phase in Succeeded | Failed) ;; *) got="unfinished (pod $phase)" ;; esac
  if [ "$got" = "$want" ]; then
    say "PASS  $name: $want [$labels in $namespace -> $url: ${result:-nothing}]"
  else
    say "FAIL  $name: wanted $want, got $got [$labels in $namespace -> $url: ${result:-nothing}]"
    failures=$((failures + 1))
  fi
}

say "== cases"
probe dns-port-missed "$ns" "$puller_labels" "http://$reg_host:5000/v2/" "no answer"
kubectl apply -f "$out/lane.yaml" >/dev/null || die "apply the lane"
say "the lane's DNS rule now names the ports $(python3 -c 'import sys, yaml; d = yaml.safe_load(open(sys.argv[1])); print(",".join(p["port"] for e in d["spec"]["egress"] for t in e.get("toPorts", []) if "rules" in t for p in t["ports"]))' "$out/lane.yaml")"
probe registry "$ns" "$puller_labels" "http://$reg_host:5000/v2/" "answer"
probe other-host "$ns" "$puller_labels" "http://$other_host:5000/v2/" "no answer"
probe other-port "$ns" "$puller_labels" "http://$reg_host:5001/debug/health" "no answer"
probe not-the-puller "$ns" "app.kubernetes.io/name=not-the-puller" "http://$reg_host:5000/v2/" "no answer"
probe control-host default "app.kubernetes.io/name=control" "http://$other_host:5000/v2/" "answer"
probe control-port default "app.kubernetes.io/name=control" "http://$reg_host:5001/debug/health" "answer"
# Once more after the refusals: the lane still opens the registry.
probe registry-again "$ns" "$puller_labels" "http://$reg_host:5000/v2/" "answer"

jq -n --arg proof policy-puller-registry-lane --arg commit "$(git -C "$checkout" rev-parse HEAD)" \
  --arg tree "$(if [ -z "$(git -C "$checkout" status --porcelain)" ]; then echo clean; else echo modified; fi)" \
  --arg node "$KIND_NODE_IMAGE" --arg cilium "$cilium_version" --arg curl "$CURL_IMAGE" --arg registry "$REGISTRY_IMAGE" \
  --arg kind "$(kind version | awk '{print $2}')" --arg helm "$(helm version --short 2>/dev/null)" \
  --arg kubectl "$(kubectl version --client -o json | jq -r .clientVersion.gitVersion)" --arg host "$(uname -sm)" \
  '{proof: $proof, commit: $commit, tree: $tree, nodeImage: $node, ciliumChart: $cilium, curlImage: $curl, registryImage: $registry,
    kind: $kind, helm: $helm, kubectl: $kubectl, host: $host}' >"$out/environment.json"
say "end: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
if [ "$failures" -eq 0 ]; then say "every case passed"; else say "$failures case(s) failed"; fi
grep -E '^(PASS|FAIL)' "$transcript" >"$out/verdict.txt"
echo "exit status $failures" >>"$out/verdict.txt"
exit "$failures"
