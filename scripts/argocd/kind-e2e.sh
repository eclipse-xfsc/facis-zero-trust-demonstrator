#!/usr/bin/env bash
# The admission reconciler end to end in a throwaway kind cluster: Gatekeeper (pinned chart,
# gatekeeper-values.yaml, the webhook-scope post-renderer, as scripts/admission/install.sh installs it;
# no provider, the policy is applied, not exercised), then Argo CD handed the admission policy of a Git
# revision by scripts/argocd/install.sh, which proves every Application Synced and Healthy, the zone's
# repository prefix in the allowed-repositories constraint and the sync status in the metrics. Then the
# catalogue in the cluster is compared with the checkout, a hand-edited constraint is put back
# (scripts/argocd/drift-check.sh), and a change on the parent is reverted too.
#
# Then the policy package (ZT-12): the catalogue is published to a registry on the kind network with
# the release scripts and an ephemeral key, the zone is re-installed to read the package through the
# puller (deployment/helm/policy-puller), and every child reads it by digest with the same content;
# a tampered package published to the channel tag with another key is refused and changes nothing, a
# release published with the trusted key reaches the cluster, the channel tag moved back to the older
# release is refused as a rollback, a registry that cannot be reached changes nothing, a re-install
# that leaves the package out is refused with nothing changed, and the zone re-installed with
# BACK_TO_GIT=1 reads Git again with nothing of the package left.
#
#   BIN=<dir with kind kubectl oras cosign and the Gatekeeper and Argo CD charts> REPO_URL=<git url> REVISION=<ref> \
#   [CNI=cilium [LANE_CASES_OUT=<dir>]] scripts/argocd/kind-e2e.sh
#
# REPO_URL and REVISION are what the cluster's Argo CD fetches; the checkout must be that revision, or
# the comparison is meaningless. Give REVISION as the full commit, as CI does: an abbreviated one is
# fetched all the same, but Argo CD then reports the revision now in full, now as given, and the last
# step wants it in full. Needs docker and helm. KEEP=1 leaves the cluster for inspection.
#
# The cluster's CNI decides the form of the two lanes the installer writes for a destination outside
# the cluster. By default it is kind's own, which selects by address: the API server and the registry
# by their addresses (KUBE_API_CIDRS, POLICY_REGISTRY_CIDRS). CNI=cilium runs the same proof on Cilium
# as a zone has it - in place of kube-proxy, with the cluster DNS pods on 8053 behind the Service's
# 53 - and the installer is given CILIUM=1, as on a zone: the API server as an entity, the registry by
# its name. In both, pods carrying the puller's labels then show what the puller's lane holds: the
# registry answers, another host on the same network and port does not - on Cilium from the pod's
# first request, on kind's CNI once it holds the pod, a moment after the pod starts. With
# LANE_CASES_OUT, on Cilium, the cases a zone is given (scripts/argocd/lane-cases.sh) are run here as
# one more check, once the puller has read the first release: their record goes to that directory.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env
: "${REPO_URL:?set REPO_URL}" "${REVISION:?set REVISION}"
bin="$(cd "${BIN:-.tools/bin}" && pwd)"
export PATH="$bin:$PATH"

cluster=ztd-gitops
trust_repository=registry.ztd.test/zone-e2e   # a prefix the files in Git do not name, so the patch is visible
reg_name=ztd-gitops-registry
other_name=ztd-gitops-other     # another host on the kind network, same port: the puller's lane must not reach it
reg="$reg_name:5000"            # the registry's name inside the kind network, in every reference the cluster sees
host_reg=127.0.0.1:5002         # the same registry from this machine, for uploads
policy_repo=ztd/policy/admission
# The publish runs in a container on the kind network, so the signature names the registry as the
# cluster does: the puller checks the signature's reference against the repository it verifies.
toolbox=golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb
cni="${CNI:-kind}"
case "$cni" in kind | cilium) ;; *) echo "CNI is kind (the default) or cilium, not '$cni'" >&2; exit 2 ;; esac
work="$(mktemp -d)"
export KUBECONFIG="$work/kubeconfig"
# The webhook-scope post-renderer is a Helm plugin; it lives in this run's own Helm directory.
export HELM_DATA_HOME="$work/helm" HELM_PLUGINS="$work/helm/plugins"

cleanup() {
  if [ -n "${KEEP:-}" ]; then
    echo "kept: cluster $cluster, registry $reg_name, KUBECONFIG=$KUBECONFIG"
    return
  fi
  kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
  docker rm -f "$reg_name" "$other_name" >/dev/null 2>&1 || true
  # The publishing container writes $work as root; hand it back so the runner user can remove it.
  docker run --rm -v "$work:/w" "$toolbox" chown -R "$(id -u):$(id -g)" /w >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

failures=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; failures=$((failures + 1)); }
step() { echo; echo "== $*"; }

step "Cluster and registry"
# The nodes reach the registry by name over plain http, for the puller image.
if [ "$cni" = cilium ]; then
  # No CNI and no kube-proxy from kind: the node is Ready only once Cilium runs.
  networking='networking: {disableDefaultCNI: true, kubeProxyMode: none}' node_wait=0s
else
  networking='' node_wait=180s
fi
kind create cluster --name "$cluster" --image "$KIND_NODE_IMAGE" --wait "$node_wait" --config - <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
$networking
containerdConfigPatches:
  - |-
    [plugins."io.containerd.grpc.v1.cri".registry]
      config_path = "/etc/containerd/certs.d"
EOF
if [ "$cni" = cilium ]; then
  # The pinned chart, in place of kube-proxy as on a zone. A pod's packets to a Service are translated
  # on their way out of the pod, as on a zone, so a policy sees the port the DNS pods listen on; the
  # node's own processes keep the socket load balancer, or the API server would not reach a webhook.
  curl -fsSL "https://helm.cilium.io/cilium-${CILIUM_CHART_VERSION}.tgz" -o "$work/cilium.tgz"
  printf '%s  %s\n' "$CILIUM_CHART_SHA256" "$work/cilium.tgz" | sha256sum -c - >/dev/null
  helm install cilium "$work/cilium.tgz" -n kube-system --set operator.replicas=1 --set ipam.mode=kubernetes \
    --set cni.exclusive=false --set image.pullPolicy=IfNotPresent \
    --set kubeProxyReplacement=true --set k8sServiceHost="$cluster-control-plane" --set k8sServicePort=6443 \
    --set socketLB.hostNamespaceOnly=true --wait --timeout 10m >/dev/null
  kubectl wait --for=condition=Ready node --all --timeout=180s >/dev/null
  kubectl -n kube-system rollout status deployment/coredns --timeout=5m >/dev/null
  # The cluster DNS pods on 8053 behind the Service's 53, as on a zone, over UDP and over TCP. The
  # Service is replaced, not applied: an apply changes only one of its two ports that share 53.
  kubectl -n kube-system get configmap coredns -o json | jq '.data.Corefile |= sub("\\.:53 \\{"; ".:8053 {")' \
    | kubectl apply -f - >/dev/null 2>&1
  kubectl -n kube-system get service kube-dns -o json \
    | jq '(.spec.ports[] | select(.name == "dns" or .name == "dns-tcp") | .targetPort) = 8053' | kubectl replace -f - >/dev/null 2>&1
  kubectl -n kube-system rollout restart deployment/coredns >/dev/null
  kubectl -n kube-system rollout status deployment/coredns --timeout=5m >/dev/null
  echo "Cilium $CILIUM_CHART_VERSION in place of kube-proxy; cluster DNS: Service $(kubectl -n kube-system get service kube-dns -o json | jq -r '[.spec.ports[] | select(.name | test("^dns")) | "\(.port)/\(.protocol) -> pods \(.targetPort)"] | join(", ")')"
fi
docker rm -f "$reg_name" "$other_name" >/dev/null 2>&1 || true
docker run -d --name "$reg_name" --network kind -p "$host_reg:5000" "$REGISTRY_IMAGE" >/dev/null
docker run -d --name "$other_name" --network kind "$REGISTRY_IMAGE" >/dev/null
# The registry's address on the kind network: on kind's CNI the puller's lane names it, since that CNI
# selects a destination outside the cluster by address only.
reg_ip=$(docker inspect -f '{{(index .NetworkSettings.Networks "kind").IPAddress}}' "$reg_name")
for node in $(kind get nodes --name "$cluster"); do
  docker exec "$node" mkdir -p "/etc/containerd/certs.d/$reg"
  printf '[host."http://%s"]\n' "$reg" | docker exec -i "$node" cp /dev/stdin "/etc/containerd/certs.d/$reg/hosts.toml"
done

step "Gatekeeper"
helm plugin install deployment/admission/webhook-scope >/dev/null
helm upgrade --install gatekeeper "$bin/gatekeeper-$GATEKEEPER_CHART_VERSION.tgz" -n gatekeeper-system --create-namespace \
  -f deployment/admission/gatekeeper-values.yaml --set replicas=1 \
  --set image.release="${GATEKEEPER_IMAGE#*:}" \
  --set preInstall.crdRepository.image.repository="${GATEKEEPER_CRDS_IMAGE%%:*}" \
  --set preInstall.crdRepository.image.tag="${GATEKEEPER_CRDS_IMAGE#*:}" \
  --set postInstall.labelNamespace.image.tag="${GATEKEEPER_CRDS_IMAGE#*:}" \
  --set postUpgrade.labelNamespace.image.tag="${GATEKEEPER_CRDS_IMAGE#*:}" \
  --set postInstall.probeWebhook.enabled=false --post-renderer ztd-webhook-scope --wait --timeout 8m >/dev/null
echo "gatekeeper deployed"

step "Argo CD's images, pulled into the node"
# The images by their pinned references (tag and digest), pulled by the node's containerd before the
# install, with retries: a registry that throttles an anonymous pull (the redis image's public ECR,
# shared by every CI runner's address) otherwise leaves the pod in kubelet's image back-off past the
# install's timeout. The charts pull IfNotPresent, so the install uses these.
for image in "$ARGOCD_IMAGE" "$ARGOCD_REDIS_IMAGE"; do
  for attempt in 1 2 3 4 5; do
    if docker exec "$cluster-control-plane" crictl pull "$image" >/dev/null 2>"$work/pull.err"; then
      echo "pulled $image"; break
    fi
    if [ "$attempt" = 5 ]; then cat "$work/pull.err" >&2; echo "could not pull $image after $attempt attempts" >&2; exit 1; fi
    echo "pull of $image failed (attempt $attempt), retrying: $(tail -1 "$work/pull.err")"
    sleep $((attempt * 10))
  done
done

step "Argo CD and the admission policy of $REVISION"
if [ "$cni" = cilium ]; then
  # Cilium selects the API server as an entity, never by address: the installer's form for a zone.
  api_lane=(CILIUM=1)
else
  # kind's CNI enforces NetworkPolicy and selects the API server by address: the lane goes to the
  # endpoint of the kubernetes Service (the node, port 6443) and to the Service address.
  api_cidrs=$(kubectl get endpointslices -n default -l kubernetes.io/service-name=kubernetes -o jsonpath='{.items[*].endpoints[*].addresses[*]}' | tr ' ' '\n' | sed 's|$|/32|' | paste -sd,)
  api_cidrs="$api_cidrs,$(kubectl get service kubernetes -o jsonpath='{.spec.clusterIP}')/32"
  api_lane=(KUBE_API_CIDRS="$api_cidrs")
fi
install_env=(BIN="$bin" TRUST_REPOSITORY="$trust_repository" REPO_URL="$REPO_URL" REVISION="$REVISION" "${api_lane[@]}")
if ! env "${install_env[@]}" scripts/argocd/install.sh; then
  # The install failed: the pods of the namespace, their events and their containers' last lines, so
  # the job's log names the cause.
  kubectl -n argocd get pods -o wide || true
  kubectl -n argocd get events --sort-by=.lastTimestamp | tail -40 || true
  for pod in $(kubectl -n argocd get pods -o name 2>/dev/null); do
    echo "--- $pod"; kubectl -n argocd logs "$pod" --all-containers --tail=20 2>&1 || true
  done
  exit 1
fi

# The spec of every object in a file, as the server would store it (a server dry-run applies the
# defaults the API fills in, legacySchema on a ConstraintTemplate among them), against the spec of the
# live object. What Argo CD adds to the metadata (its tracking annotation) is not a difference, so
# kubectl diff is not the comparison. jq -s takes both forms kubectl prints, one object or a List.
specs() { jq -S -s '[.[] | (if .kind == "List" then .items[] else . end) | {kind, namespace: .metadata.namespace, name: .metadata.name, spec}]'; }
same_spec() { # file [jq filter applied to both sides]
  local want have
  want=$(kubectl apply --dry-run=server -o json -f "$1" | specs | jq -S "${2:-.}")
  have=$(kubectl get -o json -f "$1" | specs | jq -S "${2:-.}")
  [ "$want" = "$have" ] || { diff <(echo "$want") <(echo "$have") || true; return 1; }
}
catalogue_is() { # dir: the catalogue in the cluster equals this directory, the zone's prefix aside
  local dir=$1 f
  for f in "$dir"/templates/ "$dir"/exemptions.yaml "$dir"/constraints/image-digest.yaml "$dir"/constraints/naming.yaml "$dir"/constraints/verified-images.yaml; do
    if same_spec "$f"; then pass "$f equal in the cluster"; else fail "$f differs in the cluster"; fi
  done
  # The one zone fact: equal once the prefix is taken out of both sides, and the live prefix is the zone's.
  if same_spec "$dir"/constraints/allowed-repositories.yaml 'del(.[].spec.parameters.repositories)' \
    && [ "$(kubectl get k8sztdallowedrepositories ztd-allowed-repositories -o jsonpath='{.spec.parameters.repositories}')" = "[\"$trust_repository\"]" ]; then
    pass "allowed-repositories carries the zone's prefix $trust_repository and nothing else differs"
  else
    fail "allowed-repositories does not carry the zone's prefix, or differs beyond it"
  fi
}

step "The catalogue in the cluster is the checkout"
catalogue_is deployment/admission

step "A hand-edited constraint is put back"
if scripts/argocd/drift-check.sh; then pass "drift check"; else fail "drift check"; fi

step "A hand-edited child Application is put back"
# The parent manages the children: a sync policy removed from one by hand comes back.
kubectl -n argocd patch application admission-templates --type json -p '[{"op":"remove","path":"/spec/syncPolicy/automated"}]' >/dev/null
restored=
for _ in $(seq 180); do
  if [ "$(kubectl -n argocd get application admission-templates -o jsonpath='{.spec.syncPolicy.automated.selfHeal}')" = "true" ]; then restored=1; break; fi
  sleep 1
done
if [ -n "$restored" ]; then pass "admission-templates sync policy put back by the parent"; else fail "admission-templates sync policy not put back within 180s"; fi

step "Policy package: publish the catalogue to the registry (release scripts, ephemeral keys, on the kind network)"
mkdir -p "$work/key" "$work/other-key" "$work/pkg"
(cd "$work/key" && COSIGN_PASSWORD= cosign generate-key-pair >/dev/null 2>&1)
(cd "$work/other-key" && COSIGN_PASSWORD= cosign generate-key-pair >/dev/null 2>&1)
scripts/supplychain/policy-package.sh deployment/admission "$work/pkg/a.tar.gz" >/dev/null
# A later release: the naming constraint admits one more prefix. Published with the trusted key.
cp -r deployment/admission "$work/release-b"
sed -i 's/\^ztd-/^(ztd|zone)-/' "$work/release-b/constraints/naming.yaml"
scripts/supplychain/policy-package.sh "$work/release-b" "$work/pkg/b.tar.gz" >/dev/null
# Tampered: the naming constraint opened to any name, published to the channel tag with another key.
cp -r deployment/admission "$work/tampered"
sed -i 's/\^ztd-/^any-/' "$work/tampered/constraints/naming.yaml"
scripts/supplychain/policy-package.sh "$work/tampered" "$work/pkg/t.tar.gz" >/dev/null
publish() { # package key-dir version created -> the digest on stdout, "failed" (and the log) otherwise
  if docker run --rm --network kind -v "$work:/w" -v "$bin:/tools:ro" -v "$root:/src:ro" \
    -e COSIGN_PASSWORD= -e PLAIN_HTTP=true -e CHANNEL=main -e ORAS=/tools/oras -e COSIGN=/tools/cosign \
    -e COSIGN_KEY="/w/$2/cosign.key" -e PUBLIC_KEY="/w/$2/cosign.pub" -e CREATED="$4" \
    "$toolbox" bash /src/scripts/supplychain/policy-publish.sh "/w/pkg/$1" "$reg/$policy_repo" "$3" e2e >"$work/publish.log" 2>&1; then
    tail -n1 "$work/publish.log" | sed 's/.*@//'
  else
    cat "$work/publish.log" >&2
    echo failed
  fi
}
digest_a=$(publish a.tar.gz key 0.0.0-a 2020-02-02T02:02:02Z)
case "$digest_a" in sha256:*) pass "release A published and signed: $digest_a" ;; *) fail "release A not published"; exit 1 ;; esac

step "Puller image"
docker build -q --platform linux/amd64 -f deployment/docker/policy-puller/Dockerfile -t "$host_reg/ztd/policy-puller:e2e" . >/dev/null
docker push -q "$host_reg/ztd/policy-puller:e2e" >/dev/null
puller_digest=$(curl -fsSI -H "Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json" \
  "http://$host_reg/v2/ztd/policy-puller/manifests/e2e" | tr -d '\r' | awk 'tolower($1)=="docker-content-digest:"{print $2}')
echo "$reg/ztd/policy-puller@$puller_digest"

step "The zone re-installed to read the package (scripts/argocd/install.sh with POLICY_REPOSITORY)"
# The installer runs the puller once and proves every child reads oci://$reg/$policy_repo at the digest.
package_env=("${install_env[@]}" POLICY_REPOSITORY="$reg/$policy_repo" PULLER_IMAGE="$reg/ztd/policy-puller@$puller_digest"
  TRUST_KEY="$work/key/cosign.pub" PLAIN_HTTP_REGISTRY="$reg")
# The puller's lane: under Cilium the installer takes the registry's name from POLICY_REPOSITORY; on
# kind's CNI it needs the registry's address.
[ "$cni" = cilium ] || package_env+=(POLICY_REGISTRY_CIDRS="$reg_ip/32")
env "${package_env[@]}" scripts/argocd/install.sh
pinned() { kubectl -n argocd get application ztd-admission -o jsonpath='{.metadata.annotations.facis\.ztd/policy-digest}'; }
refused() { kubectl -n argocd get application ztd-admission -o jsonpath='{.metadata.annotations.facis\.ztd/policy-refused}'; }
if [ "$(pinned)" = "$digest_a" ]; then pass "the parent follows release A"; else fail "the parent follows '$(pinned)', not $digest_a"; fi
# The lane the puller read release A through, as it is in the cluster.
if [ "$cni" = cilium ]; then
  # By name: one rule to the registry's name on the registry's port, the other the pod's DNS to the
  # cluster DNS pods through Cilium's DNS proxy; any other rule, and any address, is named.
  lane=$(kubectl -n argocd get ciliumnetworkpolicy ztd-policy-puller-registry-egress -o json | jq -r '
    [(.spec.egress[] |
        if .toFQDNs then "\([.toFQDNs[] | .matchName // "pattern \(.matchPattern)"] | join(",")) \([.toPorts[].ports[] | "\(.port)/\(.protocol)"] | join(","))"
        elif .toEndpoints and ([.toPorts[] | has("rules")] | all) then empty
        else "another destination (\(keys | join(",")))" end),
      (.spec | [.. | strings | select(test("^[0-9]{1,3}(\\.[0-9]{1,3}){3}"))] | map("an address: \(.)") | .[])] | join("; ")')
  if [ "$lane" = "$reg_name 5000/TCP" ]; then pass "the puller's lane goes to the registry's name and port only, and holds no address"; else fail "the puller's lane is '$lane', not $reg_name 5000/TCP"; fi
else
  # By address: the registry's address on the registry's port, in one rule, and no other destination.
  lane=$(kubectl -n argocd get networkpolicy ztd-policy-puller-registry-egress -o jsonpath='{.spec.egress[*].to[*].ipBlock.cidr} {.spec.egress[*].ports[*].port}/{.spec.egress[*].ports[*].protocol}')
  if [ "$lane" = "$reg_ip/32 5000/TCP" ]; then pass "the puller's lane goes to the registry's address and port only"; else fail "the puller's lane is '$lane', not $reg_ip/32 5000/TCP"; fi
fi
catalogue_is deployment/admission

step "The puller's lane reaches the registry and no other host"
# Pods carrying the puller's labels, in its namespace, ask the registry and then another host on the
# same network and port; a pod outside the namespace's policies shows that the other host was there
# to be reached. Each pod asks eight times, a second apart: the HTTP status, 000 when nothing
# answered within 2 s. kind's CNI starts to hold a pod a moment after the pod starts - the first
# request of a new pod passes whatever the policies say - so there the verdict is on what the lane
# holds once it does, the last three answers. Cilium holds a pod from its start: every answer counts.
asks() { # name namespace labels url -> the eight answers, in order
  local phase=
  kubectl -n "$2" run "$1" --restart=Never --image "$CURL_IMAGE" --labels "$3" --command -- sh -c \
    'for i in 1 2 3 4 5 6 7 8; do curl -s -o /dev/null -w "%{http_code} " --connect-timeout 2 --max-time 3 "$0"; sleep 1; done' "$4" >/dev/null || return 0
  for _ in $(seq 90); do
    phase=$(kubectl -n "$2" get pod "$1" -o jsonpath='{.status.phase}' 2>/dev/null) || true
    case "$phase" in Succeeded | Failed) break ;; esac
    sleep 2
  done
  kubectl -n "$2" logs "$1" 2>/dev/null | sed 's/ *$//' || true
  kubectl -n "$2" delete pod "$1" --wait=false >/dev/null 2>&1 || true
}
all_are() { # want answers...: eight answers, and those that count are all want
  local want=$1 answer; shift
  [ "$#" -eq 8 ] || return 1
  [ "$cni" = cilium ] || shift 5
  for answer in "$@"; do [ "$answer" = "$want" ] || return 1; done
}
if [ "$cni" = cilium ]; then counted="every answer counts"; else counted="the last three count"; fi
puller_labels=$(kubectl -n argocd get cronjob ztd-policy-puller -o json | jq -r '.spec.jobTemplate.spec.template.metadata.labels | to_entries | map("\(.key)=\(.value)") | join(",")')
answers=$(asks lane-registry argocd "$puller_labels" "http://$reg/v2/")
# shellcheck disable=SC2086 # the answers, one word each
if all_are 200 $answers; then pass "a pod with the puller's labels ($puller_labels) reaches the registry: $answers ($counted)"; else fail "a pod with the puller's labels ($puller_labels) does not reach the registry: '$answers' ($counted)"; fi
answers=$(asks lane-other-host argocd "$puller_labels" "http://$other_name:5000/v2/")
# shellcheck disable=SC2086
if all_are 000 $answers; then pass "a pod with the puller's labels does not reach another host on the registry's port: $answers ($counted)"; else fail "a pod with the puller's labels reaches another host on the registry's port: '$answers' ($counted)"; fi
answers=$(asks lane-control default "app.kubernetes.io/name=lane-control" "http://$other_name:5000/v2/")
# shellcheck disable=SC2086
if all_are 200 $answers; then pass "the other host answers a pod outside the namespace: $answers ($counted)"; else fail "the other host does not answer a pod outside the namespace: '$answers' ($counted)"; fi
# With LANE_CASES_OUT on Cilium: the cases a zone is given (scripts/argocd/lane-cases.sh), against this
# cluster, where the puller itself has just read release A through the lane. One more check, and the
# cases' record in that directory.
if [ "$cni" = cilium ] && [ -n "${LANE_CASES_OUT:-}" ]; then
  if KUBE_CONTEXT="kind-$cluster" OTHER_HOST="$other_name" PLAIN_HTTP=1 CLUSTER_NAME="the Argo CD kind proof, Cilium $CILIUM_CHART_VERSION as a zone has it" \
    scripts/argocd/lane-cases.sh --out "$LANE_CASES_OUT" >"$work/lane-cases.txt" 2>&1; then
    pass "the lane cases a zone is given pass on this cluster, the puller's own read of the registry among them ($(grep -c '^PASS' "$LANE_CASES_OUT/verdict.txt") checks)"
  else
    fail "the lane cases a zone is given: $(grep -E '^(FAIL|set-up failed|lane-cases)' "$work/lane-cases.txt" | tr '\n' ' ')"
  fi
fi

# One run of the puller, now: 0 when it applied or confirmed a package, 1 when it refused or could not.
run_puller() {
  local job="ztd-policy-puller-e2e-$RANDOM" state
  kubectl -n argocd create job --from=cronjob/ztd-policy-puller "$job" >/dev/null
  for _ in $(seq 90); do
    state=$(kubectl -n argocd get job "$job" -o jsonpath='{.status.succeeded}/{.status.failed}')
    case "$state" in
      1/*) kubectl -n argocd logs "job/$job"; kubectl -n argocd delete job "$job" >/dev/null; return 0 ;;
      */1) kubectl -n argocd logs "job/$job"; kubectl -n argocd delete job "$job" >/dev/null; return 1 ;;
    esac
    sleep 2
  done
  echo "job $job did not finish"
  return 1
}
children_at() { # digest: every child reads the package at this digest, Synced and Healthy
  local app
  for app in admission-templates admission-exemptions admission-constraints; do
    for _ in $(seq 60); do
      [ "$(kubectl -n argocd get application "$app" -o jsonpath='{.spec.source.repoURL}@{.status.sync.revision} {.status.sync.status}/{.status.health.status}')" = "oci://$reg/$policy_repo@$1 Synced/Healthy" ] && break
      sleep 3
    done
    [ "$(kubectl -n argocd get application "$app" -o jsonpath='{.spec.source.repoURL}@{.status.sync.revision} {.status.sync.status}/{.status.health.status}')" = "oci://$reg/$policy_repo@$1 Synced/Healthy" ] || return 1
  done
}
naming_pattern() { kubectl get k8sztdnaming ztd-naming -o jsonpath='{.spec.parameters.pattern}'; }
pattern_a=$(naming_pattern)
pattern_b="${pattern_a/^ztd-/^(ztd|zone)-}"   # release B's, as the sed above made it

step "A tampered package at the channel tag is refused"
digest_t=$(publish t.tar.gz other-key 0.0.0-t 2020-04-04T04:04:04Z)
case "$digest_t" in sha256:*) ;; *) fail "the tampered package was not published"; exit 1 ;; esac
if run_puller; then fail "the puller accepted the tampered package"; else pass "the puller refused the tampered package"; fi
if [ "$(pinned)" = "$digest_a" ] && children_at "$digest_a"; then pass "the zone still reads release A"; else fail "the zone moved from release A: parent at '$(pinned)'"; fi
case "$(refused)" in *unsigned*) pass "the refusal is on the Application: $(refused)" ;; *) fail "no refusal recorded on the Application: '$(refused)'" ;; esac
if kubectl -n argocd get events --field-selector reason=PolicyPackageRefused -o name | grep -q .; then pass "a PolicyPackageRefused event was recorded"; else fail "no PolicyPackageRefused event"; fi
if [ "$(naming_pattern)" = "$pattern_a" ]; then pass "the naming constraint is unchanged"; else fail "the naming constraint changed to $(naming_pattern)"; fi

step "A release published with the trusted key reaches the cluster"
digest_b=$(publish b.tar.gz key 0.0.0-b 2020-03-03T03:03:03Z)
case "$digest_b" in sha256:*) ;; *) fail "release B was not published"; exit 1 ;; esac
if run_puller; then pass "the puller applied release B"; else fail "the puller did not apply release B"; fi
if [ "$(pinned)" = "$digest_b" ] && children_at "$digest_b"; then pass "every child reads release B"; else fail "the children do not read release B: parent at '$(pinned)'"; fi
if [ "$(naming_pattern)" = "$pattern_b" ]; then pass "the naming constraint in the cluster is release B's"; else fail "the naming constraint is $(naming_pattern), not release B's"; fi
[ -z "$(refused)" ] && pass "the refusal was cleared by the success" || fail "the refusal annotation is still '$(refused)'"
catalogue_is "$work/release-b"

step "The channel tag moved back to the older release is refused as a rollback"
oras tag --plain-http "$host_reg/$policy_repo@$digest_a" main >/dev/null
if run_puller; then fail "the puller accepted the rollback"; else pass "the puller refused the rollback"; fi
case "$(refused)" in *rollback*) pass "the refusal names the rollback" ;; *) fail "the refusal is '$(refused)', not a rollback" ;; esac
if [ "$(pinned)" = "$digest_b" ] && children_at "$digest_b"; then pass "the zone still reads release B"; else fail "the zone moved from release B"; fi

step "A registry that cannot be reached changes nothing"
docker stop "$reg_name" >/dev/null
if run_puller; then fail "the puller succeeded without a registry"; else pass "the puller reported the registry unavailable"; fi
docker start "$reg_name" >/dev/null
case "$(refused)" in *registry*) pass "the unavailability is on the Application: $(refused)" ;; *) fail "the unavailability is not recorded: '$(refused)'" ;; esac
if [ "$(pinned)" = "$digest_b" ] && [ "$(naming_pattern)" = "$pattern_b" ]; then pass "the zone still holds release B"; else fail "the zone changed without a registry"; fi

step "A re-install that leaves POLICY_REPOSITORY out does not send the zone back to Git"
# What a re-run made for another setting looks like: the inputs of the first install and nothing of
# the package. The installer refuses it before it changes anything, and the zone still holds
# release B through the puller.
refusal=$(env "${install_env[@]}" scripts/argocd/install.sh 2>&1) && code=0 || code=$?
if [ "$code" -eq 2 ] && grep -q 'BACK_TO_GIT=1' <<<"$refusal"; then pass "the installer refused the run and named BACK_TO_GIT=1 (exit 2)"; else fail "the installer did not refuse the run: exit $code: $(tail -n 2 <<<"$refusal" | tr '\n' ' ')"; fi
kept=$(kubectl -n argocd get cronjob/ztd-policy-puller secret/ztd-policy-package --ignore-not-found -o name 2>/dev/null | wc -l | tr -d ' ')
if helm status policy-puller -n argocd >/dev/null 2>&1 && [ "$kept" = 2 ]; then pass "the puller release, its CronJob and the repository Secret are still there"; else fail "the refused run removed something of the package ($kept of 2 objects left)"; fi
if [ "$(pinned)" = "$digest_b" ] && [ "$(naming_pattern)" = "$pattern_b" ]; then pass "the zone still holds release B"; else fail "the refused run changed what the zone holds: '$(pinned)'"; fi
# The two inputs contradict each other: refused with the other input checks, before anything runs.
refusal=$(env "${package_env[@]}" BACK_TO_GIT=1 scripts/argocd/install.sh 2>&1) && code=0 || code=$?
if [ "$code" -eq 2 ] && grep -q 'does not go with POLICY_REPOSITORY' <<<"$refusal"; then pass "BACK_TO_GIT together with POLICY_REPOSITORY is refused (exit 2)"; else fail "BACK_TO_GIT with POLICY_REPOSITORY was not refused: exit $code: $(tail -n 2 <<<"$refusal" | tr '\n' ' ')"; fi

step "The zone sent back to Git (scripts/argocd/install.sh with BACK_TO_GIT=1, without POLICY_REPOSITORY)"
# The installer without the package and with the stated intent: the puller, the repository and its
# lane go, the parent is re-applied without package values, and the run finishes only once every
# child reads Git again. The cluster then holds the checkout's catalogue: release B's naming
# pattern went with the package.
env "${install_env[@]}" BACK_TO_GIT=1 scripts/argocd/install.sh
if helm status policy-puller -n argocd >/dev/null 2>&1; then fail "the puller release is still installed"; else pass "the puller release is gone"; fi
left=$(kubectl -n argocd get cronjob/ztd-policy-puller secret/ztd-policy-package networkpolicy/allow-policy-registry-egress --ignore-not-found -o name 2>/dev/null)
if [ -z "$left" ]; then pass "the CronJob, the repository Secret and the registry lane are gone"; else fail "left behind by the re-install: $(echo "$left" | paste -sd' ')"; fi
if [ -z "$(kubectl -n argocd get application ztd-admission -o jsonpath='{.spec.source.helm.valuesObject.package}')" ]; then pass "the parent carries no package values"; else fail "the parent still carries package values"; fi
# A child on Git: the repository URL the zone was installed with, synced at a commit, not a digest.
for app in admission-templates admission-exemptions admission-constraints; do
  source=$(kubectl -n argocd get application "$app" -o jsonpath='{.spec.source.repoURL}@{.status.sync.revision} {.status.sync.status}/{.status.health.status}')
  if [[ $source =~ ^"$REPO_URL"@[0-9a-f]{40}" Synced/Healthy"$ ]]; then pass "$app reads Git again: $source"; else fail "$app does not read Git: $source"; fi
done
if [ "$(naming_pattern)" = "$pattern_a" ]; then pass "the naming constraint is the checkout's again: release B went with the package"; else fail "the naming constraint is $(naming_pattern), not the checkout's"; fi
catalogue_is deployment/admission

echo
if [ "$failures" -ne 0 ]; then echo "$failures check(s) failed"; exit 1; fi
echo "every check passed"
