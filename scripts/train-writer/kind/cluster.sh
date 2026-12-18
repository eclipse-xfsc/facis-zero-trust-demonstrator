# shellcheck shell=bash
# Sourced by the train-writer's kind proofs: the disposable cluster they share. The user's default
# kubeconfig is not touched; the cluster's is .dev/train-writer/<cluster>.kubeconfig. KIND_CLUSTER names
# another cluster; a proof deletes only a cluster it created itself, and none with KEEP_CLUSTER=1.
kind_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
kind_cluster=${KIND_CLUSTER:-ztd-train-writer}
kind_node_image="kindest/node:v1.35.5@sha256:ce977ae6d65918d0b58a5f8b5e940429c2ce42fa3a5619ec2bbc60b949c0ac95"
export KUBECONFIG="$kind_root/.dev/train-writer/$kind_cluster.kubeconfig"
kind_created=0

cluster_up() {
  mkdir -p "$(dirname "$KUBECONFIG")"
  chmod 700 "$(dirname "$KUBECONFIG")"
  if kind get clusters | grep -qx "$kind_cluster"; then
    kind export kubeconfig --name "$kind_cluster" >/dev/null
  else
    kind create cluster --name "$kind_cluster" --image "$kind_node_image" --wait 120s ${KIND_CONFIG:+--config "$KIND_CONFIG"}
    kind_created=1
  fi
  chmod 600 "$KUBECONFIG"
}

cluster_down() {
  if [ "$kind_created" = 1 ] && [ "${KEEP_CLUSTER:-}" != 1 ]; then
    kind delete cluster --name "$kind_cluster" >/dev/null 2>&1 || true
  fi
}

# load_image IMAGE: into the cluster's node, from the local Docker, the node's platform only (kind
# load imports every platform of an index and fails on one Docker did not pull).
load_image() {
  docker save --platform "linux/$(docker exec "$kind_cluster-control-plane" uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')" "$1" \
    | docker exec -i "$kind_cluster-control-plane" ctr --namespace=k8s.io images import --snapshotter=overlayfs - >/dev/null
}
