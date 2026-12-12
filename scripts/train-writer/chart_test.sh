#!/usr/bin/env bash
# The chart deployment/helm/train-writer and its image on kind with Cilium (the zones' CNI, so the
# FQDN policy is enforced): our patched TSPA and Keycloak (kind/tspa-up.sh), OpenBao in dev mode with
# the administrator procedure applied (openbao/role.sh), the image built from
# deployment/docker/train-writer and installed by digest. The writer reads the upstream branch on
# the real GitHub, anonymously and read-only (UPSTREAM_REPO and UPSTREAM_BRANCH, by default the
# branch of #62 that carries deployment/train/trust-lists/facis-ztd.local.json); it posts nothing.
#
#   BAO=/path/to/bao OPENSSL=/path/to/openssl3 scripts/train-writer/chart_test.sh
#
# Checks: the install is refused (the pod never ready, helm --wait fails, the checkpoint stays empty)
# when the framework file does not exist upstream, when the trust list does not exist, and when the
# list does not follow the file; once the operator applied the file it installs, bootstraps at the
# upstream head through OpenBao's role, and is ready, in its own namespace ztd-train-writer; one replica,
# Recreate; the SPIRE identity label and no injection annotation; the ServiceAccount may
# get and update its checkpoint and nothing else; egress reaches the TSPA, Keycloak, OpenBao, the
# Kubernetes API and GitHub's three hosts, and is refused to any other name, to another port of an
# allowed pod and to another pod; no ingress. Needs kind, kubectl, helm, docker, curl, jq, bao,
# OpenSSL 3, python3. Uses about six anonymous GitHub API calls.
# pass and fail always succeed, so `check && pass || fail` is an if-then-else here.
# shellcheck disable=SC2015
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
export KIND_CLUSTER=${KIND_CLUSTER:-ztd-train-writer-cilium}
umask 077
work="$(mktemp -d)"
printf 'kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\nnetworking:\n  disableDefaultCNI: true\n' > "$work/kind.yaml"
export KIND_CONFIG="$work/kind.yaml"
# shellcheck source=scripts/train-writer/kind/cluster.sh
. "$here/kind/cluster.sh"
# shellcheck source=scripts/train-writer/kind/tspa-up.sh
. "$here/kind/tspa-up.sh"
bao=${BAO:-bao}
fw=facis-ztd.local
path=deployment/train/trust-lists/$fw.json
upstream=${UPSTREAM_REPO:-rgomes-ui/facis-zero-trust-demonstrator}
branch=${UPSTREAM_BRANCH:-feat/train-trust-lists}
chart="$root/deployment/helm/train-writer"
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$work"; cluster_down; }
trap cleanup EXIT
failures=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; failures=$((failures + 1)); }
for tool in kind kubectl helm docker curl jq python3 "$bao"; do command -v "$tool" >/dev/null || { echo "missing tool: $tool" >&2; exit 2; }; done

echo "== cluster, Cilium, TSPA, OpenBao"
cluster_up
helm upgrade --install cilium cilium --repo https://helm.cilium.io/ --version 1.20.2 -n kube-system \
  --set cni.exclusive=false --set ipam.mode=kubernetes --set image.pullPolicy=IfNotPresent --set operator.replicas=1 --wait --timeout 15m >/dev/null
kubectl wait --for=condition=Ready nodes --all --timeout=5m >/dev/null
tspa_up
image=${BAO_IMAGE:-openbao/openbao:2.7.0}
load_image "$image"
for ns in ztd-mgmt ztd-train-writer; do kubectl create namespace "$ns" --dry-run=client -o yaml | kubectl apply -f - >/dev/null; done
kubectl -n ztd-mgmt delete deploy/openbao-dev --ignore-not-found --wait=true >/dev/null
head -c 24 /dev/urandom | base64 | tr -d '/+=\n' > "$work/root"
kubectl -n ztd-mgmt create secret generic openbao-dev-root --from-file=token="$work/root" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n ztd-mgmt apply -f - >/dev/null <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: {name: openbao-dev}
spec:
  selector: {matchLabels: {app.kubernetes.io/name: openbao}}
  template:
    metadata: {labels: {app.kubernetes.io/name: openbao}}
    spec:
      containers:
        - name: openbao
          image: $image
          args: [server, -dev, -dev-listen-address=0.0.0.0:8200]
          env:
            - name: BAO_DEV_ROOT_TOKEN_ID
              valueFrom: {secretKeyRef: {name: openbao-dev-root, key: token}}
          readinessProbe: {httpGet: {path: /v1/sys/health, port: 8200}, periodSeconds: 2}
---
apiVersion: v1
kind: Service
metadata: {name: openbao}
spec:
  selector: {app.kubernetes.io/name: openbao}
  ports: [{port: 8200, targetPort: 8200}]
YAML
kubectl -n ztd-mgmt rollout status deploy/openbao-dev --timeout=3m >/dev/null
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
bao_port=$(free_port) tspa_port=$(free_port) kc_port=$(free_port)
kubectl -n ztd-mgmt port-forward svc/openbao "$bao_port:8200" >/dev/null 2>&1 & pids+=($!)
kubectl -n tspa port-forward svc/tspa "$tspa_port:16003" >/dev/null 2>&1 & pids+=($!)
kubectl -n tspa port-forward svc/keycloak "$kc_port:8080" >/dev/null 2>&1 & pids+=($!)
export BAO_ADDR="http://127.0.0.1:$bao_port"
BAO_TOKEN=$(cat "$work/root"); export BAO_TOKEN
for _ in $(seq 1 30); do curl -fs -o /dev/null "$BAO_ADDR/v1/sys/health" && curl -fs -o /dev/null "http://127.0.0.1:$tspa_port/tspa-service/api/docs" && break; sleep 1; done
kubectl apply -f "$here/openbao/reviewer.yaml" >/dev/null
for _ in $(seq 1 30); do
  kubectl -n ztd-mgmt get secret openbao-token-reviewer -o jsonpath='{.data.token}' | base64 -d > "$work/reviewer.jwt"; [ -s "$work/reviewer.jwt" ] && break; sleep 1
done
kubectl -n ztd-mgmt get secret openbao-token-reviewer -o jsonpath='{.data.ca\.crt}' | base64 -d > "$work/ca.crt"
BAO="$bao" REVIEWER_JWT_FILE="$work/reviewer.jwt" KUBERNETES_CA_FILE="$work/ca.crt" "$here/openbao/role.sh" >/dev/null
tspa_client_secret | tr -d '\n' > "$work/client.secret"
"$bao" kv put -mount=secret train/tspa-client client_id=xfsctest client_secret=@"$work/client.secret" >/dev/null
# No App key: the writer reads GitHub anonymously and posts nothing in this proof.
"$bao" kv put -mount=secret train/receipt-app app_id=none >/dev/null

echo "== the image, by digest"
docker build -q --platform "linux/$(docker exec "$kind_cluster-control-plane" uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')" \
  -t ztd-train-writer:proof -f "$root/deployment/docker/train-writer/Dockerfile" "$root" >/dev/null
load_image ztd-train-writer:proof
digest=$(docker exec "$kind_cluster-control-plane" ctr -n k8s.io images ls "name==docker.io/library/ztd-train-writer:proof" | awk 'NR==2 {print $3}')
# Loaded images carry no repository digest; the reference by digest is added by hand, as a registry would.
docker exec "$kind_cluster-control-plane" ctr -n k8s.io images tag --force docker.io/library/ztd-train-writer:proof "docker.io/library/ztd-train-writer@$digest" >/dev/null

token() {
  curl -s -d grant_type=client_credentials -d client_id=xfsctest --data-urlencode "client_secret@$work/client.secret" \
    "http://127.0.0.1:$kc_port/realms/gxfs-dev-test/protocol/openid-connect/token" | jq -r .access_token
}
api="http://127.0.0.1:$tspa_port/tspa-service/tspa/v1"
curl -s -o /dev/null -X DELETE -H "Authorization: Bearer $(token)" "$api/$fw/trust-list" || true
state() { kubectl -n ztd-train-writer get configmap "train-writer-$fw" -o jsonpath='{.data.state\.json}' 2>/dev/null; }
install() {  # install OWNER/NAME@BRANCH TIMEOUT: helm --wait; its status
  helm upgrade --install train-writer "$chart" -n ztd-train-writer --wait --timeout "$2" \
    --set framework="$fw" --set upstream.repo="${1%%@*}" --set-string upstream.branch="${1#*@}" --set mirrorRepo=example-org/example-mirror \
    --set tspa.url=http://tspa.tspa.svc:16003/tspa-service \
    --set tspa.tokenUrl=http://keycloak.tspa.svc:8080/realms/gxfs-dev-test/protocol/openid-connect/token \
    --set openbao.address=http://openbao.ztd-mgmt.svc:8200 --set pollSeconds=600 \
    --set image.repository=docker.io/library/ztd-train-writer --set image.digest="$digest" \
    --set networkPolicy.tspa.namespace=tspa --set networkPolicy.tspa.podSelector.app=tspa \
    --set networkPolicy.keycloak.namespace=tspa --set networkPolicy.keycloak.podSelector.app=keycloak >/dev/null 2>"$work/helm.err"
}
refused() {  # refused WHAT REASON-REGEX: the last install failed, the pod's log says why, no checkpoint
  local log; log=$(kubectl -n ztd-train-writer logs deploy/train-writer --tail=20 2>/dev/null || kubectl -n ztd-train-writer logs deploy/train-writer --previous --tail=20 2>/dev/null || true)
  if grep -q bootstrap-refused <<<"$log" && grep -Eq "$2" <<<"$log" && [ -z "$(state)" ]; then pass "install refused $1"
  else fail "install $1: $(tail -c 300 <<<"$log")"; fi
  helm uninstall train-writer -n ztd-train-writer --wait >/dev/null 2>&1 || true
}

echo "== the egress the chart refuses to render (P2-6)"
for k in tspa keycloak; do
  helm template t "$chart" -f "$chart/ci/values.yaml" --set "networkPolicy.$k.podSelector=null" >/dev/null 2>&1 \
    && fail "rendered with networkPolicy.$k.podSelector empty" || pass "refused: an empty networkPolicy.$k.podSelector (every pod of the namespace)"
done
helm template t "$chart" -f "$chart/ci/values.yaml" | grep -A1 'toEntities: \[kube-apiserver\]' | grep -q 'toPorts:' \
  && pass "the Kubernetes API egress limited to its ports" || fail "the Kubernetes API egress has no port"

echo "== bootstrap refusals"
install "eclipse-xfsc/facis-zero-trust-demonstrator@main" 90s && fail "installed without the framework file upstream" || refused "without the framework file upstream" "does not exist at"
install "$upstream@$branch" 90s && fail "installed without the trust list" || refused "without the trust list" "list-missing"
code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $(token)" -H 'Content-Type: application/json' \
  --data-binary @"$root/scripts/verify-tspa-api/payloads/trustlist-init.json" "$api/init/json/$fw/trust-list")
[ "$code" = 201 ] || fail "trust list creation answered $code"
install "$upstream@$branch" 90s && fail "installed on drift" || refused "while the list does not follow the file" "drift"

echo "== bootstrap"
curl -fsSL "https://raw.githubusercontent.com/$upstream/$branch/$path" -o "$work/$fw.json"
TSPA_URL="http://127.0.0.1:$tspa_port/tspa-service" OIDC_TOKEN_URL="http://127.0.0.1:$kc_port/realms/gxfs-dev-test/protocol/openid-connect/token" \
  OIDC_CLIENT_ID=xfsctest OIDC_CLIENT_SECRET="$(cat "$work/client.secret")" \
  "$root/scripts/train-trust-list/reconcile.sh" apply --file "$work/$fw.json" --out "$work/operator" >/dev/null 2>&1 || fail "operator's apply"
head=$(curl -fs "https://api.github.com/repos/$upstream/commits/$(jq -rn --arg b "$branch" '$b|@uri')" | jq -r .sha)
install "$upstream@$branch" 4m && [ "$(state | jq -r .commit)" = "$head" ] \
  && pass "installed and ready: bootstrapped at $upstream $branch $head through OpenBao's role" || fail "install: $(cat "$work/helm.err"); $(kubectl -n ztd-train-writer logs deploy/train-writer --tail=5 2>&1)"
spec=$(kubectl -n ztd-train-writer get deploy train-writer -o json)
jq -e '.spec.replicas == 1 and .spec.strategy.type == "Recreate"' <<<"$spec" >/dev/null && pass "one replica, Recreate" || fail "replicas/strategy"
jq -e '.spec.template.metadata.labels["spiffe.io/spire-managed-identity"] == "true"
       and ([.spec.template.metadata.annotations // {} | keys[] | select(test("istio"))] == [])' <<<"$spec" >/dev/null \
  && pass "the pod carries the SPIRE identity label and no injection annotation" || fail "identity label: $(jq -c .spec.template.metadata <<<"$spec")"
sa=system:serviceaccount:ztd-train-writer:train-writer
[ "$(kubectl auth can-i get "configmap/train-writer-$fw" -n ztd-train-writer --as "$sa")" = yes ] \
  && [ "$(kubectl auth can-i update "configmap/train-writer-$fw" -n ztd-train-writer --as "$sa")" = yes ] \
  && [ "$(kubectl auth can-i get configmap/other -n ztd-train-writer --as "$sa" || true)" = no ] \
  && [ "$(kubectl auth can-i create configmaps -n ztd-train-writer --as "$sa" || true)" = no ] \
  && [ "$(kubectl auth can-i get secrets -n ztd-train-writer --as "$sa" || true)" = no ] \
  && [ "$(kubectl auth can-i update "lease.coordination.k8s.io/train-writer-$fw" -n ztd-train-writer --as "$sa")" = yes ] \
  && [ "$(kubectl auth can-i update lease.coordination.k8s.io/other -n ztd-train-writer --as "$sa" || true)" = no ] \
  && [ "$(kubectl auth can-i create leases.coordination.k8s.io -n ztd-train-writer --as "$sa" || true)" = no ] \
  && [ -n "$(kubectl -n ztd-train-writer get lease "train-writer-$fw" -o jsonpath='{.spec.holderIdentity}')" ] \
  && [ "$(kubectl auth can-i delete "configmap/train-writer-$fw" -n ztd-train-writer --as "$sa" || true)" = no ] \
  && pass "the ServiceAccount gets and updates its checkpoint and its Lease (held by the writer), nothing else" || fail "RBAC"

echo "== egress and ingress"
pod=$(kubectl -n ztd-train-writer get pod -l app.kubernetes.io/name=train-writer -o jsonpath='{.items[0].metadata.name}')
probe() {  # probe URL: the HTTP status from inside the writer's pod, 000 when no connection
  kubectl -n ztd-train-writer exec "$pod" -- curl -ks -o /dev/null -w '%{http_code}' --connect-timeout 5 -m 8 "$1" 2>/dev/null || true
}
allowed() { local c; c=$(probe "$2"); [ "$c" != 000 ] && [ -n "$c" ] && pass "allowed: $1 ($c)" || fail "$1 not reached"; }
refusedp() { local c; c=$(probe "$2"); [ "$c" = 000 ] && pass "refused: $1" || fail "$1 reached ($c)"; }
allowed "the TSPA" http://tspa.tspa.svc:16003/tspa-service/api/docs
allowed "Keycloak's token endpoint" http://keycloak.tspa.svc:8080/realms/gxfs-dev-test
allowed "OpenBao" http://openbao.ztd-mgmt.svc:8200/v1/sys/health
allowed "the Kubernetes API" https://kubernetes.default.svc/version
allowed "api.github.com" https://api.github.com/zen
allowed "github.com" https://github.com/
allowed "codeload.github.com" https://codeload.github.com/
refusedp "example.com" https://example.com/
refusedp "raw.githubusercontent.com" https://raw.githubusercontent.com/
# Not www.github.com: it is a CNAME of github.com, so it lands on github.com's own (allowed) addresses.
refusedp "docs.github.com (not in the list; its own addresses)" https://docs.github.com/
refusedp "another port of an allowed pod (CoreDNS's metrics)" "http://$(kubectl -n kube-system get pod -l k8s-app=kube-dns -o jsonpath='{.items[0].status.podIP}'):9153/metrics"
# A listener in another namespace, from the same image: refused from the writer; and the writer's own
# listener is not reachable from it.
kubectl create namespace other --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n other run listener --image="docker.io/library/ztd-train-writer@$digest" --restart=Never --command -- python3 -m http.server 8081 >/dev/null 2>&1 || true
kubectl -n other wait --for=condition=Ready pod/listener --timeout=2m >/dev/null
lip=$(kubectl -n other get pod listener -o jsonpath='{.status.podIP}')
[ "$(kubectl -n other exec listener -- curl -s -o /dev/null -w '%{http_code}' -m 5 http://127.0.0.1:8081/)" = 200 ] || fail "the listener does not answer itself"
refusedp "a pod in another namespace" "http://$lip:8081/"
kubectl -n ztd-train-writer exec "$pod" -- sh -c 'cd /tmp && nohup python3 -m http.server 8081 >/dev/null 2>&1 &' >/dev/null
sleep 2
[ "$(kubectl -n ztd-train-writer exec "$pod" -- curl -s -o /dev/null -w '%{http_code}' -m 5 http://127.0.0.1:8081/)" = 200 ] || fail "the writer's listener does not answer itself"
ip=$(kubectl -n ztd-train-writer get pod "$pod" -o jsonpath='{.status.podIP}')
c=$(kubectl -n other exec listener -- curl -s -o /dev/null -w '%{http_code}' --connect-timeout 5 -m 8 "http://$ip:8081/" 2>/dev/null || true)
[ "$c" = 000 ] && pass "no ingress: a listener in the writer's pod is not reachable from another pod" || fail "ingress reached ($c)"

[ "$failures" = 0 ] && echo "verdict: PASS" || { echo "verdict: FAIL ($failures)"; exit 1; }
