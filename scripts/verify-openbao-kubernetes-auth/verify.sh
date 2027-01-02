#!/usr/bin/env bash
# OpenBao Kubernetes auth on a throwaway kind cluster (docs/secrets.md#kubernetes-auth): the
# ztd-openbao release, installed with kubernetesAuth on, has its bootstrap enable auth/kubernetes/
# against the cluster's API server (the server's own CA and rotating service-account token review the
# logins through the auth-delegator binding), create one signing key and write one narrow role; a
# pod with an audience-bound projected token logs in, and another reads that key and signs with it
# and is refused a write to it and a second key; then the Go client's token source (internal/transit, the one the connector
# and the token store use) is run against the real server and API server with a short token ttl:
# least privilege, renewal at half the lease with a rotated token, a fresh login after the token
# expired, a restarted client, and refusals of a wrong ServiceAccount, namespace and audience. Then the
# status list and the seed Job are installed from their charts with that login and zone A's own roles
# (deployment/helm/ztd/zones/zone-a.yaml, the ttl shortened): the list is created, written and signed, the
# credential issued, and the list still signs and writes once the login's token expired, where the same
# programs on a stored token fail. No mesh runs: the Istio resources are inert and the caller's identity
# header is sent by the script. Last,
# an upgrade that changes the roles of a store whose root token is revoked fails loudly instead of
# leaving the roles unapplied. Short ttls prove expiry and re-login; they are not a soak.
#
#   scripts/verify-openbao-kubernetes-auth/verify.sh [--out DIR]   default .dev/openbao-kubernetes-auth-evidence
#   BIN=<dir with kind and kubectl> ...                           default .tools/bin
#
#   KUBEAUTH_REGISTRY_NAME (default kind-registry-openbao-kubeauth), KUBEAUTH_HOST_REGISTRY (127.0.0.1:5012)
#
# Needs docker, helm, kind, kubectl, go, jq, curl, python3 with PyYAML, sha256sum. KEEP=1 leaves the cluster
# and the registry.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env
if [ -d "${BIN:-.tools/bin}" ]; then PATH="$(cd "${BIN:-.tools/bin}" && pwd):$PATH"; export PATH; fi

out=.dev/openbao-kubernetes-auth-evidence
while [ $# -gt 0 ]; do
  case "$1" in
    --out) out="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
for tool in docker helm kind kubectl go jq curl python3 sha256sum; do
  command -v "$tool" >/dev/null || { echo "$tool is required" >&2; exit 2; }
done
mkdir -p "$out"
out="$(cd "$out" && pwd)"
rm -f "$out"/*.txt "$out"/*.json
[ "${BASH_VERSINFO[0]}" -ge 4 ] || { echo "needs bash 4 or later (associative arrays): $BASH_VERSION" >&2; exit 2; }

cluster=${KUBEAUTH_KIND_CLUSTER:-ztd-openbao-kubeauth}
ns=ztd-mgmt
app_ns=kubeauth-a
role=kubeauth-app
ttl=20s
work="$(mktemp -d)"
export KUBECONFIG="$work/kubeconfig"
cluster_owned=false registry_owned=false
reg_name=${KUBEAUTH_REGISTRY_NAME:-kind-registry-openbao-kubeauth}
host_reg=${KUBEAUTH_HOST_REGISTRY:-127.0.0.1:5012}
reg="$reg_name:5000"
pf_pid=""
proxy_pid=""
failures=0
pass() { echo "PASS  $*" | tee -a "$out/checks.txt"; }
fail() { echo "FAIL  $*" | tee -a "$out/checks.txt"; failures=$((failures + 1)); }
step() { echo; echo "== $*"; }
cleanup() {
  if [ ! -f "$out/verdict.txt" ]; then
    { cat "$out/checks.txt" 2>/dev/null; echo; echo "verdict: FAIL (the run stopped before its last check)"; } > "$out/verdict.txt"
  fi
  if [ -n "$pf_pid" ]; then kill "$pf_pid" >/dev/null 2>&1 || true; fi
  if [ -n "$proxy_pid" ]; then kill "$proxy_pid" >/dev/null 2>&1 || true; fi
  if [ -n "${KEEP:-}" ]; then echo "kept: cluster $cluster, registry $reg_name, KUBECONFIG=$KUBECONFIG"; return; fi
  if [ "$cluster_owned" = true ]; then kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; fi
  if [ "$registry_owned" = true ]; then docker rm -f "$reg_name" >/dev/null 2>&1 || true; fi
  rm -rf "$work"
}
trap cleanup EXIT

step "Cluster"
if kind get clusters | grep -Fxq "$cluster" || docker inspect "$reg_name" >/dev/null 2>&1; then
  echo "refusing to replace an existing local cluster or registry" >&2; exit 1
fi
cluster_owned=true
kind create cluster --name "$cluster" --image "$KIND_NODE_IMAGE" --wait 120s --config - <<'EOF' >/dev/null
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
  - |-
    [plugins."io.containerd.grpc.v1.cri".registry]
      config_path = "/etc/containerd/certs.d"
EOF
registry_owned=true
docker run -d --name "$reg_name" --network kind -p "$host_reg:5000" "$REGISTRY_IMAGE" >/dev/null
for node in $(kind get nodes --name "$cluster"); do
  docker exec "$node" mkdir -p "/etc/containerd/certs.d/$reg"
  printf '[host."http://%s"]\n' "$reg" | docker exec -i "$node" cp /dev/stdin "/etc/containerd/certs.d/$reg/hosts.toml"
done
declare -A digest
for name in status-list seed-credential; do
  docker build -q -f "deployment/docker/$name/Dockerfile" -t "$host_reg/$name:verify" . >/dev/null
  docker push -q "$host_reg/$name:verify" >/dev/null
  digest[$name]=$(docker image inspect --format '{{index .RepoDigests 0}}' "$host_reg/$name:verify" | sed 's/.*@//')
done
curl -fsSL "https://raw.githubusercontent.com/istio/istio/${ISTIO_CRDS_VERSION}/manifests/charts/base/files/crd-all.gen.yaml" -o "$work/istio-crds.yaml"
printf '%s  %s\n' "$ISTIO_CRDS_SHA256" "$work/istio-crds.yaml" | sha256sum -c - >/dev/null
kubectl apply --server-side -f "$work/istio-crds.yaml" >/dev/null
for n in "$ns" "$app_ns" kubeauth-b; do kubectl create namespace "$n" >/dev/null; done
kubectl -n "$app_ns" create serviceaccount "$role" >/dev/null
kubectl -n "$app_ns" create serviceaccount kubeauth-other >/dev/null
kubectl -n kubeauth-b create serviceaccount "$role" >/dev/null

step "ztd-openbao with kubernetesAuth"
cat > "$work/auth-values.yaml" <<EOF
cilium: {enabled: false}
openbao:
  server:
    authDelegator: {enabled: true}
kubernetesAuth:
  enabled: true
  signingKeys: [kubeauth-signing]
  roles:
    - name: $role
      namespace: $app_ns
      serviceAccount: $role
      audience: openbao
      ttl: $ttl
      policy: |
        path "transit/keys/kubeauth-test" { capabilities = ["read", "update"] }
        path "transit/keys/kubeauth-signing" { capabilities = ["read"] }
        path "transit/sign/kubeauth-signing" { capabilities = ["update"] }
EOF
# Zone A's roles of the two programs and their key, as its file states them but for the ttl.
python3 - deployment/helm/ztd/zones/zone-a.yaml "$work/auth-values.yaml" "$ttl" <<'PY'
import sys, yaml
zone = yaml.safe_load(open(sys.argv[1]))["openbaoKubernetesAuth"]
values = yaml.safe_load(open(sys.argv[2]))
roles = [dict(r, ttl=sys.argv[3]) for r in zone["roles"] if r["name"] in ("ztd-status-list", "ztd-seed-credential")]
assert len(roles) == 2 and "demonstrator-issuer" in zone["signingKeys"]
values["kubernetesAuth"]["roles"] += roles
values["kubernetesAuth"]["signingKeys"].append("demonstrator-issuer")
yaml.safe_dump(values, open(sys.argv[2], "w"), sort_keys=False)
PY
helm repo add openbao https://openbao.github.io/openbao-helm >/dev/null 2>&1 || true
helm dependency build deployment/helm/ztd-openbao >/dev/null
scripts/ci/verify-chart-dependencies.sh deployment/helm/ztd-openbao
helm install ztd-openbao deployment/helm/ztd-openbao -n "$ns" -f deployment/helm/ztd-openbao/ci/values.yaml \
  -f "$work/auth-values.yaml" --wait --wait-for-jobs --timeout 6m >/dev/null
kubectl -n "$ns" logs -l app.kubernetes.io/name=ztd-openbao-bootstrap -c bootstrap --tail=-1 > "$out/bootstrap.log"
if grep -q "Kubernetes auth role $role" "$out/bootstrap.log" && grep -q "root token revoked and removed" "$out/bootstrap.log"; then
  pass "the bootstrap enabled auth/kubernetes/, wrote role $role, then revoked the root token"
else
  fail "bootstrap log: $(tr '\n' ';' < "$out/bootstrap.log")"
fi
marker=$(kubectl -n "$ns" get secret ztd-openbao-bootstrap -o json | jq -r '.data["kubernetes-auth"] // empty' | base64 -d)
if [ -n "$marker" ] && [ -z "$(kubectl -n "$ns" get secret ztd-openbao-bootstrap -o json | jq -r '.data["root-token"] // empty')" ]; then
  pass "the bootstrap Secret records the applied configuration ($marker) and holds no root token"
else
  fail "bootstrap Secret marker '$marker'"
fi
kubectl get clusterrolebinding -o json | jq -r '.items[] | select(.roleRef.name == "system:auth-delegator") | .metadata.name + " -> " + (.subjects[0].namespace + "/" + .subjects[0].name)' > "$out/auth-delegator.txt"
if grep -q " -> $ns/ztd-openbao$" "$out/auth-delegator.txt"; then pass "system:auth-delegator is bound to $ns/ztd-openbao only"; else fail "auth-delegator: $(cat "$out/auth-delegator.txt")"; fi

step "A pod logs in with its projected, audience-bound token"
curl_image=$(sed -n 's|^  image: \(docker.io/curlimages/.*\)$|\1|p' deployment/helm/ztd-openbao/values.yaml)
kubectl -n "$app_ns" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: login}
spec:
  serviceAccountName: $role
  automountServiceAccountToken: false
  restartPolicy: Never
  containers:
    - name: login
      image: $curl_image
      command: [sh, -c]
      args:
        - 'printf "{\"role\":\"$role\",\"jwt\":\"%s\"}" "\$(cat /var/run/secrets/openbao/token)" > /tmp/b; curl -s -o /dev/null -w "%{http_code}" -X POST --data-binary @/tmp/b http://ztd-openbao.$ns.svc:8200/v1/auth/kubernetes/login; rm -f /tmp/b'
      volumeMounts: [{name: t, mountPath: /var/run/secrets/openbao, readOnly: true}]
  volumes:
    - name: t
      projected:
        sources: [{serviceAccountToken: {audience: openbao, expirationSeconds: 600, path: token}}]
EOF
kubectl -n "$app_ns" wait --for=jsonpath='{.status.phase}'=Succeeded pod/login --timeout=120s >/dev/null || true
code=$(kubectl -n "$app_ns" logs login)
if [ "$code" = 200 ]; then pass "a pod of $app_ns/$role logs in with its projected token (HTTP 200)"; else fail "pod login answered $code"; fi

step "The role's signing key, created by the bootstrap"
if grep -q "signing key kubeauth-signing created" "$out/bootstrap.log"; then
  pass "the bootstrap created the signing key kubeauth-signing with the roles"
else
  fail "bootstrap log names no signing key: $(grep -i 'signing key' "$out/bootstrap.log" | tr '\n' ';')"
fi
# The role reads its key and signs with it; it may not change the key (a write to its path) nor
# create another: read 200 with the stated type, sign 200, the two writes 403.
kubectl -n "$app_ns" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: sign}
spec:
  serviceAccountName: $role
  automountServiceAccountToken: false
  restartPolicy: Never
  containers:
    - name: sign
      image: $curl_image
      command: [sh, -c]
      args:
        - |
          B=http://ztd-openbao.$ns.svc:8200/v1
          printf '{"role":"$role","jwt":"%s"}' "\$(cat /var/run/secrets/openbao/token)" > /tmp/b
          t=\$(curl -s -X POST --data-binary @/tmp/b \$B/auth/kubernetes/login | tr -d '\n' | sed -n 's/.*"client_token": *"\([^"]*\)".*/\1/p')
          [ -n "\$t" ] || { echo "login failed"; exit 0; }
          read=\$(curl -s -o /tmp/k -w '%{http_code}' -H "X-Vault-Token: \$t" \$B/transit/keys/kubeauth-signing)
          type=\$(tr -d '\n ' < /tmp/k | sed -n 's/.*"type":"\([^"]*\)".*/\1/p')
          exportable=\$(tr -d '\n ' < /tmp/k | sed -n 's/.*"exportable":\([a-z]*\).*/\1/p')
          sign=\$(curl -s -o /dev/null -w '%{http_code}' -H "X-Vault-Token: \$t" -X POST -d '{"input":"cHJvb2Y="}' \$B/transit/sign/kubeauth-signing)
          change=\$(curl -s -o /dev/null -w '%{http_code}' -H "X-Vault-Token: \$t" -X POST -d '{}' \$B/transit/keys/kubeauth-signing)
          other=\$(curl -s -o /dev/null -w '%{http_code}' -H "X-Vault-Token: \$t" -X POST -d '{"type":"ecdsa-p256"}' \$B/transit/keys/kubeauth-other)
          echo "\$read \$type \$exportable \$sign \$change \$other"
      volumeMounts: [{name: t, mountPath: /var/run/secrets/openbao, readOnly: true}]
  volumes:
    - name: t
      projected:
        sources: [{serviceAccountToken: {audience: openbao, expirationSeconds: 600, path: token}}]
EOF
kubectl -n "$app_ns" wait --for=jsonpath='{.status.phase}'=Succeeded pod/sign --timeout=120s >/dev/null || true
got=$(kubectl -n "$app_ns" logs sign 2>&1) || true
if [ "$got" = "200 ecdsa-p256 false 200 403 403" ]; then
  pass "the role reads its key (ecdsa-p256, not exportable) and signs with it, and may neither write to it nor create another (403, 403)"
else
  fail "signing key through the role (read type exportable sign change other): $got"
fi

step "The token source against the real server (ttl $ttl)"
jwts="$work/jwts"; mkdir -m 700 "$jwts"
kubectl -n "$app_ns" create token "$role" --audience openbao --duration 10m > "$jwts/good"
kubectl -n "$app_ns" create token "$role" --audience openbao --duration 10m > "$jwts/rotated"
kubectl -n "$app_ns" create token kubeauth-other --audience openbao --duration 10m > "$jwts/wrong-sa"
kubectl -n kubeauth-b create token "$role" --audience openbao --duration 10m > "$jwts/wrong-ns"
kubectl -n "$app_ns" create token "$role" --audience not-openbao --duration 10m > "$jwts/wrong-aud"
kubectl -n "$ns" port-forward svc/ztd-openbao 18200:8200 >/dev/null 2>&1 &
pf_pid=$!
for _ in $(seq 1 50); do curl -fsS -o /dev/null http://127.0.0.1:18200/v1/sys/health && break; sleep 0.2; done
if KUBEAUTH_TEST_ADDR=http://127.0.0.1:18200 KUBEAUTH_TEST_ROLE=$role KUBEAUTH_TEST_JWTS="$jwts" KUBEAUTH_TEST_KEY=kubeauth-test KUBEAUTH_TEST_TTL=$ttl \
  go test -count=1 -v -run TestOpenBaoKubernetesAuth ./internal/transit/ > "$out/go-test.txt" 2>&1 && grep -q -- "--- PASS: TestOpenBaoKubernetesAuth" "$out/go-test.txt"; then
  pass "token source: login, least privilege, renewal with a rotated token, re-login after expiry, restart, refused wrong SA/namespace/audience ($(grep -c -- '--- PASS' "$out/go-test.txt") passes)"
else
  fail "token source: $(grep -- '--- \(FAIL\|SKIP\)' "$out/go-test.txt" | tr '\n' ';')"
fi
if grep -q "eyJ" "$out/go-test.txt"; then fail "a JWT reached the test output"; fi

step "The status list and the seed Job log in with their own accounts (ttl $ttl)"
td=kubeauth.invalid writer="spiffe://kubeauth.invalid/ns/$ns/sa/status-list-writer" list_issuer=https://issuer.kubeauth.invalid
kubectl proxy --port=0 > "$work/proxy" 2>&1 &
proxy_pid=$!
for _ in $(seq 1 50); do grep -q 'Starting to serve' "$work/proxy" && break; sleep 0.2; done
proxy_port=$(sed -n 's/.*127\.0\.0\.1:\([0-9]*\).*/\1/p' "$work/proxy")
# list METHOD PATH [curl args]: the list's pod through the API server; prints the code, the body in $work/body.
list() {
  local method=$1 path=$2 pod; shift 2
  pod=$(kubectl -n "$ns" get pod -l app.kubernetes.io/name=status-list --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')
  curl -sS -m 20 -o "$work/body" -w '%{http_code}' -X "$method" "$@" "http://127.0.0.1:$proxy_port/api/v1/namespaces/$ns/pods/$pod:8080/proxy$path" || true
}
set_entry() { list PUT "/lists/participant/entries/$1" -H "X-Forwarded-Client-Cert: By=spiffe://$td/x;Hash=00;Subject=\"\";URI=$writer" --data "$2"; }
# entry N of the signed list: its payload's status_list.lst is zlib over one bit per entry.
entry() { python3 -c 'import base64,json,sys,zlib
d=lambda s: base64.urlsafe_b64decode(s+"="*(-len(s)%4))
b=zlib.decompress(d(json.loads(d(open(sys.argv[1]).read().split(".")[1]))["status_list"]["lst"])); i=int(sys.argv[2]); print(b[i//8]>>(i%8)&1)' "$work/body" "$1"; }
cat > "$work/status-list.yaml" <<EOF
image: {repository: $reg/status-list, digest: "${digest[status-list]}"}
issuer: $list_issuer
lists: [{name: participant, size: 1024}]
writers: ["$writer"]
readers: ["spiffe://$td/ns/$ns/sa/verification-service"]
openbao: {address: "http://ztd-openbao.$ns.svc:8200", keyVersion: 1, auth: {method: kubernetes, role: ztd-status-list}}
mesh: {trustDomain: $td}
EOF
if helm install ztd-status-list deployment/helm/status-list -n "$ns" -f "$work/status-list.yaml" --wait --wait-for-jobs --timeout 4m > "$work/helm.log" 2>&1; then
  pass "the status list is installed without a token Secret: its init Job (ServiceAccount status-list-init) created the list, its server (status-list) is ready, both on the role ztd-status-list"
else
  fail "the status list's install: $(tail -3 "$work/helm.log" | tr '\n' ';')"
fi
put=$(set_entry 7 1); got=$(list GET /lists/participant.jwt); bit=$(entry 7 2>/dev/null || echo none)
if [ "$put $got $bit" = "200 200 1" ]; then pass "an entry is written and read back in the signed list (PUT 200, GET 200, entry 7 = 1)"; else fail "the list's entry: PUT $put, GET $got, entry $bit"; fi
cat > "$work/seed.yaml" <<EOF
image: {repository: $reg/seed-credential, digest: "${digest[seed-credential]}"}
issuer: $list_issuer
openbao: {address: "http://ztd-openbao.$ns.svc:8200", keyVersion: 1, auth: {method: kubernetes, role: ztd-seed-credential}}
credential: {jti: "urn:uuid:00000000-0000-4000-8000-000000000001", statusURI: "http://status-list.$ns.svc.cluster.local:8080/lists/participant.jwt"}
secret: {namespace: $app_ns, name: seeded-credential}
EOF
if helm install ztd-seed-credential deployment/helm/seed-credential -n "$ns" -f "$work/seed.yaml" --wait --wait-for-jobs --timeout 4m > "$work/helm.log" 2>&1 \
  && [ "$(kubectl -n "$app_ns" get secret seeded-credential -o json | jq -r '.data | keys | join(" ")')" = "credential.sdjwt holder-key.pem" ]; then
  pass "the seed Job issued the credential without a token Secret (role ztd-seed-credential)"
else
  fail "the seed Job: $(tail -3 "$work/helm.log" | tr '\n' ';')"
fi
# The same programs, from this host, on a login that is refused and on a stored token that expires.
for name in status-list seed-credential; do
  case $name in status-list) go build -o "$work/$name" ./services/status-list ;; *) go build -o "$work/$name" ./cmd/seed-credential ;; esac
done
key_of() { local name=$1; shift; env -i "$work/$name" issuer-key --issuer "$list_issuer" --signing-key demonstrator-issuer --openbao-url http://127.0.0.1:18200 "$@" 2>&1; }
for name in status-list seed-credential; do
  kubectl -n "$ns" create token "$name" --audience openbao --duration 10m > "$jwts/$name"
  kubectl -n "$ns" create token "$name" --audience not-openbao --duration 10m > "$jwts/$name-aud"
done
for name in status-list seed-credential; do
  [ "$name" = status-list ] && other=seed-credential || other=status-list
  right=no wrong_sa=refused wrong_aud=refused
  key_of "$name" --openbao-auth-role "ztd-$name" --openbao-jwt-file "$jwts/$name" > "$work/key.txt" && grep -q '"demonstrator-issuer-v1"' "$work/key.txt" && right=yes
  key_of "$name" --openbao-auth-role "ztd-$name" --openbao-jwt-file "$jwts/$other" >/dev/null && wrong_sa=let-in
  key_of "$name" --openbao-auth-role "ztd-$name" --openbao-jwt-file "$jwts/$name-aud" >/dev/null && wrong_aud=let-in
  if [ "$right $wrong_sa $wrong_aud" = "yes refused refused" ]; then pass "$name: its account reads the key; the other program's account and a wrong audience are refused"; else fail "$name: own account $right, other account $wrong_sa, wrong audience $wrong_aud"; fi
  curl -sS -X POST --data-binary @- http://127.0.0.1:18200/v1/auth/kubernetes/login \
    < <(jq -n --arg role "ztd-$name" --rawfile jwt "$jwts/$name" '{role: $role, jwt: ($jwt | rtrimstr("\n"))}') | jq -r '.auth.client_token // empty' > "$jwts/$name-stored"
  live=no; key_of "$name" --openbao-token-file "$jwts/$name-stored" >/dev/null && live=yes
  printf '%s' "$live" > "$work/$name-live"
done
sleep $((${ttl%s} + 5))
for name in status-list seed-credential; do
  after=refused; key_of "$name" --openbao-token-file "$jwts/$name-stored" >/dev/null && after=works
  if [ "$(cat "$work/$name-live") $after" = "yes refused" ]; then pass "$name on a stored token works while it lives and fails once it expired"; else fail "$name on a stored token: live $(cat "$work/$name-live"), after its ttl $after"; fi
done
put=$(set_entry 7 0); got=$(list GET /lists/participant.jwt); bit=$(entry 7 2>/dev/null || echo none)
restarts=$(kubectl -n "$ns" get pod -l app.kubernetes.io/name=status-list -o jsonpath='{.items[0].status.containerStatuses[0].restartCount}')
if [ "$put $got $bit $restarts" = "200 200 0 0" ]; then pass "past the login token's whole life the running list still writes and signs, without a restart (PUT 200, GET 200, entry 7 = 0)"; else fail "the list past the token's life: PUT $put, GET $got, entry $bit, restarts $restarts"; fi
kubectl -n "$ns" logs -l app.kubernetes.io/name=status-list --tail=-1 > "$out/status-list.log" 2>&1 || true
if grep -q "eyJ" "$out/status-list.log"; then fail "a JWT reached the list's log"; fi

step "An upgrade that changes the roles of a configured store fails loudly"
sed -i.bak "s/ttl: $ttl/ttl: 30s/" "$work/auth-values.yaml"
if helm upgrade ztd-openbao deployment/helm/ztd-openbao -n "$ns" -f deployment/helm/ztd-openbao/ci/values.yaml \
  -f "$work/auth-values.yaml" --wait --wait-for-jobs --timeout 4m >/dev/null 2>&1; then
  fail "the upgrade succeeded although the store's root token is revoked"
else
  kubectl -n "$ns" logs -l app.kubernetes.io/name=ztd-openbao-bootstrap -c bootstrap --tail=-1 > "$out/bootstrap-upgrade.log" 2>&1 || true
  if grep -q "is not applied to this store" "$out/bootstrap-upgrade.log"; then
    pass "the upgrade failed: the bootstrap names the unapplied configuration and docs/secrets.md#kubernetes-auth"
  else
    fail "the upgrade failed for another reason: $(tail -3 "$out/bootstrap-upgrade.log" | tr '\n' ';')"
  fi
fi

{
  echo "{"
  echo "  \"commit\": \"$(git rev-parse HEAD)\","
  echo "  \"tree\": \"$(if [ -n "$(git status --porcelain)" ]; then echo dirty; else echo clean; fi)\","
  echo "  \"date\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\","
  echo "  \"kind_node_image\": \"$KIND_NODE_IMAGE\","
  echo "  \"helm\": \"$(helm version --short)\","
  echo "  \"role_ttl\": \"$ttl\""
  echo "}"
} > "$out/environment.json"
if [ "$failures" = 0 ]; then verdict=PASS; else verdict=FAIL; fi
{ cat "$out/checks.txt"; echo; echo "verdict: $verdict"; } > "$out/verdict.txt"
echo "verdict: $verdict ($failures failed)"
[ "$failures" = 0 ]
