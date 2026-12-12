#!/usr/bin/env bash
# The connector chart and the registration path on a throwaway kind cluster: the chart's own hook
# applies the schema with the token-store image, the connector installs and comes up ready against
# PostgreSQL and OpenBao with its signing key; a database behind the connector's schema makes it not
# ready and an upgrade applies the migrations; a client registers through the registrar with `connector register` from the
# connector's own image and gets its credentials file; a registration the policy refuses is refused
# with the specific error; both decisions are in the audit trail and on the security-state feed;
# PostgreSQL scaled to zero, then OpenBao cut off, each after the start, leave the connector not
# ready naming the dependency, refusing a token request, and refusing `connector register` at its
# registrar token, with no token and no client written; once the dependency is back the same pod is
# ready and issues a token; the
# pod runs as its own ServiceAccount with the identity label and never restarts; no secret reaches
# any record; the service drains on SIGTERM. Builds both images from the working tree, pushes them
# to a registry on the kind network, and writes its records and verdict to --out.
#
#   scripts/verify-connector/verify.sh [--out DIR]       default .dev/connector-evidence (git-ignored)
#   BIN=<dir with kind and kubectl> ...                   default .tools/bin (scripts/tools/install.sh kind kubectl)
#
# Needs docker, helm, kind, kubectl, curl, jq, openssl, and the pinned Istio CRDs the chart's PeerAuthentication
# needs (BIN/istio-crds from scripts/tools/install.sh, or fetched into the work directory). KEEP=1 leaves
# the cluster and registry running for inspection.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env
if [ -d "${BIN:-.tools/bin}" ]; then PATH="$(cd "${BIN:-.tools/bin}" && pwd):$PATH"; export PATH; fi

out=.dev/connector-evidence
while [ $# -gt 0 ]; do
  case "$1" in
    --out)
      if [ $# -lt 2 ] || [ -z "$2" ]; then echo "--out needs a directory" >&2; exit 2; fi
      out="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
mkdir -p "$out"
out="$(cd "$out" && pwd)"
# Only this proof's own records are replaced; nothing else in --out is touched.
for record in lifecycle.txt verdict.txt environment.json readyz.json readyz-headers.txt healthz.txt jwks.json \
  register-ok.txt register-refused.txt audit-events.txt connector-logs.txt if01-events.jsonl identity.txt drain.txt \
  baseline-token.json postgres-down-readyz.json postgres-down-healthz.txt postgres-down-token.json postgres-down-register.txt \
  postgres-back-readyz.json postgres-back-token.json postgres-pod.txt openbao-down-readyz.json openbao-down-healthz.txt \
  openbao-down-token.json openbao-down-register.txt openbao-back-readyz.json openbao-back-token.json openbao-pod.txt; do
  rm -f "$out/$record"
done

cluster=ztd-connector
reg_name=kind-registry-connector
reg="$reg_name:5000"            # the registry's name inside the kind network
host_reg=127.0.0.1:5003         # the same registry from this machine, for the push
ns=ztd-mgmt
issuer=https://connector-b.verify.invalid
resource=https://resource.verify.invalid
hex() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
# Throwaway credentials of this run's PostgreSQL and OpenBao, never the same twice.
bao_root="$(hex 16)"
db_password="$(hex 12)"
db_url="postgres://postgres:$db_password@postgres:5432/tokenstore?sslmode=disable"
connector_sel='app.kubernetes.io/name=ztd-connector'
work="$(mktemp -d)"
export KUBECONFIG="$work/kubeconfig"
proxy_pid=""
proxy_port=""
# The dependency an outage row has cut off, and what puts it back exactly: undo_outage runs at the
# end of the row and, should the run stop inside it, from cleanup.
outage=""
pg_replicas=1
bao_selector=""
undo_outage() {
  case "$outage" in
    postgres) kubectl -n "$ns" scale deploy/postgres --replicas="$pg_replicas" >/dev/null ;;
    openbao) kubectl -n "$ns" patch service openbao --type=json \
      -p "[{\"op\":\"replace\",\"path\":\"/spec/selector\",\"value\":$bao_selector}]" >/dev/null ;;
  esac
  outage=""
}

failures=0
current_step="the tool check"
pass() { echo "PASS  $*" | tee -a "$out/lifecycle.txt"; }
fail() { echo "FAIL  $*" | tee -a "$out/lifecycle.txt"; failures=$((failures + 1)); }
step() { current_step="$*"; echo; echo "== $*"; }
cleanup() {
  if [ -n "$outage" ]; then undo_outage || true; fi
  if [ ! -f "$out/verdict.txt" ]; then
    {
      echo "Connector chart and registration path on kind"
      echo
      if [ -f "$out/lifecycle.txt" ]; then cat "$out/lifecycle.txt"; fi
      echo
      echo "verdict: FAIL (the run stopped during: $current_step)"
    } > "$out/verdict.txt"
  fi
  if [ -n "$proxy_pid" ]; then kill "$proxy_pid" >/dev/null 2>&1 || true; fi
  if [ -n "${KEEP:-}" ]; then
    echo "kept: cluster $cluster, registry $reg_name, KUBECONFIG=$KUBECONFIG"
    return
  fi
  if command -v kind >/dev/null; then kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; fi
  if command -v docker >/dev/null; then docker rm -f "$reg_name" >/dev/null 2>&1 || true; fi
  rm -rf "$work"
}
trap cleanup EXIT
for tool in docker helm kind kubectl curl jq openssl; do
  if ! command -v "$tool" >/dev/null; then fail "$tool is required"; exit 2; fi
done
# leaks FILE VALUE...: true when FILE holds any of the non-empty values.
leaks() {
  local file=$1 value
  shift
  for value in "$@"; do
    if [ -n "$value" ] && grep -qF -- "$value" "$file"; then return 0; fi
  done
  return 1
}

psql() { kubectl -n "$ns" exec deploy/postgres -- psql -U postgres -d tokenstore -Atc "$1"; }
connector_pod() { kubectl -n "$ns" get pod -l "$connector_sel" -o jsonpath='{.items[0].metadata.name}'; }
start_proxy() {
  kubectl proxy --port=0 --address=127.0.0.1 >"$work/proxy.log" 2>&1 &
  proxy_pid=$!
  for _ in $(seq 1 50); do
    proxy_port=$(sed -n 's/.*127\.0\.0\.1:\([0-9]*\).*/\1/p' "$work/proxy.log" | head -1)
    if [ -n "$proxy_port" ]; then return; fi
    sleep 0.2
  done
  echo "kubectl proxy did not start" >&2
  exit 1
}
# probe PORT PATH OUT [curl args...]: prints the HTTP code (000 when the call fails), body to OUT.
probe() {
  local port=$1 path=$2 out_file=$3
  shift 3
  curl -sS -m 10 -o "$out_file" -w '%{http_code}' "$@" \
    "http://127.0.0.1:$proxy_port/api/v1/namespaces/$ns/pods/$(connector_pod):$port/proxy$path" 2>/dev/null || true
}
word() { jq -r ".checks.$2 // empty" "$1" 2>/dev/null || true; }
bao() { kubectl -n "$ns" exec deploy/openbao -- env BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN="$bao_root" bao "$@"; }
# wait_until SECONDS CMD...: polls CMD every two seconds until it succeeds; false after SECONDS.
wait_until() {
  local deadline=$(( $(date +%s) + $1 ))
  shift
  until "$@"; do
    if [ "$(date +%s)" -ge "$deadline" ]; then return 1; fi
    sleep 2
  done
}
# ready_words OUT CODE POSTGRES OPENBAO SIGNING_KEY: /readyz answers CODE with these words and the
# registrar ok.
ready_words() {
  local code
  code=$(probe 9090 /readyz "$1")
  [ "$code" = "$2" ] && [ "$(word "$1" postgres)" = "$3" ] && [ "$(word "$1" openbao)" = "$4" ] &&
    [ "$(word "$1" signing_key)" = "$5" ] && [ "$(word "$1" registrar)" = ok ]
}
# bao_cut_off OUT: the connector's established connections to OpenBao are dropped, then /readyz is
# read as for a cut OpenBao. kube-proxy steers new connections only: the connections the readiness
# checks keep busy would go on reaching the pod through the Service that no longer selects it. With
# their tracking entries gone on every node, the next packet of each is steered again, to a Service
# with no endpoint and is refused: the check in flight fails at its deadline, a new connection at
# once. Run at each poll, as kube-proxy's rules follow the selector a moment later.
bao_cut_off() {
  local node bao_ip
  bao_ip=$(kubectl -n "$ns" get service openbao -o jsonpath='{.spec.clusterIP}')
  [ -n "$bao_ip" ] || return 1
  for node in $(kind get nodes --name "$cluster"); do
    docker exec "$node" conntrack -D -p tcp -d "$bao_ip" >/dev/null 2>&1 || true
  done
  ready_words "$1" 503 ok unreachable unreachable
}

# The outage rows' token requests: a P-256 key as the DPoP key, its JWK coordinates and ES256
# signatures with openssl alone, as in scripts/verify-token-store-failures, so they need no Go on
# this machine.
b64url() { base64 | tr -d '\n=' | tr '+/' '-_'; }
ec_xy() {
  # ec_xy PEM: prints "x y", base64url, from the uncompressed point of the private key's public half.
  local der="$work/ec.der" point="$work/ec.point"
  openssl pkey -in "$1" -pubout -outform DER -out "$der"
  tail -c 65 "$der" > "$point"
  printf '%s %s\n' "$(tail -c 64 "$point" | head -c 32 | b64url)" "$(tail -c 32 "$point" | b64url)"
}
es256() {
  # es256 PEM: signs stdin, prints the raw r||s signature base64url.
  local der="$work/sig.der" ints r s
  openssl dgst -sha256 -sign "$1" -out "$der"
  ints=$(openssl asn1parse -inform DER -in "$der" | sed -n 's/.*INTEGER *:\([0-9A-F]*\).*/\1/p')
  r=$(printf '%064s' "$(sed -n 1p <<<"$ints" | sed 's/^00//')" | tr ' ' 0)
  s=$(printf '%064s' "$(sed -n 2p <<<"$ints" | sed 's/^00//')" | tr ' ' 0)
  # shellcheck disable=SC2001 # every two hex digits become one byte escape: no parameter expansion does that
  printf '%b' "$(sed 's/../\\x&/g' <<<"$r$s")" | b64url
}
dpop_proof() {
  # dpop_proof PEM HTM HTU NONCE: a proof for the request, signed by PEM.
  local pem=$1 htm=$2 htu=$3 nonce=$4 xy header payload input
  xy=$(ec_xy "$pem")
  header=$(jq -nc --arg x "${xy% *}" --arg y "${xy#* }" '{alg: "ES256", typ: "dpop+jwt", jwk: {kty: "EC", crv: "P-256", x: $x, y: $y}}' | b64url)
  payload=$(jq -nc --arg j "$(hex 16 | b64url)" --arg m "$htm" --arg u "$htu" --argjson i "$(date +%s)" --arg n "$nonce" \
    '{jti: $j, htm: $m, htu: $u, iat: $i} + (if $n != "" then {nonce: $n} else {} end)' | b64url)
  input="$header.$payload"
  printf '%s.%s' "$input" "$(printf '%s' "$input" | es256 "$pem")"
}
# ccurl OUT ARGS...: curl from the client pod, headers and body to OUT (-i), the status code printed.
ccurl() {
  local out_file=$1
  shift
  # A kubectl exec that never reached the pod (an API server hiccup on a loaded host) writes nothing
  # and is tried again; a request that reached the server always leaves a status line.
  for _ in 1 2 3; do
    kubectl -n "$ns" exec client -- curl -sS -m 15 -i "$@" > "$out_file" 2>/dev/null || true
    [ -s "$out_file" ] && break
    sleep 3
  done
  sed -n '1s/^HTTP\/[0-9.]* \([0-9]*\).*/\1/p' "$out_file" | tr -d '\r'
}
body_of() { sed -e '1,/^\r\{0,1\}$/d' "$1"; }
header_of() { grep -i "^$2:" "$1" | head -1 | sed 's/^[^:]*: *//' | tr -d '\r'; }
# dpop_call PEM URL OUT ARGS...: a POST with a fresh proof, once more with the server's nonce when
# it asks for one (the connector challenges every client with a nonce). Prints the code.
dpop_call() {
  local pem=$1 url=$2 out_file=$3 nonce="" code try
  shift 3
  for try in 1 2; do
    code=$(ccurl "$out_file" -X POST -H "DPoP: $(dpop_proof "$pem" POST "$url" "$nonce")" "$@" "$url")
    nonce=$(header_of "$out_file" DPoP-Nonce)
    if [ "$code" -lt 300 ] 2>/dev/null || [ -z "$nonce" ] || [ "$try" = 2 ]; then break; fi
  done
  echo "$code"
}

step "Images from the working tree"
docker build -q -f deployment/docker/token-store/Dockerfile -t "$host_reg/token-store:verify" . >/dev/null
docker build -q -f deployment/docker/connector/Dockerfile -t "$host_reg/connector:verify" . >/dev/null

step "Cluster and registry"
kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
docker rm -f "$reg_name" >/dev/null 2>&1 || true
kind create cluster --name "$cluster" --image "$KIND_NODE_IMAGE" --wait 180s --config - <<'EOF' >/dev/null
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
  - |-
    [plugins."io.containerd.grpc.v1.cri".registry]
      config_path = "/etc/containerd/certs.d"
EOF
docker run -d --name "$reg_name" --network kind -p "$host_reg:5000" "$REGISTRY_IMAGE" >/dev/null
for node in $(kind get nodes --name "$cluster"); do
  docker exec "$node" mkdir -p "/etc/containerd/certs.d/$reg"
  printf '[host."http://%s"]\n' "$reg" | docker exec -i "$node" cp /dev/stdin "/etc/containerd/certs.d/$reg/hosts.toml"
done
docker push -q "$host_reg/token-store:verify" >/dev/null
docker push -q "$host_reg/connector:verify" >/dev/null
store_digest=$(docker image inspect --format '{{index .RepoDigests 0}}' "$host_reg/token-store:verify" | sed 's/.*@//')
connector_digest=$(docker image inspect --format '{{index .RepoDigests 0}}' "$host_reg/connector:verify" | sed 's/.*@//')
echo "  connector image $reg/connector@$connector_digest"

step "PostgreSQL and OpenBao from the pinned images, the Secrets, the transit key"
kubectl create namespace "$ns" >/dev/null
registrar_secret=$(hex 24)
kubectl -n "$ns" create secret generic token-store-database --from-literal=url="$db_url" >/dev/null
# The connector's credentials Secret: the key-value store token and the three secrets of its own.
kubectl -n "$ns" create secret generic connector-credentials --from-literal=openbao-token="$bao_root" \
  --from-literal=token-hmac="$(hex 24)" --from-literal=registration-hmac="$(hex 24)" \
  --from-literal=registrar-secret="$registrar_secret" >/dev/null
# PostgreSQL keeps its data on a volume: the outage row scales it to zero and back, and the schema,
# the clients and the tokens must survive that.
kubectl -n "$ns" apply -f - <<EOF >/dev/null
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: postgres-data
spec:
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 1Gi
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: postgres
spec:
  replicas: 1
  strategy: {type: Recreate}
  selector:
    matchLabels: {app: postgres}
  template:
    metadata:
      labels: {app: postgres}
    spec:
      containers:
        - name: postgres
          image: "$POSTGRES_IMAGE"
          env:
            - {name: POSTGRES_PASSWORD, value: "$db_password"}
            - {name: POSTGRES_DB, value: tokenstore}
            - {name: PGDATA, value: /var/lib/postgresql/data/pgdata}
          ports:
            - containerPort: 5432
          volumeMounts:
            - {name: data, mountPath: /var/lib/postgresql/data}
          readinessProbe:
            exec:
              command: [pg_isready, -h, 127.0.0.1, -U, postgres, -d, tokenstore]
            periodSeconds: 2
      volumes:
        - name: data
          persistentVolumeClaim: {claimName: postgres-data}
---
apiVersion: v1
kind: Service
metadata:
  name: postgres
spec:
  selector: {app: postgres}
  ports:
    - port: 5432
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: openbao
spec:
  replicas: 1
  selector:
    matchLabels: {app: openbao}
  template:
    metadata:
      labels: {app: openbao}
    spec:
      containers:
        - name: openbao
          image: "$OPENBAO_IMAGE"
          args: [server, -dev]
          env:
            - {name: BAO_DEV_ROOT_TOKEN_ID, value: "$bao_root"}
            - {name: BAO_DEV_LISTEN_ADDRESS, value: "0.0.0.0:8200"}
            - {name: SKIP_SETCAP, value: "true"}
          ports:
            - containerPort: 8200
          readinessProbe:
            httpGet: {path: /v1/sys/health, port: 8200}
            periodSeconds: 2
---
apiVersion: v1
kind: Service
metadata:
  name: openbao
spec:
  selector: {app: openbao}
  ports:
    - port: 8200
EOF
kubectl -n "$ns" rollout status deploy/postgres --timeout=180s >/dev/null
kubectl -n "$ns" rollout status deploy/openbao --timeout=180s >/dev/null
bao secrets enable transit >/dev/null
bao write -f transit/keys/connector-at type=ecdsa-p256 exportable=false allow_plaintext_backup=false >/dev/null
if [ "$(bao read -field=latest_version transit/keys/connector-at)" = 1 ]; then pass "the transit key connector-at exists at version 1"; else fail "the transit key was not created"; fi

host_kind=local
if [ -n "${GITHUB_ACTIONS:-}" ]; then host_kind=ci; fi
{
  echo "{"
  echo "  \"commit\": \"$(git rev-parse HEAD)\","
  echo "  \"tree\": \"$(if [ -n "$(git status --porcelain)" ]; then echo dirty; else echo clean; fi)\","
  echo "  \"host_kind\": \"$host_kind\","
  echo "  \"date\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\","
  echo "  \"helm\": \"$(helm version --short)\","
  echo "  \"kind\": \"$(kind version | cut -d' ' -f2)\","
  echo "  \"kind_node_image\": \"$KIND_NODE_IMAGE\","
  echo "  \"postgres_image\": \"$POSTGRES_IMAGE\","
  echo "  \"openbao_image\": \"$OPENBAO_IMAGE\","
  echo "  \"registry_image\": \"$REGISTRY_IMAGE\","
  echo "  \"token_store_image\": \"$reg/token-store@$store_digest\","
  echo "  \"connector_image\": \"$reg/connector@$connector_digest\""
  echo "}"
} > "$out/environment.json"

step "The Istio CRDs the chart's PeerAuthentication needs"
crds="${BIN:-.tools/bin}/istio-crds"
if [ ! -d "$crds" ]; then scripts/tools/install.sh "$work/tools" istio-crds >/dev/null; crds="$work/tools/istio-crds"; fi
kubectl apply --server-side -f "$crds/" >/dev/null
kubectl wait --for condition=established --timeout=60s -f "$crds/" >/dev/null

step "The connector: installed and ready"
endpoint="http://ztd-connector.$ns.svc:8080/oauth2/register"
# The chart's NetworkPolicy admits no caller and no dependency until the deployment names its lanes,
# and kind enforces it: the registration pods in, PostgreSQL and OpenBao out; the migration Job has
# its own lane to PostgreSQL.
cat > "$work/connector-network.yaml" <<EOF
schema:
  enabled: true
  image: {repository: "$reg/token-store", digest: "$store_digest"}
  egress:
    - to:
        - podSelector:
            matchLabels: {app: postgres}
      ports: [{port: 5432, protocol: TCP}]
networkPolicy:
  ingressFrom:
    - podSelector:
        matchLabels: {facis.verify/role: register}
  egress:
    - to:
        - podSelector:
            matchLabels: {app: postgres}
      ports: [{port: 5432, protocol: TCP}]
    - to:
        - podSelector:
            matchLabels: {app: openbao}
      ports: [{port: 8200, protocol: TCP}]
EOF
# A schema account made by hand, as a zone that migrated with its own Job has: the hook replaces it.
kubectl -n "$ns" create serviceaccount ztd-connector-schema >/dev/null
helm install connector deployment/helm/connector -n "$ns" -f "$work/connector-network.yaml" \
  --set "image.repository=$reg/connector" --set "image.digest=$connector_digest" \
  --set zone=b --set database.existingSecret=token-store-database --set credentials.existingSecret=connector-credentials \
  --set openbao.address=http://openbao:8200 --set openbao.signingKey=connector-at --set openbao.signingKeyVersion=1 \
  --set "oauth.issuer=$issuer" --set "oauth.registrationEndpoint=$endpoint" \
  --set 'oauth.registrarScopes={connector:client_registration,resource.read}' --set "oauth.registrarAudiences={$endpoint,$resource}" \
  --set verifiedPresentation.enabled=false \
  --wait --timeout 3m >/dev/null
latest=$(find services/token-store/internal/schema/migrations -name '*.up.sql' | sort | tail -1)
want=$((10#$(basename "$latest" | cut -d_ -f1)))
schema_version() { psql "SELECT coalesce(max(version), 0) FROM schema_migrations"; }
if [ "$(schema_version)" = "$want" ]; then pass "the chart's hook applied the schema to version $want on an empty database"; else fail "schema at version $(schema_version), not $want"; fi
if [ "$(kubectl -n "$ns" get serviceaccount ztd-connector-schema -o jsonpath='{.metadata.labels.app\.kubernetes\.io/managed-by}')" = Helm ]; then
  pass "the hook replaced the schema account made by hand with the chart's"
else
  fail "the schema account is not the chart's"
fi
start_proxy
rid="verify-ready-$(hex 4)"
code=$(probe 9090 /readyz "$out/readyz.json" -D "$out/readyz-headers.txt" -H "x-request-id: $rid")
if [ "$code" = 200 ] && [ "$(word "$out/readyz.json" postgres)" = ok ] && [ "$(word "$out/readyz.json" openbao)" = ok ] &&
   [ "$(word "$out/readyz.json" signing_key)" = ok ] && [ "$(word "$out/readyz.json" registrar)" = ok ]; then
  pass "/readyz answers 200 with postgres, openbao, signing_key and registrar ok"
else
  fail "/readyz: $code $(cat "$out/readyz.json" 2>/dev/null)"
fi
if grep -qi "^x-request-id: $rid" "$out/readyz-headers.txt"; then pass "the response echoes the caller's x-request-id"; else fail "x-request-id not echoed"; fi
code=$(probe 9090 /healthz "$out/healthz.txt")
if [ "$code" = 200 ]; then pass "/healthz answers 200"; else fail "/healthz answered $code"; fi
code=$(probe 8080 /.well-known/jwks.json "$out/jwks.json")
if [ "$code" = 200 ] && grep -q '"alg":"ES256"' "$out/jwks.json"; then pass "the API port publishes the ES256 signing key"; else fail "jwks: $code"; fi

step "A database behind the connector's schema: not ready, and the upgrade applies it"
# The connector needs the migrations up to its schemaVersion; later ones (the token store's own) leave
# it ready. Revert from the newest down to that version, so the database is behind what it needs.
need=$(sed -n 's/^const schemaVersion = \([0-9][0-9]*\)$/\1/p' services/connector/server.go)
[ -n "$need" ] && [ "$need" -le "$want" ] || { fail "the connector's schemaVersion could not be read"; exit 1; }
for down in $(find services/token-store/internal/schema/migrations -name '*.down.sql' | sort -r); do
  v=$((10#$(basename "$down" | cut -d_ -f1)))
  [ "$v" -ge "$need" ] || break
  psql "$(cat "$down") DELETE FROM schema_migrations WHERE version = $v" >/dev/null
done
code=$(probe 9090 /readyz "$work/readyz-behind.json")
if [ "$code" = 503 ] && [ "$(word "$work/readyz-behind.json" postgres)" = schema_behind ]; then
  pass "with migrations $need to $want reverted /readyz answers 503 with postgres schema_behind"
else
  fail "/readyz behind: $code $(cat "$work/readyz-behind.json" 2>/dev/null)"
fi
helm upgrade connector deployment/helm/connector -n "$ns" --reuse-values --wait --timeout 3m >/dev/null
code=$(probe 9090 /readyz "$work/readyz-current.json")
if [ "$(schema_version)" = "$want" ] && [ "$code" = 200 ]; then
  pass "the upgrade's hook applied migration $want and /readyz answers 200"
else
  fail "after the upgrade: schema $(schema_version), /readyz $code"
fi

step "A participant registers through the registrar, with connector register from the connector image"
ok_rid="verify-ok-$(hex 4)"
refused_rid="verify-refused-$(hex 4)"
kubectl -n "$ns" create configmap register-refused --from-literal=metadata.json="{\"client_name\":\"verify-refused\",\"grant_types\":[\"client_credentials\"],\"token_endpoint_auth_method\":\"client_secret_basic\",\"scope\":\"resource.read\",\"dpop_bound_access_tokens\":false,\"audience\":[\"$resource\"]}" >/dev/null
register_pod() { # register_pod NAME REQUEST_ID ARGS...
  local name=$1 req=$2
  shift 2
  local args=""
  for a in "$@"; do args="$args, \"$a\""; done
  kubectl -n "$ns" apply -f - <<EOF >/dev/null
apiVersion: v1
kind: Pod
metadata:
  name: $name
  labels: {facis.verify/role: register}
spec:
  restartPolicy: Never
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    fsGroup: 65532
    seccompProfile: {type: RuntimeDefault}
  initContainers:
    - name: register
      image: "$reg/connector@$connector_digest"
      args: ["register", "--connector", "http://ztd-connector.$ns.svc:8080", "--registrar-id", "ztd-registrar",
             "--registrar-secret-file", "/var/run/secrets/connector/registrar-secret", "--out", "/out/credentials.json",
             "--request-id", "$req"$args]
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts:
        - {name: secrets, mountPath: /var/run/secrets/connector, readOnly: true}
        - {name: out, mountPath: /out}
        - {name: metadata, mountPath: /etc/reg, readOnly: true}
  containers:
    - name: holder
      image: "$TEST_BASE_IMAGE"
      command: [sleep, "600"]
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts:
        - {name: out, mountPath: /out, readOnly: true}
  volumes:
    - name: secrets
      secret: {secretName: connector-credentials, defaultMode: 0400, items: [{key: registrar-secret, path: registrar-secret}]}
    - name: out
      emptyDir: {}
    - name: metadata
      configMap: {name: register-refused}
EOF
}
register_pod register-ok "$ok_rid" --client-name verify-participant --scope resource.read --audience "$resource"
if kubectl -n "$ns" wait --for=condition=Ready pod/register-ok --timeout=120s >/dev/null 2>&1; then
  pass "the registration pod registered and holds the credentials file"
else
  fail "the registration pod did not come up: $(kubectl -n "$ns" logs register-ok -c register 2>&1 | tail -3)"
fi
kubectl -n "$ns" logs register-ok -c register > "$out/register-ok.txt" 2>&1 || true
credentials=$(kubectl -n "$ns" exec register-ok -c holder -- cat /out/credentials.json 2>/dev/null || true)
client_id=$(printf '%s' "$credentials" | jq -r '.client_id // empty' 2>/dev/null || true)
client_secret=$(printf '%s' "$credentials" | jq -r '.client_secret // empty' 2>/dev/null || true)
if [ "$(printf '%s' "$credentials" | jq -c 'keys' 2>/dev/null)" = '["client_id","client_secret"]' ] && [ ${#client_id} = 64 ] && [ ${#client_secret} = 32 ]; then
  pass "the credentials file holds exactly client_id (64) and client_secret (32)"
else
  fail "credentials file: $(printf '%s' "$credentials" | jq -c 'keys' 2>/dev/null) id ${#client_id} secret ${#client_secret}"
fi
echo "client_id: $client_id" >> "$out/register-ok.txt"
if [ -n "$client_id" ] && grep -q "^registered client_id=$client_id " "$out/register-ok.txt" && ! leaks "$out/register-ok.txt" "$client_secret"; then
  pass "register printed the client id and never the secret"
else
  fail "register's output: $(grep -v "registered client_id" "$out/register-ok.txt" | head -2)"
fi

step "A registration the policy refuses"
register_pod register-refused "$refused_rid" --metadata-file /etc/reg/metadata.json
for _ in $(seq 1 60); do
  exit_code=$(kubectl -n "$ns" get pod register-refused -o jsonpath='{.status.initContainerStatuses[0].state.terminated.exitCode}' 2>/dev/null || true)
  if [ -n "$exit_code" ]; then break; fi
  sleep 2
done
kubectl -n "$ns" logs register-refused -c register > "$out/register-refused.txt" 2>&1 || true
if [ "${exit_code:-}" = 1 ] && grep -q "registration refused: registration_rejected (400): dpop_bound_access_tokens must be true" "$out/register-refused.txt"; then
  pass "the refused registration exited 1 with the specific error"
else
  fail "refused registration: exit ${exit_code:-none}: $(tail -2 "$out/register-refused.txt")"
fi

# The outage rows: PostgreSQL, then OpenBao, cut off after the start, each put back by undo_outage
# whatever happens. The requests go from a client pod to the connector's pod itself, not through its
# Service, which leaves out a pod that is not ready: the answers are the connector's own. What a row
# would have written is read once the dependency is back, from the moment it was cut off, and a read
# that fails fails the check.
step "Outage rows: a client pod, and a token before any outage"
kubectl -n "$ns" apply -f - <<EOF >/dev/null
apiVersion: v1
kind: Pod
metadata:
  name: client
  labels: {facis.verify/role: register}
spec:
  containers:
    - name: curl
      image: "$CURL_IMAGE"
      command: [sh, -c, 'while true; do sleep 3600; done']
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: {drop: [ALL]}
EOF
kubectl -n "$ns" wait --for=condition=Ready pod/client --timeout=120s >/dev/null
connector_url() { echo "http://$(kubectl -n "$ns" get pod "$(connector_pod)" -o jsonpath='{.status.podIP}'):8080"; }
pod_identity() { kubectl -n "$ns" get pod "$(connector_pod)" -o jsonpath='{.metadata.uid} {.status.containerStatuses[0].restartCount}' 2>/dev/null || true; }
# written_since TIME: "TOKENS CLIENTS", the token and client rows written from TIME on; "unread" when
# the database cannot be read.
written_since() {
  psql "SELECT (SELECT count(*) FROM oauth2_token WHERE requested_at >= '$1') || ' ' || (SELECT count(*) FROM oauth2_client WHERE created_at >= '$1')" 2>/dev/null || echo unread
}
# outage_token NAME: a client_credentials token request as the registrar, with a fresh DPoP key;
# prints the code. The answer goes to NAME-token.json, a token in it replaced by its length.
outage_token() {
  local code
  openssl ecparam -name prime256v1 -genkey -noout -out "$work/dpop.pem" 2>/dev/null
  code=$(dpop_call "$work/dpop.pem" "$(connector_url)/oauth2/token" "$work/token.http" -H "x-request-id: verify-$1-$(hex 4)" \
    -u "ztd-registrar:$registrar_secret" --data-urlencode grant_type=client_credentials \
    --data-urlencode scope=connector:client_registration --data-urlencode "audience=$endpoint")
  body_of "$work/token.http" | jq -c '.access_token |= (if . then "<redacted: \(length) characters>" else . end)' \
    > "$out/$1-token.json" 2>/dev/null || echo '"not JSON"' > "$out/$1-token.json"
  echo "$code"
}
# outage_register NAME: connector register from the connector's image, its registrar token asked of
# the connector's pod; prints its exit code, its output goes to NAME-register.txt.
outage_register() {
  local exit_code=""
  register_pod "register-$1" "verify-$1-register-$(hex 4)" --connector "$(connector_url)" --registration-endpoint "$endpoint" \
    --client-name "verify-$1" --scope resource.read --audience "$resource"
  for _ in $(seq 1 60); do
    exit_code=$(kubectl -n "$ns" get pod "register-$1" -o jsonpath='{.status.initContainerStatuses[0].state.terminated.exitCode}' 2>/dev/null || true)
    if [ -n "$exit_code" ]; then break; fi
    sleep 2
  done
  kubectl -n "$ns" logs "register-$1" -c register > "$out/$1-register.txt" 2>&1 || true
  kubectl -n "$ns" delete pod "register-$1" --wait=false >/dev/null 2>&1 || true
  echo "${exit_code:-none}"
}
# refused_while_cut ROW NAME CODE REASON EXIT LINE: with the dependency cut off, /healthz stays 200,
# a token request answers CODE with REASON and no token, and connector register exits EXIT with LINE
# in its output.
refused_while_cut() {
  local row=$1 name=$2 code reason exit_code
  code=$(probe 9090 /healthz "$out/$name-healthz.txt")
  if [ "$code" = 200 ]; then pass "$row: /healthz stays 200"; else fail "$row: /healthz answered $code"; fi
  code=$(outage_token "$name")
  reason=$(jq -r '.reason // empty' "$out/$name-token.json" 2>/dev/null || true)
  if [ "$code" = "$3" ] && [ "$reason" = "$4" ] && ! jq -e '.access_token' "$out/$name-token.json" >/dev/null 2>&1; then
    pass "$row: a token request answers $3 $4, with no token"
  else
    fail "$row: a token request answers $code ${reason:-without a reason}, want $3 $4: $(head -c 300 "$out/$name-token.json")"
  fi
  exit_code=$(outage_register "$name")
  if [ "$exit_code" = "$5" ] && grep -qF -- "$6" "$out/$name-register.txt"; then
    pass "$row: connector register is refused at its registrar token, exit $5"
  else
    fail "$row: connector register exited $exit_code: $(tail -2 "$out/$name-register.txt")"
  fi
}
# back_as_before ROW NAME SINCE POD: once the dependency is back, the same pod (POD: its uid and
# restart count before the cut) is ready with every check ok, with no step in between; nothing was
# written while it was cut off; and it issues a token, one token row.
back_as_before() {
  local row=$1 name=$2 since=$3 before=$4 now code
  if wait_until 180 ready_words "$out/$name-back-readyz.json" 200 ok ok ok; then
    pass "$row: /readyz answers 200 again with every check ok, with no step in between"
  else
    fail "$row: readiness once it is back: $(cat "$out/$name-back-readyz.json" 2>/dev/null)"
  fi
  now=$(pod_identity)
  printf 'before: %s\nafter:  %s\n' "$before" "$now" > "$out/$name-pod.txt"
  if [ -n "$before" ] && [ "$now" = "$before" ]; then
    pass "$row: the same pod, never restarted (uid and restart count unchanged)"
  else
    fail "$row: the pod was '$before' before, '$now' after"
  fi
  if [ "$(written_since "$since")" = "0 0" ]; then
    pass "$row: no token row and no client row written while it was cut off"
  else
    fail "$row: written while cut off (tokens clients): $(written_since "$since")"
  fi
  code=$(outage_token "$name-back")
  if [ "$code" = 200 ] && [ "$(jq -r '.token_type // empty' "$out/$name-back-token.json")" = DPoP ] && [ "$(written_since "$since")" = "1 0" ]; then
    pass "$row: a token is issued again, one token row"
  else
    fail "$row: token once it is back: $code, rows $(written_since "$since"): $(head -c 300 "$out/$name-back-token.json")"
  fi
}
code=$(outage_token baseline)
if [ "$code" = 200 ] && [ "$(jq -r '.token_type // empty' "$out/baseline-token.json")" = DPoP ]; then
  pass "from the client pod the registrar obtains a DPoP-bound token from the connector's pod"
else
  fail "token before any outage: $code $(head -c 300 "$out/baseline-token.json")"
fi

step "PostgreSQL scaled to zero after the start, then back"
before=$(pod_identity)
since=$(psql "SELECT now()")
pg_replicas=$(kubectl -n "$ns" get deploy postgres -o jsonpath='{.spec.replicas}')
[ -n "$pg_replicas" ] || { fail "the postgres Deployment's replicas could not be read"; exit 1; }
outage=postgres
kubectl -n "$ns" scale deploy/postgres --replicas=0 >/dev/null
kubectl -n "$ns" wait --for=delete pod -l app=postgres --timeout=90s >/dev/null 2>&1 || true
if wait_until 90 ready_words "$out/postgres-down-readyz.json" 503 unreachable ok ok; then
  pass "postgres down: /readyz answers 503 with postgres unreachable; openbao, signing_key and registrar ok"
else
  fail "postgres down: /readyz: $(cat "$out/postgres-down-readyz.json" 2>/dev/null)"
fi
# The client cannot be read, which the library answers as a failed client authentication.
refused_while_cut "postgres down" postgres-down 401 invalid_client 1 "registrar token refused: invalid_client (401)"
undo_outage
kubectl -n "$ns" rollout status deploy/postgres --timeout=180s >/dev/null
back_as_before "postgres down" postgres "$since" "$before"

step "OpenBao cut off after the start, then back"
# A partition, not a stop: the dev-mode server keeps its keys in memory, which a restart would lose.
# The Service's selector is pointed at no pod, then restored exactly as it was read.
before=$(pod_identity)
since=$(psql "SELECT now()")
bao_selector=$(kubectl -n "$ns" get service openbao -o jsonpath='{.spec.selector}')
[ -n "$bao_selector" ] || { fail "the openbao Service's selector could not be read"; exit 1; }
outage=openbao
kubectl -n "$ns" patch service openbao --type=merge -p '{"spec":{"selector":{"app":"nobody"}}}' >/dev/null
if wait_until 90 bao_cut_off "$out/openbao-down-readyz.json"; then
  pass "openbao cut off: /readyz answers 503 with openbao and signing_key unreachable; postgres and registrar ok"
else
  fail "openbao cut off: /readyz: $(cat "$out/openbao-down-readyz.json" 2>/dev/null)"
fi
# The signature fails: a failure of the connector's own, server_error (TOK-SERVER-ERROR).
refused_while_cut "openbao cut off" openbao-down 500 server_error 3 "registrar token: connectorclient: server error from the peer (500)"
undo_outage
if [ "$(kubectl -n "$ns" get service openbao -o jsonpath='{.spec.selector}')" = "$bao_selector" ]; then
  pass "openbao cut off: the Service's selector is restored exactly"
else
  fail "openbao cut off: the Service's selector is $(kubectl -n "$ns" get service openbao -o jsonpath='{.spec.selector}'), was $bao_selector"
fi
back_as_before "openbao cut off" openbao "$since" "$before"
leaked=""
for record in baseline-token.json postgres-down-token.json postgres-down-register.txt postgres-back-token.json \
  openbao-down-token.json openbao-down-register.txt openbao-back-token.json; do
  if leaks "$out/$record" "$registrar_secret" "$bao_root" "$db_password" || grep -qE 'eyJ[A-Za-z0-9_-]+\.' "$out/$record" 2>/dev/null; then
    leaked="$leaked $record"
  fi
done
if [ -z "$leaked" ]; then pass "no secret and no token in the outage records"; else fail "a secret or a token in:$leaked"; fi

step "The audit trail and the security-state events"
psql "SELECT kind || ' | ' || coalesce(client_id, '-') || ' | ' || coalesce(reason_code, '-') || ' | ' || coalesce(correlation_id, '-') || ' | ' || detail::text FROM audit_event WHERE kind LIKE 'registration.%' ORDER BY event_id" > "$out/audit-events.txt"
rows=$(wc -l < "$out/audit-events.txt" | tr -d ' ')
if [ "$rows" = 2 ]; then pass "two registration decisions in the audit trail"; else fail "$rows registration rows: $(cat "$out/audit-events.txt")"; fi
if grep -q "^registration.accepted | $client_id | - | $ok_rid | .*\"registrar\": \"ztd-registrar\"" "$out/audit-events.txt"; then
  pass "the accepted row names the client, the registrar and the request"
else
  fail "accepted row: $(head -1 "$out/audit-events.txt")"
fi
if grep -q "^registration.refused | ztd-registrar | TOK-REGISTRATION-REJECTED | $refused_rid | .*\"rule\": \"dcr.dpop_bound\"" "$out/audit-events.txt"; then
  pass "the refused row names the registrar, the reason code and the rule"
else
  fail "refused row: $(tail -1 "$out/audit-events.txt")"
fi
if [ "$(psql "SELECT count(*) FROM oauth2_client")" = 2 ]; then pass "the refusal left no client: registrar and one registered"; else fail "$(psql "SELECT count(*) FROM oauth2_client") clients"; fi
if ! leaks "$out/audit-events.txt" "$client_secret" "$registrar_secret"; then pass "no secret in the audit trail"; else fail "a secret reached the audit trail"; fi

pod=$(connector_pod)
kubectl -n "$ns" logs "$pod" > "$out/connector-logs.txt"
if jq -e . "$out/connector-logs.txt" >/dev/null 2>&1; then
  pass "every record the connector wrote is JSON"
  jq -c 'select(.kind == "token_event")' "$out/connector-logs.txt" > "$out/if01-events.jsonl"
  events=$(wc -l < "$out/if01-events.jsonl" | tr -d ' ')
  first=$(sed -n '1p' "$out/if01-events.jsonl"); second=$(sed -n '2p' "$out/if01-events.jsonl")
  if [ "$events" = 2 ] &&
     [ "$(printf '%s' "$first" | jq -r '[.source, .seq, .payload.state, .correlation_id] | join(" ")')" = "connector-b 0 registered $ok_rid" ] &&
     [ "$(printf '%s' "$second" | jq -r '[.source, .seq, .payload.state, .payload.reason_code, .payload.rule_id, .correlation_id] | join(" ")')" = "connector-b 1 refused TOK-REGISTRATION-REJECTED dcr.dpop_bound $refused_rid" ] &&
     [ "$(printf '%s' "$first" | jq -r .run_id)" = "$(printf '%s' "$second" | jq -r .run_id)" ]; then
    pass "two security-state events: registered then refused, in sequence, with the requests' correlation ids"
  else
    fail "events: $(cat "$out/if01-events.jsonl")"
  fi
  uncorrelated=$(jq -c 'select(.msg == "request" and ((.correlation_id // "") == ""))' "$out/connector-logs.txt" | wc -l | tr -d ' ')
  if [ "$uncorrelated" = 0 ]; then pass "every request record carries a correlation_id"; else fail "$uncorrelated request records lack a correlation_id"; fi
else
  fail "a record the connector wrote is not JSON"
fi
# A credential header's value is a scheme and a token: "DPoP x.y", "Bearer x.y". The records never
# name a header, so "Authorization" itself must not appear either.
if ! leaks "$out/connector-logs.txt" "$client_secret" "$registrar_secret" "$bao_root" "$db_password" "postgres://" "Authorization" &&
   ! grep -qE '(DPoP|Bearer) [A-Za-z0-9_-]+\.[A-Za-z0-9_.-]+' "$out/connector-logs.txt"; then
  pass "no secret, token, proof or credential header in the records"
else
  fail "a secret or a header reached the records"
fi

step "Identity and no restart"
sa=$(kubectl -n "$ns" get pod "$pod" -o jsonpath='{.spec.serviceAccountName}')
label=$(kubectl -n "$ns" get pod "$pod" -o jsonpath='{.metadata.labels.spiffe\.io/spire-managed-identity}')
restarts=$(kubectl -n "$ns" get pod "$pod" -o jsonpath='{.status.containerStatuses[0].restartCount}')
printf 'serviceAccountName: %s\nspiffe.io/spire-managed-identity: %s\nrestartCount: %s\n' "$sa" "$label" "$restarts" > "$out/identity.txt"
if [ "$sa" = ztd-connector ] && [ "$label" = true ]; then pass "the pod runs as ServiceAccount ztd-connector with the identity label"; else fail "identity: serviceAccountName=$sa label=$label"; fi
if [ "$restarts" = 0 ]; then pass "the container never restarted"; else fail "the container restarted $restarts times"; fi

step "Drain on scale to zero, then uninstall"
kubectl -n "$ns" logs -f "$pod" > "$out/drain.txt" 2>/dev/null &
logs_pid=$!
kubectl -n "$ns" scale deploy/ztd-connector --replicas=0 >/dev/null
kubectl -n "$ns" wait --for=delete "pod/$pod" --timeout=90s >/dev/null 2>&1 || true
wait "$logs_pid" 2>/dev/null || true
if grep -q '"msg":"draining"' "$out/drain.txt" && grep -q '"msg":"connector stopped"' "$out/drain.txt"; then pass "the connector drained and stopped on its own"; else fail "no drain records: $(tail -2 "$out/drain.txt")"; fi
helm uninstall connector -n "$ns" --wait --timeout 3m >/dev/null
if [ "$(schema_version)" = "$want" ]; then pass "the uninstall left the schema in place, at version $want"; else fail "schema at version $(schema_version) after the uninstall"; fi

step "Verdict"
if [ "$failures" = 0 ]; then verdict=PASS; else verdict=FAIL; fi
{
  echo "Connector chart and registration path on kind"
  echo
  cat "$out/lifecycle.txt"
  echo
  echo "verdict: $verdict"
} > "$out/verdict.txt"
echo "verdict: $verdict ($failures failed)"
[ "$failures" = 0 ]
