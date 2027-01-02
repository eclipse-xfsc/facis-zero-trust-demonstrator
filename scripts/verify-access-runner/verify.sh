#!/usr/bin/env bash
# Proves the privileged-operations runner (services/accessrunner) against a throwaway kind cluster
# and a Keycloak container: the realm applied by the Keycloak chart's own import job with the
# runner's clients, the access chart installed for its ServiceAccount and roles, then
# TestRunnerAgainstKindAndKeycloak, which logs callers in through the PKCE flow, performs every
# operation and every refusal, and checks their effect, or its absence, on the cluster and in Keycloak.
# The test ends by closing the bootstrap (scripts/access/close-bootstrap.sh) and proving cluster-admin
# through approved, expiring grants only; this script then shows the realm import's credential refused,
# also after a Keycloak restart. Last it runs the two recoveries of docs/privileged-access.md, a temporary
# Keycloak administrator and the node's break-glass kubeconfig, and the closing that ends both.
# Needs docker, kind, kubectl, helm, openssl, python3 with PyYAML and go. KEEP=1 leaves everything.
# CLUSTER names the kind cluster (ztd-access); OUT, a directory, keeps the test's and the checks' output.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env

cluster="${CLUSTER:-ztd-access}"
net="$cluster-$$"
kc="$cluster-kc-$$"
work="$(mktemp -d)"
export KUBECONFIG="$work/kubeconfig"
cleanup() {
  [ -n "${KEEP:-}" ] && return
  kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
  docker rm -f "$kc" >/dev/null 2>&1 || true
  docker volume rm "$kc" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
kind create cluster --name "$cluster" --image "$KIND_NODE_IMAGE" --wait 180s >/dev/null 2>&1
for ns in ztd-access ztd-data ztd-other; do kubectl create namespace "$ns" >/dev/null; done
for ns in ztd-data ztd-other; do
  kubectl -n "$ns" create deployment app --image "$WHOAMI_IMAGE" >/dev/null
done
for ns in ztd-data ztd-other; do kubectl -n "$ns" rollout status deployment/app --timeout=180s >/dev/null; done

# Keycloak, and its realm applied by the chart's import job, as verify-crypto-baseline does.
kc_image=$(sed -n 's/^  image: \(quay.io\/keycloak\/.*\)/\1/p' deployment/helm/facis-ztd-keycloak/values.yaml)
cli_image=$(sed -n 's/^  image: \(docker.io\/adorsys\/.*\)/\1/p' deployment/helm/facis-ztd-keycloak/values.yaml)
admin_pass=$(openssl rand -hex 16)
runner_secret=$(openssl rand -hex 24)
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
redirect="https://127.0.0.1:$port/it-callback"
# The realm requires TLS for every connection: Keycloak serves HTTPS with a throwaway CA's certificate
# for 127.0.0.1, and plain HTTP only inside the Docker network for the import job.
mkdir -p "$work/tls"
openssl req -x509 -sha256 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -pkeyopt ec_param_enc:named_curve -nodes -days 1 -subj "/CN=ztd-access test CA" \
  -keyout "$work/tls/ca.key" -out "$work/tls/ca.crt" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -pkeyopt ec_param_enc:named_curve -nodes -subj "/CN=127.0.0.1" \
  -keyout "$work/tls/tls.key" -out "$work/tls/tls.csr" 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1\n' >"$work/tls/ext"
openssl x509 -req -sha256 -in "$work/tls/tls.csr" -CA "$work/tls/ca.crt" -CAkey "$work/tls/ca.key" -CAcreateserial -days 1 \
  -extfile "$work/tls/ext" -out "$work/tls/tls.crt" 2>/dev/null
chmod 0644 "$work/tls/tls.key"
# The runner's own certificate, from the same CA.
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -pkeyopt ec_param_enc:named_curve -nodes -subj "/CN=127.0.0.1" \
  -keyout "$work/tls/runner.key" -out "$work/tls/runner.csr" 2>/dev/null
openssl x509 -req -sha256 -in "$work/tls/runner.csr" -CA "$work/tls/ca.crt" -CAkey "$work/tls/ca.key" -CAcreateserial -days 1 \
  -extfile "$work/tls/ext" -out "$work/tls/runner.crt" 2>/dev/null
docker network create "$net" >/dev/null
docker run -d --name "$kc" --network "$net" -p "127.0.0.1:$port:8443" -v "$work/tls:/certs:ro" -v "$kc:/opt/keycloak/data" \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$admin_pass" "$kc_image" start-dev \
  --https-certificate-file=/certs/tls.crt --https-certificate-key-file=/certs/tls.key >/dev/null
helm template kc deployment/helm/facis-ztd-keycloak --set accessRunner.enabled=true --set accessRunner.secretRef.name=runner \
  --set "accessRunner.redirectUris={$redirect}" >"$work/keycloak.yaml"
python3 - "$work/keycloak.yaml" "$work/realm.json" <<'PY'
import sys, yaml
for d in yaml.safe_load_all(open(sys.argv[1])):
    if d and d["kind"] == "ConfigMap" and "facis-ztd.json" in d.get("data", {}):
        open(sys.argv[2], "w").write(d["data"]["facis-ztd.json"])
PY
realm_import() { # [administrator] [password]: the bootstrap administrator when not given
docker run --rm --network "$net" -v "$work/realm.json:/config/facis-ztd.json:ro" \
  -e KEYCLOAK_URL="http://$kc:8080" -e KEYCLOAK_USER="${1:-admin}" -e KEYCLOAK_PASSWORD="${2:-$admin_pass}" \
  -e KEYCLOAK_AVAILABILITYCHECK_ENABLED=true -e KEYCLOAK_AVAILABILITYCHECK_TIMEOUT=300s \
  -e IMPORT_FILES_LOCATIONS=/config/facis-ztd.json -e IMPORT_CACHE_ENABLED=false \
  -e IMPORT_REMOTESTATE_ENABLED=true -e IMPORT_REMOTESTATE_ENCRYPTIONKEY="$admin_pass" \
  -e IMPORT_VARSUBSTITUTION_ENABLED=true -e IMPORT_VARSUBSTITUTION_NESTED=false \
  -e IMPORT_USERS_MERGEROLES=false -e IMPORT_USERS_MERGEGROUPS=false -e LOGGING_LEVEL_ROOT=WARN \
  -e DEMO_OPERATOR_PASSWORD_JSON="\"$admin_pass-1\"" -e DEMO_OBSERVER_PASSWORD_JSON="\"$admin_pass-2\"" \
  -e BDD_OPERATOR_PASSWORD_JSON="\"$admin_pass-3\"" -e BDD_OBSERVER_PASSWORD_JSON="\"$admin_pass-4\"" \
  -e ACCESS_RUNNER_SECRET="$runner_secret" \
  "$cli_image" --import.managed.client=no-delete --import.managed.role=no-delete \
  --import.managed.client-scope=no-delete --import.managed.required-action=no-delete
}
realm_import >"$work/import.log" 2>&1 || { cat "$work/import.log"; exit 1; }

# The node's own super-admin kubeconfig (group system:masters), reached only through the node: the
# break-glass root of trust, kept by the closing; the test observes with it after closing.
docker exec "$cluster-control-plane" cat /etc/kubernetes/super-admin.conf >"$work/breakglass.kubeconfig"
chmod 600 "$work/breakglass.kubeconfig"
kubectl --kubeconfig "$work/breakglass.kubeconfig" config set-cluster "$(kubectl --kubeconfig "$work/breakglass.kubeconfig" config view -o jsonpath='{.clusters[0].name}')" --server "$(kubectl config view -o jsonpath='{.clusters[0].cluster.server}')" >/dev/null
out="${OUT:-$work/out}"
mkdir -p "$out"

kubectl -n ztd-access create secret generic access-runner-client --from-literal=client-secret="$runner_secret" >/dev/null

ACCESS_IT_KUBECONFIG="$KUBECONFIG" ACCESS_IT_KEYCLOAK="https://127.0.0.1:$port" ACCESS_IT_KEYCLOAK_CA="$work/tls/ca.crt" ACCESS_IT_ADMIN_PASSWORD="$admin_pass" \
  ACCESS_IT_RUNNER_CERT="$work/tls/runner.crt" ACCESS_IT_RUNNER_KEY="$work/tls/runner.key" \
  ACCESS_IT_REDIRECT="$redirect" ACCESS_IT_RUNNER_SECRET="$runner_secret" \
  ACCESS_IT_BREAKGLASS_KUBECONFIG="$work/breakglass.kubeconfig" ACCESS_IT_AUDIT_OUT="$out/runner-audit.jsonl" \
  go test ./services/accessrunner -count=1 -run TestRunnerAgainstKindAndKeycloak -v -timeout 15m 2>&1 | tee "$out/go-test.log"
[ "${PIPESTATUS[0]}" -eq 0 ] || exit 1

keycloak_up() {
  for _ in $(seq 120); do curl -sf --cacert "$work/tls/ca.crt" "https://127.0.0.1:$port/realms/master" >/dev/null && return; sleep 2; done
  echo "Keycloak did not start"; return 1
}
admin_token() { # user password: what the token endpoint answers, never a token
  curl -s -w ' HTTP %{http_code}' --cacert "$work/tls/ca.crt" --data-urlencode grant_type=password --data-urlencode client_id=admin-cli \
    --data-urlencode "username=$1" --data-urlencode "password=$2" "https://127.0.0.1:$port/realms/master/protocol/openid-connect/token" \
    | sed -E 's/.*"error":"([^"]*)".*( HTTP [0-9]+)$/\1\2/; s/.*( HTTP 200)$/token issued\1/'
}

# After the test closed the bootstrap: the realm import's credential is the disabled bootstrap
# administrator, refused; a restart of Keycloak with the same environment does not bring it back.
{
  if realm_import >"$work/import-after.log" 2>&1; then echo "import after closing: SUCCEEDED (unexpected)"; exit 1; fi
  # Refused for its credential, not for another reason.
  reason=$(grep -o -m1 -E '[^ ]*(401 Unauthorized|400 Bad Request|invalid_grant|Account disabled|Invalid user credentials)[^"]{0,80}' "$work/import-after.log") \
    || { echo "import after closing failed for another reason:"; tail -5 "$work/import-after.log"; exit 1; }
  echo "import after closing: refused, exit non-zero: $reason"
  docker restart "$kc" >/dev/null
  keycloak_up
  answer=$(admin_token admin "$admin_pass")
  echo "bootstrap administrator token request after a Keycloak restart: $answer"
  case "$answer" in "invalid_grant HTTP 400"|*" HTTP 401") ;; *) exit 1 ;; esac
  echo "temporary administrators created by Keycloak since start: $(docker logs "$kc" 2>&1 | grep -c 'Created temporary admin user')"
  out_ns=$(kubectl get namespaces 2>&1 || true)
  echo "bootstrap kubeconfig after the test: ${out_ns}"
  case "$out_ns" in *Forbidden*) ;; *) exit 1 ;; esac
} | tee "$out/after-close.txt"
[ "${PIPESTATUS[0]}" -eq 0 ] || exit 1
cp "$work/import-after.log" "$out/import-after.log"

# The recoveries, from the closed state. Break-glass: the node's super-admin kubeconfig recreates the
# binding. Keycloak: with every node stopped, a temporary administrator is created in its database, and
# the import runs with it. The closing then ends both.
recovery_pass=$(openssl rand -hex 16)
{
  kubectl --kubeconfig "$work/breakglass.kubeconfig" create clusterrolebinding kubeadm:cluster-admins \
    --clusterrole cluster-admin --group kubeadm:cluster-admins >/dev/null
  kubectl get namespaces >/dev/null
  echo "break-glass: binding recreated, the administrator kubeconfig lists namespaces again"

  docker stop "$kc" >/dev/null
  RECOVERY_PASSWORD="$recovery_pass" docker run --rm --volumes-from "$kc" -e RECOVERY_PASSWORD "$kc_image" \
    bootstrap-admin user --username recovery --password:env RECOVERY_PASSWORD >"$work/recovery.log" 2>&1 \
    || { echo "kc.sh bootstrap-admin failed:"; tail -5 "$work/recovery.log"; exit 1; }
  docker start "$kc" >/dev/null
  keycloak_up
  answer=$(admin_token recovery "$recovery_pass")
  echo "recovery administrator token request: $answer"
  [ "$answer" = "token issued HTTP 200" ] || exit 1
  realm_import recovery "$recovery_pass" >"$work/import-recovery.log" 2>&1 \
    || { echo "import with the recovery administrator failed:"; tail -5 "$work/import-recovery.log"; exit 1; }
  echo "import with the recovery administrator: succeeded"

  KEYCLOAK_URL="https://127.0.0.1:$port" KEYCLOAK_CA="$work/tls/ca.crt" KEYCLOAK_USER=recovery KEYCLOAK_PASSWORD="$recovery_pass" \
    bash scripts/access/close-bootstrap.sh
  for who in recovery admin; do
    pass="$admin_pass"; [ "$who" = admin ] || pass="$recovery_pass"
    answer=$(admin_token "$who" "$pass")
    echo "$who administrator token request after closing again: $answer"
    case "$answer" in "invalid_grant HTTP 400"|*" HTTP 401") ;; *) exit 1 ;; esac
  done
  # The API server's authorizer may take a moment to see the binding go.
  for _ in $(seq 15); do out_ns=$(kubectl get namespaces 2>&1 || true); case "$out_ns" in *Forbidden*) break ;; esac; sleep 1; done
  echo "administrator kubeconfig after closing again: ${out_ns}"
  case "$out_ns" in *Forbidden*) ;; *) exit 1 ;; esac
} | tee "$out/recovery.txt"
[ "${PIPESTATUS[0]}" -eq 0 ] || exit 1
