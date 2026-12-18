#!/usr/bin/env bash
# The administrator procedure (reviewer.yaml, role.sh) against a real OpenBao and a real API
# server, on kind: OpenBao in dev mode in ztd-mgmt (a test instance; its root token is random and
# lives in this script's private directory), the reviewer applied, role.sh run with the bao CLI,
# then every token the role must refuse and every path the policy must refuse is tried.
#
#   BAO=/path/to/bao scripts/train-writer/openbao/role_test.sh
#
# Checks: the train-writer of ztd-train-writer with audience openbao logs in, gets a 10-minute token with
# the train-writer policy alone, reads both secrets; another ServiceAccount, another namespace,
# another audience and the default audience are refused at login; a forbidden KV path, a write,
# a list and the metadata are refused; the receipt key is readable by the role and not by a token
# of another role nor without a token; a rotated key is read at its new version; a revoked token
# and a removed role read nothing. Needs kind, kubectl, docker, curl, jq and bao (BAO).
# BAO_IMAGE names the server image (default openbao/openbao:2.7.0, loaded from the local Docker).
# pass and fail always succeed, so `check && pass || fail` is an if-then-else here; the
# word splitting of the case lists is meant.
# shellcheck disable=SC2015,SC2086
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/train-writer/kind/cluster.sh
. "$here/../kind/cluster.sh"
bao=${BAO:-bao}
image=${BAO_IMAGE:-openbao/openbao:2.7.0}
for tool in kind kubectl docker curl jq "$bao"; do command -v "$tool" >/dev/null || { echo "missing tool: $tool" >&2; exit 2; }; done

umask 077
work="$(mktemp -d)"
pf=""
cleanup() { [ -n "$pf" ] && kill "$pf" 2>/dev/null; rm -rf "$work"; cluster_down; }
trap cleanup EXIT
failures=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; failures=$((failures + 1)); }

cluster_up
load_image "$image"
for ns in ztd-mgmt ztd-train-writer other; do kubectl create namespace "$ns" --dry-run=client -o yaml | kubectl apply -f - >/dev/null; done
kubectl -n ztd-mgmt delete deploy/openbao-dev --ignore-not-found --wait=true >/dev/null
head -c 24 /dev/urandom | base64 | tr -d '/+=\n' > "$work/root"
kubectl -n ztd-mgmt create secret generic openbao-dev-root --from-file=token="$work/root" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n ztd-mgmt apply -f - >/dev/null <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: {name: openbao-dev}
spec:
  selector: {matchLabels: {app: openbao-dev}}
  template:
    metadata: {labels: {app: openbao-dev}}
    spec:
      containers:
        - name: openbao
          image: $image
          args: [server, -dev, -dev-listen-address=0.0.0.0:8200]
          env:
            - name: BAO_DEV_ROOT_TOKEN_ID
              valueFrom: {secretKeyRef: {name: openbao-dev-root, key: token}}
          readinessProbe:
            httpGet: {path: /v1/sys/health, port: 8200}
            periodSeconds: 2
YAML
kubectl -n ztd-mgmt rollout status deploy/openbao-dev --timeout=3m >/dev/null
kubectl -n ztd-mgmt port-forward deploy/openbao-dev 18200:8200 >/dev/null 2>&1 &
pf=$!
export BAO_ADDR=http://127.0.0.1:18200
for _ in $(seq 1 30); do curl -fs "$BAO_ADDR/v1/sys/health" >/dev/null 2>&1 && break; sleep 1; done
BAO_TOKEN=$(cat "$work/root"); export BAO_TOKEN

# The procedure, as the README gives it.
kubectl apply -f "$here/reviewer.yaml" >/dev/null
for _ in $(seq 1 30); do
  kubectl -n ztd-mgmt get secret openbao-token-reviewer -o jsonpath='{.data.token}' | base64 -d > "$work/reviewer.jwt"
  [ -s "$work/reviewer.jwt" ] && break; sleep 1
done
kubectl -n ztd-mgmt get secret openbao-token-reviewer -o jsonpath='{.data.ca\.crt}' | base64 -d > "$work/ca.crt"
role=$(BAO="$bao" REVIEWER_JWT_FILE="$work/reviewer.jwt" KUBERNETES_CA_FILE="$work/ca.crt" "$here/role.sh")
echo "role: $role"
jq -e '.bound_service_account_names == ["train-writer"] and .bound_service_account_namespaces == ["ztd-train-writer"]
  and .audience == "openbao" and .token_policies == ["train-writer"] and .token_ttl == 600' <<<"$role" >/dev/null \
  && pass "role written: train-writer of ztd-train-writer, audience openbao, policy train-writer, 600 s" || fail "role as written: $role"
BAO="$bao" REVIEWER_JWT_FILE="$work/reviewer.jwt" KUBERNETES_CA_FILE="$work/ca.crt" "$here/role.sh" >/dev/null \
  && pass "the procedure runs again over the same objects" || fail "a second run failed"

# The secrets, synthetic: a key-shaped value and a client secret, never printed.
head -c 64 /dev/urandom | base64 | tr -d '\n' > "$work/key1"
"$bao" kv put -mount=secret train/receipt-app app_id=placeholder-app-id private_key=@"$work/key1" >/dev/null
"$bao" kv put -mount=secret train/tspa-client client_id=train-writer client_secret=@"$work/key1" >/dev/null
"$bao" kv put -mount=secret train/other value=forbidden >/dev/null

for sa in "ztd-train-writer train-writer" "ztd-train-writer other" "other train-writer"; do
  set -- $sa; kubectl -n "$1" create serviceaccount "$2" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
done
# login NS SA AUDIENCE [ROLE]: the OpenBao token in $tok_out (empty when refused), the HTTP status in $code.
login() {
  local jwt
  if [ "$3" = default ]; then jwt=$(kubectl -n "$1" create token "$2" --duration 10m)
  else jwt=$(kubectl -n "$1" create token "$2" --audience "$3" --duration 10m); fi
  jq -cn --arg r "${4:-train-writer}" --arg j "$jwt" '{role: $r, jwt: $j}' > "$work/login.json"
  code=$(curl -s -o "$work/login.out" -w '%{http_code}' -X POST --data-binary @"$work/login.json" "$BAO_ADDR/v1/auth/kubernetes/login")
  tok_out=$(jq -r '.auth.client_token // empty' "$work/login.out")
}
# get TOKEN PATH: the HTTP status of a read.
get() { curl -s -o "$work/get.out" -w '%{http_code}' ${1:+-H "X-Vault-Token: $1"} "$BAO_ADDR/v1/$2"; }

login ztd-train-writer train-writer openbao; tok=$tok_out
[ -n "$tok" ] && pass "train-writer of ztd-train-writer, audience openbao: logged in" || fail "login refused ($code): $(head -c 200 "$work/login.out")"
jq -e '.auth.policies == ["train-writer"] and .auth.lease_duration == 600' "$work/login.out" >/dev/null \
  && pass "its token: policy train-writer alone, 600 s" || fail "token: $(jq -c '.auth | {policies, lease_duration}' "$work/login.out")"
[ "$(get "$tok" secret/data/train/receipt-app)" = 200 ] && cmp -s <(jq -j .data.data.private_key "$work/get.out") "$work/key1" \
  && pass "reads the receipt App's key" || fail "receipt key not readable"
[ "$(get "$tok" secret/data/train/tspa-client)" = 200 ] && pass "reads the TSPA client" || fail "TSPA client not readable"
for p in secret/data/train/other secret/metadata/train/receipt-app "secret/metadata/train?list=true" secret/data/other sys/policies/acl/train-writer; do
  c=$(get "$tok" "$p"); [ "$c" = 403 ] && pass "refused: read $p" || fail "read $p answered $c"
done
c=$(curl -s -o /dev/null -w '%{http_code}' -H "X-Vault-Token: $tok" -X POST --data '{"data":{"private_key":"x"}}' "$BAO_ADDR/v1/secret/data/train/receipt-app")
[ "$c" = 403 ] && pass "refused: write the receipt key" || fail "write answered $c"

for t in "ztd-train-writer other openbao:another ServiceAccount" "other train-writer openbao:another namespace" \
         "ztd-train-writer train-writer vault:another audience" "ztd-train-writer train-writer default:the API server's default audience"; do
  set -- ${t%%:*}; login "$1" "$2" "$3"
  [ -z "$tok_out" ] && [ "$code" = 403 ] && pass "refused at login: ${t#*:}" || fail "${t#*:}: login answered $code"
done

# Readable by the role only: another role's token and no token read nothing.
"$bao" write auth/kubernetes/role/other bound_service_account_names=other bound_service_account_namespaces=ztd-train-writer \
  audience=openbao token_ttl=10m >/dev/null
login ztd-train-writer other openbao other; other=$tok_out
[ -n "$other" ] && [ "$(get "$other" secret/data/train/receipt-app)" = 403 ] && pass "another role's token cannot read the receipt key" || fail "another role: login $code"
[ "$(get "" secret/data/train/receipt-app)" = 403 ] && pass "no token: refused" || fail "no token was not refused"

# Rotation: a new version is what the role reads next.
head -c 64 /dev/urandom | base64 | tr -d '\n' > "$work/key2"
"$bao" kv put -mount=secret train/receipt-app app_id=placeholder-app-id private_key=@"$work/key2" >/dev/null
[ "$(get "$tok" secret/data/train/receipt-app)" = 200 ] && cmp -s <(jq -j .data.data.private_key "$work/get.out") "$work/key2" \
  && [ "$(jq -r .data.metadata.version "$work/get.out")" = 2 ] && pass "rotated: version 2 read" || fail "rotation not read"
# Revocation: the token, then the role.
"$bao" token revoke "$tok" >/dev/null
[ "$(get "$tok" secret/data/train/receipt-app)" = 403 ] && pass "revoked token: refused" || fail "revoked token still reads"
"$bao" delete auth/kubernetes/role/train-writer >/dev/null
login ztd-train-writer train-writer openbao
[ -z "$tok_out" ] && pass "role removed: login refused ($code)" || fail "login after the role was removed"

[ "$failures" = 0 ] && echo "verdict: PASS" || { echo "verdict: FAIL ($failures)"; exit 1; }
