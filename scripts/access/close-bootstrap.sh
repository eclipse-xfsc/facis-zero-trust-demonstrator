#!/usr/bin/env bash
# Ends the standing administrative credentials of an installation once it is provisioned and the
# access runner is installed (docs/privileged-access.md, "After bootstrap"):
#   1. Keycloak: the bootstrap administrator of the master realm, which the realm import also uses,
#      loses its password and is disabled. It is kept, disabled, so the master realm is never empty:
#      Keycloak creates a bootstrap administrator from its environment only into an empty master realm.
#   2. Kubernetes: the ClusterRoleBinding kubeadm:cluster-admins, which gives the kubeadm/kind
#      administrator kubeconfig (group kubeadm:cluster-admins) cluster-admin, is deleted.
# From then on cluster administration is a cluster-admin-credential grant of the runner, user
# administration a user-admin grant, and anything else needs the break-glass path of the same doc.
# Env: KUBECONFIG (the bootstrap administrator's), KEYCLOAK_URL, KEYCLOAK_USER, KEYCLOAK_PASSWORD,
# optional KEYCLOAK_CA, RUNNER_NAMESPACE (ztd-access) and KEYCLOAK_CLOSED. Prints no credential.
set -euo pipefail
: "${KUBECONFIG:?}"
if [ -n "${KEYCLOAK_CLOSED+set}" ] && [ "$KEYCLOAK_CLOSED" != 1 ]; then echo "KEYCLOAK_CLOSED must be 1 or unset" >&2; exit 1; fi
curl_kc() { curl -sS --fail ${KEYCLOAK_CA:+--cacert "$KEYCLOAK_CA"} "$@"; }

# The runner must be able to issue cluster-admin before the standing binding goes.
kubectl auth can-i bind clusterroles/cluster-admin --as "system:serviceaccount:${RUNNER_NAMESPACE:-ztd-access}:ztd-access-runner" >/dev/null \
  || { echo "the access runner cannot issue cluster-admin grants: refusing to close" >&2; exit 1; }

# KEYCLOAK_CLOSED=1 skips the Keycloak step on a rerun after it succeeded and the Kubernetes step failed.
if [ "${KEYCLOAK_CLOSED:-}" != 1 ]; then
: "${KEYCLOAK_URL:?}" "${KEYCLOAK_USER:?}" "${KEYCLOAK_PASSWORD:?}"
token=$(curl_kc --data-urlencode grant_type=password --data-urlencode client_id=admin-cli --data-urlencode "username=$KEYCLOAK_USER" \
  --data-urlencode "password=$KEYCLOAK_PASSWORD" "$KEYCLOAK_URL/realms/master/protocol/openid-connect/token" \
  | python3 -c 'import sys, json; print(json.load(sys.stdin)["access_token"])')
auth=(-H "Authorization: Bearer $token")
id=$(curl_kc "${auth[@]}" "$KEYCLOAK_URL/admin/realms/master/users?exact=true&username=$KEYCLOAK_USER" \
  | python3 -c 'import sys, json; u = json.load(sys.stdin); assert len(u) == 1; print(u[0]["id"])')
# Listed first, in a checked assignment: a failed listing stops the script before anything changes.
creds=$(curl_kc "${auth[@]}" "$KEYCLOAK_URL/admin/realms/master/users/$id/credentials" | python3 -c 'import sys, json; [print(c["id"]) for c in json.load(sys.stdin)]')
for cred in $creds; do
  curl_kc -X DELETE "${auth[@]}" "$KEYCLOAK_URL/admin/realms/master/users/$id/credentials/$cred" >/dev/null
done
curl_kc -X PUT "${auth[@]}" -H 'Content-Type: application/json' -d '{"enabled":false}' "$KEYCLOAK_URL/admin/realms/master/users/$id" >/dev/null
echo "keycloak: bootstrap administrator $KEYCLOAK_USER disabled, credentials removed"
fi

kubectl delete clusterrolebinding kubeadm:cluster-admins >/dev/null
echo "kubernetes: clusterrolebinding kubeadm:cluster-admins deleted"
