#!/usr/bin/env bash
# The train-writer's access to OpenBao (docs/train-trust-lists.md, D7), as an administrator adds it
# to the management plane's OpenBao with the bao CLI; no Helm release changes. It enables the
# Kubernetes auth method when absent, points it at the cluster's API with the reviewer's token
# (reviewer.yaml), writes the policy train-writer.hcl and the role train-writer: the ServiceAccount
# train-writer of the namespace ztd-train-writer, tokens of audience openbao only, a 10-minute OpenBao
# token with that policy alone. Run again, it rewrites the same objects.
#
#   kubectl apply -f scripts/train-writer/openbao/reviewer.yaml
#   kubectl -n ztd-mgmt get secret openbao-token-reviewer -o jsonpath='{.data.token}' | base64 -d > reviewer.jwt
#   kubectl -n ztd-mgmt get secret openbao-token-reviewer -o jsonpath='{.data.ca\.crt}' | base64 -d > ca.crt
#   BAO_ADDR=... BAO_TOKEN=... REVIEWER_JWT_FILE=reviewer.jwt KUBERNETES_CA_FILE=ca.crt \
#     scripts/train-writer/openbao/role.sh
#
# Environment:
#   BAO_ADDR, BAO_TOKEN     the OpenBao and an administrator's token (environment only, never an argument)
#   REVIEWER_JWT_FILE       the reviewer ServiceAccount's token
#   KUBERNETES_CA_FILE      the CA of the cluster's API
#   KUBERNETES_HOST         the API as OpenBao reaches it (default https://kubernetes.default.svc)
#   WRITER_NAMESPACE        default ztd-train-writer
#   WRITER_SERVICE_ACCOUNT  default train-writer
#   BAO                     the bao command (default bao)
# Prints the role as written; never a token.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bao=${BAO:-bao}
die() { echo "openbao-role: $*" >&2; exit 2; }
for v in BAO_ADDR BAO_TOKEN REVIEWER_JWT_FILE KUBERNETES_CA_FILE; do
  [ -n "${!v:-}" ] || die "$v must be set"
done
for f in "$REVIEWER_JWT_FILE" "$KUBERNETES_CA_FILE"; do [ -s "$f" ] || die "$f is missing or empty"; done
command -v "$bao" >/dev/null || die "$bao is required"
command -v jq >/dev/null || die "jq is required"

if ! "$bao" auth list -format=json | jq -e 'has("kubernetes/")' >/dev/null; then
  "$bao" auth enable kubernetes >/dev/null
fi
"$bao" write auth/kubernetes/config kubernetes_host="${KUBERNETES_HOST:-https://kubernetes.default.svc}" \
  kubernetes_ca_cert=@"$KUBERNETES_CA_FILE" token_reviewer_jwt=@"$REVIEWER_JWT_FILE" disable_local_ca_jwt=true >/dev/null
"$bao" policy write train-writer "$here/train-writer.hcl" >/dev/null
"$bao" write auth/kubernetes/role/train-writer \
  bound_service_account_names="${WRITER_SERVICE_ACCOUNT:-train-writer}" \
  bound_service_account_namespaces="${WRITER_NAMESPACE:-ztd-train-writer}" \
  audience=openbao token_policies=train-writer token_no_default_policy=true \
  token_ttl=10m token_max_ttl=10m >/dev/null
"$bao" read -format=json auth/kubernetes/role/train-writer | jq -c '.data | {bound_service_account_names,
  bound_service_account_namespaces, audience, token_policies, token_no_default_policy, token_ttl, token_max_ttl}'
