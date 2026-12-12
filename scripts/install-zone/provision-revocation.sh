#!/usr/bin/env bash
# Zone A's out-of-band objects for the revocation and reset scenario (status-list, verification-service,
# seed-credential, scenario-hooks in deployment/helm/ztd/zones/zone-a.yaml): the databases, the Secrets
# and the trust ConfigMaps the four releases name, none of which is ever committed.
#
#   provision-revocation.sh [--apply] PHASE
#
# Without --apply nothing changes: each step prints what it would do, the Helm steps render and diff
# against the live release, and Secrets are shown by name and keys only. The phases follow the window's
# order, each after the install it depends on:
#
#   databases      verification-postgres in ztd-mgmt (its init Secret, the release) and the verifier's
#                  database URL; the role and database hooks in ztd-data's ztd-postgres, the runner's
#                  database URL, and that release upgraded with the runner as a caller
#   secrets        the OpenBao token Secrets of status-list and seed-credential (and the verifier's, while
#                  it logs in with a token), the runner's bearer and its TLS Secret
#     -> install statusList
#   trust-issuer   verification-service-trust: the demonstrator issuer's key from transit and the FIXTURE
#                  pinned trust list
#     -> install verificationService
#   trust-outcome  scenario-hooks-trust: the issuer's key and the verifier's outcome key from transit
#     -> install seedCredential, scenarioHooks
#
# Inputs (files, never values on the command line):
#   KUBE_CONTEXT              the zone's context (default: the current one)
#   STATUS_LIST_TOKEN_FILE    secrets: token of policy ztd-status-list (deployment/zone-a/openbao-status-list.hcl)
#   SEED_TOKEN_FILE           secrets: token of policy ztd-seed-credential
#   VERIFIER_TOKEN_FILE       secrets, optional: only while verificationService.values.openbao.auth is token
#   HOOKS_TLS_CERT, HOOKS_TLS_KEY   secrets, only while scenario-hooks-tls is missing: the runner's public certificate
#   BAO_TOKEN_FILE            trust-*: a token that may read transit/keys/<key> (public keys only)
# An existing Secret is kept as it is; a ConfigMap is replaced.
set -euo pipefail
cd "$(dirname "$0")/../.."

apply=no
[ "${1:-}" = --apply ] && { apply=yes; shift; }
phase=${1:-}
zone=deployment/helm/ztd/zones/zone-a.yaml
values=deployment/helm/values/token-path/zone-a
mgmt=ztd-mgmt data=ztd-data
k() { kubectl ${KUBE_CONTEXT:+--context "$KUBE_CONTEXT"} "$@"; }
h() { helm ${KUBE_CONTEXT:+--kube-context "$KUBE_CONTEXT"} "$@"; }
say() { printf '%s %s\n' "$([ $apply = yes ] && echo APPLY || echo PLAN )" "$*"; }
die() { echo "provision-revocation: $*" >&2; exit 1; }
zval() { python3 -c 'import sys,yaml; v=yaml.safe_load(open(sys.argv[1]))
for p in sys.argv[2].split("."): v=v[p]
print(v)' "$zone" "$1"; }
hex() { openssl rand -hex "$1"; }
need_file() { [ -n "${!1:-}" ] && [ -s "${!1}" ] || die "$1 must name a non-empty file"; }

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT; chmod 700 "$work"

# secret NS NAME --from-file=KEY=PATH...: created once, never replaced, never printed.
secret() {
  local ns=$1 name=$2; shift 2
  if k -n "$ns" get secret "$name" >/dev/null 2>&1; then say "keep   secret $ns/$name (exists)"; return; fi
  say "create secret $ns/$name keys: $(printf '%s\n' "$@" | sed 's/^--from-file=//; s/=.*//' | paste -sd, -)"
  if [ $apply = yes ]; then k -n "$ns" create secret generic "$name" "$@" >/dev/null; fi
  return 0
}
# configmap NS NAME --from-file=KEY=PATH...: public material, shown in full and replaced.
configmap() {
  local ns=$1 name=$2; shift 2
  say "apply  configmap $ns/$name"
  k -n "$ns" create configmap "$name" "$@" --dry-run=client -o yaml | tee "$work/cm.yaml" | sed -n '/^data:/,/^kind:/p' | sed '$d'
  if [ $apply = yes ]; then k apply -f "$work/cm.yaml" >/dev/null; fi
  return 0
}
# release NAME NS VALUES: upgrade --install through the lifecycle's server dry run; the plan shows the diff.
release() {
  local name=$1 ns=$2 file=$3
  h -n "$ns" get manifest "$name" > "$work/live.yaml" 2>/dev/null || : > "$work/live.yaml"
  h upgrade --install "$name" deployment/helm/ztd-postgres -n "$ns" -f "$file" --dry-run=server 2>&1 \
    | sed -n '/^MANIFEST:/,/^NOTES:/p' | sed '1d;/^NOTES:/d' > "$work/new.yaml" || die "server dry run of $name failed"
  say "helm   $name in $ns from $file; manifest diff against the live release:"
  diff -uB "$work/live.yaml" "$work/new.yaml" | sed -n '3,$p' || true
  if [ $apply = yes ]; then h upgrade --install "$name" deployment/helm/ztd-postgres -n "$ns" -f "$file" --wait --timeout 6m >/dev/null; fi
  return 0
}
# psql in ztd-data's PostgreSQL, the SQL on stdin (a password never reaches a command line).
psql_data() { k -n "$data" exec -i deploy/ztd-postgres -c postgres -- psql -U postgres -v ON_ERROR_STOP=1 -Atq; }
# jwks ISSUER KEY VERSION: {"<issuer>": {"keys": [EC P-256 JWK, kid KEY-vN]}} of one version of a transit
# key, read from OpenBao; VERSION latest is the key's latest version, the one the verifier signs with.
jwks() {
  # shellcheck disable=SC2016 # expanded by the pod's shell
  k -n "$mgmt" exec -i ztd-openbao-0 -c openbao -- sh -c 'read -r BAO_TOKEN; export BAO_TOKEN; bao read -format=json "transit/keys/$1"' sh "$2" \
    < "$BAO_TOKEN_FILE" > "$work/$2.json"
  local v=$3
  [ "$v" = latest ] && v=$(jq -r '.data.latest_version' "$work/$2.json")
  jq -r --arg v "$v" '.data.keys[$v].public_key // empty' "$work/$2.json" > "$work/$2.pem"
  openssl pkey -pubin -in "$work/$2.pem" -outform DER 2>/dev/null | tail -c 64 > "$work/point"
  [ "$(wc -c < "$work/point")" -eq 64 ] || die "transit key $2 has no P-256 public key at version $v (not created yet?)"
  b64() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
  jq -n --arg iss "$1" --arg kid "$2-v$v" --arg x "$(head -c 32 "$work/point" | b64)" --arg y "$(tail -c 32 "$work/point" | b64)" \
    '{($iss): {keys: [{kty: "EC", crv: "P-256", x: $x, y: $y, kid: $kid}]}}'
}

issuer=$(zval demonstrator.issuer)
key=$(zval demonstrator.signingKey)
keyver=$(zval demonstrator.keyVersion)   # the version the seeded credential is signed with

case $phase in
databases)
  pw=$(hex 24); hex 24 > "$work/vs-pg-password"
  printf "CREATE ROLE verification LOGIN PASSWORD '%s';\nCREATE DATABASE verification OWNER verification;\n" "$pw" > "$work/vs-init.sql"
  printf 'postgres://verification:%s@ztd-postgres.%s.svc:5432/verification?sslmode=disable' "$pw" "$mgmt" > "$work/vs-url"
  has() { k -n "$1" get secret "$2" >/dev/null 2>&1; }
  if has "$mgmt" verification-postgres-init && ! has "$mgmt" verification-service-database; then
    die "verification-postgres-init exists without verification-service-database: the password is lost; remove both and the release's claim, then rerun"
  fi
  if has "$mgmt" verification-service-database && ! has "$mgmt" verification-postgres-init; then
    die "verification-service-database exists without verification-postgres-init: its password matches no database this run would create; remove it, then rerun"
  fi
  secret "$mgmt" verification-postgres-init --from-file=password="$work/vs-pg-password" --from-file=init.sql="$work/vs-init.sql"
  secret "$mgmt" verification-service-database --from-file=url="$work/vs-url"
  release verification-postgres "$mgmt" "$values/verification-postgres.yaml"

  role=$(psql_data <<<"SELECT 1 FROM pg_roles WHERE rolname = 'hooks'") || die "could not read the roles of $data/ztd-postgres"
  if [ "$role" = 1 ]; then
    say "keep   role and database hooks in $data/ztd-postgres (exist)"
    k -n "$data" get secret scenario-hooks-database >/dev/null 2>&1 || die "role hooks exists without scenario-hooks-database: drop the role and database hooks, then rerun"
  else
    has "$data" scenario-hooks-database && die "scenario-hooks-database exists without the role hooks: remove it, then rerun"
    pw=$(hex 24)
    printf 'postgres://hooks:%s@ztd-postgres.%s.svc:5432/hooks?sslmode=disable' "$pw" "$data" > "$work/hooks-url"
    say "create role and database hooks in $data/ztd-postgres (the role owns its database)"
    if [ $apply = yes ]; then
      # the statement carries the password: keep it out of the server log even if it fails
      printf "SET log_min_error_statement = panic;\nSET log_statement = none;\nCREATE ROLE hooks LOGIN PASSWORD '%s';\n" "$pw" | psql_data
      psql_data <<<"CREATE DATABASE hooks OWNER hooks"
    fi
    secret "$data" scenario-hooks-database --from-file=database-url="$work/hooks-url"
  fi
  release ztd-postgres "$data" "$values/ztd-postgres.yaml"
  ;;
secrets)
  need_file STATUS_LIST_TOKEN_FILE; need_file SEED_TOKEN_FILE
  secret "$mgmt" status-list-openbao --from-file=openbao-token="$STATUS_LIST_TOKEN_FILE"
  secret "$mgmt" seed-credential-openbao --from-file=openbao-token="$SEED_TOKEN_FILE"
  if [ "$(zval verificationService.values.openbao.auth.method 2>/dev/null || echo token)" = kubernetes ]; then
    say "skip   secret $mgmt/verification-service-openbao (the verifier logs in with Kubernetes auth)"
  else
    need_file VERIFIER_TOKEN_FILE
    secret "$mgmt" verification-service-openbao --from-file=openbao-token="$VERIFIER_TOKEN_FILE"
  fi
  hex 32 > "$work/bearer"
  secret "$data" scenario-hooks-bearer --from-file=token="$work/bearer"
  if k -n "$data" get secret scenario-hooks-tls >/dev/null 2>&1; then say "keep   secret $data/scenario-hooks-tls (exists)"
  else
    need_file HOOKS_TLS_CERT; need_file HOOKS_TLS_KEY
    say "create secret $data/scenario-hooks-tls (kubernetes.io/tls) for $(openssl x509 -in "$HOOKS_TLS_CERT" -noout -subject -enddate | paste -sd' ' -)"
    if [ $apply = yes ]; then k -n "$data" create secret tls scenario-hooks-tls --cert="$HOOKS_TLS_CERT" --key="$HOOKS_TLS_KEY" >/dev/null; fi
  fi
  echo "The runner's bearer is in $data/scenario-hooks-bearer; ORCE reads it from there, it is not printed."
  ;;
trust-issuer)
  need_file BAO_TOKEN_FILE
  jwks "$issuer" "$key" "$keyver" > "$work/issuer-keys.json"
  # FIXTURE: a pinned trust list naming the demonstrator issuer, never a zone's trust source of record.
  jq -n --arg iss "$issuer" '{TrustServiceStatusList: {FrameworkInformation: {FrameworkName: {Name: "FIXTURE pinned trust list"}},
    TrustServiceProviderList: {TrustServiceProvider: [{TSPServices: {TSPService: [{ServiceTypeIdentifier: $iss, ServiceCurrentStatus: "active"}]}}]}}}' \
    > "$work/trust-list.json"
  configmap "$mgmt" verification-service-trust --from-file=issuer-keys.json="$work/issuer-keys.json" --from-file=trust-list.json="$work/trust-list.json"
  ;;
trust-outcome)
  need_file BAO_TOKEN_FILE
  outkey=$(zval verificationService.values.openbao.signingKey 2>/dev/null || echo verification-service-outcome)
  jwks "$issuer" "$key" "$keyver" > "$work/issuer-keys.json"
  # the verifier signs with its key's latest version, taken at its start: rerun after a rotation
  jwks "$(zval verificationService.values.issuer)" "$outkey" latest > "$work/outcome-keys.json"
  configmap "$data" scenario-hooks-trust --from-file=issuer-keys.json="$work/issuer-keys.json" --from-file=outcome-keys.json="$work/outcome-keys.json"
  ;;
*) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 2 ;;
esac
