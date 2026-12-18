#!/usr/bin/env bash
# A zone's out-of-band objects for the revocation and reset scenario (status-list, verification-service,
# seed-credential, scenario-hooks in deployment/helm/ztd/zones/zone-a.yaml): the databases, the Secrets
# and the trust ConfigMaps the four releases name, none of which is ever committed. The runner's own
# (its role and database in ztd-data's ztd-postgres, its bearer and TLS Secrets, scenario-hooks-trust)
# only when the zone file declares it (a scenarioHooks block, installed or not yet): zone B's W-Stack
# check (PROVISION_ZONE_FILE=deployment/helm/ztd/zones/zone-b.yaml) has none, and no ztd-postgres in ztd-data.
#
#   provision-revocation.sh [--apply] PHASE
#
# Without --apply nothing changes: each step prints what it would do, the Helm steps render and diff
# against the live release, and Secrets are shown by name and keys only. The phases follow the window's
# order, each after the install it depends on:
#
#   databases      verification-postgres in ztd-mgmt (its init Secret, the release) and the verifier's
#                  database URL; with the runner, the role and database hooks in ztd-data's ztd-postgres,
#                  the runner's database URL, and that release upgraded with the runner as a caller
#   secrets        the OpenBao token Secrets of status-list and seed-credential (and the verifier's, while
#                  it logs in with a token); with the runner, its bearer and its TLS Secret
#     -> install statusList
#   trust-issuer   verification-service-trust: the demonstrator issuer's key from transit and the FIXTURE
#                  pinned trust list
#     -> install verificationService
#   trust-outcome  scenario-hooks-trust: the issuer's key and the verifier's outcome key from transit;
#                  refused without the runner
#     -> install seedCredential, scenarioHooks
#
# Inputs (files, never values on the command line):
#   KUBE_CONTEXT              the zone's context (default: the current one)
#   STATUS_LIST_TOKEN_FILE    secrets, while status-list-openbao is missing: token of policy ztd-status-list
#                             (deployment/zone-a/openbao-status-list.hcl)
#   SEED_TOKEN_FILE           secrets, while seed-credential-openbao is missing: token of policy ztd-seed-credential
#   VERIFIER_TOKEN_FILE       secrets, optional: only while verificationService.values.openbao.auth is token
#   HOOKS_TLS_CERT, HOOKS_TLS_KEY   secrets, only while scenario-hooks-tls is missing: the runner's public certificate
#   BAO_TOKEN_FILE            trust-*: a token that may read transit/keys/<key> (public keys only)
#   PROVISION_ROTATE_VERIFIER_DATABASE=yes   databases, only when a password of the verifier's database
#                             was lost with its Secret while the claim ztd-postgres holds the database:
#                             new passwords set in the running database, each checked by a login and
#                             a wrong one refused by PostgreSQL, then the Secrets written (a kept URL
#                             Secret only if unchanged since it was read), under the lock ConfigMap
#                             ztd-mgmt/verifier-database-rotation (one rotation at a time); a running
#                             verification-service is restarted after it (it holds the old URL)
#   PROVISION_ZONE_FILE, PROVISION_VALUES_DIR   another zone's, or a rehearsal's copies of, the zone file
#                             and deployment/helm/values/token-path/zone-a (default: those two)
# An existing Secret is kept as it is; a ConfigMap is replaced.
set -euo pipefail
cd "$(dirname "$0")/../.."

apply=no
[ "${1:-}" = --apply ] && { apply=yes; shift; }
phase=${1:-}
# A rehearsal names its own copies; on the zone, the defaults.
zone=${PROVISION_ZONE_FILE:-deployment/helm/ztd/zones/zone-a.yaml}
values=${PROVISION_VALUES_DIR:-deployment/helm/values/token-path/zone-a}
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

# lock: the rotation's lock ConfigMap in ztd-mgmt, named before it is created; on every exit, after the
# work directory is gone, it is deleted only while it still carries this run's owner (never another run's):
# the delete carries the uid and resourceVersion read with the owner, so a lock replaced in between stays.
lock="" owner=""
work=$(mktemp -d); chmod 700 "$work"
release_lock() {
  [ -n "$lock" ] && [ -n "$owner" ] || return 0
  local held uid version
  read -r held uid version < <(k -n "$mgmt" get configmap "$lock" --ignore-not-found \
    -o jsonpath='{.data.owner} {.metadata.uid} {.metadata.resourceVersion}' 2>/dev/null || echo "?") || true
  if [ "$held" = "?" ]; then
    echo "provision-revocation: could not read the lock $mgmt/$lock: if its owner is $owner (this run), delete that ConfigMap by hand" >&2; return 0
  fi
  [ "$held" = "$owner" ] && [ -n "$uid" ] && [ -n "$version" ] || return 0
  printf '{"kind":"DeleteOptions","apiVersion":"v1","preconditions":{"uid":"%s","resourceVersion":"%s"}}' "$uid" "$version" \
    | k delete --raw "/api/v1/namespaces/$mgmt/configmaps/$lock" -f - >/dev/null \
    || echo "provision-revocation: could not release the lock $mgmt/$lock (or it changed since it was read): if its owner is still $owner (this run), delete that ConfigMap by hand" >&2
}
trap 'rm -rf "$work"; release_lock' EXIT

# secret NS NAME --from-file=KEY=PATH...: created once, never replaced, never printed. A Secret a rotation
# writes (named in rotated) must still be missing: one that appeared meanwhile does not hold the new passwords.
# exists NS NAME: the Secret exists; a read that fails stops the run (it is never taken for absence).
exists() { local o; o=$(k -n "$1" get secret "$2" --ignore-not-found -o name) || die "could not read the Secret $1/$2"; [ -n "$o" ]; }
secret() {
  local ns=$1 name=$2; shift 2
  if exists "$ns" "$name"; then
    [[ " ${rotated:-} " != *" $name "* ]] || die "the Secret $ns/$name appeared while this run set new passwords in the database: it does not hold them; delete it, then rerun with PROVISION_ROTATE_VERIFIER_DATABASE=yes"
    say "keep   secret $ns/$name (exists)"; return
  fi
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
# The zone declares the runner (its block, whether install is on yet or not): its objects are
# provisioned too, ahead of its install. A zone file without the block has no runner; a read that fails
# stops the run.
hooks=$(python3 -c 'import sys,yaml; v=yaml.safe_load(open(sys.argv[1]))
print("yes" if isinstance(v.get("scenarioHooks"), dict) else "no")' "$zone") || die "could not read $zone"

# The seeded credential's Secret: with seedCredential's holder the wallet's key, the seed Job replaces a
# credential bound to a generated holder key and removes that key from the Secret, and a back-out that
# keeps the Secret does not bring the pair back. A Secret holding that key stops every phase, before
# anything is written. Only the Secret's key names are read.
seed=$(python3 -c 'import sys,yaml; v=(yaml.safe_load(open(sys.argv[1])).get("seedCredential") or {}).get("values") or {}
h=v.get("holder") or {}; s=v.get("secret") or {}
if h.get("transitKey"): print(s.get("namespace") or "ztd-data", s.get("name") or "seeded-credential", s.get("holderKeyKey") or "holder-key.pem")' "$zone") \
  || die "could not read $zone"
if [ -n "$seed" ]; then
  read -r seed_ns seed_secret seed_key <<<"$seed"
  # shellcheck disable=SC2016 # a Go template, not a shell expansion
  seed_keys=$(k -n "$seed_ns" get secret "$seed_secret" --ignore-not-found -o go-template='{{range $k, $v := .data}}{{if $v}}{{$k}}{{"\n"}}{{end}}{{end}}') \
    || die "could not read the Secret $seed_ns/$seed_secret"
  if grep -qxF -- "$seed_key" <<<"$seed_keys"; then
    die "$seed_ns/$seed_secret holds $seed_key, a credential bound to a generated holder key: the seed Job binds the credential to the wallet's key, would replace that one and remove $seed_key, and a back-out that keeps the Secret would not bring them back. Nothing was written; settle what that credential is for (keep a copy of both keys, or seed into another Secret) before this step"
  fi
fi

case $phase in
databases)
  pw=$(hex 24); hex 24 > "$work/vs-pg-password"
  printf "CREATE ROLE verification LOGIN PASSWORD '%s';\nCREATE DATABASE verification OWNER verification;\n" "$pw" > "$work/vs-init.sql"
  printf 'postgres://verification:%s@ztd-postgres.%s.svc:5432/verification?sslmode=disable' "$pw" "$mgmt" > "$work/vs-url"
  claim=$(k -n "$mgmt" get pvc ztd-postgres --ignore-not-found -o name) || die "could not read the claim $mgmt/ztd-postgres"
  init_there=no url_there=no rotate=${PROVISION_ROTATE_VERIFIER_DATABASE:-no}
  if [ "$rotate" = yes ]; then
    # One rotation at a time, from the reads below to the Secrets written: two runs would set different
    # passwords, and the Secrets could keep the first run's while the database has the second's.
    say "lock   configmap $mgmt/verifier-database-rotation for the rotation (created now, released at the end; one that exists stops the run)"
    if [ $apply = yes ]; then
      owner=$(hex 8) lock=verifier-database-rotation
      k -n "$mgmt" create configmap "$lock" --from-literal=owner="$owner" --from-literal=started="$(date -u +%FT%TZ)" >/dev/null \
        || die "could not create the lock ConfigMap $mgmt/$lock: another rotation holds it (or the create was refused); if no run is going, delete that ConfigMap, then rerun"
    fi
  fi
  exists "$mgmt" verification-postgres-init && init_there=yes
  exists "$mgmt" verification-service-database && url_there=yes
  # A password lost with its Secret while the claim holds the database: a new one would not reach it
  # (init.sql runs only when the database is first created). Nothing is deleted, and nothing is
  # generated in its place unless PROVISION_ROTATE_VERIFIER_DATABASE=yes asks for a rotation, which
  # sets the new passwords in the running database (rotate_db) before the Secrets are written.
  keep_db="keep the claim ztd-postgres in $mgmt (it may hold the verifier's database) and the Secret that is there"
  # login ROLE: logs in as ROLE to its own database with the password on stdin, over the pod's own
  # address (the image trusts 127.0.0.1 without a password), never on a command line.
  login() {
    # shellcheck disable=SC2016 # expanded by the pod's shell, not this one
    k -n "$mgmt" exec -i deploy/ztd-postgres -c postgres -- sh -c 'PGPASSWORD=$(cat); export PGPASSWORD; exec psql -h "$(hostname -i | cut -d" " -f1)" -U "$1" -d "$1" -w -Atqc "SELECT 1"' sh "$1" 2>&1
  }
  # refused ROLE: a random wrong password for ROLE is refused by PostgreSQL itself (its message, not
  # just a failed exec: a transport error proves nothing).
  refused() {
    local said
    if said=$(printf 'not-%s\n' "$(hex 16)" | login "$1"); then return 1; fi
    grep -qF "password authentication failed for user \"$1\"" <<<"$said"
  }
  rotate_db() { # rotate_db ROLE=PASSWORD-FILE...: the statements go to psql's stdin from a file of the
    # private work directory, never to a command line, and the server does not log them; each new
    # password must then log in, and a wrong one must not, before any Secret is written
    say "rotate passwords of the roles ${*%%=*} in $mgmt/ztd-postgres (PROVISION_ROTATE_VERIFIER_DATABASE=yes) and check each by a login; then restart deploy/verification-service in $mgmt if it runs (its pods hold the old URL)"
    [ $apply = yes ] || return 0
    local pair
    { printf 'SET log_min_error_statement = panic;\nSET log_statement = none;\n'
      for pair in "$@"; do printf "ALTER ROLE %s PASSWORD '%s';\n" "${pair%%=*}" "$(cat "${pair#*=}")"; done
    } > "$work/rotate.sql"
    k -n "$mgmt" exec -i deploy/ztd-postgres -c postgres -- psql -U postgres -v ON_ERROR_STOP=1 -Atq < "$work/rotate.sql" >/dev/null \
      || die "could not set the new passwords in $mgmt/ztd-postgres: no Secret was written; rerun"
    for pair in "$@"; do
      login "${pair%%=*}" < "${pair#*=}" >/dev/null \
        || die "the new password of ${pair%%=*} does not log in to $mgmt/ztd-postgres: no Secret was written; rerun"
      refused "${pair%%=*}" \
        || die "$mgmt/ztd-postgres did not refuse a wrong password of ${pair%%=*} as a failed password authentication over its pod address, so its login above proves nothing: no Secret was written"
    done
  }
  if [ $init_there = yes ] && [ $url_there = no ]; then
    die "verification-postgres-init exists without verification-service-database: $keep_db; put back verification-service-database, key url, postgres://verification:<the password of CREATE ROLE verification in the init Secret's init.sql>@ztd-postgres.$mgmt.svc:5432/verification?sslmode=disable (its key password is the superuser's, not the verifier's), then rerun"
  elif [ $init_there = no ] && [ $url_there = yes ] && [ -z "$claim" ]; then
    die "verification-service-database exists without verification-postgres-init, and there is no claim ztd-postgres: put back verification-postgres-init, key init.sql as this script writes it with the URL's password (CREATE ROLE verification LOGIN PASSWORD '<it>'; CREATE DATABASE verification OWNER verification;) and key password a new superuser password (read when the database is first created), then rerun"
  elif [ $init_there = no ] && [ $url_there = yes ]; then
    [ "$rotate" = yes ] || die "verification-service-database exists without verification-postgres-init, and the claim ztd-postgres in $mgmt holds the database: its superuser password was in the lost Secret, and a new one would not reach the database. Keep the claim and the URL Secret; restore verification-postgres-init from a backup, or rerun with PROVISION_ROTATE_VERIFIER_DATABASE=yes, which sets a new superuser password in the running database and writes verification-postgres-init with it and the URL's password"
    # The URL Secret is kept as read: its resourceVersion is checked again before the init Secret is
    # written, and it is never written itself (a new URL would carry a password the role never got).
    k -n "$mgmt" get secret verification-service-database -o jsonpath='{.metadata.resourceVersion} {.data.url}' > "$work/vs-url-secret" \
      || die "could not read verification-service-database"
    read -r url_version url_b64 < "$work/vs-url-secret" || true
    [ -n "$url_version" ] || die "could not read verification-service-database's resourceVersion"
    base64 -d <<<"${url_b64:-}" 2>/dev/null | sed -n 's#^postgres://verification:\([0-9a-f][0-9a-f]*\)@.*#\1#p' > "$work/vs-url-password" || true
    [ -s "$work/vs-url-password" ] || die "verification-service-database's url is not postgres://verification:<password>@...: put back verification-postgres-init by hand"
    if [ $apply = yes ]; then
      login verification < "$work/vs-url-password" >/dev/null \
        || die "the password of verification-service-database's url does not log in as verification to $mgmt/ztd-postgres: that Secret does not match the database; nothing was changed"
      refused verification \
        || die "$mgmt/ztd-postgres did not refuse a wrong password of verification as a failed password authentication over its pod address, so the URL's login proves nothing: nothing was changed"
    fi
    printf "CREATE ROLE verification LOGIN PASSWORD '%s';\nCREATE DATABASE verification OWNER verification;\n" "$(cat "$work/vs-url-password")" > "$work/vs-init.sql"
    rotated=verification-postgres-init
    rotate_db postgres="$work/vs-pg-password"
  elif [ $init_there = no ] && [ -n "$claim" ]; then
    [ "$rotate" = yes ] || die "verification-postgres-init and verification-service-database are both missing while the claim ztd-postgres in $mgmt holds the verifier's database: their passwords are lost, and new ones would not reach it. Keep the claim; restore both Secrets from a backup, or rerun with PROVISION_ROTATE_VERIFIER_DATABASE=yes, which sets new passwords for the roles verification and postgres in the running database and writes both Secrets"
    printf '%s' "$pw" > "$work/vs-verifier-password"
    rotated="verification-postgres-init verification-service-database"
    rotate_db verification="$work/vs-verifier-password" postgres="$work/vs-pg-password"
  elif [ "$rotate" = yes ]; then
    die "PROVISION_ROTATE_VERIFIER_DATABASE=yes, but no password of the verifier's database is lost (both Secrets there, or no claim yet): nothing to rotate; rerun without it"
  fi
  if [ -n "${url_version:-}" ]; then
    now=$(k -n "$mgmt" get secret verification-service-database --ignore-not-found -o jsonpath='{.metadata.resourceVersion}') \
      || die "could not read verification-service-database: no Secret was written"
    [ "$now" = "$url_version" ] || die "verification-service-database changed or went away since it was read (resourceVersion $url_version, now ${now:-none}): the init Secret would carry the password read from it, so no Secret was written; put back the URL Secret that matches the database, then rerun with PROVISION_ROTATE_VERIFIER_DATABASE=yes"
  fi
  secret "$mgmt" verification-postgres-init --from-file=password="$work/vs-pg-password" --from-file=init.sql="$work/vs-init.sql"
  if [ -n "${url_version:-}" ]; then
    say "keep   secret $mgmt/verification-service-database (as read, resourceVersion $url_version)"
  else
    secret "$mgmt" verification-service-database --from-file=url="$work/vs-url"
  fi
  release verification-postgres "$mgmt" "$values/verification-postgres.yaml"

  if [ "$hooks" = no ]; then say "skip   role and database hooks, release ztd-postgres in $data (the zone file declares no scenario-hook runner)"; exit 0; fi
  role=$(psql_data <<<"SELECT 1 FROM pg_roles WHERE rolname = 'hooks'") || die "could not read the roles of $data/ztd-postgres"
  if [ "$role" = 1 ]; then
    say "keep   role and database hooks in $data/ztd-postgres (exist)"
    k -n "$data" get secret scenario-hooks-database >/dev/null 2>&1 || die "role hooks exists without scenario-hooks-database: drop the role and database hooks, then rerun"
  else
    exists "$data" scenario-hooks-database && die "scenario-hooks-database exists without the role hooks: remove it, then rerun"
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
  # A token file only for a Secret this run creates: an existing Secret is kept, and its variable not
  # read (it may be unset).
  token_secret() { # token_secret NAME VARIABLE
    if exists "$mgmt" "$1"; then say "keep   secret $mgmt/$1 (exists)"; return 0; fi
    need_file "$2"
    secret "$mgmt" "$1" --from-file=openbao-token="${!2}"
  }
  token_secret status-list-openbao STATUS_LIST_TOKEN_FILE
  token_secret seed-credential-openbao SEED_TOKEN_FILE
  if [ "$(zval verificationService.values.openbao.auth.method 2>/dev/null || echo token)" = kubernetes ]; then
    say "skip   secret $mgmt/verification-service-openbao (the verifier logs in with Kubernetes auth)"
  else
    token_secret verification-service-openbao VERIFIER_TOKEN_FILE
  fi
  if [ "$hooks" = no ]; then say "skip   secrets scenario-hooks-bearer, scenario-hooks-tls in $data (the zone file declares no scenario-hook runner)"; exit 0; fi
  hex 32 > "$work/bearer"
  secret "$data" scenario-hooks-bearer --from-file=token="$work/bearer"
  if k -n "$data" get secret scenario-hooks-tls >/dev/null 2>&1; then say "keep   secret $data/scenario-hooks-tls (exists)"
  else
    need_file HOOKS_TLS_CERT; need_file HOOKS_TLS_KEY
    say "create secret $data/scenario-hooks-tls (kubernetes.io/tls) for $(openssl x509 -in "$HOOKS_TLS_CERT" -noout -subject -enddate | paste -sd' ' -)"
    if [ $apply = yes ]; then k -n "$data" create secret tls scenario-hooks-tls --cert="$HOOKS_TLS_CERT" --key="$HOOKS_TLS_KEY" >/dev/null; fi
  fi
  echo "The runner's bearer is in $data/scenario-hooks-bearer; it is not printed. ORCE runs on another cluster: copy the value to ORCE's own Secret through a private channel."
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
  [ "$hooks" = yes ] || die "trust-outcome writes the scenario-hook runner's trust, and $zone declares no runner"
  need_file BAO_TOKEN_FILE
  outkey=$(zval verificationService.values.openbao.signingKey 2>/dev/null || echo verification-service-outcome)
  jwks "$issuer" "$key" "$keyver" > "$work/issuer-keys.json"
  # the verifier signs with its key's latest version, taken at its start: rerun after a rotation
  jwks "$(zval verificationService.values.issuer)" "$outkey" latest > "$work/outcome-keys.json"
  configmap "$data" scenario-hooks-trust --from-file=issuer-keys.json="$work/issuer-keys.json" --from-file=outcome-keys.json="$work/outcome-keys.json"
  ;;
*) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 2 ;;
esac
