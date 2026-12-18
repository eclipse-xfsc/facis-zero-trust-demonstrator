#!/usr/bin/env bash
# The token path's upstream token obtained from a verified presentation, on one meshed kind zone: the
# token store presents an SD-JWT VC bound to the OCM wallet's key, its key-binding JWT signed by
# that key in OpenBao (the transit holder: the key never leaves OpenBao), to the verification
# service running in the zone with Kubernetes auth, and the connector grants the store's route its
# token on the outcome that service signed. The Participant's request through the guard is then
# answered with the resource's data.
#
# It reuses the two existing pieces rather than repeating them:
#   - scripts/verify-token-path-zone/verify.sh with TOKEN_PATH_STOP_AFTER_ZONE=1 builds the kind
#     cluster (Cilium, the local registry, the slice's images) and lays out the zone with the
#     installer; TOKEN_PATH_ZONE_EXTRA adds what this proof needs at OpenBao's first install
#     (values/zone-extra.yaml: the wallet's service token, the verification service's role and
#     outcome key, and the store role's two capabilities on the wallet key);
#   - scripts/install-token-path/install.sh installs the slice (install) on the values that run
#     wrote, and decides ZT-73 on it (prove) once the store presents.
# Then, in the management plane: a status-list server (sdjwt-fixture serve-status, an image built
# here), a PostgreSQL release for the verification service, the verification service with
# Kubernetes auth; the OCM wallet lane (ocm-backbone, ocm-wallet, under the mesh, one install each;
# when the zone has no room for it, only the wallet chart's key Job); a
# credential issued by the fixture issuer for the wallet key's public JWK; the connector told to
# trust the verification service's outcome key, and the store's route switched from its fixture
# outcomes to the presentation hook with holder kind transit.
#
# Case groups; a FAIL fails the script. Each PASS line says what was read, and no more:
#   1 zone        the token path proof's group 1 (1a-1c), and the bootstrap's log for what the extra
#                 file adds (1d)
#   2 slice       install-token-path install on the rehearsal's values
#   3 verifier    status-list server, PostgreSQL, the verification service ready with Kubernetes auth
#                 and no OpenBao token for it in any Secret; trust-set
#   4 wallet      the lane (or the key Job alone); the wallet key read with the store's own role
#                 (ecdsa-p256, not exportable), what that role is refused on it; the published JWKS;
#                 the credential's cnf against the wallet key's thumbprint
#   5 switch      the connector trusts the verifier's outcome key; the store's route presents
#   6 path        install-token-path prove (ZT-73) on the switched slice, then the request's
#                 acquisition followed through the store, the verifier and the connector's ledger
#   7 refusals    a credential bound to another key; the credential revoked at the status server;
#                 each restored
#   8 hops        the new pairs as the receivers' sidecars count them
#   9 records     9a, at the end of every run: no secret of the run in any record under --out
#
# Only a run that reaches the end of group 8 can PASS: a run stopped before, by a failed step or a
# signal (INT, TERM, HUP), writes a FAIL verdict that names the group it stopped in; so does a run in
# which a service's log that a case read could not be read in full. Once the cleanup
# has begun, further INT, TERM and HUP are ignored, so a second Ctrl-C cannot cut it short; only a
# SIGKILL leaves the private directory, the cluster and the registry behind.
#
#   scripts/verify-wallet-presentation/verify.sh [--out DIR]   default .dev/wallet-presentation-evidence
#   BIN=<dir with kind and kubectl>   default .tools/bin, put first on PATH (macOS: a directory with
#                                     the Homebrew kind and kubectl only, not /opt/homebrew/bin: the
#                                     first python3 on PATH must have PyYAML)
#   KEEP=1                            leave the cluster and the registry behind (its kubeconfig
#                                     path is printed at the end)
#   WALLET_PRESENTATION_KIND_CLUSTER  default ztd-wallet-presentation
#   WALLET_PRESENTATION_REGISTRY_NAME default kind-registry-wallet-presentation
#   WALLET_PRESENTATION_HOST_REGISTRY default 127.0.0.1:5009
#   WALLET_LANE=full|key              default full; key: do not try the whole lane, the key Job alone
#   WSTACK=1                          also the W-Stack's check (docs/verification-service.md): the
#                                     wallet lane with presentationVerify (sd-jwt-service, the signer
#                                     under log-redact, an image built here), the issuer's key beside
#                                     the kid in the credentials and status lists, the verifier with
#                                     wstack.url; then 6c wants the outcome accepted by the W-Stack,
#                                     7b no revoked presentation sent to it, 7c a credential without
#                                     the header key refused by it (wstack-refused) and restored, and
#                                     7d no JWS in the signer's log. Needs WALLET_LANE=full
#
# Needs what the token path proof needs, go (sdjwt-fixture on this machine) and OpenSSL 3 or newer
# as the first openssl on PATH (x509 -copy_extensions; macOS's /usr/bin/openssl is LibreSSL). Every
# secret of this script is generated in the run and kept in a private directory removed at the end,
# also with KEEP: the two credentials (credential-class: a Secret, never a record), the second
# holder's key, the verifier's database passwords and the edge's test CA and certificate keys. The
# token path's own secrets live in the private directories of its two scripts, which remove them;
# 9a reads them from the cluster's Secrets. Never run by CI.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env
export PATH="${BIN:-$root/.tools/bin}:$PATH"
out=.dev/wallet-presentation-evidence
while [ $# -gt 0 ]; do
  case "$1" in
    --out) [ $# -ge 2 ] || { echo "usage: $0 [--out DIR]" >&2; exit 2; }; out=$2; shift 2 ;;
    *) echo "usage: $0 [--out DIR]" >&2; exit 2 ;;
  esac
done
for tool in docker helm kind kubectl curl openssl python3 jq go; do
  command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 2; }
done
case "$(openssl version 2>/dev/null)" in OpenSSL\ [3-9]*) ;; *) echo "needs OpenSSL 3 or newer (x509 -copy_extensions): $(openssl version)" >&2; exit 2 ;; esac
cluster=${WALLET_PRESENTATION_KIND_CLUSTER:-ztd-wallet-presentation}
reg_name=${WALLET_PRESENTATION_REGISTRY_NAME:-kind-registry-wallet-presentation}
reg="$reg_name:5000"
host_reg=${WALLET_PRESENTATION_HOST_REGISTRY:-127.0.0.1:5009}
keep=false
case "${KEEP:-}" in '' | 0 | false | no) ;; *) keep=true ;; esac
case "${WALLET_LANE:-full}" in full | key) ;; *) echo "WALLET_LANE must be full or key, not ${WALLET_LANE}" >&2; exit 2 ;; esac
wstack=false
case "${WSTACK:-}" in '' | 0 | false | no) ;; *) wstack=true ;; esac
if $wstack && [ "${WALLET_LANE:-full}" != full ]; then echo "WSTACK=1 needs the whole wallet lane (WALLET_LANE=full)" >&2; exit 2; fi
refuse() { echo "verify-wallet-presentation: $*" >&2; exit 1; }
if kind get clusters 2>/dev/null | grep -Fxq "$cluster" || docker inspect "$reg_name" >/dev/null 2>&1; then
  refuse "refusing to replace an existing local cluster ($cluster) or registry ($reg_name)"
fi
if [ -e "$out" ] && [ ! -d "$out" ]; then refuse "--out $out is not a directory"; fi
if [ -d "$out" ] && [ -n "$(ls -A "$out")" ] && [ ! -f "$out/verdict.txt" ]; then
  refuse "--out $out is not empty and holds no verdict.txt of an earlier run: it is not emptied"
fi
umask 077
mkdir -p "$out"; out="$(cd "$out" && pwd)"
rm -rf "${out:?}"/*
mkdir -p "$out/values"; : > "$out/cases.md"; : > "$out/memory.txt"

mgmt=ztd-mgmt
ns=ztd-data
edge_ns=ztd-wallet
tenant=zone-a
mount=ocm/$tenant
wallet_key=wallet-$tenant
wallet_host=wallet.kind.facis-ztd.local
vs_issuer=https://verification.zone-a.invalid
vs_url=http://verification-service.$mgmt.svc.cluster.local:8080
status_uri=http://ztd-status-list.$mgmt.svc:8080/participant.jwt
status_prefix=http://ztd-status-list.$mgmt.svc:8080/
fixture_issuer=https://issuer.fixture.invalid
vct=https://facis.example/credentials/participant
bao_url=http://ztd-openbao.$mgmt.svc:8200
participant_url=http://ztd-participant:8085
native='{sidecar.istio.io/nativeSidecar: "true"}'
td=$(sed -n 's/^  trustDomain: *//p' deployment/helm/ztd/ci/values.yaml | head -1)
storage_class=$(sed -n 's/^  storageClass: *//p' deployment/helm/ztd/ci/values.yaml | head -1)
store_id=spiffe://$td/ns/$ns/sa/ztd-token-store
vs_id=spiffe://$td/ns/$mgmt/sa/verification-service
signer_url=http://ocm-wallet-signer.$mgmt.svc.cluster.local:8080
# --header-jwk for the issuer's credentials and lists with WSTACK=1, nothing otherwise.
hj=(); if $wstack; then hj=(--header-jwk); fi
work="$(mktemp -d)"
secret="$work/secret"
values="$work/values"
mkdir -p "$secret" "$values" "$work/digest" "$work/bin"
export KUBECONFIG="$work/kubeconfig"
cluster_owned=false; registry_owned=false; zone_started=false; zone_work=""
completed=false   # set once group 8 and the records are done: no verdict PASS before
failed=0; passed=0

say()  { printf '%s\n' "$*" | tee -a "$out/cases.md"; }
pass() { say "PASS  $*"; passed=$((passed + 1)); }
fail() { say "FAIL  $*"; failed=1; }
note() { say "      $*"; }
step() { say "== $*"; }
k() { kubectl "$@"; }
# log_of ARGS: kubectl ARGS (a logs command) to stdout. A read that fails, even after it printed a
# part of the log, is written to $work/logs-unread, and the run cannot pass (finish). Its reader must
# read to the end (not head or grep -q): a reader that stops early fails the read.
log_of() { k "$@" 2>/dev/null || printf '%s\n' "$*" >>"$work/logs-unread"; }
# count GREP_ARGS: grep -c's count, or "unread" when grep fails (2): no line found (1) is a count of 0.
count() { local n rc=0; n=$(grep -c "$@") || rc=$?; if [ "$rc" -le 1 ]; then echo "${n:-0}"; else echo unread; fi; }

# zone_created: the token path proof got past its refusals. Every one of them comes before it creates
# the cluster or the registry and prints the script's name first; a missing tool, an OpenSSL too old
# or a usage error (exit 2) comes before them.
zone_created() { [ -f "$out/zone.log" ] && ! grep -Eq '^(verify-token-path-zone: |missing |needs |usage: )' "$out/zone.log"; }
# scan_values DIR: the names of the files of DIR one of whose values is found in a file under --out.
# The values of a file (secret_parts): each of its lines (the last one also without a newline), each
# part of a line between tildes (an SD-JWT's issuer JWT and each disclosure), the password of a URL
# (scheme://user:PASSWORD@), a quoted SQL literal (PASSWORD '...'), and, in a JSON document, every
# string member whose name says secret, password, token or key; and the standard base64 of each of
# those as it begins an encoded value (its whole quartets). Any of them under 16 characters is not
# looked for. Member names that only identify (a client id) are not values: they are in records.
secret_parts() {
  python3 -I - "$1" <<'PY'
import json, re, sys
raw = open(sys.argv[1], "rb").read().decode("utf-8", "replace")
out = []
for line in raw.splitlines() or [raw]:
    out.append(line)
    out.extend(line.split("~"))
    out.extend(m.group(1) for m in re.finditer(r"://[^/\s:@]*:([^@\s/]+)@", line))
    out.extend(m.group(1) for m in re.finditer(r"(?i)password\s+'([^']+)'", line))
def walk(v, name=""):
    if isinstance(v, dict):
        for k, x in v.items():
            walk(x, k)
    elif isinstance(v, list):
        for x in v:
            walk(x, name)
    elif isinstance(v, str) and re.search(r"(?i)secret|password|passwd|token|key", name):
        out.append(v)
try:
    walk(json.loads(raw))
except ValueError:
    pass
seen = set()
for x in out:
    if len(x) >= 16 and x not in seen:
        seen.add(x)
        print(x)
PY
}
scan_values() {
  local f part b64 hit
  for f in "$1"/*; do
    [ -f "$f" ] || continue
    hit=""
    while IFS= read -r part; do
      b64=$(printf '%s' "$part" | base64 | tr -d '\n')
      b64=${b64:0:$(( ${#part} / 3 * 4 ))}
      if grep -rqF -e "$part" -e "$b64" "$out" 2>/dev/null; then hit=yes; break; fi
    done < <(secret_parts "$f")
    [ -z "$hit" ] || printf '%s ' "$(basename "$f")"
  done
}
# cluster_secrets DIR: every value of the Secrets of the run's three namespaces, one file each
# (<namespace>.<Secret>.<key>), but Helm's release records, keys named for a hash or a certificate,
# and the bootstrap's state word. Prints how many values it wrote; fails when a namespace is unread.
cluster_secrets() {
  local n json count=0 s key value
  mkdir -p "$1"
  for n in "$ns" "$mgmt" "$edge_ns"; do
    json=$(k -n "$n" get secret -o json --request-timeout=30s 2>/dev/null) || return 1
    while IFS=$'\t' read -r s key value; do
      [ -n "$value" ] || continue
      printf '%s' "$value" | base64 -d > "$1/$n.$s.$key" 2>/dev/null || return 1
      count=$((count + 1))
    done < <(jq -r '.items[] | select(.type != "helm.sh/release.v1") | .metadata.name as $s | (.data // {}) | to_entries[]
      | select(.key | test("sha256|\\.crt$|^state$|^kubernetes-auth$") | not) | [$s, .key, .value] | @tsv' <<<"$json")
  done
  echo "$count"
}

finish() {
  rc=$?
  trap '' HUP INT TERM
  # First, so that nothing below can skip it: 7d's copy of the signer's log and the pieces of the
  # credentials it looked for, also when KEEP leaves the work directory or the run stopped in 7d.
  rm -f "$work"/signer.log "$work"/signer.needles "$work"/signer.needles.bak "$work"/signer.other "$work"/signer.bad
  if [ "$rc" != 0 ] || [ "$completed" != true ]; then
    say "FAIL  the proof stopped before its end (exit $rc) during: $(grep '^== ' "$out/cases.md" | tail -1 | sed 's/^== //')"; failed=1
    [ "$rc" != 0 ] || rc=1
  fi
  if [ -s "$work/logs-unread" ]; then
    say "FAIL  a log the cases read could not be read in full, or its pod was not found: $(sort -u "$work/logs-unread" | tr '\n' ';')"; failed=1
  fi
  if [ "$zone_started" = true ] && zone_created; then cluster_owned=true; registry_owned=true; fi
  # No secret of the run in any record: every value of the private directory and of the cluster's
  # Secrets (scan_values), and the shapes of an OpenBao token, a private key and a credential (an
  # SD-JWT with its disclosures).
  if [ -d "$secret" ]; then
    leaked=$(scan_values "$secret")
    cluster_values=""
    if [ -s "$KUBECONFIG" ] && cluster_values=$(cluster_secrets "$secret/cluster"); then
      leaked="$leaked$(scan_values "$secret/cluster")"
      read_cluster="and every value of the cluster's Secrets in $ns, $mgmt and $edge_ns ($cluster_values values, read at the end; the token path's scripts write their secrets there; Helm's release records, keys named for a hash or a certificate and the bootstrap's state word left out)"
    else
      read_cluster="(the cluster's Secrets were not read: no cluster, or a namespace unread)"
      # A run that reached its end has its cluster: its Secrets unread, 9a has not scanned the token
      # path's secrets, which only the cluster holds.
      [ "$completed" != true ] || leaked="${leaked}(the cluster's Secrets, unread) "
    fi
    shapes=$(grep -rlE 'BEGIN (EC )?PRIVATE KEY|"client_token"|(hvs|s)\.[A-Za-z0-9]{24,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}~' "$out" 2>/dev/null | sed "s|$out/||" | tr '\n' ' ' || true)
    if [ -z "$leaked" ] && [ -z "$shapes" ]; then
      say "PASS  9a no record under --out holds a secret of the run: no value of this script's private directory (the verifier's database passwords, also bare, and URL, the two credentials, the second holder's key, the edge's test CA and certificate keys) $read_cluster is found in any file, as a line, a part between tildes, a URL's password, a quoted SQL password, a JSON member named for a secret, password, token or key, or the base64 of any of them, from 16 characters; nor the shape of a private key, an OpenBao login answer or token, or an SD-JWT with disclosures"; passed=$((passed + 1))
    else
      say "FAIL  9a a record holds a secret: values of ${leaked:-none}; shapes in: ${shapes:-none}"; failed=1
    fi
  fi
  rm -rf "$secret"
  say "# result: $([ "$failed" = 0 ] && echo 'all cases passed' || echo 'at least one case FAILED')"
  { echo "wallet presentation on a zone: $([ "$failed" = 0 ] && echo PASS || echo FAIL) ($passed case(s) passed) at $(date -u +%FT%TZ)"; grep -E '^(PASS|FAIL) ' "$out/cases.md"; } > "$out/verdict.txt"
  if [ "$keep" = true ] && { [ "$cluster_owned" = true ] || [ "$registry_owned" = true ]; }; then
    [ -s "$KUBECONFIG" ] || kind export kubeconfig --name "$cluster" --kubeconfig "$KUBECONFIG" >/dev/null 2>&1 || true
    echo "kept: cluster $cluster (KUBECONFIG=$KUBECONFIG), registry $reg_name"
  else
    if [ "$cluster_owned" = true ]; then kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; fi
    if [ "$registry_owned" = true ]; then docker rm -f "$reg_name" >/dev/null 2>&1 || true; fi
    rm -rf "$work"
  fi
  # The token path proof's own work directory, kept by its rehearsal mode (its secrets are gone).
  case "$zone_work" in /tmp/*|/var/folders/*|/private/*) [ -f "$zone_work/kubeconfig" ] && rm -rf "$zone_work" ;; esac
  [ "$rc" != 0 ] || [ "$failed" = 0 ] || rc=1
  exit "$rc"
}
trap finish EXIT
# A signal ends the run through finish with its own exit code: never a PASS (completed is unset).
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

wait_until() {
  local deadline=$(( $(date +%s) + $1 ))
  shift
  until "$@"; do
    if [ "$(date +%s)" -ge "$deadline" ]; then return 1; fi
    sleep 3
  done
}
cluster_now() { docker exec "$cluster-control-plane" date -u +%FT%TZ; }
b64url() { base64 | tr -d '\n=' | tr '+/' '-_'; }
hex() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
# jwk_of PEM: the public P-256 JWK {crv,kty,x,y} of a public or private PEM key, members in RFC 7638 order.
jwk_of() {
  local der="$work/point.der"
  if grep -q 'PUBLIC KEY' "$1"; then openssl pkey -pubin -in "$1" -outform DER -out "$der" 2>/dev/null
  else openssl pkey -in "$1" -pubout -outform DER -out "$der" 2>/dev/null; fi
  printf '{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}' "$(tail -c 64 "$der" | head -c 32 | b64url)" "$(tail -c 32 "$der" | b64url)"
}
thumbprint() { printf '%s' "$1" | openssl dgst -sha256 -binary | b64url; }
# cred_facts FILE: "<cnf thumbprint> <jti> <vct> <status uri> <status idx> <iss> <role>" of an SD-JWT VC,
# read from its issuer JWT's payload and, for the role, from its disclosures; nothing of the
# credential itself is printed.
cred_facts() {
  python3 -I - "$1" <<'PY'
import base64, hashlib, json, sys
d = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
parts = open(sys.argv[1]).read().strip().split("~")
c = json.loads(d(parts[0].split(".")[1]))
j = c["cnf"]["jwk"]
canon = json.dumps({"crv": j["crv"], "kty": j["kty"], "x": j["x"], "y": j["y"]}, separators=(",", ":"))
t = base64.urlsafe_b64encode(hashlib.sha256(canon.encode()).digest()).decode().rstrip("=")
s = c["status"]["status_list"]
roles = [x[2] for x in (json.loads(d(p)) for p in parts[1:] if p) if isinstance(x, list) and len(x) == 3 and x[1] == "role"]
print(t, c["jti"], c["vct"], s["uri"], s["idx"], c["iss"], ",".join(roles) or "none")
PY
}
# pem_of_jwk JWK-JSON OUT: the SubjectPublicKeyInfo PEM of a public P-256 JWK.
pem_of_jwk() {
  python3 -I - "$1" > "$2" <<'PY'
import base64, json, sys, textwrap
j = json.loads(sys.argv[1])
d = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
der = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200") + b"\x04" + d(j["x"]) + d(j["y"])
print("-----BEGIN PUBLIC KEY-----\n" + "\n".join(textwrap.wrap(base64.b64encode(der).decode(), 64)) + "\n-----END PUBLIC KEY-----")
PY
}
pod_of() { k -n "$1" get pods -l "$2" -o json 2>/dev/null | jq -r '[.items[] | select(.metadata.deletionTimestamp == null and .status.phase == "Running")][0].metadata.name // empty' 2>/dev/null || true; }
pg_data() { k -n "$ns" exec deploy/ztd-postgres -c postgres -- psql -U postgres -d "$1" -Atc "$2" 2>/dev/null; }
pg_mgmt() { k -n "$mgmt" exec deploy/ztd-postgres -c postgres -- psql -U postgres -d verification -Atc "$1" 2>/dev/null; }
image_repo() { printf '%s' "${1%%@*}" | sed 's/:[^:/]*$//'; }
image_digest() { printf '%s' "${1##*@}"; }
digest() { cat "$work/digest/$1"; }
# memory WHEN: the node container's memory as Docker counts it, and the requests the scheduler holds.
memory() {
  { echo "## $1 ($(date -u +%FT%TZ))"
    docker stats --no-stream --format '{{.Name}} {{.MemUsage}} {{.MemPerc}}' "$cluster-control-plane" 2>/dev/null || true
    k describe node "$cluster-control-plane" 2>/dev/null | sed -n '/^Allocated resources/,/^Events/p' | grep -E 'memory|cpu ' || true
    k get pods -A --no-headers 2>/dev/null | awk '$4 != "Running" && $4 != "Completed" {print "not running: " $0}' || true
    echo; } >> "$out/memory.txt"
}
# hop_count POD-NS POD CONTAINER SOURCE-ID DEST-ID: requests answered 2xx over mutual TLS that the
# receiver's sidecar counted between the two identities.
hop_count() {
  local stats n
  stats=$(k -n "$1" exec "$2" -c istio-proxy -- pilot-agent request GET stats/prometheus 2>/dev/null || true)
  n=$(printf '%s\n' "$stats" | grep '^istio_requests_total{.*reporter="destination"' \
    | jq -R --arg s "${4#spiffe://}" --arg d "${5#spiffe://}" -s '[split("\n")[] | select(length > 0) | . as $line | ([scan("([a-z_]+)=\"([^\"]*)\"") | {(.[0]): .[1]}] | add) as $l
        | select(($l.source_principal | ltrimstr("spiffe://")) == $s and ($l.destination_principal | ltrimstr("spiffe://")) == $d and $l.connection_security_policy == "mutual_tls" and ($l.response_code | startswith("2")))
        | ($line | split(" ") | last | tonumber)] | add // 0' 2>/dev/null) || n=0
  [[ $n =~ ^[0-9]+$ ]] || n=0
  echo "$n"
}
# call OUT: one request to the Participant from the operator pod; prints the HTTP status.
call() {
  local id; id=$(hex 16)
  : > "$1"
  for _ in 1 2 3; do
    k -n "$ns" exec operator -c curl -- curl -sS -m 40 -i -X POST -H 'Content-Type: application/json' \
      --data "$(jq -nc --arg id "$id" '{requestId: $id, correlationId: $id, resource: "sample-report", action: "read"}')" "$participant_url/demo" > "$1" 2>/dev/null || true
    [ -s "$1" ] && break
    sleep 3
  done
  sed -n '1s/^HTTP\/[0-9.]* \([0-9]*\).*/\1/p' "$1" | tr -d '\r'
}
body_of() { sed -e '1,/^\r\{0,1\}$/d' "$1"; }
store_log() { log_of -n "$ns" logs "$(pod_of "$ns" app.kubernetes.io/name=ztd-token-store,app.kubernetes.io/component=server)" -c server --since-time="$1"; }
vs_log() { log_of -n "$mgmt" logs "$(pod_of "$mgmt" app.kubernetes.io/name=verification-service)" -c server --since-time="$1"; }
# route_state: the state of the route's newest upstream_token row in the store's database.
route_state() { pg_data requester "SELECT state FROM upstream_token WHERE tenant = 'report-summary' ORDER BY created_at DESC LIMIT 1" || true; }
failed_row() { [ "$(route_state)" = failed ]; }
ready_deploy() { [ "$(k -n "$1" get deploy "$2" -o jsonpath='{.status.readyReplicas}' 2>/dev/null)" = 1 ]; }
# one_pod NS DEPLOYMENT: the Deployment's selector matches exactly one pod, a terminating one counted
# (install-token-path prove reads one pod per Deployment and refuses two).
one_pod() {
  local sel
  sel=$(k -n "$1" get deploy "$2" -o json | jq -r '.spec.selector.matchLabels | to_entries | map(.key + "=" + .value) | join(",")')
  [ "$(k -n "$1" get pods -l "$sel" -o name 2>/dev/null | wc -l | tr -d ' ')" = 1 ]
}
restart() {
  k -n "$1" rollout restart deploy/"$2" >/dev/null && k -n "$1" rollout status deploy/"$2" --timeout=300s >/dev/null \
    && wait_until 120 one_pod "$1" "$2"
}

say "# A verified presentation behind the token path, on a zone: $(date -u +%FT%TZ)"

# ---------------------------------------------------------------- 0 builds
step "0 images and the fixture tool from the working tree"
docker build -q -f deployment/docker/verification-service/Dockerfile -t "$host_reg/verification-service:verify" . >/dev/null
if $wstack; then docker build -q -f deployment/docker/log-redact/Dockerfile -t "$host_reg/log-redact:verify" . >/dev/null; fi
# The status-list server: sdjwt-fixture serve-status on an empty base, built the way the slice's
# images are (the repository's builder image, a static binary, a non-root user).
build_image=$(sed -n 's/^FROM --platform=\$BUILDPLATFORM \(golang:[^ ]*\) AS build$/\1/p' deployment/docker/verification-service/Dockerfile)
docker build -q -t "$host_reg/status-list:verify" -f - . >/dev/null <<DOCKERFILE
FROM --platform=\$BUILDPLATFORM $build_image AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY internal/ internal/
COPY cmd/sdjwt-fixture/ cmd/sdjwt-fixture/
RUN CGO_ENABLED=0 GOOS=\${TARGETOS:-linux} GOARCH=\${TARGETARCH:-amd64} go build -trimpath -ldflags='-s -w' -o /out/sdjwt-fixture ./cmd/sdjwt-fixture
FROM scratch
COPY --from=build /out/sdjwt-fixture /sdjwt-fixture
USER 65532:65532
ENTRYPOINT ["/sdjwt-fixture", "serve-status", "--dir", "/lists", "--listen", ":8080"]
DOCKERFILE
go build -o "$work/bin/sdjwt-fixture" ./cmd/sdjwt-fixture
note "built: verification-service and status-list (sdjwt-fixture serve-status) images, sdjwt-fixture for this machine"

# ---------------------------------------------------------------- 1 zone
step "1 zone: the token path proof's zone, with what the presentation adds at OpenBao's first install"
# The token store's role as the token path's proof writes it (a named list item replaces the item of
# that name, so the role is restated whole), read from that script rather than copied.
# The store's role as the token path proof writes it: its policy lines, read up to the next role or
# the end of that role's block, whichever comes first; exactly the five the slice needs, or stop.
store_policy=$(awk '/^    - name: ztd-token-store$/ {on = 1; next} on && (/^    - / || /^[^ ]/ || /^$/) {exit} on' scripts/verify-token-path-zone/verify.sh | sed -n 's/^        \(path .*\)$/\1/p')
[ "$(printf '%s\n' "$store_policy" | grep -c '^path ')" = 5 ] || refuse "the token store's role in scripts/verify-token-path-zone/verify.sh no longer has the five policy lines this proof extends"
wallet_policy="path \"$mount/keys/$wallet_key\" { capabilities = [\"read\"] }
path \"$mount/sign/$wallet_key\" { capabilities = [\"update\"] }"
{ cat <<EOF
# What a verified presentation adds to the token path's zone additions (merged by
# scripts/verify-token-path-zone/verify.sh, TOKEN_PATH_ZONE_EXTRA). Applied by the OpenBao
# bootstrap at its first install, with the root token it then revokes.
#
# The OCM wallet's service token: the bootstrap issues it the engine $mount (and $mount-storage),
# its policy and the Secret ztd-openbao-ocm-wallet, as on zone B.
openbaoServiceTokens:
  - name: ocm-wallet
    transitMount: $mount
openbaoKubernetesAuth:
  # The verification service's outcome key: the bootstrap creates it, since the role may not.
  signingKeys: [verification-service-outcome]
  roles:
    # The token store's role as the token path has it, plus read on the wallet key and sign with
    # it, nothing else in that engine (docs/token-store.md, Presentation hook, kind transit).
    - name: ztd-token-store
      namespace: $ns
      serviceAccount: ztd-token-store
      audience: openbao
      ttl: 1h
      policy: |
EOF
  printf '%s\n%s\n' "$store_policy" "$wallet_policy" | sed 's/^/        /'
  cat <<EOF
    # The verification service, in the management plane (docs/verification-service.md, Configuration).
    - name: verification-service
      namespace: $mgmt
      serviceAccount: verification-service
      audience: openbao
      ttl: 1h
      policy: |
        path "transit/keys/verification-service-outcome" { capabilities = ["read"] }
        path "transit/sign/verification-service-outcome" { capabilities = ["update"] }
# The verification service's call to OpenBao at the mesh layer is its chart's own rule
# (allow-verification-service-to-openbao, mesh.trustDomain); the zone adds no pair for it. Its
# PostgreSQL and the status-list server declare it in their own charts' callers; the token store's
# call to it is the umbrella's allowMatrix row token-store-to-verification-service.
EOF
} > "$values/zone-extra.yaml"
cp "$values/zone-extra.yaml" "$out/values/zone-extra.yaml"; chmod 644 "$out/values/zone-extra.yaml"
# The cluster and the registry are this run's once the token path proof is past its refusals
# (zone_created): before, a cluster or a registry of those names would be another run's.
zone_started=true
zone_rc=0
TOKEN_PATH_STOP_AFTER_ZONE=1 TOKEN_PATH_ZONE_EXTRA="$values/zone-extra.yaml" TOKEN_PATH_KIND_CLUSTER="$cluster" \
  TOKEN_PATH_REGISTRY_NAME="$reg_name" TOKEN_PATH_HOST_REGISTRY="$host_reg" \
  scripts/verify-token-path-zone/verify.sh --out "$out/zone" > "$out/zone.log" 2>&1 || zone_rc=$?
if zone_created; then cluster_owned=true; registry_owned=true; fi
zone_work=$(sed -n 's/.*KUBECONFIG=\(.*\)\/kubeconfig).*/\1/p' "$out/zone.log" | tail -1)
while IFS= read -r line; do
  case "$line" in "PASS  "*) pass "${line#PASS  }" ;; "FAIL  "*) fail "${line#FAIL  }" ;; esac
done < <(grep -E '^(PASS|FAIL) ' "$out/zone/cases.md" 2>/dev/null || true)
if [ "$zone_rc" != 0 ] || [ ! -s "$out/zone/cluster-uid.txt" ]; then
  if zone_created; then
    fail "1 the zone proof failed (scripts/verify-token-path-zone/verify.sh exit $zone_rc; its cases above and in zone/cases.md):"
  else
    fail "1 the zone was not laid out (scripts/verify-token-path-zone/verify.sh exit $zone_rc):"
  fi
  tail -5 "$out/zone.log" | sed 's/^/      /' | tee -a "$out/cases.md" || true
  exit 1
fi
kind export kubeconfig --name "$cluster" --kubeconfig "$KUBECONFIG" >/dev/null 2>&1
uid=$(cat "$out/zone/cluster-uid.txt")
missing=""
for line in "Kubernetes auth role verification-service" "signing key verification-service-outcome created" "service token ocm-wallet issued"; do
  grep -Fq "$line" "$out/zone/openbao-bootstrap.log" || missing="$missing [$line]"
done
wallet_secret=$(k -n "$mgmt" get secret ztd-openbao-ocm-wallet -o json 2>/dev/null | jq -r '.data | keys | join(",")' 2>/dev/null || true)
# The store's role as the merge wrote it into the zone file: the token path's lines and the wallet's
# two, nothing else.
merged_role=$(python3 -I -c 'import sys, yaml
d = yaml.safe_load(open(sys.argv[1])) or {}
r = [x for x in (d.get("openbaoKubernetesAuth") or {}).get("roles") or [] if x.get("name") == "ztd-token-store"]
print("\n".join(sorted(l.strip() for l in r[0]["policy"].splitlines() if l.strip())) if len(r) == 1 else "")' "$out/zone/values/zone-additions.yaml" 2>/dev/null || true)
want_role=$(printf '%s\n%s\n' "$store_policy" "$wallet_policy" | sed 's/^ *//' | LC_ALL=C sort)
merged_role=$(printf '%s\n' "$merged_role" | LC_ALL=C sort)
if [ -z "$missing" ] && [ "$wallet_secret" = "openbao-token,policy-sha256" ] && [ "$merged_role" = "$want_role" ]; then
  pass "1d what values/zone-extra.yaml adds was applied by the bootstrap at OpenBao's first install: its log (zone/openbao-bootstrap.log) names the Kubernetes auth role verification-service written, the signing key verification-service-outcome created and the service token ocm-wallet issued, and the Secret ztd-openbao-ocm-wallet (the wallet's own token, as on zone B) has the keys openbao-token and policy-sha256. The token store's role in the merged zone additions has the token path's $(printf '%s\n' "$store_policy" | grep -c '^path ') policy lines and the wallet key's two (read on keys, update on sign), and no other"
else
  fail "1d bootstrap log lines missing:${missing:- none}; Secret ztd-openbao-ocm-wallet keys '${wallet_secret:-none}'; the store's role as merged $([ "$merged_role" = "$want_role" ] && echo 'as wanted' || echo "differs: '$(printf '%s' "$merged_role" | tr '\n' ' ')'")"
fi
pushes=(verification-service status-list); if $wstack; then pushes+=(log-redact); fi
for name in "${pushes[@]}"; do
  docker push -q "$host_reg/$name:verify" >/dev/null
  pushed=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$host_reg/$name:verify" | grep -F "$host_reg/$name@" | head -1 | sed 's/.*@//' || true)
  [[ $pushed =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "no digest of $host_reg/$name after the push" >&2; exit 1; }
  printf '%s\n' "$pushed" > "$work/digest/$name"
done
postgres_image=$(python3 -I -c 'import sys, yaml; v = yaml.safe_load(open(sys.argv[1])); print(v["image"]["repository"] + "@" + v["image"]["digest"])' "$out/zone/values/ztd-postgres.yaml")
memory "zone laid out, guard installed and not ready"

# ---------------------------------------------------------------- 2 slice
step "2 slice: scripts/install-token-path/install.sh install on the rehearsal's values"
export EXPECTED_CLUSTER_UID="$uid" KUBE_CONTEXT="kind-$cluster"
slice_rc=0
scripts/install-token-path/install.sh install --values "$out/zone/values" --out "$out/install-token-path" > "$out/install-token-path.log" 2>&1 || slice_rc=$?
deployed=$(helm list -A -o json 2>/dev/null | jq -r '[.[] | select(.status == "deployed") | .name] | join(" ")' || true)
absent=""
for name in ztd-postgres ztd-connector ztd-token-store ztd-resource ztd-guard ztd-participant; do
  case " $deployed " in *" $name "*) ;; *) absent="$absent $name" ;; esac
done
if [ "$slice_rc" = 0 ] && [ -z "$absent" ] && grep -q '^installed: ztd-postgres ztd-connector ztd-token-store ztd-resource ztd-participant; next: prove' "$out/install-token-path.log"; then
  pass "2a install-token-path install exits 0 on the values the zone run wrote (its log has the line naming the five releases installed, next: prove), and Helm lists ztd-postgres, ztd-connector, ztd-token-store, ztd-resource, ztd-guard and ztd-participant deployed. The store's route has fixture outcomes here; no request was made yet"
else
  fail "2a install-token-path install: exit $slice_rc, releases not deployed:${absent:- none}:"; tail -5 "$out/install-token-path.log" | sed 's/^/      /' | tee -a "$out/cases.md" || true
  exit 1
fi
memory "slice installed"

# ---------------------------------------------------------------- 3 verifier
step "3 verifier: status lists, its PostgreSQL and the verification service in $mgmt"
"$work/bin/sdjwt-fixture" regenerate --out "$work/fixture" --status-uri "$status_uri" --now "$(date -u +%FT%TZ)" ${hj[@]+"${hj[@]}"} > "$work/regenerate.log" 2>&1
printf 'ok\n' > "$work/health.jwt"
k -n "$mgmt" create configmap ztd-status-lists --from-file=participant.jwt="$work/fixture/status-lists/clear.jwt" --from-file=health.jwt="$work/health.jwt" >/dev/null
# With WSTACK=1 the W-Stack's sd-jwt-service reads the list too, from its own pod.
sl_callers="  - {namespace: $mgmt, name: verification-service}   # the verifier's status check"
sl_ingress="    - podSelector: {matchLabels: {app.kubernetes.io/name: verification-service}}"
want_sl_rule="[\"$td/ns/$mgmt/sa/verification-service\"]"
if $wstack; then
  sl_callers+=$'\n'"  - {namespace: $mgmt, name: ocm-wallet-sdjwt}   # the W-Stack's sd-jwt-service, which fetches the list itself"
  sl_ingress+=$'\n'"    - podSelector: {matchLabels: {app.kubernetes.io/name: ocm-wallet, app.kubernetes.io/component: sdjwt}}"
  want_sl_rule="[\"$td/ns/$mgmt/sa/verification-service\",\"$td/ns/$mgmt/sa/ocm-wallet-sdjwt\"]"
fi
cat > "$values/ztd-status-list.yaml" <<EOF
# ztd-status-list (deployment/helm/application-service) in $mgmt: sdjwt-fixture serve-status, the
# status lists of the fixture issuer for $status_uri. Before the install: the ConfigMap
# ztd-status-lists (participant.jwt, the list the credential names; health.jwt, the probes' file).
name: ztd-status-list
image: {repository: $reg/status-list, digest: "$(digest status-list)"}
port: 8080
healthPath: /health.jwt
serviceAccount: {create: true, name: ztd-status-list}
identity: {spireManagedIdentity: true}
podAnnotations: $native
trustDomain: $td
callers:
$sl_callers
configMapMounts:
  - {name: lists, configMapName: ztd-status-lists, mountPath: /lists}
resources:
  requests: {cpu: 10m, memory: 16Mi}
  limits: {memory: 64Mi}
networkPolicy:
  ingressFrom:
$sl_ingress
  egress:
    - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: istio-system}}, podSelector: {matchLabels: {app: istiod}}}]
      ports: [{port: 15012, protocol: TCP}]
EOF
cp "$values/ztd-status-list.yaml" "$out/values/"
if helm upgrade --install ztd-status-list deployment/helm/application-service -n "$mgmt" -f "$values/ztd-status-list.yaml" --wait --timeout 5m > "$out/install-status-list.log" 2>&1; then sl=yes; else sl=no; fi
sl_rule=$(k -n "$mgmt" get authorizationpolicy ztd-status-list-callers -o json 2>/dev/null | jq -c '[.spec.rules[].from[].source.principals[]]' 2>/dev/null || true)
sl_image=$(k -n "$mgmt" get deploy ztd-status-list -o json 2>/dev/null | jq -r '[.spec.template.spec.containers[].image] | join(",")' 2>/dev/null || true)
if [ "$sl" = yes ] && [ "$sl_rule" = "$want_sl_rule" ] && [ "$sl_image" = "$reg/status-list@$(digest status-list)" ]; then
  pass "3a the status-list server (release ztd-status-list, application-service chart) is ready in $mgmt (helm --wait), its Deployment's one image $sl_image, the one built from this tree and pushed in group 1; it mounts the ConfigMap ztd-status-lists, the fixture issuer's lists regenerated for $status_uri (sdjwt-fixture regenerate --status-uri, never features/fixtures), which the verifier fetches in 7b and 8b; its mesh rule ztd-status-list-callers, as the cluster holds it, admits $(jq -r 'join(" and ")' <<<"$sl_rule") and no other"
else
  fail "3a status-list server: install $sl, image '${sl_image:-unread}', rule principals '${sl_rule:-unread}':"; tail -4 "$out/install-status-list.log" | sed 's/^/      /' | tee -a "$out/cases.md" || true
fi
hex 24 > "$secret/vs-pg-password"; vs_db_pw=$(hex 24)
printf '%s' "$vs_db_pw" > "$secret/vs-db-password"
printf "CREATE ROLE verification LOGIN PASSWORD '%s';\nCREATE DATABASE verification OWNER verification;\n" "$vs_db_pw" > "$secret/vs-init.sql"
printf 'postgres://verification:%s@ztd-postgres.%s.svc:5432/verification?sslmode=disable' "$vs_db_pw" "$mgmt" > "$secret/vs-db-url"
k -n "$mgmt" create secret generic ztd-postgres-init --from-file=password="$secret/vs-pg-password" --from-file=init.sql="$secret/vs-init.sql" >/dev/null
k -n "$mgmt" create secret generic verification-service-database --from-file=url="$secret/vs-db-url" >/dev/null
cat > "$values/ztd-postgres-mgmt.yaml" <<EOF
# ztd-postgres (deployment/helm/ztd-postgres), a second release, in $mgmt: the verification
# service's database. Before the install: the Secret ztd-postgres-init (password, init.sql: the role
# and database verification).
image: {repository: $(image_repo "$postgres_image"), digest: "$(image_digest "$postgres_image")"}
init:
  existingSecret: ztd-postgres-init
storage:
  size: 1Gi
  storageClass: $storage_class
podAnnotations: $native
networkPolicy:
  ingressFrom:
    - podSelector: {matchLabels: {app.kubernetes.io/name: verification-service}}
trustDomain: $td
callers:
  - {namespace: $mgmt, name: verification-service}
EOF
cp "$values/ztd-postgres-mgmt.yaml" "$out/values/"
if helm upgrade --install ztd-postgres deployment/helm/ztd-postgres -n "$mgmt" -f "$values/ztd-postgres-mgmt.yaml" --wait --timeout 6m > "$out/install-postgres-mgmt.log" 2>&1; then vpg=yes; else vpg=no; fi
owner=$(pg_mgmt "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = 'verification'" || true)
pg_rule=$(k -n "$mgmt" get authorizationpolicy ztd-postgres-callers -o json 2>/dev/null | jq -c '[.spec.rules[].from[].source.principals[]]' 2>/dev/null || true)
if [ "$vpg" = yes ] && [ "$owner" = verification ] && [ "$pg_rule" = "[\"$td/ns/$mgmt/sa/verification-service\"]" ]; then
  pass "3b the verification service's PostgreSQL is a second ztd-postgres release in $mgmt, ready, with the database verification owned by its role; its mesh rule ztd-postgres-callers admits $td/ns/$mgmt/sa/verification-service alone"
else
  fail "3b verifier's PostgreSQL: install $vpg, owner of verification '${owner:-none}', rule '${pg_rule:-unread}':"; tail -4 "$out/install-postgres-mgmt.log" | sed 's/^/      /' | tee -a "$out/cases.md" || true
fi
# Trust in credential issuers: the fixture issuer's keys from the regenerated tree, and a FIXTURE
# trust list naming it.
cp "$work/fixture/trusted-issuers.json" "$work/issuer-keys.json"
jq -n --arg iss "$fixture_issuer" '{TrustServiceStatusList: {FrameworkInformation: {FrameworkName: {Name: "FIXTURE pinned trust list"}},
  TrustServiceProviderList: {TrustServiceProvider: [{TSPServices: {TSPService: [{ServiceTypeIdentifier: $iss, ServiceCurrentStatus: "active"}]}}]}}}' > "$work/trust-list.fixture.json"
k -n "$mgmt" create configmap verification-service-trust --from-file=issuer-keys.json="$work/issuer-keys.json" --from-file=trust-list.fixture.json="$work/trust-list.fixture.json" >/dev/null
cp "$work/issuer-keys.json" "$work/trust-list.fixture.json" "$out/values/"
# With WSTACK=1: the W-Stack's check after its own policy, and the egress to the signer's port.
vs_wstack="" vs_wstack_egress=""
if $wstack; then
  vs_wstack="wstack: {url: $signer_url, timeout: 2s}"
  vs_wstack_egress="    - to: [{podSelector: {matchLabels: {app.kubernetes.io/name: ocm-wallet, app.kubernetes.io/component: signer}}}]
      ports: [{port: 8080, protocol: TCP}]"
fi
cat > "$values/verification-service.yaml" <<EOF
# verification-service (deployment/helm/verification-service) in $mgmt, with Kubernetes auth: no
# OpenBao token is issued to it or held for it. Before the install: the Secret
# verification-service-database (url), the ConfigMap verification-service-trust (issuer-keys.json:
# the fixture issuer's keys; trust-list.fixture.json: a FIXTURE trust list naming it), and in
# OpenBao the role verification-service and the key verification-service-outcome (zone-extra.yaml).
image: {repository: $reg/verification-service, digest: "$(digest verification-service)"}
issuer: $vs_issuer
callers: ["$store_id"]
database: {existingSecret: verification-service-database, secretKey: url, podSelector: {app.kubernetes.io/name: ztd-postgres}}
openbao:
  address: $bao_url
  existingSecret: ""
  auth: {method: kubernetes, role: verification-service}
trust:
  existingConfigMap: verification-service-trust
  issuerKeysKey: issuer-keys.json
  fixtureTrustListKey: trust-list.fixture.json
acceptedVCT: ["$vct"]
statusPrefixes: ["$status_prefix"]
$vs_wstack
mesh: {trustDomain: $td}
podAnnotations: $native
networkPolicy:
  enabled: true
  ingressFrom:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: $ns}}
      podSelector: {matchLabels: {app.kubernetes.io/name: ztd-token-store}}
  egress:
    - to: [{podSelector: {matchLabels: {app.kubernetes.io/name: openbao, component: server}}}]
      ports: [{port: 8200, protocol: TCP}]
    - to: [{podSelector: {matchLabels: {app.kubernetes.io/name: ztd-status-list}}}]
      ports: [{port: 8080, protocol: TCP}]
$vs_wstack_egress
    - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: istio-system}}, podSelector: {matchLabels: {app: istiod}}}]
      ports: [{port: 15012, protocol: TCP}]
EOF
cp "$values/verification-service.yaml" "$out/values/"
if helm upgrade --install verification-service deployment/helm/verification-service -n "$mgmt" -f "$values/verification-service.yaml" --wait --timeout 6m > "$out/install-verification-service.log" 2>&1; then vs=yes; else vs=no; fi
vs_pod=$(pod_of "$mgmt" app.kubernetes.io/name=verification-service)
log_of -n "$mgmt" logs "$vs_pod" -c server > "$out/verification-service-start.log"
serving=$(jq -cR 'fromjson? | select(.msg == "serving") | {issuer, kid, callers}' "$out/verification-service-start.log" 2>/dev/null | tail -1 || true)
loaded=$(jq -rR 'fromjson? | select(.msg == "trust set loaded") | .issuers' "$out/verification-service-start.log" 2>/dev/null | tail -1 || true)
vs_ready=$(k -n "$mgmt" get pod "$vs_pod" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)
# Everything in the Deployment's pod template that could carry a credential, over every container and
# init container (as scripts/verify-token-path-zone/verify.sh reads the slice's services).
vs_facts=$(k -n "$mgmt" get deploy verification-service -o json 2>/dev/null | jq -c '.spec.template.spec as $s
  | [($s.containers + ($s.initContainers // []))[]] as $c | [$c[] | (.env // [])[]] as $e | {
  role: ([$e[] | select(.name == "VERIFICATION_SERVICE_OPENBAO_AUTH_ROLE") | .value] | join(",")),
  jwt_file: ([$e[] | select(.name == "VERIFICATION_SERVICE_OPENBAO_JWT_FILE") | .value] | join(",")),
  token_env: ([$e[] | .name | select(test("TOKEN"))] | join(",")),
  volumes: ([$s.volumes[] | .name + ":" + (del(.name) | keys | join("+"))] | sort | join(",")),
  sa_tokens: ([$s.volumes[] | .name as $v | .projected.sources[]? | select(has("serviceAccountToken")) | .serviceAccountToken | $v + " " + (.audience // "api") + " " + .path] | join(",")),
  projected_other: ([$s.volumes[] | .projected.sources[]? | select(has("serviceAccountToken") | not)] | length),
  sa_mounts: ([$c[] | .name as $n | (.volumeMounts // [])[] | select(.name == "openbao-sa-token") | $n + " " + .mountPath] | join(",")),
  secrets: ([$s.volumes[] | .secret.secretName // empty] + [$e[] | .valueFrom.secretKeyRef.name // empty] + [$c[] | (.envFrom // [])[] | .secretRef.name // empty] | unique | join(",")),
  probe: ([$s.containers[] | .readinessProbe.httpGet.path // empty] | join(",")),
  images: ([$c[] | .image] | join(",")),
  automount: $s.automountServiceAccountToken}' 2>/dev/null || true)
want_facts=$(jq -nc --arg image "$reg/verification-service@$(digest verification-service)" '{role: "verification-service", jwt_file: "/var/run/secrets/openbao/token", token_env: "",
  volumes: "openbao-sa-token:projected,trust:configMap", sa_tokens: "openbao-sa-token openbao token", projected_other: 0, sa_mounts: "server /var/run/secrets/openbao",
  secrets: "verification-service-database", probe: "/readyz", images: $image, automount: false}')
db_keys=$(k -n "$mgmt" get secret verification-service-database -o json 2>/dev/null | jq -r '.data | keys | join(",")' 2>/dev/null || true)
if [ "$vs" = yes ] && [ "$vs_ready" = True ] && [ "$(jq -r '[.issuer, .kid] | map(. // "") | join(" ")' <<<"${serving:-null}" 2>/dev/null)" = "$vs_issuer verification-service-outcome-v1" ] && [ "$loaded" = 1 ] \
   && [ "$vs_facts" = "$want_facts" ] && [ "$db_keys" = url ]; then
  pass "3c the verification service runs in $mgmt, its pod ($vs_pod) Ready; its readiness probe is the server's /readyz, which answers 200 only while its trust set holds a policy and its PostgreSQL answers (services/verification-service/main.go), and its start log (verification-service-start.log) says the trust set loaded 1 issuer. Its serving record names issuer $vs_issuer and kid verification-service-outcome-v1: the service writes it only after it has logged in to OpenBao and read the outcome key, and exits otherwise (main.go), so the login, with the one credential its pod has for OpenBao (below), succeeded. Over every container and init container, its pod template runs the image built from this tree by digest, sets the role verification-service and the JWT file /var/run/secrets/openbao/token, mounted from the volume openbao-sa-token into the container server alone, whose one source is a service-account token projected for the audience openbao; it mounts no API token, has no variable named like a token, and references one Secret, verification-service-database, whose one key is url"
else
  fail "3c verification service: install $vs, pod Ready '${vs_ready:-unread}', serving record '${serving:-none}', issuers loaded '${loaded:-none}', pod template ${vs_facts:-unread} (wanted $want_facts), database Secret keys '$db_keys':"
  tail -4 "$out/install-verification-service.log" | sed 's/^/      /' | tee -a "$out/cases.md" || true
  tail -5 "$out/verification-service-start.log" | cut -c1-240 | sed 's/^/      /' | tee -a "$out/cases.md" || true
fi
# Every key of a Secret in the management plane that names a token or OpenBao.
holders=$(k -n "$mgmt" get secret -o json | jq -r '[.items[] | .metadata.name as $n | (.data // {}) | keys[] | select(test("bao|vault|token"; "i")) | $n + "/" + .] | sort | join(" ")')
if [ "$holders" = "ztd-openbao-bootstrap/verify-token ztd-openbao-ocm-wallet/openbao-token" ]; then
  pass "3d no OpenBao token is held for the verification service: over every Secret of $mgmt, the keys that name a token or OpenBao are ztd-openbao-bootstrap/verify-token (OpenBao's own verification hook's) and ztd-openbao-ocm-wallet/openbao-token (the wallet's service token, case 1d), and the verifier's pod template references neither (3c)"
else
  fail "3d Secret keys of $mgmt that name a token or OpenBao: '$holders'"
fi
k -n "$mgmt" exec "$vs_pod" -c server -- /verification-service trust-set > "$out/trust-set.json" 2>"$work/trust-set.err" || true
vs_jwk=$(jq -c --arg i "$vs_issuer" '.[$i].keys[0] // empty' "$out/trust-set.json" 2>/dev/null || true)
vs_kid=$(jq -r '.kid // empty' <<<"${vs_jwk:-null}")
if [ -n "$vs_jwk" ] && [ "$vs_kid" = verification-service-outcome-v1 ] && [ "$(jq -r '[.kty, .crv, (has("d") | tostring)] | join(" ")' <<<"$vs_jwk")" = "EC P-256 false" ]; then
  pass "3e verification-service trust-set, run in the pod (it logs in with the same role), prints the outcome key for $vs_issuer: an EC P-256 public JWK, kid $vs_kid, no private member"
else
  fail "3e trust-set: $(head -c 300 "$out/trust-set.json" 2>/dev/null) $(tail -1 "$work/trust-set.err" 2>/dev/null)"
fi
memory "verifier, its PostgreSQL and the status-list server installed"

# ---------------------------------------------------------------- 4 wallet
step "4 wallet: the key in OpenBao, the credential bound to it"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=ztd-ocm-wallet test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout "$secret/ca.key" -out "$work/ca.crt" >/dev/null 2>&1
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$wallet_host" -addext "subjectAltName=DNS:$wallet_host" -keyout "$secret/tls.key" -out "$work/tls.csr" >/dev/null 2>&1
openssl x509 -req -in "$work/tls.csr" -CA "$work/ca.crt" -CAkey "$secret/ca.key" -CAcreateserial -days 2 -copy_extensions copy -out "$work/tls.crt" >/dev/null 2>&1
k create namespace "$edge_ns" >/dev/null
k -n "$edge_ns" create secret tls ocm-wallet-tls --cert="$work/tls.crt" --key="$secret/tls.key" >/dev/null
k -n "$mgmt" create configmap ocm-test-ca --from-file=ca.crt="$work/ca.crt" >/dev/null
docker exec -i "$cluster-control-plane" sh -c 'cat > /root/ocm-test-ca.crt' < "$work/ca.crt"
wallet_sets=(--set images.signer.repository="$(image_repo "$OCM_SIGNER_IMAGE")" --set images.signer.digest="$(image_digest "$OCM_SIGNER_IMAGE")"
  --set images.vaultPlugin.repository="$(image_repo "$OCM_VAULT_PLUGIN_IMAGE")" --set images.vaultPlugin.digest="$(image_digest "$OCM_VAULT_PLUGIN_IMAGE")"
  --set images.storage.repository="$(image_repo "$OCM_STORAGE_IMAGE")" --set images.storage.digest="$(image_digest "$OCM_STORAGE_IMAGE")"
  --set images.retrieval.repository="$(image_repo "$OCM_RETRIEVAL_IMAGE")" --set images.retrieval.digest="$(image_digest "$OCM_RETRIEVAL_IMAGE")"
  --set images.edge.repository="$(image_repo "$OCM_EDGE_IMAGE")" --set images.edge.digest="$(image_digest "$OCM_EDGE_IMAGE")"
  --set images.hook.repository="$(image_repo "$OCM_HOOK_IMAGE")" --set images.hook.digest="$(image_digest "$OCM_HOOK_IMAGE")"
  --set images.publisher.repository="$(image_repo "$PYTHON_IMAGE")" --set images.publisher.digest="$(image_digest "$PYTHON_IMAGE")"
  --set retrieval.trustedCAConfigMap=ocm-test-ca --set networkPolicy.cilium=true
  --set tenant.id="$tenant" --set tenant.host="$wallet_host" --set openbao.existingSecret=ztd-openbao-ocm-wallet --set edge.tls.existingSecret=ocm-wallet-tls
  --set mesh.enabled=true --set trustDomain="$td")
if $wstack; then
  # The W-Stack's presentation verification: sd-jwt-service, the verifier as the signer's caller, the
  # status-list server as sd-jwt-service's one egress, the signer under log-redact (built here).
  wallet_sets+=(--set presentationVerify.enabled=true
    --set images.sdjwt.repository="$(image_repo "$OCM_SDJWT_IMAGE")" --set images.sdjwt.digest="$(image_digest "$OCM_SDJWT_IMAGE")"
    --set images.logRedact.repository="$reg/log-redact" --set images.logRedact.digest="$(digest log-redact)"
    --set-json "presentationVerify.callers=[{\"namespace\":\"$mgmt\",\"serviceAccount\":\"verification-service\",\"podLabels\":{\"app.kubernetes.io/name\":\"verification-service\"}}]"
    --set-json 'presentationVerify.statusListEgress=[{"to":[{"podSelector":{"matchLabels":{"app.kubernetes.io/name":"ztd-status-list"}}}],"ports":[{"port":8080,"protocol":"TCP"}]}]')
fi
# One kind node: with sd-jwt-service the lane's memory requests leave no room for the publisher Job's
# pod, so the W-Stack run asks Cassandra for its heap (1G) rather than 1536Mi; its limit stays.
backbone_sets=()
if $wstack; then backbone_sets=(--set cassandra.resources.requests.memory=1024Mi); fi
lane=none
if [ "${WALLET_LANE:-full}" = full ]; then
  t_lane=$(cluster_now)
  if helm upgrade --install ocm-backbone deployment/helm/ocm-backbone -n "$mgmt" \
       --set images.cassandra.repository="$(image_repo "$OCM_CASSANDRA_IMAGE")" --set images.cassandra.digest="$(image_digest "$OCM_CASSANDRA_IMAGE")" \
       --set images.nats.repository="$(image_repo "$OCM_NATS_IMAGE")" --set images.nats.digest="$(image_digest "$OCM_NATS_IMAGE")" \
       --set cassandra.storage.className="$storage_class" --set mesh.enabled=true --set trustDomain="$td" \
       ${backbone_sets[@]+"${backbone_sets[@]}"} --wait --wait-for-jobs --timeout 10m > "$out/install-ocm-backbone.log" 2>&1 \
     && helm upgrade --install ocm-wallet deployment/helm/ocm-wallet -n "$mgmt" "${wallet_sets[@]}" --wait --wait-for-jobs --timeout 10m > "$out/install-ocm-wallet.log" 2>&1; then
    lane=full
  fi
  memory "wallet lane attempted ($lane)"
  # What the cluster says of the lane and of every other pod: Pending, OOMKilled or restarted.
  { echo "# pods since the lane's install ($t_lane), with their phase, restarts and last termination"
    k get pods -A -o json | jq -r '.items[] | [.metadata.namespace, .metadata.name, .status.phase,
      ([.status.containerStatuses[]?, .status.initContainerStatuses[]? | .restartCount] | add // 0 | tostring),
      ([.status.containerStatuses[]?, .status.initContainerStatuses[]? | .lastState.terminated.reason // empty] | unique | join(",")),
      ([.status.conditions[]? | select(.type == "PodScheduled" and .status == "False") | .reason + ": " + (.message // "")] | join(" "))] | join("  ")'
    echo; echo "# events of the lane's namespace (warnings)"; k -n "$mgmt" get events --field-selector type=Warning -o json | jq -r '.items[] | [.lastTimestamp, .involvedObject.name, .reason, (.message | .[0:200])] | join("  ")'
  } > "$out/wallet-lane-pods.txt" 2>&1 || true
  oom=$(count 'OOMKilled' "$out/wallet-lane-pods.txt"); pending=$(count '  Pending  ' "$out/wallet-lane-pods.txt")
  # Every pod of the lane in the management plane carries the mesh proxy as a native sidecar (an init
  # container that restarts), as scripts/verify-ocm-wallet/mesh.sh reads it (its case 3c).
  lane_pods=$(k -n "$mgmt" get pods -l app.kubernetes.io/part-of=ocm -o json 2>/dev/null || echo '{"items":[]}')
  lane_count=$(jq -r '.items | length' <<<"$lane_pods")
  unmeshed=$(jq -r '[.items[] | select([.spec.initContainers[]? | select(.name == "istio-proxy" and .restartPolicy == "Always")] | length == 0) | .metadata.name] | join(" ")' <<<"$lane_pods")
  if [ "$lane" = full ] && [ "$lane_count" -ge 1 ] && [ -z "$unmeshed" ]; then
    pass "4a the OCM wallet lane installed beside the token path and the verifier, one install each with mesh.enabled=true (ocm-backbone$($wstack && echo ', with Cassandra requesting 1024Mi'), then ocm-wallet for tenant $tenant with the Secret ztd-openbao-ocm-wallet; scripts/verify-ocm-wallet/mesh.sh installs the edge's Service alone first, this run does not): helm --wait --wait-for-jobs returned for both, so the key Job completed ($(k -n "$mgmt" logs job/ocm-wallet-key -c key 2>/dev/null | tail -1 || true)); each of the lane's $lane_count pods in $mgmt carries the mesh proxy as a native sidecar. Pods whose last termination was OOMKilled: $oom; Pending now: $pending (wallet-lane-pods.txt, memory.txt)"
  elif [ "$lane" = full ]; then
    fail "4a the lane installed, but of its $lane_count pods in $mgmt these carry no native-sidecar proxy: '$unmeshed'"
  else
    note "the whole wallet lane did not come up beside the rest ($oom OOMKilled, $pending Pending; wallet-lane-pods.txt, memory.txt, install-ocm-*.log): it is removed and the key alone is created by the chart's own key Job"
    helm uninstall ocm-wallet -n "$mgmt" --wait >/dev/null 2>&1 || true
    helm uninstall ocm-backbone -n "$mgmt" --wait >/dev/null 2>&1 || true
    k -n "$mgmt" delete pvc -l app.kubernetes.io/name=ocm-backbone --ignore-not-found >/dev/null 2>&1 || true
  fi
fi
if [ "$lane" != full ]; then
  # The key Job of the wallet chart, rendered with the same values, with the account and the mesh
  # rule to OpenBao it needs: the only objects of the lane applied. It runs under the wallet's own
  # service token, as in the lane.
  helm template ocm-wallet deployment/helm/ocm-wallet -n "$mgmt" "${wallet_sets[@]}" --show-only templates/serviceaccounts.yaml \
    --show-only templates/key-job.yaml --show-only templates/authorizationpolicy.yaml --show-only templates/networkpolicy.yaml > "$work/wallet-render.yaml"
  python3 -I - "$work/wallet-render.yaml" > "$work/wallet-key.yaml" <<'PY'
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
keep = []
for d in docs:
    name = d["metadata"]["name"]
    if d["kind"] == "ServiceAccount" and name.endswith("-key"):
        keep.append(d)
    elif d["kind"] == "Job" and name.endswith("-key"):
        d["metadata"].get("annotations", {}).clear()   # a plain Job here, not a Helm hook
        keep.append(d)
    elif d["kind"] == "NetworkPolicy" and name.endswith("-key"):
        keep.append(d)
    elif d["kind"] == "AuthorizationPolicy" and "/sa/ocm-wallet-key" in yaml.safe_dump(d.get("spec", {})):
        keep.append(d)   # the rule that admits the key Job's identity at OpenBao (with the lane's others)
yaml.safe_dump_all(keep, sys.stdout, sort_keys=False)
PY
  grep -E '^(kind|  name):' "$work/wallet-key.yaml" | paste - - | sed 's/^/      applied: /' | tee -a "$out/cases.md" || true
  # The lane's own key Job, a hook Job that helm uninstall leaves behind: its template cannot be
  # changed and its status is not this one's.
  k -n "$mgmt" delete job ocm-wallet-key --ignore-not-found --wait=true >/dev/null
  k -n "$mgmt" apply -f "$work/wallet-key.yaml" >/dev/null
  if k -n "$mgmt" wait --for=condition=Complete job/ocm-wallet-key --timeout=300s >/dev/null 2>&1; then lane=key; fi
  if [ "$lane" = key ]; then
    pass "4a the wallet's key is created by the wallet chart's own key Job alone (rendered with helm template --show-only, applied with its ServiceAccount and the chart's rules that name the key Job), under the wallet's service token: the Job completed ($(k -n "$mgmt" logs job/ocm-wallet-key -c key 2>/dev/null | tail -1 || true)); the rest of the lane is not installed"
  else
    fail "4a the wallet's key Job did not complete: $(k -n "$mgmt" logs job/ocm-wallet-key -c key 2>/dev/null | tail -2 | tr '\n' ' ' || true)"
  fi
fi
# The wallet key as the token store's own role reads it: a meshed pod under the store's account and
# labels logs in with the store's role and asks OpenBao, printing only codes and the key's public
# description; the role's token stays in a memory volume and is never printed.
k -n "$ns" delete pod wallet-key-read --ignore-not-found --wait=true >/dev/null 2>&1 || true
k -n "$ns" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: wallet-key-read
  labels: {app.kubernetes.io/name: ztd-token-store, app.kubernetes.io/component: server, spiffe.io/spire-managed-identity: "true"}
  annotations: $native
spec:
  restartPolicy: Never
  serviceAccountName: ztd-token-store
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, fsGroup: 65532, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: read
      image: "$CURL_IMAGE"
      command: [sh, -c]
      args:
        - |
          umask 077
          code=000
          for try in 1 2 3 4 5 6; do
            printf '{"role":"ztd-token-store","jwt":"%s"}' "\$(cat /var/run/secrets/openbao/token)" > /run/openbao/login
            code=\$(curl -s -m 15 -o /run/openbao/answer -w '%{http_code}' -X POST --data-binary @/run/openbao/login $bao_url/v1/auth/kubernetes/login || true)
            rm -f /run/openbao/login
            [ "\$code" = 200 ] && break
            sleep 5
          done
          echo "login \$code"
          [ "\$code" = 200 ] || exit 1
          printf 'X-Vault-Token: %s' "\$(tr -d '\n' < /run/openbao/answer | sed -n 's/.*"client_token": *"\([^"]*\)".*/\1/p')" > /run/openbao/header
          rm -f /run/openbao/answer
          ask() { curl -s -m 15 -o /run/openbao/body -w '%{http_code}' -H @/run/openbao/header -X "\$1" \${3:+--data-binary "\$3"} "$bao_url/v1/\$2"; }
          echo "read \$(ask GET $mount/keys/$wallet_key) \$(tr -d '\n' < /run/openbao/body)"
          echo "rotate \$(ask POST $mount/keys/$wallet_key/rotate '{}')"
          echo "config \$(ask POST $mount/keys/$wallet_key/config '{"exportable":true}')"
          echo "export-private \$(ask GET $mount/export/signing-key/$wallet_key)"
          echo "export-public \$(ask GET $mount/export/public-key/$wallet_key)"
          echo "create \$(ask POST $mount/keys/other '{"type":"ecdsa-p256"}')"
          rm -f /run/openbao/header /run/openbao/body
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts:
        - {name: openbao-sa-token, mountPath: /var/run/secrets/openbao, readOnly: true}
        - {name: openbao-token, mountPath: /run/openbao}
  volumes:
    - {name: openbao-token, emptyDir: {medium: Memory, sizeLimit: 1Mi}}
    - name: openbao-sa-token
      projected:
        defaultMode: 0440
        sources: [{serviceAccountToken: {audience: openbao, expirationSeconds: 600, path: token}}]
EOF
phase=""
for _ in $(seq 1 90); do phase=$(k -n "$ns" get pod wallet-key-read -o jsonpath='{.status.phase}' 2>/dev/null || true); case "$phase" in Succeeded|Failed) break ;; esac; sleep 2; done
k -n "$ns" logs wallet-key-read -c read > "$work/wallet-key-read.txt" 2>&1 || true
k -n "$ns" delete pod wallet-key-read --wait=false >/dev/null 2>&1 || true
key_body=$(sed -n 's/^read 200 //p' "$work/wallet-key-read.txt")
jq '.data | {name, type, exportable, allow_plaintext_backup, deletion_allowed, latest_version, min_decryption_version, keys}' <<<"${key_body:-null}" > "$out/wallet-key.json" 2>/dev/null || true
grep -E '^(login|rotate|config|export-private|export-public|create) ' "$work/wallet-key-read.txt" > "$out/wallet-key-read.txt" || true
key_facts=$(jq -r '[.type, (.exportable | tostring), (.allow_plaintext_backup | tostring), (.latest_version | tostring)] | join(" ")' "$out/wallet-key.json" 2>/dev/null || true)
latest=$(jq -r '.latest_version // empty' "$out/wallet-key.json" 2>/dev/null || true)
jq -r --arg v "${latest:-0}" '.keys[$v].public_key // empty' "$out/wallet-key.json" > "$work/wallet-public.pem" 2>/dev/null || true
wallet_jwk=""; wallet_jkt=""
if [ -s "$work/wallet-public.pem" ]; then wallet_jwk=$(jwk_of "$work/wallet-public.pem"); wallet_jkt=$(thumbprint "$wallet_jwk"); fi
if [ "$phase" = Succeeded ] && [[ $key_facts == "ecdsa-p256 false false "* ]] && [ -n "$wallet_jkt" ]; then
  pass "4b the wallet key $mount/keys/$wallet_key, read with the token store's own role (a meshed pod under the account ztd-token-store, Kubernetes auth login 200): type ecdsa-p256, exportable false, allow_plaintext_backup false, latest version $latest, whose public key has the RFC 7638 thumbprint $wallet_jkt (wallet-key.json)"
else
  fail "4b the wallet key read with the store's role: pod $phase, facts '${key_facts:-unread}': $(tr '\n' ' ' < "$out/wallet-key-read.txt")"
fi
refused=$(awk '$1 != "login" && $1 != "read" {print $1 "=" $2}' "$out/wallet-key-read.txt" | tr '\n' ' ' | sed 's/ $//')
if [ "$refused" = "rotate=403 config=403 export-private=403 export-public=403 create=403" ]; then
  pass "4c the same token of the store's role is refused, 403 each, rotating the wallet key, changing its configuration (to exportable), exporting its private half (export/signing-key) or its public half (export/public-key), and creating another key in $mount: these paths are outside the role's policy; that the key itself is not exportable is 4b's"
else
  fail "4c what the store's role was answered on the wallet's engine: '$refused' (wanted rotate=403 config=403 export-private=403 export-public=403 create=403)"
fi
if [ "$lane" = full ]; then
  edge_ip=$(k -n "$edge_ns" get svc ocm-wallet-edge -o jsonpath='{.spec.clusterIP}' 2>/dev/null || true)
  code=000
  for _ in $(seq 1 40); do
    code=$(docker exec "$cluster-control-plane" curl -sS --max-time 20 --cacert /root/ocm-test-ca.crt --resolve "$wallet_host:443:$edge_ip" -o /root/jwks.json -w '%{http_code}' "https://$wallet_host/.well-known/jwks.json" 2>/dev/null || true)
    docker exec "$cluster-control-plane" cat /root/jwks.json > "$out/jwks.json" 2>/dev/null || true
    [ "$code" = 200 ] && [ "$(jq '.keys | length' "$out/jwks.json" 2>/dev/null)" = 1 ] && break; sleep 3
  done
  published=$(jq -c '.keys[0] | {crv, kty, x, y}' "$out/jwks.json" 2>/dev/null || true)
  if [ "$code" = 200 ] && [ "$(jq '.keys | length' "$out/jwks.json" 2>/dev/null)" = 1 ] && [ -n "$published" ] && [ "$(thumbprint "$(jq -cS . <<<"$published")")" = "$wallet_jkt" ]; then
    pass "4d the wallet's edge serves https://$wallet_host/.well-known/jwks.json (200 over TLS with the run's test CA, from the node, outside the mesh) with one key whose thumbprint is the OpenBao key's, $wallet_jkt"
  else
    fail "4d jwks.json from the edge: HTTP $code, key ${published:-none}, wanted thumbprint $wallet_jkt"
  fi
else
  note "4d not shown: without the whole lane there is no edge, so the published JWKS is not read; the key is read from OpenBao (4b)"
fi
# The credential for the wallet key, and one for a key of nobody's (the refusal of group 7).
printf '%s' "$wallet_jwk" > "$work/wallet.jwk"
openssl ecparam -name prime256v1 -genkey -noout -out "$secret/other-holder.pem" 2>/dev/null
jwk_of "$secret/other-holder.pem" > "$work/other.jwk"
issue() { local jwk=$1 file=$2; shift 2
  "$work/bin/sdjwt-fixture" issue --holder-jwk "$jwk" --role viewer --vct "$vct" --status-uri "$status_uri" --status-index 42 --valid-for 24h --out "$file" "$@" 2>>"$work/issue.log"; }
issue "$work/wallet.jwk" "$secret/holder-credential.sd-jwt" ${hj[@]+"${hj[@]}"} || true
issue "$work/other.jwk" "$secret/other-credential.sd-jwt" ${hj[@]+"${hj[@]}"} || true
# With WSTACK=1, a third: bound to the wallet key, without the issuer's key in its header (7c).
if $wstack; then issue "$work/wallet.jwk" "$secret/nojwk-credential.sd-jwt" || true; fi
read -r cred_jkt cred_jti cred_vct cred_uri cred_idx cred_iss cred_role < <(cred_facts "$secret/holder-credential.sd-jwt" 2>/dev/null || echo "none none none none none none none")
read -r other_jkt other_jti _ _ _ other_iss other_role < <(cred_facts "$secret/other-credential.sd-jwt" 2>/dev/null || echo "none none none none none none none")
if [ -n "$wallet_jkt" ] && [ "$cred_jkt" = "$wallet_jkt" ] && [ "$other_jkt" != "$wallet_jkt" ] && [ "$cred_vct" = "$vct" ] && [ "$cred_uri" = "$status_uri" ] && [ "$cred_idx" = 42 ] \
   && [ "$cred_iss $cred_role" = "$fixture_issuer viewer" ] && [ "$other_iss $other_role" = "$fixture_issuer viewer" ]; then
  pass "4e sdjwt-fixture issue wrote an SD-JWT VC whose issuer JWT names the issuer $fixture_issuer (the fixture issuer; its signature is the verifier's to check, 6c), vct $vct, jti $cred_jti and status $status_uri index 42, with a disclosure of the role viewer, bound (cnf) to the wallet key's public JWK: the thumbprint of its cnf is the wallet key's, $wallet_jkt. A second one, of the same issuer and role, jti $other_jti, is bound to a key generated here (thumbprint $other_jkt), for the refusal of 7a. Both stay in the run's private directory and in a Secret"
else
  fail "4e credentials: wallet key $wallet_jkt, credential cnf $cred_jkt (iss $cred_iss, role $cred_role, vct $cred_vct, status $cred_uri #$cred_idx), other cnf $other_jkt (iss $other_iss, role $other_role): $(tail -2 "$work/issue.log" 2>/dev/null | tr '\n' ' ')"
fi
if $wstack; then
  # The header's jwk: the issuer's public key beside the kid, in the credential and the list the W-Stack
  # reads; none in the third credential.
  header_x() { python3 -I -c 'import base64, json, sys
h = open(sys.argv[1]).read().strip().split(".")[0]
print((json.loads(base64.urlsafe_b64decode(h + "=" * (-len(h) % 4))).get("jwk") or {}).get("x", "none"))' "$1" 2>/dev/null || echo unread; }
  issuer_x=$(jq -r --arg i "$fixture_issuer" '.[$i].keys[0].x // "none"' "$work/fixture/trusted-issuers.json" 2>/dev/null || echo unread)
  cred_x=$(header_x "$secret/holder-credential.sd-jwt"); list_x=$(header_x "$work/fixture/status-lists/clear.jwt"); nojwk_x=$(header_x "$secret/nojwk-credential.sd-jwt")
  read -r nojwk_jkt nojwk_jti _ < <(cred_facts "$secret/nojwk-credential.sd-jwt" 2>/dev/null || echo "none none none")
  if [ "$issuer_x" != none ] && [ "$cred_x" = "$issuer_x" ] && [ "$list_x" = "$issuer_x" ] && [ "$nojwk_x" = none ] && [ "$nojwk_jkt" = "$wallet_jkt" ]; then
    pass "4f for the W-Stack, which takes the issuer's key from the header: the credential's and the clear status list's headers carry the fixture issuer's public key beside the kid (its x, ${issuer_x:0:12}…, is the trust set's); a third credential, jti $nojwk_jti, bound to the wallet key too, carries none (7c)"
  else
    fail "4f header keys: issuer x '$issuer_x', credential '$cred_x', list '$list_x', third credential '$nojwk_x' (cnf $nojwk_jkt, wallet $wallet_jkt)"
  fi
fi
memory "wallet ($lane)"

# The signer whose log 7d reads, as it is before the first presentation: its pod's name and UID and its
# container's ID. 7d reads that pod's log and fails unless all three are the same then: a pod replaced or a
# container restarted since would have lines that no read sees.
signer_identity() {
  local name="${1:-$(pod_of "$mgmt" "app.kubernetes.io/name=ocm-wallet,app.kubernetes.io/component=signer")}"
  [ -n "$name" ] || return 0
  # Name, UID and container ID, or nothing: a container not started yet has no identity to keep.
  k -n "$mgmt" get pod "$name" -o json 2>/dev/null | jq -r '[.metadata.name, .metadata.uid,
    ([.status.containerStatuses[]? | select(.name == "signer") | .containerID // empty | select(. != "")][0] // empty)]
    | select(length == 3) | join(" ")' 2>/dev/null || true
}
signer_pinned=""
if $wstack; then signer_pinned=$(signer_identity); fi

# ---------------------------------------------------------------- 5 switch
step "5 switch: the connector trusts the verifier, the store's route presents"
k -n "$ns" get configmap ztd-connector-verification -o json > "$work/connector-verification.json"
jq -r '.data["trusted-issuers.json"]' "$work/connector-verification.json" > "$work/trusted-issuers.before.json"
jq -s '.[0] * .[1]' "$work/trusted-issuers.before.json" "$out/trust-set.json" > "$work/trusted-issuers.json"
jq -n --rawfile t "$work/trusted-issuers.json" '{data: {"trusted-issuers.json": $t}}' | k -n "$ns" patch configmap ztd-connector-verification --type merge --patch-file /dev/stdin >/dev/null
t_trust=$(cluster_now)
restart "$ns" ztd-connector || true
connector_pod=$(pod_of "$ns" app.kubernetes.io/name=ztd-connector)
connector_started=$(k -n "$ns" get pod "$connector_pod" -o jsonpath='{.status.startTime}' 2>/dev/null || true)
k -n "$ns" get configmap ztd-connector-verification -o jsonpath='{.data.trusted-issuers\.json}' > "$out/connector-trusted-issuers.json"
trusted=$(jq -r 'to_entries | map(.key + " " + (.value.keys | map(.kid) | join(","))) | sort | join("; ")' "$out/connector-trusted-issuers.json" 2>/dev/null || true)
if [[ $trusted == *"$vs_issuer verification-service-outcome-v1"* ]] && ready_deploy "$ns" ztd-connector \
   && [ -n "$connector_started" ] && [[ ! "$connector_started" < "$t_trust" ]] \
   && [ "$(jq -c --arg i "$vs_issuer" '.[$i].keys[0]' "$out/connector-trusted-issuers.json")" = "$(jq -c . <<<"$vs_jwk")" ]; then
  pass "5a the connector's ConfigMap ztd-connector-verification, read back, trusts $vs_issuer with the key trust-set printed (kid verification-service-outcome-v1), beside the fixture verifier the Participant still uses ($trusted); the connector's pod ($connector_pod) started at $connector_started, not before the change ($t_trust), and is ready"
else
  fail "5a connector trust: '$trusted', pod $connector_pod started '${connector_started:-unread}' (change $t_trust), ready $(k -n "$ns" get deploy ztd-connector -o jsonpath='{.status.readyReplicas}' 2>/dev/null)"
fi
# The store: the credential into its credentials Secret, the route switched, the verifier's key as
# its one trusted outcome issuer, and the credential's key mounted.
jq -n --rawfile c "$secret/holder-credential.sd-jwt" '{data: {"holder-credential.sd-jwt": ($c | @base64)}}' | k -n "$ns" patch secret ztd-token-store-credentials --type merge --patch-file /dev/stdin >/dev/null
pem_of_jwk "$vs_jwk" "$work/verifier.pem"
k -n "$ns" get configmap ztd-token-store-acquisition -o jsonpath='{.data.acquisition\.json}' > "$work/acquisition.before.json"
jq --arg iss "$vs_issuer" --arg kid "$vs_kid" --arg url "$vs_url" --arg mount "$mount" --arg key "$wallet_key" '
  .trusted_issuers = [{issuer: $iss, kid: $kid, public_key_file: "/etc/token-store/verifier.pem"}]
  | .routes |= map(del(.fixture_outcomes) | .verification_outcomes = {url: $url, timeout_seconds: 5,
      holder: {kind: "transit", credential_file: "/var/run/token-store/credentials/holder-credential.sd-jwt", transit_mount: $mount, transit_key: $key}})' \
  "$work/acquisition.before.json" > "$work/acquisition.json"
cp "$work/acquisition.json" "$out/acquisition.json"
jq -n --rawfile a "$work/acquisition.json" --rawfile p "$work/verifier.pem" '{data: {"acquisition.json": $a, "verifier.pem": $p}}' \
  | k -n "$ns" patch configmap ztd-token-store-acquisition --type merge --patch-file /dev/stdin >/dev/null
cat > "$values/ztd-token-store-presentation.yaml" <<EOF
# Layered on the token path's values/ztd-token-store.yaml: the route presents, so the store mounts
# the route client's secret and the credential, and no longer the fixture outcome key.
runtime:
  credentialKeys: [client-secret, holder-credential.sd-jwt]
EOF
cp "$values/ztd-token-store-presentation.yaml" "$out/values/"
t_switch=$(cluster_now)
helm upgrade ztd-token-store deployment/helm/token-store -n "$ns" -f "$out/zone/values/ztd-token-store.yaml" -f "$values/ztd-token-store-presentation.yaml" \
  --wait --timeout 6m > "$out/upgrade-token-store.log" 2>&1 || true
restart "$ns" ztd-token-store || true
wait_until 180 ready_deploy "$ns" ztd-guard || true
store_pod=$(pod_of "$ns" app.kubernetes.io/name=ztd-token-store,app.kubernetes.io/component=server)
started=$(k -n "$ns" get pod "$store_pod" -o jsonpath='{.status.startTime}' 2>/dev/null || true)
mounted=$(k -n "$ns" get deploy ztd-token-store -o json | jq -r '[.spec.template.spec.volumes[] | select(.name == "credentials") | .secret.items[]?.path] | sort | join(",")' 2>/dev/null || true)
route=$(k -n "$ns" get configmap ztd-token-store-acquisition -o jsonpath='{.data.acquisition\.json}' | jq -c '{trusted: [.trusted_issuers[].issuer], fixture: [.routes[] | has("fixture_outcomes")], holder: [.routes[].verification_outcomes | .url + " " + .holder.kind + " " + .holder.transit_mount + "/" + .holder.transit_key]}' 2>/dev/null || true)
want_route=$(jq -nc --arg i "$vs_issuer" --arg h "$vs_url transit $mount/$wallet_key" '{trusted: [$i], fixture: [false], holder: [$h]}')
if [ "$route" = "$want_route" ] && [ "$mounted" = "client-secret,holder-credential.sd-jwt" ] && [[ "$started" > "$t_switch" || "$started" == "$t_switch" ]] && ready_deploy "$ns" ztd-token-store && ready_deploy "$ns" ztd-guard; then
  pass "5b the store's acquisition.json, read back from its ConfigMap: the route report-summary has no fixture_outcomes and presents through verification_outcomes ($vs_url, holder kind transit, $mount/$wallet_key), and the one trusted outcome issuer is $vs_issuer; the store's pod mounts the Secret keys client-secret and holder-credential.sd-jwt only; the pod ($store_pod) started at $started, after the switch ($t_switch), and is ready, as is the guard"
else
  fail "5b store switch: route $route (wanted $want_route), mounted '$mounted', pod $store_pod started '$started' (switch $t_switch), store ready $(k -n "$ns" get deploy ztd-token-store -o jsonpath='{.status.readyReplicas}'), guard ready $(k -n "$ns" get deploy ztd-guard -o jsonpath='{.status.readyReplicas}')"
fi
live=$(pg_data requester "SELECT count(*) FROM upstream_token WHERE state IN ('active', 'renewing')" || true)
note "the store holds ${live:-an unread number of} live upstream token(s) before the request: the first request acquires on demand"

# ---------------------------------------------------------------- 6 path
step "6 path: ZT-73 on the switched slice, and the acquisition behind it"
for d in ztd-connector ztd-token-store ztd-guard ztd-protected-resource; do wait_until 120 one_pod "$ns" "$d" || true; done
t6=$(cluster_now)
prove_rc=0
scripts/install-token-path/install.sh prove --values "$out/zone/values" --out "$out/install-token-path" > "$out/prove.log" 2>&1 || prove_rc=$?
# The caller of the requests of group 7, created at once: the live token the prove acquired is
# renewed at 75 % of its lifetime, and the credential is swapped before that. Its account is the
# Participant's one caller, operator; prove removed its own by then.
{ printf 'apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: operator}\nautomountServiceAccountToken: false\n---\n'
  cat <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: operator
  labels: {app.kubernetes.io/name: operator, spiffe.io/spire-managed-identity: "true"}
  annotations: $native
spec:
  serviceAccountName: operator
  automountServiceAccountToken: false
  containers:
    - name: curl
      image: "$CURL_IMAGE"
      command: [sh, -c, 'while true; do sleep 3600; done']
EOF
} | k -n "$ns" apply -f - >/dev/null
k -n "$ns" wait --for=condition=Ready pod/operator --timeout=300s >/dev/null
sleep 3
verdict=$(head -1 "$out/install-token-path/verdict.txt" 2>/dev/null || true)
served_id=$(jq -r '.served_id // empty' "$out/install-token-path/environment.json" 2>/dev/null || true)
route_client=$(jq -r '.routes[0].client_id' "$work/acquisition.json")
if [ "$prove_rc" = 0 ] && [[ $verdict == *": PASS ("* ]]; then
  pass "6a install-token-path prove on the switched slice: $verdict; among them A2 (the Participant's call answered 200 with the resource's data, request $served_id) and A3 (the resource's record of it names the store's route client $route_client, not the Participant's) (install-token-path/cases.md)"
else
  fail "6a install-token-path prove: exit $prove_rc, '$verdict':"; grep '^FAIL' "$out/install-token-path/cases.md" 2>/dev/null | cut -c1-300 | sed 's/^/      /' | tee -a "$out/cases.md" || true
fi
store_log "$t6" | jq -cR 'fromjson? | select(.msg == "upstream token acquired" or .msg == "outcome source failed" or .msg == "upstream acquisition refused or failed") | {time, msg, route, attempt, outcome_id, token_id, reason_code, cause, stage}' > "$out/token-store-acquisition.jsonl" || true
outcome=$(jq -r 'select(.msg == "upstream token acquired" and .route == "report-summary") | .outcome_id' "$out/token-store-acquisition.jsonl" | head -1)
# Only an outcome id of the form the store writes is put into a query.
[[ $outcome =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || outcome=""
others=$(jq -s '[.[] | select(.msg != "upstream token acquired")] | length' "$out/token-store-acquisition.jsonl")
if [ -n "$outcome" ] && [ "$others" = 0 ]; then
  pass "6b the token store's log since the prove began ($t6) holds the acquisition: upstream token acquired on the route report-summary under the outcome $outcome, and no failed outcome source or refused acquisition (token-store-acquisition.jsonl)"
else
  fail "6b the store's acquisition records since $t6: $(head -c 600 "$out/token-store-acquisition.jsonl" | tr '\n' ' ')"
fi
vs_log "$t6" | jq -cR 'fromjson? | select(.msg == "request created" or .msg == "outcome signed" or .msg == "request refused" or .msg == "caller refused") | del(.level)' > "$out/verification-service-path.jsonl" || true
signed=$(jq -c --arg o "$outcome" 'select(.msg == "outcome signed" and .outcome_id == $o) | {status, reason_code, detail, role, caller, wstack}' "$out/verification-service-path.jsonl" | head -1)
# The W-Stack's answer the outcome was signed with: accepted with WSTACK=1, none (not asked) otherwise.
want_wstack=""; if $wstack; then want_wstack=accepted; fi
row=$(pg_mgmt "SELECT request_id || '|' || client_id || '|' || audience || '|' || caller || '|' || (consumed_at IS NOT NULL) || '|' || status || '|' || coalesce(reason_code, '') || '|' || coalesce(detail, '') || '|' || challenge FROM verification_request WHERE outcome_id = '$outcome'" || true)
IFS='|' read -r vs_req vs_client vs_aud vs_caller vs_consumed vs_status vs_reason vs_detail vs_challenge <<<"${row:-}"
created=$(jq -r --arg r "${vs_req:-none}" 'select(.msg == "request created" and .request_id == $r) | .caller' "$out/verification-service-path.jsonl" | head -1)
if [ "$(jq -r '[.status, .role, .caller] | map(. // "") | join(" ")' <<<"${signed:-null}")" = "verified viewer $store_id" ] && [ "$created" = "$store_id" ] \
   && [ "$(jq -r '.wstack // ""' <<<"${signed:-null}")" = "$want_wstack" ] \
   && [ "$vs_client" = "$route_client" ] && [ "$vs_caller" = "$store_id" ] && [ "$vs_consumed" = true ] && [ "$vs_status" = verified ] && [ -z "$vs_reason$vs_detail" ]; then
  pass "6c the verification service judged that presentation: its log holds the request $vs_req created for the caller $store_id and the outcome $outcome signed, status verified, role viewer, for that caller, $(if $wstack; then echo "after the W-Stack accepted it too (wstack accepted: the signer's /v1/presentation/verify, through sd-jwt-service, answered valid)"; else echo "the W-Stack not asked (no wstack.url)"; fi); its table holds the request consumed, for the route client $route_client and the audience $vs_aud, status verified with no reason or detail, for the challenge ${vs_challenge:0:12}… (verification-service-path.jsonl)"
else
  fail "6c the verifier's record of the outcome $outcome: log ${signed:-none}, request created for '${created:-none}', table row '${row:-none}'"
fi
ledger=$(pg_data issuer "SELECT o.issuer || '|' || o.client_id || '|' || o.audience || '|' || o.status || '|' || o.challenge || '|' || coalesce(o.credential_refs::text, '') || '|' || t.grant_type || '|' || t.kind || '|' || t.client_id FROM verified_outcome o JOIN oauth2_token t ON t.outcome_id = o.outcome_id WHERE o.outcome_id = '$outcome'" || true)
IFS='|' read -r c_iss c_client c_aud c_status c_challenge c_refs c_grant c_kind c_tclient <<<"${ledger:-}"
receipt=$(pg_data requester "SELECT r.issuer || '|' || (r.consumed_at IS NOT NULL) || '|' || u.state FROM verified_outcome r JOIN upstream_token u ON u.outcome_id = r.outcome_id WHERE r.outcome_id = '$outcome'" || true)
log_of -n "$ns" logs "$(pod_of "$ns" app.kubernetes.io/name=ztd-connector)" -c connector --since-time="$t6" | jq -cR 'fromjson? | select(.msg == "request" and .method == "POST" and .path == "/oauth2/token") | {time, method, path, status}' > "$out/connector-token-requests.jsonl" || true
if [ "$c_iss" = "$vs_issuer" ] && [ "$c_client" = "$route_client" ] && [ "$c_status" = verified ] && [ "$c_challenge" = "$vs_challenge" ] \
   && [ "$c_grant" = urn:facis:params:oauth:grant-type:verified-presentation ] && [ "$c_kind" = access ] && [ "$c_tclient" = "$route_client" ] && [[ $receipt == "$vs_issuer|true|"* ]]; then
  pass "6d the connector granted on that outcome: its ledger (database issuer) records the outcome $outcome (the connector records an outcome only as it consumes it, consumed_at set by the same insert), issuer $c_iss (the verification service's), client $c_client, audience $c_aud, for the same challenge the verifier answered, and the access token issued on it by the grant $c_grant to $c_tclient; the store's own receipt of it (database requester) is from $vs_issuer, consumed, and its upstream_token row is ${receipt##*|}. The connector's log since $t6 has $(jq -s 'length' "$out/connector-token-requests.jsonl") POST /oauth2/token: $(jq -s '[.[] | select(.status == 200)] | length' "$out/connector-token-requests.jsonl") answered 200 and $(jq -s '[.[] | select(.status == 400)] | length' "$out/connector-token-requests.jsonl") answered 400 (connector-token-requests.jsonl; a client answered 400 with a DPoP nonce retries once with it, internal/connectorclient). The log does not name the client; the ledger above ties the grant to the route client"
else
  fail "6d the connector's ledger for $outcome: '${ledger:-none}'; the store's receipt '${receipt:-none}'"
fi
if [[ $c_refs == *"$fixture_issuer#$cred_jti"* ]] && [[ $c_refs != *"$other_jti"* ]] && [ "$vs_status" = verified ] && [ -z "$vs_detail" ] && [ "$cred_jkt" = "$wallet_jkt" ]; then
  pass "6e the key-binding JWT verified under the wallet's public key, read as follows (no presentation is logged by the store or the verifier, so none is captured): the outcome names the credential it judged, $c_refs (the connector's ledger), which is the credential bound to the wallet key (jti $cred_jti, cnf thumbprint $cred_jkt = the OpenBao key's, 4b and 4e), not the other one; the verifier's policy (internal/presentation, holder binding) accepts a presentation only when its key-binding JWT is signed by the key the credential's cnf names, and it judged this one verified with no detail; the holder (transitholder) checks OpenBao's signature against that public key before the presentation leaves it, and it never holds the private key: the key is not exportable (4b), and the store's role may neither export it nor make it exportable (4c)"
else
  fail "6e the outcome's credential reference '${c_refs:-none}' (wanted $fixture_issuer#$cred_jti), verdict '$vs_status' detail '$vs_detail', cnf $cred_jkt against the wallet key $wallet_jkt"
fi
memory "path proven"

# ---------------------------------------------------------------- 7 refusals
step "7 refusals: a credential bound to another key, then the credential revoked; each restored"
# set_credential FILE: the credential the store presents, then the store restarted, so its pod
# mounts it at once (the kubelet would bring it within its sync period).
set_credential() {
  jq -n --rawfile c "$1" '{data: {"holder-credential.sd-jwt": ($c | @base64)}}' | k -n "$ns" patch secret ztd-token-store-credentials --type merge --patch-file /dev/stdin >/dev/null
  restart "$ns" ztd-token-store || true
  wait_until 180 ready_deploy "$ns" ztd-guard || true
}
# set_status FILE: the list the status server answers for the credential's URI, the server restarted.
set_status() {
  k -n "$mgmt" create configmap ztd-status-lists --from-file=participant.jwt="$1" --from-file=health.jwt="$work/health.jwt" --dry-run=client -o yaml | k -n "$mgmt" replace -f - >/dev/null
  restart "$mgmt" ztd-status-list || true
}
served() { [ "$(call "$1")" = 200 ]; }
# refused_answer FILE: "<HTTP status> <reasonCode>" of a Participant answer; the refusal the run
# wants is 502 TOKEN_RESOURCE_INVALID (the Participant's own answer when it obtains no token).
refused_answer() { printf '%s %s' "$(sed -n '1s/^HTTP\/[0-9.]* \([0-9]*\).*/\1/p' "$1" | tr -d '\r')" "$(body_of "$1" | jq -r '.reasonCode // empty' 2>/dev/null)"; }
# 7a: another key. The live token is renewed by a new presentation at 75 % of its lifetime; with the
# other credential the renewal fails and the row ends failed, and the next request acquires on
# demand with that credential.
t7a=$(cluster_now)
set_credential "$secret/other-credential.sd-jwt"
if wait_until 600 failed_row; then row_a=failed; else row_a=$(route_state); fi
code_a=$(call "$out/refusal-other-key.http")
answer_a=$(refused_answer "$out/refusal-other-key.http")
sleep 3
store_log "$t7a" | jq -cR 'fromjson? | select(.msg == "upstream token acquired" or .msg == "outcome source failed" or .msg == "upstream acquisition refused or failed") | {time, msg, route, attempt, stage, reason_code, cause, outcome_id}' > "$out/refusal-other-key-store.jsonl" || true
holder_fail=$(jq -s '[.[] | select(.msg == "outcome source failed" and .stage == "holder")] | length' "$out/refusal-other-key-store.jsonl")
acquired_a=$(jq -s '[.[] | select(.msg == "upstream token acquired")] | length' "$out/refusal-other-key-store.jsonl")
unavailable=$(jq -s '[.[] | select(.msg == "upstream acquisition refused or failed" and .reason_code == "ACQ-OUTCOME-UNAVAILABLE")] | length' "$out/refusal-other-key-store.jsonl")
renewal_a=$(pg_data requester "SELECT reason_code FROM audit_event WHERE kind = 'renewal.failed' AND at >= '$t7a' ORDER BY at DESC LIMIT 1" || true)
vs_rows_a=$(pg_mgmt "SELECT count(*) || ' ' || count(consumed_at) FROM verification_request WHERE created_at >= '$t7a'" || true)
opened_a=${vs_rows_a% *}; consumed_a=${vs_rows_a#* }
printf 'verification_request rows created since %s: %s opened, %s consumed\n' "$t7a" "${opened_a:-unread}" "${consumed_a:-unread}" > "$out/refusal-other-key-verifier.txt"
if [ "$row_a" = failed ] && [ "$answer_a" = "502 TOKEN_RESOURCE_INVALID" ] && [ "${holder_fail:-0}" -ge 1 ] && [ "$acquired_a" = 0 ] && [ "${unavailable:-0}" -ge 1 ] \
   && [ "$renewal_a" = ACQ-OUTCOME-UNAVAILABLE ] && [[ $opened_a =~ ^[1-9][0-9]*$ ]] && [ "$consumed_a" = 0 ]; then
  pass "7a with the credential bound to another key (jti $other_jti) on the same route, nothing is presented: the renewal of the live token failed (row failed, renewal.failed ACQ-OUTCOME-UNAVAILABLE), the store's log since the swap holds $holder_fail outcome source failed records with stage holder (the store logs the stage, not which holder error) and $unavailable acquisition(s) refused or failed with ACQ-OUTCOME-UNAVAILABLE, and no token acquired; the Participant's request is answered HTTP 502 TOKEN_RESOURCE_INVALID. The verifier's table holds $opened_a request(s) opened since the swap and none consumed (refusal-other-key-verifier.txt): no presentation reached it (it consumes a request before it judges one). Which refusal of the holder it was is not logged; 7a', where only the credential is changed back, presents again"
else
  fail "7a other key: row '$row_a', request answered '${answer_a:-unread}' (HTTP $code_a), holder failures $holder_fail, acquired $acquired_a, ACQ-OUTCOME-UNAVAILABLE $unavailable, renewal.failed '$renewal_a', verifier requests/consumed '$vs_rows_a'"
fi
t7r=$(cluster_now)
set_credential "$secret/holder-credential.sd-jwt"
if wait_until 180 served "$out/restored-credential.http"; then restored_a=yes; else restored_a=no; fi
sleep 3
acquired_r=$(store_log "$t7r" | jq -cR 'fromjson? | select(.msg == "upstream token acquired" and .route == "report-summary")' | wc -l | tr -d ' ')
verified_r=$(vs_log "$t7r" | jq -cR --arg c "$store_id" 'fromjson? | select(.msg == "outcome signed" and .status == "verified" and .caller == $c)' | wc -l | tr -d ' ')
if [ "$restored_a" = yes ] && [ "${acquired_r:-0}" -ge 1 ] && [ "${verified_r:-0}" -ge 1 ]; then
  pass "7a' with the wallet's credential back in the Secret, the Participant's request is answered 200 again; since the restore the store's log holds $acquired_r upstream token acquired on the route report-summary and the verifier's log $verified_r outcome(s) signed verified for the store: it presented again"
else
  fail "7a' after restoring the credential: HTTP $(sed -n 1p "$out/restored-credential.http" | tr -d '\r'), tokens acquired since $t7r: ${acquired_r:-unread}, verified outcomes signed for the store: ${verified_r:-unread}"
fi
# 7b: revoked. The status server answers the list with the credential's entry set; the renewal's
# presentation is judged revoked, the row fails at that attempt, and so does the request after it.
# Past the second of 7a''s reads: logs are read since a whole second, and 7a''s own acquisition
# must not count here.
sleep 2
t7b=$(cluster_now)
set_status "$work/fixture/status-lists/revoked.jwt"
if wait_until 600 failed_row; then row_b=failed; else row_b=$(route_state); fi
code_b=$(call "$out/refusal-revoked.http")
answer_b=$(refused_answer "$out/refusal-revoked.http")
sleep 3
store_log "$t7b" | jq -cR 'fromjson? | select(.msg == "upstream token acquired" or .msg == "outcome source failed" or .msg == "upstream acquisition refused or failed") | {time, msg, route, attempt, stage, reason_code, cause, outcome_id}' > "$out/refusal-revoked-store.jsonl" || true
vs_log "$t7b" | jq -cR 'fromjson? | select(.msg == "outcome signed") | {time, request_id, outcome_id, status, reason_code, detail, caller, wstack}' > "$out/refusal-revoked-verifier.jsonl" || true
# The policy refuses first: a revoked presentation is never sent to the W-Stack.
sent_b=$(jq -s '[.[] | select(.status == "revoked" and (.wstack // "") != "")] | length' "$out/refusal-revoked-verifier.jsonl")
revoked_refusals=$(jq -s '[.[] | select(.msg == "upstream acquisition refused or failed" and .reason_code == "CRED-OUTCOME-NOT-VERIFIED" and .cause == "CRED-REVOKED")] | length' "$out/refusal-revoked-store.jsonl")
# The list is in effect once the status server answers it and the verifier's copy of the clear one
# has expired (at most 60 s): an acquisition in between still passes, and is reported. From the
# store's first refusal with the cause CRED-REVOKED on, none may.
first_rev=$(jq -rs '[.[] | select(.msg == "upstream acquisition refused or failed" and .cause == "CRED-REVOKED") | .time] | min // empty' "$out/refusal-revoked-store.jsonl")
acquired_b=$(jq -s --arg t "${first_rev:-9999}" '[.[] | select(.msg == "upstream token acquired" and .time > $t)] | length' "$out/refusal-revoked-store.jsonl")
before_b=$(jq -s --arg t "${first_rev:-9999}" '[.[] | select(.msg == "upstream token acquired" and .time < $t)] | length' "$out/refusal-revoked-store.jsonl")
vs_revoked=$(jq -s '[.[] | select(.status == "revoked" and .reason_code == "CRED-REVOKED")] | length' "$out/refusal-revoked-verifier.jsonl")
# The verifier's table, for exactly the outcomes its log says it signed revoked.
revoked_ids=$(jq -rs '[.[] | select(.status == "revoked") | .outcome_id | select(test("^[0-9a-f-]{36}$")) | "'"'"'" + . + "'"'"'"] | join(",")' "$out/refusal-revoked-verifier.jsonl")
vs_table_b=$(pg_mgmt "SELECT count(*) || ' ' || coalesce(string_agg(DISTINCT status || '/' || coalesce(reason_code, '') || '/' || (consumed_at IS NOT NULL), ','), '') FROM verification_request WHERE outcome_id IN (${revoked_ids:-NULL})" || true)
renewal_b=$(pg_data requester "SELECT reason_code || ' ' || coalesce(detail->>'cause', '') FROM audit_event WHERE kind = 'renewal.failed' AND at >= '$t7b' ORDER BY at DESC LIMIT 1" || true)
status_served=$(log_of -n "$mgmt" logs "$(pod_of "$mgmt" app.kubernetes.io/name=ztd-status-list)" -c ztd-status-list --since-time="$t7b" | count 'GET "/participant.jwt" 200')
if [ "$row_b" = failed ] && [ "$answer_b" = "502 TOKEN_RESOURCE_INVALID" ] && [ "${revoked_refusals:-0}" -ge 1 ] && [ "$acquired_b" = 0 ] && [ "${vs_revoked:-0}" -ge 1 ] \
   && [ "$vs_table_b" = "$vs_revoked revoked/CRED-REVOKED/true" ] && [ "$renewal_b" = "CRED-OUTCOME-NOT-VERIFIED CRED-REVOKED" ] && [ "$status_served" != unread ] && [ "${status_served:-0}" -ge 1 ] && [ "$sent_b" = 0 ]; then
  pass "7b with the status server answering the list in which the credential's entry (index 42) is set, the next acquisitions are refused with the revoked outcome: the status server's log since the swap has $status_served GET /participant.jwt answered 200 (the server restarted in the swap: only its new pod's count); the verifier signed $vs_revoked outcome(s) revoked CRED-REVOKED, none of them after a call to the W-Stack (its own policy refused first), and its table holds the request of each of them consumed, revoked CRED-REVOKED; the store refused them, $revoked_refusals record(s) CRED-OUTCOME-NOT-VERIFIED with the cause CRED-REVOKED, the first at $first_rev, and no token acquired after it ($before_b acquired since the swap began and before it: the list takes effect once the status server has restarted and the verifier's copy of the clear list, at most 60 s old, has expired); the renewal ended at that attempt (renewal.failed: $renewal_b); the Participant's request is answered HTTP 502 TOKEN_RESOURCE_INVALID"
else
  fail "7b revoked: row '$row_b', request answered '${answer_b:-unread}' (HTTP $code_b), store refusals with cause CRED-REVOKED $revoked_refusals (first $first_rev), acquired after it $acquired_b (before $before_b), verifier revoked outcomes $vs_revoked (sent to the W-Stack: $sent_b), table '$vs_table_b', renewal.failed '${renewal_b:-unread}', list served $status_served"
fi
set_status "$work/fixture/status-lists/clear.jwt"
# The verifier keeps a list for at most 60 s (internal/statuslist): wait it out before asking.
sleep 65
if wait_until 240 served "$out/restored-status.http"; then
  pass "7b' with the clear list back at the status server, the Participant's request is answered 200 again"
else
  fail "7b' after restoring the status list: HTTP $(sed -n 1p "$out/restored-status.http" | tr -d '\r')"
fi
if $wstack; then
  # 7c: the W-Stack refuses what the policy verifies. The credential bound to the wallet key without
  # the issuer's key in its header: the policy finds the key by the kid and verifies it, the W-Stack
  # cannot (sd-jwt-service takes the key from the header), so the outcome is failed CRED-INVALID,
  # detail wstack-refused, and no token is granted on it.
  sleep 2
  t7c=$(cluster_now)
  set_credential "$secret/nojwk-credential.sd-jwt"
  if wait_until 600 failed_row; then row_c=failed; else row_c=$(route_state); fi
  code_c=$(call "$out/refusal-wstack.http")
  answer_c=$(refused_answer "$out/refusal-wstack.http")
  sleep 3
  store_log "$t7c" | jq -cR 'fromjson? | select(.msg == "upstream token acquired" or .msg == "outcome source failed" or .msg == "upstream acquisition refused or failed") | {time, msg, route, attempt, stage, reason_code, cause, outcome_id}' > "$out/refusal-wstack-store.jsonl" || true
  vs_log "$t7c" | jq -cR 'fromjson? | select(.msg == "outcome signed") | {time, request_id, outcome_id, status, reason_code, detail, caller, wstack}' > "$out/refusal-wstack-verifier.jsonl" || true
  first_c=$(jq -rs '[.[] | select(.msg == "upstream acquisition refused or failed" and .reason_code == "CRED-OUTCOME-NOT-VERIFIED" and .cause == "CRED-INVALID") | .time] | min // empty' "$out/refusal-wstack-store.jsonl")
  refused_c=$(jq -s '[.[] | select(.msg == "upstream acquisition refused or failed" and .reason_code == "CRED-OUTCOME-NOT-VERIFIED" and .cause == "CRED-INVALID")] | length' "$out/refusal-wstack-store.jsonl")
  acquired_c=$(jq -s --arg t "${first_c:-9999}" '[.[] | select(.msg == "upstream token acquired" and .time > $t)] | length' "$out/refusal-wstack-store.jsonl")
  vs_refused_c=$(jq -s '[.[] | select(.status == "failed" and .reason_code == "CRED-INVALID" and .detail == "wstack-refused" and .wstack == "refused")] | length' "$out/refusal-wstack-verifier.jsonl")
  vs_other_c=$(jq -s '[.[] | select(.status == "failed" and .detail != "wstack-refused")] | length' "$out/refusal-wstack-verifier.jsonl")
  if [ "$row_c" = failed ] && [ "$answer_c" = "502 TOKEN_RESOURCE_INVALID" ] && [ "${refused_c:-0}" -ge 1 ] && [ "$acquired_c" = 0 ] && [ "${vs_refused_c:-0}" -ge 1 ] && [ "$vs_other_c" = 0 ]; then
    pass "7c with the credential bound to the wallet key but without the issuer's key in its header (jti $nojwk_jti), the verifier's own policy verifies it and the W-Stack refuses it: the verifier signed $vs_refused_c outcome(s) failed CRED-INVALID with the detail wstack-refused (wstack refused), and no failed outcome for another reason; the store refused them, $refused_c record(s) CRED-OUTCOME-NOT-VERIFIED with the cause CRED-INVALID, the first at $first_c, and no token acquired after it; the renewal ended (row failed) and the Participant's request is answered HTTP 502 TOKEN_RESOURCE_INVALID (refusal-wstack-*.jsonl)"
  else
    fail "7c W-Stack refusal: row '$row_c', request answered '${answer_c:-unread}' (HTTP $code_c), store refusals CRED-INVALID $refused_c (first $first_c), acquired after it $acquired_c, verifier wstack-refused $vs_refused_c, failed for another reason $vs_other_c"
  fi
  t7cr=$(cluster_now)
  set_credential "$secret/holder-credential.sd-jwt"
  if wait_until 180 served "$out/restored-wstack.http"; then restored_c=yes; else restored_c=no; fi
  sleep 3
  accepted_r=$(vs_log "$t7cr" | jq -cR --arg c "$store_id" 'fromjson? | select(.msg == "outcome signed" and .status == "verified" and .caller == $c and .wstack == "accepted")' | wc -l | tr -d ' ')
  if [ "$restored_c" = yes ] && [ "${accepted_r:-0}" -ge 1 ]; then
    pass "7c' with the wallet's credential back, the Participant's request is answered 200 again, and the verifier's log since the restore holds $accepted_r outcome(s) signed verified for the store with the W-Stack's acceptance"
  else
    fail "7c' after restoring the credential: HTTP $(sed -n 1p "$out/restored-wstack.http" | tr -d '\r'), verified outcomes accepted by the W-Stack since $t7cr: ${accepted_r:-unread}"
  fi
  # 7d: the signer printed each presentation it verified; under log-redact its log holds none.
  signer_pod=${signer_pinned%% *}
  # Read in full or not at all: a read that fails after a part of the log (a clean start, a notice of
  # lines removed) fails 7d, as the rest of the log was not looked at.
  signer_read=false
  if k -n "$mgmt" logs "$signer_pod" -c signer > "$work/signer.log" 2>/dev/null; then signer_read=true; fi
  signer_lines=$(wc -l < "$work/signer.log" | tr -d ' ')
  # A JWS: a base64url JSON object (`{` then a quote, a blank or a newline), compact or base64-encoded
  # again; and, whatever the encoding left of it, a piece of one of the credentials this run issued
  # (its issuer JWT's payload and signature, its first characters in base64, and each of its
  # disclosures, as it is and in base64, either alphabet, at each of the three byte alignments it may
  # have in a longer text: k bytes before it, the characters from the fifth on, which encode its bytes
  # only, for a disclosure of 27 characters or more).
  : >"$work/signer.needles"
  for c in "$secret/holder-credential.sd-jwt" "$secret/other-credential.sd-jwt" "$secret/nojwk-credential.sd-jwt"; do
    [ -s "$c" ] || continue
    jwt=$(cut -d'~' -f1 "$c")
    for part in "$(cut -d. -f2 <<<"$jwt")" "$(cut -d. -f3 <<<"$jwt")"; do
      [ "${#part}" -lt 16 ] || printf '%s\n' "${part:0:32}" >>"$work/signer.needles"
    done
    head -c 48 "$c" | base64 | tr -d '\n' | cut -c1-40 >>"$work/signer.needles"
    echo >>"$work/signer.needles"
    for d in $(cut -d'~' -f2- "$c" | tr '~' ' '); do
      [ "${#d}" -lt 16 ] && continue
      printf '%s\n' "${d:0:32}" >>"$work/signer.needles"
      [ "${#d}" -lt 27 ] && continue
      for k in 0 1 2; do
        b=$({ printf '%*s' "$k" ''; printf '%s' "$d"; } | base64 | tr -d '\n' | cut -c5-36)
        printf '%s\n%s\n' "$b" "$(tr '+/' '-_' <<<"$b")" >>"$work/signer.needles"
      done
    done
  done
  sed -i.bak '/^$/d' "$work/signer.needles" && rm -f "$work/signer.needles.bak"
  # grep -a throughout: a NUL or invalid UTF-8 in the log would otherwise make GNU grep read it as
  # binary and print nothing for it.
  # Each count is "unread" when grep fails, which fails 7d.
  signer_jws=$(count -aE '(eyJ|eyAi|ewo|ewk|ew0)[A-Za-z0-9_-]{8,}|(ZXlK|ZXlB|ZXdv|ZXdr|ZXcw)[A-Za-z0-9+/]{16,}' "$work/signer.log")
  signer_pieces=0
  [ ! -s "$work/signer.needles" ] || signer_pieces=$(count -aF -f "$work/signer.needles" "$work/signer.log")
  signer_notices=$(count -aE '^\[log-redact: [0-9]+ line\(s\) removed\]$' "$work/signer.log")
  # Every other line is a record the redactor wrote: a JSON object of its fields only, every value a
  # text without U+FFFD (what jq -R puts for invalid UTF-8; the redactor drops both), its level one of
  # zap's. Unread, and so a failure, when grep or jq fails (grep's 1, no line but notices, is no
  # failure); jq's messages are not shown, as they may quote the log.
  signer_other=unread
  if grep -avE '^\[log-redact: [0-9]+ line\(s\) removed\]$' "$work/signer.log" >"$work/signer.other" || [ $? = 1 ]; then
    if jq -R 'fromjson? // null
        | if type == "object" and ((keys - ["level","ts","logger","caller","msg","error","operation"]) | length) == 0
             and all(.[]; type == "string" and all(explode[]; . != 65533))
             and (.level | IN("debug","info","warn","error","dpanic","panic","fatal"))
          then empty else 1 end' "$work/signer.other" >"$work/signer.bad" 2>/dev/null; then
      signer_other=$(count . "$work/signer.bad")
    fi
  fi
  signer_now=""; [ -z "$signer_pod" ] || signer_now=$(signer_identity "$signer_pod")
  signer_json=$(k -n "$mgmt" get pod "$signer_pod" -o json 2>/dev/null || true)
  signer_cmd=$(jq -c '.spec.containers[] | select(.name == "signer") | .command + .args' <<<"$signer_json" 2>/dev/null || true)
  # The log read is the current container's: one that restarted during the run has lines no read sees.
  signer_restarts=$(jq -r '.status.containerStatuses[] | select(.name == "signer") | .restartCount' <<<"$signer_json" 2>/dev/null || true)
  if [ "$signer_read" = true ] && [ -n "$signer_pinned" ] && [ "$signer_now" = "$signer_pinned" ] && [ "$signer_restarts" = 0 ] && [ "${signer_lines:-0}" -ge 1 ] && [ "$signer_jws" = 0 ] && [ "$signer_pieces" = 0 ] && [ "$signer_other" = 0 ] && [ -s "$work/signer.needles" ] && [ "$signer_notices" != unread ] && [ "${signer_notices:-0}" -ge 1 ] && [ "$signer_cmd" = '["/redact/log-redact","run","--","/opt/signer"]' ]; then
    pass "7d the signer ($signer_pod) runs as $signer_cmd, the same pod and container as before the first presentation, and has not restarted; its log over the run, $signer_lines line(s), holds no JWS, compact or base64, and no piece of the $(wc -l <"$work/signer.needles" | tr -d ' ') looked for of the credentials this run issued (none of the presentations it verified), and $signer_notices notice(s) of lines removed; every other line is a record of the redactor's fields only, every value a text without U+FFFD and its level one of zap's. The log itself is not kept"
  else
    fail "7d the signer's log: $([ "$signer_read" = true ] && echo 'read' || echo 'not read in full'), pod and container $([ -n "$signer_pinned" ] && [ "$signer_now" = "$signer_pinned" ] && echo 'as before the first presentation' || echo "not those before the first presentation ('${signer_pinned:-none}', now '${signer_now:-none}')"), restarts ${signer_restarts:-unread}, $signer_lines line(s), $signer_jws with a JWS, $signer_pieces with a piece of a credential, lines neither a notice nor a record of the redactor's fields: $signer_other, $signer_notices notice(s); its command '$signer_cmd'"
  fi
  rm -f "$work/signer.log" "$work/signer.needles" "$work/signer.other" "$work/signer.bad"
fi
memory "refusals done"

# ---------------------------------------------------------------- 8 hops
step "8 hops: the new pairs over mutual TLS"
letter=a
for hop in "$mgmt|$(pod_of "$mgmt" app.kubernetes.io/name=verification-service)|$store_id|$vs_id|token store -> verification service" \
           "$mgmt|$(pod_of "$mgmt" app.kubernetes.io/name=ztd-status-list)|$vs_id|spiffe://$td/ns/$mgmt/sa/ztd-status-list|verification service -> status-list server" \
           "$mgmt|ztd-openbao-0|$vs_id|spiffe://$td/ns/$mgmt/sa/ztd-openbao|verification service -> OpenBao"; do
  IFS='|' read -r hns hpod hsrc hdst what <<<"$hop"
  n=$(hop_count "$hns" "$hpod" istio-proxy "$hsrc" "$hdst")
  if [ "${n:-0}" -ge 1 ] 2>/dev/null; then
    pass "8$letter $what: $n request(s) answered 2xx over mutual_tls between ${hsrc#spiffe://} and ${hdst#spiffe://}, counted by the receiver's sidecar (pod $hpod) since it started"
  else
    fail "8$letter $what: no request answered 2xx over mutual TLS counted by the sidecar of pod $hpod"
  fi
  letter=$(printf '%s' "$letter" | tr 'a-c' 'b-d')
done

# ---------------------------------------------------------------- records
{ k -n "$mgmt" get pods,service,authorizationpolicy,peerauthentication,destinationrule,networkpolicy; echo
  k -n "$ns" get pods,authorizationpolicy; echo; TZ=UTC helm list -A | cut -c1-140; } > "$out/objects.txt" 2>&1 || true
jq -n --arg commit "$(git rev-parse HEAD)" --arg tree "$(if [ -n "$(git status --porcelain)" ]; then echo dirty; else echo clean; fi)" \
  --arg kubernetes "$(k version -o json | jq -r .serverVersion.gitVersion)" --arg node "$KIND_NODE_IMAGE" --arg td "$td" \
  --arg docker_mem "$(docker info --format '{{.MemTotal}}')" --arg docker "$(docker version --format '{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}' 2>/dev/null || true)" \
  --arg lane "$lane" --arg served "${served_id:-}" --arg outcome "${outcome:-}" \
  --arg route "$route_client" --arg jti "${cred_jti:-}" --arg other "${other_jti:-}" --arg jkt "${wallet_jkt:-}" --arg vs_issuer "$vs_issuer" \
  --arg vs "$(digest verification-service)" --arg sl "$(digest status-list)" \
  --argjson wstack "$wstack" --arg lr "$(if $wstack; then digest log-redact; fi)" --arg sdjwt "$(if $wstack; then printf '%s' "$OCM_SDJWT_IMAGE"; fi)" \
  '{commit: $commit, tree: $tree, kubernetes: $kubernetes, kind_node_image: $node, trustDomain: $td, docker: $docker, docker_memory_bytes: ($docker_mem | tonumber? // $docker_mem),
    wallet_lane: $lane, wstack: $wstack, wstack_images: (if $wstack then {"log-redact": $lr, "sd-jwt-service": $sdjwt} else null end), served_id: $served, outcome_id: $outcome, route_client: $route, verifier_issuer: $vs_issuer,
    credential_jti: $jti, other_credential_jti: $other, wallet_key_thumbprint: $jkt,
    images: {"verification-service": $vs, "status-list": $sl}, slice_images: "install-token-path/environment.json"}' > "$out/environment.json"
completed=true   # finish writes 9a, the result line and the verdict
