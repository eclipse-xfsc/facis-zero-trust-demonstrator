#!/usr/bin/env bash
# The token path's positive slice on a participant zone, rehearsed on a throwaway kind cluster the way
# it is installed on a real zone: Cilium as the CNI, the zone laid out by
# scripts/install-zone/install.sh from the kind zone file with two additions (openbaoKubernetesAuth:
# the two workload roles and their signing keys, written by the OpenBao bootstrap at the first
# install; guard: the namespace guard as the installer's release ztd-guard), then, in the data plane
# and by Helm from the repository's charts with values files this script writes, PostgreSQL
# (deployment/helm/ztd-postgres), the connector and the token store (both logging in to OpenBao with
# Kubernetes auth: no OpenBao token is issued to either service, stored in a Secret for it or mounted
# by it; the one token in a Secret is the bootstrap's verify-token, OpenBao's own verification
# hook's), the protected resource and the Participant, behind the guard. Every image of the slice is built from
# the working tree and pulled by digest from a registry beside the cluster. Nine case groups; a FAIL
# fails the script. Each PASS line says what was read, and no more:
#
#   1 zone        the installer's eight releases are deployed (SPIRE, Istio sidecar mode, STRICT, the
#                 mesh default deny, ztd-openbao); the bootstrap's log names both roles written, both
#                 signing keys created and the root token revoked; no service-token Secret exists and
#                 the auth-delegator binding names the server's account alone
#   2 database    ztd-postgres from its chart, meshed, its claim bound on the zone's storage class,
#                 with the databases issuer and requester
#   3 connector   installed with its own schema Job (its account, its success, the schema version in
#                 the database); /readyz ok for PostgreSQL, OpenBao, the signing key and the
#                 registrar; the pod template logs in with the one projected token for the audience
#                 openbao, has no other volume than the three it needs and no variable named like an
#                 OpenBao token, and its Secret holds none
#   4 clients     the registrar's registration token (its cnf read when the token is a JWT); the
#                 store's route client (the resource's audience) and the Participant's client (the
#                 guard's audience) registered
#   5 token store installed in runtime mode with Kubernetes auth, ready, the same reading of its Job
#                 and its pod template; the guard its only replay caller and the only identity of
#                 the mesh rule ztd-token-store-callers; `token-store keys ensure` under the store's
#                 account with a token from the store's role (the question: does the role that
#                 cannot create a key suffice once the bootstrap made it); neither service was
#                 issued or mounts an OpenBao token
#   6 chain       the protected resource, the guard (installer release ztd-guard) and the Participant
#                 ready
#   7 path        the Participant bootstraps by itself; one request to it answers 200 with the
#                 resource's data and the resource's log holds the request id (a-c); the token the
#                 resource verified for that request is the store's route client's, not the
#                 Participant's (d); the guard's log holds its allowed decision for the Participant's
#                 identity (e) and the store's log its POST /internal/substitute answered 200 (f).
#                 The guard mints its own correlation id and passes the store none, so e and f are
#                 matched by time, caller and path, not by the request id
#   8 refusals    the guard refuses a request without a token (401 TOK-MISSING); the resource's
#                 sidecar refuses the Participant's identity calling it directly (403 RBAC, denial
#                 logged)
#   9 hops        the receivers' sidecars count the HTTP requests of each of the five pairs as
#                 answered 200 over mutual TLS between the two SPIFFE identities: for the hops of the
#                 request, the difference between a snapshot before it and one after it (guard ->
#                 token store also counts the guard's readiness probes); for the two hops not every
#                 request makes (the Participant's bootstrap, the store's acquisition), the total; no
#                 series of the five pairs has another connection security (f). The TCP hops, to
#                 PostgreSQL and to OpenBao, are not read
#
# Records go to --out (default .dev/token-path-zone-evidence, git-ignored): cases.md, verdict.txt,
# environment.json, objects.txt, zone.yaml (the zone file as installed), the install logs
# (install-zone.log, install-postgres.log, install-connector.log, install-token-store.log,
# install-resource.log, install-guard.log, install-participant.log), openbao-bootstrap.log,
# connector-readyz.json, token-store-readyz.json, guard-readyz.json, acquisition.json,
# keys-ensure.txt, participant-state.json, served.http, resource.log, guard-decision.jsonl,
# token-store-substitute.jsonl, no-token.http, direct.http, hops-before.jsonl, hops.jsonl, and
# values/: the values file of every release, copied as it is written (values/<release>.yaml), and
# what was added to the kind zone file (values/zone-additions.yaml). They name Secrets and never
# hold one: they are what a real zone's values are derived from. --out is emptied first; a
# directory that is not empty and holds no verdict.txt of an earlier run is refused.
#
#   scripts/verify-token-path-zone/verify.sh [--out DIR]
#   BIN=<dir with kind and kubectl>   default .tools/bin (Linux: scripts/tools/install.sh .tools/bin
#                                     kind kubectl; macOS: kind and kubectl on PATH, the tools
#                                     script fetches Linux binaries)
#   KEEP=1                            leave the cluster and the registry behind for inspection
#                                     (unset, empty, 0, false or no: remove them)
#   ENVOY_RUNTIME_IMAGE=<repo@sha256:...>   use a published envoy-runtime instead of building it
#   TOKEN_PATH_KIND_CLUSTER           the kind cluster's name (default ztd-token-path-zone)
#   TOKEN_PATH_REGISTRY_NAME          the registry container's name (default kind-registry-token-path)
#   TOKEN_PATH_HOST_REGISTRY          the registry's address on the host (default 127.0.0.1:5008)
#   CILIUM_VERSION                    the Cilium chart, from its Helm repository (default 1.20.2)
#   TOKEN_PATH_STOP_AFTER_ZONE=1      not the proof: stop after group 1 and keep the cluster and the
#                                     registry, as the ground on which scripts/install-token-path/
#                                     install.sh is rehearsed (see the block after case 1c)
#   TOKEN_PATH_ZONE_EXTRA=<file>      only with TOKEN_PATH_STOP_AFTER_ZONE: a YAML file (absolute, or
#                                     relative to the repository root) merged into what the slice adds
#                                     to the zone file, before the zone is installed: mappings key by
#                                     key, a list item with a name replaces the item of that name, an
#                                     item equal to one there is kept once and any other is appended;
#                                     a top-level key of deployment/helm/ztd/ci/values.yaml is refused
#                                     (the zone file is that file and the additions, concatenated),
#                                     and so is a file that is not a non-empty mapping or holds a null
#                                     value (it would erase what the additions set): both checked
#                                     before anything is built, and again at the merge.
#                                     The merge is written to values/zone-additions.yaml, the file to
#                                     values/zone-extra.yaml, and case 1c then wants the zone file's
#                                     openbaoServiceTokens and no other service token. Used by
#                                     scripts/verify-wallet-presentation/verify.sh; unset, nothing
#                                     here changes
#
# An existing cluster or registry container of those names, or a taken host port, is refused before
# anything is built or written.
#
# Needs docker, helm, kind, kubectl, curl, openssl, python3 with PyYAML (the installer's), jq 1.6 or
# later; builds eight images and pulls the pinned ones. Every secret is generated in the run and
# lives in a private directory that is removed when the run ends, also with KEEP; once the cleanup
# has begun, further INT, TERM and HUP are ignored, so only a SIGKILL leaves it (in a directory of
# mode 700). Secrets reach the cluster from files and curl from its standard
# input: none is on a command line, in a record, in the log or in a ConfigMap.
# Never run by CI: the meshed zone needs more memory than a hosted runner gives a kind cluster.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env
export PATH="${BIN:-$root/.tools/bin}:$PATH"
out=.dev/token-path-zone-evidence
while [ $# -gt 0 ]; do
  case "$1" in
    --out) [ $# -ge 2 ] || { echo "usage: $0 [--out DIR]" >&2; exit 2; }; out=$2; shift 2 ;;
    *) echo "usage: $0 [--out DIR]" >&2; exit 2 ;;
  esac
done
for tool in docker helm kind kubectl curl openssl python3 jq; do
  command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 2; }
done
cluster=${TOKEN_PATH_KIND_CLUSTER:-ztd-token-path-zone}
reg_name=${TOKEN_PATH_REGISTRY_NAME:-kind-registry-token-path}
reg="$reg_name:5000"
host_reg=${TOKEN_PATH_HOST_REGISTRY:-127.0.0.1:5008}
CILIUM_VERSION=${CILIUM_VERSION:-1.20.2}
keep=false
case "${KEEP:-}" in '' | 0 | false | no) ;; *) keep=true ;; esac

# What the run refuses, before it builds or writes anything: nothing is left behind, and the records
# of an earlier run stay as they are.
refuse() { echo "verify-token-path-zone: $*" >&2; exit 1; }
digest_ref='^[^@[:space:]]+@sha256:[0-9a-f]{64}$'
if [ -n "${ENVOY_RUNTIME_IMAGE:-}" ] && ! [[ $ENVOY_RUNTIME_IMAGE =~ $digest_ref ]]; then
  refuse "ENVOY_RUNTIME_IMAGE must be <repository>@sha256:<64 hex digits>"
fi
if kind get clusters 2>/dev/null | grep -Fxq "$cluster" || docker inspect "$reg_name" >/dev/null 2>&1; then
  refuse "refusing to replace an existing local cluster ($cluster) or registry ($reg_name)"
fi
# The host port is free when nothing accepts a connection there: curl's exit 7.
port_rc=0
curl -s -o /dev/null -m 3 "http://$host_reg/" || port_rc=$?
[ "$port_rc" = 7 ] || refuse "the registry's host address $host_reg is taken or unusable (curl exit $port_rc; 7 is a refused connection): set TOKEN_PATH_HOST_REGISTRY"
if [ -n "${TOKEN_PATH_ZONE_EXTRA:-}" ]; then
  # The proof's later cases (5c above all) want the zone the slice alone adds to.
  if [ -z "${TOKEN_PATH_STOP_AFTER_ZONE:-}" ] || [ "$TOKEN_PATH_STOP_AFTER_ZONE" = 0 ]; then refuse "TOKEN_PATH_ZONE_EXTRA is taken only with TOKEN_PATH_STOP_AFTER_ZONE: the proof's own cases are of the slice's zone"; fi
  [ -f "$TOKEN_PATH_ZONE_EXTRA" ] || refuse "TOKEN_PATH_ZONE_EXTRA $TOKEN_PATH_ZONE_EXTRA is not a file (a path relative to the repository root, or absolute)"
  # Its content too, before anything is built; the merge checks it again.
  extra_problem=$(python3 -I - "$TOKEN_PATH_ZONE_EXTRA" deployment/helm/ztd/ci/values.yaml 2>&1 <<'PY'
import sys, yaml
try:
    extra = yaml.safe_load(open(sys.argv[1]))
except (OSError, yaml.YAMLError) as e:
    sys.exit("TOKEN_PATH_ZONE_EXTRA is not readable YAML: %s" % type(e).__name__)
if not isinstance(extra, dict) or not extra:
    sys.exit("TOKEN_PATH_ZONE_EXTRA is not a non-empty YAML mapping")
taken = sorted(set(extra) & set(yaml.safe_load(open(sys.argv[2])) or {}))
if taken:
    sys.exit("TOKEN_PATH_ZONE_EXTRA sets keys of the kind zone file (%s): the concatenated zone file would hold them twice" % ", ".join(taken))
def nulls(v, at):
    if v is None:
        yield at
    elif isinstance(v, dict):
        for k, x in v.items():
            yield from nulls(x, "%s.%s" % (at, k) if at else str(k))
    elif isinstance(v, list):
        for i, x in enumerate(v):
            yield from nulls(x, "%s[%d]" % (at, i))
found = list(nulls(extra, ""))
if found:
    sys.exit("TOKEN_PATH_ZONE_EXTRA has empty (null) values, which would erase what the zone additions set: %s" % ", ".join(found))
PY
) || refuse "$extra_problem"
fi
if [ -e "$out" ] && [ ! -d "$out" ]; then refuse "--out $out is not a directory"; fi
if [ -d "$out" ] && [ -n "$(ls -A "$out")" ] && [ ! -f "$out/verdict.txt" ]; then
  refuse "--out $out is not empty and holds no verdict.txt of an earlier run: it is not emptied"
fi
umask 077
mkdir -p "$out"; out="$(cd "$out" && pwd)"
rm -rf "${out:?}"/*
mkdir -p "$out/values"; : > "$out/cases.md"
mgmt=ztd-mgmt
ns=ztd-data            # the data plane: every release of the slice, and the guard
zone=a                 # the zone letter of the event sources (connector-a, guard-a, ...)
issuer=https://connector.zone-a.invalid
inbound=https://guard.facis.invalid
upstream=https://resource.facis.invalid
published=http://ztd-guard:8080
connector_url=http://ztd-connector:8080
register_url=$connector_url/oauth2/register
token_url=$connector_url/oauth2/token
participant_url=http://ztd-participant:8085
bao_url=http://ztd-openbao.$mgmt.svc:8200
registrar=ztd-registrar
# The IF-03 fixture verifier of the run: the connector trusts its key, the store and the Participant
# sign their outcomes with it (the demonstrator's declared fixture; nothing else on the path is one).
vp_issuer=https://verifier.zone-a.invalid
vp_kid=fixture-1
images=(connector token-store guard policy-evaluator protected-resource participant postgres-runtime envoy-runtime)
native='{sidecar.istio.io/nativeSidecar: "true"}'
work="$(mktemp -d)"
secret="$work/secret"   # keys, passwords, client secrets and every answer that carries one
values="$work/values"   # the values files: names of Secrets only
mkdir -p "$secret" "$values" "$work/digest"
export KUBECONFIG="$work/kubeconfig"
cluster_owned=false; registry_owned=false
failed=0; passed=0

say()  { printf '%s\n' "$*" | tee -a "$out/cases.md"; }
pass() { say "PASS  $*"; passed=$((passed + 1)); }
fail() { say "FAIL  $*"; failed=1; }
note() { say "      $*"; }
step() { say "== $*"; }
k() { kubectl "$@"; }

finish() {
  rc=$?
  trap '' HUP INT TERM   # a second signal cannot cut the cleanup short
  rm -rf "$secret"   # also when the cluster is kept
  # Whenever the exit is not 0: the cases after this line never ran.
  if [ "$rc" != 0 ]; then say "FAIL  the proof stopped early (exit $rc) during: $(grep '^== ' "$out/cases.md" | tail -1 | sed 's/^== //')"; failed=1; fi
  if [ "${rehearsal:-false}" = true ] && [ "$rc" = 0 ]; then
    # Stopped on purpose after group 1 (TOKEN_PATH_STOP_AFTER_ZONE): no verdict on the token path.
    { echo "token path on a zone: NOT A PROOF RUN: stopped after group 1 (TOKEN_PATH_STOP_AFTER_ZONE) at $(date -u +%FT%TZ); the zone is the ground of scripts/install-token-path/install.sh. Group 1 only: $passed case(s) passed, $([ "$failed" = 0 ] && echo none || echo some) failed; no case of the token path ran"; grep -E '^(PASS|FAIL) ' "$out/cases.md"; } > "$out/verdict.txt"
  else
    { echo "token path on a zone: $([ "$failed" = 0 ] && echo PASS || echo FAIL) ($passed case(s) passed) at $(date -u +%FT%TZ)"; grep -E '^(PASS|FAIL) ' "$out/cases.md"; } > "$out/verdict.txt"
  fi
  if [ "$keep" = true ] && { [ "$cluster_owned" = true ] || [ "$registry_owned" = true ]; }; then
    echo "kept:$([ "$cluster_owned" = true ] && echo " cluster $cluster (KUBECONFIG=$KUBECONFIG)")$([ "$registry_owned" = true ] && echo " registry $reg_name")"
  else
    if [ "$cluster_owned" = true ]; then kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; fi
    if [ "$registry_owned" = true ]; then docker rm -f "$reg_name" >/dev/null 2>&1 || true; fi
    rm -rf "$work"
  fi
  [ "$rc" != 0 ] || [ "$failed" = 0 ] || rc=1
  exit "$rc"
}
trap finish EXIT
# A signal ends the run through finish with its own exit code, so its verdict is a FAIL.
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# image NAME: the image of the run's registry, by digest. digest NAME: its digest.
digest() { cat "$work/digest/$1"; }
image() { printf '%s/%s@%s' "$reg" "$1" "$(digest "$1")"; }
# install_zone LOG [RELEASE...]: the zone installer with the proof's zone file.
install_zone() {
  local log=$1; shift
  ZONE_VALUES="$work/zone.yaml" KUBE_CONTEXT="kind-$cluster" scripts/install-zone/install.sh install "$@" >"$log" 2>&1
}
# release NAME CHART LOG: install one release of the slice from its values file, waiting for its
# hooks, its Jobs and its pods.
release() {
  helm upgrade --install "$1" "deployment/helm/$2" -n "$ns" -f "$values/$1.yaml" --wait --wait-for-jobs --timeout 6m >"$out/$3" 2>&1
}
# keep_values NAME: the values file just written, into the records at once, so a run that stops
# early still shows what it installed with.
keep_values() { cp "$values/$1.yaml" "$out/values/$1.yaml"; chmod 644 "$out/values/$1.yaml"; }
# job_facts RELEASE JOB: "<service account> <1|0>" of a hook Job of the release. The account is
# read from the hook as the release recorded it (helm get hooks). The charts delete the Job once it
# succeeded (hook-delete-policy hook-succeeded), and Helm completes an install only after its
# pre-install hooks did: 1 when the Job is gone or reports a succeeded pod, 0 when it is still
# there without one.
job_facts() {
  local account left
  account=$(helm get hooks "$1" -n "$ns" 2>/dev/null | awk -v job="$2" '
    /^---/ { if (kind == "Job" && name == job && sa != "") print sa; kind = ""; name = ""; sa = ""; next }
    /^kind: / { kind = $2 }
    /^  name: / && name == "" { name = $2; gsub(/"/, "", name) }
    /^ *serviceAccountName: / { sa = $2; gsub(/"/, "", sa) }
    END { if (kind == "Job" && name == job && sa != "") print sa }' | head -1)
  [ -n "$account" ] || return 0
  left=$(k -n "$ns" get job "$2" -o json 2>/dev/null | jq -r '(.status.succeeded // 0) | tostring' 2>/dev/null || true)
  case "$left" in ''|1) echo "$account 1" ;; *) echo "$account 0" ;; esac
}
# secret_keys NAME: the keys of a Secret of the data plane, sorted.
secret_keys() { k -n "$ns" get secret "$1" -o json 2>/dev/null | jq -r '.data // {} | keys | join(",")' 2>/dev/null || true; }
# workload_facts DEPLOYMENT ENV-PREFIX: everything in the Deployment's pod template that could carry
# a credential, over every container and init container: the OpenBao role and JWT file, every
# variable named like an OpenBao token, every volume with its type, the keys mounted from the
# credentials Secret, every service-account token source (volume, audience, path) and every other
# projected source, the containers that mount the projected token, every Secret referenced by a
# volume or a variable, and whether the API token is mounted.
workload_facts() {
  k -n "$ns" get deploy "$1" -o json 2>/dev/null | jq -c --arg p "$2" '.spec.template.spec as $s
    | [($s.containers + ($s.initContainers // []))[]] as $c | [$c[] | (.env // [])[]] as $e | {
      role: ([$e[] | select(.name == $p + "_OPENBAO_AUTH_ROLE") | .value] | join(",")),
      jwt_file: ([$e[] | select(.name == $p + "_OPENBAO_JWT_FILE") | .value] | join(",")),
      token_env: ([$e[] | .name | select(test("(OPENBAO|VAULT).*TOKEN"))] | join(",")),
      volumes: ([$s.volumes[] | .name + ":" + (del(.name) | keys | join("+"))] | sort | join(",")),
      mounted: ([$s.volumes[] | select(.name == "credentials") | .secret.items[]?.path] | sort | join(",")),
      sa_tokens: ([$s.volumes[] | .name as $v | .projected.sources[]? | select(has("serviceAccountToken")) | .serviceAccountToken | $v + " " + (.audience // "api") + " " + .path] | join(",")),
      projected_other: ([$s.volumes[] | .projected.sources[]? | select(has("serviceAccountToken") | not)] | length),
      sa_mounts: ([$c[] | .name as $n | (.volumeMounts // [])[] | select(.name == "openbao-sa-token") | $n + " " + .mountPath] | join(",")),
      secrets: ([$s.volumes[] | .secret.secretName // empty] + [$e[] | .valueFrom.secretKeyRef.name // empty] + [$c[] | (.envFrom // [])[] | .secretRef.name // empty] | unique | join(",")),
      automount: $s.automountServiceAccountToken}' 2>/dev/null || true
}
# cluster_now: the node's clock, the one the pods' logs are written with.
cluster_now() { docker exec "$cluster-control-plane" date -u +%FT%TZ; }
# denials NAMESPACE WORKLOAD SINCE: the refusals that workload's sidecar logged since SINCE (the
# zone's denial log records authorization refusals only), one JSON line each.
denials() { sleep 4; k -n "$1" logs "$2" -c istio-proxy --since-time="$3" 2>/dev/null | grep 'rbac_access_denied' | jq -cR 'fromjson?' || true; }
# readyz POD CONTAINER: the service's own /readyz answer, read where the kubelet reads it: the
# sidecar's status port, through the API server's pod proxy (on kind the API server is on the node).
# Empty when the service answers anything but 200.
readyz() { k get --raw "/api/v1/namespaces/$ns/pods/$1:15020/proxy/app-health/$2/readyz" 2>/dev/null || true; }
pod_of() { k -n "$ns" get pods -l "app.kubernetes.io/name=$1,app.kubernetes.io/instance" --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true; }
pg() { k -n "$ns" exec deploy/ztd-postgres -c postgres -- psql -U postgres -d "$1" -Atc "$2" 2>/dev/null; }
# probe_pod NAME ACCOUNT LABEL: a meshed curl pod under that service account, registered by SPIRE as
# every workload of the plane.
probe_pod() {
  cat <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $1
  labels: {app.kubernetes.io/name: $3, spiffe.io/spire-managed-identity: "true"}
  annotations: $native
spec:
  serviceAccountName: $2
  automountServiceAccountToken: false
  containers:
    - name: curl
      image: "$CURL_IMAGE"
      command: [sh, -c, 'while true; do sleep 3600; done']
EOF
}

# The helpers below are copied from scripts/verify-guard-catalogue/verify.sh (ES256, DPoP proofs and
# curl from a meshed pod), which cannot be sourced without running it; only the files that carry a
# secret go to the private directory here.
hex() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
b64url() { base64 | tr -d '\n=' | tr '+/' '-_'; }
ec_key() { openssl ecparam -name prime256v1 -genkey -noout -out "$1" 2>/dev/null; }
# ec_xy PEM: "x y", base64url, of the key's public point.
ec_xy() {
  openssl pkey -in "$1" -pubout -outform DER 2>/dev/null | tail -c 64 > "$work/point"
  printf '%s %s\n' "$(head -c 32 "$work/point" | b64url)" "$(tail -c 32 "$work/point" | b64url)"
}
# es256 PEM: signs stdin, prints the raw r||s signature base64url.
es256() {
  local ints r s
  openssl dgst -sha256 -sign "$1" -out "$work/sig.der"
  ints=$(openssl asn1parse -inform DER -in "$work/sig.der" | sed -n 's/.*INTEGER *:\([0-9A-F]*\).*/\1/p')
  r=$(printf '%064s' "$(sed -n 1p <<<"$ints" | sed 's/^00//')" | tr ' ' 0)
  s=$(printf '%064s' "$(sed -n 2p <<<"$ints" | sed 's/^00//')" | tr ' ' 0)
  printf '%b' "$(sed 's/../\\x&/g' <<<"$r$s")" | b64url
}
jws() { # jws PEM HEADER-JSON PAYLOAD-JSON
  local input
  input="$(printf '%s' "$2" | b64url).$(printf '%s' "$3" | b64url)"
  printf '%s.%s' "$input" "$(printf '%s' "$input" | es256 "$1")"
}
# dpop_proof PEM HTM HTU ATH NONCE
dpop_proof() {
  local xy
  xy=$(ec_xy "$1")
  jws "$1" "$(jq -nc --arg x "${xy% *}" --arg y "${xy#* }" '{alg: "ES256", typ: "dpop+jwt", jwk: {kty: "EC", crv: "P-256", x: $x, y: $y}}')" \
    "$(jq -nc --arg j "$(hex 16)" --arg m "$2" --arg u "$3" --argjson i "$(date +%s)" --arg a "$4" --arg n "$5" \
      '{jti: $j, htm: $m, htu: $u, iat: $i} + (if $a != "" then {ath: $a} else {} end) + (if $n != "" then {nonce: $n} else {} end)')"
}
ath_of() { printf '%s' "$1" | openssl dgst -sha256 -binary | b64url; }
# jkt_of PEM: the RFC 7638 thumbprint of the key's public JWK, what a token bound to it carries as cnf.jkt.
jkt_of() {
  local xy
  xy=$(ec_xy "$1")
  printf '{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}' "${xy% *}" "${xy#* }" | openssl dgst -sha256 -binary | b64url
}
# ccurl POD OUT ARGS...: curl from POD's curl container, headers and body to OUT; prints the status.
# With curl_config set to a file, that file is curl's configuration, read from its standard input:
# what carries a secret (a client's password, a token) goes there and never on a command line,
# neither kubectl's on this host nor curl's in the pod.
ccurl() {
  local pod=$1 out_file=$2
  shift 2
  # A kubectl exec that never reached the pod writes nothing and is tried again; a request that
  # reached a server always leaves a status line.
  for _ in 1 2 3; do
    if [ -n "${curl_config:-}" ]; then
      kubectl -n "$ns" exec -i "$pod" -c curl -- curl -sS -m 20 -i -K - "$@" < "$curl_config" > "$out_file" 2>/dev/null || true
    else
      kubectl -n "$ns" exec "$pod" -c curl -- curl -sS -m 20 -i "$@" > "$out_file" 2>/dev/null || true
    fi
    [ -s "$out_file" ] && break
    sleep 3
  done
  sed -n '1s/^HTTP\/[0-9.]* \([0-9]*\).*/\1/p' "$out_file" | tr -d '\r'
}
body_of() { sed -e '1,/^\r\{0,1\}$/d' "$1"; }
header_of() { grep -i "^$2:" "$1" | head -1 | sed 's/^[^:]*: *//' | tr -d '\r'; }
# dpop_call PEM METHOD URL ATH OUT ARGS...: from the operator pod, once more with the server's nonce
# (curl_config as for ccurl).
dpop_call() {
  local pem=$1 method=$2 url=$3 ath=$4 out_file=$5 nonce="" code try
  shift 5
  for try in 1 2; do
    code=$(ccurl operator "$out_file" -X "$method" -H "DPoP: $(dpop_proof "$pem" "$method" "$url" "$ath" "$nonce")" "$@" "$url")
    nonce=$(header_of "$out_file" DPoP-Nonce)
    if [ "$code" -lt 300 ] 2>/dev/null || [ -z "$nonce" ] || [ "$try" = 2 ]; then break; fi
  done
  echo "$code"
}
wait_until() {
  local deadline=$(( $(date +%s) + $1 ))
  shift
  until "$@"; do
    if [ "$(date +%s)" -ge "$deadline" ]; then return 1; fi
    sleep 2
  done
}

# hops_snapshot FILE: the requests each receiver's sidecar has served so far, by the caller's and its
# own certificate identity, the connection security and the response code (as
# scripts/verify-guard-catalogue/participant.sh reads them), one JSON line per series. Fails when a
# receiver's sidecar could not be asked: a receiver nobody has called yet has no series, which is
# not a failure.
hops_snapshot() {
  local receiver unread=""
  : > "$work/stats"
  for receiver in ztd-connector ztd-guard ztd-token-store ztd-protected-resource; do
    k -n "$ns" exec "deploy/$receiver" -c istio-proxy -- pilot-agent request GET stats/prometheus >> "$work/stats" 2>/dev/null || unread="$unread $receiver"
  done
  { grep '^istio_requests_total{.*reporter="destination"' "$work/stats" || true; } \
    | jq -cR '. as $line | ([scan("([a-z_]+)=\"([^\"]*)\"") | {(.[0]): .[1]}] | add) as $l
      | {source: $l.source_principal, destination: $l.destination_principal, security: $l.connection_security_policy,
         response_code: $l.response_code, requests: ($line | split(" ") | last | tonumber)}' > "$1"
  [ -z "$unread" ]
}
# hop FILE FROM TO: requests answered 200 between those service accounts over mutual TLS, in a snapshot.
hop() {
  local n
  n=$(jq -s --arg s "spiffe://$td/ns/$ns/sa/$2" --arg d "spiffe://$td/ns/$ns/sa/$3" \
    '[.[] | select(.source == $s and .destination == $d and .security == "mutual_tls" and .response_code == "200") | .requests] | add // 0' "$1" 2>/dev/null) || n=0
  echo "${n:-0}"
}

say "# The token path's positive slice on a zone: $(date -u +%FT%TZ)"

# ---------------------------------------------------------------- images, cluster, registry
step "0 images from the working tree, kind with Cilium, the registry beside it"
for name in "${images[@]}"; do
  if [ "$name" = envoy-runtime ] && [ -n "${ENVOY_RUNTIME_IMAGE:-}" ]; then continue; fi
  docker build -q -f "deployment/docker/$name/Dockerfile" -t "$host_reg/$name:verify" . >/dev/null
done
cluster_owned=true
# No default CNI (Cilium is the zone's), and containerd reading its registry hosts from files, so the
# node pulls the run's images over plain HTTP from the registry container on kind's network.
kind create cluster --name "$cluster" --image "$KIND_NODE_IMAGE" --config - >/dev/null <<'KIND'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
containerdConfigPatches:
  - |-
    [plugins."io.containerd.grpc.v1.cri".registry]
      config_path = "/etc/containerd/certs.d"
nodes:
  - role: control-plane
KIND
registry_owned=true
docker run -d --name "$reg_name" --network kind -p "$host_reg:5000" "$REGISTRY_IMAGE" >/dev/null
for node in $(kind get nodes --name "$cluster"); do
  docker exec "$node" mkdir -p "/etc/containerd/certs.d/$reg"
  printf '[host."http://%s"]\n' "$reg" | docker exec -i "$node" cp /dev/stdin "/etc/containerd/certs.d/$reg/hosts.toml"
done
wait_until 30 curl -sf -o /dev/null "http://$host_reg/v2/"
for name in "${images[@]}"; do
  if [ "$name" = envoy-runtime ] && [ -n "${ENVOY_RUNTIME_IMAGE:-}" ]; then continue; fi
  docker push -q "$host_reg/$name:verify" >/dev/null
  # The digest this registry gave the push: an image pushed elsewhere before has other entries too.
  pushed=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$host_reg/$name:verify" | grep -F "$host_reg/$name@" | head -1 | sed 's/.*@//' || true)
  [[ $pushed =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "no digest of $host_reg/$name among the image's repository digests after the push" >&2; exit 1; }
  printf '%s\n' "$pushed" > "$work/digest/$name"
done
envoy_repo="$reg/envoy-runtime"
if [ -n "${ENVOY_RUNTIME_IMAGE:-}" ]; then envoy_repo=${ENVOY_RUNTIME_IMAGE%%@*}; printf '%s' "${ENVOY_RUNTIME_IMAGE##*@}" > "$work/digest/envoy-runtime"; fi
helm repo add cilium https://helm.cilium.io/ >/dev/null 2>&1 || true
helm repo update cilium >/dev/null
helm upgrade --install cilium cilium/cilium --version "$CILIUM_VERSION" -n kube-system \
  --set cni.exclusive=false --set ipam.mode=kubernetes --set image.pullPolicy=IfNotPresent --set operator.replicas=1 \
  --wait --timeout 10m >/dev/null
k -n kube-system rollout status ds/cilium --timeout=5m >/dev/null
k wait --for=condition=Ready nodes --all --timeout=5m >/dev/null
note "the slice's images are in $reg by digest; kind $cluster runs Cilium $CILIUM_VERSION"

# ---------------------------------------------------------------- 1 zone
step "1 zone: installed by the zone installer, OpenBao bootstrapped with Kubernetes auth"
sed -n 's/^ *repository: *"\{0,1\}\(https:[^"]*\)"\{0,1\}$/\1/p' deployment/helm/ztd/Chart.yaml | sort -u | while read -r url; do
  helm repo add "dep-$(printf '%s' "$url" | openssl dgst -sha256 -r | cut -c1-8)" "$url" >/dev/null 2>&1 || true
done
helm dependency build deployment/helm/ztd >/dev/null
td=$(sed -n 's/^  trustDomain: *//p' deployment/helm/ztd/ci/values.yaml | head -1)
storage_class=$(sed -n 's/^  storageClass: *//p' deployment/helm/ztd/ci/values.yaml | head -1)
guard_id=spiffe://$td/ns/$ns/sa/ztd-guard
# What the slice adds to a zone file. The OpenBao lanes of the two services need no addition: the
# umbrella's allowMatrix already carries connector-to-openbao and token-store-to-openbao (a network
# lane pair and the mesh rule allow-<name>, by pod labels and service account), and every other call
# of the slice stays inside the data plane, where each chart declares its own callers.
cat > "$values/zone-additions.yaml" <<EOF
# The token path's two services log in to OpenBao with their own service-account identity
# (docs/secrets.md, Kubernetes auth). The bootstrap writes the roles and creates the signing keys
# while it holds the root token: at the first install of ztd-openbao on the zone.
openbaoKubernetesAuth:
  enabled: true
  signingKeys: [connector-at, ztd-token-store]
  roles:
    - name: ztd-connector
      namespace: $ns
      serviceAccount: ztd-connector
      audience: openbao
      ttl: 1h
      policy: |
        path "transit/keys/connector-at" { capabilities = ["read"] }
        path "transit/sign/connector-at" { capabilities = ["update"] }
    - name: ztd-token-store
      namespace: $ns
      serviceAccount: ztd-token-store
      audience: openbao
      ttl: 1h
      policy: |
        path "transit/keys/ztd-token-store" { capabilities = ["read"] }
        path "transit/sign/ztd-token-store" { capabilities = ["update"] }
        path "secret/data/ztd/token-store/upstream/*" { capabilities = ["create", "read"] }
        path "secret/metadata/ztd/token-store/upstream" { capabilities = ["list"] }
        path "secret/metadata/ztd/token-store/upstream/*" { capabilities = ["read", "list", "delete"] }

# The namespace guard, release ztd-guard of the zone installer, in the data plane.
guard:
  install: true
  namespace: $ns
  values:
    zone: $zone
    images:
      guard: {repository: $reg/guard, digest: "$(digest guard)"}
      policy: {repository: $reg/policy-evaluator, digest: "$(digest policy-evaluator)"}
      envoy: {repository: $envoy_repo, digest: "$(digest envoy-runtime)"}
    config:
      issuer: $issuer
      jwks_url: $connector_url/.well-known/jwks.json
      inbound_audience: $inbound
      upstream_audience: $upstream
      published_base_url: $published
      peer_zone: zone-$zone
    policyRevision: kind-token-path-1
    networkPolicy: {istiod: {enabled: true}}
    podAnnotations: $native
EOF
if [ -n "${TOKEN_PATH_ZONE_EXTRA:-}" ]; then
  # The extra file merged in (see TOKEN_PATH_ZONE_EXTRA at the top); comments are not kept.
  python3 -I - "$values/zone-additions.yaml" "$TOKEN_PATH_ZONE_EXTRA" deployment/helm/ztd/ci/values.yaml > "$work/zone-additions.merged" <<'PY'
import sys, yaml
def merge(a, b):
    if isinstance(a, dict) and isinstance(b, dict):
        out = dict(a)
        for k, v in b.items():
            out[k] = merge(a[k], v) if k in a else v
        return out
    if isinstance(a, list) and isinstance(b, list):
        out = list(a)
        for item in b:
            name = item.get("name") if isinstance(item, dict) else None
            at = [i for i, x in enumerate(out) if name is not None and isinstance(x, dict) and x.get("name") == name]
            if at:
                out[at[0]] = item
            elif item not in out:
                out.append(item)
        return out
    return b
def text(dumper, s):
    return dumper.represent_scalar("tag:yaml.org,2002:str", s, style="|" if "\n" in s else None)
yaml.SafeDumper.add_representer(str, text)
base = yaml.safe_load(open(sys.argv[1])) or {}
extra = yaml.safe_load(open(sys.argv[2])) or {}
if not isinstance(extra, dict):
    sys.exit("TOKEN_PATH_ZONE_EXTRA is not a YAML mapping")
def has_null(v):
    return v is None or (isinstance(v, dict) and any(has_null(x) for x in v.values())) or (isinstance(v, list) and any(has_null(x) for x in v))
if has_null(extra):
    sys.exit("TOKEN_PATH_ZONE_EXTRA has empty (null) values, which would erase what the zone additions set")
taken = sorted(set(extra) & set(yaml.safe_load(open(sys.argv[3])) or {}))
if taken:
    sys.exit("TOKEN_PATH_ZONE_EXTRA sets keys of the kind zone file (%s): the concatenated zone file would hold them twice" % ", ".join(taken))
sys.stdout.write("# The slice's zone additions with TOKEN_PATH_ZONE_EXTRA merged in (values/zone-extra.yaml).\n")
yaml.safe_dump(merge(base, extra), sys.stdout, sort_keys=False, default_flow_style=False, width=4096)
PY
  mv "$work/zone-additions.merged" "$values/zone-additions.yaml"
  cp "$TOKEN_PATH_ZONE_EXTRA" "$out/values/zone-extra.yaml"; chmod 644 "$out/values/zone-extra.yaml"
fi
keep_values zone-additions
cat deployment/helm/ztd/ci/values.yaml "$values/zone-additions.yaml" > "$work/zone.yaml"
cp "$work/zone.yaml" "$out/zone.yaml"
# On kind the installer stops after its eight releases, before the telemetry releases, whose client
# certificate this cluster does not hold; the slice needs none of them. The guard, a later step of
# the plan, is installed by name once what it depends on answers (group 6).
install_zone "$out/install-zone.log" || true
# The eight releases, by name and as Helm has them; the installer's own line for the last of them,
# whatever number that step has in its plan.
deployed=$(helm list -A -o json 2>/dev/null | jq -r '[.[] | select(.status == "deployed") | .name] | join(" ")' 2>/dev/null || true)
absent=""
for name in ztd spire-crds spire istio-base istiod istio-cni zone-policy ztd-openbao; do
  case " $deployed " in *" $name "*) ;; *) absent="$absent $name" ;; esac
done
if [ -z "$absent" ] && grep -Eq '^step [0-9]+/[0-9]+: ztd-openbao deployed' "$out/install-zone.log" \
   && [ "$(k -n istio-system get peerauthentication default -o jsonpath='{.spec.mtls.mode}' 2>/dev/null)" = STRICT ] \
   && [ "$(k -n istio-system get authorizationpolicy default-deny -o json 2>/dev/null | jq -r '[(.spec.action // "ALLOW"), ((.spec.rules // []) | length)] | join(" ")')" = "ALLOW 0" ]; then
  pass "1a the installer's eight releases are deployed, as Helm lists them (ztd, spire-crds, spire, istio-base, istiod, istio-cni, zone-policy, ztd-openbao; the zone file's trust domain is $td), with istio-system's PeerAuthentication default STRICT and its AuthorizationPolicy default-deny an ALLOW without a rule"
else
  fail "1a the zone did not install (releases not deployed:${absent:- none}), or its STRICT mode or default deny is missing:"; tail -6 "$out/install-zone.log" | sed 's/^/      /' || true
  exit 1
fi
keys=$(k -n "$mgmt" get secret ztd-openbao-bootstrap -o json | jq -r '.data | keys | join(",")')
state=$(k -n "$mgmt" get secret ztd-openbao-bootstrap -o jsonpath='{.data.state}' | base64 -d)
# Every attempt's log: a second pod of the Job finds the keys the first one created.
k -n "$mgmt" logs -l app.kubernetes.io/name=ztd-openbao-bootstrap -c bootstrap --tail=-1 > "$out/openbao-bootstrap.log" 2>/dev/null || true
missing=""
for line in "Kubernetes auth role ztd-connector" "Kubernetes auth role ztd-token-store" "signing key connector-at created" \
            "signing key ztd-token-store created" "root token revoked and removed"; do
  grep -Fq "$line" "$out/openbao-bootstrap.log" || missing="$missing [$line]"
done
if [ "$state" = configured ] && [ "$keys" = "kubernetes-auth,state,unseal-key,verify-token" ] && [ -z "$missing" ]; then
  pass "1b OpenBao is bootstrapped with Kubernetes auth on this new cluster: the bootstrap Job's log names the roles ztd-connector and ztd-token-store written, the signing keys connector-at and ztd-token-store created, and the root token revoked and removed; the bootstrap Secret is in state configured and its keys are kubernetes-auth, state, unseal-key and verify-token: no root-token"
else
  fail "1b bootstrap: state '$state', Secret keys '$keys', log lines missing:${missing:- none}"
fi
if [ -n "${TOKEN_PATH_ZONE_EXTRA:-}" ]; then
  # The zone file may name service tokens (openbaoServiceTokens): those, and no other, are issued.
  issued=$(k -n "$mgmt" get secret -l ztd.facis.io/service-token -o json | jq -r '[.items[].metadata.name] | sort | join(" ")') || issued=failed
  named=$(python3 -I -c 'import sys, yaml; d = yaml.safe_load(open(sys.argv[1])) or {}; print(" ".join(sorted("ztd-openbao-" + t["name"] for t in (d.get("openbaoServiceTokens") or []))))' "$work/zone.yaml")
  delegates=$(k get clusterrolebinding -o json | jq -r '[.items[] | select(.roleRef.name == "system:auth-delegator") | .subjects[]? | (.namespace // "") + "/" + .name] | join(" ")')
  if [ "$issued" = "$named" ] && [ "$delegates" = "$mgmt/ztd-openbao" ]; then
    pass "1c the Secrets of $mgmt that carry the label ztd.facis.io/service-token are exactly those of the zone file's openbaoServiceTokens (${named:-none}), and over every ClusterRoleBinding system:auth-delegator is bound to $mgmt/ztd-openbao alone"
  else
    fail "1c service-token Secrets in $mgmt: '$issued', the zone file names '$named'; system:auth-delegator bound to: '$delegates'"
  fi
else
  tokens=$(k -n "$mgmt" get secret -l ztd.facis.io/service-token -o name | wc -l | tr -d ' ') || tokens=failed
  delegates=$(k get clusterrolebinding -o json | jq -r '[.items[] | select(.roleRef.name == "system:auth-delegator") | .subjects[]? | (.namespace // "") + "/" + .name] | join(" ")')
  if [ "$tokens" = 0 ] && [ "$delegates" = "$mgmt/ztd-openbao" ]; then
    pass "1c the bootstrap issued no service token (no Secret of $mgmt carries the label ztd.facis.io/service-token), and over every ClusterRoleBinding system:auth-delegator is bound to $mgmt/ztd-openbao alone"
  else
    fail "1c $tokens service-token Secret(s) in $mgmt; system:auth-delegator bound to: '$delegates'"
  fi
fi

# ---------------------------------------------------------------- rehearsal switch
# TOKEN_PATH_STOP_AFTER_ZONE (set, and not 0): the proof stops here and leaves the zone as a real one
# is found before scripts/install-token-path/install.sh: the installer's eight releases, OpenBao
# bootstrapped with the two roles, and the guard deployed and not yet ready (installed here without
# waiting: what it depends on is not there). The cluster and the registry are kept. --out then holds
# what that script takes (and a verdict.txt that says "NOT A PROOF RUN"): values/ with the five values files of the slice, written from this
# script's own text (every `cat > "$values/ztd-<release>.yaml" <<EOF` below, to its EOF, evaluated
# here, so they are the files the proof writes), values/slice.json (the roles, scopes and routes of
# the proof, which no values file holds) and cluster-uid.txt. Without the variable nothing here runs.
if [ -n "${TOKEN_PATH_STOP_AFTER_ZONE:-}" ] && [ "$TOKEN_PATH_STOP_AFTER_ZONE" != 0 ]; then
  eval "$(awk '/^cat > "\$values\/ztd-[a-z-]+\.yaml" <<EOF$/ { p = 1 } p { print } p && /^EOF$/ { p = 0 }' "$root/scripts/verify-token-path-zone/verify.sh")"
  for name in ztd-postgres ztd-connector ztd-token-store ztd-resource ztd-participant; do keep_values "$name"; done
  jq -n --arg zone "zone-$zone" '{peer_zone: $zone,
    store: {signing_key: "ztd-token-store", kv_prefix: "ztd/token-store/upstream", outcome_key: "issuer-private.pem", validity_seconds: 90},
    scope_map: [{role: "viewer", scopes: ["report:summary"]}],
    routes: [{name: "report-summary", tenant: "report-summary", role: "viewer", scope: "report:summary", client_name: "store-route", client_secret_key: "client-secret"}],
    participant: {client_name: "participant", scope: "report:summary"}}' > "$out/values/slice.json"
  chmod 644 "$out/values/slice.json"
  ZONE_VALUES="$work/zone.yaml" RENDER_DIR="$work/render" scripts/install-zone/install.sh render ztd-guard > "$out/install-guard.log" 2>&1
  helm upgrade --install ztd-guard deployment/helm/guard -n "$ns" -f "$work/render/ztd-guard.values.yaml" >> "$out/install-guard.log" 2>&1
  k get namespace kube-system -o jsonpath='{.metadata.uid}' > "$out/cluster-uid.txt"
  keep=true
  rehearsal=true   # finish writes verdict.txt as "NOT A PROOF RUN"
  say "# stopped after group 1 (TOKEN_PATH_STOP_AFTER_ZONE): not a run of the proof. The zone is left for scripts/install-token-path/install.sh --values $out/values, context kind-$cluster, EXPECTED_CLUSTER_UID=$(cat "$out/cluster-uid.txt")"
  exit 0
fi

# The operator's pod: the one identity that registers clients at the connector and asks the
# Participant for a request. On a real zone it is the operator's registration Job.
{ printf 'apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: operator}\nautomountServiceAccountToken: false\n---\n'; probe_pod operator operator operator; } > "$work/operator.yaml"
for try in 1 2 3 4 5; do
  if k -n "$ns" apply -f "$work/operator.yaml" >/dev/null 2>"$work/apply.err"; then break; fi
  [ "$try" = 5 ] && { cat "$work/apply.err" >&2; exit 1; }
  sleep 15
done
k -n "$ns" wait --for=condition=Ready pod/operator --timeout=300s >/dev/null

# ---------------------------------------------------------------- 2 database
step "2 database: ztd-postgres from deployment/helm/ztd-postgres"
pg_issuer=$(hex 24); pg_requester=$(hex 24)
hex 24 > "$secret/pg-password"
cat > "$secret/init.sql" <<EOF
CREATE ROLE issuer LOGIN PASSWORD '$pg_issuer';
CREATE DATABASE issuer OWNER issuer;
CREATE ROLE requester LOGIN PASSWORD '$pg_requester';
CREATE DATABASE requester OWNER requester;
EOF
k -n "$ns" create secret generic ztd-postgres-init --from-file=password="$secret/pg-password" --from-file=init.sql="$secret/init.sql" >/dev/null
printf 'postgres://issuer:%s@ztd-postgres:5432/issuer?sslmode=disable' "$pg_issuer" > "$secret/issuer-url"
printf 'postgres://requester:%s@ztd-postgres:5432/requester?sslmode=disable' "$pg_requester" > "$secret/requester-url"
k -n "$ns" create secret generic ztd-issuer-db --from-file=url="$secret/issuer-url" >/dev/null
k -n "$ns" create secret generic ztd-requester-db --from-file=url="$secret/requester-url" >/dev/null
# The callers name the four accounts that open a connection: the two services and the two schema
# Jobs. The Jobs are pre-install hooks, which run before their own release's rules exist, so the
# database's rule must already admit them (the token store's database.mesh rule comes too late for
# its first migration).
cat > "$values/ztd-postgres.yaml" <<EOF
# ztd-postgres (deployment/helm/ztd-postgres) in the data plane. Before the install: the Secret
# ztd-postgres-init (keys password and init.sql, which creates the roles and databases issuer and
# requester).
image: {repository: $reg/postgres-runtime, digest: "$(digest postgres-runtime)"}
init:
  existingSecret: ztd-postgres-init
storage:
  size: 2Gi
  storageClass: $storage_class   # zone fact zone.storageClass
podAnnotations: $native
networkPolicy:
  ingressFrom:
    - podSelector: {matchLabels: {app.kubernetes.io/name: ztd-connector}}
    - podSelector: {matchLabels: {app.kubernetes.io/name: ztd-connector-schema}}
    # the token store's schema Job carries the store's name label, under its own account
    - podSelector: {matchLabels: {app.kubernetes.io/name: ztd-token-store}}
trustDomain: $td
callers:
  - {namespace: $ns, name: ztd-connector}
  - {namespace: $ns, name: ztd-connector-schema}
  - {namespace: $ns, name: ztd-token-store}
  - {namespace: $ns, name: ztd-token-store-schema}
EOF
keep_values ztd-postgres
if release ztd-postgres ztd-postgres install-postgres.log; then pg_installed=yes; else pg_installed=no; fi
sidecars=$(k -n "$ns" get pod -l app.kubernetes.io/name=ztd-postgres -o json 2>/dev/null | jq -r '[.items[0].spec.initContainers[]? | select(.name == "istio-proxy" and .restartPolicy == "Always")] | length' 2>/dev/null || true)
# The claim the pod's data volume names, as the cluster holds it.
claim=$(k -n "$ns" get pod -l app.kubernetes.io/name=ztd-postgres -o json 2>/dev/null | jq -r '[.items[0].spec.volumes[]? | select(.name == "data") | .persistentVolumeClaim.claimName] | first // empty' 2>/dev/null || true)
claim_facts=$(k -n "$ns" get pvc "${claim:-none}" -o json 2>/dev/null | jq -r '(.spec.storageClassName // "none") + " " + (.status.phase // "none")' 2>/dev/null || true)
if [ "$pg_installed" = yes ] && [ "$sidecars" = 1 ] && [ "$claim_facts" = "$storage_class Bound" ]; then
  pass "2a ztd-postgres is ready from its chart, its pod with the mesh proxy as a native sidecar and its data volume the claim $claim, Bound on storage class $storage_class"
else
  fail "2a ztd-postgres: install $pg_installed, native sidecars '${sidecars:-unread}', claim '${claim:-none}' ('${claim_facts:-unread}', wanted '$storage_class Bound'):"; tail -5 "$out/install-postgres.log" | sed 's/^/      /' || true; k -n "$ns" get pods | sed 's/^/      /' || true
fi
owners=$(pg postgres "SELECT datname || ':' || pg_get_userbyid(datdba) FROM pg_database WHERE datname IN ('issuer', 'requester') ORDER BY 1" | tr '\n' ' ' || true)
if [ "$owners" = "issuer:issuer requester:requester " ]; then
  pass "2b init.sql was applied: the databases issuer and requester exist, each owned by its role"
else
  fail "2b databases and owners: '$owners'"
fi

# ---------------------------------------------------------------- 3 connector
step "3 connector: its own schema Job, Kubernetes auth to OpenBao"
ec_key "$secret/issuer-private.pem"
openssl ec -in "$secret/issuer-private.pem" -pubout -out "$work/issuer.pem" 2>/dev/null
xy=$(ec_xy "$secret/issuer-private.pem")
jq -n --arg iss "$vp_issuer" --arg kid "$vp_kid" --arg x "${xy% *}" --arg y "${xy#* }" \
  '{($iss): {keys: [{kty: "EC", crv: "P-256", x: $x, y: $y, kid: $kid}]}}' > "$work/trusted-issuers.json"
jq -n '[{role: "viewer", scopes: ["report:summary"]}]' > "$work/scope-map.json"
k -n "$ns" create configmap ztd-connector-verification --from-file="$work/trusted-issuers.json" --from-file="$work/scope-map.json" >/dev/null
hex 32 > "$secret/token-hmac"; hex 32 > "$secret/registration-hmac"; hex 32 > "$secret/registrar-secret"
# No openbao-token key: with openbao.auth.method kubernetes the chart mounts none.
k -n "$ns" create secret generic ztd-connector-credentials --from-file=token-hmac="$secret/token-hmac" \
  --from-file=registration-hmac="$secret/registration-hmac" --from-file=registrar-secret="$secret/registrar-secret" >/dev/null
# TODO(chart): oauth.exclusiveAudiences stays empty. The chart configures one registrar, which is a
# stored client: with both audiences exclusive and both in oauth.registrarAudiences, /readyz answers
# exclusive_audience_conflict (services/connector/server.go, checkAudienceIsolation), and with one
# audience the registrar cannot register the other role's client. The guarded example
# (ci/guarded-connector-values.yaml) therefore provisions Participants only and leaves the store's
# registrar to a provisioning the chart does not have. Decide before a zone turns the option on.
cat > "$values/ztd-connector.yaml" <<EOF
# ztd-connector (deployment/helm/connector) in the data plane. Before the install: the Secrets
# ztd-issuer-db (key url) and ztd-connector-credentials (keys token-hmac, registration-hmac,
# registrar-secret; no OpenBao token), the ConfigMap ztd-connector-verification (trusted-issuers.json,
# scope-map.json), and in OpenBao the role ztd-connector and the key connector-at (the zone file's
# openbaoKubernetesAuth).
image: {repository: $reg/connector, digest: "$(digest connector)"}
zone: $zone
database:
  existingSecret: ztd-issuer-db
  secretKey: url
# The issuer schema, applied by the chart's own hook Job from the token-store image of the same build.
schema:
  enabled: true
  image: {repository: $reg/token-store, digest: "$(digest token-store)"}
  egress:
    - to: [{podSelector: {matchLabels: {app.kubernetes.io/name: ztd-postgres}}}]
      ports: [{port: 5432, protocol: TCP}]
    - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: istio-system}}, podSelector: {matchLabels: {app: istiod}}}]
      ports: [{port: 15012, protocol: TCP}]
credentials:
  existingSecret: ztd-connector-credentials
openbao:
  address: $bao_url
  signingKey: connector-at
  signingKeyVersion: 1
  auth:
    method: kubernetes
    role: ztd-connector
oauth:
  issuer: $issuer
  registrationEndpoint: $register_url
  registrarID: $registrar
  # One registrar provisions both roles: the Participant's client (the guard's audience) and the
  # token store's route client (the resource's audience).
  registrarAudiences: [$register_url, $inbound, $upstream]
  registrarDelegableScopes: [report:summary]
verifiedPresentation:
  existingConfigMap: ztd-connector-verification
trustDomain: $td
callers:
  oauth:
    - {namespace: $ns, name: ztd-participant}
    - {namespace: $ns, name: ztd-token-store}
    - {namespace: $ns, name: operator}        # the operator's registration pod
  keySet:
    - {namespace: $ns, name: ztd-guard}
    - {namespace: $ns, name: ztd-protected-resource}
podAnnotations: $native
networkPolicy:
  ingressFrom:
    - podSelector: {matchLabels: {app.kubernetes.io/name: ztd-participant}}
    - podSelector: {matchLabels: {app.kubernetes.io/name: ztd-token-store}}
    - podSelector: {matchLabels: {app.kubernetes.io/name: ztd-guard}}
    - podSelector: {matchLabels: {app.kubernetes.io/name: ztd-protected-resource}}
    - podSelector: {matchLabels: {app.kubernetes.io/name: operator}}
  egress:
    - to: [{podSelector: {matchLabels: {app.kubernetes.io/name: ztd-postgres}}}]
      ports: [{port: 5432, protocol: TCP}]
    - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: $mgmt}}, podSelector: {matchLabels: {app.kubernetes.io/name: openbao, component: server}}}]
      ports: [{port: 8200, protocol: TCP}]
    - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: istio-system}}, podSelector: {matchLabels: {app: istiod}}}]
      ports: [{port: 15012, protocol: TCP}]
EOF
keep_values ztd-connector
if release ztd-connector connector install-connector.log; then connector_installed=yes; else connector_installed=no; fi
# The hook Job is deleted once it succeeded (hook-delete-policy before-hook-creation,hook-succeeded):
# its account is read from the release, its success from the install having completed, and what it
# applied from the database.
job=$(job_facts ztd-connector ztd-connector-migrate)
issuer_schema=$(pg issuer "SELECT coalesce(max(version), 0) FROM schema_migrations" || true)
if [ "$connector_installed" = yes ] && [ "$job" = "ztd-connector-schema 1" ] && [ "${issuer_schema:-0}" -ge 1 ] 2>/dev/null; then
  pass "3a the connector is installed from its chart and its Deployment is ready: the release ran its pre-install hook Job ztd-connector-migrate under its own account ztd-connector-schema (read from the release; the Job is deleted once it succeeded, and the install completes only after it), and the database issuer is at schema version $issuer_schema"
else
  fail "3a connector: install $connector_installed, Job ztd-connector-migrate '${job:-not found}' (wanted 'ztd-connector-schema 1'), schema version of issuer '${issuer_schema:-unread}':"; tail -5 "$out/install-connector.log" | sed 's/^/      /' || true
  k -n "$ns" logs deploy/ztd-connector -c connector --tail=5 2>/dev/null | cut -c1-240 | sed 's/^/      /' || true
fi
connector_pod=$(pod_of ztd-connector)
readyz "$connector_pod" connector > "$out/connector-readyz.json"
ready=$(k -n "$ns" get deploy ztd-connector -o jsonpath='{.status.readyReplicas}' 2>/dev/null || true)
checks=$(jq -r '[.ready, .checks.postgres, .checks.openbao, .checks.signing_key, .checks.registrar] | map(tostring) | join(" ")' "$out/connector-readyz.json" 2>/dev/null || true)
probe=$(k -n "$ns" get deploy ztd-connector -o json 2>/dev/null | jq -r '[.spec.template.spec.containers[] | select(.name == "connector") | .readinessProbe.httpGet.path] | join(",")' 2>/dev/null || true)
if [ "$checks" = "true ok ok ok ok" ]; then
  pass "3b the connector's /readyz answers ready, with the checks postgres ok (reachable, its schema not behind the build's: services/connector/server.go), openbao ok, signing_key ok and registrar ok"
elif [ -z "$checks" ] && [ "${ready:-0}" = 1 ] && [ "$probe" = /readyz ]; then
  pass "3b the connector's Deployment has 1 ready replica and its container's readiness probe is GET /readyz; the body could not be read through the API server's pod proxy, so its four checks are not shown here"
else
  fail "3b connector readiness: /readyz '$checks', ready replicas '${ready:-0}', readiness probe '${probe:-unread}'"
fi
connector_facts=$(workload_facts ztd-connector CONNECTOR)
held=$(secret_keys ztd-connector-credentials)
if [ "$connector_facts" = '{"role":"ztd-connector","jwt_file":"/var/run/secrets/openbao/token","token_env":"","volumes":"credentials:secret,openbao-sa-token:projected,verification:configMap","mounted":"registrar-secret,registration-hmac,token-hmac","sa_tokens":"openbao-sa-token openbao token","projected_other":0,"sa_mounts":"connector /var/run/secrets/openbao","secrets":"ztd-connector-credentials,ztd-issuer-db","automount":false}' ] \
   && [ "$held" = "registrar-secret,registration-hmac,token-hmac" ]; then
  pass "3c the connector's pod template logs in with Kubernetes auth: role ztd-connector, its JWT file the template's one service-account token source, projected for the audience openbao and mounted by the container connector alone, with the API token not mounted (automountServiceAccountToken false); its volumes are credentials (a Secret: the two HMAC secrets and the registrar's), openbao-sa-token and verification (a ConfigMap), and no other; no container has a variable named like an OpenBao token; the Secrets it references are ztd-connector-credentials and ztd-issuer-db, and the keys of ztd-connector-credentials are those three: no OpenBao token"
else
  fail "3c connector pod template: ${connector_facts:-unread}; Secret keys '$held'"
fi

# ---------------------------------------------------------------- 4 clients
step "4 clients: the store's route and the Participant, registered by the registrar"
ec_key "$secret/registrar.pem"
# The registrar's password and, below, its token reach curl in a configuration file on its standard
# input (ccurl), not as arguments.
printf 'user = "%s:%s"\n' "$registrar" "$(cat "$secret/registrar-secret")" > "$secret/registrar.curl"
registrar_token() {
  local code
  code=$(curl_config="$secret/registrar.curl" dpop_call "$secret/registrar.pem" POST "$token_url" "" "$secret/registrar.http" \
    --data-urlencode grant_type=client_credentials --data-urlencode scope=connector:client_registration \
    --data-urlencode "audience=$register_url $inbound $upstream")
  [ "$code" = 200 ]
}
# The operator's sidecar can learn of the connector a moment after its rollout.
wait_until 60 registrar_token || true
registration_token=$(body_of "$secret/registrar.http" | jq -r '.access_token // empty' 2>/dev/null || true)
printf 'header = "Authorization: DPoP %s"\n' "$registration_token" > "$secret/register.curl"
# What the answer says of the token's binding: its token_type, and, when the token is a JWT, its
# cnf.jkt, which a DPoP-bound token carries and which must be the thumbprint of the registrar's key.
token_type=$(body_of "$secret/registrar.http" | jq -r '.token_type // empty' 2>/dev/null || true)
token_jkt=$(body_of "$secret/registrar.http" | jq -r '(.access_token // "") | split(".") | if length == 3 then (.[1] | gsub("-"; "+") | gsub("_"; "/")
  | . + (("=" * ((4 - length % 4) % 4)) // "") | @base64d | fromjson | .cnf.jkt // "") else "" end' 2>/dev/null || true)
registrar_jkt=$(jkt_of "$secret/registrar.pem")
if [ -z "$token_jkt" ]; then
  binding="a registration token with its DPoP proof (token_type ${token_type:-not stated}; the token is not a JWT this script reads, so its cnf is not shown)"
elif [ "$token_jkt" = "$registrar_jkt" ]; then
  binding="a registration token bound to its DPoP key (token_type ${token_type:-not stated}; cnf.jkt is the thumbprint of the registrar's key)"
else
  binding=""
fi
# register NAME SCOPE AUDIENCE: one client; prints "id secret", nothing when refused.
register() {
  local code
  code=$(curl_config="$secret/register.curl" dpop_call "$secret/registrar.pem" POST "$register_url" "$(ath_of "$registration_token")" "$secret/register-$1.http" \
    -H 'Content-Type: application/json' --data-binary \
    "$(jq -nc --arg n "$1" --arg s "$2" --arg a "$3" '{client_name: $n, grant_types: ["urn:facis:params:oauth:grant-type:verified-presentation"],
      token_endpoint_auth_method: "client_secret_basic", scope: $s, dpop_bound_access_tokens: true, audience: [$a]}')")
  [ "$code" = 201 ] || { echo "registration $1: HTTP $code" >&2; return 0; }
  body_of "$secret/register-$1.http" | jq -r '.client_id + " " + .client_secret'
}
# audience_note NAME AUDIENCE: what the registration answer says of the client's audience: nothing
# (then the audience is the request's), that audience, or another one ("differs").
audience_note() {
  local got
  got=$(body_of "$secret/register-$1.http" 2>/dev/null | jq -r '.audience // [] | if type == "array" then join(" ") else tostring end' 2>/dev/null || true)
  if [ -z "$got" ]; then echo "asked in the request; the answer names no audience"
  elif [ "$got" = "$2" ]; then echo "the audience the answer names"
  else echo differs; fi
}
route_id=""; route_secret=""; participant_id=""; participant_secret=""
if [ -n "$registration_token" ]; then
  read -r route_id route_secret < <(register store-route report:summary "$upstream") || true
  read -r participant_id participant_secret < <(register participant report:summary "$inbound") || true
fi
route_audience=$(audience_note store-route "$upstream"); participant_audience=$(audience_note participant "$inbound")
if [ -n "$route_secret" ] && [ -n "$participant_secret" ] && [ -n "$binding" ] && [ "$route_audience" != differs ] && [ "$participant_audience" != differs ]; then
  pass "4a the registrar $registrar obtained $binding and registered two clients, each answered 201 with an id and a secret: the store's route $route_id for $upstream ($route_audience) and the Participant $participant_id for $inbound ($participant_audience)"
else
  fail "4a registration: registrar token $([ -n "$registration_token" ] && echo issued || echo "refused ($(sed -n 1p "$secret/registrar.http" 2>/dev/null | tr -d '\r'))"), its cnf.jkt $([ -n "$binding" ] && echo acceptable || echo "not the registrar key's thumbprint"), route client '${route_id:-none}' (audience: $route_audience), Participant client '${participant_id:-none}' (audience: $participant_audience)"
fi

# ---------------------------------------------------------------- 5 token store
step "5 token store: runtime mode, Kubernetes auth, keys ensure with the store's role"
printf '%s' "$route_secret" > "$secret/client-secret"
# No openbao-token key here either.
k -n "$ns" create secret generic ztd-token-store-credentials --from-file=client-secret="$secret/client-secret" \
  --from-file=issuer-private.pem="$secret/issuer-private.pem" >/dev/null
jq -n --arg iss "$vp_issuer" --arg kid "$vp_kid" --arg aud "$upstream" --arg url "$connector_url" --arg cid "$route_id" \
  --arg guard "$guard_id" --arg prefix "$published/demo" --arg peer "zone-$zone" '{signing_key: "ztd-token-store", kv_prefix: "ztd/token-store/upstream",
  trusted_issuers: [{issuer: $iss, kid: $kid, public_key_file: "/etc/token-store/issuer.pem"}],
  routes: [{name: "report-summary", peer_zone: $peer, audience: $aud, tenant: "report-summary", connector_url: $url, client_id: $cid,
    client_secret_file: "/var/run/token-store/credentials/client-secret", callers: [$guard], methods: ["POST"], target_prefix: $prefix,
    fixture_outcomes: {issuer: $iss, kid: $kid, private_key_file: "/var/run/token-store/credentials/issuer-private.pem", role: "viewer", validity_seconds: 90}}]}' \
  > "$work/acquisition.json"
k -n "$ns" create configmap ztd-token-store-acquisition --from-file="$work/acquisition.json" --from-file=issuer.pem="$work/issuer.pem" >/dev/null
cp "$work/acquisition.json" "$out/acquisition.json"
# runtime.callers renders ztd-token-store-callers: the guard on POST /internal/substitute and
# /internal/replay-check of 8080, and on GET /readyz there, which its own readiness asks
# (services/guard/prober.go, checkStore). Case 5a reads the rule from the cluster; case 6b shows the
# guard turning ready under the zone's mesh default deny.
cat > "$values/ztd-token-store.yaml" <<EOF
# ztd-token-store (deployment/helm/token-store) in the data plane. Before the install: the Secrets
# ztd-requester-db (key url) and ztd-token-store-credentials (the route client's secret and the
# outcome signer's key; no OpenBao token), the ConfigMap ztd-token-store-acquisition
# (acquisition.json, issuer.pem), and in OpenBao the role ztd-token-store and the key ztd-token-store
# (the zone file's openbaoKubernetesAuth).
image: {repository: $reg/token-store, digest: "$(digest token-store)"}
database:
  existingSecret: ztd-requester-db
  secretKey: url
  # The meshed database: the rule ztd-token-store-database for the store's two accounts.
  mesh:
    selector: {app.kubernetes.io/name: ztd-postgres}
    port: 5432
openbao:
  address: $bao_url
  auth:
    method: kubernetes
    role: ztd-token-store
runtime:
  enabled: true
  existingConfigMap: ztd-token-store-acquisition
  credentialsSecret: ztd-token-store-credentials
  # Only these keys of the Secret are mounted.
  credentialKeys: [client-secret, issuer-private.pem]
  replayCallers: ["$guard_id"]
  callers:
    - {namespace: $ns, name: ztd-guard}
trustDomain: $td
networkPolicy:
  enabled: true
  ingressFrom:
    - podSelector: {matchLabels: {app.kubernetes.io/name: ztd-guard}}
  schemaEgress:
    - to: [{podSelector: {matchLabels: {app.kubernetes.io/name: ztd-postgres}}}]
      ports: [{port: 5432, protocol: TCP}]
  egress:
    - to: [{podSelector: {matchLabels: {app.kubernetes.io/name: ztd-postgres}}}]
      ports: [{port: 5432, protocol: TCP}]
    - to: [{podSelector: {matchLabels: {app.kubernetes.io/name: ztd-connector}}}]
      ports: [{port: 8080, protocol: TCP}]
    - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: $mgmt}}, podSelector: {matchLabels: {app.kubernetes.io/name: openbao, component: server}}}]
      ports: [{port: 8200, protocol: TCP}]
    - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: istio-system}}, podSelector: {matchLabels: {app: istiod}}}]
      ports: [{port: 15012, protocol: TCP}]
EOF
keep_values ztd-token-store
if release ztd-token-store token-store install-token-store.log; then store_installed=yes; else store_installed=no; fi
store_pod=$(pod_of ztd-token-store)
readyz "$store_pod" server > "$out/token-store-readyz.json"
job=$(job_facts ztd-token-store ztd-token-store-migrate)
requester_schema=$(pg requester "SELECT coalesce(max(version), 0) FROM schema_migrations" || true)
store_facts=$(workload_facts ztd-token-store TOKEN_STORE)
replay_callers=$(k -n "$ns" get deploy ztd-token-store -o json 2>/dev/null | jq -r '[.spec.template.spec.containers[] | (.env // [])[] | select(.name == "TOKEN_STORE_REPLAY_CALLERS") | .value] | join(";")' 2>/dev/null || true)
# The mesh rule as the cluster holds it, in one shape: every source and every operation of every
# rule, with any member this shape does not name listed under "other".
callers_rule=$(k -n "$ns" get authorizationpolicy ztd-token-store-callers -o json 2>/dev/null | jq -cS '{action: (.spec.action // "ALLOW"), rules: [.spec.rules[] | {
  from: [.from[].source | {principals: ((.principals // []) | sort), other: (del(.principals) | keys)}],
  to: ([.to[].operation | {methods: ((.methods // []) | sort), paths: ((.paths // []) | sort), ports: ((.ports // []) | sort), other: (del(.methods, .paths, .ports) | keys)}] | sort_by(.methods)),
  other: (del(.from, .to) | keys)}]}' 2>/dev/null || true)
callers_want=$(jq -ncS --arg g "${guard_id#spiffe://}" '{action: "ALLOW", rules: [{from: [{principals: [$g], other: []}],
  to: [{methods: ["GET"], paths: ["/readyz"], ports: ["8080"], other: []}, {methods: ["POST"], paths: ["/internal/replay-check", "/internal/substitute"], ports: ["8080"], other: []}], other: []}]}')
if [ "$store_installed" = yes ] && [ "$job" = "ztd-token-store-schema 1" ] && [ "${requester_schema:-0}" -ge 1 ] 2>/dev/null \
   && [ "$store_facts" = '{"role":"ztd-token-store","jwt_file":"/var/run/secrets/openbao/token","token_env":"","volumes":"acquisition:configMap,credentials:secret,openbao-sa-token:projected","mounted":"client-secret,issuer-private.pem","sa_tokens":"openbao-sa-token openbao token","projected_other":0,"sa_mounts":"server /var/run/secrets/openbao","secrets":"ztd-requester-db,ztd-token-store-credentials","automount":false}' ] \
   && [ "$replay_callers" = "$guard_id" ] && [ "$callers_rule" = "$callers_want" ]; then
  pass "5a the token store is ready in runtime mode from its chart: the release ran its pre-install hook Job ztd-token-store-migrate under its own account ztd-token-store-schema (read from the release; deleted once it succeeded) and the database requester is at schema version $requester_schema; its pod template logs in with Kubernetes auth (role ztd-token-store, its JWT file the template's one service-account token source, projected for the audience openbao and mounted by the container server alone, the API token not mounted, no variable named like an OpenBao token); its volumes are acquisition (a ConfigMap), credentials (a Secret: the route client's secret and the outcome key, no other key) and openbao-sa-token, and no other; its replay callers are $guard_id alone, and the mesh rule ztd-token-store-callers, as the cluster holds it, admits that identity alone, on POST /internal/substitute and /internal/replay-check and GET /readyz of port 8080 (the checks of its /readyz: $(jq -c '.checks // {}' "$out/token-store-readyz.json" 2>/dev/null || true))"
else
  fail "5a token store: install $store_installed, Job ztd-token-store-migrate '${job:-not found}' (wanted 'ztd-token-store-schema 1'), schema version of requester '${requester_schema:-unread}', pod template ${store_facts:-unread}, replay callers '$replay_callers', rule ztd-token-store-callers ${callers_rule:-unread}"; tail -5 "$out/install-token-store.log" | sed 's/^/      /' || true
  k -n "$ns" logs deploy/ztd-token-store -c server --tail=5 2>/dev/null | cut -c1-240 | sed 's/^/      /' || true
fi
# keys ensure with the store's role. The bootstrap created the key; the role may read it and sign
# with it, never create or rotate it. What the database holds for the key before the command says
# whether the service registered it at its start.
registered=$(pg requester "SELECT key_ref || ' ' || state FROM signing_key ORDER BY 1" | tr '\n' ';' || true)
# TODO(token-store): the operator commands take a token file only (services/token-store/acquire.go,
# parseAcquire and openStore; docs/secrets.md, "keep the token file"): `keys ensure` cannot log in
# with Kubernetes auth itself. The pod below therefore logs in first, in an init container, with the
# store's own projected token for the audience openbao, and hands the short-lived token of the role
# ztd-token-store to the command in a memory volume of the pod. No token is issued by an
# administrator, stored in a Secret or printed.
k -n "$ns" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: keys-ensure
  labels: {app.kubernetes.io/name: ztd-token-store, app.kubernetes.io/component: server, spiffe.io/spire-managed-identity: "true"}
  annotations: $native
spec:
  restartPolicy: Never
  serviceAccountName: ztd-token-store
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, fsGroup: 65532, seccompProfile: {type: RuntimeDefault}}
  initContainers:
    - name: login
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
          [ "\$code" = 200 ] || { rm -f /run/openbao/answer; echo "Kubernetes auth login: HTTP \$code"; exit 1; }
          tr -d '\n' < /run/openbao/answer | sed -n 's/.*"client_token": *"\([^"]*\)".*/\1/p' > /run/openbao/token
          rm -f /run/openbao/answer
          [ -s /run/openbao/token ] || { echo "Kubernetes auth login: no token in the answer"; exit 1; }
          echo "Kubernetes auth login: HTTP 200, role ztd-token-store"
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts:
        - {name: openbao-sa-token, mountPath: /var/run/secrets/openbao, readOnly: true}
        - {name: openbao-token, mountPath: /run/openbao}
  containers:
    - name: keys
      image: "$(image token-store)"
      args: [keys, ensure]
      env:
        - {name: TOKEN_STORE_DATABASE_URL, valueFrom: {secretKeyRef: {name: ztd-requester-db, key: url}}}
        - {name: TOKEN_STORE_OPENBAO_URL, value: "$bao_url"}
        - {name: TOKEN_STORE_OPENBAO_TOKEN_FILE, value: /run/openbao/token}
        - {name: TOKEN_STORE_ACQUIRE_CONFIG, value: /etc/token-store/acquisition.json}
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts:
        - {name: acquisition, mountPath: /etc/token-store, readOnly: true}
        - {name: credentials, mountPath: /var/run/token-store/credentials, readOnly: true}
        - {name: openbao-token, mountPath: /run/openbao, readOnly: true}
  volumes:
    - {name: acquisition, configMap: {name: ztd-token-store-acquisition}}
    - {name: credentials, secret: {secretName: ztd-token-store-credentials, defaultMode: 0440}}
    - {name: openbao-token, emptyDir: {medium: Memory, sizeLimit: 1Mi}}
    - name: openbao-sa-token
      projected:
        defaultMode: 0440
        sources: [{serviceAccountToken: {audience: openbao, expirationSeconds: 600, path: token}}]
EOF
phase=""
for _ in $(seq 1 90); do
  phase=$(k -n "$ns" get pod keys-ensure -o jsonpath='{.status.phase}' 2>/dev/null || true)
  case "$phase" in Succeeded|Failed) break ;; esac
  sleep 2
done
{ echo "# registered before the command: ${registered:-nothing}"; echo "# pod phase: ${phase:-none}"; echo "# login:"; k -n "$ns" logs keys-ensure -c login 2>&1 || true
  echo "# token-store keys ensure:"; k -n "$ns" logs keys-ensure -c keys 2>&1 || true; } > "$out/keys-ensure.txt"
k -n "$ns" delete pod keys-ensure --wait=false >/dev/null 2>&1 || true
answer=$(grep '^{' "$out/keys-ensure.txt" | jq -r 'select(.key_ref? != null) | .key + " " + .key_ref + " " + .state' 2>/dev/null | tail -1 || true)
if [ "$phase" = Succeeded ] && [ "$answer" = "ztd-token-store transit:ztd-token-store:v1 active" ]; then
  pass "5b token-store keys ensure succeeds with the store's role, whose policy in the zone file reads the key and signs with it and has no path to create one: in a pod under the account ztd-token-store, its init container's Kubernetes auth login for the role ztd-token-store answered 200 and handed the command its token, and the command exits 0 and answers $answer (registered before the command: ${registered:-nothing})"
else
  fail "5b token-store keys ensure with the role ztd-token-store: pod phase '${phase:-none}', registered before the command: ${registered:-nothing}; output: $(grep -v '^# registered\|^# pod phase' "$out/keys-ensure.txt" | cut -c1-300 | tr '\n' ' ')"
fi
# What either service could hold an OpenBao token in: the Secrets its pod template references, read
# again now that both run, their keys, and any key of the plane that names OpenBao.
connector_refs=$(workload_facts ztd-connector CONNECTOR | jq -r '[.secrets, .token_env, .sa_tokens] | join(" | ")' 2>/dev/null || true)
store_refs=$(workload_facts ztd-token-store TOKEN_STORE | jq -r '[.secrets, .token_env, .sa_tokens] | join(" | ")' 2>/dev/null || true)
held="$(secret_keys ztd-connector-credentials); $(secret_keys ztd-issuer-db); $(secret_keys ztd-requester-db); $(secret_keys ztd-token-store-credentials)"
holders=$(k get secret -n "$ns" -o json | jq -r '[.items[] | .metadata.name as $n | (.data // {}) | keys[] | select(test("bao|vault"; "i")) | $n + "/" + .] | join(" ")')
tokens=$(k -n "$mgmt" get secret -l ztd.facis.io/service-token -o name | wc -l | tr -d ' ') || tokens=failed
if [ "$connector_refs" = "ztd-connector-credentials,ztd-issuer-db |  | openbao-sa-token openbao token" ] \
   && [ "$store_refs" = "ztd-requester-db,ztd-token-store-credentials |  | openbao-sa-token openbao token" ] \
   && [ "$held" = "registrar-secret,registration-hmac,token-hmac; url; url; client-secret,issuer-private.pem" ] \
   && [ -z "$holders" ] && [ "$tokens" = 0 ]; then
  pass "5c with both services running, no OpenBao token was issued to or is mounted by the connector or the token store: their pod templates reference only the Secrets ztd-connector-credentials (keys registrar-secret, registration-hmac, token-hmac), ztd-issuer-db (url), ztd-requester-db (url) and ztd-token-store-credentials (client-secret, issuer-private.pem), each written by this run without an OpenBao token; no variable of theirs is named like one and their one token source is the projected service-account token for the audience openbao; no Secret of $ns has a key naming OpenBao; $mgmt holds no service-token Secret. The verify-token of ztd-openbao-bootstrap (case 1b) is OpenBao's own verification hook's, not a workload's"
else
  fail "5c connector references '$connector_refs', token store references '$store_refs', keys of their Secrets '$held', Secret keys of $ns naming OpenBao: '$holders'; service-token Secrets in $mgmt: $tokens"
fi

# ---------------------------------------------------------------- 6 chain
step "6 chain: the protected resource, the guard and the Participant"
cat > "$values/ztd-resource.yaml" <<EOF
# ztd-resource (deployment/helm/application-service): the protected resource in token mode, serving
# the sample data. Its callers are the guard chart's (ztd-protected-resource-caller: the guard alone),
# so none is declared here.
name: ztd-protected-resource
image: {repository: $reg/protected-resource, digest: "$(digest protected-resource)"}
serviceAccount: {create: true, name: ztd-protected-resource}
identity: {spireManagedIdentity: true}
eventSource: protected-resource-$zone
ingress: {enabled: false}
podAnnotations: $native
env:
  PROTECTED_RESOURCE_MODE: token
  PROTECTED_RESOURCE_ADDRESS: ":8080"
  PROTECTED_RESOURCE_TOKEN_ISSUER: $issuer
  PROTECTED_RESOURCE_JWKS_URL: $connector_url/.well-known/jwks.json
  PROTECTED_RESOURCE_AUDIENCE: $upstream
  PROTECTED_RESOURCE_PUBLIC_BASE_URL: $published
networkPolicy:
  # No caller here: the guard chart's policy ztd-protected-resource-guard-path names the guard. Where
  # the plane has the umbrella's allow-intra-plane lane (networkPolicy.intraPlane, as on kind), every
  # pod of the plane reaches this one at the network layer all the same: what keeps the others out
  # is the mesh rule ztd-protected-resource-caller (case 8b).
  ingressFrom: []
  egress:
    - to: [{podSelector: {matchLabels: {app.kubernetes.io/name: ztd-connector}}}]
      ports: [{port: 8080, protocol: TCP}]
    - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: istio-system}}, podSelector: {matchLabels: {app: istiod}}}]
      ports: [{port: 15012, protocol: TCP}]
EOF
keep_values ztd-resource
if release ztd-resource application-service install-resource.log; then
  pass "6a the protected resource is ready from the application-service chart, its values setting token mode"
else
  fail "6a resource install:"; tail -5 "$out/install-resource.log" | sed 's/^/      /' || true
fi
# The guard, by the installer, now that the connector's key set and the token store answer: its
# readiness is its three dependencies, and the installer waits for it (a failed first install is
# rolled back).
t0=$(cluster_now)
if STEP_TIMEOUT=5m install_zone "$out/install-guard.log" ztd-guard \
   && k -n "$ns" rollout status deploy/ztd-guard deploy/ztd-policy-evaluator --timeout=60s >/dev/null 2>&1; then guard_installed=yes; else guard_installed=no; fi
# The guard's own /readyz, where the kubelet reads it, and the probe its Deployment declares.
guard_pod=$(k -n "$ns" get pods -l app.kubernetes.io/name=ztd-guard --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)
readyz "$guard_pod" guard > "$out/guard-readyz.json"
guard_ready=$(jq -c '[.ready, (.down // [] | length)]' "$out/guard-readyz.json" 2>/dev/null || true)
guard_probe=$(k -n "$ns" get deploy ztd-guard -o json 2>/dev/null | jq -r '[.spec.template.spec.containers[] | select(.name == "guard") | .readinessProbe.httpGet.path] | join(",")' 2>/dev/null || true)
if [ "$guard_installed" = yes ] && [ "$guard_ready" = "[true,0]" ]; then
  pass "6b the guard and its policy evaluator are rolled out, installed by the zone installer as release ztd-guard from the zone file's guard.values, and the guard's /readyz answers ready with no dependency down; its prober asks the policy engine, the connector's key set and the token store (services/guard/prober.go)"
elif [ "$guard_installed" = yes ] && [ -z "$guard_ready" ] && [ "$guard_probe" = /readyz ]; then
  pass "6b the guard and its policy evaluator are rolled out, installed by the zone installer as release ztd-guard from the zone file's guard.values, and the guard container's readiness probe is GET /readyz; the body could not be read through the API server's pod proxy, so its dependencies are not shown here"
else
  fail "6b guard install by the installer:"; grep -E 'FAILED|Error|not Ready|context deadline' "$out/install-guard.log" | head -4 | cut -c1-300 | sed 's/^/      /' || true
  refused=$(denials "$ns" deploy/ztd-token-store "$t0" | jq -c --arg g "$guard_id" 'select(.source == $g) | {source, authority, code, detail}' | sort | uniq -c | head -3 || true)
  [ -z "$refused" ] || { note "the token store's sidecar refused the guard meanwhile:"; printf '%s\n' "$refused" | sed 's/^/      /' | tee -a "$out/cases.md"; }
fi
# The client's secret from a file, not as an argument.
printf '%s' "$participant_secret" > "$secret/participant-secret"
jq -n --arg id "$participant_id" --rawfile s "$secret/participant-secret" '{client_id: $id, client_secret: $s}' > "$secret/credentials.json"
k -n "$ns" create secret generic ztd-participant-client --from-file=credentials.json="$secret/credentials.json" \
  --from-file=outcome-key.pem="$secret/issuer-private.pem" >/dev/null
cat > "$values/ztd-participant.yaml" <<EOF
# ztd-participant (deployment/helm/application-service): the Participant in token mode, configured
# with the connector's and the guard's addresses and nothing else. Before the install: the Secret
# ztd-participant-client (credentials.json: the client registered for the guard's audience;
# outcome-key.pem: the outcome signer's key).
name: ztd-participant
image: {repository: $reg/participant, digest: "$(digest participant)"}
port: 8085
serviceAccount: {create: true, name: ztd-participant}
identity: {spireManagedIdentity: true}
eventSource: participant-$zone
ingress: {enabled: false}
podAnnotations: $native
trustDomain: $td
callers:
  - {namespace: $ns, name: operator}          # who asks the Participant for a request
env:
  PARTICIPANT_ADAPTER_MODE: token
  PARTICIPANT_CONNECTOR_URL: $connector_url
  PARTICIPANT_RESOURCE_URL: $published
  PARTICIPANT_AUDIENCE: $inbound
  PARTICIPANT_CREDENTIALS_FILE: /var/run/client/credentials.json
  PARTICIPANT_OUTCOME_ISSUER: $vp_issuer
  PARTICIPANT_OUTCOME_KID: $vp_kid
  PARTICIPANT_OUTCOME_KEY_FILE: /var/run/client/outcome-key.pem
  PARTICIPANT_OUTCOME_ROLE: viewer
secretMounts:
  - {name: client, secretName: ztd-participant-client, mountPath: /var/run/client}
networkPolicy:
  ingressFrom:
    - podSelector: {matchLabels: {app.kubernetes.io/name: operator}}
  egress:
    - to:
        - podSelector: {matchLabels: {app.kubernetes.io/name: ztd-connector}}
        - podSelector: {matchLabels: {app.kubernetes.io/name: ztd-guard}}
      ports: [{port: 8080, protocol: TCP}]
    - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: istio-system}}, podSelector: {matchLabels: {app: istiod}}}]
      ports: [{port: 15012, protocol: TCP}]
EOF
keep_values ztd-participant
if release ztd-participant application-service install-participant.log; then
  pass "6c the Participant is ready from the application-service chart, its values setting token mode with the connector ($connector_url) and its guard ($published)"
else
  fail "6c participant install:"; tail -5 "$out/install-participant.log" | sed 's/^/      /' || true
fi
# A second pod under the Participant's account, for the two refusals of group 8.
probe_pod participant-probe ztd-participant ztd-participant | k -n "$ns" apply -f - >/dev/null 2>&1 || true
k -n "$ns" wait --for=condition=Ready pod/participant-probe --timeout=180s >/dev/null 2>&1 || note "the pod participant-probe did not become Ready"

# ---------------------------------------------------------------- 7 path
step "7 path: the Participant bootstraps and one request is served through the guard"
state() { k -n "$ns" exec operator -c curl -- curl -sS -m 10 "$participant_url/state" 2>/dev/null > "$out/participant-state.json" && [ "$(jq -r .state "$out/participant-state.json" 2>/dev/null)" = ready ]; }
if wait_until 120 state; then
  pass "7a the Participant bootstrapped by itself at the connector: $(jq -r '[.history[].state] | join(" > ")' "$out/participant-state.json")"
else
  fail "7a the Participant is not ready: $(jq -c '{state, lastErrorCode}' "$out/participant-state.json" 2>/dev/null || true)"
fi
# The receivers' counters and the node's clock before the request: group 9 reads the difference, and
# cases 7e and 7f the guard's and the store's records since then.
snapshot_before=complete
hops_snapshot "$out/hops-before.jsonl" || snapshot_before=incomplete
t7=$(cluster_now)
served_id=$(hex 16)
code=$(ccurl operator "$out/served.http" -X POST -H 'Content-Type: application/json' \
  --data "$(jq -nc --arg id "$served_id" '{requestId: $id, correlationId: $id, resource: "sample-report", action: "read"}')" "$participant_url/demo")
if [ "$code" = 200 ] && [ "$(body_of "$out/served.http" | jq -r '.mode + " " + .outcome + " " + .correlationId' 2>/dev/null)" = "token success $served_id" ] \
   && [ -n "$(body_of "$out/served.http" | jq -r '.safeData.summary.id // .safeData.report.id // empty' 2>/dev/null)" ]; then
  pass "7b served: the Participant answers the request 200 in token mode, outcome success, with the resource's data ($(body_of "$out/served.http" | jq -r .reasonCode)) under $served_id; what the request passed through is cases 7c to 7f"
else
  fail "7b served: HTTP ${code:-none} $(body_of "$out/served.http" 2>/dev/null | head -c 300)"
  k -n "$ns" logs deploy/ztd-guard -c guard --tail=3 2>/dev/null | cut -c1-300 | sed 's/^/      guard: /' || true
  k -n "$ns" logs deploy/ztd-token-store -c server --tail=3 2>/dev/null | cut -c1-300 | sed 's/^/      store: /' || true
fi
sleep 2
k -n "$ns" logs deploy/ztd-protected-resource -c ztd-protected-resource > "$out/resource.log" 2>/dev/null || true
if grep -Fq "$served_id" "$out/resource.log"; then pass "7c the resource's log holds the request id $served_id"; else fail "7c the resource has no record of $served_id"; fi
# The resource logs, for the request it completed, the client the verified token was issued to
# (services/protectedresource/server.go, identityAttrs). The Participant's token is its own client's
# and the store acquires as the route client: the client the resource saw says whose token arrived.
served_client=$(jq -rR --arg id "$served_id" 'fromjson? | select((.correlationId == $id or .requestId == $id) and .outcome == "success") | .client_id // empty' "$out/resource.log" 2>/dev/null | tail -1 || true)
if [ -n "$route_id" ] && [ "$served_client" = "$route_id" ] && [ "$served_client" != "$participant_id" ]; then
  pass "7d the resource's record of $served_id, outcome success, names the client of the token it verified: $served_client, the store's route client and not the Participant's ($participant_id): the request arrived with the token the store acquired, not with the one the Participant sent"
else
  fail "7d the resource's record of $served_id names the client '${served_client:-none}'; the store's route client is '${route_id:-none}', the Participant's '${participant_id:-none}'"
fi
# The guard writes one decision event per request, under a correlation id it mints itself
# (internal/policyhook/hook/guard.go): the event of this request is the one since t7 for the
# Participant's identity. Only the fields below are kept.
k -n "$ns" logs deploy/ztd-guard -c guard --since-time="$t7" 2>/dev/null \
  | jq -cR 'fromjson? | select(.kind == "decision") | {ts, source, correlation_id, state: .payload.state, reason_code: .payload.reason_code, caller: .payload.caller_spiffe_id, resource: .payload.resource, rule_id: .payload.rule_id}' \
  > "$out/guard-decision.jsonl" 2>/dev/null || true
decisions=$(jq -s 'length' "$out/guard-decision.jsonl" 2>/dev/null || true)
decision=$(jq -sc --arg p "spiffe://$td/ns/$ns/sa/ztd-participant" --arg r "POST $published/demo" '[.[] | select(.state == "allowed" and .caller == $p and .resource == $r)] | first // empty' "$out/guard-decision.jsonl" 2>/dev/null || true)
if [ "$decisions" = 1 ] && [ -n "$decision" ]; then
  pass "7e the guard's log holds one decision event since the request was sent ($t7): allowed, for the caller spiffe://$td/ns/$ns/sa/ztd-participant and the resource POST $published/demo, rule $(jq -r '.rule_id // "not named"' <<<"$decision"), under the guard's own correlation id $(jq -r .correlation_id <<<"$decision") (the guard mints it: the event is matched by time, caller and target, not by the request id)"
else
  fail "7e the guard's decision events since $t7: ${decisions:-unread}, wanted one, allowed, for the Participant's identity and POST $published/demo: $(head -c 600 "$out/guard-decision.jsonl" 2>/dev/null | tr '\n' ' ')"
fi
# The store ends every request with one record naming the method, the path and the status
# (services/token-store/internal/server/request.go). The guard passes it no request id, so the
# substitution of this request is the one POST /internal/substitute since t7.
k -n "$ns" logs deploy/ztd-token-store -c server --since-time="$t7" 2>/dev/null \
  | jq -cR 'fromjson? | select(.msg == "request" and .path == "/internal/substitute") | {time, method, path, status, correlation_id}' \
  > "$out/token-store-substitute.jsonl" 2>/dev/null || true
substitutions=$(jq -s 'length' "$out/token-store-substitute.jsonl" 2>/dev/null || true)
answered=$(jq -s '[.[] | select(.method == "POST" and .status == 200)] | length' "$out/token-store-substitute.jsonl" 2>/dev/null || true)
if [ "${substitutions:-0}" -ge 1 ] && [ "$answered" = "$substitutions" ]; then
  pass "7f the token store's log holds $substitutions request record(s) for /internal/substitute since the request was sent ($t7), each a POST answered 200, under the store's own correlation id(s) $(jq -r .correlation_id "$out/token-store-substitute.jsonl" | tr '\n' ' ' | sed 's/ $//') (the guard passes the store no request id: the record is matched by time and path; only the guard's identity is admitted there, case 5a)"
else
  fail "7f the token store's request records for /internal/substitute since $t7: ${substitutions:-unread}, of which POST answered 200: ${answered:-unread}; wanted at least one, and all of them"
fi

# ---------------------------------------------------------------- 8 refusals
step "8 refusals: no token at the guard, the Participant's identity at the resource"
code=$(ccurl participant-probe "$out/no-token.http" -X POST -H 'Content-Type: application/json' --data '{"resource":"sample-report","action":"read"}' "$published/demo")
reason=$(body_of "$out/no-token.http" 2>/dev/null | jq -r '.reason_code // empty' 2>/dev/null || true)
if [ "$code" = 401 ] && [ "$reason" = TOK-MISSING ]; then
  pass "8a the guard refuses a request of the Participant's identity without a token: 401 $reason"
else
  fail "8a no token at the guard: HTTP ${code:-none} ${reason:-$(body_of "$out/no-token.http" 2>/dev/null | head -c 120)}"
fi
t0=$(cluster_now)
code=$(ccurl participant-probe "$out/direct.http" -X POST -H 'Content-Type: application/json' --data '{"resource":"sample-report","action":"read"}' "http://ztd-protected-resource:8080/demo")
denied=$(denials "$ns" deploy/ztd-protected-resource "$t0" | jq -c --arg p "spiffe://$td/ns/$ns/sa/ztd-participant" 'select(.source == $p)' | wc -l | tr -d ' ' || true)
if [ "$code" = 403 ] && grep -q 'RBAC: access denied' "$out/direct.http" && [ "${denied:-0}" -ge 1 ]; then
  pass "8b the Participant's identity calling the resource directly is refused by the resource's sidecar: 403 RBAC: access denied, the denial logged with the caller's SPIFFE ID"
else
  fail "8b direct call to the resource: HTTP ${code:-none}, $denied denial(s) of the Participant's identity in the resource's sidecar log"
fi

# ---------------------------------------------------------------- 9 hops
step "9 hops: mutual TLS between the workloads' identities"
# Each receiver's sidecar counts the HTTP requests it served by the caller's and its own certificate
# identity (hops_snapshot). For a hop of the request of 7b the count is the difference between the
# snapshot before it and this one: nothing else was answered 200 on those hops meanwhile, except the
# guard's readiness probes of the token store. The two other hops are not made by every request (the
# Participant's bootstrap, the store's acquisition): theirs is the total since the sidecar started.
snapshot_after=complete
hops_snapshot "$out/hops.jsonl" || snapshot_after=incomplete
letter=a
for pair in "ztd-participant ztd-connector total" "ztd-participant ztd-guard request" "ztd-guard ztd-token-store probes" \
            "ztd-guard ztd-protected-resource request" "ztd-token-store ztd-connector total"; do
  read -r from to kind <<<"$pair"
  total=$(hop "$out/hops.jsonl" "$from" "$to"); before=$(hop "$out/hops-before.jsonl" "$from" "$to")
  during=$((total - before))
  around=""
  [ "$snapshot_before" != complete ] || around=", $during of them between the two snapshots around the request of 7b"
  if [ "$snapshot_after" != complete ] || { [ "$kind" != total ] && [ "$snapshot_before" != complete ]; }; then
    fail "9$letter $from -> $to: a receiver's sidecar could not be read (snapshot before the request: $snapshot_before, after: $snapshot_after)"
  elif [ "$kind" = total ] && [ "$total" -ge 1 ]; then
    pass "9$letter $from -> $to: $total request(s) answered 200 over mutual_tls between the two SPIFFE identities since the receiver's sidecar started$around (not a hop every request makes: the Participant calls the connector at its bootstrap, the store when it acquires a token)"
  elif [ "$kind" = request ] && [ "$during" -ge 1 ]; then
    pass "9$letter $from -> $to: $during request(s) answered 200 over mutual_tls between the two SPIFFE identities between the snapshot before the request of 7b and this one ($total since the receiver's sidecar started)"
  elif [ "$kind" = probes ] && [ "$during" -ge 1 ]; then
    pass "9$letter $from -> $to: $during request(s) answered 200 over mutual_tls between the two SPIFFE identities between the snapshot before the request of 7b and this one ($total since the receiver's sidecar started); the count includes the guard's readiness probes (GET /readyz), so it does not by itself show the substitution, which is case 7f"
  else
    fail "9$letter $from -> $to: no request answered 200 over mutual TLS recorded ($total since the receiver's sidecar started, $during between the two snapshots)"
  fi
  letter=$(printf '%s' "$letter" | tr 'a-e' 'b-f')
done
# No series of the five pairs with another connection security, whatever its response code.
others=$(jq -sc --arg p "spiffe://$td/ns/$ns/sa/" '[["ztd-participant", "ztd-connector"], ["ztd-participant", "ztd-guard"], ["ztd-guard", "ztd-token-store"],
  ["ztd-guard", "ztd-protected-resource"], ["ztd-token-store", "ztd-connector"]] as $pairs
  | [.[] | select(.security != "mutual_tls") | select([.source, .destination] as $sd | any($pairs[]; [$p + .[0], $p + .[1]] == $sd))] | length' "$out/hops.jsonl" 2>/dev/null || true)
series=$(jq -s 'length' "$out/hops.jsonl" 2>/dev/null || true)
if [ "$snapshot_after" = complete ] && [ "${series:-0}" -ge 1 ] && [ "$others" = 0 ]; then
  pass "9f among the $series request series the four receivers' sidecars hold, none of these five pairs has another connection security than mutual_tls, whatever its response code (HTTP requests only: the TCP hops, to PostgreSQL and to OpenBao, are not read)"
else
  fail "9f request series of the five pairs without mutual_tls: ${others:-unread} (series read: ${series:-0}, snapshot $snapshot_after)"
fi

# ---------------------------------------------------------------- records
{ k -n "$ns" get pods,service,networkpolicy,serviceaccount; echo; k -n "$ns" get authorizationpolicy,peerauthentication; echo
  k -n "$mgmt" get pods,authorizationpolicy,networkpolicy,ciliumnetworkpolicy; echo; k -n istio-system get authorizationpolicy,peerauthentication; echo
  TZ=UTC helm list -A | cut -c1-140; } > "$out/objects.txt" 2>&1 || true
jq -n --arg commit "$(git rev-parse HEAD)" --arg tree "$(if [ -n "$(git status --porcelain)" ]; then echo dirty; else echo clean; fi)" \
  --arg kubernetes "$(k version -o json | jq -r .serverVersion.gitVersion)" --arg node "$KIND_NODE_IMAGE" --arg cilium "$CILIUM_VERSION" \
  --arg td "$td" --arg istio "$(helm list -n istio-system -o json | jq -r '.[] | select(.name == "istiod") | .app_version')" \
  --arg openbao "$(k -n "$mgmt" exec ztd-openbao-0 -c openbao -- bao version 2>/dev/null | head -1 || true)" \
  --arg served "$served_id" --arg route "$route_id" --arg participant "$participant_id" \
  --argjson images "$(for name in "${images[@]}"; do printf '%s %s\n' "$name" "$(digest "$name")"; done | jq -Rn '[inputs | split(" ") | {(.[0]): .[1]}] | add')" \
  '{commit: $commit, tree: $tree, kubernetes: $kubernetes, kind_node_image: $node, cilium: $cilium, trustDomain: $td, istio: $istio, openbao: $openbao,
    served_id: $served, route_client: $route, participant_client: $participant, images: $images}' > "$out/environment.json"
say "# result: $([ $failed = 0 ] && echo 'all cases passed' || echo 'at least one case FAILED')"
