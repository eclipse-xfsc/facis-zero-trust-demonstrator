#!/usr/bin/env bash
# TLS session resumption at the zone entry (deployment/helm/connector-gateway, ingress), on one kind
# cluster (README.md beside this file):
#
#   1 a kind cluster of the pinned node image and a throwaway registry on the kind network;
#   2 the images: the gateway's Envoy (ENVOY_IMAGE, or --envoy-image), pulled by the node by digest; the
#     connector (admit-peers) built from the working tree; a client of the pinned test base with OpenSSL;
#   3 a throwaway CA, the entry's server certificate and a client certificate, both under it;
#   4 two entries, each rendered by the chart with ci/values.yaml and its variant, in a namespace of
#     its own: `allowlist` (ci/allowlist-values.yaml: the TRAIN allow list on, a client certificate of
#     clientCaCert required) and `ingress` (ci/ingress-values.yaml: no client certificate); only the
#     ConfigMap, Deployment, Service and ServiceAccount are applied (the network and mesh policies are
#     not: this proof is about the listener's TLS);
#   5 for each entry, from the client pod to the entry's one pod, by its address: a first connection
#     saving its session when the entry sends a ticket (openssl s_client -sess_out), then a second
#     offering that session for resumption (-sess_in) when one was saved; for the allow list, a
#     connection without a client certificate; a TLS 1.2 connection; the checks below.
#
# The entry speaks only TLS 1.3 (tls12-refused), where a session resumes only from a ticket the server
# sent (RFC 8446, section 2.2): no-ticket is the check that shows it resumes nothing. With the two
# settings in place the second connection has no session to offer; it offers one only under
# --allow-resumption, where the entry sends tickets.
#
# --allow-resumption removes the two settings from the rendered listeners before they are applied (the
# chart as it was before them): the checks no-ticket and second-full of each entry must then fail, and
# nothing else, which shows the proof sees a resumption when there is one; run.txt then carries
# CONTROL: as expected, or CONTROL: NOT as expected and the checks that failed, just before its VERDICT
# line: an expected control ends with VERDICT: FAIL (4 check(s) failed, with --allow-resumption)
# and exits 4.
#
#   scripts/verify-gateway-resumption/kind.sh [--out DIR] [--envoy-image REF@sha256:...] [--allow-resumption]
#       --out: default .dev/gateway-resumption (git-ignored); a relative DIR is taken from where the
#       script is run, and only the files below are replaced in it. KEEP=1 keeps the cluster and the
#       registry. A cluster named ztd-resumption or a container named ztd-resumption-registry that
#       already exists stops the run (set-up failure) and is left as it is: on exit the run removes
#       only what it created.
#
# Writes run.txt (the commit, PASS/FAIL lines, the verdict), the client's output of each connection
# (<entry>-<n>.txt), the rendered TLS settings of each entry (listener-<entry>.txt) and the Envoy
# version the pods ran (envoy-version.txt). Exit status: the number of failed checks, or 125 when the
# set-up fails or any command fails outside a check. Needs docker, kind, kubectl, helm, openssl, git
# and python3 with PyYAML.
# pass and fail always succeed, so `check && pass || fail` is an if-then-else here.
# shellcheck disable=SC2015
set -Eeuo pipefail
caller=$PWD
cd "$(dirname "$0")/../.."
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env

# shellcheck disable=SC2153 # ENVOY_IMAGE comes from pins.env
out=.dev/gateway-resumption envoy_image=$ENVOY_IMAGE allow=0
while [ $# -gt 0 ]; do
  case "$1" in
    --out) out=$2; [[ $out == /* ]] || out=$caller/$out; shift 2 ;;
    --envoy-image) envoy_image=$2; shift 2 ;;
    --allow-resumption) allow=1; shift ;;
    *) echo "usage: $0 [--out DIR] [--envoy-image REF@sha256:...] [--allow-resumption]" >&2; exit 2 ;;
  esac
done
die() { echo "set-up failed: $*" >&2; exit 125; }
# Any command that fails outside a check is a set-up failure, not a failed check.
trap 'echo "set-up failed: a command exited $? (line $LINENO)" >&2; exit 125' ERR
for tool in docker kind kubectl helm openssl git python3; do command -v "$tool" >/dev/null || die "$tool is not installed"; done
python3 -c 'import yaml' 2>/dev/null || die "python3 has no PyYAML"
[[ $envoy_image =~ ^([^@]+)@(sha256:[0-9a-f]{64})$ ]] || die "the Envoy image is not named by digest: $envoy_image"
envoy_repo=${BASH_REMATCH[1]} envoy_digest=${BASH_REMATCH[2]}
last=${envoy_repo##*/}; [[ $last == *:* ]] && envoy_repo=${envoy_repo%:*}   # the tag, if any, not a registry port
mkdir -p "$out"; out=$(cd "$out" && pwd)
# Only the names this script writes (an <entry>-<digit>.txt for each connection): --out may name a
# folder that holds other files.
rm -f "$out"/run.txt "$out"/envoy-version.txt "$out"/listener-allowlist.txt "$out"/listener-ingress.txt \
  "$out"/allowlist-[0-9].txt "$out"/ingress-[0-9].txt
{ printf 'commit: %s' "$(git rev-parse HEAD)"; [ -z "$(git status --porcelain -- . 2>/dev/null)" ] || printf ' (with uncommitted changes)'
  printf '\nmode: %s\n' "$([ "$allow" = 1 ] && echo '--allow-resumption (the control)' || echo 'the chart as it is')"; } >"$out/run.txt"

cluster=ztd-resumption
reg_name=ztd-resumption-registry
reg="$reg_name:5000"            # the registry's name inside the kind network, used in the image references
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])') || die "choosing a port"
host_reg=localhost:$port        # the same registry from this machine, for uploads
work=$(mktemp -d)
export KUBECONFIG="$work/kubeconfig"
# Set to 1 right before this run creates the cluster or the registry container, so that on exit the
# run removes only what it created, a half-made one included, and never one that was there before.
made_cluster=0 made_registry=0
# shellcheck disable=SC2329 # run by the EXIT trap
cleanup() {
  if [ "${KEEP:-0}" = 1 ]; then
    if [ "$made_cluster" = 1 ] || [ "$made_registry" = 1 ]; then echo "kept: cluster $cluster, registry $reg_name, KUBECONFIG=$KUBECONFIG"; fi
    return
  fi
  if [ "$made_cluster" = 1 ]; then kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; fi
  if [ "$made_registry" = 1 ]; then docker rm -f "$reg_name" >/dev/null 2>&1 || true; fi
  rm -rf "$work"
}
trap cleanup EXIT

failures=0 failed=()
pass() { echo "PASS  $*" | tee -a "$out/run.txt"; }
fail() { echo "FAIL  $*" | tee -a "$out/run.txt"; failures=$((failures + 1)); failed+=("${1%%:*}"); }
step() { echo; echo "== $*"; }
k() { kubectl --request-timeout=60s "$@"; }

step "Cluster and registry"
grep -qx "$cluster" <<<"$(kind get clusters 2>/dev/null)" && die "a cluster named $cluster already exists (left as it is)"
docker container inspect "$reg_name" >/dev/null 2>&1 && die "a container named $reg_name already exists (left as it is)"
made_cluster=1
kind create cluster --name "$cluster" --image "$KIND_NODE_IMAGE" --wait 180s --config - >/dev/null <<'EOF' || die "kind create cluster"
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
  - |-
    [plugins."io.containerd.grpc.v1.cri".registry]
      config_path = "/etc/containerd/certs.d"
EOF
# Created first, then started: a create that fails (another container took the name meanwhile) leaves
# nothing of this run's, and a registry that fails to start still leaves its container, which is ours.
docker create --name "$reg_name" --network kind -p "127.0.0.1:$port:5000" "$REGISTRY_IMAGE" >/dev/null || die "creating the registry"
made_registry=1
docker start "$reg_name" >/dev/null || die "starting the registry"
for node in $(kind get nodes --name "$cluster"); do
  docker exec "$node" mkdir -p "/etc/containerd/certs.d/$reg"
  printf '[host."http://%s"]\n' "$reg" | docker exec -i "$node" cp /dev/stdin "/etc/containerd/certs.d/$reg/hosts.toml"
done

step "Images"
# push NAME: the local image $host_reg/NAME:resumption to the registry; prints its digest.
push() {
  docker push -q "$host_reg/$1:resumption" >/dev/null || die "pushing $1"
  docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$host_reg/$1:resumption" \
    | sed -n "s#^$host_reg/$1@##p" | head -1
}
docker build -q -f deployment/docker/connector/Dockerfile -t "$host_reg/connector:resumption" . >/dev/null || die "building the connector"
connector_digest=$(push connector)
printf 'FROM %s\nRUN apk add --no-cache openssl\n' "$TEST_BASE_IMAGE" \
  | docker build -q -t "$host_reg/client:resumption" - >/dev/null || die "building the client"
client_digest=$(push client)
[ -n "$connector_digest" ] && [ -n "$client_digest" ] || die "reading the pushed digests"
echo "  envoy     $envoy_repo@$envoy_digest (pulled by the node)"
echo "  connector $reg/connector@$connector_digest"
echo "  client    $reg/client@$client_digest"

step "The run's CA, the entry's server certificate and a client certificate"
pki=$work/pki; mkdir -p "$pki"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=run-ca" \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign' \
  -keyout "$pki/ca.key" -out "$pki/ca.crt" 2>/dev/null || die "issuing the CA"
leaf() { # NAME SAN USAGE
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" -keyout "$pki/$1.key" -out "$pki/$1.csr" 2>/dev/null
  openssl x509 -req -in "$pki/$1.csr" -CA "$pki/ca.crt" -CAkey "$pki/ca.key" -CAcreateserial -days 2 \
    -extfile <(printf 'subjectAltName=%s\nextendedKeyUsage=%s\n' "$2" "$3") -out "$pki/$1.crt" 2>/dev/null
}
leaf server DNS:ztd-edge serverAuth || die "issuing the server certificate"
leaf client DNS:connector-a.example clientAuth || die "issuing the client certificate"

step "The client pod"
# conn.sh ADDRESS SAVE cert|- [OFFER [VERSION]]: one connection, its session saved in SAVE when the entry
# gives one, offering the session in OFFER for resumption when OFFER names a saved one; VERSION tls1_3
# (the default) or tls1_2.
cat >"$work/conn.sh" <<'SH'
addr=$1 save=$2 cert=$3 offer=${4:-} ver=${5:-tls1_3}
set -- -connect "$addr" -servername ztd-edge -CAfile /pki/ca.crt -verify_return_error "-$ver" -ign_eof -sess_out "$save"
[ "$cert" = cert ] && set -- "$@" -cert /pki/client.crt -key /pki/client.key
if [ -n "$offer" ]; then
  if [ -s "$offer" ]; then echo "session offered: yes"; set -- "$@" -sess_in "$offer"; else echo "session offered: no, none was saved"; fi
fi
printf 'GET / HTTP/1.1\r\nHost: ztd-edge\r\nConnection: close\r\n\r\n' | timeout 30 openssl s_client "$@" 2>&1
if [ -s "$save" ]; then echo "session saved: yes"; else echo "session saved: no"; fi
SH
k create namespace res-client >/dev/null
k -n res-client create secret generic client-pki --from-file=ca.crt="$pki/ca.crt" \
  --from-file=client.crt="$pki/client.crt" --from-file=client.key="$pki/client.key" >/dev/null
k -n res-client create configmap client-run --from-file=conn.sh="$work/conn.sh" >/dev/null
k -n res-client apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: client}
spec:
  containers:
    - name: client
      image: $reg/client@$client_digest
      command: [sleep, "3600"]
      volumeMounts:
        - {name: pki, mountPath: /pki, readOnly: true}
        - {name: run, mountPath: /run-client, readOnly: true}
  volumes:
    - {name: pki, secret: {secretName: client-pki}}
    - {name: run, configMap: {name: client-run}}
EOF

# entry MODE: renders and applies the entry of ci/MODE-values.yaml in the namespace res-MODE.
entry() {
  local mode=$1 ns=res-$1
  k create namespace "$ns" >/dev/null
  k -n "$ns" create secret tls ztd-edge-tls --cert="$pki/server.crt" --key="$pki/server.key" >/dev/null
  python3 - "$work/values-$mode.yaml" "$envoy_repo" "$envoy_digest" "$reg/connector" "$connector_digest" "$pki/ca.crt" <<'PY'
import sys, yaml
path, envoy_repo, envoy_digest, connector_repo, connector_digest, ca = sys.argv[1:]
values = {"image": {"repository": envoy_repo, "digest": envoy_digest},
          "ingress": {"peerAllowList": {"image": {"repository": connector_repo, "digest": connector_digest},
                                        "clientCaCert": open(ca).read()}}}
yaml.safe_dump(values, open(path, "w"))
PY
  helm template ztd-edge deployment/helm/connector-gateway -n "$ns" -f deployment/helm/connector-gateway/ci/values.yaml \
    -f "deployment/helm/connector-gateway/ci/$mode-values.yaml" -f "$work/values-$mode.yaml" >"$work/rendered-$mode.yaml" \
    || die "rendering $mode"
  python3 - "$allow" "$work/rendered-$mode.yaml" >"$work/apply-$mode.yaml" <<'PY' || die "selecting the objects of $mode"
import sys, yaml
allow = sys.argv[1] == "1"
keep, dropped = [], []
for doc in yaml.safe_load_all(open(sys.argv[2])):
    if not doc:
        continue
    if doc["kind"] not in ("ConfigMap", "Deployment", "Service", "ServiceAccount"):
        dropped.append(doc["kind"]); continue
    if doc["kind"] == "ConfigMap" and allow:
        lines = doc["data"]["envoy.yaml"].splitlines(keepends=True)
        kept = [l for l in lines if l.strip() not in ("disable_stateless_session_resumption: true",
                                                      "disable_stateful_session_resumption: true")]
        if len(lines) - len(kept) != 2:
            sys.exit("the listener does not carry the two settings to remove")
        doc["data"]["envoy.yaml"] = "".join(kept)
    keep.append(doc)
print("# not applied: " + ", ".join(sorted(dropped)))
yaml.safe_dump_all(keep, sys.stdout)
PY
  k -n "$ns" apply -f "$work/apply-$mode.yaml" >/dev/null || die "applying $mode"
  k -n "$ns" get configmap ztd-edge -o jsonpath='{.data.envoy\.yaml}' \
    | grep -n -E 'DownstreamTlsContext|require_client_certificate|session_resumption|tls_minimum_protocol_version' >"$out/listener-$mode.txt" || true
}
entry allowlist
entry ingress

step "Waiting for the client and both entries"
k -n res-client wait --for=condition=Ready pod/client --timeout=300s >/dev/null || die "the client pod is not ready"
envoy_ready() { k -n "res-$1" get pods -l app.kubernetes.io/name=ztd-edge \
  -o jsonpath='{range .items[*]}{.status.containerStatuses[?(@.name=="envoy")].ready}{"\n"}{end}' 2>/dev/null || true; }
for mode in allowlist ingress; do
  for _ in $(seq 1 60); do [ "$(envoy_ready "$mode")" = true ] && break; perl -e 'select undef,undef,undef,5'; done
  [ "$(envoy_ready "$mode")" = true ] || die "the envoy container of $mode is not ready"
done
pod=$(k -n res-allowlist get pods -l app.kubernetes.io/name=ztd-edge -o jsonpath='{.items[0].metadata.name}')
k -n res-allowlist exec "$pod" -c envoy -- envoy --version >"$out/envoy-version.txt" 2>&1 || die "reading the Envoy version"
echo "  $(grep -o -E '[0-9a-f]{40}/[0-9.]+[^ ]*' "$out/envoy-version.txt" | head -1 || true)"

# conn MODE N cert|- [OFFER-N|- [VERSION]]: one connection from the client pod to the entry's pod
# (conn.sh), its session saved in /tmp/MODE-N.sess, the client's output in MODE-N.txt.
conn() {
  local offer=
  if [ -n "${4:-}" ] && [ "$4" != - ]; then offer=/tmp/$1-$4.sess; fi
  k -n res-client exec client -- sh /run-client/conn.sh "$ip:8443" "/tmp/$1-$2.sess" "$3" "$offer" "${5:-tls1_3}" \
    >"$out/$1-$2.txt" 2>&1 || true
}
state() { k -n "res-$1" get pod "$2" -o jsonpath='{.metadata.uid} {.status.podIP} {.status.containerStatuses[?(@.name=="envoy")].restartCount}'; }
full() { grep -q -E '^New, TLSv1\.3, Cipher is ' "$1" && grep -q -E 'Verify return code: 0 \(ok\)' "$1" && grep -q -E '^HTTP/1\.1 [0-9]{3} ' "$1"; }
tickets() { grep -c 'Post-Handshake New Session Ticket arrived' "$1" || true; }
# The entry refused the client in TLS: the client reports the entry's certificate_required alert (TLS
# 1.3, RFC 8446 section 4.4.2.4), which only the entry can send, and got no HTTP status line. A
# connection that failed on the client's side (no address, no route, a timeout) shows no such alert.
cert_refused() { grep -q 'alert certificate required' "$1" && ! grep -q -E '^HTTP/1\.1 [0-9]{3} ' "$1"; }

step "Connections"
for mode in allowlist ingress; do
  pod=$(k -n "res-$mode" get pods -l app.kubernetes.io/name=ztd-edge -o jsonpath='{.items[0].metadata.name}')
  ip=$(k -n "res-$mode" get pod "$pod" -o jsonpath='{.status.podIP}')
  cert=-; [ "$mode" = allowlist ] && cert=cert
  before=$(state "$mode" "$pod") || before=   # a pod that cannot be read fails same-pod below
  conn "$mode" 1 "$cert"
  conn "$mode" 2 "$cert" 1
  after=$(state "$mode" "$pod") || after=
  f1=$out/$mode-1.txt f2=$out/$mode-2.txt
  full "$f1" && pass "$mode first-full: the first connection made the full TLS 1.3 handshake, verified the entry and got an answer" \
             || fail "$mode first-full: the first connection did not complete ($mode-1.txt)"
  t=$(tickets "$f1")
  [ "$t" = 0 ] && grep -qx 'session saved: no' "$f1" && pass "$mode no-ticket: the entry sent no session ticket on the first connection" \
               || fail "$mode no-ticket: the entry sent $t session ticket(s) on the first connection"
  if grep -q -E '^Reused, TLSv1\.3' "$f2"; then
    fail "$mode second-full: the second connection resumed the first one's session"
  elif full "$f2" && grep -qx 'session offered: yes' "$f2"; then
    pass "$mode second-full: the second connection, offering the first one's session, made the full handshake"
  elif full "$f2"; then
    pass "$mode second-full: the second connection made the full handshake; it had no session to offer, since the entry sent no ticket"
  else
    fail "$mode second-full: the second connection did not complete ($mode-2.txt)"
  fi
  [ -n "$before" ] && [ "$before" = "$after" ] \
    && pass "$mode same-pod: both connections reached the same pod, which did not restart between them" \
    || fail "$mode same-pod: the entry's pod changed or restarted between the connections"
  if [ "$mode" = allowlist ]; then
    conn "$mode" 3 -
    if grep -q -E '^HTTP/1\.1 [0-9]{3} ' "$out/$mode-3.txt"; then
      fail "$mode no-certificate-refused: a client without a certificate got an answer"
    elif cert_refused "$out/$mode-3.txt"; then
      pass "$mode no-certificate-refused: a client without a certificate got no answer (the entry's certificate required alert)"
    else
      fail "$mode no-certificate-refused: the connection without a certificate failed without the entry's certificate required alert ($mode-3.txt)"
    fi
  fi
  conn "$mode" 4 "$cert" - tls1_2
  f4=$out/$mode-4.txt
  if grep -q -E '^(New|Reused), TLSv1\.[0-2]' "$f4" || grep -q -E '^HTTP/1\.1 [0-9]{3} ' "$f4"; then
    fail "$mode tls12-refused: a TLS 1.2 connection was made ($mode-4.txt)"
  elif grep -q 'alert protocol version' "$f4"; then
    pass "$mode tls12-refused: a TLS 1.2 client got no handshake (the entry's protocol version alert), so no session can resume by session id"
  else
    fail "$mode tls12-refused: the TLS 1.2 connection failed without the entry's protocol version alert ($mode-4.txt)"
  fi
done

echo
if [ "$allow" = 1 ]; then
  expected="allowlist no-ticket,allowlist second-full,ingress no-ticket,ingress second-full"
  got=$(IFS=,; echo "${failed[*]+"${failed[*]}"}")
  if [ "$got" = "$expected" ]; then
    echo "CONTROL: as expected (exactly no-ticket and second-full of each entry failed)" | tee -a "$out/run.txt"
  else
    echo "CONTROL: NOT as expected (failed: ${got:-none}; expected: $expected)" | tee -a "$out/run.txt"
  fi
fi
if [ "$failures" = 0 ]; then
  echo "VERDICT: PASS (every check passed$([ "$allow" = 1 ] && echo ', with --allow-resumption'))" | tee -a "$out/run.txt"
else
  echo "VERDICT: FAIL ($failures check(s) failed$([ "$allow" = 1 ] && echo ', with --allow-resumption'))" | tee -a "$out/run.txt"
fi
exit "$failures"
