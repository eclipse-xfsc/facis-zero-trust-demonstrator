#!/usr/bin/env bash
# The image-signing trust anchor on kind (docs/ci-cd.md, Trust anchor): TRAIN's public entry as it was
# found on zone B is taken over by the chart deployment/helm/tspa-public, serves the release's did.json
# where its DID resolves, and scripts/trust-anchor/check.sh proves the document served and the DID
# linked, and fails for each way either can be wrong.
#
#   scripts/verify-trust-anchor/verify.sh --out <dir>
#
# The run, on a one-node kind cluster it makes before anything else (CLUSTER, default rta-anchor;
# KEEP=1 leaves it). A cluster of that name that exists already is not touched: the run stops, unless
# REUSE=1 says to use it (its namespace ztd-train is then made anew). A cluster the run did not make
# is never deleted: the run counts a cluster as its own only once kind has created it, and stops when
# kind cannot list the clusters, since it then cannot tell whether the name is taken
# (cluster_test.sh holds the cases).
#   check     the cases of scripts/trust-anchor/check.sh (check_test.sh), on loopback stand-ins
#   chart     what the chart renders and refuses, without a cluster
#   as found  as-found.yaml applied with kubectl, its Caddyfile then written with kubectl patch and its
#             pod restarted with kubectl rollout restart, as the zone's entry was: the field managers
#             the adoption meets
#   before    the entry's public documents and refusals, recorded; the check fails (no document)
#   serve     scripts/trust-anchor/serve.sh: stopped over a Caddyfile changed by hand, over a
#             Deployment changed by hand, over a read that fails, over several kubeconfig files and
#             over another DID's document, then a dry run, then the adoption
#   after     the Service, the claim and the TSPA's DID document are the objects they were, the
#             certificate is the same, every public document answers as before, one new pod; the
#             release's document is served byte for byte and nothing beside it
#   linked    the DID enters the trust list through the reconciler; the check finds it through the
#             resolver, and fails without the entry, with it suspended, under another service name,
#             with an unverified credential, with another key and with a document one byte off
#   later     a new key's document reaches the same pod; after an edit by hand and a Helm run the API
#             server refuses over it, the step run again ends with the document served by the same
#             pod; an uninstall leaves the entry serving; a change of the document's path in the
#             values, which changes the chart's Caddyfile, is applied
#
# Stand-ins, named in the record: the TSPA (scripts/train-publish/fake_tspa.py, as a pod behind the
# entry) and the resolver (scripts/train-resolve/fake_tcr.py, which reads that TSPA's list and
# verifies nothing); the signing key is generated for the run and the document made from it by
# cmd/didweb, as the release job makes it. Certificates come from Caddy's own CA: no public name
# points at a kind cluster.
#
# Writes into --out: verdict.txt (one PASS or FAIL line per check), environment.json, check-cases.txt
# (the output of check_test.sh), did.json and served.headers (the document as served),
# documents-before.txt and documents-after.txt, serve.txt (the install step's output at the adoption),
# resolve.json (the resolver's answer for the linked DID).
# Needs kind, kubectl, helm (v4), jq, curl, openssl, go, python3, and for check_test.sh a python3 that
# speaks TLS 1.3 (PYTHON names one). Exit status: the number of failed checks.
#
# shellcheck disable=SC2329 # the functions that are one check each run through ok
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
here=$root/scripts/verify-trust-anchor
out=""
while [ $# -gt 0 ]; do
  case $1 in
    --out) out=${2:-}; shift 2 ;;
    *) echo "verify: unknown argument $1" >&2; exit 64 ;;
  esac
done
[ -n "$out" ] || { echo 'verify: --out <dir> is required' >&2; exit 64; }
for tool in kind kubectl helm jq curl openssl go python3; do
  command -v "$tool" >/dev/null || { echo "verify: missing tool: $tool" >&2; exit 64; }
done
cluster=${CLUSTER:-rta-anchor}
ns=ztd-train
host=tspa.kind.test
framework=trust.kind.test
keys_path=ztd/release-keys
chart=$root/deployment/helm/tspa-public
python_image=docker.io/library/python@sha256:e5fa639e49b85986c4481e28faa2564b45aa8021413f31026c3856e5911618b1   # 3.13.9-alpine, the one deployment/helm/tspa-republish pins
# The Caddyfile zone B's entry ran when the chart was written (9 December 2026), read from its ConfigMap.
zone_b_caddyfile_sha256=c6ac0a20c421f56a5a570fa1a2804542185ed551f6af6ec88c5509fac4730f01

mkdir -p "$out"
out=$(cd "$out" && pwd)
: >"$out/verdict.txt"
work=$(mktemp -d)
pids=()
made_cluster=false
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
cleanup() {
  for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null || true; done
  if [ "$made_cluster" = true ] && [ "${KEEP:-0}" != 1 ]; then kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; fi
  rm -rf "$work"
}
trap cleanup EXIT

# ---- the cluster --------------------------------------------------------------------------------
# First, so that a run that cannot have its cluster stops before it does anything else. The cluster is
# this run's, to delete at the end, only once kind has created it: a creation that fails says nothing
# about whose cluster carries the name (another run may have made it since the listing). The price:
# a run interrupted while kind is creating the cluster leaves what kind had made by then, to be
# removed by hand (kind delete cluster --name <CLUSTER>).
clusters=$(kind get clusters 2>"$work/kind.log") \
  || { cat "$work/kind.log" >&2; echo "verify: kind could not list the clusters, so whether $cluster exists is not known: nothing is made, nothing deleted" >&2; exit 64; }
if grep -qxF -- "$cluster" <<<"$clusters"; then
  [ "${REUSE:-0}" = 1 ] || { echo "verify: a kind cluster named $cluster exists and is not this run's: name another in CLUSTER, or REUSE=1 to run in it (its namespace $ns is made anew)" >&2; exit 64; }
else
  kind create cluster --name "$cluster" --wait 180s >"$work/kind.log" 2>&1 \
    || { cat "$work/kind.log" >&2; echo "verify: kind could not create the cluster $cluster; a cluster of that name, if there is one, is not this run's and is left as it is" >&2; exit 64; }
  made_cluster=true
fi
kind get kubeconfig --name "$cluster" >"$work/kubeconfig"
chmod 600 "$work/kubeconfig"
export KUBECONFIG="$work/kubeconfig"

failures=0 checks=0 rc=0
pass() { checks=$((checks + 1)); echo "PASS  $1" | tee -a "$out/verdict.txt"; }
fail() { checks=$((checks + 1)); failures=$((failures + 1)); echo "FAIL  $1" | tee -a "$out/verdict.txt"; }
# ok <description> <command...>: one check, passed when the command succeeds. The command is often a
# function of this file: it runs as an `if` condition, where errexit is off, so each is one && chain.
ok() { local d=$1; shift; if "$@" >"$work/last.out" 2>&1; then pass "$d"; else fail "$d$(tr '\n' ' ' <"$work/last.out" | cut -c1-300 | sed 's/^\(.\)/: \1/')"; fi; }
# run <file> <command...>: the command's output into the file, its exit status into rc
run() { local f=$1; shift; rc=0; "$@" >"$f" 2>&1 || rc=$?; }
has() { grep -q -- "$1" "$2"; }
section() { echo "## $1" | tee -a "$out/verdict.txt"; }
free_port() { python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
# public_key <file>: a new P-256 key's public half. Through ecparam, which names the curve in the key
# under every openssl: LibreSSL's genpkey writes the curve's parameters out, and Go does not read such a key.
public_key() { openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null | openssl pkey -pubout -out "$1" 2>/dev/null; }
did_document() { (cd "$root" && go run ./cmd/didweb -did "$1" -key "$2") >"$3" 2>"$work/didweb.err" || { cat "$work/didweb.err" >&2; return 1; }; }

# ---- check: the cases of the check itself (no cluster) -----------------------------------------
section "check"
run "$out/check-cases.txt" "$root/scripts/trust-anchor/check_test.sh"
check_cases() { [ "$rc" = 0 ] && has '^[1-9][0-9]* cases, 0 failed$' "$out/check-cases.txt"; }
ok "the check's own cases pass on loopback stand-ins, each way the document or the link can be wrong failing its stage: $(tail -1 "$out/check-cases.txt") (check-cases.txt)" check_cases

# ---- chart: what it renders and refuses (no cluster) ------------------------------------------
section "chart"
public_key "$work/release.pub"
did_document "$host/$keys_path" "$work/release.pub" "$work/did.json"
did=$(jq -r .id "$work/did.json")
url=https://$host/$keys_path/did.json
route=/$keys_path/did.json
jq -n --arg h "$host" '{host: $h, tls: {acme: false}}' >"$work/values.json"
render() { helm template tspa-public "$chart" --namespace "$ns" --values "$work/values.json" "$@"; }
# caddyfile_of <manifests>: the first ConfigMap's Caddyfile, as the stored value is: one final newline
caddyfile_of() { printf '%s\n' "$(awk '/^  Caddyfile: \|/ {on = 1; next} on && /^    / {print substr($0, 5); next} on && /^$/ {print ""; next} on {exit}' "$1")"; }
refuses() { local want=$1; shift; ! "$@" >"$work/refused.out" 2>&1 && has "$want" "$work/refused.out"; }

render >"$work/without.yaml"
render --set-file "releaseKeys.document=$work/did.json" >"$work/with.yaml"
caddyfile_of "$here/as-found.yaml" >"$work/caddyfile.as-found"
caddyfile_of "$work/without.yaml" >"$work/caddyfile.without"
caddyfile_of "$work/with.yaml" >"$work/caddyfile.with"
without_document() {
  cmp "$work/caddyfile.as-found" "$work/caddyfile.without" && [ "$(grep -c '^kind: ' "$work/without.yaml")" = 2 ] \
    && ! has "$keys_path" "$work/without.yaml"
}
ok "without a release document the chart renders the Caddyfile of the entry as found and a Deployment: no route, no mount, no document" without_document
adds_route() {
  [ "$(diff "$work/caddyfile.without" "$work/caddyfile.with" | grep -c '^<')" = 0 ] \
    && [ "$(diff "$work/caddyfile.without" "$work/caddyfile.with" | sed -n 's/^> //p')" = "$(printf '\thandle %s {\n\t\troot * /srv\n\t\tfile_server\n\t}' "$route")" ] \
    && [ "$(grep -c '^kind: ' "$work/with.yaml")" = 3 ] && has "mountPath: /srv/$keys_path, readOnly: true" "$work/with.yaml"
}
ok "with the document it adds one route, $route, a third object and its mount; no line of the Caddyfile is taken out" adds_route
sed -n 's/^  did.json: //p' "$work/with.yaml" | jq -j . >"$work/rendered-did.json"
ok "the document in the rendered ConfigMap is the file byte for byte ($(wc -c <"$work/did.json" | tr -d ' ') bytes)" cmp "$work/rendered-did.json" "$work/did.json"
helm template tspa-public "$chart" --namespace "$ns" --values "$chart/zones/zone-b.yaml" >"$work/zone-b.yaml"
caddyfile_of "$work/zone-b.yaml" >"$work/caddyfile.zone-b"
ok "with zone B's values and no document it renders the Caddyfile zone B's entry ran on 9 December 2026, ACME issuer included (sha256 ${zone_b_caddyfile_sha256:0:16}...)" \
  [ "$(sha "$work/caddyfile.zone-b")" = "$zone_b_caddyfile_sha256" ]
did_document "other.kind.test/$keys_path" "$work/release.pub" "$work/other-did.json"
ok "a document of another DID is refused" refuses 'this entry serves it where' render --set-file "releaseKeys.document=$work/other-did.json"
jq '.verificationMethod[0].publicKeyJwk.d = "AAAA"' "$work/did.json" >"$work/private-did.json"
ok "a document with a private key member is refused" refuses 'carries a private key member' render --set-file "releaseKeys.document=$work/private-did.json"
# What the release's did.json does not hold is refused by name, wherever a private key could sit.
jq '.verificationMethod[0].privateKeyJwk = {kty: "EC", d: "AAAA"}' "$work/did.json" >"$work/beside-did.json"
ok "a private key beside the public one (privateKeyJwk) is refused" refuses 'a verification method carries the member "privateKeyJwk"' render --set-file "releaseKeys.document=$work/beside-did.json"
jq '.assertionMethod = [.verificationMethod[0] | .publicKeyJwk.d = "AAAA"]' "$work/did.json" >"$work/embedded-did.json"
ok "a verification method embedded in a relationship is refused" refuses 'embeds a verification method under assertionMethod' render --set-file "releaseKeys.document=$work/embedded-did.json"
jq '.keyAgreement = [{id: (.id + "#s"), type: "JsonWebKey2020", controller: .id, publicKeyJwk: {kty: "oct", k: "AAAA"}}]' "$work/did.json" >"$work/member-did.json"
ok "a member the release's document does not have (keyAgreement, with a symmetric key) is refused" refuses 'carries the member "keyAgreement"' render --set-file "releaseKeys.document=$work/member-did.json"
jq '.verificationMethod[0].publicKeyJwk = {kty: "oct"}' "$work/did.json" >"$work/oct-did.json"
ok "a key that is not a public key (key type oct) is refused" refuses 'only EC, OKP and RSA public keys are served' render --set-file "releaseKeys.document=$work/oct-did.json"
printf 'not json\n' >"$work/not-json"
ok "a document that is not JSON is refused" refuses 'is not a JSON object' render --set-file "releaseKeys.document=$work/not-json"
jq 'del(.verificationMethod)' "$work/did.json" >"$work/no-method.json"
ok "a document without a verification method is refused" refuses 'names no verification method' render --set-file "releaseKeys.document=$work/no-method.json"
ok "values without a host are refused" refuses 'host is required' helm template tspa-public "$chart" --namespace "$ns"
ok "a document path under the TSPA's own is refused" refuses 'must not lie under tspa-service' render --set releaseKeys.path=tspa-service/tspa/v1/x
ok "a document path with a dot segment is refused" refuses 'releaseKeys.path must be path segments' render --set releaseKeys.path=ztd/../.well-known
ok "tls.acme given as the string false, which a template reads as true, is refused" refuses 'tls.acme must be true or false' render --set-string tls.acme=false
ok "an image repository given with its tag is refused" refuses 'image.repository must be an image repository' render --set-string image.repository=docker.io/library/caddy:2.11.9

# ---- the entry as found ------------------------------------------------------------------------
section "as found"
ctx=kind-$cluster
kc() { kubectl --namespace "$ns" "$@"; }
kubectl delete namespace "$ns" --ignore-not-found --wait=true >/dev/null 2>&1 || true
kubectl create namespace "$ns" >/dev/null
# The TSPA's own DID document, as the zone's ConfigMap tspa-did holds it: one key and the list's
# service. The key is 32 random bytes in the place of an Ed25519 public key: nothing in the run
# verifies with it (the stand-in resolver verifies nothing), and not every openssl makes Ed25519 keys.
x=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
jq -cn --arg d "did:web:$host" --arg x "$x" --arg fw "$framework" --arg h "$host" \
  '{"@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/jws-2020/v1"], id: $d,
    verificationMethod: [{id: ($d + "#trust-list-1"), type: "JsonWebKey2020", controller: $d, publicKeyJwk: {kty: "OKP", crv: "Ed25519", x: $x}}],
    assertionMethod: [$d + "#trust-list-1"],
    service: [{id: ($d + "#trust-list-" + $fw), type: "gx-trust-list-issuer", serviceEndpoint: ("https://" + $h + "/tspa-service/tspa/v1/" + $fw + "/vc/trust-list")}]}' >"$work/root-did.json"
kc create configmap tspa-did --from-file=did.json="$work/root-did.json" >/dev/null
kc label configmap tspa-did app.kubernetes.io/part-of=tspa >/dev/null
kc create configmap tspa-stand-in --from-file="$root/scripts/train-publish/fake_tspa.py" --from-file="$root/scripts/train-publish/tsp-schema.json" >/dev/null
kc apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: tspa-service, labels: {app.kubernetes.io/name: tspa-service}}
spec:
  replicas: 1
  selector: {matchLabels: {app.kubernetes.io/name: tspa-service}}
  template:
    metadata: {labels: {app.kubernetes.io/name: tspa-service}}
    spec:
      automountServiceAccountToken: false
      containers:
        - name: tspa
          image: $python_image
          command: [python3, -I, /stand-in/fake_tspa.py, --port, "16003", --bind, 0.0.0.0]
          ports: [{name: http, containerPort: 16003}]
          readinessProbe: {tcpSocket: {port: http}}
          volumeMounts: [{name: stand-in, mountPath: /stand-in, readOnly: true}]
      volumes: [{name: stand-in, configMap: {name: tspa-stand-in}}]
---
apiVersion: v1
kind: Service
metadata: {name: tspa-service}
spec:
  selector: {app.kubernetes.io/name: tspa-service}
  ports: [{name: http, port: 16003, targetPort: http}]
EOF
kubectl apply -f "$here/as-found.yaml" >/dev/null
kc rollout status deployment/tspa-service --timeout=300s >/dev/null
kc rollout status deployment/tspa-public --timeout=300s >/dev/null
# The zone's later edits: the Caddyfile changed with kubectl patch, the pod restarted with kubectl
# rollout restart. They leave the field managers the adoption has to take fields from. The Caddyfile
# ends as it began (a patch that changes nothing would leave the field with kubectl apply).
as_found=$(kc get configmap tspa-public -o jsonpath='{.data.Caddyfile}')
# patch_caddyfile <text>: the entry's Caddyfile written in place, with its final newline
patch_caddyfile() { kc patch configmap tspa-public --type merge -p "$(jq -cn --arg c "$1"$'\n' '{data: {Caddyfile: $c}}')" >/dev/null; }
patch_caddyfile "$as_found"$'\n# an edit in place'
patch_caddyfile "$as_found"
kc rollout restart deployment/tspa-public >/dev/null
kc rollout status deployment/tspa-public --timeout=300s >/dev/null
caddyfile_owner() { kc get configmap tspa-public --show-managed-fields -o json | jq -r '[.metadata.managedFields[] | select(.fieldsV1["f:data"]["f:Caddyfile"] != null) | .manager] | join(",")'; }
deployment_managers() { kc get deployment tspa-public --show-managed-fields -o json | jq -r '[.metadata.managedFields[] | select(.subresource == null) | .manager] | unique | join(",")'; }
no_release() { ! helm status tspa-public --namespace "$ns" >/dev/null 2>&1; }
found_as_on_the_zone() { [ "$(caddyfile_owner)" = kubectl-patch ] && [ "$(deployment_managers)" = kubectl-client-side-apply,kubectl-rollout ] && no_release; }
ok "the entry runs as found, no Helm release: the Caddyfile's field belongs to kubectl patch, the Deployment's to kubectl apply and kubectl rollout" found_as_on_the_zone

# The stand-in TSPA's trust list, written by the reconciler from a file as the repository's is: the
# repository's own file, under this cluster's names, with its first connector. Once the anchor is
# live that file names the anchor itself; the run leaves that entry out and makes its own, so the
# run starts from the same list whichever way the file stands.
tspa_port=$(free_port)
# (kubectl itself, not the function kc: the PID kept for the clean-up must be kubectl's)
kubectl --namespace "$ns" port-forward service/tspa-service "$tspa_port:16003" >"$work/pf-tspa.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 30); do [ "$(curl -s -m 2 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$tspa_port/tspa-service/actuator/health" 2>/dev/null)" = 200 ] && break; sleep 1; done
curl -sS -o /dev/null -X PUT -H 'Authorization: Bearer enrolltf-token' -H 'Content-Type: application/json' \
  --data-binary "{\"TrustServiceStatusList\":{\"FrameworkInformation\":{\"FrameworkName\":{\"Name\":\"$framework\"}}}}" \
  "http://127.0.0.1:$tspa_port/tspa-service/tspa/v1/init/json/$framework/trust-list"
jq --arg fw "$framework" '.framework = $fw | .zones |= map(.domain = "zone-\(.name).\($fw)")
  | .issuers |= ([.[] | select(.id != "release-keys" and .serviceName != "release-signing")][:1]
                 | map(.serviceTypeIdentifier = "did:web:\(.id).\($fw)"))' \
  "$root/deployment/train/trust-lists/trust.facis.cloud.json" >"$work/list-before.json"
# The anchor's entry, as the trust-list file of a framework carries it.
anchor_issuer() { jq --arg did "$did" --arg url "$url" --arg status "$2" '.issuers += [{id: "release-keys",
  name: "Release signing keys of the FACIS Zero Trust Demonstrator", serviceTypeIdentifier: $did,
  serviceName: "release-signing", supplyPoint: $url, status: $status}]' "$work/list-before.json" >"$1"; }
anchor_issuer "$work/list-linked.json" active
anchor_issuer "$work/list-suspended.json" suspended
reconcile() { TSPA_URL="http://127.0.0.1:$tspa_port/tspa-service" OIDC_TOKEN_URL="http://127.0.0.1:$tspa_port/realms/test/protocol/openid-connect/token" \
  OIDC_CLIENT_ID=publisher OIDC_CLIENT_SECRET=s3cret-for-tests "$root/scripts/train-trust-list/reconcile.sh" apply --file "$1" --out "$work/reconcile"; }
one_connector() { [ "$(jq '.issuers | length' "$work/list-before.json")" = 1 ] && reconcile "$work/list-before.json"; }
ok "the stand-in TSPA's trust list of $framework follows a file with one connector, written by the reconciler" one_connector
tcr_port=$(free_port)
python3 "$root/scripts/train-resolve/fake_tcr.py" --port "$tcr_port" --tspa "http://127.0.0.1:$tspa_port/tspa-service" \
  --pointer "zone-a.$framework=$framework" --pointer "zone-b.$framework=$framework" >"$work/tcr.log" 2>&1 &
pids+=($!)
unverified_port=$(free_port)
python3 "$root/scripts/train-resolve/fake_tcr.py" --port "$unverified_port" --tspa "http://127.0.0.1:$tspa_port/tspa-service" \
  --pointer "zone-a.$framework=$framework" --pointer "zone-b.$framework=$framework" --vc-unverified >"$work/tcr-unverified.log" 2>&1 &
pids+=($!)

# The entry from outside: a port-forward to its Service, the name and the port of the URL kept by
# curl's --connect-to, Caddy's own CA read from the claim.
entry_port=0 entry_pf=""
: >"$work/entry-ca.crt"
entry() { curl -sS --max-time 15 --cacert "$work/entry-ca.crt" --connect-to "$host:443:127.0.0.1:$entry_port" "$@"; }
entry_code() { local p=$1; shift; entry -o /dev/null -w '%{http_code}' "$@" "https://$host$p" 2>/dev/null || true; }
# forward_entry: a port-forward that answers, the one there is or a new one (a new pod ends the old one)
forward_entry() {
  [ "$(entry_code /.well-known/did.json)" = 200 ] && return 0
  [ -z "$entry_pf" ] || kill "$entry_pf" 2>/dev/null || true
  entry_port=$(free_port)
  kubectl --namespace "$ns" port-forward service/tspa-public "$entry_port:443" >"$work/pf-entry.log" 2>&1 &
  entry_pf=$!; pids+=("$entry_pf")
  for _ in $(seq 1 40); do
    kc exec deployment/tspa-public -- cat /data/pki/authorities/local/root.crt >"$work/entry-ca.crt" 2>/dev/null || true
    [ "$(entry_code /.well-known/did.json)" = 200 ] && return 0
    sleep 2
  done
  echo "verify: the entry did not answer through the port-forward" >&2; cat "$work/pf-entry.log" >&2; return 1
}
wait_for=0
check_anchor() { WAIT=$wait_for CACERT="$work/entry-ca.crt" CONNECT_TO="$host:443:127.0.0.1:$entry_port" "$root/scripts/trust-anchor/check.sh" "$@"; }
leaf() { openssl s_client -connect "127.0.0.1:$entry_port" -servername "$host" </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null || true; }
# documents <file>: the status and sha256 of each public document, the status of each refusal
documents() {
  local p
  : >"$1"
  for p in /.well-known/did.json "/tspa-service/tspa/v1/$framework/trust-list" "/tspa-service/tspa/v1/$framework/vc/trust-list" /.well-known/did-configuration.json; do
    : >"$work/body"
    entry -o "$work/body" -w "GET  $p %{http_code} " "https://$host$p" >>"$1" 2>/dev/null || true
    echo "sha256 $(sha "$work/body")" >>"$1"
  done
  {
    echo "HEAD /.well-known/did.json $(entry_code /.well-known/did.json -I)"
    echo "POST /.well-known/did.json $(entry_code /.well-known/did.json -X POST -d x)"
    echo "POST /.well-known/did-configuration.json $(entry_code /.well-known/did-configuration.json -X POST -d x)"
    echo "PUT  /tspa-service/tspa/v1/$framework/trust-list/tsp $(entry_code "/tspa-service/tspa/v1/$framework/trust-list/tsp" -X PUT -d '{}')"
    echo "DELETE /tspa-service/tspa/v1/$framework/trust-list $(entry_code "/tspa-service/tspa/v1/$framework/trust-list" -X DELETE)"
    echo "GET  /tspa-service/actuator/health $(entry_code /tspa-service/actuator/health)"
    echo "GET  /tspa-service/api/docs $(entry_code /tspa-service/api/docs)"
    echo "GET  / $(entry_code /)"
    if entry --tls-max 1.2 -o /dev/null "https://$host/.well-known/did.json" >/dev/null 2>&1; then echo "TLS 1.2 accepted"; else echo "TLS 1.2 refused"; fi
  } >>"$1"
}
ids() { kc get "$@" -o json | jq -c '[.items[] | {kind, name: .metadata.name, uid: .metadata.uid}]'; }
kept=(service/tspa-public persistentvolumeclaim/tspa-public-data deployment/tspa-public configmap/tspa-did)
service_addresses() { kc get service tspa-public -o json | jq -c '{clusterIP: .spec.clusterIP, loadBalancerIP: .spec.loadBalancerIP, ports: .spec.ports}'; }
entry_pod() { kc get pods -l app.kubernetes.io/name=tspa-public -o jsonpath='{range .items[*]}{.metadata.uid} restarts {.status.containerStatuses[0].restartCount}{"\n"}{end}'; }
versions() { kc get deployment/tspa-public configmap/tspa-public service/tspa-public -o json | jq -c '[.items[].metadata.resourceVersion]'; }

# ---- before -------------------------------------------------------------------------------------
section "before"
forward_entry
documents "$out/documents-before.txt"
entry_as_expected() {
  local f=$1
  [ "$(grep -c '^GET .* 200 sha256 ' "$f")" = 3 ] && has '^HEAD /.well-known/did.json 200$' "$f" && has '^POST /.well-known/did.json 405$' "$f" \
    && has '^POST /.well-known/did-configuration.json 405$' "$f" && has '^PUT .* 404$' "$f" && has '^DELETE .* 404$' "$f" \
    && has '^GET  /tspa-service/actuator/health 404$' "$f" && has '^GET  /tspa-service/api/docs 404$' "$f" && has '^GET  / 404$' "$f" \
    && has '^TLS 1.2 refused$' "$f"
}
ok "the entry answers the TSPA's DID document, the trust list and its credential, and refuses writes, the TSPA's other paths and TLS 1.2 (documents-before.txt)" entry_as_expected "$out/documents-before.txt"
ok "the anchor's URL answers 404: no document is served yet" [ "$(entry_code "$route")" = 404 ]
run "$work/check-before.txt" check_anchor --did-json "$work/did.json" --key "$work/release.pub"
check_before() { [ "$rc" = 2 ] && has '^FAIL  served: .* status 404' "$work/check-before.txt" && has '^FAIL  served: the answer is the release' "$work/check-before.txt" && has '^PASS  key: ' "$work/check-before.txt"; }
ok "the check fails before the document is served (status 404, and not the release's bytes), and still finds the document to be the key's" check_before
leaf_before=$(leaf)
ids_before=$(ids "${kept[@]}")
addresses_before=$(service_addresses)
root_did_version=$(kc get configmap tspa-did -o jsonpath='{.metadata.resourceVersion}')
pod_before=$(entry_pod)

# ---- serve --------------------------------------------------------------------------------------
section "serve"
serve() { KUBE_CONTEXT=$ctx "$root/scripts/trust-anchor/serve.sh" --values "$work/values.json" "$@"; }
patch_caddyfile "$as_found"$'\n# a change made by hand'
state=$(versions)
run "$work/serve-edited.txt" serve --did-json "$work/did.json"
stops_on_a_hand_change() {
  [ "$rc" = 1 ] && has 'It was changed by hand' "$work/serve-edited.txt" && has '# a change made by hand' "$work/serve-edited.txt" \
    && has 'nothing was changed' "$work/serve-edited.txt" && [ "$(versions)" = "$state" ] && no_release
}
ok "over a Caddyfile changed by hand the step stops, shows the difference and writes nothing" stops_on_a_hand_change
patch_caddyfile "$as_found"
# A Deployment changed by hand: a memory limit raised with kubectl patch. The adoption would put the
# chart's limit back without a word; the step must stop and name the field.
memory_limit() {
  kc patch deployment tspa-public --type json -p "[{\"op\": \"replace\", \"path\": \"/spec/template/spec/containers/0/resources/limits/memory\", \"value\": \"$1\"}]" >/dev/null \
    && kc rollout status deployment/tspa-public --timeout=300s >/dev/null
}
memory_limit 384Mi
state=$(versions)
run "$work/serve-limit.txt" serve --did-json "$work/did.json"
stops_on_a_changed_deployment() {
  [ "$rc" = 1 ] && has 'resources.limits.memory: the zone "384Mi", the chart "128Mi"$' "$work/serve-limit.txt" \
    && [ "$(grep -c '^serve:   ' "$work/serve-limit.txt")" = 1 ] && has 'nothing was changed' "$work/serve-limit.txt" \
    && [ "$(versions)" = "$state" ] && no_release
}
ok "over a Deployment changed by hand (a memory limit raised) the step stops, names that one field and writes nothing" stops_on_a_changed_deployment
memory_limit 128Mi
pod_before=$(entry_pod)
# A kubectl that is refused the read of the Deployment, as a role without that right would be, or a
# connection lost at that moment: the answer "could not read" must not be taken for "is not there".
mkdir "$work/refused-read"
# shellcheck disable=SC2016 # the wrapper's own variables
printf '#!/usr/bin/env bash\nfor a in "$@"; do [ "$a" != deployment ] || { echo "Error from server (Forbidden): deployments.apps is forbidden" >&2; exit 1; }; done\nexec %q "$@"\n' \
  "$(command -v kubectl)" >"$work/refused-read/kubectl"
chmod +x "$work/refused-read/kubectl"
state=$(versions)
run "$work/serve-unread.txt" env PATH="$work/refused-read:$PATH" KUBE_CONTEXT="$ctx" "$root/scripts/trust-anchor/serve.sh" --values "$work/values.json" --did-json "$work/did.json"
not_a_first_install() {
  [ "$rc" = 1 ] && has 'could not read the Deployment tspa-public: Error from server (Forbidden)' "$work/serve-unread.txt" \
    && ! has 'a first install' "$work/serve-unread.txt" && has 'nothing was changed' "$work/serve-unread.txt" && [ "$(versions)" = "$state" ] && no_release
}
ok "a read of the Deployment that fails is not taken for a first install: the step stops and writes nothing" not_a_first_install
run "$work/serve-two-files.txt" env KUBECONFIG="$work/kubeconfig:$work/kubeconfig" KUBE_CONTEXT="$ctx" "$root/scripts/trust-anchor/serve.sh" --values "$work/values.json" --did-json "$work/did.json"
two_files() { [ "$rc" = 64 ] && has 'KUBECONFIG names several files' "$work/serve-two-files.txt" && [ "$(versions)" = "$state" ] && no_release; }
ok "with several kubeconfig files the step does not start: files that name a user alike would give one zone the other's credential" two_files
run "$work/serve-other.txt" serve --did-json "$work/other-did.json"
refuses_another_did() {
  [ "$rc" = 1 ] && has 'the chart refuses the document: releaseKeys.document is the document of "did:web:other.kind.test:' "$work/serve-other.txt" \
    && [ "$(versions)" = "$state" ] && no_release
}
ok "another DID's document is refused before the cluster is read, with the chart's own reason; nothing is written" refuses_another_did
run "$work/serve-dry-run.txt" serve --did-json "$work/did.json" --dry-run
dry_run_writes_nothing() {
  [ "$rc" = 0 ] && has 'the API server accepted 3 objects (2 ConfigMap, 1 Deployment) and stored nothing' "$work/serve-dry-run.txt" \
    && has 'the adoption changes three things on the Deployment and no other' "$work/serve-dry-run.txt" && [ "$(versions)" = "$state" ] \
    && [ -z "$(kc get configmap tspa-public-release-keys --ignore-not-found -o name)" ] && no_release
}
ok "the dry run is accepted by the API server and writes nothing: no release, no document, the same objects" dry_run_writes_nothing
run "$work/serve.txt" serve --did-json "$work/did.json"
sed "s#$work#<work>#g" "$work/serve.txt" >"$out/serve.txt"
adoption() {
  [ "$rc" = 0 ] && has 'adopting the entry created with kubectl' "$work/serve.txt" && has 'release tspa-public revision 1;' "$work/serve.txt" \
    && has 'a new pod serves' "$work/serve.txt" && [ "$(helm status tspa-public --namespace "$ns" -o json | jq -r .info.status)" = deployed ]
}
ok "the adoption: the step takes the entry over and reaches a ready release, revision 1 (serve.txt)" adoption

# ---- after --------------------------------------------------------------------------------------
section "after"
forward_entry
ok "the Service, the claim, the Deployment and the TSPA's DID document are the objects they were (same UIDs)" [ "$(ids "${kept[@]}")" = "$ids_before" ]
ok "the Service keeps its cluster address, its load balancer address and its node port" [ "$(service_addresses)" = "$addresses_before" ]
ok "the TSPA's DID document was not written (resourceVersion $root_did_version)" [ "$(kc get configmap tspa-did -o jsonpath='{.metadata.resourceVersion}')" = "$root_did_version" ]
pod=$(entry_pod)
one_new_pod() { [ "$(wc -l <<<"$pod" | tr -d ' ')" = 1 ] && [ "${pod%% *}" != "${pod_before%% *}" ] && [[ $pod == *" restarts 0" ]]; }
ok "one new pod serves, never restarted" one_new_pod
leaf_after=$(leaf)
same_certificate() { [ -n "$leaf_before" ] && [ "$leaf_after" = "$leaf_before" ]; }
ok "the certificate is the one served before: the claim kept it across the new pod" same_certificate
taken_over() {
  [ "$(helm get manifest tspa-public --namespace "$ns" | grep -c '^kind: ')" = 3 ] \
    && [ "$(kc get configmap tspa-public -o jsonpath='{.metadata.annotations.meta\.helm\.sh/release-name}')" = tspa-public ] \
    && [ "$(kc get deployment tspa-public -o jsonpath='{.metadata.annotations.meta\.helm\.sh/release-name}')" = tspa-public ] \
    && [ -n "$(caddyfile_owner)" ] && [ "$(caddyfile_owner)" != kubectl-patch ]
}
ok "the release holds the three objects; the Caddyfile's field now belongs to $(caddyfile_owner), no longer to kubectl patch" taken_over
documents "$out/documents-after.txt"
ok "every public document answers as before, byte for byte, and every refusal is the same (documents-after.txt)" diff "$out/documents-before.txt" "$out/documents-after.txt"
run "$work/check-served.txt" check_anchor --did-json "$work/did.json" --key "$work/release.pub" --out "$work/check-served"
check_served() { [ "$rc" = 0 ] && [ "$(grep -c '^PASS' "$work/check-served.txt")" = 4 ] && cmp "$work/check-served/served.json" "$work/did.json"; }
ok "the check passes: the document is served at $url byte for byte, over an entry that refuses TLS 1.2, and is the key's" check_served
cp "$work/did.json" "$out/did.json"
cp "$work/check-served/served.headers" "$out/served.headers" 2>/dev/null || : >"$out/served.headers"
served_as_a_document() { grep -qi '^content-type: application/json' "$out/served.headers" && [ "$(entry_code "$route" -I)" = 200 ] && [ "$(entry_code "$route" -X POST -d x)" = 405 ]; }
ok "it is served as application/json, HEAD answered, POST refused (405)" served_as_a_document
beside=""
for p in "/$keys_path/" "/$keys_path" "/$keys_path/..data/did.json" "$route/" "/$keys_path/other.json" "/${keys_path%%/*}/did.json" "$route.bak" "/$keys_path/../../etc/caddy/Caddyfile"; do
  beside+="$(entry_code "$p" --path-as-is) "
done
ok "nothing beside the document is served under its path: eight neighbouring paths answer $beside" [ "$beside" = "404 404 404 404 404 404 404 404 " ]

# ---- linked -------------------------------------------------------------------------------------
section "linked"
both_zones=(--pointer "zone-a.$framework" --pointer "zone-b.$framework")
run "$work/check-unlinked.txt" check_anchor --did-json "$work/did.json" --key "$work/release.pub" --tcr "http://127.0.0.1:$tcr_port" "${both_zones[@]}"
unlinked() {
  [ "$rc" = 1 ] && has '^FAIL  linked: .*: the trust list of [^;]* does not name it as an active service (found: no entry)$' "$work/check-unlinked.txt" \
    && has '^PASS  linked: every pointer asked leads to a trust framework' "$work/check-unlinked.txt" && [ "$(grep -c '^PASS  served' "$work/check-unlinked.txt")" = 3 ]
}
ok "served but not in the trust list: the check fails on the link alone" unlinked
ok "the DID enters the trust list as an entry of the file, written by the reconciler" reconcile "$work/list-linked.json"
run "$work/check-linked.txt" check_anchor --did-json "$work/did.json" --key "$work/release.pub" --tcr "http://127.0.0.1:$tcr_port" "${both_zones[@]}" \
  --service-name release-signing --out "$work/check-linked"
linked() { [ "$rc" = 0 ] && [ "$(grep -c '^PASS' "$work/check-linked.txt")" = 6 ] && has "^PASS  linked: $did is an active service release-signing in the verified trust list" "$work/check-linked.txt"; }
ok "the check passes whole: served, the key's, and the active service release-signing of the list the resolver read from both zones' pointers" linked
run "$work/check-other-name.txt" check_anchor --did-json "$work/did.json" --tcr "http://127.0.0.1:$tcr_port" "${both_zones[@]}" --service-name zero-trust-connector
other_name() { [ "$rc" = 1 ] && has '^FAIL  linked: .* does not name it as an active service zero-trust-connector (found: release-signing active)$' "$work/check-other-name.txt"; }
ok "asked for another service name, the same entry fails the link: the DID is listed, but not as that service" other_name
cp "$work/check-linked/resolve.json" "$out/resolve.json" 2>/dev/null || echo '{}' >"$out/resolve.json"
# shellcheck disable=SC2016 # a jq program, its variables are jq's
ok "the entry the resolver returns names the DID, the service release-signing and the document's URL (resolve.json)" \
  jq -e --arg did "$did" --arg url "$url" '[.resolvedResults[].resolvedDoc.endpoints[].trustList.TSPServices.TSPService[] | select(.ServiceTypeIdentifier == $did)]
    | length == 1 and all(.[]; .ServiceName == "release-signing" and .ServiceDigitalIdentity.DigitalId.DID == $did and .AdditionalServiceInformation.ServiceSupplyPoint == $url)' "$out/resolve.json"
run "$work/check-did-required.txt" check_anchor --did-json "$work/did.json" --tcr "http://127.0.0.1:$tcr_port" "${both_zones[@]}" --require-did-verified
did_required() { [ "$rc" = 1 ] && has '^FAIL  linked: .*, each under a verified DID configuration: the DID configuration of [^;]* was not verified$' "$work/check-did-required.txt"; }
ok "with the framework's DID check required, a resolver that did not verify it fails the link (the stand-in verifies none)" did_required
run "$work/check-unverified.txt" check_anchor --did-json "$work/did.json" --tcr "http://127.0.0.1:$unverified_port" "${both_zones[@]}"
unverified() { [ "$rc" = 1 ] && has '^FAIL  linked: .*: the trust-list credential of [^;]* was not verified; the trust list of [^;]* does not name it as an active service (found: release-signing active)$' "$work/check-unverified.txt"; }
ok "a resolver that could not verify the list's credential fails the link" unverified
ok "the entry is suspended in the file and the reconciler follows" reconcile "$work/list-suspended.json"
run "$work/check-suspended.txt" check_anchor --did-json "$work/did.json" --tcr "http://127.0.0.1:$tcr_port" "${both_zones[@]}"
suspended() { [ "$rc" = 1 ] && has '^FAIL  linked: .* does not name it as an active service (found: release-signing suspended)$' "$work/check-suspended.txt"; }
ok "a suspended entry fails the link" suspended
ok "the entry is active again" reconcile "$work/list-linked.json"
public_key "$work/other.pub"
run "$work/check-other-key.txt" check_anchor --did-json "$work/did.json" --key "$work/other.pub"
other_key() { [ "$rc" = 1 ] && has '^FAIL  key: ' "$work/check-other-key.txt" && [ "$(grep -c '^PASS  served' "$work/check-other-key.txt")" = 3 ]; }
ok "another key fails the key stage: the document is not what that key gives" other_key
sed 's/"JsonWebKey2020"/"JsonWebKey2020" /' "$work/did.json" >"$work/one-byte-off.json"
run "$work/check-one-byte.txt" check_anchor --did-json "$work/one-byte-off.json"
one_byte_off() {
  [ "$rc" = 1 ] && has '^FAIL  served: the answer is the release' "$work/check-one-byte.txt" && jq -e . "$work/one-byte-off.json" >/dev/null \
    && [ $(($(wc -c <"$work/one-byte-off.json") - $(wc -c <"$work/did.json"))) = 1 ]
}
ok "a release document one byte longer than the served one fails the byte comparison (the same JSON, other bytes)" one_byte_off
jq -n --arg did "$did" --arg sha "$(sha "$work/did.json")" '{tag: "v0.0.0-proof", trustAnchor: $did, assets: [{name: "did.json", kind: "did-document", sha256: $sha}]}' >"$work/manifest.json"
jq '.trustAnchor = null' "$work/manifest.json" >"$work/manifest-none.json"
run "$work/check-manifest.txt" check_anchor --did-json "$work/did.json" --manifest "$work/manifest.json"
rc_named=$rc
run "$work/check-manifest-none.txt" check_anchor --did-json "$work/did.json" --manifest "$work/manifest-none.json"
manifests() { [ "$rc_named" = 0 ] && has '^PASS  release: ' "$work/check-manifest.txt" && [ "$rc" = 1 ] && has '^FAIL  release: ' "$work/check-manifest-none.txt"; }
ok "a release manifest naming the DID and the document's sha256 passes the release stage; one without a trust anchor fails it" manifests

# ---- later --------------------------------------------------------------------------------------
section "later"
forward_entry
pod=$(entry_pod)
same_pod() { [ "$(entry_pod)" = "$pod" ]; }
public_key "$work/next.pub"
did_document "$host/$keys_path" "$work/next.pub" "$work/next-did.json"
run "$work/serve-next.txt" serve --did-json "$work/next-did.json"
second_revision() { [ "$rc" = 0 ] && has 'release tspa-public revision 2;' "$work/serve-next.txt" && has 'the same pod serves' "$work/serve-next.txt" && same_pod; }
ok "a new signing key's document is a second revision on the same pod" second_revision
wait_for=300
t0=$(date +%s)
run "$work/check-next.txt" check_anchor --did-json "$work/next-did.json" --key "$work/next.pub"
new_document() { [ "$rc" = 0 ] && same_pod; }
ok "the new document is served byte for byte $(($(date +%s) - t0)) s later by the same pod, not restarted" new_document
wait_for=0
run "$work/check-old.txt" check_anchor --did-json "$work/did.json"
old_document() { [ "$rc" = 1 ] && has '^FAIL  served: the answer is the release' "$work/check-old.txt"; }
ok "the old document now fails the check" old_document

# An edit by hand, then a refused Helm run. The route is taken out by hand (kubectl patch owns the
# Caddyfile's field again), then Helm runs without --force-conflicts and the API server refuses it on
# that field. The step run after it must end with the route served although no pod is replaced: Caddy
# watches its Caddyfile.
with_route=$(kc get configmap tspa-public -o jsonpath='{.data.Caddyfile}')
patch_caddyfile "$as_found"
for _ in $(seq 1 100); do [ "$(entry_code "$route")" = 404 ] && break; sleep 3; done
route_taken_out() { [ "$(entry_code "$route")" = 404 ] && [ "$(entry_code /.well-known/did.json)" = 200 ] && same_pod; }
ok "a Caddyfile written in place is loaded by the running pod: the route is gone, the TSPA's DID document answers, no restart" route_taken_out
run "$work/helm-refused.txt" helm upgrade tspa-public "$chart" --namespace "$ns" --values "$work/values.json" \
  --set-file "releaseKeys.document=$work/next-did.json" --take-ownership
helm_refused() { [ "$rc" != 0 ] && has 'conflict with "kubectl-patch".*\.data\.Caddyfile' "$work/helm-refused.txt"; }
ok "Helm without --force-conflicts is refused on the field kubectl patch owns" helm_refused
run "$work/serve-again.txt" serve --did-json "$work/next-did.json"
runs_again() { [ "$rc" = 0 ] && has 'the same pod serves' "$work/serve-again.txt" && same_pod; }
ok "the step run after the refused one succeeds, on the same pod" runs_again
wait_for=300
run "$work/check-again.txt" check_anchor --did-json "$work/next-did.json"
wait_for=0
served_again() { [ "$rc" = 0 ] && [ "$(kc get configmap tspa-public -o jsonpath='{.data.Caddyfile}')" = "$with_route" ] && same_pod; }
ok "and the document is served again by that pod, not restarted, under the chart's Caddyfile" served_again

run "$work/uninstall.txt" helm uninstall tspa-public --namespace "$ns"
sleep 5
still_serving() {
  no_release && [ "$(kc get deployment/tspa-public configmap/tspa-public configmap/tspa-public-release-keys -o name | wc -l | tr -d ' ')" = 3 ] \
    && [ "$(entry_code "$route")" = 200 ] && [ "$(entry_code /.well-known/did.json)" = 200 ] && same_pod
}
ok "after helm uninstall the entry still serves both documents from the same pod: the three objects are kept" still_serving
run "$work/serve-reinstall.txt" serve --did-json "$work/next-did.json"
installs_again() { [ "$rc" = 0 ] && has 'release tspa-public revision 1;' "$work/serve-reinstall.txt" && has 'the same pod serves' "$work/serve-reinstall.txt" && same_pod; }
ok "the step installs the release again over the kept objects, on the same pod" installs_again

# The document's path changes in the values, and the chart's Caddyfile with it. The entry then runs a
# Caddyfile that neither rendering of the chart gives any more, the one the release applied last: the
# step must apply the change, not take it for an edit by hand.
moved_path=ztd/release-keys-moved
jq --arg p "$moved_path" '.releaseKeys = {path: $p}' "$work/values.json" >"$work/values-moved.json"
did_document "$host/$moved_path" "$work/next.pub" "$work/moved-did.json"
run "$work/serve-moved.txt" env KUBE_CONTEXT="$ctx" "$root/scripts/trust-anchor/serve.sh" --values "$work/values-moved.json" --did-json "$work/moved-did.json"
chart_change_applied() {
  [ "$rc" = 0 ] && has "the entry runs the Caddyfile of the release's revision 1; the chart's has changed since, and this run applies it" "$work/serve-moved.txt" \
    && has 'release tspa-public revision 2;' "$work/serve-moved.txt"
}
ok "a Caddyfile the chart now renders differently (the document's path moved in the values) is applied by the step: the entry ran what the release's last revision held, not an edit by hand" chart_change_applied
forward_entry
wait_for=300
run "$work/check-moved.txt" check_anchor --did-json "$work/moved-did.json" --key "$work/next.pub"
wait_for=0
moved() { [ "$rc" = 0 ] && [ "$(entry_code "/$moved_path/did.json")" = 200 ] && [ "$(entry_code "$route")" = 404 ] && [ "$(entry_code /.well-known/did.json)" = 200 ]; }
ok "the document is served where its new DID resolves, the old path answers 404 and the TSPA's DID document still answers" moved

uncommitted=$(git -C "$root" status --porcelain | grep -cv " ${out#"$root"/}/" || true)
jq -n --arg started "$started" --arg finished "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg commit "$(git -C "$root" rev-parse HEAD)" \
  --argjson uncommitted "$uncommitted" --arg did "$did" --arg url "$url" \
  --arg kind "$(kind version | cut -d' ' -f2)" --arg node "$(kubectl get nodes -o jsonpath='{.items[0].status.nodeInfo.kubeletVersion}')" \
  --arg helm "$(helm version --short)" --arg go "$(go version | cut -d' ' -f3)" --arg curl "$(curl --version | head -1 | cut -d' ' -f1-2)" \
  --arg caddy "$(kc get deployment tspa-public -o jsonpath='{.spec.template.spec.containers[0].image}')" --arg python "$python_image" \
  --arg sha "$(sha "$out/did.json")" --argjson checks "$checks" --argjson failures "$failures" \
  '{started: $started, finished: $finished, commit: $commit, uncommittedFilesOutsideTheRecord: $uncommitted, did: $did, url: $url,
    documentSha256: $sha, versions: {kind: $kind, kubernetes: $node, helm: $helm, go: $go, curl: $curl},
    images: {entry: $caddy, standIns: $python},
    standIns: {tspa: "scripts/train-publish/fake_tspa.py", resolver: "scripts/train-resolve/fake_tcr.py"},
    checks: $checks, failures: $failures}' >"$out/environment.json"
echo "$checks checks, $failures failed" | tee -a "$out/verdict.txt"
exit "$failures"
