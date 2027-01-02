#!/usr/bin/env bash
# verify-dependencies: from inside a deployed zone, checks that the external dependencies the
# demonstrator relies on are reachable and answer with their expected interfaces (TDR-BDD-10).
# It installs, upgrades and uninstalls nothing; it creates short-lived probe objects labelled
# app.kubernetes.io/part-of=verify-dependencies and removes them at the end and from an EXIT trap.
#
#   KUBE_CONTEXT=zerotrust-b ZTD_CONFIRM_CLUSTER=zerotrust-b \
#     FACIS_OIDC_ISSUER=https://<the public host of Keycloak>/realms/facis-ztd scripts/verify-dependencies/verify.sh
#
# Endpoints, none typed here:
#   Keycloak   the realm issuer, FACIS_OIDC_ISSUER: the release's keycloak.publicUrl + /realms/facis-ztd,
#              never the chart's default; its OIDC discovery document, then the JWKS it names.
#   TSPA       did:web of the TRAIN trust scheme (TSPA_DID; the URI record behind the zones' pointers,
#              docs/evidences/tcr-source-build-2026-12-02): its DID document, the gx-trust-list-issuer
#              service it names (the trust-list credential), and the credential's trustlistURI.
#   TCR        where the zone runs one (Service tcr in ztd-mgmt, deployment/helm/tcr): POST
#              /tcr/v1/resolve for the zone's trust domain as pointer and the gateway's identity as key
#              (docs/train-resolve.md, DefaultKey), asked by a meshed stand-in with the identity the
#              zone's mesh rule atls-gateway-to-tcr admits, behind a probe-scoped network opening.
#
# The probe for Keycloak and the TSPA runs in ztd-network-check, the zone's diagnostics namespace
# (no injection, no default deny). The record is evidence.md, verdict.txt, environment.json and the
# answers as <name>.json (public documents only); every address is masked, and the host of Keycloak
# is written as keycloak.example.org.
# Exit: 0 all checks passed; 1-124 failed checks; 125 refused, nothing created.
set -uo pipefail
PROOF_NAME=verify-dependencies
case ${1:-} in -h|--help) sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 0;; '') ;; *) echo "$PROOF_NAME: unknown argument: $1" >&2; exit 125;; esac
REPO=$(git rev-parse --show-toplevel); cd "$REPO" || exit 125
CHART=$REPO/deployment/helm/ztd
# shellcheck source=scripts/lib/proof.sh disable=SC2034
. scripts/lib/proof.sh
proof_refuse_ci
KC_ISSUER=${FACIS_OIDC_ISSUER:-}
[[ "$KC_ISSUER" =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?/realms/facis-ztd$ ]] \
  || { echo "$PROOF_NAME: set FACIS_OIDC_ISSUER to the realm issuer, https://<the public host of Keycloak>/realms/facis-ztd" >&2; exit 125; }
CONTEXT=${KUBE_CONTEXT:-$(kubectl config current-context)}
PROOF_OTHER_CONTEXT="the probes run inside a zone"
proof_guard_context
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
proof_run_dir verify-dependencies; proof_run_dir_new
mkdir -p "$EVID" || exit 125
OUT=$EVID/evidence.md; : >"$OUT"; failures=0

PART=app.kubernetes.io/part-of=verify-dependencies
RUN=dep-$(date -u +%H%M%S)-$RANDOM
CURL_IMAGE=docker.io/curlimages/curl:8.10.1@sha256:d9b4541e214bcd85196d6e92e2753ac6d0ea699f0af5741f8c6cccbfcf00ef4b
EXT_NS=ztd-network-check
TSPA_DID=${TSPA_DID:-did:web:tspa.facis.cloud}
TD=$(yaml_get "$ZONE_VALUES" zone trustDomain 2>/dev/null || true)
TCR_NS=ztd-mgmt TCR_CALLER_NS=ztd-data TCR_CALLER_SA=atls-gateway

if [ -n "$(k get pods,serviceaccounts,networkpolicies -A -l "$PART" -o name 2>/dev/null)" ]; then
  echo "$PROOF_NAME: refusing to start: objects labelled $PART remain from an earlier run" >&2; exit 125
fi

# Every object of the run carries the label; the cleanup deletes by it.
cleanup() {
  trap '' INT TERM
  k delete pods,networkpolicies,serviceaccounts -A -l "$PART" --ignore-not-found --timeout=120s >/dev/null 2>&1
}
trap cleanup EXIT
apply() { k apply -f - >/dev/null; }

# fetch <ns> <pod> <name> <url> [curl args...]: the body to <name>.json, the status on stdout
fetch() {
  local ns=$1 pod=$2 name=$3 url=$4; shift 4
  local out rc
  out=$(k -n "$ns" exec "$pod" -c app -- curl -sS -m 20 -o "/tmp/$name" -w '%{http_code} %{exitcode}' "$@" "$url" 2>&1); rc=$?
  k -n "$ns" exec "$pod" -c app -- cat "/tmp/$name" >"$EVID/$name.json" 2>/dev/null || : >"$EVID/$name.json"
  [ $rc -eq 0 ] || out="error: $out"
  printf '%s' "$out"
}
# jcheck <file> <jq filter>: the filter holds (true) for the JSON file
jcheck() { jq -e "$2" "$1" >/dev/null 2>&1; }

say "# Dependency reachability from \`$CONTEXT\`" ''
dirty=false; [ -n "$(git status --porcelain)" ] && dirty=true
say "Run \`$RUN\`, started $started; commit \`$(git rev-parse --short HEAD)\`, dirty: $dirty."
say "Zone file \`${ZONE_VALUES#"$REPO"/}\`, trust domain \`${TD:-none}\`. Every address is written as \`<address>\`, the host of Keycloak as \`keycloak.example.org\`."

section "Probe pod in $EXT_NS"
pod=probe-$RUN
apply <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $pod, namespace: $EXT_NS, labels: {app.kubernetes.io/part-of: verify-dependencies, ztd.facis.io/run: $RUN}}
spec:
  activeDeadlineSeconds: 1800
  terminationGracePeriodSeconds: 2
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 100, seccompProfile: {type: RuntimeDefault}}
  containers:
  - name: app
    image: $CURL_IMAGE
    command: [sleep, "1700"]
    securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
EOF
k -n "$EXT_NS" wait --for=condition=Ready "pod/$pod" --timeout=180s >/dev/null 2>&1
check $? "probe pod $EXT_NS/$pod Running (image \`$CURL_IMAGE\`, no proxy)"

section "Keycloak"
r=$(fetch "$EXT_NS" "$pod" keycloak-discovery "$KC_ISSUER/.well-known/openid-configuration")
f=$EVID/keycloak-discovery.json
[ "$r" = "200 0" ] && jcheck "$f" ".issuer == \"$KC_ISSUER\" and (.authorization_endpoint|startswith(\"$KC_ISSUER\")) and (.token_endpoint|startswith(\"$KC_ISSUER\")) and (.jwks_uri|startswith(\"$KC_ISSUER\"))"
check $? "Keycloak OIDC discovery \`$KC_ISSUER/.well-known/openid-configuration\`: HTTP 200 over verified TLS, issuer equal to the configured realm, authorization, token and JWKS endpoints under it" "status and curl exit: $r"
jwks=$(jq -r '.jwks_uri // empty' "$f" 2>/dev/null)
r=$(fetch "$EXT_NS" "$pod" keycloak-jwks "${jwks:-$KC_ISSUER/protocol/openid-connect/certs}")
[ "$r" = "200 0" ] && jcheck "$EVID/keycloak-jwks.json" '[.keys[] | select(.use == "sig" and .kid != null)] | length >= 1'
check $? "Keycloak JWKS \`${jwks:-none}\`: HTTP 200, at least one signing key" "status and curl exit: $r; keys: $(jq -c '[.keys[]? | {kid, kty, alg, use}]' "$EVID/keycloak-jwks.json" 2>/dev/null)"

section "TSPA (TRAIN trust list)"
# The zone that hosts the TSPA (zone B: ztd-train/tspa-public, a LoadBalancer) admits outside callers and
# its own TCR only (NetworkPolicies tspa-public, ztd-tcr-to-tspa-public). A pod of that zone calling the
# public name hairpins to the balancer and arrives as itself, so the probe pod is dropped there by
# design: on that zone the TSPA's interface is read through the TCR (section TCR), and the probe pod's
# outcome is recorded without being counted.
TSPA_HOSTED=""
k -n ztd-train get service tspa-public >/dev/null 2>&1 && TSPA_HOSTED="this zone hosts the TSPA behind ztd-train/tspa-public"
tspa_check() {
  if [ -z "$TSPA_HOSTED" ]; then check "$@"; return; fi
  say "- recorded, not counted ($TSPA_HOSTED): $2"; [ $# -gt 2 ] && say "  $3"; return 0
}
did_url="https://${TSPA_DID#did:web:}/.well-known/did.json"
r=$(fetch "$EXT_NS" "$pod" tspa-did "$did_url")
f=$EVID/tspa-did.json
[ "$r" = "200 0" ] && jcheck "$f" ".id == \"$TSPA_DID\" and ([.service[]? | select(.type == \"gx-trust-list-issuer\")] | length >= 1) and (.verificationMethod | length >= 1)"
tspa_check $? "TSPA DID document \`$did_url\`: HTTP 200, id \`$TSPA_DID\`, a verification method and a gx-trust-list-issuer service" "status and curl exit: $r"
vc_url=$(jq -r '[.service[]? | select(.type == "gx-trust-list-issuer") | .serviceEndpoint][0] // empty' "$f" 2>/dev/null)
r=$(fetch "$EXT_NS" "$pod" tspa-vc "${vc_url:-$did_url}")
f=$EVID/tspa-vc.json
[ -n "$vc_url" ] && [ "$r" = "200 0" ] && jcheck "$f" ".issuer == \"$TSPA_DID\" and (.proof.verificationMethod | startswith(\"$TSPA_DID#\")) and (.credentialSubject.trustlistURI | startswith(\"https://\"))"
tspa_check $? "TSPA trust-list credential \`${vc_url:-none}\`: HTTP 200, issued by \`$TSPA_DID\`, a proof by one of its keys, a trustlistURI" "status and curl exit: $r"
tl_url=$(jq -r '.credentialSubject.trustlistURI // empty' "$f" 2>/dev/null)
r=$(fetch "$EXT_NS" "$pod" tspa-trust-list "${tl_url:-$did_url}")
f=$EVID/tspa-trust-list.json
[ -n "$tl_url" ] && [ "$r" = "200 0" ] && jcheck "$f" '[.. | .TSPName? // empty] | length >= 1'
tspa_check $? "TSPA trust list \`${tl_url:-none}\`: HTTP 200, at least one trust service provider entry" "status and curl exit: $r; entries: $(jq -c '[.. | .TSPName? // empty]' "$f" 2>/dev/null)"

section "TCR"
if ! k -n "$TCR_NS" get service tcr >/dev/null 2>&1; then
  say "- n/a: the zone runs no TCR (no Service \`tcr\` in \`$TCR_NS\`)."
else
  # The live mesh rule atls-gateway-to-tcr names its caller's principal; the stand-in takes that
  # service account, so the mesh admits it as it would the gateway. The probe-scoped NetworkPolicy
  # pair admits this run's stand-in only, to the TCR on 8087 only.
  principal=$(k -n "$TCR_NS" get authorizationpolicy allow-atls-gateway-to-tcr -o jsonpath='{.spec.rules[0].from[0].source.principals[0]}' 2>/dev/null)
  netfrom=$(k -n "$TCR_NS" get networkpolicy allow-atls-gateway-to-tcr-ingress -o jsonpath='{.spec.ingress[0].from[0].namespaceSelector.matchLabels.kubernetes\.io/metadata\.name}' 2>/dev/null)
  say "- The zone's lane atls-gateway-to-tcr: mesh rule principal \`${principal:-none}\`; network ingress from namespace \`${netfrom:-none}\`."
  [[ $principal == */ns/*/sa/* ]] && { TCR_CALLER_NS=${principal#*/ns/}; TCR_CALLER_NS=${TCR_CALLER_NS%%/*}; TCR_CALLER_SA=${principal##*/sa/}; }
  [ "$netfrom" = "$TCR_CALLER_NS" ] || say "- The two layers of the lane name different namespaces: no caller passes both of them as deployed."
  say "- The stand-in takes the mesh rule's principal; a probe-scoped NetworkPolicy pair admits it, and nothing else, to the TCR on 8087 for this run."
  sa_created=0
  if ! k -n "$TCR_CALLER_NS" get serviceaccount "$TCR_CALLER_SA" >/dev/null 2>&1; then
    apply <<EOF
apiVersion: v1
kind: ServiceAccount
metadata: {name: $TCR_CALLER_SA, namespace: $TCR_CALLER_NS, labels: {app.kubernetes.io/part-of: verify-dependencies}}
EOF
    sa_created=1
  fi
  caller=tcr-caller-$RUN
  apply <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: opening-$RUN, namespace: $TCR_CALLER_NS, labels: {app.kubernetes.io/part-of: verify-dependencies}}
spec:
  podSelector: {matchLabels: {ztd.facis.io/run: $RUN}}
  policyTypes: [Egress]
  egress:
  - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: $TCR_NS}}, podSelector: {matchLabels: {app.kubernetes.io/name: tcr}}}]
    ports: [{port: 8087, protocol: TCP}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: opening-$RUN, namespace: $TCR_NS, labels: {app.kubernetes.io/part-of: verify-dependencies}}
spec:
  podSelector: {matchLabels: {app.kubernetes.io/name: tcr}}
  policyTypes: [Ingress]
  ingress:
  - from: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: $TCR_CALLER_NS}}, podSelector: {matchLabels: {ztd.facis.io/run: $RUN}}}]
    ports: [{port: 8087, protocol: TCP}]
EOF
  apply <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $caller, namespace: $TCR_CALLER_NS, labels: {app.kubernetes.io/part-of: verify-dependencies, ztd.facis.io/run: $RUN, spiffe.io/spire-managed-identity: "true"}}
spec:
  activeDeadlineSeconds: 1800
  terminationGracePeriodSeconds: 2
  serviceAccountName: $TCR_CALLER_SA
  containers:
  - name: app
    image: $CURL_IMAGE
    command: [sleep, "1700"]
    securityContext: {runAsNonRoot: true, runAsUser: 100, allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
EOF
  k -n "$TCR_CALLER_NS" wait --for=condition=Ready "pod/$caller" --timeout=240s >/dev/null 2>&1
  check $? "meshed stand-in $TCR_CALLER_NS/$caller Running with service account \`$TCR_CALLER_SA\` (created by this run: $sa_created)" \
    "containers: $(k -n "$TCR_CALLER_NS" get pod "$caller" -o jsonpath='{.spec.containers[*].name} {.spec.initContainers[*].name}' 2>/dev/null)"
  body=$(jq -cn --arg k "spiffe://$TD/gateway" --arg p "$TD" '{issuer: $k, trustSchemePointers: [$p], endpointTypes: ["gx-trust-list-issuer"]}')
  say "- Request: \`POST http://tcr.$TCR_NS.svc.cluster.local:8087/tcr/v1/resolve\` \`$body\`"
  r=""; for _ in 1 2 3; do
    r=$(fetch "$TCR_CALLER_NS" "$caller" tcr-resolve "http://tcr.$TCR_NS.svc.cluster.local:8087/tcr/v1/resolve" -X POST -H 'Content-Type: application/json' -d "$body")
    [ "$r" = "200 0" ] && break; sleep 5
  done
  f=$EVID/tcr-resolve.json
  [ "$r" = "200 0" ] && jcheck "$f" "([.trustSchemePointers[] | select(.pointer == \"$TD\" and .error == null and (.dids | index(\"$TSPA_DID\")))] | length == 1)
      and ([.resolvedResults[] | select(.did == \"$TSPA_DID\" and .resolvedDoc.didVerified == true)
            | .resolvedDoc.endpoints[] | select(.vcVerified == true and .trustList != null)] | length >= 1)"
  check $? "TCR resolve: HTTP 200 through the mesh; pointer \`$TD\` resolved in DNS to \`$TSPA_DID\`; its DID document verified; an endpoint with the trust-list credential verified and the trust list read" \
    "status and curl exit: $r; $(jq -c '{pointers: .trustSchemePointers, results: [.resolvedResults[]? | {did, didVerified: .resolvedDoc.didVerified, endpoints: [.resolvedDoc.endpoints[]? | {vcUri, tlUri, vcVerified, entry: .trustList.TSPName}]}]}' "$f" 2>/dev/null)"
fi

section "Cleanup"
cleanup; trap - EXIT
sleep 3
left=$(k get pods,serviceaccounts,networkpolicies -A -l "$PART" -o name 2>/dev/null)
[ -z "$left" ]
check $? "every object labelled $PART removed" "${left:-none left}"

{
  echo "{\"proof\":\"verify-dependencies\",\"run\":\"$RUN\",\"context\":\"$CONTEXT\",\"started\":\"$started\",\"finished\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\","
  echo "\"commit\":\"$(git rev-parse HEAD)\",\"dirty\":$dirty,\"failures\":$failures,"
  echo "\"kubernetes\":$(k version -o json 2>/dev/null | jq -c '.serverVersion.gitVersion'),\"keycloakIssuer\":\"$KC_ISSUER\",\"tspaDid\":\"$TSPA_DID\",\"trustDomain\":\"$TD\"}"
} | jq . >"$EVID/environment.json"
grep -E '^- (PASS|\*\*FAIL\*\*)' "$OUT" | sed 's/\*\*//g' >"$EVID/verdict.txt"
if [ "$failures" -eq 0 ]; then echo "verdict: all checks passed" >>"$EVID/verdict.txt"; else echo "verdict: $failures failed" >>"$EVID/verdict.txt"; fi
kc_host=${KC_ISSUER#https://}; kc_host=${kc_host%%[:/]*}
for f in "$OUT" "$EVID/verdict.txt" "$EVID"/*.json; do
  python3 -c 'import re, sys
sys.stdout.buffer.write(re.sub(re.escape(sys.argv[2].encode()), b"keycloak.example.org", open(sys.argv[1], "rb").read(), flags=re.I))' \
    "$f" "$kc_host" >"$f.masked" && mv "$f.masked" "$f"
  proof_mask "$f" >"$f.masked" && mv "$f.masked" "$f"
done
if [ "$kc_host" != keycloak.example.org ] && grep -rqiF -- "$kc_host" "$EVID"; then
  echo "$PROOF_NAME: the host of Keycloak is still in $EVID; do not publish that record" >&2; exit 1
fi
echo "$EVID"
proof_exit
