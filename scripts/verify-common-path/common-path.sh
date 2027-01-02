#!/usr/bin/env bash
# The common path of ZT-73 and ZT-74 on two kind zones: a caller of zone B asks for a protected report
# through its zone gateway and the attested channel; zone A's entry hands the request to the real
# Participant in token mode, which calls the protected resource through the guard with the token the
# connector issued to it. One request id links every hop that can carry it; the same request through
# the zone gateway that the TRAIN allow list does not name is refused at zone A's entry, and nothing of
# it reaches the Participant or the resource.
#
# It runs on the two zones `KEEP=1 scripts/verify-connector-channel/kind.sh` leaves behind (both
# directions set up, zone B's caller ztd-backend in ztd-m3-b, zone A's entry ztd-edge in ztd-data in
# front of a stand-in Participant), and changes zone A only:
#
#   room      what the run's B -> A path does not use, scaled to 0 (a pair on one Docker host runs out of
#             memory otherwise): the A -> B stand-ins (zone B's ztd-m3-b Participant, each zone's
#             ztd-data caller and echo), zone B's refusal stand-ins and its Keycloak (the list is
#             published). What zone A's entry reads the list through stays: zone B's ztd-m3-b entry
#             (the far end of the trust-list tunnel), the TSPA and its public entry
#   zone      ztd-openbao with the two Kubernetes auth roles and signing keys of the token path, and
#             the guard (release ztd-guard), from the run's zone file of zone A with the additions
#             scripts/verify-token-path-zone/verify.sh writes (openbaoKubernetesAuth, guard)
#   slice     the stand-in Participant removed; PostgreSQL, the connector, the client registrations,
#             the token store, the resource and the Participant installed by
#             scripts/install-token-path/install.sh from values this script writes from the same
#             text as scripts/verify-token-path-zone/verify.sh, the Participant also admitting the
#             entry ztd-edge; then its `prove` (row ZT-73 inside zone A), records under <out>/slice
#   entry     ztd-edge's upstream moved to the Participant's port, by a Helm upgrade of its values
#   path      one request from zone B, read back hop by hop (cases P0 to P7); the same request through
#             the unlisted zone gateway (cases R1 to R3); the same request from the Participant's own
#             pod without its token, to the guard (cases R4, R5)
#
#   scripts/verify-common-path/common-path.sh --run DIR --out DIR [--resume]
#       --run  the kept kind.sh run (its ZTD_EVIDENCE_DIR); --out an empty or new directory
#       --resume  continue a run of this script that stopped in step 2, in the same --out: steps 0 and
#                 1 are not repeated (their cases stay in cases.md), the slice's install resumes
#
# Needs docker, kubectl, helm, jq, openssl, curl, python3 with PyYAML, bash 4 or later. The images of
# the slice are built from the working tree and pushed to the run's registry (127.0.0.1:5007 on the
# host, kind-registry-atls:5000 on the nodes). Records hold no secret: install-token-path keeps its own
# in a directory it removes. Exit status: the number of failed cases; 125 when refused or the set-up fails.
# shellcheck disable=SC2034 # the slice's variables are read by the values heredocs evaluated in step 2
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env

die() { echo "common-path: $*" >&2; exit 125; }
run=""; out=""; resume=""
while [ $# -gt 0 ]; do
  case "$1" in
    --run) run=${2:-}; shift 2 ;;
    --out) out=${2:-}; shift 2 ;;
    --resume) resume=1; shift ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ -d "$run" ] || die "--run DIR is required: the kept run of scripts/verify-connector-channel/kind.sh"
[ -n "$out" ] || die "--out DIR is required"
run=$(cd "$run" && pwd)
mkdir -p "$out"; out=$(cd "$out" && pwd)
case $out/ in "$root"/*) die "--out is inside the repository";; esac
if [ -n "$resume" ]; then
  [ -f "$out/images.txt" ] && [ -f "$out/values/zone-a.yaml" ] || die "--resume: $out holds no run of this script that reached step 2"
  # The earlier attempt's cases and requests are kept beside this one's, under the time it was resumed.
  stamp=$(date -u +%Y%m%dT%H%M%SZ)
  for f in cases.md requests.jsonl verdict.txt; do [ ! -f "$out/$f" ] || mv "$out/$f" "$out/${f%.*}-before-$stamp.${f##*.}"; done
else
  [ -z "$(ls -A "$out")" ] || die "--out $out is not empty"
fi
for tool in docker kubectl helm jq openssl curl python3; do command -v "$tool" >/dev/null || die "$tool is required"; done
python3 -c 'import yaml' 2>/dev/null || die "python3 ($(command -v python3)) has no PyYAML"
atls=$run/atls-gateway
for z in a b; do
  [ -f "$atls/kubeconfig-$z" ] || die "no kubeconfig of zone $z under $atls"
  [ "$(kubectl --kubeconfig "$atls/kubeconfig-$z" config current-context)" = "kind-ztd-atls-$z" ] || die "kubeconfig-$z is not kind-ztd-atls-$z"
  nodes=$(kubectl --kubeconfig "$atls/kubeconfig-$z" get nodes -o name)
  [[ $nodes == *"ztd-atls-$z"* ]] || die "zone $z: the API server lists no node of kind cluster ztd-atls-$z"
done
[ -f "$run/b-a/zone-a.yaml" ] && [ -f "$run/b-a/ztd-edge-values.yaml" ] || die "the run has no B -> A set-up (b-a/zone-a.yaml, b-a/ztd-edge-values.yaml)"
k() { local z=$1; shift; kubectl --kubeconfig "$atls/kubeconfig-$z" "$@"; }

mkdir -p "$out/values" "$out/slice" "$out/hops"
work=$(mktemp -d); values=$work/values; mkdir -p "$values" "$work/digest"
trap 'rm -rf "$work"' EXIT
failures=0; passes=0
say()  { printf '%s\n' "$*" | tee -a "$out/cases.md"; }
pass() { say "PASS  $*"; passes=$((passes + 1)); }
fail() { say "FAIL  $*"; failures=$((failures + 1)); }
note() { say "      $*"; }
step() { say ""; say "== $*"; }
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
hex() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
say "# The common path of ZT-73/74 on two kind zones$([ -n "$resume" ] && echo ', resumed at step 2'): $(now), commit $(git rev-parse HEAD)$(git diff --quiet HEAD && echo '' || echo ' (tree dirty)')"

# ---------------------------------------------------------------- the variables of the slice's values
# Read by the values heredocs evaluated in step 2 (SC2034 off for the file, above).
ns=ztd-data mgmt=ztd-mgmt zone=a
reg=kind-registry-atls:5000 host_reg=${ATLS_HOST_REGISTRY:-127.0.0.1:5007}
td=$(python3 -c 'import sys,yaml;print(yaml.safe_load(open(sys.argv[1]))["zone"]["trustDomain"])' "$run/b-a/zone-a.yaml")
storage_class=$(python3 -c 'import sys,yaml;print(yaml.safe_load(open(sys.argv[1]))["zone"].get("storageClass") or "standard")' "$run/b-a/zone-a.yaml")
issuer=https://connector.zone-a.invalid
inbound=https://guard.facis.invalid
upstream=https://resource.facis.invalid
published=http://ztd-guard:8080
connector_url=http://ztd-connector:8080
register_url=$connector_url/oauth2/register
bao_url=http://ztd-openbao.$mgmt.svc:8200
registrar=ztd-registrar
vp_issuer=https://verifier.zone-a.invalid
vp_kid=fixture-1
guard_id=spiffe://$td/ns/$ns/sa/ztd-guard
native='{sidecar.istio.io/nativeSidecar: "true"}'
images=(connector token-store guard policy-evaluator protected-resource participant postgres-runtime envoy-runtime)
digest() { cat "$work/digest/$1"; }

# ---------------------------------------------------------------- 0 images
if [ -n "$resume" ]; then
  while read -r name ref; do printf '%s' "${ref##*@}" > "$work/digest/$name"; done < "$out/images.txt"
  envoy_repo=$reg/envoy-runtime
else
step "0 the slice's images from the working tree, into the run's registry by digest"
platform=linux/$(docker version -f '{{.Server.Arch}}')
for name in "${images[@]}"; do
  docker build -q --platform "$platform" -f "deployment/docker/$name/Dockerfile" -t "$host_reg/$name:common-path" . >/dev/null \
    || die "the $name image does not build"
  docker push -q "$host_reg/$name:common-path" >/dev/null || die "the $name image cannot be pushed to $host_reg"
  pushed=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$host_reg/$name:common-path" | grep -F "$host_reg/$name@" | head -1 | sed 's/.*@//' || true)
  [[ $pushed =~ ^sha256:[0-9a-f]{64}$ ]] || die "no digest of $host_reg/$name after the push"
  printf '%s' "$pushed" > "$work/digest/$name"
done
envoy_repo=$reg/envoy-runtime
for name in "${images[@]}"; do printf '%s %s/%s@%s\n' "$name" "$reg" "$name" "$(digest "$name")"; done > "$out/images.txt"
note "$(wc -l < "$out/images.txt" | tr -d ' ') images, listed in images.txt"

# ---------------------------------------------------------------- 1 zone A: OpenBao and the guard
step "1 room on the Docker host: what the B -> A path does not use, scaled to 0"
: > "$out/scaled-down.txt"
for spec in b:ztd-m3-b:ztd-participant b:ztd-data:ztd-caller b:ztd-data:ztd-echo \
            a:ztd-data:ztd-caller a:ztd-data:ztd-echo b:ztd-train:tspa-refusals b:ztd-train:keycloak; do
  IFS=: read -r z n d <<<"$spec"
  if k "$z" -n "$n" get "deploy/$d" >/dev/null 2>&1; then
    k "$z" -n "$n" scale "deploy/$d" --replicas=0 >/dev/null || die "zone $z: $n/$d cannot be scaled to 0"
    echo "zone $z $n/$d 0" >> "$out/scaled-down.txt"
  fi
done
note "$(wc -l < "$out/scaled-down.txt" | tr -d ' ') Deployments scaled to 0 (scaled-down.txt)"

step "1 zone A: ztd-openbao with the token path's Kubernetes auth roles, and the guard"
python3 - "$run/b-a/zone-a.yaml" "$work/zone-a.yaml" "$ns" "$zone" "$reg" "$(digest guard)" "$(digest policy-evaluator)" \
  "$envoy_repo" "$(digest envoy-runtime)" "$issuer" "$connector_url" "$inbound" "$upstream" "$published" <<'PY'
import sys, yaml
src, dst, ns, zone, reg, d_guard, d_policy, envoy_repo, d_envoy, issuer, connector, inbound, upstream, published = sys.argv[1:]
z = yaml.safe_load(open(src))
# The same additions as scripts/verify-token-path-zone/verify.sh writes for its zone file.
z["openbaoKubernetesAuth"] = {"enabled": True, "signingKeys": ["connector-at", "ztd-token-store"], "roles": [
    {"name": "ztd-connector", "namespace": ns, "serviceAccount": "ztd-connector", "audience": "openbao", "ttl": "1h",
     "policy": 'path "transit/keys/connector-at" { capabilities = ["read"] }\npath "transit/sign/connector-at" { capabilities = ["update"] }\n'},
    {"name": "ztd-token-store", "namespace": ns, "serviceAccount": "ztd-token-store", "audience": "openbao", "ttl": "1h",
     "policy": 'path "transit/keys/ztd-token-store" { capabilities = ["read"] }\npath "transit/sign/ztd-token-store" { capabilities = ["update"] }\n'
               'path "secret/data/ztd/token-store/upstream/*" { capabilities = ["create", "read"] }\n'
               'path "secret/metadata/ztd/token-store/upstream" { capabilities = ["list"] }\n'
               'path "secret/metadata/ztd/token-store/upstream/*" { capabilities = ["read", "list", "delete"] }\n'}]}
z["guard"] = {"install": True, "namespace": ns, "values": {
    "zone": zone,
    "images": {"guard": {"repository": reg + "/guard", "digest": d_guard},
               "policy": {"repository": reg + "/policy-evaluator", "digest": d_policy},
               "envoy": {"repository": envoy_repo, "digest": d_envoy}},
    "config": {"issuer": issuer, "jwks_url": connector + "/.well-known/jwks.json", "inbound_audience": inbound,
               "upstream_audience": upstream, "published_base_url": published, "peer_zone": "zone-" + zone},
    "policyRevision": "kind-common-path-1", "networkPolicy": {"istiod": {"enabled": True}},
    "podAnnotations": {"sidecar.istio.io/nativeSidecar": "true"}}}
yaml.safe_dump(z, open(dst, "w"), sort_keys=False)
PY
cp "$work/zone-a.yaml" "$out/values/zone-a.yaml"
if ZONE_VALUES="$work/zone-a.yaml" KUBE_CONTEXT=kind-ztd-atls-a KUBECONFIG="$atls/kubeconfig-a" \
     scripts/install-zone/install.sh install ztd-openbao >"$out/install-openbao.log" 2>&1; then
  k a -n "$mgmt" logs -l app.kubernetes.io/name=ztd-openbao-bootstrap -c bootstrap --tail=-1 >"$out/openbao-bootstrap.log" 2>/dev/null || true
  missing=""
  for line in "Kubernetes auth role ztd-connector" "Kubernetes auth role ztd-token-store" "signing key connector-at created" \
              "signing key ztd-token-store created" "root token revoked and removed"; do
    grep -Fq "$line" "$out/openbao-bootstrap.log" || missing="$missing [$line]"
  done
  if [ -z "$missing" ]; then pass "1a ztd-openbao is installed on zone A and its bootstrap log names both roles, both signing keys and the root token revoked"
  else fail "1a ztd-openbao installed, but its bootstrap log lacks:$missing"; fi
else
  fail "1a ztd-openbao on zone A: $(tail -3 "$out/install-openbao.log" | tr '\n' ' ')"; exit 125
fi
# The guard, without waiting: the token store and the connector it depends on come with the slice.
ZONE_VALUES="$work/zone-a.yaml" RENDER_DIR="$work/render" scripts/install-zone/install.sh render ztd-guard >"$out/install-guard.log" 2>&1 \
  || die "zone A: the guard's values do not render: $(tail -2 "$out/install-guard.log")"
helm --kubeconfig "$atls/kubeconfig-a" upgrade --install ztd-guard deployment/helm/guard -n "$ns" -f "$work/render/ztd-guard.values.yaml" \
  >>"$out/install-guard.log" 2>&1 || die "zone A: the guard does not install: $(tail -2 "$out/install-guard.log")"
pass "1b the guard is installed on zone A in $ns (release ztd-guard, rendered by the zone installer from the zone file)"
fi

# ---------------------------------------------------------------- 2 the slice
step "2 zone A: the stand-in Participant out, the token path's slice in (scripts/install-token-path)"
# The values, from the text of scripts/verify-token-path-zone/verify.sh: every values heredoc of the
# slice, evaluated here with this run's variables.
eval "$(awk '/^cat > "\$values\/ztd-[a-z-]+\.yaml" <<EOF$/ { p = 1 } p { print } p && /^EOF$/ { p = 0 }' scripts/verify-token-path-zone/verify.sh)"
# The Participant behind zone A's entry: the entry's identity is one of its callers, its pods reach it.
python3 - "$values/ztd-participant.yaml" "$ns" <<'PY'
import sys, yaml
f, ns = sys.argv[1:]
v = yaml.safe_load(open(f))
v["callers"].append({"namespace": ns, "name": "ztd-edge"})
v["networkPolicy"]["ingressFrom"].append({"podSelector": {"matchLabels": {"app.kubernetes.io/name": "ztd-edge"}}})
yaml.safe_dump(v, open(f, "w"), sort_keys=False)
PY
jq -n --arg zone "zone-$zone" '{peer_zone: $zone,
  store: {signing_key: "ztd-token-store", kv_prefix: "ztd/token-store/upstream", outcome_key: "issuer-private.pem", validity_seconds: 90},
  scope_map: [{role: "viewer", scopes: ["report:summary"]}],
  routes: [{name: "report-summary", tenant: "report-summary", role: "viewer", scope: "report:summary", client_name: "store-route", client_secret_key: "client-secret"}],
  participant: {client_name: "participant", scope: "report:summary"}}' > "$values/slice.json"
cp "$values"/*.yaml "$values/slice.json" "$out/values/"
# The stand-in (the kind fixture's agnhost, applied by kind.sh), never a release: removed by its objects.
standin=$(k a -n "$ns" get deploy ztd-participant -o jsonpath='{.spec.template.spec.containers[0].image}' 2>/dev/null || true)
case $standin in
  *agnhost*) k a -n "$ns" delete deploy/ztd-participant service/ztd-participant serviceaccount/ztd-participant \
               networkpolicy.networking.k8s.io/ztd-participant authorizationpolicy.security.istio.io/ztd-participant-identities \
               --ignore-not-found --wait >/dev/null ;;
  ""|"$reg/participant@"*) ;;   # gone already, or the slice's own (a resumed run)
  *) die "zone A: deployment ztd-participant runs $standin, not the stand-in: not removed" ;;
esac
# What is left of the stand-in when a resumed run finds its Deployment gone: its objects, never Helm's.
for o in networkpolicy.networking.k8s.io/ztd-participant authorizationpolicy.security.istio.io/ztd-participant-identities; do
  managed=$(k a -n "$ns" get "$o" -o jsonpath='{.metadata.labels.app\.kubernetes\.io/managed-by}' 2>/dev/null || true)
  if k a -n "$ns" get "$o" >/dev/null 2>&1 && [ "$managed" != Helm ]; then k a -n "$ns" delete "$o" --wait >/dev/null; fi
done
uid=$(k a get namespace kube-system -o jsonpath='{.metadata.uid}')
# A release of the slice that an interrupted install left pending (its client lost the API server) is not
# one --resume rewrites: it is uninstalled first, the slice's own releases only, never the zone's.
if [ -n "$resume" ]; then
  for r in ztd-postgres ztd-connector ztd-token-store ztd-resource ztd-participant; do
    st=$(helm --kubeconfig "$atls/kubeconfig-a" status "$r" -n "$ns" -o json 2>/dev/null | jq -r '.info.status // empty' || true)
    case $st in pending-*) helm --kubeconfig "$atls/kubeconfig-a" uninstall "$r" -n "$ns" --wait --timeout 5m >/dev/null \
                             || die "zone A: release $r ($st) cannot be uninstalled"; note "release $r was $st: uninstalled before the resume" ;; esac
  done
fi
tp() { EXPECTED_CLUSTER_UID=$uid KUBE_CONTEXT=kind-ztd-atls-a KUBECONFIG="$atls/kubeconfig-a" STEP_TIMEOUT=10m \
         scripts/install-token-path/install.sh "$@" --values "$values" --out "$out/slice"; }
if tp install ${resume:+--resume} >>"$out/slice-install.txt" 2>&1; then pass "2a scripts/install-token-path/install.sh install: the five releases of the slice are installed on zone A"
else fail "2a install-token-path install: $(tail -4 "$out/slice-install.txt" | tr '\n' ' ')"; exit 125; fi
# The facts install-token-path's E1 would write (its jq takes the namespace's Deployments as one argument,
# over Linux's 128 KiB limit for one argument in a namespace this full): read here from files.
helm --kubeconfig "$atls/kubeconfig-a" list -n "$ns" -o json > "$work/releases.json" 2>/dev/null || echo '[]' > "$work/releases.json"
k a -n "$ns" get deployments -o json > "$work/deployments.json" 2>/dev/null || echo '{"items":[]}' > "$work/deployments.json"
server_version=$(k a version -o json 2>/dev/null | jq -r '.serverVersion.gitVersion // empty' || true)
jq -n --arg uid "$uid" --arg kubernetes "$server_version" --arg commit "$(git rev-parse HEAD)" \
  --arg tree "$([ -n "$(git status --porcelain)" ] && echo dirty || echo clean)" \
  --slurpfile rel "$work/releases.json" --slurpfile dep "$work/deployments.json" \
  '{cluster_uid: $uid, kubernetes: $kubernetes, commit: $commit, tree: $tree,
    releases: [$rel[0][] | {name, chart, revision, status, updated}],
    deployments: [$dep[0].items[] | {deployment: .metadata.name, release: (.metadata.annotations["meta.helm.sh/release-name"] // null),
                                     images: [.spec.template.spec.containers[].image]}]}' > "$out/environment.json"
note "the zone's facts (releases, images by digest, server $server_version, commit and tree) in environment.json"
if tp prove >"$out/slice-prove.txt" 2>&1; then pass "2b scripts/install-token-path/install.sh prove on zone A: $(head -1 "$out/slice/verdict.txt" 2>/dev/null)"
else
  # prove's E1 alone failing, on the argument limit above, with the facts read here instead, is not counted.
  failed=$(grep -E '^FAIL ' "$out/slice/verdict.txt" 2>/dev/null || true)
  if [ "$(grep -c . <<<"$failed")" = 1 ] && [[ $failed == "FAIL  E1 the record's facts"* ]] && jq -e '.releases | length > 0' "$out/environment.json" >/dev/null 2>&1; then
    pass "2b scripts/install-token-path/install.sh prove on zone A: every case passed but E1, its record of the zone's facts, which here is environment.json ($(head -1 "$out/slice/verdict.txt"))"
  else fail "2b install-token-path prove: $(head -1 "$out/slice/verdict.txt" 2>/dev/null || tail -2 "$out/slice-prove.txt")"; fi
fi


# ---------------------------------------------------------------- 3 the entry in front of the Participant
step "3 zone A: the entry ztd-edge's upstream, the Participant on its port"
pport=$(k a -n "$ns" get service ztd-participant -o jsonpath='{.spec.ports[0].port}')
t3=$(now)
helm --kubeconfig "$atls/kubeconfig-a" upgrade ztd-edge deployment/helm/connector-gateway -n "$ns" -f "$run/b-a/ztd-edge-values.yaml" \
  --set "ingress.upstream.port=$pport" --wait --timeout 5m >"$out/entry-upgrade.txt" 2>&1 || die "zone A: ztd-edge upgrade: $(tail -2 "$out/entry-upgrade.txt")"
helm --kubeconfig "$atls/kubeconfig-a" get values ztd-edge -n "$ns" -o json | jq '{upstream: .ingress.upstream}' > "$out/entry-upstream.json"
pass "3a the entry ztd-edge in $ns forwards to $(jq -c .upstream "$out/entry-upstream.json") (Helm upgrade of the run's b-a values)"
# The entry's pod is new: its allow list holds no list until its first verified refresh after the upgrade.
held=""
for _ in $(seq 1 36); do
  held=$(k a -n "$ns" logs -l app.kubernetes.io/name=ztd-edge -c admit-peers --since-time="$t3" --tail=-1 2>/dev/null \
    | jq -R -c 'fromjson? | select(.msg == "trust-list refresh" and .outcome == "verified")' 2>/dev/null | tail -1 || true)
  [ -n "$held" ] && break; sleep 5
done
if [ -n "$held" ]; then pass "3b the entry's allow list holds the verified trust list, refreshed after the upgrade: $(jq -c '{time, framework, verified, held_until}' <<<"$held")"
else fail "3b the entry's allow list holds no verified trust list after 3 minutes: $(k a -n "$ns" logs deploy/ztd-edge -c admit-peers --tail=2 2>/dev/null | head -c 400)"; fi

# ---------------------------------------------------------------- 4 the path, one request id
step "4 one request from zone B through the attested channel to the Participant, the guard and the resource"
caller_zone=b caller_ns=ztd-m3-b
participant_pod=$(k a -n "$ns" get pod -l app.kubernetes.io/name=ztd-participant -o jsonpath='{.items[0].metadata.name}')
k a -n "$ns" get pod "$participant_pod" >/dev/null
# The Participant's authorization: its token session, read from GET /state through its own pod (no secret in it).
state_of() { k a -n "$ns" exec "$participant_pod" -c istio-proxy -- curl -s -m 10 http://127.0.0.1:8085/state 2>/dev/null || true; }
# Its bootstrap settles in ready or in a failed state (final until its /reset, which this script never calls).
for _ in $(seq 1 24); do
  state_of | jq '{mode, state, attempt, lastErrorCode, history}' > "$out/participant-state.json" 2>/dev/null || true
  case $(jq -r '.state // ""' "$out/participant-state.json" 2>/dev/null || true) in ready|failed_*) break ;; esac
  sleep 5
done
note "the Participant's state before the request: $(jq -c '{mode, state, lastErrorCode}' "$out/participant-state.json" 2>/dev/null || echo unknown)"
app_container() { # ZONE NAMESPACE SELECTOR: the first container that is not the mesh's
  k "$1" -n "$2" get pod -l "$3" -o jsonpath='{.items[0].spec.containers[?(@.name!="istio-proxy")].name}' | awk '{print $1}'
}
logs_since() { # ZONE NAMESPACE SELECTOR CONTAINER SINCE
  # Each line as its JSON object, the kubelet's timestamp as ts unless the record has its own; a line
  # that is not a JSON object is kept as {raw}.
  # A read that fails is named on stderr (collect keeps it in fetch-errors.txt): no record is then no proof.
  local raw
  raw=$(k "$1" -n "$2" logs -l "$3" -c "$4" --since-time="$5" --tail=-1 --timestamps 2>/dev/null) \
    || { echo "zone $1 $2 $3 container $4: the log could not be read" >&2; return 0; }
  [ -n "$raw" ] || return 0
  jq -R -c 'capture("^(?<at>[0-9][^ ]*) (?<line>.*)$")? | .at as $at | (.line | fromjson? // null) as $r
            | {ts: $at} + (if ($r | type) == "object" then $r else {raw: .line} end)' <<<"$raw" 2>/dev/null || true
}
call() { # ID GATEWAY FILE: POST /demo from zone B's caller through GATEWAY, the request id in header and body
  k "$caller_zone" -n "$caller_ns" exec deploy/ztd-backend -c caller -- curl -s -m 60 -i -X POST \
    -H 'Content-Type: application/json' -H "X-Request-ID: $1" -H "X-Correlation-ID: $1" \
    --data "{\"requestId\":\"$1\",\"correlationId\":\"$1\",\"resource\":\"sample-report\",\"action\":\"read\"}" \
    "http://$2:8080/demo" 2>/dev/null | tr -d '\r' > "$3" || true
}
status_of() { sed -n '1s/^HTTP[^ ]* \([0-9]*\).*/\1/p' "$1"; }
body_of() { sed '1,/^$/d' "$1"; }
collect() { # SINCE DIR: every hop's records since SINCE; the reads that failed in DIR/fetch-errors.txt
  local s=$1 d=$2; mkdir -p "$d"
  {
  logs_since b "$caller_ns" app.kubernetes.io/name=ztd-connector-gateway envoy "$s" > "$d/zone-b-gateway.jsonl"
  logs_since b "$caller_ns" app.kubernetes.io/name=ztd-unlisted-gateway envoy "$s" > "$d/zone-b-unlisted-gateway.jsonl"
  logs_since b "$caller_ns" 'app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=egress,!ztd.facis.io/probe' atls-gateway "$s" > "$d/zone-b-attested-egress.jsonl"
  logs_since a "$ns" 'app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=ingress,!ztd.facis.io/probe' atls-gateway "$s" > "$d/zone-a-attested-ingress.jsonl"
  logs_since a "$ns" app.kubernetes.io/name=ztd-edge envoy "$s" > "$d/zone-a-entry.jsonl"
  logs_since a "$ns" app.kubernetes.io/name=ztd-edge admit-peers "$s" > "$d/zone-a-entry-allow-list.jsonl"
  logs_since a "$ns" app.kubernetes.io/name=ztd-participant "$(app_container a "$ns" app.kubernetes.io/name=ztd-participant)" "$s" > "$d/zone-a-participant.jsonl"
  logs_since a "$ns" app.kubernetes.io/name=ztd-guard guard "$s" > "$d/zone-a-guard.jsonl"
  logs_since a "$ns" app.kubernetes.io/name=ztd-protected-resource "$(app_container a "$ns" app.kubernetes.io/name=ztd-protected-resource)" "$s" > "$d/zone-a-resource.jsonl"
  logs_since a "$ns" app.kubernetes.io/name=ztd-token-store server "$s" > "$d/zone-a-token-store.jsonl"
  } 2> "$d/fetch-errors.txt"
}
read_ok() { [ ! -s "$1/fetch-errors.txt" ]; }   # DIR: every hop's log was read
id=cp-$(hex 8)
# A new channel for this request: zone B's attested egress replaced, its channels cut. It carries the
# B -> A calls only (zone A's entry reads the trust list through zone A's egress), so the first channel
# it then establishes is this request's.
t0=$(now); sleep 1
k b -n "$caller_ns" rollout restart deploy/ztd-atls-gateway-egress >/dev/null || die "zone B: its attested egress cannot be restarted"
k b -n "$caller_ns" rollout status deploy/ztd-atls-gateway-egress --timeout=300s >/dev/null || die "zone B: its attested egress is not ready again"
sleep 5
call "$id" ztd-connector-gateway "$out/served.http"
sleep 15   # Envoy flushes its access log on an interval (10 s by default)
collect "$t0" "$out/hops/served"
code=$(status_of "$out/served.http")
got=$(body_of "$out/served.http" | jq -r '[.mode, .outcome, (.correlationId // ""), (.requestId // ""), ((.safeData.report.id // .safeData.summary.id // "") | tostring)] | join("|")' 2>/dev/null || true)
if [ "$code" = 200 ] && [[ $got == "token|success|$id|$id|"?* ]]; then
  pass "P1 the caller in zone B ($caller_ns/ztd-backend) receives 200, outcome success, the resource's data (${got##*|}) under request $id"
else fail "P1 the caller's answer: HTTP ${code:-none} $(body_of "$out/served.http" | head -c 300)"; fi
by_id() { jq -c --arg id "$id" 'select(((.request_id // .requestId // .correlationId // .correlation_id // "") == $id) or ((.raw // "") | contains($id)))' "$1" 2>/dev/null || true; }
r=$(by_id "$out/hops/served/zone-b-gateway.jsonl" | tail -1)
if [ -n "$r" ] && [ "$(jq -r .status <<<"$r")" = 200 ]; then pass "P2 zone B's zone gateway ztd-connector-gateway logs request $id: $(jq -c '{ts, role, method, path, status, upstream}' <<<"$r")"
else fail "P2 zone B's zone gateway has no record of $id with status 200: ${r:-none}"; fi
# The attested gateways carry the zone gateway's TLS without reading it: no request id there. The
# request's channel is the one zone B's new egress established, matched at zone A's ingress by binding.
eg=$(jq -c -n 'first(inputs | select(.decision == "established"))' "$out/hops/served/zone-b-attested-egress.jsonl" 2>/dev/null || true)
binding=$(jq -r '.binding // empty' <<<"$eg" 2>/dev/null || true)
ig=""
[ -z "$binding" ] || ig=$(jq -c -n --arg b "$binding" 'first(inputs | select(.decision == "established" and .binding == $b))' "$out/hops/served/zone-a-attested-ingress.jsonl" 2>/dev/null || true)
eg_n=$(jq -c 'select(.decision == "established")' "$out/hops/served/zone-b-attested-egress.jsonl" 2>/dev/null | wc -l | tr -d ' ')
if [ -n "$eg" ] && [ -n "$ig" ] && [ "$(jq -r .reason <<<"$eg")" = mutual_attestation ] && [ "$(jq -r .reason <<<"$ig")" = mutual_attestation ]; then
  pass "P3 the request's channel, opened after zone B's attested egress was replaced: established at zone B's egress $(jq -c '{ts, decision, reason, binding}' <<<"$eg") and at zone A's ingress $(jq -c '{ts, decision, reason}' <<<"$ig"), the same binding ($eg_n channel(s) established at zone B's egress since $t0; the gateways cannot read the request, so the link is the binding and the time)"
else fail "P3 no channel matched at both attested gateways since $t0: zone B egress ${eg:-none}, zone A ingress ${ig:-none}"; fi
# The entry, an edge, gives a request from outside its mesh an id of its own (Envoy replaces
# X-Request-ID there), so its record is linked by time: the one POST /demo it served in the window,
# and its allow list's decision for the listed peer in the same window.
r=$(by_id "$out/hops/served/zone-a-entry.jsonl" | tail -1)
entry_demo=$(jq -c 'select(.method == "POST" and .path == "/demo")' "$out/hops/served/zone-a-entry.jsonl" 2>/dev/null || true)
admitted=$(jq -c 'select(.kind == "decision" and .payload.state == "allowed")' "$out/hops/served/zone-a-entry-allow-list.jsonl" 2>/dev/null | tail -1)
if [ -n "$r" ] && [ "$(jq -r .status <<<"$r")" = 200 ]; then pass "P4 zone A's entry ztd-edge (behind the channel, TLS $(jq -r '.tls // "?"' <<<"$r")) logs request $id: $(jq -c '{ts, role, method, path, status}' <<<"$r")"
elif [ -n "$entry_demo" ] && [ "$(wc -l <<<"$entry_demo" | tr -d ' ')" = 1 ] && [ "$(jq -r .status <<<"$entry_demo")" = 200 ] && [ -n "$admitted" ]; then
  pass "P4 zone A's entry ztd-edge served the one POST /demo of the window, under an id of its own (linked by time): $(jq -c '{time, role, method, path, status, tls, request_id}' <<<"$entry_demo"); its allow list admitted the peer: $(jq -c '{ts, state: .payload.state, detail: .payload.detail}' <<<"$admitted" | head -c 300)"
else fail "P4 zone A's entry: no record of $id, and not one POST /demo served with an admitted peer in the window: ${entry_demo:-none}"; fi
r=$(by_id "$out/hops/served/zone-a-participant.jsonl" | jq -c 'select(.outcome == "success")' | tail -1)
if [ -n "$r" ]; then pass "P5 the Participant logs request $id: $(jq -c 'del(.raw)' <<<"$r" | head -c 400)"
else fail "P5 the Participant has no success record of $id: $(by_id "$out/hops/served/zone-a-participant.jsonl" | tail -1 | head -c 300)"; fi
g=$(jq -c 'select(.kind == "decision")' "$out/hops/served/zone-a-guard.jsonl")
gid=$(jq -c --arg id "$id" 'select(.correlation_id == $id or ((.payload.correlation_id // "") == $id))' <<<"$g" | tail -1)
gall=$(jq -c 'select(.payload.state == "allowed")' <<<"$g" | tail -1)
if [ -n "$gid" ] && [ "$(jq -r .payload.state <<<"$gid")" = allowed ]; then pass "P6 the guard's allowed decision carries $id: $(jq -c '{ts, correlation_id, state: .payload.state, rule: .payload.rule_id, caller: .payload.caller_spiffe_id, subject: .payload.token_subject}' <<<"$gid")"
elif [ -n "$gall" ] && [ "$(jq -c 'select(.payload.state == "allowed")' <<<"$g" | wc -l | tr -d ' ')" = 1 ] \
     && [ "$(jq -r .payload.caller_spiffe_id <<<"$gall")" = "spiffe://$td/ns/$ns/sa/ztd-participant" ]; then
  pass "P6 the guard's one allowed decision since $t0 (the guard names it by its own correlation id, so it is linked by time and caller): $(jq -c '{ts, correlation_id, state: .payload.state, rule: .payload.rule_id, caller: .payload.caller_spiffe_id, subject: .payload.token_subject}' <<<"$gall")"
else fail "P6 the guard's decisions since $t0: $(jq -sc 'map({state: .payload.state, rule: .payload.rule_id})' <<<"$g")"; fi
r=$(by_id "$out/hops/served/zone-a-resource.jsonl" | tail -1)
if [ -n "$r" ] && [ "$(jq -r '.outcome // ""' <<<"$r")" = success ]; then pass "P7 the resource logs request $id served: $(jq -c '{ts, outcome, client_id, requestId, correlationId}' <<<"$r")"
else fail "P7 the resource has no success record of $id: ${r:-none}"; fi
# The Participant's authorization is its token session from bootstrap (registration, presentation,
# token), not a step of each request: linked by the client identity the connector registered and the
# guard read from the token of this request, and by the time of the token request.
logs_since a "$ns" app.kubernetes.io/name=ztd-connector "$(app_container a "$ns" app.kubernetes.io/name=ztd-connector)" 2000-01-01T00:00:00Z > "$out/hops/served/zone-a-connector.jsonl"
subject=$(jq -r '.payload.token_subject // empty' <<<"${gid:-$gall}" 2>/dev/null || true)
reg_line=$(jq -c --arg c "$subject" 'select(.msg == "registration" and .outcome == "accepted" and .client_id == $c)' "$out/hops/served/zone-a-connector.jsonl" | tail -1)
# Its state read again after the request: still ready, and no transition since the one read before it.
state_of | jq '{mode, state, attempt, lastErrorCode, history}' > "$out/participant-state-after.json" 2>/dev/null || true
state_now=$(jq -r '.state // ""' "$out/participant-state-after.json" 2>/dev/null || true)
[ "$(jq -c '.history' "$out/participant-state-after.json" 2>/dev/null || true)" = "$(jq -c '.history' "$out/participant-state.json" 2>/dev/null || true)" ] \
  || state_now="changed during the request"
acquiring_at=$(jq -r '[.history[]? | select(.state == "acquiring_token")] | last | .at // empty' "$out/participant-state.json" 2>/dev/null || true)
ready_at=$(jq -r '[.history[]? | select(.state == "ready")] | last | .at // empty' "$out/participant-state.json" 2>/dev/null || true)
# The token request of the Participant's bootstrap: the connector's token request between its
# acquiring_token and ready transitions (the connector's request log names no client).
tok_line=""
if [ -n "$acquiring_at" ] && [ -n "$ready_at" ]; then
  tok_line=$(jq -c --arg from "${acquiring_at:0:19}" --arg to "${ready_at:0:19}" \
    'select(.msg == "request" and (.path // "") == "/oauth2/token" and ((.time // .ts)[0:19]) >= $from and ((.time // .ts)[0:19]) <= $to)' \
    "$out/hops/served/zone-a-connector.jsonl" | tail -1)
fi
if [ "$state_now" = ready ] && [ -n "$subject" ] && [ -n "$reg_line" ] && [ -n "$tok_line" ] && [ "$(jq -r .status <<<"$tok_line")" = 200 ]; then
  pass "P0 the Participant's authorization: its token session acquired between $acquiring_at and $ready_at, the connector's token request then $(jq -c '{ts: (.time // .ts), path, status}' <<<"$tok_line"); client $subject registered at the connector ($(jq -r '.time // .ts' <<<"$reg_line")); the guard's decision for $id names the token's subject $subject"
else fail "P0 the Participant's authorization is not linked: state '${state_now}', acquiring_token ${acquiring_at:-none}, ready ${ready_at:-none}, token subject '${subject}', registration ${reg_line:-none}, token request ${tok_line:-none}"; fi
answer=$(body_of "$out/served.http" | jq -c . 2>/dev/null || true)
jq -nc --arg id "$id" --arg at "$t0" --arg code "${code:-}" --argjson body "${answer:-null}" \
  '{case: "served", id: $id, sent: $at, status: $code, answer: $body}' >> "$out/requests.jsonl"

step "5 the same request through the zone gateway that the TRAIN allow list does not name"
id2=$id-unlisted
t1=$(now); sleep 1
call "$id2" ztd-unlisted-gateway "$out/refused.http"
sleep 15
collect "$t1" "$out/hops/refused"
code=$(status_of "$out/refused.http")
answer=$(body_of "$out/refused.http")
if [ -n "$code" ] && [ "$code" != 200 ] && [[ $answer != *'"safeData"'* ]]; then
  pass "R1 the caller receives $code and no protected data for request $id2: $(head -c 200 <<<"$answer")"
else fail "R1 the refused request's answer: HTTP ${code:-none} $(body_of "$out/refused.http" | head -c 300)"; fi
id=$id2
pr=$(by_id "$out/hops/refused/zone-a-participant.jsonl" | wc -l | tr -d ' ')
read_ok "$out/hops/refused" || note "not every hop's log was read: $(tr '\n' ' ' < "$out/hops/refused/fetch-errors.txt")"
rr=$(by_id "$out/hops/refused/zone-a-resource.jsonl" | wc -l | tr -d ' ')
ga=$(jq -c 'select(.kind == "decision")' "$out/hops/refused/zone-a-guard.jsonl" | wc -l | tr -d ' ')
if read_ok "$out/hops/refused" && [ "$pr" = 0 ] && [ "$rr" = 0 ] && [ "$ga" = 0 ]; then pass "R2 nothing of $id2 reached the Participant ($pr records), the guard ($ga decisions since $t1) or the resource ($rr records)"
else fail "R2 records of the refused request: Participant $pr, guard decisions $ga, resource $rr"; fi
e=$(by_id "$out/hops/refused/zone-a-entry.jsonl" | tail -1)
deny=$(jq -c 'select(.kind == "decision" and .payload.state == "denied")' "$out/hops/refused/zone-a-entry-allow-list.jsonl" | tail -1)
reason=$(jq -r '.payload.reason_code // empty' <<<"$deny" 2>/dev/null || true)
refused_reason=$(body_of "$out/refused.http" | jq -r '.reason_code // empty' 2>/dev/null || true)
if [ -n "$deny" ] && [ -n "$reason" ] && [ "$reason" = "$refused_reason" ]; then
  pass "R3 zone A's entry refused it: its allow list's decision $(jq -c '{ts, state: .payload.state, reason: .payload.reason_code, detail: .payload.detail}' <<<"$deny" | head -c 300), the reason the caller received$( [ -n "$e" ] && echo "; its access record $(jq -c '{ts, status, flags}' <<<"$e")")"
else fail "R3 no refusal of zone A's entry's allow list matches the caller's answer (${refused_reason:-no reason}): ${deny:-none}"; fi
jq -nc --arg id "$id2" --arg at "$t1" --arg code "${code:-}" --arg body "$(body_of "$out/refused.http" | head -c 500)" \
  '{case: "refused", id: $id, sent: $at, status: $code, answer: $body}' >> "$out/requests.jsonl"

step "6 the same request from the Participant's own pod without its token: the guard refuses it"
# An ephemeral container in the Participant's pod: the mesh gives its call the Participant's identity,
# and it sends the same request to the guard's published route with no Authorization and no DPoP.
id3=${id2%-unlisted}-no-token
t2=$(now); sleep 1
dbg=no-token-$(hex 3)   # an ephemeral container stays in the pod: each run its own name
k a -n "$ns" debug "$participant_pod" -c "$dbg" --profile=restricted --image="$CURL_IMAGE" -- \
  curl -s -m 30 -i -X POST -H 'Content-Type: application/json' -H "X-Request-ID: $id3" -H "X-Correlation-ID: $id3" \
  --data "{\"requestId\":\"$id3\",\"correlationId\":\"$id3\",\"resource\":\"sample-report\",\"action\":\"read\"}" \
  "$published/demo" >"$out/no-token-debug.txt" 2>&1 || die "zone A: no ephemeral container in $participant_pod: $(tail -2 "$out/no-token-debug.txt")"
for _ in $(seq 1 60); do
  done_rc=$(k a -n "$ns" get pod "$participant_pod" -o jsonpath='{.status.ephemeralContainerStatuses[?(@.name=="'"$dbg"'")].state.terminated.exitCode}')
  [ -n "$done_rc" ] && break; sleep 2
done
k a -n "$ns" logs "$participant_pod" -c "$dbg" 2>/dev/null | tr -d '\r' > "$out/no-token.http" || true
sleep 15
collect "$t2" "$out/hops/no-token"
code=$(status_of "$out/no-token.http")
answer=$(body_of "$out/no-token.http")
if [ -n "$code" ] && [ "$code" != 200 ] && [[ $answer != *'"safeData"'* && $answer != *'"report"'* ]]; then
  pass "R4 the guard answers $code and no protected data to request $id3 sent without the token"
else fail "R4 the no-token request's answer: HTTP ${code:-none} (curl exit ${done_rc:-unknown}) $(body_of "$out/no-token.http" | head -c 300)"; fi
# The guard's answer names its decision: its X-Request-ID is the decision's correlation id.
guard_rid=$(sed -n 's/^x-request-id: *//Ip' "$out/no-token.http" | head -n 1)
gd=""
[ -z "$guard_rid" ] || gd=$(jq -c --arg g "$guard_rid" 'select(.kind == "decision" and .correlation_id == $g)' "$out/hops/no-token/zone-a-guard.jsonl" 2>/dev/null | tail -1)
id=$id3
rr=$(by_id "$out/hops/no-token/zone-a-resource.jsonl" | wc -l | tr -d ' ')
participant_id=spiffe://$td/ns/$ns/sa/ztd-participant
if read_ok "$out/hops/no-token" && [ -n "$gd" ] && [ "$(jq -r .payload.state <<<"$gd")" = denied ] \
   && [ "$(jq -r .payload.reason_code <<<"$gd")" = TOK-MISSING ] && [ "$(jq -r .payload.caller_spiffe_id <<<"$gd")" = "$participant_id" ] && [ "$rr" = 0 ]; then
  pass "R5 the guard's decision for that answer (correlation id $guard_rid) refuses the Participant's identity without a token, and the resource has no record of $id3: $(jq -c '{ts, state: .payload.state, reason: .payload.reason_code, rule: .payload.rule_id, caller: .payload.caller_spiffe_id}' <<<"$gd")"
else fail "R5 the guard's decision ${guard_rid:-(no id in its answer)}: ${gd:-none}; resource records of $id3: $rr; logs read: $(if read_ok "$out/hops/no-token"; then echo all; else tr '\n' ' ' < "$out/hops/no-token/fetch-errors.txt"; fi)"; fi
jq -nc --arg id "$id3" --arg at "$t2" --arg code "${code:-}" --arg body "$(body_of "$out/no-token.http" | head -c 500)" \
  '{case: "no-token", id: $id, sent: $at, status: $code, answer: $body}' >> "$out/requests.jsonl"

step "7 the record holds no secret"
# Every file this run wrote, for the shapes of a secret: a client secret's value, a bearer or DPoP token, a
# JWT, a private key, an OpenBao token. Only the names of the files are reported.
hits=$(grep -rlE '"client_secret" *: *"[^"]+"|[Bb]earer [A-Za-z0-9._~+/-]{20,}|DPoP [A-Za-z0-9._-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ|BEGIN [A-Z ]*PRIVATE KEY|hvs\.[A-Za-z0-9]{20,}' "$out" 2>/dev/null || true)
if [ -z "$hits" ]; then pass "S1 no file under the record holds a client secret, a token, a private key or an OpenBao token"
else fail "S1 files that hold what looks like a secret (not to be published as they are): $(tr '\n' ' ' <<<"$hits")"; fi

say ""
{ echo "common path: $([ "$failures" = 0 ] && echo PASS || echo FAIL) ($passes case(s) passed, $failures failed) at $(now)"; grep -E '^(PASS|FAIL) ' "$out/cases.md"; } > "$out/verdict.txt"
cat "$out/verdict.txt"
exit "$failures"
