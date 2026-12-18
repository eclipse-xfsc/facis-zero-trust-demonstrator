#!/usr/bin/env bash
# Gatekeeper on the policy of the XFSC TSA policy service, on a throwaway kind cluster: the real TSA
# (pinned digest) from deployment/helm/tsa-policy with its Gatekeeper loader, and the pinned Gatekeeper.
#
#   1. before the loader, a workload that violates the policy is admitted: nothing else refuses it;
#   2. revision v1, a signed bundle, active in the TSA and loaded from it: every violating workload is
#      denied at admission and every other one admitted, as the TSA decides on the same object;
#   3. v2 declared (the zone's data now asks for runAsNonRoot): what v1 admitted is denied, with no pod
#      of the TSA, the loader or Gatekeeper replaced;
#   4. a bundle signed by another key is loaded by neither; with the TSA gone Gatekeeper keeps
#      enforcing v2 and the loader says it is no longer current; a bundle Gatekeeper took as a
#      candidate and does not confirm in force is taken back for v2, also when the loader is stopped
#      while it waits and another one has to do it, and that one is started with the TSA gone: it puts
#      v2 back from what the cluster holds, before the TSA is there again; a bundle the TSA accepts and
#      Gatekeeper refuses stays a candidate, and v2 is in force all the while, also for a loader and
#      for webhook pods started meanwhile;
#   5. v1 declared again is loaded again, and a constraint changed by hand is put back, whether a field
#      was changed or one was added, and with the TSA gone too.
#
# Every attempt is a workload really submitted to the API server, with the TSA's own decision on it.
# No mesh is installed, so mTLS and the AuthorizationPolicy of the TSA pod are not part of this proof.
#
#   BIN=<dir with a linux cosign, istio-crds/ and the Gatekeeper chart> \
#     scripts/verify-tsa-policy/admission.sh [--out DIR]
#   (scripts/tools/install.sh <dir> kind kubectl cosign istio-crds gatekeeper-chart fills it)
#
# Needs docker, kind, kubectl, helm, jq and python3. KEEP=1 leaves the cluster and registry running.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env
# shellcheck source=scripts/admission/checks.sh
. scripts/admission/checks.sh
out="$root/.dev/tsa-admission-evidence"
[ "${1:-}" = --out ] && out="$2"
mkdir -p "$out"
bin="$(cd "${BIN:-.tools/bin}" && pwd)"
export PATH="$bin:$PATH"

cluster=ztd-tsa-admission
reg_name="kind-registry-tsa-admission"
reg="$reg_name:5000"
host_reg=127.0.0.1:5003
toolbox=golang:1.27@sha256:f24164268fc1e741bbdc0066dbadcf1c8426c5a8489f0729c02c3905a53032fd
test_image=docker.io/curlimages/curl:8.10.1@sha256:d9b4541e214bcd85196d6e92e2753ac6d0ea699f0af5741f8c6cccbfcf00ef4b
policy=policies/tsa/facis/admission/1.0
tsa_ns=ztd-tsa-admission
app_ns=admission-proof
kind=tsafacisadmission constraint=tsa-facis-admission
work="$(mktemp -d)"
export KUBECONFIG="$work/kubeconfig"
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)

cleanup() {
  if [ -n "${KEEP:-}" ]; then
    echo "kept: cluster $cluster, registry $reg_name, KUBECONFIG=$KUBECONFIG"
    return
  fi
  kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
  docker rm -f "$reg_name" >/dev/null 2>&1 || true
  docker run --rm -v "$work:/w" "$toolbox" chown -R "$(id -u):$(id -g)" /w >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

failures=0
: > "$out/verdict.txt"
: > "$out/attempts.jsonl"
: > "$out/loader.log"
: > "$out/bundle-sidecar.log"
pass() { echo "PASS  $*" | tee -a "$out/verdict.txt"; }
fail() { echo "FAIL  $*" | tee -a "$out/verdict.txt"; failures=$((failures + 1)); }
step() { echo; echo "== $*"; }

step "Cluster and registry"
kind create cluster --name "$cluster" --image "$KIND_NODE_IMAGE" --wait 180s --config - <<'YAML'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
  - |-
    [plugins."io.containerd.grpc.v1.cri".registry]
      config_path = "/etc/containerd/certs.d"
YAML
docker run -d --name "$reg_name" --network kind -p "$host_reg:5000" "$REGISTRY_IMAGE" >/dev/null
for node in $(kind get nodes --name "$cluster"); do
  docker exec "$node" mkdir -p "/etc/containerd/certs.d/$reg"
  printf '[host."http://%s"]\n' "$reg" | docker exec -i "$node" cp /dev/stdin "/etc/containerd/certs.d/$reg/hosts.toml"
done
address() { docker inspect -f '{{(index .NetworkSettings.Networks "kind").IPAddress}}' "$1"; }
reg_ip=$(address "$reg_name")
case "$(docker exec "$cluster-control-plane" uname -m)" in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; *) echo "unsupported node" >&2; exit 1 ;; esac

step "Images (built for the node, pushed by digest)"
digest() {
  curl -fsSI -H "Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json" \
    "http://$host_reg/v2/ztd/$1/manifests/proof" | tr -d '\r' | awk 'tolower($1)=="docker-content-digest:"{print $2}'
}
for image in tsa-bundle tsa-git; do
  docker build -q --platform "linux/$arch" -f "deployment/docker/$image/Dockerfile" -t "$host_reg/ztd/$image:proof" . >/dev/null
  docker push -q "$host_reg/ztd/$image:proof" >/dev/null
done
bundle_digest=$(digest tsa-bundle) git_digest=$(digest tsa-git)
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -o "$work/tsa-bundle" ./cmd/tsa-bundle

step "Keys and bundles (publish script, on the kind network)"
# v2 is a change of the zone's data. "outside" is signed by the trusted key and evaluates in the TSA,
# with a rule (never reached) that calls a function Gatekeeper does not allow. v5 asks what v1 asked.
jq '.config.require_run_as_non_root = true' "$policy/data.json" > "$work/v2.json"
mkdir -p "$work/outside/facis/admission/1.0"
cp "$policy/data.json" "$work/outside/facis/admission/1.0/"
{ cat "$policy/policy.rego"; printf '\noutside := http.send({"method": "GET", "url": "http://127.0.0.1"}) if {\n\tinput.never\n}\n'; } \
  > "$work/outside/facis/admission/1.0/policy.rego"
# shellcheck disable=SC2016 # expanded in the toolbox
cat > "$work/publish.sh" <<'SH'
set -euo pipefail
cd /src
export COSIGN_PASSWORD= COSIGN=/tools/cosign TSA_BUNDLE=/w/tsa-bundle COSIGN_ALLOW_HTTP_REGISTRY=true
mkdir -p /w/trusted /w/other
(cd /w/trusted && /tools/cosign generate-key-pair >/dev/null 2>&1)
(cd /w/other && /tools/cosign generate-key-pair >/dev/null 2>&1)
pub() { COSIGN_KEY=/w/$1/cosign.key bash scripts/supplychain/publish-tsa-bundle.sh "$2" "$3" "$REG/tsa-bundles" "/w/$1/cosign.pub" "${4:-}" 2>/dev/null; }
pub trusted "$POLICY" v1 > /w/ref-v1
pub trusted "$POLICY" v2 /w/v2.json > /w/ref-v2
pub other "$POLICY" v3 > /w/ref-v3
pub trusted /w/outside/facis/admission/1.0 v4 > /w/ref-v4
pub trusted "$POLICY" v5 > /w/ref-v5
SH
docker run --rm --network kind -e REG="$reg" -e POLICY="$policy" -v "$work:/w" -v "$bin:/tools:ro" -v "$root:/src:ro" "$toolbox" bash /w/publish.sh
for r in v1 v2 v3 v4 v5; do echo "$r $(cat "$work/ref-$r")"; done | tee "$out/bundles.txt"

step "Gatekeeper (the pinned chart, as scripts/admission/install.sh installs it; no other constraint)"
admission_helm_home "$work/helm"
chart="$bin/gatekeeper-$GATEKEEPER_CHART_VERSION.tgz"
echo "$GATEKEEPER_CHART_SHA256  $chart" | { sha256sum -c --quiet 2>/dev/null || shasum -a 256 -c --quiet; }
helm install gatekeeper "$chart" -n gatekeeper-system --create-namespace -f deployment/admission/gatekeeper-values.yaml \
  --set replicas=2 --set image.release="${GATEKEEPER_IMAGE#*:}" \
  --set preInstall.crdRepository.image.repository="${GATEKEEPER_CRDS_IMAGE%%:*}" --set preInstall.crdRepository.image.tag="${GATEKEEPER_CRDS_IMAGE#*:}" \
  --set postInstall.labelNamespace.image.tag="${GATEKEEPER_CRDS_IMAGE#*:}" --set postUpgrade.labelNamespace.image.tag="${GATEKEEPER_CRDS_IMAGE#*:}" \
  --set postInstall.probeWebhook.enabled=false --post-renderer ztd-webhook-scope --wait --timeout 8m >/dev/null
kubectl create namespace "$app_ns" >/dev/null
kubectl label namespace "$app_ns" facis.ztd/admission-proof=true >/dev/null
kubectl create namespace unlabelled >/dev/null
kubectl create namespace "$tsa_ns" >/dev/null

# The workloads: one object per case, as a user would submit it.
spec() { jq -nc --arg image "$test_image" '{containers: [{name: "app", image: $image, command: ["sleep", "60"]}]} * ('"$1"')'; }
pod() { jq -nc --arg name "$1" --argjson spec "$2" '{apiVersion: "v1", kind: "Pod", metadata: {name: $name}, spec: $spec}'; }
app() { jq -nc --arg image "$test_image" --argjson context "$1" '{containers: [{name: "app", image: $image, command: ["sleep", "60"], securityContext: $context}]}'; }
workload() {
  case $1 in
    compliant) pod "$1" "$(app '{"runAsNonRoot": true, "runAsUser": 65532}')" ;;
    may-run-as-root) pod "$1" "$(spec '{}')" ;;
    privileged) pod "$1" "$(app '{"privileged": true, "runAsNonRoot": true, "runAsUser": 65532}')" ;;
    host-network) pod "$1" "$(app '{"runAsNonRoot": true, "runAsUser": 65532}' | jq -c '.hostNetwork = true')" ;;
    host-path) pod "$1" "$(app '{"runAsNonRoot": true, "runAsUser": 65532}' | jq -c '.volumes = [{name: "node", hostPath: {path: "/"}}]')" ;;
    privileged-deployment)
      jq -nc --arg name "$1" --argjson spec "$(app '{"privileged": true, "runAsNonRoot": true, "runAsUser": 65532}')" \
        '{apiVersion: "apps/v1", kind: "Deployment", metadata: {name: $name}, spec: {selector: {matchLabels: {app: $name}}, template: {metadata: {labels: {app: $name}}, spec: $spec}}}' ;;
  esac
}
# decision OBJECT: what the TSA decides on it, through the same pod port its other callers use.
decision() {
  jq -c '{review: {kind: {group: (.apiVersion | if contains("/") then split("/")[0] else "" end), version: (.apiVersion | split("/")[-1]), kind: .kind}, object: .}}' <<<"$1" \
    | kubectl -n "$tsa_ns" exec -i client -- curl -sS -m 10 -H 'Content-Type: application/json' --data-binary @- \
        "http://tsa-policy-engine:8080/policy/policies/facis/admission/1.0/evaluation" 2>/dev/null | jq -c '.decision' 2>/dev/null || true
}
# attempt STAGE CASE allow|deny REVISION TSA_REVISION [NAMESPACE]: submit the case's workload. A denial
# counts only if it is Gatekeeper's, by this policy's constraint under REVISION, with exactly the
# violations the TSA names on the same object; an admission only if the object was created. TSA_REVISION
# is the revision the TSA answers under, "none" when it is not there to ask, and other:REVISION when its
# decision must be the other one: the policy it has active is not the one in force.
attempt() {
  local stage=$1 case=$2 want=$3 revision=$4 tsa_revision=$5 ns=${6:-$app_ns} object message admitted tsa=null line problems
  local other=""
  if [[ "$tsa_revision" == other:* ]]; then other=yes tsa_revision=${tsa_revision#other:}; fi
  object=$(workload "$case")
  if message=$(kubectl -n "$ns" create -f - <<<"$object" 2>&1); then
    admitted=true
    kubectl -n "$ns" delete "$(jq -r .kind <<<"$object")" "$case" --wait=true --grace-period=0 --force >/dev/null 2>&1
  else admitted=false; fi
  [ "$tsa_revision" = none ] || tsa=$(decision "$object")
  line=$(jq -nc --arg stage "$stage" --arg case "$case" --arg ns "$ns" --arg revision "$revision" --argjson admitted "$admitted" --arg message "$message" --argjson tsa "${tsa:-null}" \
    '{stage: $stage, case: $case, namespace: $ns, admitted: $admitted, enforced_revision: $revision, message: $message, tsa: $tsa}')
  echo "$line" >> "$out/attempts.jsonl"
  # The policy's lines of Gatekeeper's answer, without the revision, which may differ from the TSA's.
  problems=$(jq -r --arg want "$want" --arg constraint "$constraint" --arg revision "$revision" --arg tsa "$tsa_revision" --arg other "$other" --arg outside "$([ "$ns" = "$app_ns" ] || echo yes)" '
    def bare: sub(" \\(policy facis/admission, revision [^)]*\\)$"; "");
    ([.message | scan("\\[" + $constraint + "\\] [^\\[]*") | sub("^\\[[^\\]]*\\] "; "") | rtrimstr("\n")]) as $said
    | [ (if .admitted != ($want == "allow") then "admitted: \(.admitted)" else empty end),
        (if $want == "deny" and (.message | contains("admission webhook \"validation.gatekeeper.sh\" denied the request") | not) then "not a denial by Gatekeeper" else empty end),
        (if $want == "deny" and ($said == [] or any($said[]; endswith("(policy facis/admission, revision " + $revision + ")") | not)) then "not denied by the policy under " + $revision else empty end),
        (if $tsa != "none" and .tsa.bundle_revision != $tsa then "the TSA answered under \(.tsa.bundle_revision)" else empty end),
        (if $tsa != "none" and $outside == "" and (.tsa.allow != .admitted) != ($other != "") then "the TSA decided \(.tsa.allow)" else empty end),
        (if $tsa != "none" and $other == "" and $want == "deny" and ([.tsa.violations[]? | bare] | sort) != ([$said[] | bare] | sort) then "other violations than the TSA names" else empty end)
      ] | join("; ")' <<<"$line")
  if [ -n "$problems" ]; then fail "$stage, $case: $problems: $message"
  elif [ "$want" = allow ]; then pass "$stage, $case in $ns: admitted"
  else pass "$stage, $case: denied: $(jq -r '.message | sub("^.*denied the request: "; "")' <<<"$line" | tr '\n' ' ')"; fi
}

step "1. Before the policy is loaded"
attempt before privileged allow none none

step "The TSA policy service with the loader, v1 declared"
kubectl apply --server-side -f "$bin/istio-crds/istio.yaml" >/dev/null
api_ip=$(kubectl get endpoints kubernetes -o jsonpath='{.subsets[0].addresses[0].ip}' 2>/dev/null)
service_ip=$(kubectl get service kubernetes -o jsonpath='{.spec.clusterIP}')
tsa_values=(-n "$tsa_ns" --set policy.name=admission --set gatekeeper.enabled=true --set gatekeeper.webhooks=2 --set gatekeeper.pollSeconds=2
  --set images.tsa.repository="${TSA_POLICY_IMAGE%%:*}" --set images.nats.repository="${NATS_IMAGE%%:*}"
  --set images.git.repository="$reg/ztd/tsa-git" --set images.git.digest="$git_digest"
  --set images.bundle.repository="$reg/ztd/tsa-bundle" --set images.bundle.digest="$bundle_digest"
  --set bundle.repository="$reg/tsa-bundles" --set-json "bundle.plainHTTPRegistries=[\"$reg\"]" --set bundle.pollSeconds=2
  --set-file trustRoot="$work/trusted/cosign.pub" --set-json "callers=[{\"namespace\":\"$tsa_ns\",\"name\":\"proof-client\"}]"
  --set-json "networkPolicy.egress=[{\"to\":[{\"ipBlock\":{\"cidr\":\"$reg_ip/32\"}}],\"ports\":[{\"protocol\":\"TCP\",\"port\":5000}]}]"
  --set-json "gatekeeper.kubeApi.egress=[{\"to\":[{\"ipBlock\":{\"cidr\":\"$api_ip/32\"}},{\"ipBlock\":{\"cidr\":\"$service_ip/32\"}}],\"ports\":[{\"protocol\":\"TCP\",\"port\":6443},{\"protocol\":\"TCP\",\"port\":443}]}]")
declare_bundle() { helm upgrade --install tsa-admission deployment/helm/tsa-policy "${tsa_values[@]}" --set bundle.ref="$(cat "$work/ref-$1")" --set bundle.revision="$1" >/dev/null; }
declare_bundle v1
kubectl -n "$tsa_ns" run client --image="$test_image" --labels=app.kubernetes.io/name=proof-client --restart=Never --command -- sleep 7200 >/dev/null
kubectl -n "$tsa_ns" wait pod/client --for=condition=Ready --timeout=180s >/dev/null

# keep_sidecar_log: add what the sidecar says to the record; called before its pod goes and at the end.
keep_sidecar_log() { kubectl -n "$tsa_ns" logs deploy/tsa-policy-engine -c bundle >> "$out/bundle-sidecar.log"; }
keep_loader_log() { loader_log >> "$out/loader.log"; }
loader_log() { kubectl -n "$tsa_ns" logs deploy/tsa-policy-gatekeeper ${1:+--since-time="$1"} 2>/dev/null; }
ready() { [ "$(kubectl -n "$tsa_ns" get pod -l app.kubernetes.io/name=tsa-policy-gatekeeper -o jsonpath='{.items[0].status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = "$1" ]; }
enforced() { kubectl get constrainttemplate "$kind" -o json 2>/dev/null | jq -r '.metadata.annotations["ztd.facis.io/tsa-revision"]'; }
# until_loaded REVISION: the loader says Gatekeeper enforces it, and the template is that revision's
# (the kubelet refreshes the mounted declaration within about a minute).
until_loaded() {
  for _ in $(seq 1 120); do
    if [ "$(loader_log | jq -rs 'map(select(.msg == "policy loaded")) | last | .revision')" = "$1" ] && ready True && [ "$(enforced)" = "$1" ]; then return 0; fi
    sleep 2
  done
  return 1
}
# as_signed REVISION: Gatekeeper's Rego is the TSA's, but for the data: the same text once tsa_data
# reads data again, and the data the TSA holds under that revision as the rule at its end.
as_signed() {
  kubectl -n "$tsa_ns" exec client -- curl -sS -m 10 http://tsa-policy-engine:8080/policy/policies/facis/admission/1.0/source > "$out/source-$1.json"
  kubectl get constrainttemplate "$kind" -o json --show-managed-fields > "$out/template-$1.json"
  kubectl get "$kind" "$constraint" -o json --show-managed-fields > "$out/constraint-$1.json"
  if python3 -I - "$out/source-$1.json" "$out/template-$1.json" "$policy/policy.rego" "$1" <<'PY'
import json, sys
source, template, rego, revision = json.load(open(sys.argv[1])), json.load(open(sys.argv[2])), open(sys.argv[3]).read(), sys.argv[4]
text, _, data = template["spec"]["targets"][0]["rego"].partition("\n\n# The bundle's data.\ntsa_data := ")
meta = template["metadata"]["annotations"]
sys.exit(not (source["rego"] == rego and text.replace("tsa_data.", "data.") == rego.rstrip("\n") and json.loads(data) == source["data"]
    and source["data"]["bundle"]["revision"] == source["version"] == meta["ztd.facis.io/tsa-revision"] == revision and source["bundle"] == meta["ztd.facis.io/tsa-bundle"]))
PY
  then pass "$1: Gatekeeper's policy is the repository's, as the TSA holds it, with that revision's data"; else fail "$1: Gatekeeper's policy is not the TSA's"; fi
}
loaded() { if until_loaded "$1"; then pass "$1: $2"; else fail "$1 not loaded: $(loader_log | tail -2)"; fi; }
pods() {
  { kubectl -n "$tsa_ns" get pod -l app.kubernetes.io/part-of=facis-zero-trust-demonstrator -o json; kubectl -n gatekeeper-system get pod -l gatekeeper.sh/system=yes -o json; } \
    | jq -cs '[.[].items[] | {pod: .metadata.name, uid: .metadata.uid, restarts: ([.status.containerStatuses[]?, .status.initContainerStatuses[]?] | map(.restartCount) | add)}] | sort_by(.pod)'
}

step "2. v1 enforced"
loaded v1 "active in the TSA and enforced by both webhook pods"
as_signed v1
before=$(pods)
echo "$before" > "$out/pods-v1.json"
attempt v1 compliant allow v1 v1
attempt v1 may-run-as-root allow v1 v1
for case in privileged host-network host-path privileged-deployment; do attempt v1 "$case" deny v1 v1; done
attempt v1 privileged allow v1 v1 unlabelled

step "3. v2 declared: the policy changes in Gatekeeper, and no pod does"
declare_bundle v2
loaded v2 "active in the TSA and enforced by both webhook pods"
as_signed v2
attempt v2 compliant allow v2 v2
for case in may-run-as-root privileged host-network host-path privileged-deployment; do attempt v2 "$case" deny v2 v2; done
pods > "$out/pods-v2.json"
if [ "$(cat "$out/pods-v2.json")" = "$before" ]; then pass "v2: no pod of the TSA, the loader or Gatekeeper was replaced or restarted"; else fail "v2: pods changed: $before -> $(pods)"; fi

# by_hand WHAT PATCH: change the constraint as a cluster administrator would; the loader must bring its
# whole spec back, and Gatekeeper must report the spec that is there.
by_hand() {
  local wanted now
  wanted=$(kubectl get "$kind" "$constraint" -o json | jq -cS .spec)
  kubectl patch "$kind" "$constraint" --type merge -p "$2" -o json | jq -cS .spec > "$work/changed"
  if [ "$(cat "$work/changed")" = "$wanted" ]; then fail "$1: the patch changed nothing"; return; fi
  for _ in $(seq 1 60); do
    now=$(kubectl get "$kind" "$constraint" -o json)
    if [ "$(jq -cS .spec <<<"$now")" = "$wanted" ] && jq -e '.metadata.generation as $g | [.status.byPod[] | select(.operations | index("webhook")) | .observedGeneration == $g and .enforced] | length > 1 and all' >/dev/null <<<"$now"; then
      pass "$1"; return
    fi
    sleep 1
  done
  fail "$1: the constraint was left at $(jq -c .spec <<<"$now")"
}

step "4. What must not be loaded, and the TSA gone"
since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
declare_bundle v3
for _ in $(seq 1 90); do
  reason=$(kubectl -n "$tsa_ns" logs deploy/tsa-policy-engine -c bundle --since-time="$since" | jq -r --arg ref "$(cat "$work/ref-v3")" 'select(.msg == "bundle refused" and .bundle == $ref) | .reason' | head -1)
  [ -z "$reason" ] || break
  sleep 2
done
if [[ "$reason" == "ADM-UNSIGNED: "* ]] && [ "$(enforced)" = v2 ]; then pass "other-key: refused before the TSA ($reason), and Gatekeeper stays on v2"; else fail "other-key: reason '$reason', Gatekeeper on $(enforced)"; fi
attempt other-key may-run-as-root deny v2 v2

declare_bundle v2
keep_sidecar_log
kubectl -n "$tsa_ns" scale deploy/tsa-policy-engine --replicas=0 >/dev/null
kubectl -n "$tsa_ns" wait pod -l app.kubernetes.io/name=tsa-policy-engine --for=delete --timeout=120s >/dev/null
for _ in $(seq 1 60); do ready False && break; sleep 1; done
if ready False && [ "$(enforced)" = v2 ]; then pass "tsa-gone: the loader is not ready, and Gatekeeper stays on v2"; else fail "tsa-gone: Gatekeeper on $(enforced), or the loader still says it is current"; fi
attempt tsa-gone compliant allow v2 none
attempt tsa-gone privileged deny v2 none
by_hand "tsa-gone: excludedNamespaces [\"*\"] was taken out again" '{"spec":{"match":{"excludedNamespaces":["*"]}}}'
attempt tsa-gone-by-hand privileged deny v2 none
kubectl -n "$tsa_ns" scale deploy/tsa-policy-engine --replicas=1 >/dev/null
kubectl -n "$tsa_ns" rollout status deploy/tsa-policy-engine --timeout=300s >/dev/null
for _ in $(seq 1 60); do ready True && break; sleep 2; done
if ready True && [ "$(enforced)" = v2 ]; then pass "tsa-gone: the TSA back, the loader is current on v2 again"; else fail "tsa-gone: the loader did not come back: $(loader_log | tail -1)"; fi

# v5 passes as a candidate, and then no Gatekeeper pod can report the template in force with it: the API
# server refuses their reports on that change of the template, and on the one after next, which is v5
# written once more, when the TSA is back, by the loader started after the first was stopped half way.
read -r uid generation < <(kubectl get constrainttemplate "$kind" -o json | jq -r '"\(.metadata.uid) \(.metadata.generation)"')
jq -n --arg uid "$uid" --argjson first $((generation + 1)) --argjson second $((generation + 3)) '{apiVersion: "v1", kind: "List", items: [
  {apiVersion: "admissionregistration.k8s.io/v1", kind: "ValidatingAdmissionPolicy", metadata: {name: "no-report"}, spec: {failurePolicy: "Fail",
    matchConstraints: {resourceRules: [{apiGroups: ["status.gatekeeper.sh"], apiVersions: ["*"], operations: ["CREATE", "UPDATE"], resources: ["constrainttemplatepodstatuses"]}]},
    validations: [{expression: "!(has(object.status) && has(object.status.templateUID) && object.status.templateUID == \"\($uid)\" && object.status.observedGeneration in [\($first), \($second)])", message: "no report on this generation"}]}},
  {apiVersion: "admissionregistration.k8s.io/v1", kind: "ValidatingAdmissionPolicyBinding", metadata: {name: "no-report"}, spec: {policyName: "no-report", validationActions: ["Deny"]}}]}' \
  | kubectl apply -f - >/dev/null
report=$(jq -nc --arg uid "$uid" --argjson next $((generation + 1)) '{apiVersion: "status.gatekeeper.sh/v1beta1", kind: "ConstraintTemplatePodStatus", metadata: {name: "probe", namespace: "gatekeeper-system"}, status: {templateUID: $uid, observedGeneration: $next}}')
for _ in $(seq 1 60); do
  [[ "$(kubectl create --dry-run=server -f - <<<"$report" 2>&1 || true)" == *"no report on this generation"* ]] && break
  sleep 1
done
declare_bundle v5
for _ in $(seq 1 240); do [ "$(enforced)" = v5 ] && break; sleep 0.5; done
sleep 2
kubectl get constrainttemplate "$kind" -o json --show-managed-fields > "$out/template-unconfirmed.json"
first=$(loader_log)
keep_loader_log
# The loader is stopped while it waits, and none takes its place yet.
# running NAME: how many pods it has; nothing when the API server cannot be asked, which is not none.
running() { kubectl -n "$tsa_ns" get pod -l "app.kubernetes.io/name=$1" -o json 2>/dev/null | jq '.items | length'; }
gone() { for _ in $(seq 1 180); do [ "$(running "$1" || true)" = 0 ] && return 0; sleep 1; done; return 1; }
kubectl -n "$tsa_ns" scale deploy/tsa-policy-gatekeeper --replicas=0 >/dev/null
if gone tsa-policy-gatekeeper && [ "$(enforced)" = v5 ] && jq -e --argjson was "$generation" '.metadata.generation as $g | $g == $was + 1 and ([.status.byPod[]? | select(.observedGeneration == $g)] == [])
    and (.metadata.annotations as $a | $a["ztd.facis.io/tsa-confirmed"] | fromjson
      | .Revision == "v2" and .Policy == "policies/facis/admission" and .Policy == $a["ztd.facis.io/tsa-policy"])' "$out/template-unconfirmed.json" >/dev/null \
  && jq -es 'map(select(.revision == "v5")) == []' <<<"$first" >/dev/null; then pass "stopped-half-way: v5 passed as a candidate and is written, no webhook pod has reported it, the template names v2 as the last one confirmed, and the loader is stopped"; else fail "stopped-half-way: Gatekeeper on $(enforced), $(jq -c '[.metadata.generation, .status.byPod]' "$out/template-unconfirmed.json"), the loader said $(tail -2 <<<"$first")"; fi

# The TSA goes as well, and only then is a loader started. It cannot ask which policy is active; the one
# Gatekeeper last confirmed is on the cluster, and the loader puts that one back before it asks.
keep_sidecar_log
kubectl -n "$tsa_ns" scale deploy/tsa-policy-engine --replicas=0 >/dev/null
gone tsa-policy-engine || true
# What the API server lists of the TSA right before the loader is started: nothing, not even a pod on its way out.
kubectl -n "$tsa_ns" get pod -l app.kubernetes.io/name=tsa-policy-engine -o json | jq -c '[.items[] | {pod: .metadata.name, uid: .metadata.uid, deleting: .metadata.deletionTimestamp}]' > "$out/tsa-pods-gone.json"
left=$(kubectl get constrainttemplate "$kind" -o json | jq -c '[.metadata.annotations["ztd.facis.io/tsa-revision"], .metadata.generation]')
kubectl -n "$tsa_ns" scale deploy/tsa-policy-gatekeeper --replicas=1 >/dev/null
# back: the template is v2's again, one change after v5, and both webhook pods report that change.
back() {
  jq -e --slurpfile v2 "$out/template-v2.json" --argjson was "$generation" '.metadata.generation as $g | $g == $was + 2 and .spec == $v2[0].spec
    and .metadata.annotations["ztd.facis.io/tsa-revision"] == "v2"
    and ([.status.byPod[]? | select(.operations | index("webhook")) | select(.observedGeneration == $g)] | length > 1)' "$out/template-without-tsa.json" >/dev/null
}
for _ in $(seq 1 120); do
  kubectl get constrainttemplate "$kind" -o json --show-managed-fields > "$out/template-without-tsa.json"
  # The loader says why it loaded nothing only once Gatekeeper has reported to it.
  back && [ -n "$({ loader_log || true; } | jq -rs 'map(select(.msg == "policy not loaded")) | first | .reason // empty')" ] && break
  sleep 1
done
# What the new loader said: the policy it found, why it loaded none, and how long after it found the
# policy the template was last changed by it (the API server keeps that time by the second). A request to
# a TSA with no pod may fail at once or stay open, so this does not show that the loader writes before it
# asks: its own test, with a TSA that holds the request, does.
said=$({ loader_log || true; } | jq -cs --slurpfile now "$out/template-without-tsa.json" '
  def at: sub("\\.[0-9]+"; "") | fromdateiso8601;
  (map(select(.msg == "last confirmed policy found")) | first) as $found
  | {found: (if any(.[]; .msg == "policy loaded") then "loaded one itself" else $found.revision end),
     unanswered: (map(select(.msg == "policy not loaded")) | first | .reason),
     took: (([$now[0].metadata.managedFields[] | select(.manager == "tsa-policy-loader") | .time | at] | max) - ($found.time | at))}' 2>/dev/null || echo '{}')
unanswered="the TSA policy service did not answer"
if [ "$left" = "[\"v5\",$((generation + 1))]" ] && [ "$(cat "$out/tsa-pods-gone.json")" = "[]" ] && [ "$(running tsa-policy-engine || true)" = 0 ] && ready False \
  && jq -e --arg unanswered "$unanswered" '.found == "v2" and .unanswered == $unanswered and .took >= 0 and .took < 10' <<<"$said" >/dev/null \
  && back; then pass "restarted-without-tsa: with no TSA pod, the loader started anew found v2 as the last one confirmed and put it back, as both webhook pods report; it could not ask the TSA ($unanswered) and is not ready; $(jq -r .took <<<"$said") s after it found the policy"; else fail "restarted-without-tsa: before the start $left and TSA pods $(cat "$out/tsa-pods-gone.json"), the loader said $said, Gatekeeper on $(enforced), generation $generation -> $(jq .metadata.generation "$out/template-without-tsa.json"), TSA pods '$(running tsa-policy-engine || true)'"; fi
attempt restarted-without-tsa may-run-as-root deny v2 none
attempt restarted-without-tsa compliant allow v2 none
attempt restarted-without-tsa privileged deny v2 none

# The TSA back with v5 active: the same loader tries it, and Gatekeeper does not confirm it this time either.
# Its pod is a new one, made at least a second after the template was v2's again.
sleep 2
kubectl -n "$tsa_ns" scale deploy/tsa-policy-engine --replicas=1 >/dev/null
kubectl -n "$tsa_ns" rollout status deploy/tsa-policy-engine --timeout=300s >/dev/null
kubectl -n "$tsa_ns" get pod -l app.kubernetes.io/name=tsa-policy-engine -o json | jq '[.items[] | {pod: .metadata.name, uid: .metadata.uid, created: .metadata.creationTimestamp}]' > "$out/tsa-pods-back.json"
unreported="no report by Gatekeeper's webhook pods in time"
for _ in $(seq 1 180); do
  reason=$({ loader_log || true; } | jq -r 'select(.msg == "policy not confirmed in force" and .revision == "v5") | .reason' | head -1)
  [ -z "$reason" ] || break
  sleep 2
done
for _ in $(seq 1 30); do [ "$(enforced)" = v2 ] && break; sleep 1; done
sleep 5
kubectl get constrainttemplate "$kind" -o json --show-managed-fields > "$out/template-given-back.json"
found=$({ loader_log || true; } | jq -rs 'if any(.msg == "policy loaded") then "loaded one itself" else (map(select(.msg == "last confirmed policy found")) | first | .revision) end')
if [ "$reason" = "$unreported" ] && [ "$found" = v2 ] && ready False && jq -e --slurpfile v2 "$out/template-v2.json" --argjson was "$generation" '.spec == $v2[0].spec and .metadata.generation == $was + 4' "$out/template-given-back.json" >/dev/null; then pass "not-confirmed: the TSA back with v5, it was not confirmed to the loader started anew either ($reason), and v2 is in force again; the loader is not ready"; else fail "not-confirmed: reason '$reason', last confirmed found '$found', Gatekeeper on $(enforced), generation $generation -> $(jq .metadata.generation "$out/template-given-back.json")"; fi
attempt not-confirmed may-run-as-root deny v2 other:v5
attempt not-confirmed compliant allow v2 v5
attempt not-confirmed privileged deny v2 v5
kubectl delete validatingadmissionpolicybinding,validatingadmissionpolicy no-report >/dev/null
declare_bundle v2
for _ in $(seq 1 90); do ready True && break; sleep 2; done
if ready True && [ "$(enforced)" = v2 ]; then pass "not-confirmed: v2 declared again, and the loader is current on it"; else fail "not-confirmed: the loader did not come back: $(loader_log | tail -1)"; fi

in_force() { kubectl get constrainttemplate "$kind" -o json | jq -c '[.metadata.uid, .metadata.generation, .spec]'; }
was=$(in_force)
since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
declare_bundle v4
for _ in $(seq 1 120); do
  reason=$(loader_log "$since" | jq -r 'select(.msg == "policy not loaded" and (.reason | startswith("revision v4: refused by Gatekeeper"))) | .reason' | head -1)
  [ -z "$reason" ] || break
  sleep 2
done
for _ in $(seq 1 60); do ready False && break; sleep 1; done
kubectl get constrainttemplate "${kind}candidate" -o json --show-managed-fields > "$out/candidate-v4.json"
if [ -n "$reason" ] && ready False && [ "$(in_force)" = "$was" ] && [ "$(enforced)" = v2 ]; then pass "refused-by-gatekeeper: ${reason%%$'\n'*}; only a candidate: the template in force was not written to, and the loader is not ready"; else fail "refused-by-gatekeeper: reason '$reason', Gatekeeper on $(enforced), template $was -> $(in_force)"; fi
attempt refused-by-gatekeeper compliant allow v2 v4
attempt refused-by-gatekeeper privileged deny v2 v4
keep_loader_log
kubectl -n "$tsa_ns" delete pod -l app.kubernetes.io/name=tsa-policy-gatekeeper --wait=true >/dev/null
for _ in $(seq 1 120); do [ "$(loader_log | jq -rs 'map(select(.msg == "policy refused" and .revision == "v4")) | length')" = 1 ] && break; sleep 1; done
if [ "$(loader_log | jq -rs 'map(select(.msg == "policy refused" and .revision == "v4")) | length')" = 1 ] && [ "$(in_force)" = "$was" ]; then pass "refused-by-gatekeeper: a loader started anew was refused v4 too, and the template in force did not change"; else fail "refused-by-gatekeeper: after a new loader the template is $(in_force)"; fi
attempt new-loader privileged deny v2 v4
kubectl -n gatekeeper-system rollout restart deploy/gatekeeper-controller-manager >/dev/null
if kubectl -n gatekeeper-system rollout status deploy/gatekeeper-controller-manager --timeout=240s >/dev/null && [ "$(in_force)" = "$was" ]; then pass "refused-by-gatekeeper: both webhook pods replaced while v4 is declared"; else fail "refused-by-gatekeeper: the webhook pods did not come back"; fi
attempt new-webhooks compliant allow v2 v4
attempt new-webhooks privileged deny v2 v4

step "5. Back to v1, and a change by hand"
declare_bundle v1
loaded v1 "declared again, active in the TSA and enforced by both webhook pods"
as_signed v1
attempt rollback may-run-as-root allow v1 v1
attempt rollback privileged deny v1 v1
by_hand "by-hand: enforcementAction dryrun was put back to deny" '{"spec":{"enforcementAction":"dryrun"}}'
by_hand "by-hand: excludedNamespaces [\"*\"] was taken out again" '{"spec":{"match":{"excludedNamespaces":["*"]}}}'
attempt by-hand privileged deny v1 v1

loader="system:serviceaccount:$tsa_ns:tsa-policy-gatekeeper"
may() { kubectl auth can-i "$@" --as="$loader" 2>/dev/null || true; }
limits="$(may get "constrainttemplates/$kind") $(may patch "constrainttemplates/$kind") $(may patch "constrainttemplates/${kind}candidate") $(may patch constrainttemplates/other) $(may delete "constrainttemplates/$kind") $(may patch "$kind/$constraint") $(may patch "$kind/other") $(may create constrainttemplates) $(may create pods) $(may get secrets -n "$tsa_ns")"
if [ "$limits" = "yes yes yes no no yes no no no no" ]; then pass "loader: its account changes its own templates and constraint, and nothing else"; else fail "loader: its account may: $limits"; fi

keep_loader_log
keep_sidecar_log
kubectl get "$kind" "$constraint" -o json --show-managed-fields > "$out/constraint.json"
kubectl get clusterrole "$kind-loader" -o json | jq '.rules' > "$out/loader-permissions.json"
jq -n --arg started "$started" --arg ended "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg commit "$(git rev-parse HEAD)" \
  --arg dirty "$([ -z "$(git status --porcelain)" ] && echo false || echo true)" --argjson failures "$failures" \
  --arg tsa "$TSA_POLICY_IMAGE" --arg gatekeeper "$GATEKEEPER_IMAGE" --arg node "$KIND_NODE_IMAGE" --arg arch "$arch" --arg bundle "$bundle_digest" \
  --arg k8s "$(kubectl version -o json 2>/dev/null | jq -r .serverVersion.gitVersion)" \
  '{proof: "verify-tsa-admission", started: $started, ended: $ended, commit: $commit, dirty: ($dirty == "true"), failures: $failures,
    kubernetes: $k8s, kind_node: $node, node_arch: $arch, gatekeeper: $gatekeeper, tsa: $tsa, tsa_bundle_digest: $bundle}' > "$out/environment.json"
echo
if [ "$failures" -eq 0 ]; then echo "verdict: all checks passed" | tee -a "$out/verdict.txt"; else echo "verdict: $failures check(s) failed" | tee -a "$out/verdict.txt"; exit 1; fi
