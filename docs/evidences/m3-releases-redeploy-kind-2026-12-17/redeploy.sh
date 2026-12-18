#!/usr/bin/env bash
# The six M3 releases deployed twice on a throwaway kind cluster, at the chart sources and with the corrected
# values of docs/evidences/zone-b-clean-values-2026-12-16, both times with their hooks: does the token store's
# migration hook run each time, and is the store's data kept?
#
#   redeploy.sh <new output directory>      KEEP=1 leaves the cluster behind
#
# The record of the corrected values is read from Git, at the commit SOURCE names (fetch it first): the values
# files, the guard's chart, the list of the packages' files and the two comparison tools. No cluster but the one
# made here is touched: the kubeconfig is a file of the run's own.
#
#   1 inputs     the six charts, packed from their source commits, are file for file those of the packages;
#                no values file and no rendered object, hook Jobs included, selects a node
#   2 ground     kind, Cilium, and scripts/install-zone/install.sh with two facts changed: the trust domain and
#                the data plane's namespace are the ones the values name. Then what the six releases expect to
#                find: PostgreSQL, the issuer's schema, Secrets and ConfigMaps made for the run, the caller rules
#   3 deploy 1   the six, in the order of the corrected record, then known rows in the store's database
#   4 deploy 2   the same command, charts and values; everything read before is read again and compared
#   5 controls   each comparison is given the difference it is there to find, a deploy without hooks included
#
# The hook Job is deleted by Helm when it succeeds, so it is watched from before the first deploy: its UID, its
# completion, its pod's exit code and image from the watch, its log while the pod runs.
set -euo pipefail
[ $# -eq 1 ] || { echo "usage: $0 <new output directory>" >&2; exit 64; }
[ ! -e "$1" ] || { echo "$1 exists" >&2; exit 64; }
for tool in docker git helm htpasswd jq kind kubectl openssl python3 shasum; do
  command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 69; }
done
mkdir -p "$1"; out=$(cd "$1" && pwd)
cd "$(dirname "${BASH_SOURCE[0]}")" && cd "$(git rev-parse --show-toplevel)"
# shellcheck disable=SC1091
. scripts/tools/pins.env
SOURCE=${SOURCE:-f841a2475}
record=docs/evidences/zone-b-clean-values-2026-12-16
cluster=ztd-m3-redeploy
releases="ztd-resource ztd-participant ztd-connector ztd-guard ztd-token-store ztd-edge"
git cat-file -e "$SOURCE:$record/README.md" || { echo "fetch the branch that holds $SOURCE first" >&2; exit 66; }
if grep -Fxq "$cluster" <<<"$(kind get clusters 2>/dev/null)"; then echo "the cluster $cluster exists" >&2; exit 73; fi
commit=$(git rev-parse HEAD); dirty=false; [ -z "$(git status --porcelain)" ] || dirty=true
started=$(date -u +%FT%TZ)

work=$(mktemp -d); chmod 700 "$work"
mkdir "$work/secret" "$work/charts" "$work/values" "$work/render"
export KUBECONFIG="$work/kubeconfig" HELM_REPOSITORY_CONFIG="$work/repositories.yaml" HELM_REPOSITORY_CACHE="$work/helm"
owned=false watchers="" failures=0
: >"$out/verdict.txt"
say() { printf '%s\n' "$1" | tee -a "$out/verdict.txt"; }
pass() { say "PASS  $1"; }
fail() { say "FAIL  $1"; failures=$((failures + 1)); }
step() { say "== $1"; }
finish() {
  rc=$?
  trap '' HUP INT TERM
  for p in $watchers; do kill "$p" 2>/dev/null || true; done
  if [ "$rc" != 0 ]; then say "FAIL  stopped early (exit $rc) during: $(grep '^== ' "$out/verdict.txt" | tail -1)"; failures=$((failures + 1)); fi
  if [ "$failures" = 0 ]; then say "verdict: all checks passed"; else say "verdict: $failures check(s) failed"; rc=1; fi
  rm -rf "${work:?}/secret"
  if [ "${KEEP:-}" = 1 ]; then echo "kept: $cluster, KUBECONFIG=$KUBECONFIG"
  else
    if [ "$owned" = true ]; then kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; fi
    rm -rf "${work:?}"
  fi
  exit "$rc"
}
trap finish EXIT
trap 'exit 130' HUP INT TERM
until_ok() { # SECONDS COMMAND...
  local end=$(($(date +%s) + $1)); shift
  until "$@"; do [ "$(date +%s)" -lt "$end" ] || return 1; sleep 2; done
}
sha() { shasum -a 256 | cut -d' ' -f1; }
hex() { openssl rand -hex "$1"; }

# ------------------------------------------------------------------------------------------------ 1 inputs
step "1 inputs: the charts and the values of the corrected record"
while read -r release source chart; do
  mkdir -p "$work/charts/$release" "$work/source/$release" "$work/package/$release"
  if [ "$release" = ztd-guard ]; then source=$SOURCE; chart=$record/guard-chart; fi
  git archive "$source:$chart" | tar -x -C "$work/source/$release"
  # Helm writes Chart.yaml anew when it packs a chart: the files compared, and installed, are a package's.
  helm package "$work/source/$release" -d "$work/package/$release" >/dev/null
  tar -xzf "$work/package/$release"/*.tgz --strip-components=1 -C "$work/charts/$release"
done <<EOF
ztd-resource f818e29889113638da5924aa0ca5e44c9489fe02 deployment/helm/application-service
ztd-participant 0826858875 deployment/helm/application-service
ztd-connector 29cd1e6d19 deployment/helm/connector
ztd-guard - -
ztd-token-store 29cd1e6d19 deployment/helm/token-store
ztd-edge 4969c60d27 deployment/helm/connector-gateway
EOF
git show "$SOURCE:$record/package-files.sha256" | sort -k2 >"$work/package-files"
(cd "$work/charts" && find . -type f | sed 's|^\./||' | sort | xargs shasum -a 256) | sort -k2 >"$work/chart-files"
if [ -s "$work/package-files" ] && cmp -s "$work/package-files" "$work/chart-files"; then
  pass "charts: the $(wc -l <"$work/chart-files" | tr -d ' ') files of the six charts, packed from their source commits, are those of the six packages, none more and none less"
else fail "charts: not the packages' files: $(diff "$work/package-files" "$work/chart-files" | head -5 | tr '\n' ' ')"; fi
for r in $releases; do git show "$SOURCE:$record/values/$r.values.yaml" >"$work/values/$r.values.yaml"; done
(cd "$work/values" && shasum -a 256 ./*.yaml | sed 's|\./||') >"$out/values.sha256"
# One value is another on kind. The protected resource asks its cloud API at start and does not serve when it is
# refused; the run holds no credential for that API, so the resource answers from its sample data instead.
printf 'env:\n  PROTECTED_RESOURCE_ADAPTER_MODE: sample\n' >"$out/adapted-ztd-resource.yaml"
# given RELEASE: sets `files`, the values files of a release as Helm's arguments.
given() { files=(-f "$work/values/$1.values.yaml"); if [ -e "$out/adapted-$1.yaml" ]; then files+=(-f "$out/adapted-$1.yaml"); fi; }
git archive "$SOURCE:$record/tools" snapshot.sh compare-snapshots.py | tar -x -C "$work"
# What the values say of the zone: the namespace and the trust domain, from the store's one replay caller.
read -r td ns < <(python3 -c 'import sys, yaml
caller, = yaml.safe_load(open(sys.argv[1]))["runtime"]["replayCallers"]
td, _, ns, _, _ = caller.removeprefix("spiffe://").split("/"); print(td, ns)' "$work/values/ztd-token-store.values.yaml")
image() { python3 -c 'import sys, yaml; i = yaml.safe_load(open(sys.argv[1]))["image"]; print(i["repository"] + "@" + i["digest"])' "$work/values/$1.values.yaml"; }
# selectors DIRECTORY: every key under a nodeSelector, and every hostname key anywhere, in its YAML files.
selectors() {
  python3 - "$1" <<'PY'
import glob, sys, yaml
def walk(v, at):
    if isinstance(v, dict):
        for k, x in v.items():
            if k == "nodeSelector" and x: print(at, "nodeSelector", *sorted(x))
            if k == "kubernetes.io/hostname": print(at, k)
            walk(x, at)
    elif isinstance(v, list):
        for x in v: walk(x, at)
for name in sorted(glob.glob(sys.argv[1] + "/*.yaml")):
    for doc in yaml.safe_load_all(open(name)):
        if doc:
            walk(doc, "%s %s/%s" % (name.split("/")[-1], doc.get("kind", "values"), (doc.get("metadata") or {}).get("name", "")))
PY
}
render() { # DIRECTORY [HELM ARGUMENT...]: what the six would create, hooks included
  local dir=$1 r; shift; mkdir -p "$dir"
  for r in $releases; do given "$r"; helm template "$r" "$work/charts/$r" -n "$ns" "${files[@]}" "$@" >"$dir/$r.yaml"; done
}
render "$work/render/clean"
found="$(selectors "$work/values")$(selectors "$work/render/clean")"
jobs=$(grep -c '^kind: Job$' "$work/render/clean/ztd-token-store.yaml" || true)
if [ -z "$found" ] && [ "$jobs" = 2 ]; then pass "values: no node is selected, in the six values files and in what the six charts render with them, the token store's $jobs hook Jobs included"
else fail "values: $jobs hook Jobs; selectors: $found"; fi
render "$work/render/pinned" --set-string 'nodeSelector.kubernetes\.io/hostname=gone'
found=$(selectors "$work/render/pinned" | grep -c '^ztd-token-store.yaml Job/ztd-token-store-.* nodeSelector kubernetes.io/hostname$' || true)
if [ "$found" = 2 ]; then pass "control: with a host name put back as the selector, the same reading names both hook Jobs"
else fail "control, a host name put back: $found of the 2 hook Jobs named"; fi

# ------------------------------------------------------------------------------------------------ 2 ground
step "2 ground: kind, Cilium, the zone's base releases and what the six expect to find"
owned=true
kind create cluster --name "$cluster" --image "$KIND_NODE_IMAGE" --config - >/dev/null 2>&1 <<'KIND'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking: {disableDefaultCNI: true}
KIND
k() { kubectl --context "kind-$cluster" -n "$ns" "$@"; }
h() { helm --kube-context "kind-$cluster" -n "$ns" "$@"; }
helm upgrade --install cilium cilium --repo https://helm.cilium.io/ --version 1.20.2 -n kube-system --kube-context "kind-$cluster" \
  --set cni.exclusive=false --set ipam.mode=kubernetes --set image.pullPolicy=IfNotPresent --set operator.replicas=1 \
  --wait --timeout 10m >"$out/install-ground.txt" 2>&1
k wait --for=condition=Ready nodes --all --timeout=5m >/dev/null
# The images of the six, by the digests of the values, from their public registry without a login.
python3 -c 'import sys, yaml
for name in sys.argv[1:]:
    v = yaml.safe_load(open(name))
    for i in [v["image"]] if "image" in v else v["images"].values(): print(i["repository"] + "@" + i["digest"])' "$work"/values/*.yaml | sort -u >"$work/images"
while read -r i; do
  docker exec "$cluster-control-plane" crictl pull "$i" >/dev/null 2>"$work/pull" </dev/null || { cat "$work/pull" >&2; echo "cannot pull ${i##*/}" >&2; exit 1; }
done <"$work/images"

cp deployment/m3/openbao-connector.hcl deployment/m3/openbao-token-store.hcl "$work/"
python3 - "$td" "$ns" "$work" >"$work/zone.yaml" <<'PY'
import sys, yaml
td, ns, work = sys.argv[1:]
zone = yaml.safe_load(open("deployment/helm/ztd/ci/values.yaml"))
zone["zone"]["trustDomain"] = td
zone["planes"]["data"] = {"namespace": ns}
role = lambda name, account, policy: {"name": name, "namespace": ns, "serviceAccount": account, "audience": "openbao",
                                      "ttl": "1h", "policy": open(work + "/" + policy).read()}
zone["openbaoKubernetesAuth"] = {"enabled": True, "signingKeys": ["ztd-m3-zone-b-connector", "ztd-m3-zone-b-store"], "roles": [
    role("ztd-m3-connector", "ztd-connector", "openbao-connector.hcl"),
    role("ztd-m3-token-store", "ztd-token-store", "openbao-token-store.hcl")]}
yaml.safe_dump(zone, sys.stdout, sort_keys=False)
PY
sed -n 's/^ *repository: *"\{0,1\}\(https:[^"]*\)"\{0,1\}$/\1/p' deployment/helm/ztd/Chart.yaml | sort -u | while read -r url; do
  helm repo add "dep-$(printf '%s' "$url" | sha | cut -c1-8)" "$url" >/dev/null
done
helm dependency build deployment/helm/ztd >/dev/null 2>&1
ZONE_VALUES="$work/zone.yaml" KUBE_CONTEXT="kind-$cluster" scripts/install-zone/install.sh install \
  ztd spire-crds spire istio-base istiod istio-cni zone-policy ztd-openbao </dev/null >>"$out/install-ground.txt" 2>&1

# PostgreSQL, from the chart of this repository, with the image the project's own is built on.
issuer_password=$(hex 24) requester_password=$(hex 24); hex 24 >"$work/secret/password"
cat >"$work/secret/init.sql" <<EOF
CREATE ROLE issuer LOGIN PASSWORD '$issuer_password';
CREATE DATABASE issuer OWNER issuer;
CREATE ROLE requester LOGIN PASSWORD '$requester_password';
CREATE DATABASE requester OWNER requester;
EOF
k create secret generic ztd-postgres-init --from-file="$work/secret/password" --from-file="$work/secret/init.sql" >/dev/null
for d in issuer requester; do
  p=${d}_password
  printf 'postgres://%s:%s@ztd-postgres:5432/%s?sslmode=disable' "$d" "${!p}" "$d" >"$work/secret/url"
  k create secret generic "ztd-$d-db" --from-file="$work/secret/url" >/dev/null
done
cat >"$work/postgres.yaml" <<EOF
image:
  repository: docker.io/library/postgres
  digest: "$(sed -n 's/^FROM docker.io\/library\/postgres@//p' deployment/docker/postgres-runtime/Dockerfile)"
init: {existingSecret: ztd-postgres-init}
storage: {size: 1Gi, storageClass: standard}
podAnnotations: {sidecar.istio.io/nativeSidecar: "true"}
networkPolicy:
  ingressFrom:
    - podSelector: {matchLabels: {app.kubernetes.io/name: ztd-connector}}
    - podSelector: {matchLabels: {app.kubernetes.io/name: ztd-connector-schema}}
    - podSelector: {matchLabels: {app.kubernetes.io/name: ztd-token-store}}
trustDomain: $td
callers:
  - {namespace: $ns, name: ztd-connector}
  - {namespace: $ns, name: ztd-connector-schema}
  - {namespace: $ns, name: ztd-token-store}
  - {namespace: $ns, name: ztd-token-store-schema}
EOF
h upgrade --install ztd-postgres deployment/helm/ztd-postgres -f "$work/postgres.yaml" --wait --timeout 5m >>"$out/install-ground.txt" 2>&1

# What the releases read: keys, secrets and configuration made for this run.
openssl ecparam -name prime256v1 -genkey -noout -out "$work/secret/fixture.pem" 2>/dev/null
openssl ec -in "$work/secret/fixture.pem" -pubout -out "$work/issuer.pem" 2>/dev/null
python3 - "$work" <<'PY'
import base64, json, subprocess, sys
work = sys.argv[1]
der = subprocess.run(["openssl", "pkey", "-pubin", "-in", work + "/issuer.pem", "-outform", "DER"], check=True, capture_output=True).stdout
x, y = (base64.urlsafe_b64encode(b).rstrip(b"=").decode() for b in (der[-64:-32], der[-32:]))
json.dump({"https://fixture.facis.invalid": {"keys": [{"kty": "EC", "crv": "P-256", "x": x, "y": y, "kid": "fixture-1"}]}}, open(work + "/trusted-issuers.json", "w"))
json.dump([{"role": "report-reader", "scopes": ["report:read", "report:summary"]}], open(work + "/scope-map.json", "w"))
PY
for s in token-hmac registration-hmac registrar-secret store-client-secret participant-secret; do hex 32 | tr -d '\n' >"$work/secret/$s"; done
k create configmap ztd-connector-verification --from-file="$work/trusted-issuers.json" --from-file="$work/scope-map.json" >/dev/null
k create secret generic ztd-connector-credentials --from-file="$work/secret/token-hmac" --from-file="$work/secret/registration-hmac" --from-file="$work/secret/registrar-secret" >/dev/null
k create secret generic ztd-token-store-credentials --from-file="$work/secret/fixture.pem" --from-file="$work/secret/store-client-secret" >/dev/null
jq -n --rawfile s "$work/secret/participant-secret" '{client_id: "m3-participant", client_secret: $s}' >"$work/secret/credentials.json"
k create secret generic ztd-participant-client --from-file="$work/secret/credentials.json" --from-file="$work/secret/fixture.pem" >/dev/null
printf 'not-a-credential' >"$work/secret/token"
k create secret generic protected-resource-cloud-api --from-file="$work/secret/token" >/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=ztd-edge -addext "subjectAltName=DNS:ztd-edge.$ns.svc.cluster.local" \
  -keyout "$work/secret/edge.key" -out "$work/edge.crt" 2>/dev/null
k create secret tls ztd-edge-tls --cert="$work/edge.crt" --key="$work/secret/edge.key" >/dev/null
jq -n --arg guard "spiffe://$td/ns/$ns/sa/ztd-guard" '{signing_key: "ztd-m3-zone-b-store", kv_prefix: "ztd/m3/zone-b/upstream",
  trusted_issuers: [{issuer: "https://fixture.facis.invalid", kid: "fixture-1", public_key_file: "/etc/token-store/issuer.pem"}],
  routes: [{name: "report-read", peer_zone: "zone-b", audience: "https://resource.facis.invalid", tenant: "report-read", connector_url: "http://ztd-connector:8080",
    client_id: "m3-store", client_secret_file: "/var/run/token-store/credentials/store-client-secret", callers: [$guard], methods: ["POST"], target_prefix: "http://ztd-guard:8080/demo",
    fixture_outcomes: {issuer: "https://fixture.facis.invalid", kid: "fixture-1", private_key_file: "/var/run/token-store/credentials/fixture.pem", role: "report-reader", validity_seconds: 90}}]}' >"$work/acquisition.json"
k create configmap ztd-token-store-acquisition --from-file="$work/acquisition.json" --from-file="$work/issuer.pem" >/dev/null
# The zone's own rules between the releases, which no release of the six holds (the mesh denies by default);
# an address for the entry's LoadBalancer Service, from a range reserved for documentation; and the issuer's
# schema, which the connector's chart at this version does not apply.
rule() { # SERVICE CALLER...
  local service=$1 c; shift
  printf -- '---\napiVersion: security.istio.io/v1\nkind: AuthorizationPolicy\nmetadata: {name: %s-identities}\nspec:\n  selector: {matchLabels: {app.kubernetes.io/name: %s}}\n  action: ALLOW\n  rules:\n    - to: [{operation: {ports: ["8080"]}}]\n      from:\n' "$service" "$service"
  for c in "$@"; do printf '        - source: {principals: ["%s/ns/%s/sa/%s"]}\n' "$td" "$ns" "$c"; done
}
{ rule ztd-connector ztd-participant ztd-token-store ztd-guard ztd-protected-resource; rule ztd-token-store ztd-guard; rule ztd-participant ztd-edge; } >"$work/rules.yaml"
k apply -f "$work/rules.yaml" >/dev/null
k apply -f - >/dev/null <<EOF
apiVersion: cilium.io/v2
kind: CiliumLoadBalancerIPPool
metadata: {name: documentation}
spec: {blocks: [{cidr: 192.0.2.0/28}]}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: ztd-connector-schema, namespace: $ns}
---
apiVersion: batch/v1
kind: Job
metadata: {name: ztd-connector-schema, namespace: $ns}
spec:
  backoffLimit: 2
  template:
    metadata:
      labels: {app.kubernetes.io/name: ztd-connector-schema, spiffe.io/spire-managed-identity: "true"}
      annotations: {sidecar.istio.io/nativeSidecar: "true"}
    spec:
      restartPolicy: Never
      serviceAccountName: ztd-connector-schema
      automountServiceAccountToken: false
      securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: migrate
          image: "$(image ztd-token-store)"
          args: [migrate, up]
          env: [{name: TOKEN_STORE_DATABASE_URL, valueFrom: {secretKeyRef: {name: ztd-issuer-db, key: url}}}]
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
EOF
k wait --for=condition=Complete job/ztd-connector-schema --timeout=4m >/dev/null
k delete job ztd-connector-schema --cascade=foreground >/dev/null
psql_() { k exec -i deploy/ztd-postgres -c postgres -- psql -U postgres -v ON_ERROR_STOP=1 -qAt -d "$1"; }   # the statements on the standard input
ask() { psql_ requester <<<"\\pset fieldsep ' '
$1"; }
for c in "m3-participant participant-secret https://guard.facis.invalid" "m3-store store-client-secret https://resource.facis.invalid"; do
  read -r id secret audience <<<"$c"
  hash=$(htpasswd -niB -C 10 x <"$work/secret/$secret" | sed -n '1s/^x://p')
  psql_ issuer >/dev/null <<EOF
INSERT INTO oauth2_client (client_id, secret_hash, grant_types, scopes, audience, dpop_bound) VALUES
  ('$id', convert_to('$hash', 'UTF8'), '{urn:facis:params:oauth:grant-type:verified-presentation}', '{report:read,report:summary}', '{$audience}', true);
EOF
done
pass "ground: $(helm list -A -o json --kube-context "kind-$cluster" | jq -r 'map(select(.status == "deployed") | .name) | length') releases deployed, none of the six among them: $(h list -o json | jq -r 'map(.name) | join(" ")') in $ns"

# ------------------------------------------------------------------------------------------------ readings
# Both watches from before the first deploy: a hook's objects live for seconds.
kubectl --context "kind-$cluster" -n "$ns" get jobs --watch --output-watch-events -o json >"$work/jobs.watch" 2>"$work/jobs.err" & watchers="$watchers $!"
kubectl --context "kind-$cluster" -n "$ns" get pods -l app.kubernetes.io/component=schema --watch --output-watch-events -o json >"$work/pods.watch" 2>"$work/pods.err" & watchers="$watchers $!"
hook=ztd-token-store-migrate
hook_uids() { jq -rs --arg n "$hook" '[.[].object | select(.metadata.name == $n) | .metadata.uid] | unique | .[]' "$work/jobs.watch"; }
follow() { # FILE: the log of the hook's next pod, taken while it lives
  local pod seen
  seen=$(jq -rs '[.[].object.metadata.name] | unique | join(" ")' "$work/pods.watch" || true)
  while :; do
    for pod in $(k get pods -l app.kubernetes.io/component=schema -o jsonpath='{.items[*].metadata.name}' 2>/dev/null || true); do
      case " $seen " in *" $pod "*) continue ;; esac
      k logs -f "$pod" -c migrate >"$1.part" 2>/dev/null || true
      if [ -s "$1.part" ]; then { echo "# pod $pod"; cat "$1.part"; } >"$1"; rm -f "$1.part"; return; fi
    done
    sleep 0.2
  done
}
deploy() { # NUMBER [HELM ARGUMENT...]: the six, one after the other; the command of the corrected record's run.sh
  local n=$1 r follower; shift
  for r in $releases; do
    if [ "$r" = ztd-token-store ]; then follow "$out/hook-$n.log" & follower=$!; watchers="$watchers $follower"; fi
    echo "# $r" >>"$out/deploy-$n.txt"
    given "$r"
    h upgrade "$r" "$work/charts/$r" --install --reset-values "${files[@]}" --server-side=true --history-max 0 "$@" \
      --wait --timeout 5m >>"$out/deploy-$n.txt" 2>&1 || return 1
    if [ "$r" = ztd-token-store ]; then sleep 2; kill "$follower" 2>/dev/null || true; wait "$follower" 2>/dev/null || true; fi
  done
}
# hook_ran NUMBER APPLIED UIDS-BEFORE: one new Job since UIDS-BEFORE, completed; its pod's migrate container left
# with 0 from the serving image; its log says the schema is current, with that many migrations applied now; and
# Helm's own record of the hook succeeded. What was read goes to hook-NUMBER.json.
hook_ran() {
  local new
  new=$(hook_uids | grep -vxF -f <(printf '%s\n' "${3:-none}") || true)
  k get events --field-selector "involvedObject.name=$hook" -o json >"$work/events.json"
  jq -n --arg n "$hook" --arg new "$new" --slurpfile jobs "$work/jobs.watch" --slurpfile pods "$work/pods.watch" --slurpfile events "$work/events.json" \
    --arg server "$(k get deploy ztd-token-store -o jsonpath='{.spec.template.spec.containers[?(@.name=="server")].image}' | sed 's/.*@//')" \
    --arg log "$(grep -v '^#' "$out/hook-$1.log" 2>/dev/null || true)" --arg logged "$(sed -n 's/^# pod //p' "$out/hook-$1.log" 2>/dev/null || true)" \
    --argjson helm "$(h status ztd-token-store -o json | jq --arg n "$hook" '[.hooks[] | select(.name == $n)][0].last_run')" '
    ($new | split("\n") | map(select(. != ""))) as $uids | {
      jobs: [$uids[] as $u | [$jobs[].object | select(.metadata.uid == $u)] | {uid: $u, name: $n, created: .[0].metadata.creationTimestamp,
        completed: ([.[].status.completionTime | values] | last), succeeded: ([.[].status.succeeded // 0] | max), failed: ([.[].status.failed // 0] | max),
        complete: any(.[].status.conditions[]?; .type == "Complete" and .status == "True"),
        events: [$events[0].items[] | select(.involvedObject.uid == $u) | .reason] | unique}],
      pods: [$uids[] as $u | [$pods[].object | select(any(.metadata.ownerReferences[]?; .uid == $u))] | group_by(.metadata.uid)[] | {name: .[0].metadata.name, uid: .[0].metadata.uid,
        node_selector: (.[0].spec.nodeSelector // null), scheduled: any(.[]; .spec.nodeName != null),
        exit: ([.[].status.containerStatuses[]? | select(.name == "migrate") | .state.terminated.exitCode | values] | last),
        image: ([.[].spec.containers[] | select(.name == "migrate") | .image | sub(".*@"; "")] | first)}],
      serving_image: $server, log_of: $logged, log: [$log | split("\n")[] | fromjson? | del(.time)], helm_last_run: $helm}' >"$out/hook-$1.json"
  jq -e --argjson applied "$2" '(.jobs | length) == 1 and .jobs[0].complete and .jobs[0].succeeded == 1 and .jobs[0].failed == 0
    and (.pods | length) == 1 and .pods[0].exit == 0 and .pods[0].image == .serving_image and .pods[0].node_selector == null
    and .log_of == .pods[0].name and ([.log[] | select(.msg == "schema is current")] | length == 1 and .[0].applied_now == $applied)
    and .helm_last_run.phase == "Succeeded"' "$out/hook-$1.json" >/dev/null
}
hook_says() { jq -r '"Job \(.jobs[0].uid), created \(.jobs[0].created), completed \(.jobs[0].completed); its pod left with \(.pods[0].exit) from the serving image; its log: \([.log[] | select(.msg == "schema is current") | "schema is current, version \(.version), applied now \(.applied_now)"] | join("; ")); Helm: \(.helm_last_run.phase)"' "$out/hook-$1.json"; }
schema() { # NUMBER: the service's own reading of the schema, in the serving container
  k exec deploy/ztd-token-store -c server -- /token-store migrate status >"$out/migrate-status-$1.json" 2>/dev/null || return 1
  jq -e '.current == .latest and (.applied | length) == .latest and ((.drift // []) | length) == 0' "$out/migrate-status-$1.json" >/dev/null
}
# rows FILE: one line per row of every table of the store's database: the table, the SHA-256 of the whole row
# and the transaction that wrote it, so that a row written again with the same content is seen too.
rows() {
  local t tables
  tables=$(ask "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY 1")
  for t in $tables; do ask "SELECT '$t', encode(sha256(convert_to(t::text, 'UTF8')), 'hex'), t.xmin FROM \"$t\" t"; done | sort >"$1"
  [ -s "$1" ]
}
# relations FILE: every table, index and sequence with its identity and its file: a table dropped and made again has others.
relations() { ask "SELECT relkind, relname, oid, relfilenode FROM pg_class WHERE relnamespace = 'public'::regnamespace ORDER BY 2" >"$1"; [ -s "$1" ]; }
counts() { awk '{n[$1]++} END {for (t in n) print t, n[t]}' "$1" | sort | paste -sd, - | sed 's/,/, /g'; }
row_differences() { { diff "$1" "$2" || true; } | sed -n 's/^\([<>]\) \([^ ]*\) .*/\1 \2/p' | sort | paste -sd';' -; }
snapshot() { ZTD_CONTEXT="kind-$cluster" bash "$work/snapshot.sh" >"$1"; }
released() {
  local r
  for r in $releases; do
    given "$r"
    h get values "$r" -o yaml >"$work/stored.yaml"
    h status "$r" -o json | jq -c --arg chart "$(h list -o json | jq -r --arg r "$r" '.[] | select(.name == $r) | .chart')" \
      --arg values "$(h get values "$r" -o json | jq -cS . | sha)" --arg manifest "$(h get manifest "$r" | sha)" --arg hooks "$(h get hooks "$r" | sha)" \
      --argjson approved "$(python3 -c 'import sys, yaml
stored, given, *adapted = (yaml.safe_load(open(f)) for f in sys.argv[1:] if f != "-f")
for a in adapted: given["env"].update(a["env"])
print("true" if stored == given else "false")' "$work/stored.yaml" "${files[@]}")" \
      '{release: .name, revision: .version, status: .info.status, chart: $chart, values: $values, values_as_given: $approved, manifest: $manifest, hooks: $hooks}'
  done >"$1"
}
store_answers() { [ "$(k exec guard-probe -c curl -- curl -s -m 10 -o /dev/null -w '%{http_code}' http://ztd-token-store:8080/readyz 2>/dev/null)" = 200 ]; }
proof() { # JTI: the store's replay check, asked as the guard; prints the status and the reason
  k exec guard-probe -c curl -- curl -s -m 20 -w ' %{http_code}' -H 'Content-Type: application/json' -X POST http://ztd-token-store:8080/internal/replay-check \
    -d "$(jq -nc --arg jti "$1" --argjson t "$not_after" '{jkt: ("m3" + "0" * 41), htm: "POST", htu: "http://ztd-guard:8080/demo", jti: $jti, iat: $t, not_after: $t}')" 2>/dev/null \
    | tr -d '\n' | sed -E 's/.*"reason_code": *"([^"]*)".* ([0-9]{3})$/\2 \1/; s/.*"fresh": *true.* ([0-9]{3})$/\1 fresh/'
}

# ------------------------------------------------------------------------------------------------ 3 deploy 1
step "3 first deploy: the six, with their hooks"
if deploy 1; then pass "first deploy: six of six releases installed, their workloads ready"; else fail "first deploy: $(tail -2 "$out/deploy-1.txt" | tr '\n' ' ' | cut -c1-600)"; exit 1; fi
if hook_ran 1 5 ""; then pass "first deploy, the migration hook ran: $(hook_says 1)"; else fail "first deploy, the migration hook: $(jq -c . "$out/hook-1.json" | cut -c1-900)"; fi
if schema 1; then pass "first deploy, migrate status: version $(jq -r .current "$out/migrate-status-1.json") of $(jq -r .latest "$out/migrate-status-1.json"), nothing pending, no drift"; else fail "first deploy, migrate status: $(head -c 400 "$out/migrate-status-1.json")"; fi
first_uids=$(hook_uids)

# A pod with the guard's identity, to ask the store as the guard does.
k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: guard-probe
  namespace: $ns
  labels: {app.kubernetes.io/name: guard-probe, spiffe.io/spire-managed-identity: "true"}
  annotations: {sidecar.istio.io/nativeSidecar: "true"}
spec:
  serviceAccountName: ztd-guard
  automountServiceAccountToken: false
  containers: [{name: curl, image: "$CURL_IMAGE", command: [sh, -c, 'while true; do sleep 3600; done']}]
EOF
k wait --for=condition=Ready pod/guard-probe --timeout=4m >/dev/null
not_after=$(($(date +%s) + 21600))
answers=""
until_ok 90 store_answers
for i in 1 2 3 4 5; do a=$(proof "m3-redeploy-$i"); answers="$answers$a;"; done
psql_ requester >/dev/null <<'EOF'
INSERT INTO signing_key (key_ref, jkt, alg, state, created_at, retired_at) VALUES
  ('transit:m3-redeploy:v1', 'm3-redeploy-thumbprint', 'ES256', 'retired', '2026-11-01T00:00:00Z', '2026-11-02T00:00:00Z');
INSERT INTO verified_outcome (outcome_id, issuer, client_id, challenge, audience, status, claims, verified_at, expires_at, received_at, consumed_at)
  SELECT ('00000000-0000-4000-8000-00000000000' || i)::uuid, 'https://fixture.facis.invalid', 'm3-store', 'challenge-' || i, 'https://resource.facis.invalid', 'verified',
         jsonb_build_object('role', 'report-reader', 'row', i), '2026-12-01T00:00:00Z', '2027-12-01T00:00:00Z', '2026-12-01T00:00:01Z', '2026-12-01T00:00:02Z' FROM generate_series(1, 3) i;
INSERT INTO upstream_token (token_id, peer_zone, audience, tenant, outcome_id, token_ref, key_ref, state, issued_at, expires_at, renew_after, created_at, updated_at)
  SELECT ('00000000-0000-4000-9000-00000000000' || i)::uuid, 'zone-of-the-rehearsal', 'https://resource.facis.invalid', 'tenant-' || i, ('00000000-0000-4000-8000-00000000000' || i)::uuid,
         'ztd/m3/zone-b/upstream/rehearsal-' || i, 'transit:m3-redeploy:v1', CASE i WHEN 3 THEN 'active' ELSE 'retired' END, '2026-12-01T00:00:03Z', '2027-12-01T00:00:00Z', '2027-11-30T00:00:00Z',
         '2026-12-01T00:00:03Z', '2026-12-01T00:00:03Z' FROM generate_series(1, 3) i;
INSERT INTO audit_event (at, kind, correlation_id, reason_code, detail)
  SELECT '2026-12-01T00:00:04Z', 'rehearsal.row', 'm3-redeploy-' || i, 'REHEARSAL', jsonb_build_object('row', i) FROM generate_series(1, 5) i;
EOF
rows "$out/rows-1.txt"; relations "$out/relations-1.txt"
if [ "$answers" = "200 fresh;200 fresh;200 fresh;200 fresh;200 fresh;" ] && [ "$(counts "$out/rows-1.txt" | grep -cE '.*audit_event 5, proof_jti 5, .*schema_migrations 5, .*upstream_token 3, verified_outcome 3')" = 1 ]; then
  pass "data: the store accepted five proofs from the guard's identity and wrote them; twelve rows more were put in its database; it now holds $(wc -l <"$out/rows-1.txt" | tr -d ' ') rows ($(counts "$out/rows-1.txt")), digest $(sha <"$out/rows-1.txt")"
else fail "data: proofs '$answers'; rows: $(counts "$out/rows-1.txt")"; fi
snapshot "$out/objects-1.jsonl"; released "$out/releases-1.jsonl"

# ------------------------------------------------------------------------------------------------ 4 deploy 2
step "4 second deploy: the same charts and values, with their hooks"
if deploy 2; then pass "second deploy: six of six releases upgraded, their workloads ready"; else fail "second deploy: $(tail -2 "$out/deploy-2.txt" | tr '\n' ' ' | cut -c1-600)"; exit 1; fi
if hook_ran 2 0 "$first_uids"; then pass "second deploy, the migration hook ran again, in another Job: $(hook_says 2)"; else fail "second deploy, the migration hook: $(jq -c . "$out/hook-2.json" | cut -c1-900)"; fi
if schema 2 && cmp -s "$out/migrate-status-1.json" "$out/migrate-status-2.json"; then pass "second deploy, migrate status: the same answer, byte for byte, the times the five migrations were applied included"; else fail "second deploy, migrate status: $(head -c 400 "$out/migrate-status-2.json")"; fi
rows "$out/rows-2.txt"; relations "$out/relations-2.txt"
if cmp -s "$out/rows-1.txt" "$out/rows-2.txt" && cmp -s "$out/relations-1.txt" "$out/relations-2.txt"; then
  pass "data kept: the same $(wc -l <"$out/rows-2.txt" | tr -d ' ') rows, each with the same digest and not written again, digest $(sha <"$out/rows-2.txt"); the same $(wc -l <"$out/relations-2.txt" | tr -d ' ') tables, indexes and sequences, none made again"
else fail "data: rows $(row_differences "$out/rows-1.txt" "$out/rows-2.txt"); relations $(diff "$out/relations-1.txt" "$out/relations-2.txt" | head -3 | tr '\n' ' ')"; fi
snapshot "$out/objects-2.jsonl"; released "$out/releases-2.jsonl"
if python3 "$work/compare-snapshots.py" --hooks-ran "$out/objects-1.jsonl" "$out/objects-2.jsonl" >"$out/compare.txt"; then
  pass "objects: $(grep '^objects ' "$out/compare.txt"); none gone, new, recreated, changed or restarted, every pod ready, but the hook's own two, which every run of the hooks makes again: $(sed -n 's/^hook //p' "$out/compare.txt" | paste -sd, - | sed 's/,/, /g')"
else fail "objects: $(grep '^FAIL' "$out/compare.txt" | head -5 | paste -sd';' -)"; fi
if jq -en --slurpfile a "$out/releases-1.jsonl" --slurpfile b "$out/releases-2.jsonl" '($a | length) == 6 and ($b | length) == 6 and all(range(6); . as $i
    | $a[$i].release == $b[$i].release and $a[$i].revision == 1 and $b[$i].revision == 2 and $b[$i].status == "deployed" and $a[$i].values_as_given and $b[$i].values_as_given
      and ([$a[$i], $b[$i]] | map([.chart, .values, .manifest, .hooks]) | .[0] == .[1]))' >/dev/null; then
  pass "releases: six of six from revision 1 to 2, deployed, the same chart, manifest and hooks, the stored values those of the corrected files, with the one adapted value of ztd-resource"
else fail "releases: $(jq -c '[.release, .revision, .status, .values_as_given]' "$out/releases-2.jsonl" | tr '\n' ' ')"; fi
# What is stored and what runs, hooks and computed values included.
mkdir "$work/stored"
for r in $releases; do
  h get values "$r" --all -o yaml >"$work/stored/$r.computed.yaml"; h get manifest "$r" >"$work/stored/$r.manifest.yaml"; h get hooks "$r" >"$work/stored/$r.hooks.yaml"
done
found=$(selectors "$work/stored")
pinned=$(k get pods -o json | jq -r '[.items[] | select((.spec.nodeSelector // {}) | has("kubernetes.io/hostname")) | .metadata.name] | join(" ")')
running=$(k get pods -o json | jq -r '[.items[] | select(.status.phase == "Running" and all(.status.containerStatuses[]; .ready))] | length')
if [ -z "$found$pinned" ] && [ "$running" -ge 9 ]; then pass "selectors: none in the six releases as stored (computed values, manifest and hooks) and none in the $running pods, all running and ready"
else fail "selectors: stored '$found', pods '$pinned', ready pods $running"; fi
answers=""
for i in 1 2 3 4 5; do a=$(proof "m3-redeploy-$i"); answers="$answers$a;"; done
fresh=$(proof m3-redeploy-6)
if [ "$answers" = "409 TOK-REPLAY;409 TOK-REPLAY;409 TOK-REPLAY;409 TOK-REPLAY;409 TOK-REPLAY;" ] && [ "$fresh" = "200 fresh" ]; then
  pass "the service still knows its data: the five proofs recorded before the second deploy are refused as replays, and a sixth, never sent, is accepted"
else fail "the service after the second deploy: the five '$answers', a new one '$fresh'"; fi

# ------------------------------------------------------------------------------------------------ 5 controls
step "5 controls: each comparison is given what it must find"
rows "$work/rows-a"
ask "UPDATE audit_event SET detail = detail || '{\"row\": 99}' WHERE correlation_id = 'm3-redeploy-3'"; rows "$work/rows-b"
seen=$(row_differences "$work/rows-a" "$work/rows-b")
if [ "$seen" = "< audit_event;> audit_event" ]; then pass "control: one field of one row changed in the database is the one difference reported"; else fail "control, a row changed: '$seen'"; fi
ask "UPDATE audit_event SET detail = detail WHERE correlation_id = 'm3-redeploy-4'"; rows "$work/rows-c"
seen=$(row_differences "$work/rows-b" "$work/rows-c")
if [ "$seen" = "< audit_event;> audit_event" ]; then pass "control: one row written again with the same content is the one difference reported"; else fail "control, a row written again: '$seen'"; fi
ask "DELETE FROM upstream_token WHERE tenant = 'tenant-1'"; rows "$work/rows-d"
seen=$(row_differences "$work/rows-c" "$work/rows-d")
if [ "$seen" = "< upstream_token" ]; then pass "control: one row deleted is the one difference reported"; else fail "control, a row deleted: '$seen'"; fi

k get configmap ztd-connector-verification -o json | jq 'del(.metadata.uid, .metadata.resourceVersion, .metadata.creationTimestamp, .metadata.managedFields)' >"$work/configmap.json"
snapshot "$work/objects-a"; k delete configmap ztd-connector-verification >/dev/null; k create -f "$work/configmap.json" >/dev/null; snapshot "$work/objects-b"
python3 "$work/compare-snapshots.py" "$work/objects-a" "$work/objects-b" >"$work/compare" && rc=0 || rc=$?
if [ "$rc" = 1 ] && [ "$(grep -c '^FAIL' "$work/compare")" = 1 ] && grep -q '^FAIL ConfigMap ztd-connector-verification uid ' "$work/compare"; then pass "control: an object deleted and created again with the same content is the one difference reported"
else fail "control, an object recreated: $(grep '^FAIL' "$work/compare" | paste -sd';' - | cut -c1-400)"; fi

second_uids=$(hook_uids)
h upgrade ztd-token-store "$work/charts/ztd-token-store" --reset-values -f "$work/values/ztd-token-store.values.yaml" --server-side=true --history-max 0 --no-hooks --wait --timeout 5m >"$out/deploy-no-hooks.txt" 2>&1
sleep 3
if hook_ran no-hooks 0 "$second_uids"; then fail "control: a deploy without hooks passes as one whose hook ran"
elif [ "$(jq '.jobs | length' "$out/hook-no-hooks.json")" = 0 ] && [ "$(h status ztd-token-store -o json | jq .version)" = 3 ]; then pass "control: a third deploy of the token store, without hooks, is deployed as revision 3 and the same reading finds no Job"
else fail "control, without hooks: $(jq -c .jobs "$out/hook-no-hooks.json")"; fi

rows "$work/rows-e"
h upgrade ztd-token-store "$work/charts/ztd-token-store" --reset-values -f "$work/values/ztd-token-store.values.yaml" --set-string 'nodeSelector.kubernetes\.io/hostname=gone' \
  --server-side=true --history-max 0 --wait --timeout 40s >"$out/deploy-pinned.txt" 2>&1 && rc=0 || rc=$?
pending=$(k get pods -l app.kubernetes.io/component=schema -o json | jq -r '[.items[] | "\(.status.phase) \([.status.conditions[]? | select(.type == "PodScheduled") | .reason] | join(""))"] | join(";")')
rows "$work/rows-f"
if [ "$rc" != 0 ] && [ "$pending" = "Pending Unschedulable" ] && cmp -s "$work/rows-e" "$work/rows-f"; then
  pass "control: with the selector of a node that is gone, as the old values had, the same deploy fails: the hook's pod is '$pending', and no row changes"
else fail "control, the old selector: exit $rc, the hook's pods '$pending'"; fi
before=$(hook_uids); follow "$out/hook-recovered.log" & follower=$!; watchers="$watchers $follower"
h upgrade ztd-token-store "$work/charts/ztd-token-store" --reset-values -f "$work/values/ztd-token-store.values.yaml" --server-side=true --history-max 0 --wait --timeout 5m >"$out/deploy-recovered.txt" 2>&1 || true
sleep 2; kill "$follower" 2>/dev/null || true; rows "$work/rows-g"
if hook_ran recovered 0 "$before" && cmp -s "$work/rows-e" "$work/rows-g"; then pass "the corrected values again: revision $(h status ztd-token-store -o json | jq -r '"\(.version) \(.info.status)"'), the hook ran ($(jq -r '.jobs[0].uid' "$out/hook-recovered.json")), and no row changed"
else fail "the corrected values after the failed deploy: $(jq -c '[.jobs, .helm_last_run]' "$out/hook-recovered.json" | cut -c1-500)"; fi

jq -n --arg started "$started" --arg ended "$(date -u +%FT%TZ)" --arg commit "$commit" --argjson dirty "$dirty" --arg source "$(git rev-parse "$SOURCE")" \
  --arg kubernetes "$(k version -o json | jq -r .serverVersion.gitVersion)" --arg helm "$(helm version --short)" --arg node "$(k get nodes -o jsonpath='{.items[0].status.nodeInfo.architecture}')" \
  --argjson images "$(sed 's|.*/||' "$work/images" | jq -R . | jq -s .)" --argjson failures "$failures" \
  '{proof: "M3 releases, redeployment with hooks", started: $started, ended: $ended, commit: $commit, dirty: $dirty, corrected_values: $source, kubernetes: $kubernetes, nodes: 1, node_architecture: $node,
    helm: $helm, images: $images, failures: $failures}' >"$out/environment.json"
# The records name an image by its name and digest; where it was pulled from is in the values files.
for f in "$out"/*; do sed -i.bak -E 's#[a-z0-9.-]+\.[a-z]+/[a-z0-9/._-]*/([a-z0-9-]+)@sha256#\1@sha256#g' "$f"; rm -f "$f.bak"; done
[ "$failures" = 0 ]
