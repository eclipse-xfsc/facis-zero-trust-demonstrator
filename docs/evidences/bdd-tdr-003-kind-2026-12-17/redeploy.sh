#!/usr/bin/env bash
# The zone's own releases deployed twice, with the same versions and the same values (TDR-BDD-03).
#
#   helm dependency build deployment/helm/ztd      (once per checkout, scripts/install-zone/README.md)
#   redeploy.sh <kubeconfig of an empty cluster with Cilium> <new output directory>
#
# scripts/install-zone/install.sh runs twice, with no input; between and after, every object of the
# cluster is listed by its identity (kind, namespace, name, UID) and a digest of its content, keyed with a
# value made for the run and not kept, so that the list says nothing of a Secret's. The second run must
# succeed, give every release one more revision of the same chart and values, and leave the same objects:
# none gone, none new, none recreated, none with other content, every pod the same pod, ready, not
# restarted. Three controls on the same cluster show that the comparison can fail: an object added, one
# deleted and created again, and one given other content.
#
# An object's content is all of it but its status and what the API server and the controllers count: the
# resource version, the generation, the managed fields and the leader-election annotation. A generation that
# went up over the same content is reported, and is not a difference.
#
# Not compared, because they change on a cluster at rest: events, leases, endpoints, metrics, Cilium's own
# endpoint and identity records, the API server's own records. A Helm hook's objects are made again by every
# deploy: they are listed apart, and none may remain twice.
set -euo pipefail
[ $# -eq 2 ] || { echo "usage: $0 <kubeconfig> <new output directory>" >&2; exit 64; }
export KUBECONFIG; KUBECONFIG=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
[ ! -e "$2" ] || { echo "$2 exists" >&2; exit 64; }
mkdir -p "$2"; out=$(cd "$2" && pwd); work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
cd "$(dirname "${BASH_SOURCE[0]}")" && cd "$(git rev-parse --show-toplevel)"
commit=$(git rev-parse HEAD); dirty=false; [ -z "$(git status --porcelain)" ] || dirty=true
KUBE_CONTEXT=$(kubectl config current-context); export KUBE_CONTEXT
case "$KUBE_CONTEXT" in kind-*) ;; *) echo "$KUBE_CONTEXT is not a kind cluster" >&2; exit 64 ;; esac
started=$(date -u +%FT%TZ)
releases="ztd spire-crds spire istio-base istiod istio-cni zone-policy ztd-openbao"
failures=0
say() { echo "$1" | tee -a "$out/verdict.txt"; }
pass() { say "PASS  $1"; }
fail() { say "FAIL  $1"; failures=$((failures + 1)); }

key=$(openssl rand -hex 32)
# inventory FILE: one line per object, its identity, its content's digest and for a pod its state.
inventory() {
  local types
  types=$(for scope in true false; do kubectl api-resources --namespaced=$scope --verbs=list -o name; done \
    | grep -vE '^(events|leases|endpoints|endpointslices|componentstatuses|ipaddresses|nodes|csinodes|apiservices|priorityclasses|flowschemas|prioritylevelconfigurations)(\.|$)|\.metrics\.k8s\.io$|^cilium(endpoints|identities|nodes|endpointslices)\.' \
    | sort -u | paste -sd, -)
  kubectl get "$types" -A -o json >"$work/all.json"
  # One digest per object, in the list's order.
  jq -cS '.items[] | del(.status, .metadata.resourceVersion, .metadata.generation, .metadata.managedFields,
      .metadata.annotations["control-plane.alpha.kubernetes.io/leader"])' "$work/all.json" \
    | KEY=$key python3 -c 'import hashlib, hmac, os, sys
for line in sys.stdin.buffer: print(hmac.new(os.environ["KEY"].encode(), line, hashlib.sha256).hexdigest())' >"$work/digests"
  [ "$(jq '.items | length' "$work/all.json")" = "$(wc -l <"$work/digests" | tr -d ' ')" ]
  jq -cS --rawfile digests "$work/digests" '($digests | split("\n")) as $d | .items | to_entries[] | $d[.key] as $content | .value | {
      kind, ns: (.metadata.namespace // ""), name: .metadata.name, uid: .metadata.uid,
      generation: (.metadata.generation // 0), content: $content,
      hook: ((.metadata.annotations["helm.sh/hook"] // .metadata.labels["batch.kubernetes.io/job-name"] // "") != ""),
      history: (.type == "helm.sh/release.v1")}
    + if .kind == "Pod" then {phase: .status.phase, restarts: ([.status.containerStatuses[]?.restartCount, .status.initContainerStatuses[]?.restartCount] | add // 0),
        ready: any(.status.conditions[]?; .type == "Ready" and .status == "True")} else {} end' "$work/all.json" | sort -u >"$1"
}
# released FILE: each release with its revision, status, chart and a hash of the values it was given.
released() {
  local r ns
  helm list -A -o json | jq -r '.[] | [.name, .namespace] | @tsv' | sort | while read -r r ns; do
    helm status "$r" -n "$ns" -o json | jq -cS --arg values "$(helm get values "$r" -n "$ns" -o json | jq -cS . | shasum -a 256 | cut -d' ' -f1)" \
      --arg manifest "$(helm get manifest "$r" -n "$ns" | shasum -a 256 | cut -d' ' -f1)" --arg chart "$(helm list -n "$ns" -o json | jq -r --arg r "$r" '.[] | select(.name == $r) | .chart')" \
      '{release: .name, namespace, revision: .version, status: .info.status, chart: $chart, values: $values, manifest: $manifest}'
  done >"$1"
}
# differences BEFORE AFTER: what the second deploy changed, one line per difference; nothing when nothing did.
differences() {
  jq -rn --slurpfile a "$1" --slurpfile b "$2" '
    def key: "\(.kind) \(.ns)/\(.name)";
    def kept: map(select((.hook or .history) | not));
    ($a | kept | INDEX(key)) as $x | ($b | kept | INDEX(key)) as $y
    | (($x | keys) - ($y | keys) | map("gone: " + .))
    + (($y | keys) - ($x | keys) | map("new: " + .))
    + [$x | keys[] | select($y[.] != null) | . as $k
       | if $x[$k].uid != $y[$k].uid then "recreated: " + $k
         elif $x[$k].content != $y[$k].content then "changed: " + $k
         elif ($x[$k].restarts // 0) != ($y[$k].restarts // 0) then "restarted: " + $k else empty end]
    | .[]'
}
# written_again BEFORE AFTER: the objects whose generation went up over the same content.
written_again() {
  jq -rn --slurpfile a "$1" --slurpfile b "$2" '($a | INDEX(.uid)) as $x | [$b[] | select((.hook or .history) | not)
    | select($x[.uid] != null and $x[.uid].generation != .generation and $x[.uid].content == .content) | "\(.kind) \(.name)"] | join(", ")'
}
not_ready() { jq -r 'select(.kind == "Pod" and .phase != "Succeeded" and (.ready | not)) | "\(.ns)/\(.name)"' "$1"; }
deploy() { # shellcheck disable=SC2086 # one word per release
  scripts/install-zone/install.sh install $releases </dev/null >"$out/install-$1.txt" 2>&1; }

: >"$out/verdict.txt"
[ "$(helm list -A -o json | jq '[.[] | select(.name != "cilium")] | length')" = 0 ] || { echo "the cluster already holds releases" >&2; exit 64; }
if deploy 1; then pass "first deploy: $(grep -cE '^step .* deployed, revision' "$out/install-1.txt") releases, from an empty cluster"; else fail "first deploy: $(tail -1 "$out/install-1.txt")"; say "verdict: 1 check(s) failed"; exit 1; fi
inventory "$out/objects-1.jsonl"; released "$out/releases-1.jsonl"
if deploy 2; then pass "second deploy, the same versions and values, no input: exit 0"; else fail "second deploy: $(tail -1 "$out/install-2.txt")"; fi
inventory "$out/objects-2.jsonl"; released "$out/releases-2.jsonl"

n=$(wc -w <<<"$releases" | tr -d ' ')
if [ "$(jq -rn --arg want "$releases" --slurpfile a "$out/releases-1.jsonl" --slurpfile b "$out/releases-2.jsonl" '
    ($a | INDEX(.release)) as $x | ($b | INDEX(.release)) as $y
    | all($want | split(" ")[]; . as $r | $x[$r].revision + 1 == $y[$r].revision and $y[$r].status == "deployed"
        and $x[$r].chart == $y[$r].chart and $x[$r].values == $y[$r].values and $x[$r].manifest == $y[$r].manifest)
      and ($x | length) == ($y | length)')" = true ]; then
  pass "releases: $n of $n have one more revision of the same chart, the same values and the same manifest, all deployed; no release more"
else fail "releases: not the same set one revision on: $(jq -c '[.release, .revision, .status]' "$out/releases-2.jsonl" | tr '\n' ' ')"; fi
kept=$(jq -s 'map(select((.hook or .history) | not)) | length' "$out/objects-1.jsonl")
changes=$(differences "$out/objects-1.jsonl" "$out/objects-2.jsonl")
if [ "$kept" -gt 100 ] && [ -z "$changes" ]; then pass "objects: the same $kept, by kind, name, UID and content; none gone, new, recreated or changed, no pod restarted"
else fail "objects: $kept before; differences: $(head -20 <<<"$changes" | paste -sd';' -)"; fi
say "      written again with the same content, so only their generation went up: $(written_again "$out/objects-1.jsonl" "$out/objects-2.jsonl")"
pods=$(jq -s 'map(select(.kind == "Pod" and (.hook | not))) | length' "$out/objects-2.jsonl")
waiting=$(not_ready "$out/objects-2.jsonl")
if [ "$pods" -gt 10 ] && [ -z "$waiting" ]; then pass "pods: $pods, every one ready after the second deploy"; else fail "pods: $pods, not ready: $waiting"; fi
hooks=$(jq -rs 'map(select(.hook and .kind == "Job")) | map("\(.ns)/\(.name)") | unique | join(", ")' "$out/objects-2.jsonl")
if [ "$(jq -rs 'map(select(.hook and .kind == "Job") | "\(.ns)/\(.name)") | sort' "$out/objects-1.jsonl")" = "$(jq -rs 'map(select(.hook and .kind == "Job") | "\(.ns)/\(.name)") | sort' "$out/objects-2.jsonl")" ]; then
  pass "hook jobs: the same set after both deploys, none twice (${hooks:-none left})"
else fail "hook jobs differ: $hooks"; fi

# The controls: the same comparison must name what it was made for.
kubectl -n ztd-data create configmap redeploy-control --from-literal=made=twice >/dev/null
inventory "$out/objects-control-1.jsonl"
seen=$(differences "$out/objects-2.jsonl" "$out/objects-control-1.jsonl")
if [ "$seen" = "new: ConfigMap ztd-data/redeploy-control" ]; then pass "control: an object added to the cluster is the one difference reported"; else fail "control, an object added: $seen"; fi
kubectl -n ztd-data delete configmap redeploy-control >/dev/null
kubectl -n ztd-data create configmap redeploy-control --from-literal=made=twice >/dev/null
inventory "$out/objects-control-2.jsonl"
seen=$(differences "$out/objects-control-1.jsonl" "$out/objects-control-2.jsonl")
if [ "$seen" = "recreated: ConfigMap ztd-data/redeploy-control" ]; then pass "control: an object deleted and created again under its name is the one difference reported"; else fail "control, an object recreated: $seen"; fi
kubectl -n ztd-data patch configmap redeploy-control --type merge -p '{"data":{"made":"otherwise"}}' >/dev/null
inventory "$out/objects-control-1.jsonl"
seen=$(differences "$out/objects-control-2.jsonl" "$out/objects-control-1.jsonl")
if [ "$seen" = "changed: ConfigMap ztd-data/redeploy-control" ]; then pass "control: an object given other content is the one difference reported"; else fail "control, an object changed: $seen"; fi
kubectl -n ztd-data delete configmap redeploy-control >/dev/null
rm -f "$out"/objects-control-*.jsonl

jq -n --arg started "$started" --arg ended "$(date -u +%FT%TZ)" --arg commit "$commit" --argjson dirty "$dirty" --argjson failures "$failures" \
  --arg kubernetes "$(kubectl version -o json | jq -r .serverVersion.gitVersion)" --arg helm "$(helm version --short)" --arg arch "$(kubectl get nodes -o jsonpath='{.items[0].status.nodeInfo.architecture}')" \
  --argjson nodes "$(kubectl get nodes -o json | jq '.items | length')" \
  '{proof: "redeployment", started: $started, ended: $ended, commit: $commit, dirty: $dirty, kubernetes: $kubernetes, nodes: $nodes, architecture: $arch, helm: $helm, failures: $failures}' >"$out/environment.json"
if [ "$failures" = 0 ]; then say "verdict: all checks passed"; else say "verdict: $failures check(s) failed"; exit 1; fi
