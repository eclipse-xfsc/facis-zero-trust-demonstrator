#!/usr/bin/env bash
# Read the ORCE release of the IONOS cluster back, read-only (get and list; `helm history`, `get
# values`, `get manifest` and `get hooks` read the release's ConfigMaps). Every command is printed
# before its output, and the output is what the command wrote; a command that fails stops the script.
# One printed line is a label: the live-object check is shown as `python3 verify/live-objects.py`,
# the script beside this one, whatever the directory the read-back is run from.
#
#   KUBECONFIG=<cluster kubeconfig> verify/readback.sh <release dir> <work dir>
#
# <release dir> holds release-manifest.json and orce-<version>.tgz as downloaded from the release and
# verified (cosign.txt); <work dir> receives values.json, stored.yaml, hooks.yaml and rendered.yaml.
# Both are printed as given, so relative names keep the output free of local paths; they may hold
# letters, digits, dot, underscore, hyphen and slash only.
# The stored values are printed whole: the release sets the image only (check before publishing the
# output of a release that sets more).
# Needs kubectl, helm, jq, curl and python3 with PyYAML. Times are UTC.
set -euo pipefail
[ $# -eq 2 ] || { echo "usage: $0 <release dir> <work dir>" >&2; exit 2; }
: "${KUBECONFIG:?set KUBECONFIG to the one kubeconfig file of the cluster}"
case $KUBECONFIG in *:*) echo "KUBECONFIG must name one file" >&2; exit 2;; esac
release=$1 work=$2 ns=ztd-orce here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
[[ $release =~ ^[A-Za-z0-9._/-]+$ && $work =~ ^[A-Za-z0-9._/-]+$ ]] || { echo "a directory name holds a character other than letters, digits, . _ - /" >&2; exit 2; }
export TZ=UTC HELM_DRIVER=configmap
mkdir -p "$work"
run() { printf '\n$ %s\n' "$*"; "$@"; }
sh_run() { printf '\n$ %s\n' "$1"; bash -euo pipefail -c "$1"; }

echo "read at $(date -u +%Y-%m-%dT%H:%M:%SZ); HELM_DRIVER=configmap, TZ=UTC"
echo "kubectl $(kubectl version --client -o json | jq -r .clientVersion.gitVersion), helm $(helm version --short), server $(kubectl version -o json | jq -r .serverVersion.gitVersion)"

run helm -n "$ns" history orce
sh_run "kubectl -n $ns get deployment orce -o json | jq '{image: .spec.template.spec.containers[0].image, generation: .metadata.generation, observedGeneration: .status.observedGeneration, replicas: .spec.replicas, readyReplicas: .status.readyReplicas, updatedReplicas: .status.updatedReplicas, labels: .metadata.labels}'"
sh_run "kubectl -n $ns get deployment orce -o json --show-managed-fields | jq -c '.metadata.managedFields[] | {manager, operation, time, ownsImage: (.fieldsV1[\"f:spec\"][\"f:template\"][\"f:spec\"][\"f:containers\"][\"k:{\\\"name\\\":\\\"orce\\\"}\"][\"f:image\"] != null)}'"
sh_run "kubectl -n $ns get pods -l app.kubernetes.io/name=orce -o json | jq '.items[] | {name: .metadata.name, labels: .metadata.labels, created: .metadata.creationTimestamp, started: .status.startTime, phase: .status.phase, owner: .metadata.ownerReferences[0].name, node: .spec.nodeName, conditions: [.status.conditions[] | {type, status, lastTransitionTime}], containers: [.status.containerStatuses[] | {name, ready, restartCount, imageID}]}'"
sh_run "kubectl -n $ns get rs -l app.kubernetes.io/name=orce -o json | jq -r '.items | sort_by(.metadata.creationTimestamp)[] | [.metadata.name, \"revision \" + .metadata.annotations[\"deployment.kubernetes.io/revision\"], .metadata.creationTimestamp, \"replicas \" + (.status.replicas|tostring), .spec.template.spec.containers[0].image] | @tsv'"
sh_run "kubectl -n $ns get networkpolicy,ingress,service,deployment -o json | jq -r '.items[] | [.kind + \"/\" + .metadata.name, \"created \" + .metadata.creationTimestamp] | @tsv'"
sh_run "kubectl get namespace $ns -o json | jq -c .metadata.labels"
sh_run "kubectl -n $ns get events -o json | jq -r '.items | sort_by(.lastTimestamp // .eventTime) | (\"events in the namespace: \" + (length | tostring)), (.[] | [(.lastTimestamp // .eventTime), .involvedObject.kind + \"/\" + .involvedObject.name, .reason] | @tsv)'"

sh_run "kubectl get nodes -o json | jq -r '.items[] | [.metadata.name, \"created \" + .metadata.creationTimestamp, \"Ready \" + ([.status.conditions[] | select(.type==\"Ready\")][0] | .status + \" since \" + .lastTransitionTime)] | @tsv'"
sh_run "kubectl get pods -A -o json | jq -r '[.items[] | select(.status.startTime != null) | {ns: .metadata.namespace, t: .status.startTime}] | group_by(.t[0:16]) | .[] | select(.[0].t >= \"2026-12-04T11:3\" and .[0].t < \"2026-12-04T12:0\") | [.[0].t[0:16], (length|tostring) + \" pod(s) started\", ([.[].ns] | unique | join(\",\"))] | @tsv'"
sh_run "kubectl get pods -A -o json | jq -r '\"pods on the cluster: \" + (.items | length | tostring) + \"; started before 2026-12-04T11:38Z: \" + ([.items[] | select(.status.startTime != null and .status.startTime < \"2026-12-04T11:38\")] | length | tostring)'"

sh_run "helm -n $ns get values orce -o json | tee $work/values.json | jq -c ."
sh_run "helm -n $ns get manifest orce > $work/stored.yaml; grep '^kind:' $work/stored.yaml | sort | uniq -c"
sh_run "helm -n $ns get hooks orce > $work/hooks.yaml; grep -c '^kind:' $work/hooks.yaml || [ \$? -eq 1 ]"
version=$(jq -r '.tag | ltrimstr("v")' "$release/release-manifest.json")
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || { echo "the manifest's tag is not a release tag" >&2; exit 2; }
sh_run "helm template orce $release/orce-$version.tgz -n $ns -f $work/values.json > $work/rendered.yaml; grep -c '^kind:' $work/rendered.yaml"
sh_run "diff <(grep -v '^#' $work/stored.yaml | sed '/^---\$/d;/^\$/d') <(grep -v '^#' $work/rendered.yaml | sed '/^---\$/d;/^\$/d') && echo 'no difference (comment lines, separators and blank lines aside)'"
printf '\n$ %s\n' "python3 verify/live-objects.py $work/rendered.yaml $ns"
python3 "$here/live-objects.py" "$work/rendered.yaml" "$ns"

host=$(kubectl -n "$ns" get ingress orce -o jsonpath='{.spec.rules[0].host}')
sh_run "curl -sS -o /dev/null -w 'HTTP %{http_code}, certificate verification %{ssl_verify_result} (0 = accepted)\n' --proto '=https' https://$host/"
sh_run "curl -sS -o /dev/null -w 'TLS 1.2 at most: HTTP %{http_code}\n' --tls-max 1.2 --proto '=https' https://$host/ || { [ \$? -eq 35 ] && echo 'TLS 1.2 at most: refused (curl 35, the handshake failed)'; }"
echo
echo "finished at $(date -u +%Y-%m-%dT%H:%M:%SZ)"
