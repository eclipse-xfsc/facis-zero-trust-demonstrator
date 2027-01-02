#!/bin/bash
# usage: run1.sh <name> <pod-manifest-file> <service|job> [hold-seconds]
# Creates the pod in ztd-imagecheck (zone A), observes it, records evidence, deletes it.
set -u
export KUBECONFIG="<zone A kubeconfig>"
n=$1; f=$2; kind=$3; hold=${4:-60}; ns=ztd-imagecheck; p=ztd-ic-$n; out=runs/$n; mkdir -p $out
kubectl get pods -n $ns --no-headers 2>/dev/null | grep -q . && { echo "namespace not empty, abort"; exit 3; }
echo "create $(date -u +%FT%TZ)" > $out/timeline.txt
for t in 1 2 3 4 5 6; do kubectl create --dry-run=server -f $f >> $out/prewarm.txt 2>&1 && break; sleep 2; done
for t in 1 2 3 4 5; do kubectl apply -f $f > $out/create.txt 2>&1 && break; cat $out/create.txt >> $out/prewarm.txt; sleep 2; done
grep -q "pod/$p created" $out/create.txt || { cat $out/create.txt; exit 2; }
end=$(( $(date +%s) + 420 )); ph=""
while [ $(date +%s) -lt $end ]; do
  ph=$(kubectl get pod -n $ns $p -o jsonpath='{.status.phase}' 2>/dev/null)
  case "$ph" in Running) [ $kind = service ] && break;; Succeeded|Failed) break;; esac; sleep 3; done
echo "phase-first $ph $(date -u +%FT%TZ)" >> $out/timeline.txt
if [ "$ph" = Running ] && [ $kind = service ]; then
  sleep $hold
fi
if [ $kind = job ] && [ "$ph" = Running ]; then
  kubectl get pod -n $ns $p -o json > $out/pod-while-running.json
  while [ $(date +%s) -lt $end ]; do ph=$(kubectl get pod -n $ns $p -o jsonpath='{.status.phase}'); case "$ph" in Succeeded|Failed) break;; esac; sleep 2; done
fi
echo "observed $(date -u +%FT%TZ)" >> $out/timeline.txt
kubectl get pod -n $ns $p -o json > $out/pod.json
kubectl logs -n $ns $p --all-containers --tail=40 > $out/logs.txt 2>&1
kubectl get events -n $ns --field-selector involvedObject.name=$p -o custom-columns=T:.lastTimestamp,R:.reason,M:.message --no-headers > $out/events.txt 2>&1
kubectl delete -f $f --wait=true --timeout=60s > $out/delete.txt 2>&1
echo "deleted $(date -u +%FT%TZ)" >> $out/timeline.txt
jq -r --arg n $n '.status as $s | ($s.containerStatuses[] | [$n, $s.phase, .imageID, (.state|keys[0]), ((.state.running.startedAt)//(.state.terminated.startedAt)//""), ((.state.terminated.finishedAt)//""), ((.state.terminated.exitCode)//""|tostring), (.restartCount|tostring)]) + [.spec.nodeName] | @tsv' $out/pod.json | tee $out/row.tsv
