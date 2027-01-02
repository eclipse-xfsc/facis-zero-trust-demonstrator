#!/usr/bin/env bash
# A new Participant pod while SPIRE is down, on the cluster of verify.sh (same preconditions): the
# SPIRE server scaled to 0 and the agents given a nodeSelector that matches no node, the
# Participant's pod deleted and waited for until it is gone, then for 2 min one request every 10 s
# with the replacement pod's state; then SPIRE restored and the request sent until it is served.
# No verdict: the timeline is the record (timeline.txt, new-pod-events.txt, new-pod-proxy.log).
#
#   scripts/verify-spire-outage/new-pod.sh OUT_DIR
#   KUBE_CONTEXT  kind context (default kind-ztd)
set -uo pipefail
o=${1:?usage: $0 OUT_DIR}
CTX=${KUBE_CONTEXT:-kind-ztd}
case $CTX in kind-?*) ;; *) echo "refusing context $CTX: kind only" >&2; exit 2 ;; esac
k() { kubectl --context "$CTX" "$@"; }
mkdir -p "$o"; f=$o/timeline.txt; : >"$f"
ts() { date -u +%FT%TZ; }
ask() {
  k -n ztd-data exec operator -c curl -- curl -sS -m 30 -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
    --data "{\"requestId\":\"spire-newpod-$1\",\"correlationId\":\"spire-newpod-$1\",\"resource\":\"sample-report\",\"action\":\"read\"}" \
    http://ztd-participant:8085/demo 2>/dev/null
}
restore() {
  k -n spire-system scale statefulset spire-server --replicas=1 >/dev/null
  k -n spire-system patch ds spire-agent --type=merge -p '{"spec":{"template":{"spec":{"nodeSelector":{"ztd.facis.io/spire-outage":null}}}}}' >/dev/null
}
trap restore EXIT
echo "$(ts) before: HTTP $(ask 0)" >>"$f"
k -n spire-system scale statefulset spire-server --replicas=0 >/dev/null
k -n spire-system patch ds spire-agent --type=merge -p '{"spec":{"template":{"spec":{"nodeSelector":{"ztd.facis.io/spire-outage":"no-agent"}}}}}' >/dev/null
echo "$(ts) SPIRE stopped (server 0, agents off)" >>"$f"
sleep 20
old=$(k -n ztd-data get pod -l app.kubernetes.io/instance=ztd-participant --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')
[ -n "$old" ] || { echo "no running Participant pod" >&2; exit 1; }
k -n ztd-data delete pod "$old" --wait=true >/dev/null
echo "$(ts) Participant pod $old deleted (waited until gone)" >>"$f"
for i in $(seq 1 12); do
  st=$(k -n ztd-data get pod -l app.kubernetes.io/instance=ztd-participant \
    -o jsonpath='{range .items[*]}{.metadata.name} {.status.phase} ready={.status.containerStatuses[*].ready} init={.status.initContainerStatuses[*].ready}{end}')
  echo "$(ts) request HTTP $(ask "$i"); pod: $st" >>"$f"
  sleep 10
done
new=$(k -n ztd-data get pod -l app.kubernetes.io/instance=ztd-participant -o jsonpath='{.items[0].metadata.name}')
k -n ztd-data describe pod "$new" | sed -n '/^Events:/,$p' >"$o/new-pod-events.txt"
k -n ztd-data logs "$new" -c istio-proxy --tail=15 >"$o/new-pod-proxy.log" 2>&1
restore
echo "$(ts) SPIRE restore started" >>"$f"
k -n spire-system rollout status statefulset/spire-server --timeout=300s >/dev/null
k -n spire-system rollout status ds/spire-agent --timeout=300s >/dev/null
k -n ztd-data rollout status deploy/ztd-participant --timeout=300s >/dev/null
for i in $(seq 20 40); do c=$(ask "$i"); echo "$(ts) recovery request HTTP $c" >>"$f"; [ "$c" = 200 ] && break; sleep 10; done
echo "done" >>"$f"
