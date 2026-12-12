#!/usr/bin/env bash
# A probe for the tamper hook (tamper.sh, TAMPER_PROBE_CMD) on a cluster where the hook's account may
# exec into a caller workload and read the verifying gateway's log: it opens one new channel to the
# peer through the verifying gateway's egress, then prints the verifier's own decision record of that
# channel as one JSON line. It prints nothing when the verifier recorded no decision for the peer,
# which the hook reads as "not reported". The request's answer is not looked at: only the verifier's
# record says what it decided.
#
# Environment:
#   TAMPER_PROBE_PEER               the peer's lookup key, set by the hook
#   TAMPER_PROBE_NAMESPACE          the verifying gateway's namespace (default ztd-data)
#   TAMPER_PROBE_CALLER             the workload the request is sent from (default deploy/ztd-caller)
#   TAMPER_PROBE_CALLER_CONTAINER   its container (default caller); it must have curl
#   TAMPER_PROBE_URL                the egress address a request to the peer goes through
#                                   (default http://ztd-atls-gateway-egress:8080/echo)
#   TAMPER_PROBE_GATEWAY_SELECTOR   label selector of the verifying gateway's pods (default
#                                   app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=egress)
#   TAMPER_PROBE_GATEWAY_CONTAINER  their container (default atls-gateway)
#   TAMPER_PROBE_KUBECONFIG         kubeconfig, when it is not the pod's own account
# Needs kubectl and jq. Exit 0 with or without a record; 2 when the probe could not run: a tool is
# missing, the caller cannot be read, or the gateway's log cannot be read. Then it says why on stderr,
# so that the hook does not take a probe that could not look for a verifier that refused.
set -euo pipefail

peer=${TAMPER_PROBE_PEER:?TAMPER_PROBE_PEER is set by the hook}
ns=${TAMPER_PROBE_NAMESPACE:-ztd-data}
caller=${TAMPER_PROBE_CALLER:-deploy/ztd-caller}
caller_container=${TAMPER_PROBE_CALLER_CONTAINER:-caller}
url=${TAMPER_PROBE_URL:-http://ztd-atls-gateway-egress:8080/echo}
selector=${TAMPER_PROBE_GATEWAY_SELECTOR:-app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=egress}
gateway_container=${TAMPER_PROBE_GATEWAY_CONTAINER:-atls-gateway}
for tool in kubectl jq; do command -v "$tool" >/dev/null || { echo "probe: $tool is required" >&2; exit 2; }; done
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# kubectl stops using the pod's own account as soon as --request-timeout is given: it takes the flag
# for a configuration of its own and calls localhost:8080. So that every call stays bounded, the
# account is written out as a kubeconfig naming the same files kubectl would have read (the token by
# its path, never its content). An explicit kubeconfig, the probe's or the environment's, is used as is.
kubeconfig=${TAMPER_PROBE_KUBECONFIG:-}
sa=/var/run/secrets/kubernetes.io/serviceaccount
if [ -z "$kubeconfig" ] && [ -z "${KUBECONFIG:-}" ] && [ -n "${KUBERNETES_SERVICE_HOST:-}" ] && [ -r "$sa/token" ] && [ -r "$sa/ca.crt" ]; then
  host=$KUBERNETES_SERVICE_HOST
  case $host in *:*) host="[$host]" ;; esac
  jq -n --arg server "https://$host:${KUBERNETES_SERVICE_PORT:-443}" --arg sa "$sa" '
    {apiVersion: "v1", kind: "Config", "current-context": "pod",
     clusters: [{name: "pod", cluster: {server: $server, "certificate-authority": ($sa + "/ca.crt")}}],
     users: [{name: "pod", user: {tokenFile: ($sa + "/token")}}],
     contexts: [{name: "pod", context: {cluster: "pod", user: "pod"}}]}' >"$tmp/kubeconfig"
  kubeconfig=$tmp/kubeconfig
fi
kc() { kubectl ${kubeconfig:+--kubeconfig "$kubeconfig"} --request-timeout=30s -n "$ns" "$@"; }
unusable() { echo "probe: $1: $(tr -s '[:space:]' ' ' <"$tmp/err" | cut -c1-200)" >&2; exit 2; }

kc get "$caller" -o name >/dev/null 2>"$tmp/err" || unusable "the caller $ns/$caller cannot be read"
since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
sleep 1
mark="scenario-probe-$(date -u +%s)-$RANDOM"
# The request's own result is not looked at: a refused channel ends it with an error, as it should.
kc exec "$caller" -c "$caller_container" -- curl -s -m 20 -o /dev/null "$url?msg=$mark" >/dev/null 2>&1 || true
# The record is written when the handshake ends; a few reads cover the log's delay.
read_ok=0
for _ in 1 2 3 4 5; do
  sleep 2
  if ! kc logs -l "$selector" -c "$gateway_container" --since-time="$since" --tail=-1 >"$tmp/log" 2>"$tmp/err"; then
    read_ok=0
    continue
  fi
  read_ok=1
  record=$(jq -Rc --arg p "$peer" 'fromjson? | select(type == "object" and .peer == $p and (.decision == "established" or .decision == "refused"))' "$tmp/log" \
    | tail -1) || record=""
  if [ -n "$record" ]; then printf '%s\n' "$record"; exit 0; fi
done
[ "$read_ok" = 1 ] || unusable "the log of the verifying gateway ($ns, $selector) cannot be read"
exit 0
