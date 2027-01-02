#!/usr/bin/env bash
# Prints the trust-list writer's client at the TSPA's token issuer from the zone's OpenBao, in the
# shape tamper.sh's TAMPER_CLIENT_CMD reads: one JSON object {"client_id": ..., "client_secret": ...}
# on standard output and nothing else there.
#
# The read is made inside the OpenBao pod, by its own bao, through kubectl exec: the operator's token
# goes in on standard input and the client comes back on standard output. Neither is an argument of
# any process, and nothing is written on this machine or in the pod. The worker runs this command
# only while the Lease names its scenario and hands the result to the publisher alone. Run by hand
# it reads the client outside the Lease and prints it on the terminal: to try a token, ask the store
# what the token may do on the path instead, which reads nothing (in the same pod, the token given
# the same way: bao token capabilities secret/data/train/tspa-client, which answers read).
#
#   BAO_TOKEN          an OpenBao token that may read the path below (environment only)
#   BAO_KUBECONFIG     the kubeconfig of the zone that runs OpenBao (default TAMPER_LEASE_KUBECONFIG,
#                      the writer's zone; then kubectl's own)
#   BAO_POD            <namespace>/<pod>[/<container>] (default ztd-mgmt/ztd-openbao-0/openbao)
#   BAO_CLIENT_MOUNT, BAO_CLIENT_PATH
#                      default secret and train/tspa-client: where the writer reads its client
#                      (scripts/train-writer)
#
# Exit 0 with the object. Exit 1 when the read failed or the path holds no client: one line on
# standard error names the step, after whatever kubectl and bao said; none of it holds the token
# or the client. Needs bash, kubectl and jq.
set -euo pipefail

die() { echo "client-openbao: $*" >&2; exit 1; }
for tool in kubectl jq; do command -v "$tool" >/dev/null || die "$tool is not installed"; done
[ -n "${BAO_TOKEN:-}" ] || die "BAO_TOKEN is not set"
case $BAO_TOKEN in *[[:space:]]*) die "BAO_TOKEN holds white space" ;; esac
pod=${BAO_POD:-ztd-mgmt/ztd-openbao-0/openbao}
IFS=/ read -r ns name container <<<"$pod"
[ -n "${ns:-}" ] && [ -n "${name:-}" ] || die "BAO_POD is <namespace>/<pod>[/<container>]"
mount=${BAO_CLIENT_MOUNT:-secret}
kv=${BAO_CLIENT_PATH:-train/tspa-client}
[[ "$mount" =~ ^[A-Za-z0-9._-]+$ ]] || die "BAO_CLIENT_MOUNT is one name of letters, digits, dots, dashes and underscores"
[[ "$kv" =~ ^[A-Za-z0-9._/-]+$ ]] || die "BAO_CLIENT_PATH is a path of letters, digits, dots, dashes, underscores and slashes"
kubeconfig=${BAO_KUBECONFIG:-${TAMPER_LEASE_KUBECONFIG:-}}

# The token is the one line of standard input the pod's shell reads; bao takes it from the environment.
out=$(printf '%s\n' "$BAO_TOKEN" | kubectl ${kubeconfig:+--kubeconfig "$kubeconfig"} --request-timeout=30s -n "$ns" \
    exec -i "$name" ${container:+-c "$container"} -- \
    sh -c 'read -r BAO_TOKEN; export BAO_TOKEN; exec bao kv get -format=json -mount="$1" "$2"' sh "$mount" "$kv") \
  || die "the read of $mount/$kv in the pod $ns/$name failed: the pod, the token or its policy"
printf '%s' "$out" | jq -ce '.data.data
    | select(type == "object" and ((.client_id // "") | tostring) != "" and ((.client_secret // "") | tostring) != "")
    | {client_id: (.client_id | tostring), client_secret: (.client_secret | tostring)}' 2>/dev/null \
  || die "$mount/$kv holds no client_id with a client_secret"
